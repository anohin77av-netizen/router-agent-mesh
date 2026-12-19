"""Handoff submission, replay, reconciliation and status."""

from __future__ import annotations

from contextlib import closing
from pathlib import Path
import secrets
import sqlite3
import threading
import time
from typing import Any, Callable

from ..events import redact_secrets
from ..session_modes import (
    DeliveryProbeResult,
    HistoryCheckResult,
    TERMINAL_HANDOFF_STATUSES,
    validate_session_id,
)
from .models import (
    HandoffError,
    HandoffNotFoundError,
    HandoffValidationError,
    HandoffRequest,
    _canonical_sha256,
    _row_get,
)


class HandoffReconcilerMixin:
    def _launch_dedup_replay(
        self,
        existing: sqlite3.Row,
        *,
        wait: bool,
        budget_s: float,
        on_complete: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        ingress_handoff_id = str(existing["ingress_handoff_id"])
        workspace_id = str(existing["workspace_id"])
        worker: Any = None
        with self._lock:
            worker = self._inflight.get(ingress_handoff_id)
            if worker is None and ingress_handoff_id not in self._reconciling:
                current = self._load_binding(ingress_handoff_id, workspace_id=workspace_id)
                if current["status"] != "delivery_unknown" or not self._is_reconcilable(current):
                    return self._row_to_receipt(current, deduplicated=True)
                self._cancel_events.setdefault(ingress_handoff_id, threading.Event())
                try:
                    worker = self._executor.submit(
                        self._run_reconcile_replay_worker,
                        ingress_handoff_id,
                        budget_s,
                        on_complete,
                    )
                except Exception:
                    self._cancel_events.pop(ingress_handoff_id, None)
                    raise
                self._inflight[ingress_handoff_id] = worker
        if wait and worker is not None:
            self._await_worker(worker, budget_s + 15.0)
        row = self._load_binding(ingress_handoff_id, workspace_id=workspace_id)
        return self._row_to_receipt(row, deduplicated=True)

    def _run_reconcile_replay_worker(
        self,
        ingress_handoff_id: str,
        budget_s: float,
        on_complete: Callable[[dict[str, Any]], None] | None,
    ) -> None:
        ws_id = ""
        try:
            with closing(self._connect()) as db:
                row = db.execute(
                    "SELECT * FROM handoff_bindings WHERE ingress_handoff_id = ?",
                    (ingress_handoff_id,),
                ).fetchone()
            if row is not None:
                ws_id = str(row["workspace_id"])
                self._reconcile_single_row(row, replay_budget_s=budget_s)
        finally:
            with self._lock:
                self._inflight.pop(ingress_handoff_id, None)
                self._cancel_events.pop(ingress_handoff_id, None)
                self._cond.notify_all()
        if on_complete is not None and ws_id:
            try:
                updated = self._load_binding(ingress_handoff_id, workspace_id=ws_id)
                on_complete(self._row_to_receipt(updated, deduplicated=True))
            except Exception:
                pass

    def submit_handoff(
        self,
        req: HandoffRequest,
        *,
        wait: bool = True,
        on_complete: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        cwd, budget_s = self._validate_request(req)
        queue_ttl_s = self._resolve_queue_ttl(req, budget_s)
        payload_sha = _canonical_sha256(req, cwd)

        operation = (req.operation or "start").lower().strip()
        agent = req.agent.lower().strip()
        on_busy = (req.on_busy or "reject").lower().strip()
        launch_profile = req.launch_profile or agent

        # Fast-path idempotency check before any external session probe
        fast_replay: sqlite3.Row | None = None
        with self._lock:
            existing = self._find_binding_by_key(req.idempotency_key)
            if existing is not None:
                self._validate_existing_binding(existing, req, payload_sha)
                ingress_handoff_id = str(existing["ingress_handoff_id"])
                if (
                    existing["status"] == "delivery_unknown"
                    and int(_row_get(existing, "provider_dedup_guaranteed", 0) or 0) == 1
                    and int(_row_get(existing, "delivery_confirmed", 0) or 0) == 0
                    and agent in self._delivery_drivers
                ):
                    fast_replay = existing
                else:
                    worker = self._inflight.get(ingress_handoff_id)
                    if not (wait and worker is not None):
                        return self._row_to_receipt(existing, deduplicated=True)

        if fast_replay is not None:
            return self._launch_dedup_replay(
                fast_replay, wait=wait, budget_s=budget_s, on_complete=on_complete
            )

        if existing is not None:
            if wait and worker is not None:
                self._await_worker(worker, budget_s + 15.0)
            row = self._load_binding(str(existing["ingress_handoff_id"]), workspace_id=req.workspace_id)
            return self._row_to_receipt(row, deduplicated=True)

        # For new deliver_existing requests, probe target session OUTSIDE lock
        probe: DeliveryProbeResult | None = None
        if operation == "deliver_existing":
            driver = self._resolve_delivery_driver(agent)
            if driver is None:
                raise HandoffValidationError(
                    f"operation 'deliver_existing' is unsupported for {agent!r}: no delivery driver registered"
                )
            target_sid = validate_session_id(req.target_session_id)
            probe = driver.probe_session(
                target_sid, cwd=cwd, workspace_id=req.workspace_id, timeout_s=min(15.0, budget_s)
            )
            if not probe.available:
                raise HandoffNotFoundError(probe.reason or f"target session unavailable: {target_sid}")
            if probe.cwd:
                probe_cwd = Path(probe.cwd).resolve()
                if (
                    not any(probe_cwd.is_relative_to(root) for root in self._allowed_workspace_roots())
                    or probe_cwd != cwd
                ):
                    raise HandoffValidationError(
                        f"target session cwd mismatch: expected {cwd}, got {probe_cwd}"
                    )

        created_new = False
        immediate_busy = False
        ingress_handoff_id = ""
        mesh_task_id = ""
        worker = None
        replay_existing: sqlite3.Row | None = None

        session_key: tuple[str, str, str] | None = (
            (req.workspace_id, agent, str(req.target_session_id))
            if operation in {"resume", "deliver_existing"} and req.target_session_id
            else None
        )

        admission_deadline = time.monotonic() + budget_s
        waited_for_capacity = False
        with self._lock:
            while True:
                with closing(self._connect()) as db:
                    db.execute("BEGIN IMMEDIATE")
                    existing = db.execute(
                        "SELECT * FROM handoff_bindings WHERE idempotency_key = ?",
                        (req.idempotency_key,),
                    ).fetchone()
                    if existing is None and len(self._inflight) >= self._max_inflight:
                        db.execute("ROLLBACK")
                        db.close()
                        if not wait:
                            raise HandoffError("handoff adapter is busy")
                        remaining = admission_deadline - time.monotonic()
                        if remaining <= 0 or not self._cond.wait_for(
                            lambda: len(self._inflight) < self._max_inflight, timeout=remaining
                        ):
                            raise HandoffError("handoff capacity wait deadline exceeded")
                        waited_for_capacity = True
                        continue
                    if waited_for_capacity:
                        budget_s = admission_deadline - time.monotonic()
                        if budget_s <= 0:
                            raise HandoffError("handoff capacity wait deadline exceeded")
                    if existing is not None:
                        db.execute("ROLLBACK")
                        self._validate_existing_binding(existing, req, payload_sha)
                        ingress_handoff_id = str(existing["ingress_handoff_id"])
                        if (
                            existing["status"] == "delivery_unknown"
                            and int(_row_get(existing, "provider_dedup_guaranteed", 0) or 0) == 1
                            and int(_row_get(existing, "delivery_confirmed", 0) or 0) == 0
                            and self._resolve_delivery_driver(agent) is not None
                        ):
                            replay_existing = existing
                        else:
                            worker = self._inflight.get(ingress_handoff_id)
                        break

                    suffix = secrets.token_hex(8)
                    prefix = req.source_surface.replace("_", "-")
                    ingress_handoff_id = f"{prefix}-{suffix}"
                    mesh_task_id = f"mesh-{req.source_surface}-{suffix}"
                    now = time.time()

                    local_busy = session_key is not None and session_key in self._session_active
                    external_busy = bool(probe.busy) if probe is not None else False
                    is_busy = local_busy or external_busy

                    if is_busy and on_busy == "reject":
                        immediate_busy = True
                        bind_status = "busy"
                        delivery_state = "busy"
                        error_cause: str | None = "target session is busy"
                        queue_expires_at: float | None = None
                        needs_wait = False
                    elif is_busy and on_busy == "queue":
                        assert queue_ttl_s is not None
                        bind_status = "running"
                        delivery_state = "waiting_for_session"
                        error_cause = None
                        queue_expires_at = now + queue_ttl_s
                        needs_wait = True
                    else:
                        bind_status = "running"
                        delivery_state = "accepted"
                        error_cause = None
                        queue_expires_at = (now + queue_ttl_s) if queue_ttl_s is not None else None
                        needs_wait = False
                        if session_key is not None:
                            self._session_active[session_key] = ingress_handoff_id

                    try:
                        active_drv = self._resolve_delivery_driver(agent)
                        provider_dedup = (
                            1
                            if (
                                operation == "deliver_existing"
                                and getattr(active_drv, "supports_dedup", False)
                            )
                            else 0
                        )

                        meta = dict(req.metadata or {})
                        meta.update(
                            {
                                "ingress_handoff_id": ingress_handoff_id,
                                "source_surface": req.source_surface,
                                "workspace_id": req.workspace_id,
                                "browser_conversation_id": req.browser_conversation_id or "",
                                "operation": operation,
                                "target_session_id": req.target_session_id or "",
                            }
                        )
                        self.task_service.register_task(
                            mesh_task_id,
                            owner=f"handoff:{req.source_surface}:{req.workspace_id}",
                            root_conversation_id=req.browser_conversation_id,
                            metadata=meta,
                        )
                        attempt = self.task_service.prepare_attempt(
                            mesh_task_id,
                            requested_budget_s=budget_s,
                        )
                        db.execute(
                            """
                            INSERT INTO handoff_bindings (
                                ingress_handoff_id, idempotency_key, payload_sha256,
                                mesh_task_id, workspace_id, source_surface,
                                browser_conversation_id, agent_session_id, agent,
                                operation, target_session_id, parent_session_id,
                                delivery_state, on_busy, queue_expires_at,
                                provider_dedup_guaranteed, launch_profile, cwd, prompt_text,
                                status, result_json, error_cause, created_at, updated_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                ingress_handoff_id,
                                req.idempotency_key,
                                payload_sha,
                                mesh_task_id,
                                req.workspace_id,
                                req.source_surface,
                                req.browser_conversation_id,
                                req.target_session_id if operation == "deliver_existing" else None,
                                agent,
                                operation,
                                req.target_session_id,
                                None,
                                delivery_state,
                                on_busy,
                                queue_expires_at,
                                provider_dedup,
                                launch_profile,
                                str(cwd),
                                req.prompt,
                                bind_status,
                                None,
                                error_cause,
                                now,
                                now,
                            ),
                        )
                        db.execute("COMMIT")
                    except Exception:
                        if (
                            session_key is not None
                            and self._session_active.get(session_key) == ingress_handoff_id
                        ):
                            self._session_active.pop(session_key)
                            self._session_cond.notify_all()
                        raise
                    created_new = True
                    if immediate_busy:
                        self.task_service.finish_task(
                            mesh_task_id,
                            state="failed",
                            artifact={"handoff_result": None, "status": "busy"},
                            transport_status="error",
                            cli_exit=None,
                            envelope_valid=False,
                            error_cause=error_cause,
                            cleanup_verified=True,
                        )
                    else:
                        worker = self._start_worker_for_binding(
                            ingress_handoff_id=ingress_handoff_id,
                            mesh_task_id=mesh_task_id,
                            req=req,
                            cwd=cwd,
                            budget_s=budget_s,
                            queue_ttl_s=queue_ttl_s,
                            queue_expires_at=queue_expires_at,
                            attempt=attempt,
                            on_complete=on_complete,
                            session_key=session_key,
                            needs_wait=needs_wait,
                        )
                    break

        if replay_existing is not None:
            return self._launch_dedup_replay(
                replay_existing, wait=wait, budget_s=budget_s, on_complete=on_complete
            )

        if not created_new:
            if wait and worker is not None:
                self._await_worker(worker, budget_s + 15.0)
            row = self._load_binding(ingress_handoff_id, workspace_id=req.workspace_id)
            return self._row_to_receipt(row, deduplicated=True)

        if immediate_busy:
            row = self._load_binding(ingress_handoff_id, workspace_id=req.workspace_id)
            receipt = self._row_to_receipt(row, deduplicated=False)
            if on_complete is not None:
                try:
                    on_complete(receipt)
                except Exception:
                    pass
            return receipt

        if wait and worker is not None:
            self._await_worker(worker, budget_s + 15.0)
        row = self._load_binding(ingress_handoff_id, workspace_id=req.workspace_id)
        return self._row_to_receipt(row, deduplicated=False)

    def _reconcile_single_row(
        self,
        row: sqlite3.Row,
        *,
        auto_retry_dedup: bool = True,
        replay_budget_s: float = 30.0,
    ) -> dict[str, Any]:
        ingress_handoff_id = str(row["ingress_handoff_id"])
        mesh_task_id = str(row["mesh_task_id"])
        workspace_id = str(row["workspace_id"])
        agent = str(row["agent"]).lower().strip()
        operation = str(_row_get(row, "operation", "start") or "start").lower().strip()
        target_sid = _row_get(row, "target_session_id")
        cwd = Path(_row_get(row, "cwd") or self.workspace).resolve()
        now = time.time()

        sending_started_at = _row_get(row, "sending_started_at")
        if sending_started_at is None:
            q_exp = _row_get(row, "queue_expires_at")
            if q_exp is not None and now >= float(q_exp):
                self._finish_binding_and_task(
                    ingress_handoff_id=ingress_handoff_id,
                    mesh_task_id=mesh_task_id,
                    final_status="expired",
                    delivery_state="expired",
                    final_error="expired before send during restart",
                    reconcile_reason="expired_before_send",
                    delivery_confirmed=0,
                    cleanup_verified=True,
                )
            else:
                self._finish_binding_and_task(
                    ingress_handoff_id=ingress_handoff_id,
                    mesh_task_id=mesh_task_id,
                    final_status="failed",
                    delivery_state="failed",
                    final_error="interrupted before send",
                    reconcile_reason="before_send",
                    delivery_confirmed=0,
                    cleanup_verified=True,
                )
            updated = self._load_binding(ingress_handoff_id, workspace_id=workspace_id)
            return self._row_to_receipt(updated, deduplicated=False)

        driver = self._resolve_delivery_driver(agent) if operation == "deliver_existing" else None
        if driver is not None and target_sid:
            msg_id = _row_get(row, "delivery_message_id")
            prompt_text = str(_row_get(row, "prompt_text") or "")
            try:
                hist = driver.check_history(
                    str(target_sid),
                    idempotency_key=str(row["idempotency_key"]),
                    message_id=msg_id,
                    prompt=prompt_text,
                    cwd=cwd,
                    workspace_id=workspace_id,
                )
            except Exception as exc:
                hist = HistoryCheckResult(
                    found=False,
                    authoritative=False,
                    reason=f"history_check_error: {type(exc).__name__}: {exc}",
                )

            if hist.found and hist.completed:
                self.register_session(
                    workspace_id=workspace_id,
                    agent=agent,
                    provider_session_id=str(target_sid),
                    cwd=cwd,
                    launch_profile=str(_row_get(row, "launch_profile") or agent),
                    task_id=mesh_task_id,
                )
                self._finish_binding_and_task(
                    ingress_handoff_id=ingress_handoff_id,
                    mesh_task_id=mesh_task_id,
                    final_status="completed",
                    delivery_state="completed",
                    final_result=redact_secrets(hist.result or {"provider_session_id": str(target_sid)}),
                    agent_session_id=str(target_sid),
                    delivery_confirmed=1,
                    delivered_at=_row_get(row, "delivered_at") or now,
                    delivery_message_id=hist.message_id or msg_id,
                    completed_at=now,
                    reconcile_reason=hist.reason or "verified_in_history",
                    envelope_valid=True,
                    cleanup_verified=True,
                )
                updated = self._load_binding(ingress_handoff_id, workspace_id=workspace_id)
                return self._row_to_receipt(updated, deduplicated=False)

            if hist.found and not hist.completed:
                self._finish_binding_and_task(
                    ingress_handoff_id=ingress_handoff_id,
                    mesh_task_id=mesh_task_id,
                    final_status="delivery_unknown",
                    delivery_state="delivered",
                    final_error="message delivered in provider history but turn completion not confirmed",
                    delivery_confirmed=1,
                    delivered_at=_row_get(row, "delivered_at") or now,
                    delivery_message_id=hist.message_id or msg_id,
                    reconcile_reason=hist.reason or "delivered_in_history_incomplete",
                    cleanup_verified=True,
                )
                updated = self._load_binding(ingress_handoff_id, workspace_id=workspace_id)
                return self._row_to_receipt(updated, deduplicated=False)

            if not hist.found and hist.authoritative:
                self._finish_binding_and_task(
                    ingress_handoff_id=ingress_handoff_id,
                    mesh_task_id=mesh_task_id,
                    final_status="failed",
                    delivery_state="failed",
                    final_error=hist.reason or "message proven absent from authoritative provider history",
                    delivery_confirmed=0,
                    reconcile_reason="proven_not_delivered",
                    cleanup_verified=True,
                )
                updated = self._load_binding(ingress_handoff_id, workspace_id=workspace_id)
                return self._row_to_receipt(updated, deduplicated=False)

            dedup_eligible = (
                bool(_row_get(row, "provider_dedup_guaranteed", 0))
                and bool(getattr(driver, "supports_dedup", False))
                and int(_row_get(row, "delivery_confirmed", 0) or 0) == 0
            )
            if dedup_eligible and auto_retry_dedup:
                with self._lock:
                    cancel_ev = self._cancel_events[ingress_handoff_id]
                    if cancel_ev.is_set():
                        updated = self._load_binding(ingress_handoff_id, workspace_id=workspace_id)
                        return self._row_to_receipt(updated, deduplicated=False)
                    self._mark_binding_sending(ingress_handoff_id)
                on_delivered = self._mark_delivered_cb(ingress_handoff_id)
                try:
                    send_res = driver.deliver(
                        str(target_sid),
                        prompt=prompt_text,
                        idempotency_key=str(row["idempotency_key"]),
                        cwd=cwd,
                        workspace_id=workspace_id,
                        deadline_s=min(30.0, replay_budget_s),
                        cancel_event=cancel_ev,
                        on_delivered=on_delivered,
                    )
                except Exception as exc:
                    self._finish_binding_and_task(
                        ingress_handoff_id=ingress_handoff_id,
                        mesh_task_id=mesh_task_id,
                        final_status="delivery_unknown",
                        delivery_state="delivery_unknown",
                        final_error=f"dedup replay interrupted: {type(exc).__name__}: {exc}",
                        reconcile_reason="needs_dedup_replay",
                        defer_task_finish=True,
                    )
                    updated = self._load_binding(ingress_handoff_id, workspace_id=workspace_id)
                    return self._row_to_receipt(updated, deduplicated=False)

                cleanup_ok = bool(send_res.stop_confirmed)
                if send_res.delivered and send_res.completed:
                    now_done = time.time()
                    self.register_session(
                        workspace_id=workspace_id,
                        agent=agent,
                        provider_session_id=str(target_sid),
                        cwd=cwd,
                        launch_profile=str(_row_get(row, "launch_profile") or agent),
                        task_id=mesh_task_id,
                    )
                    self._finish_binding_and_task(
                        ingress_handoff_id=ingress_handoff_id,
                        mesh_task_id=mesh_task_id,
                        final_status="completed",
                        delivery_state="completed",
                        final_result=redact_secrets(
                            send_res.result or {"provider_session_id": str(target_sid)}
                        ),
                        agent_session_id=str(target_sid),
                        delivery_confirmed=1,
                        delivered_at=_row_get(row, "delivered_at") or now_done,
                        delivery_message_id=send_res.message_id,
                        completed_at=now_done,
                        reconcile_reason="replayed_with_provider_dedup",
                        envelope_valid=True,
                        cleanup_verified=cleanup_ok,
                    )
                    updated = self._load_binding(ingress_handoff_id, workspace_id=workspace_id)
                    return self._row_to_receipt(updated, deduplicated=False)

                if send_res.delivered and not send_res.completed:
                    self._finish_binding_and_task(
                        ingress_handoff_id=ingress_handoff_id,
                        mesh_task_id=mesh_task_id,
                        final_status="delivery_unknown",
                        delivery_state="delivered",
                        final_error=send_res.error_cause or "delivered on replay without completion",
                        delivery_confirmed=1,
                        delivered_at=_row_get(row, "delivered_at") or now,
                        delivery_message_id=send_res.message_id,
                        reconcile_reason="delivered_incomplete_on_replay",
                        cleanup_verified=cleanup_ok,
                    )
                    updated = self._load_binding(ingress_handoff_id, workspace_id=workspace_id)
                    return self._row_to_receipt(updated, deduplicated=False)

                self._finish_binding_and_task(
                    ingress_handoff_id=ingress_handoff_id,
                    mesh_task_id=mesh_task_id,
                    final_status="delivery_unknown",
                    delivery_state="delivery_unknown",
                    final_error=send_res.error_cause or "dedup replay did not complete",
                    reconcile_reason="needs_dedup_replay",
                    defer_task_finish=True,
                )
                updated = self._load_binding(ingress_handoff_id, workspace_id=workspace_id)
                return self._row_to_receipt(updated, deduplicated=False)

            self._finish_binding_and_task(
                ingress_handoff_id=ingress_handoff_id,
                mesh_task_id=mesh_task_id,
                final_status="delivery_unknown",
                delivery_state="delivery_unknown",
                final_error=row["error_cause"] or hist.reason or "delivery outcome unknown after send",
                reconcile_reason="needs_dedup_replay" if dedup_eligible else "unverified_after_send_no_dedup",
                cleanup_verified=True,
                defer_task_finish=dedup_eligible,
            )
            updated = self._load_binding(ingress_handoff_id, workspace_id=workspace_id)
            return self._row_to_receipt(updated, deduplicated=False)

        cur_task = self.task_service.get_task(mesh_task_id) or {}
        if cur_task.get("pid"):
            try:
                self.task_service.reconcile_task(mesh_task_id, wait_s=0.0)
            except Exception:
                pass
        self._finish_binding_and_task(
            ingress_handoff_id=ingress_handoff_id,
            mesh_task_id=mesh_task_id,
            final_status="delivery_unknown",
            delivery_state="delivery_unknown",
            final_error=row["error_cause"] or "executor interrupted after send started",
            reconcile_reason="cli_interrupted_after_send",
            cleanup_verified=not bool(cur_task.get("pid")),
        )
        updated = self._load_binding(ingress_handoff_id, workspace_id=workspace_id)
        return self._row_to_receipt(updated, deduplicated=False)

    @staticmethod
    def _is_reconcilable(row: sqlite3.Row) -> bool:
        return row["status"] == "running" or (
            row["status"] == "delivery_unknown"
            and row["provider_dedup_guaranteed"] == 1
            and row["delivery_confirmed"] == 0
        )

    def reconcile_deliveries(
        self,
        *,
        workspace_id: str | None = None,
        auto_retry_dedup: bool = True,
    ) -> list[dict[str, Any]]:
        """Reconcile interrupted/in-doubt handoffs across restarts fail-closed."""
        with closing(self._connect()) as db:
            if workspace_id is not None:
                rows = db.execute(
                    """
                    SELECT * FROM handoff_bindings
                     WHERE workspace_id = ?
                       AND (
                           status = 'running'
                           OR (status = 'delivery_unknown' AND provider_dedup_guaranteed = 1 AND delivery_confirmed = 0)
                       )
                     ORDER BY created_at ASC
                    """,
                    (workspace_id,),
                ).fetchall()
            else:
                rows = db.execute(
                    """
                    SELECT * FROM handoff_bindings
                     WHERE status = 'running'
                        OR (status = 'delivery_unknown' AND provider_dedup_guaranteed = 1 AND delivery_confirmed = 0)
                     ORDER BY created_at ASC
                    """
                ).fetchall()

        results: list[dict[str, Any]] = []
        for row in rows:
            hid = str(row["ingress_handoff_id"])
            with self._lock:
                if hid in self._inflight or hid in self._reconciling:
                    continue
                self._reconciling.add(hid)
                self._cancel_events.setdefault(hid, threading.Event())
            try:
                current = self._load_binding(hid, workspace_id=str(row["workspace_id"]))
                if not self._is_reconcilable(current):
                    continue
                if not auto_retry_dedup and current["status"] == "delivery_unknown":
                    continue
                results.append(self._reconcile_single_row(current, auto_retry_dedup=auto_retry_dedup))
            finally:
                with self._lock:
                    self._reconciling.remove(hid)
                    self._cancel_events.pop(hid, None)
                    self._cond.notify_all()
        return results

    def get_handoff_status(self, ingress_handoff_id: str, *, workspace_id: str) -> dict[str, Any]:
        row = self._load_binding(ingress_handoff_id, workspace_id=workspace_id)
        return self._row_to_receipt(row, deduplicated=False)

    def wait_for_handoff(
        self,
        ingress_handoff_id: str,
        *,
        workspace_id: str,
        timeout_s: float = 25.0,
    ) -> dict[str, Any]:
        deadline = time.monotonic() + max(0.0, float(timeout_s))
        with self._cond:
            while True:
                row = self._load_binding(ingress_handoff_id, workspace_id=workspace_id)
                if row["status"] in TERMINAL_HANDOFF_STATUSES:
                    return self._row_to_receipt(row, deduplicated=False)
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return self._row_to_receipt(row, deduplicated=False)
                self._cond.wait(timeout=min(remaining, 0.25))

    def cancel_handoff(self, ingress_handoff_id: str, *, workspace_id: str) -> dict[str, Any]:
        row = self._load_binding(ingress_handoff_id, workspace_id=workspace_id)
        mesh_task_id = str(row["mesh_task_id"])
        with self._lock:
            ev = self._cancel_events.get(ingress_handoff_id)
            if ev is not None:
                ev.set()
            self._session_cond.notify_all()
        self.task_service.cancel_task(mesh_task_id)
        worker = self._inflight.get(ingress_handoff_id)
        if worker is not None:
            self._await_worker(worker, 6.0)
        else:
            with self._cond:
                self._cond.wait_for(lambda: ingress_handoff_id not in self._reconciling, timeout=6.0)
        updated = self._load_binding(ingress_handoff_id, workspace_id=workspace_id)
        if updated["status"] == "running":
            task = self.task_service.get_task(mesh_task_id) or {}
            confirmed_delivery = bool(_row_get(updated, "delivery_confirmed", 0))
            stop_confirmed = task.get("stop_confirmed") is True
            if confirmed_delivery and stop_confirmed:
                new_status = "canceled"
                err_msg = "canceled_after_delivery"
            else:
                new_status = "canceled" if stop_confirmed else "failed"
                err_msg = updated["error_cause"]
            with closing(self._connect()) as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute(
                    """
                    UPDATE handoff_bindings
                       SET status = ?, delivery_state = ?, error_cause = ?, updated_at = ?
                     WHERE ingress_handoff_id = ? AND status = 'running'
                    """,
                    (new_status, new_status, err_msg, time.time(), ingress_handoff_id),
                )
                db.execute("COMMIT")
            updated = self._load_binding(ingress_handoff_id, workspace_id=workspace_id)
        return self._row_to_receipt(updated, deduplicated=False)

    def list_workspace_handoffs(self, workspace_id: str, *, limit: int = 50) -> list[dict[str, Any]]:
        if not workspace_id or not workspace_id.strip():
            raise HandoffValidationError("workspace_id is required")
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT * FROM handoff_bindings WHERE workspace_id = ? ORDER BY updated_at DESC LIMIT ?",
                (workspace_id, int(limit)),
            ).fetchall()
        return [self._row_to_receipt(r, deduplicated=False) for r in rows]
