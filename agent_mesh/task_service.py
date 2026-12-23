"""TaskService: Centralized ownership, durable lifecycle, and positive stop evidence.

Single authority for:
- Task registration, ownership, and conflict prevention.
- Attempt preparation and durable nonce binding before process launch.
- Cancellation and stop evidence verification (guaranteeing no false-PASS).
- Reconciliation and crash recovery across Gateway, CLI, MCP, and ACP.
"""

from __future__ import annotations

from contextlib import closing
import hashlib
import json
import logging
import math
import os
from pathlib import Path
import secrets
import sqlite3
import threading
import time
from typing import Any

from .bus_clocks import BudgetPolicy, validate_budget
from .deterministic_dispatcher import (
    get_process_create_time,
    is_same_live_process,
    kill_verified_process_tree,
    snapshot_process_tree,
)
from .events import EventProvenance, NormalizedMeshEvent, redact_secrets
from .execution import ExecutionManager
from .process_control import ProcessObservation, ProcessState
from .task_store import TaskBook
from .transport_result import QwenTransportResult

logger = logging.getLogger(__name__)


class TaskService:
    """Central transactional service for all agent tasks and execution attempts."""

    def __init__(
        self,
        state_dir: str | Path | None = None,
        workspace: str | Path | None = None,
        *,
        db_path: str | Path | None = None,
        execution_manager: ExecutionManager | None = None,
        budget_policy: BudgetPolicy | None = None,
    ) -> None:
        if db_path is not None:
            self.db_path = Path(db_path).resolve()
            self.state_dir = self.db_path.parent
            self.workspace = Path(workspace).resolve() if workspace is not None else self.state_dir
        else:
            assert state_dir is not None, "Either state_dir or db_path must be provided"
            self.state_dir = Path(state_dir).resolve()
            self.workspace = Path(workspace).resolve() if workspace is not None else self.state_dir
            self.db_path = self.state_dir / "tasks.sqlite3"

        self.budget_policy = budget_policy or BudgetPolicy()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.workspace.mkdir(parents=True, exist_ok=True)

        self._book = TaskBook(self.db_path)
        self.execution_manager = execution_manager or ExecutionManager(
            state_dir=self.state_dir, workspace=self.workspace
        )
        self._lock = threading.RLock()
        self.controller_epoch = self._init_epoch()

    def _init_epoch(self) -> int:
        with closing(sqlite3.connect(self.db_path, timeout=10)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS service_epoch (epoch INTEGER PRIMARY KEY)")
            cur = db.execute("INSERT INTO service_epoch DEFAULT VALUES")
            return int(cur.lastrowid)

    def register_task(
        self,
        task_id: str,
        owner: str,
        *,
        root_conversation_id: str | None = None,
        tool_call_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        outcome, record = self._book.register_queued(
            task_id,
            owner,
            root_conversation_id=root_conversation_id,
            tool_call_id=tool_call_id,
            metadata=metadata,
        )
        if outcome == "conflict":
            raise PermissionError(f"task id already registered: {task_id}")
        event_payload: dict[str, Any] = {"owner": owner, "outcome": outcome}
        if root_conversation_id:
            event_payload["root_conversation_id"] = root_conversation_id
        if tool_call_id:
            event_payload["tool_call_id"] = tool_call_id
        self.record_event(task_id, "task_registered", event_payload)
        return record

    def prepare_attempt(
        self,
        task_id: str,
        *,
        nonce: str | None = None,
        requested_budget_s: float | None = None,
    ) -> dict[str, Any]:
        eff = validate_budget(
            requested_budget_s,
            default_s=self.budget_policy.default_turn_budget_s,
            policy_max_s=self.budget_policy.max_turn_budget_s,
            allow_unlimited=self.budget_policy.allow_unlimited,
            source="task" if requested_budget_s is not None else "default",
        )
        attempt = self.execution_manager.prepare(task_id, nonce=nonce)
        attempt["effective_budget_s"] = eff.budget_s
        attempt["budget_source"] = eff.source
        attempt["controller_epoch"] = self.controller_epoch
        self._book.set_attempt(task_id, attempt)
        self.record_event(task_id, "attempt_prepared", attempt)
        return attempt

    def note_execution_started(
        self,
        task_id: str,
        attempt: dict[str, Any],
        pid: int,
        create_time: int,
    ) -> dict[str, Any]:
        with self._lock:
            self._book.set_attempt(task_id, attempt)
            self._book.note_process(task_id, int(pid), int(create_time))
            self.record_event(
                task_id,
                "execution_started",
                {"pid": int(pid), "create_time": int(create_time), "attempt": attempt.get("nonce")},
            )
            task = self._book.get(task_id)
            assert task is not None
            return task

    def get_task(self, task_id: str) -> dict[str, Any] | None:
        return self._book.get(task_id)

    def expire_stale_queued_tasks(
        self,
        ttl_s: float | None = None,
        *,
        now: float | None = None,
    ) -> list[str]:
        if ttl_s is None:
            raw_ttl = os.environ.get("ROUTER_QUEUED_TASK_TTL_S", "").strip() or "3600"
            try:
                eff_ttl = float(raw_ttl)
            except ValueError:
                eff_ttl = 3600.0
        else:
            eff_ttl = float(ttl_s)
        if not math.isfinite(eff_ttl) or eff_ttl <= 0:
            return []
        current_now = time.time() if now is None else float(now)

        expired_ids: list[str] = []
        with self._lock:
            for task in self._book.all():
                task_id = task.get("id")
                if not isinstance(task_id, str) or not task_id:
                    continue
                status = task.get("status")
                state = status.get("state") if isinstance(status, dict) else None
                if (
                    state != "queued"
                    or task.get("outcome") is not None
                    or task.get("execution_started")
                    or task.get("cancel_requested")
                ):
                    continue
                created_raw = task.get("created_at")
                created_at: float | None
                if created_raw is None:
                    created_at = None
                else:
                    try:
                        created_at = float(created_raw)
                        if not math.isfinite(created_at):
                            created_at = None
                    except (TypeError, ValueError):
                        created_at = None
                if created_at is not None and created_at + eff_ttl > current_now:
                    continue
                changed, reason, _ = self._book.expire_queued(
                    task_id,
                    ttl_s=eff_ttl,
                    now=current_now,
                )
                if changed and reason is not None:
                    self.record_event(
                        task_id,
                        "task_expired",
                        {
                            "reason": reason,
                            "ttl_s": eff_ttl,
                            "expired_at": current_now,
                        },
                    )
                    expired_ids.append(task_id)
        return expired_ids

    def all_tasks(self, expire_stale: bool = True) -> list[dict[str, Any]]:
        if expire_stale:
            try:
                self.expire_stale_queued_tasks()
            except sqlite3.OperationalError:
                pass
        return self._book.all()

    def _try_commit_verified_result(
        self, task_id: str, attempt: dict[str, Any]
    ) -> tuple[dict[str, Any] | None, str | None]:
        try:
            res = self.execution_manager.collect(attempt, wait_s=0.0)
        except RuntimeError as exc:
            return None, str(exc)
        ex = res.execution or {}
        if ex.get("complete_tree") is True and ex.get("cleanup_state") == "verified":
            if ex.get("outcome") in ("completed", "failed", "timed_out", "canceled"):
                committed = self._commit_collected(task_id, attempt, res)
                if committed.get("outcome") is not None:
                    return committed, None
            return None, "unknown execution outcome"
        return None, ex.get("reason")

    def cancel_task(
        self,
        task_id: str,
        *,
        caller: str | None = None,
        evidence: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            task = self.get_task(task_id)
            if task is None:
                raise KeyError(f"task not found: {task_id}")
            if caller is not None and task.get("owner_key") and task["owner_key"] != caller:
                raise PermissionError(f"caller {caller} does not own task {task_id}")

            outcome = task.get("outcome")
            if outcome in {"completed", "failed", "timed_out", "expired"} or (
                outcome == "canceled" and task.get("stop_confirmed") is True
            ):
                return task

            # Verification has its own lifecycle. A parent receipt alone cannot
            # establish that the verification process has stopped.
            attempt = task.get("attempt")
            if evidence is None and attempt and self.execution_manager.has_result(attempt):
                committed, _ = self._try_commit_verified_result(task_id, attempt)
                if committed is not None:
                    return committed

            already_started = self._book.request_cancel(task_id)
            if not already_started:
                current = self.get_task(task_id)
                if current is not None and current.get("outcome") not in (None, "canceled"):
                    return current
                rec = self._book.mark_canceled(
                    task_id, evidence={"complete_tree": True, "cleanup_state": "verified"}
                )
                self.record_event(task_id, "canceled_before_start", rec)
                return rec

            if evidence is not None:
                proof = (
                    evidence.get("complete_tree") is True
                    and evidence.get("cleanup_state", evidence.get("state")) == "verified"
                )
                if proof:
                    rec = self._book.mark_canceled(task_id, evidence=evidence)
                else:
                    reason = evidence.get("reason") or "stop evidence is unavailable"
                    rec = self._book.mark_stop_unconfirmed(task_id, reason)
                self.record_event(task_id, "cancel_evidence_applied", rec)
                return rec

            unconfirmed_reason = "process identity not published"
            if attempt:
                self.execution_manager.request_cancel(attempt)
                committed, reason = self._try_commit_verified_result(task_id, attempt)
                if committed is not None:
                    return committed
                if reason == "unknown execution outcome":
                    rec = self._book.mark_stop_unconfirmed(task_id, reason)
                    self.record_event(task_id, "cancel_stop_unconfirmed", rec)
                    return rec
                if reason:
                    unconfirmed_reason = reason

            pid = task.get("pid")
            create_time = task.get("create_time")
            if pid and create_time:
                import agent_mesh.a2a_mk4_gateway as gw_mod
                check_live = getattr(gw_mod, "is_same_live_process", None) or is_same_live_process
                kill_tree = getattr(gw_mod, "kill_verified_process_tree", None) or kill_verified_process_tree
                get_ctime = getattr(gw_mod, "get_process_create_time", None) or get_process_create_time

                try:
                    tree = snapshot_process_tree(int(pid))
                except Exception:
                    rec = self._book.mark_stop_unconfirmed(task_id, "descendant snapshot unavailable")
                    self.record_event(task_id, "cancel_snapshot_failed", rec)
                    return rec

                identities = list(tree)
                if not any(p == pid for p, _ in identities):
                    identities.append((int(pid), float(create_time)))

                if any(c <= 0.0 or p <= 0 for p, c in identities):
                    rec = self._book.mark_stop_unconfirmed(task_id, "unknown descendant identity")
                    self.record_event(task_id, "cancel_unknown_descendant", rec)
                    return rec

                kill_ok = kill_tree(int(pid), float(create_time))
                if not kill_ok and check_live(int(pid), float(create_time)):
                    rec = self._book.mark_stop_unconfirmed(task_id, "process kill failed")
                    self.record_event(task_id, "cancel_kill_failed", rec)
                    return rec

                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    survivors = [p for p, c in identities if check_live(p, c)]
                    if not survivors:
                        break
                    time.sleep(0.05)

                survivors = [p for p, c in identities if check_live(p, c)]
                if survivors:
                    rec = self._book.mark_stop_unconfirmed(task_id, f"survivors remaining: {survivors}")
                    self.record_event(task_id, "cancel_survivors_remaining", rec)
                    return rec

                any_unknown = False
                for p, c in identities:
                    if check_live(p, c):
                        any_unknown = True
                    elif get_ctime(p) <= 0.0 and check_live(p, c):
                        any_unknown = True

                if any_unknown:
                    rec = self._book.mark_stop_unconfirmed(task_id, "descendant state unknown")
                    self.record_event(task_id, "cancel_state_unknown", rec)
                    return rec

                if attempt and self.execution_manager.has_result(attempt):
                    committed, _ = self._try_commit_verified_result(task_id, attempt)
                    if committed is not None:
                        return committed
                rec = self._book.mark_canceled(
                    task_id, evidence={"complete_tree": True, "cleanup_state": "verified"}
                )
                self.record_event(task_id, "cancel_verified", rec)
                return rec

            rec = self._book.mark_stop_unconfirmed(task_id, unconfirmed_reason)
            self.record_event(task_id, "cancel_stop_unconfirmed", rec)
            return rec

    def finish_task(
        self,
        task_id: str,
        *,
        state: str,
        artifact: dict[str, Any] | None = None,
        transport_status: str = "ok",
        cli_exit: int | None = None,
        envelope_valid: bool | None = True,
        error_cause: str | None = None,
        cleanup_verified: bool = False,
        require_cleanup_proof: bool = True,
    ) -> dict[str, Any]:
        with self._lock:
            art = dict(artifact or {})
            if cleanup_verified:
                art["execution"] = {
                    "complete_tree": True,
                    "cleanup_state": "verified",
                    "outcome": state,
                    "cli_exit": cli_exit,
                }
            rec = self._book.finish(
                task_id,
                state=state,
                artifact=art,
                transport_status=transport_status,
                cli_exit=cli_exit,
                envelope_valid=envelope_valid,
                error_cause=error_cause,
                require_cleanup_proof=require_cleanup_proof,
            )
            self.record_event(task_id, "task_finished", {"state": state, "cli_exit": cli_exit})
            return rec

    def record_acceptance(
        self,
        task_id: str,
        acceptance_state: str,
        *,
        wp1_contract: dict[str, Any] | None = None,
        task_state: str | None = None,
    ) -> dict[str, Any] | None:
        with self._lock:
            rec = self._book.record_acceptance(
                task_id,
                acceptance_state,
                wp1_contract=wp1_contract,
                task_state=task_state,
            )
            if rec is not None:
                self.record_event(
                    task_id,
                    "task_acceptance_recorded",
                    {
                        "acceptance": str(acceptance_state),
                        "task_state": task_state,
                        "status_state": (rec.get("status") or {}).get("state") if isinstance(rec.get("status"), dict) else None,
                    },
                )
            return rec

    def reconcile_task(self, task_id: str, *, wait_s: float = 0.0) -> dict[str, Any]:
        with self._lock:
            task = self.get_task(task_id)
            if task is None:
                raise KeyError(f"task not found: {task_id}")
            attempt = task.get("attempt")
            if not attempt or task.get("outcome") is not None:
                return task

        res = self.execution_manager.collect(attempt, wait_s=wait_s)
        return self._commit_collected(task_id, attempt, res)

    def _commit_collected(
        self, task_id: str, attempt: dict[str, Any], res: QwenTransportResult
    ) -> dict[str, Any]:
        ex = res.execution
        with self._lock:
            current = self.get_task(task_id)
            if current is None:
                raise KeyError(f"task not found: {task_id}")
            if current.get("attempt") != attempt or current.get("outcome") is not None:
                return current
            if not isinstance(ex, dict) or ex.get("outcome") not in (
                "completed", "failed", "timed_out", "canceled"
            ):
                return current
            reconciled = self.finish_task(
                task_id,
                state=ex["outcome"],
                artifact={"execution": ex},
                transport_status="reconciled",
                cli_exit=res.exit_code,
                envelope_valid=True,
                error_cause=ex.get("reason"),
            )
            self.record_event(task_id, "task_reconciled", {"execution": ex})
            return reconciled

    def apply_observation(
        self, task_id: str, observation: ProcessObservation
    ) -> dict[str, Any]:
        with self._lock:
            if observation.state is ProcessState.UNKNOWN or not observation.verified_exited:
                return self._book.mark_stop_unconfirmed(task_id, observation.reason)
            evidence = {
                "complete_tree": True,
                "cleanup_state": "verified",
                "reason": observation.reason,
            }
            return self._book.mark_canceled(task_id, evidence=evidence)

    def record_mesh_event(
        self,
        task_id: str | None = None,
        session_id: str | None = None,
        turn_id: str | None = None,
        attempt_nonce: str | None = None,
        kind: str = "generic",
        producer: str = "mesh",
        provenance: str | EventProvenance = EventProvenance.AGENT_REPORTED,
        payload: dict[str, Any] | None = None,
        artifact_ref: str | None = None,
        seq: int | None = None,
    ) -> NormalizedMeshEvent:
        clean_payload = redact_secrets(payload or {})
        prov_val = provenance.value if isinstance(provenance, EventProvenance) else str(provenance)

        with self._lock:
            with closing(sqlite3.connect(self.db_path, timeout=10)) as db, db:
                db.execute("BEGIN IMMEDIATE")
                if seq is None:
                    row = db.execute("SELECT COALESCE(MAX(seq), 0) + 1 FROM events WHERE task_id IS ?", (task_id,)).fetchone()
                    seq = int(row[0]) if row and row[0] else 1

                event_id = f"evt_{secrets.token_hex(8)}"
                created_at = time.time()
                cur = db.execute(
                    """
                    INSERT INTO events (
                        schema_version, event_id, seq, task_id, session_id, turn_id, attempt_nonce,
                        kind, producer, provenance, payload_json, artifact_ref, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        1,
                        event_id,
                        seq,
                        task_id,
                        session_id,
                        turn_id,
                        attempt_nonce,
                        kind,
                        producer,
                        prov_val,
                        json.dumps(clean_payload, ensure_ascii=False),
                        artifact_ref,
                        created_at,
                    ),
                )
                row_id = cur.lastrowid
                return NormalizedMeshEvent(
                    id=row_id,
                    schema_version=1,
                    event_id=event_id,
                    seq=seq,
                    task_id=task_id,
                    session_id=session_id,
                    turn_id=turn_id,
                    attempt_nonce=attempt_nonce,
                    kind=kind,
                    producer=producer,
                    provenance=prov_val,
                    payload=clean_payload,
                    artifact_ref=artifact_ref,
                    created_at=created_at,
                )

    def record_event(
        self,
        task_id: str | None,
        event_type: str,
        payload: dict[str, Any],
        session_id: str | None = None,
    ) -> None:
        try:
            self.record_mesh_event(
                task_id=task_id,
                session_id=session_id,
                kind=event_type,
                payload=payload,
                producer="legacy",
                provenance=EventProvenance.AGENT_REPORTED,
            )
        except Exception:
            logger.warning("failed to record legacy mesh event %s for task %s", event_type, task_id, exc_info=True)

    def get_mesh_events(
        self,
        task_id: str | None = None,
        session_id: str | None = None,
        turn_id: str | None = None,
        after_id: int = 0,
        limit: int = 200,
    ) -> list[NormalizedMeshEvent]:
        with sqlite3.connect(self.db_path, timeout=10) as db:
            db.execute("PRAGMA busy_timeout=10000")
            query = """
                SELECT id, schema_version, event_id, seq, task_id, session_id, turn_id, attempt_nonce,
                       kind, producer, provenance, payload_json, artifact_ref, created_at
                FROM events WHERE id > ?
            """
            params: list[Any] = [int(after_id)]
            if task_id:
                query += " AND task_id = ?"
                params.append(task_id)
            if session_id:
                query += " AND session_id = ?"
                params.append(session_id)
            if turn_id:
                query += " AND turn_id = ?"
                params.append(turn_id)
            query += " ORDER BY id ASC LIMIT ?"
            params.append(int(limit))
            rows = db.execute(query, params).fetchall()
            return [NormalizedMeshEvent.from_row(r) for r in rows]

    def get_events(
        self,
        task_id: str | None = None,
        session_id: str | None = None,
    ) -> list[dict[str, Any]]:
        evts = self.get_mesh_events(task_id=task_id, session_id=session_id, limit=500)
        return [
            {
                "id": e.id,
                "task_id": e.task_id,
                "session_id": e.session_id,
                "turn_id": e.turn_id,
                "event_type": e.kind,
                "kind": e.kind,
                "producer": e.producer,
                "provenance": e.provenance,
                "payload": e.payload,
                "created_at": e.created_at,
            }
            for e in evts
        ]

    # --- Permissions Lifecycle (I01) ---

    @staticmethod
    def _load_permission_task(db: sqlite3.Connection, task_id: str | None) -> dict[str, Any] | None:
        if not task_id:
            return None
        row = db.execute("SELECT record FROM tasks WHERE id = ?", (task_id,)).fetchone()
        return json.loads(row[0]) if row else None

    @staticmethod
    def _task_accepts_permission(task: dict[str, Any]) -> bool:
        return not task.get("cancel_requested") and task.get("outcome") is None

    def _resume_after_permissions(
        self, db: sqlite3.Connection, task_id: str | None, now: float
    ) -> None:
        task = self._load_permission_task(db, task_id)
        if (
            task is None
            or not self._task_accepts_permission(task)
            or task["status"]["state"] != "input-required"
            or db.execute(
                "SELECT 1 FROM permissions WHERE task_id = ? AND status = 'pending' AND expires_at > ? LIMIT 1",
                (task_id, now),
            ).fetchone()
        ):
            return
        task["status"] = {"state": "running"}
        task["updated_at"] = now
        db.execute(
            "UPDATE tasks SET record = ? WHERE id = ?",
            (json.dumps(task, ensure_ascii=False, allow_nan=False), task_id),
        )

    def create_permission(
        self,
        owner_key: str,
        session_id: str,
        turn_id: str,
        request_id: str,
        operation: str,
        options: list[dict[str, Any]] | None = None,
        task_id: str | None = None,
        timeout_s: float = 120.0,
    ) -> dict[str, Any]:
        if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)) or not math.isfinite(timeout_s) or timeout_s <= 0:
            raise ValueError("timeout_s must be finite and positive")
        options_json = json.dumps(options or [], ensure_ascii=False, allow_nan=False)
        op_digest = hashlib.sha256(operation.encode("utf-8")).hexdigest()

        with self._lock:
            perm_id = f"perm_{secrets.token_hex(8)}"
            with closing(sqlite3.connect(self.db_path, timeout=10)) as db, db:
                db.execute("BEGIN IMMEDIATE")
                created_at = time.time()
                expires_at = created_at + timeout_s
                if task_id:
                    task = self._load_permission_task(db, task_id)
                    if task is None:
                        task = self._book._new_queued_record(task_id, owner_key)
                    if task["owner_key"] != owner_key:
                        raise PermissionError(f"caller {owner_key} does not own task {task_id}")
                    if not self._task_accepts_permission(task):
                        raise RuntimeError("Task cannot accept a permission request")
                    task["status"] = {
                        "state": "input-required",
                        "message": f"permission_required:{operation}",
                    }
                    task["updated_at"] = created_at
                    db.execute(
                        "INSERT INTO tasks(id, record) VALUES (?, ?) "
                        "ON CONFLICT(id) DO UPDATE SET record=excluded.record",
                        (task_id, json.dumps(task, ensure_ascii=False, allow_nan=False)),
                    )
                db.execute(
                    """
                    INSERT INTO permissions (
                        permission_id, owner_key, session_id, turn_id, task_id, request_id,
                        operation, operation_digest, options_json, status, selected_option_id,
                        expires_at, created_at, resolved_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', NULL, ?, ?, NULL)
                    """,
                    (
                        perm_id,
                        owner_key,
                        session_id,
                        turn_id,
                        task_id,
                        str(request_id),
                        operation,
                        op_digest,
                        options_json,
                        expires_at,
                        created_at,
                    ),
                )

            self.record_mesh_event(
                task_id=task_id,
                session_id=session_id,
                turn_id=turn_id,
                kind="permission_requested",
                producer="task_service",
                provenance=EventProvenance.CLIENT_EXECUTED,
                payload={
                    "permission_id": perm_id,
                    "operation": operation,
                    "request_id": request_id,
                    "options": options or [],
                    "expires_at": expires_at,
                },
            )

            return {
                "permission_id": perm_id,
                "owner_key": owner_key,
                "session_id": session_id,
                "turn_id": turn_id,
                "task_id": task_id,
                "request_id": str(request_id),
                "operation": operation,
                "operation_digest": op_digest,
                "options": options or [],
                "status": "pending",
                "selected_option_id": None,
                "expires_at": expires_at,
                "created_at": created_at,
                "resolved_at": None,
            }

    @staticmethod
    def _permission_record(row: sqlite3.Row) -> dict[str, Any]:
        permission = dict(row)
        permission["options"] = json.loads(permission.pop("options_json") or "[]")
        return permission

    def get_permission(self, permission_id: str) -> dict[str, Any] | None:
        with closing(sqlite3.connect(self.db_path, timeout=10)) as db:
            db.row_factory = sqlite3.Row
            row = db.execute(
                "SELECT * FROM permissions WHERE permission_id = ?", (permission_id,)
            ).fetchone()
            return self._permission_record(row) if row is not None else None

    def list_pending_permissions(
        self, owner_key: str | None = None, task_id: str | None = None
    ) -> list[dict[str, Any]]:
        with closing(sqlite3.connect(self.db_path, timeout=10)) as db:
            db.row_factory = sqlite3.Row
            query = "SELECT * FROM permissions WHERE status = 'pending' AND expires_at > ?"
            params: list[Any] = [time.time()]
            if owner_key:
                query += " AND owner_key = ?"
                params.append(owner_key)
            if task_id:
                query += " AND task_id = ?"
                params.append(task_id)
            query += " ORDER BY created_at ASC"
            return [self._permission_record(row) for row in db.execute(query, params)]

    def resolve_permission(
        self,
        permission_id: str,
        decision: str,
        selected_option_id: str | None = None,
        caller: str = "",
    ) -> dict[str, Any]:
        chosen_opt = selected_option_id or decision
        with self._lock:
            if self.get_permission(permission_id) is None:
                raise KeyError(f"Permission {permission_id} not found")
            with closing(sqlite3.connect(self.db_path, timeout=10)) as db, db:
                db.execute("BEGIN IMMEDIATE")
                db.row_factory = sqlite3.Row
                row = db.execute(
                    "SELECT * FROM permissions WHERE permission_id = ?", (permission_id,)
                ).fetchone()
                if row is None:
                    raise KeyError(f"Permission {permission_id} not found")
                perm = self._permission_record(row)
                if caller and perm["owner_key"] != caller:
                    raise PermissionError(
                        f"Caller '{caller}' is not the owner of permission '{permission_id}'"
                    )
                if perm["status"] == "resolved":
                    if perm["selected_option_id"] == chosen_opt:
                        return perm
                    raise RuntimeError(
                        f"Permission already resolved with {perm['selected_option_id']}"
                    )
                if perm["status"] in {"expired", "cancelled"}:
                    raise PermissionError(f"Permission is {perm['status']}")
                if perm["status"] != "pending":
                    raise RuntimeError(f"Permission is {perm['status']}")

                now = time.time()
                expired = perm["expires_at"] <= now
                if expired:
                    db.execute(
                        "UPDATE permissions SET status='expired', resolved_at=? "
                        "WHERE permission_id=? AND status='pending'",
                        (now, permission_id),
                    )
                else:
                    task = self._load_permission_task(db, perm["task_id"])
                    if task is not None and not self._task_accepts_permission(task):
                        raise RuntimeError("Task cannot accept a permission resolution")
                    db.execute(
                        "UPDATE permissions SET status='resolved', selected_option_id=?, resolved_at=? "
                        "WHERE permission_id=? AND status='pending'",
                        (chosen_opt, now, permission_id),
                    )
                self._resume_after_permissions(db, perm["task_id"], now)

            if expired:
                self._record_permission_transition(permission_id, perm["task_id"], "expired", now)
                raise PermissionError("Permission expired")

            self.record_mesh_event(
                task_id=perm["task_id"],
                session_id=perm["session_id"],
                turn_id=perm["turn_id"],
                kind="permission_resolved",
                producer="task_service",
                provenance=EventProvenance.CLIENT_EXECUTED,
                payload={
                    "permission_id": permission_id,
                    "decision": decision,
                    "selected_option_id": chosen_opt,
                    "resolved_at": now,
                },
            )
            perm.update(status="resolved", selected_option_id=chosen_opt, resolved_at=now)
            return perm

    def _record_permission_transition(
        self, permission_id: str, task_id: str | None, status: str, now: float
    ) -> None:
        self.record_mesh_event(
            task_id=task_id,
            kind=f"permission_{status}",
            producer="task_service",
            provenance=EventProvenance.CLIENT_EXECUTED,
            payload={"permission_id": permission_id, f"{status}_at": now},
        )

    def _close_pending_permissions(self, status: str, task_id: str | None = None) -> int:
        with self._lock:
            with closing(sqlite3.connect(self.db_path, timeout=10)) as db, db:
                db.execute("BEGIN IMMEDIATE")
                now = time.time()
                if status == "expired":
                    predicate = "status='pending' AND expires_at <= ?"
                    params = (now,)
                else:
                    predicate = "status='pending' AND task_id = ?"
                    params = (task_id,)
                rows = db.execute(
                    f"SELECT permission_id, task_id FROM permissions WHERE {predicate}", params
                ).fetchall()
                changed = db.execute(
                    f"UPDATE permissions SET status=?, resolved_at=? WHERE {predicate}",
                    (status, now, *params),
                ).rowcount
                if changed != len(rows):
                    raise RuntimeError("Permission transition count mismatch")
                for affected_task in dict.fromkeys(row[1] for row in rows):
                    self._resume_after_permissions(db, affected_task, now)

            for permission_id, affected_task in rows:
                self._record_permission_transition(permission_id, affected_task, status, now)
            return len(rows)

    def check_expired_permissions(self) -> int:
        return self._close_pending_permissions("expired")

    def cancel_permissions_for_task(self, task_id: str) -> int:
        return self._close_pending_permissions("cancelled", task_id)
