"""Delivery drivers, request validation and worker execution."""

from __future__ import annotations

from contextlib import closing
import inspect
import math
from pathlib import Path
import re
import shutil
import threading
import time
from typing import Any, Callable

from ..bus_clocks import MAX_EXECUTION_BUDGET_S, validate_budget
from ..events import redact_secrets
from ..qwen_shell_transport import MAX_COMMAND_LENGTH, estimate_wrapped_length
from ..session_modes import (
    DeliveryDriver,
    NativeAcpDeliveryDriver,
    READONLY_SESSION_TEMPLATES,
    VALID_BUSY_POLICIES,
    VALID_SESSION_OPERATIONS,
    get_profile_session_capabilities,
    validate_session_id,
)
from .models import (
    VALID_SURFACES,
    _NATIVE_ACP_PROFILE_IDS,
    READONLY_LEAF_TEMPLATES,
    WRITE_LEAF_TEMPLATES,
    _AGY_AUTO_STREAM_INPUT_CHARS,
    _FORBIDDEN_WRITE_TOKENS,
    HandoffError,
    HandoffWorkspaceError,
    HandoffNotFoundError,
    HandoffValidationError,
    HandoffRequest,
    _unwrap_win32_cmd_wrapper,
    _build_agy_stream_input,
    _resolve_agy_options,
    _resolve_grok_options,
    _parse_delegate_inline_budget,
    _apply_delegate_compaction,
    _readonly_exec_tokens,
    _row_get,
)
from .parsers import (
    _extract_session_id_from_parsed,
    _parse_agent_response,
)


class HandoffRunnerMixin:
    def _allowed_workspace_roots(self) -> tuple[Path, ...]:
        from ..allowed_roots import resolve_extra_allowed_roots

        return (self.workspace, *resolve_extra_allowed_roots(self.workspace, state_dir=self.state_dir))

    def _allowed_write_roots(self) -> tuple[Path, ...]:
        from ..allowed_roots import resolve_extra_allowed_roots

        return (self.workspace, *resolve_extra_allowed_roots(self.workspace, explicit_env_only=True))

    def _default_acp_guard(self) -> Any:
        from ..acp_contract_guard import AcpContractGuard, resolve_acp_native_allowlist

        allowlist = resolve_acp_native_allowlist()
        with self._lock:
            guard = self._auto_acp_guards.get(allowlist)
            if guard is None:
                guard = AcpContractGuard(
                    state_dir=self.state_dir,
                    repo_root=Path(__file__).resolve().parents[2],
                    native_allowlist=allowlist,
                    single_agent_pilot=False,
                )
                self._auto_acp_guards[allowlist] = guard
            return guard

    def _resolve_delivery_driver(self, agent: str) -> DeliveryDriver | None:
        key = (agent or "").lower().strip()
        with self._lock:
            drv = self._delivery_drivers.get(key)
            if drv is not None:
                return drv
            if key in _NATIVE_ACP_PROFILE_IDS:
                guard = self._default_acp_guard()
                allowlist_key = tuple(sorted(guard.native_allowlist))
                cache_key = (key, allowlist_key)
                cached = self._auto_acp_drivers.get(cache_key)
                if cached is None:
                    cached = NativeAcpDeliveryDriver(
                        state_dir=self.state_dir,
                        agent_id=key,
                        acp_guard=guard,
                    )
                    self._auto_acp_drivers[cache_key] = cached
                elif getattr(cached, "_acp_guard", None) is not guard:
                    cached._acp_guard = guard
                return cached
        return None

    def register_delivery_driver(self, agent: str, driver: DeliveryDriver) -> None:
        key = (agent or "").lower().strip()
        if not key:
            raise HandoffValidationError("agent must be a non-empty string")
        with self._lock:
            self._delivery_drivers[key] = driver

    def get_profile_capabilities(self, agent: str | None = None) -> dict[str, Any]:
        with self._lock:
            drivers = dict(self._delivery_drivers)
        if agent is not None:
            key = agent.lower().strip()
            drv = drivers.get(key)
            return get_profile_session_capabilities(
                key,
                has_delivery_driver=drv is not None,
                provider_dedup_guaranteed=bool(getattr(drv, "supports_dedup", False)),
            )
        from ..session_modes import PROFILE_SESSION_CAPABILITIES

        names = sorted(set(PROFILE_SESSION_CAPABILITIES.keys()) | set(drivers.keys()))
        out: dict[str, Any] = {}
        for name in names:
            drv = drivers.get(name)
            out[name] = get_profile_session_capabilities(
                name,
                has_delivery_driver=drv is not None,
                provider_dedup_guaranteed=bool(getattr(drv, "supports_dedup", False)),
            )
        return out

    def _resolve_queue_ttl(self, req: HandoffRequest, budget_s: float) -> float | None:
        on_busy = (req.on_busy or "reject").lower().strip()
        if req.queue_ttl_s is not None:
            if (
                isinstance(req.queue_ttl_s, bool)
                or not isinstance(req.queue_ttl_s, (int, float))
                or not math.isfinite(req.queue_ttl_s)
                or float(req.queue_ttl_s) <= 0
            ):
                raise HandoffValidationError("queue_ttl_s must be a finite positive number")
            return min(float(req.queue_ttl_s), budget_s)
        if on_busy == "queue":
            return min(30.0, budget_s)
        return None

    def _validate_request(self, req: HandoffRequest) -> tuple[Path, float]:
        if not req.idempotency_key or not req.idempotency_key.strip() or len(req.idempotency_key) > 256:
            raise HandoffValidationError("idempotency_key must be a non-empty string <= 256 chars")
        if not req.workspace_id or not req.workspace_id.strip():
            raise HandoffValidationError("workspace_id is required")
        if req.source_surface not in VALID_SURFACES:
            raise HandoffValidationError(f"unsupported source_surface: {req.source_surface!r}")
        if not req.prompt or not req.prompt.strip():
            raise HandoffValidationError("prompt must be non-empty")

        operation = (req.operation or "start").lower().strip()
        if operation not in VALID_SESSION_OPERATIONS:
            raise HandoffValidationError(f"unsupported session operation: {req.operation!r}")
        on_busy = (req.on_busy or "reject").lower().strip()
        if on_busy not in VALID_BUSY_POLICIES:
            raise HandoffValidationError(f"unsupported on_busy policy: {req.on_busy!r}")

        agent = (req.agent or "").lower().strip()
        if agent == "qwen_shell":
            raise HandoffValidationError("qwen_shell transport profile does not support model sessions")
        has_driver = (agent in self._delivery_drivers) or (agent in _NATIVE_ACP_PROFILE_IDS)
        if (
            agent not in READONLY_LEAF_TEMPLATES
            and agent not in _NATIVE_ACP_PROFILE_IDS
            and not (operation == "deliver_existing" and has_driver)
            and not (self.allow_custom_argv and req.exec_argv)
        ):
            raise HandoffValidationError(f"unsupported agent profile: {req.agent!r}")

        if agent in _NATIVE_ACP_PROFILE_IDS and not req.read_only:
            raise HandoffValidationError(
                f"native ACP profile {agent!r} is strictly read-only; read_only=False is forbidden"
            )
        if not req.read_only and req.exec_argv is None and agent not in WRITE_LEAF_TEMPLATES:
            raise HandoffValidationError(f"no write launch template configured for {agent!r}")
        if agent == "agy" and req.exec_argv is None:
            _resolve_agy_options(agent, req.metadata, read_only=req.read_only)
        if agent == "grok" and req.exec_argv is None:
            _resolve_grok_options(agent, req.metadata, read_only=req.read_only)
        _parse_delegate_inline_budget(req.metadata)

        caps = self.get_profile_capabilities(agent)
        if operation == "deliver_existing":
            if not has_driver:
                raise HandoffValidationError(
                    f"operation 'deliver_existing' is unsupported for {agent!r}: no delivery driver registered"
                )
        else:
            if not caps.get(operation):
                raise HandoffValidationError(
                    f"operation {operation!r} is not supported for agent profile {agent!r}"
                )
            if (
                req.exec_argv is None
                and operation in {"resume", "fork"}
                and (agent, operation) not in READONLY_SESSION_TEMPLATES
                and not (agent in _NATIVE_ACP_PROFILE_IDS and caps.get(operation))
            ):
                raise HandoffValidationError(
                    f"no read-only session template configured for ({agent!r}, {operation!r})"
                )

        if req.exec_argv is not None:
            if not self.allow_custom_argv:
                raise HandoffValidationError("arbitrary exec_argv is disabled on this HandoffAdapter")
            if not req.exec_argv or any(not isinstance(x, str) or "\0" in x for x in req.exec_argv):
                raise HandoffValidationError("exec_argv must be a non-empty tuple of clean strings")
        if req.read_only:
            # User prompt text is never a write-token source. Only exec_argv is checked.
            tokens = _readonly_exec_tokens(req.exec_argv)
            if tokens & _FORBIDDEN_WRITE_TOKENS:
                raise HandoffValidationError("forbidden write flag in read_only handoff")
            if any("shell=true" in token for token in tokens):
                raise HandoffValidationError("shell=True forbidden in read_only handoff")
            if req.exec_argv is not None and tuple(req.exec_argv) not in self._trusted_readonly_argv:
                raise HandoffValidationError("custom exec_argv is not trusted for read_only handoff")

        allowed_roots = self._allowed_workspace_roots() if req.read_only else self._allowed_write_roots()
        if req.read_only or (self.allow_custom_argv and req.exec_argv is not None):
            cwd = Path(req.cwd).resolve() if req.cwd is not None else self.workspace
            if not cwd.is_dir() or not any(cwd.is_relative_to(root) for root in allowed_roots):
                raise HandoffValidationError(f"cwd must exist inside workspace {self.workspace}")
        else:
            if req.cwd is None:
                raise HandoffValidationError("write handoff cwd must be inside .worktrees/T_<id>")
            valid_cwd = False
            try:
                cwd = Path(req.cwd).resolve()
                if cwd.is_dir():
                    for root in allowed_roots:
                        if not cwd.is_relative_to(root):
                            continue
                        rel = cwd.relative_to(root)
                        if ".worktrees" in rel.parts:
                            wt_idx = rel.parts.index(".worktrees")
                            if (
                                wt_idx + 1 < len(rel.parts)
                                and re.fullmatch(r"T_[A-Za-z0-9._-]+", rel.parts[wt_idx + 1]) is not None
                            ):
                                valid_cwd = True
                                break
            except (OSError, RuntimeError, ValueError, TypeError):
                valid_cwd = False
            if not valid_cwd:
                raise HandoffValidationError("write handoff cwd must be inside .worktrees/T_<id>")
        eff = validate_budget(
            req.deadline_s,
            default_s=120.0,
            policy_max_s=MAX_EXECUTION_BUDGET_S,
            source="handoff_adapter",
        )
        self._resolve_queue_ttl(req, eff.budget_s)

        if operation == "start":
            if req.target_session_id is not None and str(req.target_session_id).strip():
                raise HandoffValidationError("target_session_id must not be set for operation='start'")
        else:
            try:
                clean_sid = validate_session_id(req.target_session_id)
            except ValueError as exc:
                raise HandoffValidationError(str(exc)) from exc
            with closing(self._connect()) as db:
                rows = db.execute(
                    "SELECT * FROM mesh_sessions WHERE provider_session_id = ?",
                    (clean_sid,),
                ).fetchall()
            if rows:
                ws_rows = [r for r in rows if r["workspace_id"] == req.workspace_id]
                if not ws_rows:
                    raise HandoffWorkspaceError("session workspace access denied")
                agent_rows = [r for r in ws_rows if r["agent"] == agent]
                if not agent_rows:
                    raise HandoffValidationError(
                        f"session {clean_sid!r} belongs to agent {ws_rows[0]['agent']!r}, not {agent!r}"
                    )
                sess_row = agent_rows[0]
                if operation in {"resume", "deliver_existing"}:
                    expected_cwd = Path(sess_row["cwd"]).resolve()
                    if expected_cwd != cwd:
                        raise HandoffValidationError(
                            f"session cwd mismatch for {clean_sid!r}: expected {expected_cwd}, got {cwd}"
                        )
            elif operation in {"resume", "fork"}:
                raise HandoffNotFoundError(f"session not found: {clean_sid}")

        return cwd, eff.budget_s

    def _build_stdin_bytes(self, req: HandoffRequest) -> bytes | None:
        if req.exec_argv is not None:
            return None
        agent = req.agent.lower().strip()
        _, use_stream_input = _resolve_agy_options(agent, req.metadata, read_only=req.read_only)
        auto_stream = agent == "agy" and len(req.prompt) > _AGY_AUTO_STREAM_INPUT_CHARS
        if agent == "agy" and (use_stream_input or auto_stream):
            return _build_agy_stream_input(req.prompt)
        return None

    def _build_argv(self, req: HandoffRequest, run_dir: Path, *, budget_s: float = 120.0) -> list[str]:
        if req.exec_argv is not None:
            return list(req.exec_argv)
        agent = req.agent.lower().strip()
        operation = (req.operation or "start").lower().strip()
        if operation == "start":
            templates = READONLY_LEAF_TEMPLATES if req.read_only else WRITE_LEAF_TEMPLATES
            template = list(templates[agent])
            clean_sid = ""
        elif operation in {"resume", "fork"}:
            template = list(READONLY_SESSION_TEMPLATES[(agent, operation)])
            clean_sid = validate_session_id(req.target_session_id)
        else:
            raise HandoffValidationError(f"operation {operation!r} does not execute a template argv")
        settings_args, use_stream_input = _resolve_agy_options(agent, req.metadata, read_only=req.read_only)
        grok_effort, grok_turns, grok_tools, grok_out_fmt = _resolve_grok_options(
            agent, req.metadata, read_only=req.read_only
        )
        if agent == "agy":
            auto_stream = len(req.prompt) > _AGY_AUTO_STREAM_INPUT_CHARS
            if use_stream_input or auto_stream:
                template = [part for part in template if part not in {"{prompt}", "-p"}]
                if "--output-format" in template:
                    out_idx = template.index("--output-format") + 1
                    if out_idx < len(template):
                        template[out_idx] = "stream-json"
                else:
                    template += ["--output-format", "stream-json"]
                if "--input-format" not in template:
                    template += ["--input-format", "stream-json"]
        if agent == "grok":
            if grok_effort is not None and "--reasoning-effort" in template:
                idx = template.index("--reasoning-effort") + 1
                if idx < len(template):
                    template[idx] = grok_effort
            if grok_turns is not None and "--max-turns" in template:
                idx = template.index("--max-turns") + 1
                if idx < len(template):
                    template[idx] = str(grok_turns)
            if grok_tools is not None:
                if "--tools" in template:
                    template[template.index("--tools") + 1] = grok_tools
                else:
                    template += ["--tools", grok_tools]
            if grok_out_fmt is not None and "--output-format" in template:
                idx = template.index("--output-format") + 1
                if idx < len(template):
                    template[idx] = grok_out_fmt
        resolved = shutil.which(template[0]) or shutil.which(f"{template[0]}.cmd")
        head_argv = _unwrap_win32_cmd_wrapper(resolved) if resolved else [template[0]]
        template = head_argv + template[1:]
        prompt_file: Path | None = None
        if any("{payload_file}" in part for part in template):
            run_dir.mkdir(parents=True, exist_ok=True)
            prompt_file = run_dir / "handoff_prompt.txt"
            prompt_file.write_text(req.prompt, encoding="utf-8")
        print_timeout_str = f"{max(30, int(budget_s) - 15)}s"
        argv: list[str] = []
        for part in template:
            val = part
            if prompt_file is not None:
                val = val.replace("{payload_file}", str(prompt_file))
            if clean_sid:
                val = val.replace("{session_id}", clean_sid)
            val = val.replace("{print_timeout}", print_timeout_str)
            val = val.replace("{prompt}", req.prompt)
            argv.append(val)
        if agent == "agy" and settings_args:
            if "-p" in argv:
                idx_p = argv.index("-p")
                argv = argv[:idx_p] + settings_args + argv[idx_p:]
            else:
                argv = argv + settings_args
        if estimate_wrapped_length(argv) > MAX_COMMAND_LENGTH:
            raise HandoffValidationError(
                f"command length exceeds MAX_COMMAND_LENGTH={MAX_COMMAND_LENGTH} for agent {agent!r}"
            )
        if agent == "grok" and argv.count("--tools") > 1:
            raise HandoffValidationError(
                "duplicate --tools flag is forbidden for grok 1.0.100+ (merges tool lists)"
            )
        return argv

    def _start_worker_for_binding(
        self,
        *,
        ingress_handoff_id: str,
        mesh_task_id: str,
        req: HandoffRequest,
        cwd: Path,
        budget_s: float,
        queue_ttl_s: float | None,
        queue_expires_at: float | None,
        attempt: dict[str, Any],
        on_complete: Callable[[dict[str, Any]], None] | None,
        session_key: tuple[str, str, str] | None,
        needs_wait: bool,
    ) -> Any:
        cancel_event = threading.Event()
        self._cancel_events[ingress_handoff_id] = cancel_event
        try:
            worker = self._executor.submit(
                self._run_worker,
                ingress_handoff_id,
                mesh_task_id,
                req,
                cwd,
                budget_s,
                queue_ttl_s,
                queue_expires_at,
                attempt,
                cancel_event,
                on_complete,
                session_key,
                needs_wait,
            )
        except Exception:
            self._cancel_events.pop(ingress_handoff_id, None)
            if session_key is not None and self._session_active.get(session_key) == ingress_handoff_id:
                self._session_active.pop(session_key, None)
                self._session_cond.notify_all()
            raise
        self._inflight[ingress_handoff_id] = worker
        return worker

    def _run_worker(
        self,
        ingress_handoff_id: str,
        mesh_task_id: str,
        req: HandoffRequest,
        cwd: Path,
        budget_s: float,
        queue_ttl_s: float | None,
        queue_expires_at: float | None,
        attempt: dict[str, Any],
        cancel_event: threading.Event,
        on_complete: Callable[[dict[str, Any]], None] | None,
        session_key: tuple[str, str, str] | None,
        needs_wait: bool,
    ) -> None:
        try:
            self._run_worker_impl(
                ingress_handoff_id,
                mesh_task_id,
                req,
                cwd,
                budget_s,
                queue_ttl_s,
                queue_expires_at,
                attempt,
                cancel_event,
                on_complete,
                session_key,
                needs_wait,
            )
        finally:
            with self._lock:
                if session_key is not None and self._session_active.get(session_key) == ingress_handoff_id:
                    self._session_active.pop(session_key, None)
                    self._session_cond.notify_all()
                self._inflight.pop(ingress_handoff_id, None)
                self._cancel_events.pop(ingress_handoff_id, None)
                self._cond.notify_all()

    def _wait_for_session_slot(
        self,
        *,
        session_key: tuple[str, str, str] | None,
        ingress_handoff_id: str,
        operation: str,
        agent: str,
        target_session_id: str | None,
        cwd: Path,
        workspace_id: str,
        queue_expires_at: float | None,
        cancel_event: threading.Event,
    ) -> tuple[str, str | None]:
        while True:
            if cancel_event.is_set():
                return "canceled", "task canceled while waiting in queue"
            if queue_expires_at is not None and time.time() >= queue_expires_at:
                return "expired", "queue_ttl_s expired before session became available"

            external_busy = False
            if operation == "deliver_existing" and target_session_id:
                with self._lock:
                    locally_held = session_key is not None and session_key in self._session_active
                if not locally_held:
                    driver = self._resolve_delivery_driver(agent)
                    if driver is None:
                        return "failed", f"no delivery driver for {agent}"
                    remaining = queue_expires_at - time.time() if queue_expires_at is not None else 10.0
                    probe = driver.probe_session(
                        target_session_id,
                        cwd=cwd,
                        workspace_id=workspace_id,
                        timeout_s=min(10.0, max(0.1, remaining)),
                    )
                    if not probe.available:
                        return "failed", probe.reason or f"target session unavailable: {target_session_id}"
                    external_busy = bool(probe.busy)

            with self._lock:
                if cancel_event.is_set():
                    return "canceled", "task canceled while waiting in queue"
                if queue_expires_at is not None and time.time() >= queue_expires_at:
                    return "expired", "queue_ttl_s expired before session became available"
                locally_held = session_key is not None and session_key in self._session_active
                if not locally_held and not external_busy:
                    if session_key is not None:
                        self._session_active[session_key] = ingress_handoff_id
                    return "acquired", None
                rem = (queue_expires_at - time.time()) if queue_expires_at is not None else 0.1
                self._session_cond.wait(timeout=max(0.01, min(rem, 0.05)))

    def _run_worker_impl(
        self,
        ingress_handoff_id: str,
        mesh_task_id: str,
        req: HandoffRequest,
        cwd: Path,
        budget_s: float,
        queue_ttl_s: float | None,
        queue_expires_at: float | None,
        attempt: dict[str, Any],
        cancel_event: threading.Event,
        on_complete: Callable[[dict[str, Any]], None] | None,
        session_key: tuple[str, str, str] | None,
        needs_wait: bool,
    ) -> None:
        del queue_ttl_s
        operation = (req.operation or "start").lower().strip()
        agent = req.agent.lower().strip()
        on_busy = (req.on_busy or "reject").lower().strip()
        launch_profile = req.launch_profile or agent

        try:
            if needs_wait:
                slot_outcome, slot_reason = self._wait_for_session_slot(
                    session_key=session_key,
                    ingress_handoff_id=ingress_handoff_id,
                    operation=operation,
                    agent=agent,
                    target_session_id=req.target_session_id,
                    cwd=cwd,
                    workspace_id=req.workspace_id,
                    queue_expires_at=queue_expires_at,
                    cancel_event=cancel_event,
                )
                if slot_outcome != "acquired":
                    self._finish_binding_and_task(
                        ingress_handoff_id=ingress_handoff_id,
                        mesh_task_id=mesh_task_id,
                        final_status=slot_outcome,
                        delivery_state=slot_outcome,
                        final_error=slot_reason,
                        cleanup_verified=True,
                    )
                    self._notify_complete(ingress_handoff_id, req.workspace_id, on_complete)
                    return

            if operation == "deliver_existing":
                self._run_driver_delivery(
                    ingress_handoff_id=ingress_handoff_id,
                    mesh_task_id=mesh_task_id,
                    req=req,
                    cwd=cwd,
                    budget_s=budget_s,
                    queue_expires_at=queue_expires_at,
                    on_busy=on_busy,
                    launch_profile=launch_profile,
                    cancel_event=cancel_event,
                    session_key=session_key,
                )
            elif agent in _NATIVE_ACP_PROFILE_IDS and req.exec_argv is None:
                self._run_acp_operation(
                    ingress_handoff_id=ingress_handoff_id,
                    mesh_task_id=mesh_task_id,
                    req=req,
                    cwd=cwd,
                    budget_s=budget_s,
                    launch_profile=launch_profile,
                    cancel_event=cancel_event,
                )
            else:
                self._run_cli_operation(
                    ingress_handoff_id=ingress_handoff_id,
                    mesh_task_id=mesh_task_id,
                    req=req,
                    cwd=cwd,
                    budget_s=budget_s,
                    attempt=attempt,
                    launch_profile=launch_profile,
                    cancel_event=cancel_event,
                )
        except Exception as exc:
            self._finish_binding_and_task(
                ingress_handoff_id=ingress_handoff_id,
                mesh_task_id=mesh_task_id,
                final_status="failed",
                delivery_state="failed",
                final_error=f"{type(exc).__name__}: {exc}",
            )

        self._notify_complete(ingress_handoff_id, req.workspace_id, on_complete)

    def _notify_complete(
        self,
        ingress_handoff_id: str,
        workspace_id: str,
        on_complete: Callable[[dict[str, Any]], None] | None,
    ) -> None:
        if on_complete is not None:
            try:
                row = self._load_binding(ingress_handoff_id, workspace_id=workspace_id)
                on_complete(self._row_to_receipt(row, deduplicated=False))
            except Exception:
                pass

    def _run_cli_operation(
        self,
        *,
        ingress_handoff_id: str,
        mesh_task_id: str,
        req: HandoffRequest,
        cwd: Path,
        budget_s: float,
        attempt: dict[str, Any],
        launch_profile: str,
        cancel_event: threading.Event,
    ) -> None:
        operation = (req.operation or "start").lower().strip()
        agent = req.agent.lower().strip()
        final_status = "failed"
        delivery_state = "failed"
        final_result: dict[str, Any] | None = None
        final_error: str | None = None
        agent_session_id: str | None = None
        parent_session_id: str | None = None
        delivered_at: float | None = None
        delivery_confirmed: int = 0
        completed_at: float | None = None
        cli_exit: int | None = None
        cleanup_verified = False
        envelope_valid = False
        process_started = False

        try:
            run_dir = Path(attempt["run_dir"])
            argv = self._build_argv(req, run_dir, budget_s=budget_s)
            stdin_bytes = self._build_stdin_bytes(req)
            if not self.task_service._book.claim_execution(mesh_task_id):
                raise HandoffError("task canceled before start")

            def _on_started(pid: int, create_time: int) -> None:
                nonlocal process_started
                process_started = True
                rec = self.task_service.note_execution_started(
                    mesh_task_id, attempt, int(pid), int(create_time)
                )
                if rec.get("cancel_requested") or cancel_event.is_set():
                    cancel_event.set()
                    self.task_service.cancel_task(mesh_task_id)

            self._mark_binding_sending(ingress_handoff_id)

            exec_kwargs: dict[str, Any] = {
                "cwd": cwd,
                "deadline_s": budget_s,
                "cancel_event": cancel_event,
                "on_started": _on_started,
                "drop_env": [
                    "ROUTER_V6_GATEWAY_TOKEN",
                    "ROUTER_V6_DELEGATION_DEPTH",
                    "ROUTER_BUS_HOP",
                    "MESH_TOKEN_FILE",
                    "ROUTER_V6_GATEWAY_TOKEN_FILE",
                    "ROUTER_V6_SHARED_MCP_TOKEN",
                ],
                "extra_env": {"ROUTER_V6_DELEGATION_DEPTH": "1", "MESH_LEAF": "1"},
                "attempt": attempt,
            }
            exec_params = inspect.signature(self.execution_manager.execute).parameters
            if stdin_bytes is not None and "stdin_bytes" in exec_params:
                exec_kwargs["stdin_bytes"] = stdin_bytes
            if agent and "profile_id" in exec_params:
                exec_kwargs["profile_id"] = agent
            res = self.execution_manager.execute(argv, **exec_kwargs)
            cli_exit = res.exit_code
            ex = dict(res.execution or {})
            cleanup_verified = ex.get("cleanup_state") == "verified" and ex.get("complete_tree") is True
            task_snapshot = self.task_service.get_task(mesh_task_id) or {}

            if (
                cancel_event.is_set()
                or task_snapshot.get("cancel_requested")
                or ex.get("outcome") == "canceled"
            ):
                final_status = "canceled"
                delivery_state = "canceled"
                final_error = ex.get("reason") or "task canceled"
            elif ex.get("outcome") == "timed_out" or cli_exit == 124:
                final_status = "timed_out"
                delivery_state = "timed_out"
                final_error = ex.get("reason") or "execution deadline exceeded"
            elif cli_exit != 0:
                final_status = "failed"
                delivery_state = "failed"
                stderr_snip = res.stderr_bytes.decode("utf-8", errors="replace").strip()[:500]
                final_error = ex.get("reason") or stderr_snip or f"executor exited with code {cli_exit}"
            else:
                use_agy_stream = (
                    agent == "agy"
                    and req.exec_argv is None
                    and "--output-format" in argv
                    and argv[argv.index("--output-format") + 1] == "stream-json"
                )
                effective_expect_json = bool(req.expect_json) or use_agy_stream
                ok_json, parsed_obj, parse_err = _parse_agent_response(
                    res.stdout_bytes,
                    expect_json=effective_expect_json,
                    require_agy_terminal=use_agy_stream,
                )
                if not ok_json:
                    final_status = "failed"
                    delivery_state = "failed"
                    final_error = parse_err or "invalid executor output"
                else:
                    observed_sid = _extract_session_id_from_parsed(parsed_obj)
                    if operation == "resume":
                        if not observed_sid:
                            final_status = "failed"
                            delivery_state = "failed"
                            final_error = "resume did not return provider session id"
                        elif observed_sid != req.target_session_id:
                            final_status = "failed"
                            delivery_state = "failed"
                            final_error = f"session resume ID mismatch: expected {req.target_session_id!r}, got {observed_sid!r}"
                        else:
                            agent_session_id = observed_sid
                            self.register_session(
                                workspace_id=req.workspace_id,
                                agent=agent,
                                provider_session_id=observed_sid,
                                cwd=cwd,
                                launch_profile=launch_profile,
                                task_id=mesh_task_id,
                            )
                    elif operation == "fork":
                        if not observed_sid:
                            final_status = "failed"
                            delivery_state = "failed"
                            final_error = "fork did not return a new provider session id"
                        elif observed_sid == req.target_session_id:
                            final_status = "failed"
                            delivery_state = "failed"
                            final_error = f"fork returned parent session id unchanged: {observed_sid!r}"
                        else:
                            agent_session_id = observed_sid
                            parent_session_id = req.target_session_id
                            self.register_session(
                                workspace_id=req.workspace_id,
                                agent=agent,
                                provider_session_id=observed_sid,
                                cwd=cwd,
                                launch_profile=launch_profile,
                                parent_session_id=parent_session_id,
                                task_id=mesh_task_id,
                            )
                    else:
                        agent_session_id = observed_sid
                        if observed_sid:
                            self.register_session(
                                workspace_id=req.workspace_id,
                                agent=agent,
                                provider_session_id=observed_sid,
                                cwd=cwd,
                                launch_profile=launch_profile,
                                task_id=mesh_task_id,
                            )

                    if final_error is None:
                        now_done = time.time()
                        final_status = "completed"
                        delivery_state = "completed"
                        compacted = _apply_delegate_compaction(parsed_obj, req.metadata)
                        final_result = redact_secrets(compacted)
                        envelope_valid = True
                        delivery_confirmed = 1
                        delivered_at = now_done
                        completed_at = now_done
        except Exception as exc:
            if process_started:
                row = self._load_binding(ingress_handoff_id, workspace_id=req.workspace_id)
                self._reconcile_single_row(row, auto_retry_dedup=False)
                return
            final_status = "failed"
            delivery_state = "failed"
            final_error = f"{type(exc).__name__}: {exc}"
            envelope_valid = False

        self._finish_binding_and_task(
            ingress_handoff_id=ingress_handoff_id,
            mesh_task_id=mesh_task_id,
            final_status=final_status,
            delivery_state=delivery_state,
            final_result=final_result,
            final_error=final_error,
            agent_session_id=agent_session_id,
            parent_session_id=parent_session_id,
            delivery_confirmed=delivery_confirmed,
            delivered_at=delivered_at,
            completed_at=completed_at,
            cli_exit=cli_exit,
            envelope_valid=envelope_valid,
            cleanup_verified=cleanup_verified,
        )

    def _run_acp_operation(
        self,
        *,
        ingress_handoff_id: str,
        mesh_task_id: str,
        req: HandoffRequest,
        cwd: Path,
        budget_s: float,
        launch_profile: str,
        cancel_event: threading.Event,
    ) -> None:
        operation = (req.operation or "start").lower().strip()
        agent = req.agent.lower().strip()
        drv = self._resolve_delivery_driver(agent)
        if (
            drv is None
            or not callable(getattr(drv, "start_session", None))
            or not callable(getattr(drv, "resume_session", None))
        ):
            drv = NativeAcpDeliveryDriver(
                state_dir=self.state_dir,
                agent_id=agent,
                acp_guard=self._default_acp_guard(),
            )

        if not self.task_service._book.claim_execution(mesh_task_id):
            raise HandoffError("task canceled before start")

        self._mark_binding_sending(ingress_handoff_id)
        on_delivered = self._mark_delivered_cb(ingress_handoff_id)
        if operation == "start":
            send_res = drv.start_session(  # type: ignore[attr-defined]
                prompt=req.prompt,
                idempotency_key=req.idempotency_key,
                cwd=cwd,
                workspace_id=req.workspace_id,
                deadline_s=budget_s,
                cancel_event=cancel_event,
                on_delivered=on_delivered,
            )
        else:
            target_sid = validate_session_id(req.target_session_id)
            send_res = drv.resume_session(  # type: ignore[attr-defined]
                target_sid,
                prompt=req.prompt,
                idempotency_key=req.idempotency_key,
                cwd=cwd,
                workspace_id=req.workspace_id,
                deadline_s=budget_s,
                cancel_event=cancel_event,
                on_delivered=on_delivered,
            )

        cleanup_ok = bool(send_res.stop_confirmed)
        observed_sid = send_res.provider_session_id
        if cancel_event.is_set() or send_res.canceled:
            self._finish_binding_and_task(
                ingress_handoff_id=ingress_handoff_id,
                mesh_task_id=mesh_task_id,
                final_status="canceled",
                delivery_state="canceled",
                final_error=send_res.error_cause or "task canceled",
                agent_session_id=observed_sid,
                delivery_confirmed=1 if send_res.delivered else 0,
                delivery_message_id=send_res.message_id,
                cleanup_verified=cleanup_ok,
            )
            return
        if send_res.timed_out:
            self._finish_binding_and_task(
                ingress_handoff_id=ingress_handoff_id,
                mesh_task_id=mesh_task_id,
                final_status="timed_out",
                delivery_state="timed_out",
                final_error=send_res.error_cause or "ACP execution deadline exceeded",
                agent_session_id=observed_sid,
                delivery_confirmed=1 if send_res.delivered else 0,
                delivery_message_id=send_res.message_id,
                cleanup_verified=cleanup_ok,
            )
            return
        if not send_res.completed:
            self._finish_binding_and_task(
                ingress_handoff_id=ingress_handoff_id,
                mesh_task_id=mesh_task_id,
                final_status="failed",
                delivery_state="failed",
                final_error=send_res.error_cause or f"ACP operation {operation!r} did not complete",
                agent_session_id=observed_sid,
                delivery_confirmed=1 if send_res.delivered else 0,
                delivery_message_id=send_res.message_id,
                cleanup_verified=cleanup_ok,
            )
            return
        if operation == "resume" and observed_sid != req.target_session_id:
            self._finish_binding_and_task(
                ingress_handoff_id=ingress_handoff_id,
                mesh_task_id=mesh_task_id,
                final_status="failed",
                delivery_state="failed",
                final_error=f"session resume ID mismatch: expected {req.target_session_id!r}, got {observed_sid!r}",
                agent_session_id=observed_sid,
                delivery_confirmed=1,
                delivery_message_id=send_res.message_id,
                cleanup_verified=cleanup_ok,
            )
            return
        if observed_sid:
            self.register_session(
                workspace_id=req.workspace_id,
                agent=agent,
                provider_session_id=observed_sid,
                cwd=cwd,
                launch_profile=launch_profile,
                task_id=mesh_task_id,
            )
        now_done = time.time()
        payload = _apply_delegate_compaction(
            send_res.result or {"provider_session_id": observed_sid}, req.metadata
        )
        self._finish_binding_and_task(
            ingress_handoff_id=ingress_handoff_id,
            mesh_task_id=mesh_task_id,
            final_status="completed",
            delivery_state="completed",
            final_result=redact_secrets(payload),
            agent_session_id=observed_sid,
            delivery_confirmed=1,
            delivered_at=now_done,
            delivery_message_id=send_res.message_id,
            completed_at=now_done,
            envelope_valid=True,
            cleanup_verified=cleanup_ok,
        )

    def _run_driver_delivery(
        self,
        *,
        ingress_handoff_id: str,
        mesh_task_id: str,
        req: HandoffRequest,
        cwd: Path,
        budget_s: float,
        queue_expires_at: float | None,
        on_busy: str,
        launch_profile: str,
        cancel_event: threading.Event,
        session_key: tuple[str, str, str] | None,
    ) -> None:
        agent = req.agent.lower().strip()
        driver = self._resolve_delivery_driver(agent)
        assert driver is not None
        target_sid = validate_session_id(req.target_session_id)
        on_delivered = self._mark_delivered_cb(ingress_handoff_id)

        while True:
            self._mark_binding_sending(ingress_handoff_id)
            try:
                send_res = driver.deliver(
                    target_sid,
                    prompt=req.prompt,
                    idempotency_key=req.idempotency_key,
                    cwd=cwd,
                    workspace_id=req.workspace_id,
                    deadline_s=budget_s,
                    cancel_event=cancel_event,
                    on_delivered=on_delivered,
                )
            except Exception as exc:
                with closing(self._connect()) as db:
                    db.execute("BEGIN IMMEDIATE")
                    db.execute(
                        "UPDATE handoff_bindings SET error_cause = ?, updated_at = ? WHERE ingress_handoff_id = ?",
                        (f"{type(exc).__name__}: {exc}", time.time(), ingress_handoff_id),
                    )
                    db.execute("COMMIT")
                row = self._load_binding(ingress_handoff_id, workspace_id=req.workspace_id)
                self._reconcile_single_row(row, auto_retry_dedup=False)
                return

            cleanup_ok = bool(send_res.stop_confirmed)
            current = self._load_binding(ingress_handoff_id, workspace_id=req.workspace_id)
            already_delivered = bool(
                send_res.delivered or int(_row_get(current, "delivery_confirmed", 0) or 0) == 1
            )

            if send_res.busy and not already_delivered:
                if (
                    on_busy == "queue"
                    and queue_expires_at is not None
                    and time.time() < queue_expires_at
                    and not cancel_event.is_set()
                ):
                    with self._lock:
                        if (
                            session_key is not None
                            and self._session_active.get(session_key) == ingress_handoff_id
                        ):
                            self._session_active.pop(session_key, None)
                            self._session_cond.notify_all()
                    self._mark_binding_waiting(ingress_handoff_id)
                    with self._lock:
                        rem = queue_expires_at - time.time()
                        if rem > 0 and not cancel_event.is_set():
                            self._session_cond.wait(timeout=min(rem, 0.05))
                    slot_outcome, slot_reason = self._wait_for_session_slot(
                        session_key=session_key,
                        ingress_handoff_id=ingress_handoff_id,
                        operation="deliver_existing",
                        agent=agent,
                        target_session_id=target_sid,
                        cwd=cwd,
                        workspace_id=req.workspace_id,
                        queue_expires_at=queue_expires_at,
                        cancel_event=cancel_event,
                    )
                    if slot_outcome != "acquired":
                        self._finish_binding_and_task(
                            ingress_handoff_id=ingress_handoff_id,
                            mesh_task_id=mesh_task_id,
                            final_status=slot_outcome,
                            delivery_state=slot_outcome,
                            final_error=slot_reason,
                            cleanup_verified=cleanup_ok,
                        )
                        return
                    continue

                self._finish_binding_and_task(
                    ingress_handoff_id=ingress_handoff_id,
                    mesh_task_id=mesh_task_id,
                    final_status="busy",
                    delivery_state="busy",
                    final_error=send_res.error_cause or "target session is busy",
                    cleanup_verified=cleanup_ok,
                )
                return

            if cancel_event.is_set() or send_res.canceled:
                now_c = time.time()
                self._finish_binding_and_task(
                    ingress_handoff_id=ingress_handoff_id,
                    mesh_task_id=mesh_task_id,
                    final_status="canceled",
                    delivery_state="canceled",
                    final_error="canceled_after_delivery"
                    if already_delivered
                    else (send_res.error_cause or "task canceled"),
                    delivery_confirmed=1 if already_delivered else 0,
                    delivered_at=(_row_get(current, "delivered_at") or now_c) if already_delivered else None,
                    delivery_message_id=send_res.message_id,
                    cleanup_verified=cleanup_ok,
                )
                return

            if send_res.delivered and send_res.completed:
                if send_res.provider_session_id and send_res.provider_session_id != target_sid:
                    self._finish_binding_and_task(
                        ingress_handoff_id=ingress_handoff_id,
                        mesh_task_id=mesh_task_id,
                        final_status="failed",
                        delivery_state="failed",
                        final_error=(
                            f"delivery target mismatch: expected {target_sid!r}, got {send_res.provider_session_id!r}"
                        ),
                        delivery_confirmed=1,
                        delivery_message_id=send_res.message_id,
                        cleanup_verified=cleanup_ok,
                    )
                    return

                now_done = time.time()
                self.register_session(
                    workspace_id=req.workspace_id,
                    agent=agent,
                    provider_session_id=target_sid,
                    cwd=cwd,
                    launch_profile=launch_profile,
                    task_id=mesh_task_id,
                )
                compacted_res = _apply_delegate_compaction(
                    send_res.result or {"provider_session_id": target_sid},
                    req.metadata,
                )
                self._finish_binding_and_task(
                    ingress_handoff_id=ingress_handoff_id,
                    mesh_task_id=mesh_task_id,
                    final_status="completed",
                    delivery_state="completed",
                    final_result=redact_secrets(compacted_res),
                    agent_session_id=target_sid,
                    delivery_confirmed=1,
                    delivered_at=_row_get(current, "delivered_at") or now_done,
                    delivery_message_id=send_res.message_id,
                    completed_at=now_done,
                    envelope_valid=True,
                    cleanup_verified=cleanup_ok,
                )
                return

            if not send_res.dispatched and not send_res.timed_out and not already_delivered:
                self._finish_binding_and_task(
                    ingress_handoff_id=ingress_handoff_id,
                    mesh_task_id=mesh_task_id,
                    final_status="failed",
                    delivery_state="failed",
                    final_error=send_res.error_cause or "delivery failed before dispatch",
                    delivery_confirmed=0,
                    cleanup_verified=cleanup_ok,
                )
                return

            with closing(self._connect()) as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute(
                    """
                    UPDATE handoff_bindings
                       SET error_cause = COALESCE(?, error_cause),
                           delivery_confirmed = CASE WHEN ? THEN 1 ELSE delivery_confirmed END,
                           delivery_message_id = COALESCE(?, delivery_message_id),
                           updated_at = ?
                     WHERE ingress_handoff_id = ?
                    """,
                    (
                        send_res.error_cause,
                        1 if already_delivered else 0,
                        send_res.message_id,
                        time.time(),
                        ingress_handoff_id,
                    ),
                )
                db.execute("COMMIT")
            fresh_row = self._load_binding(ingress_handoff_id, workspace_id=req.workspace_id)
            self._reconcile_single_row(fresh_row, auto_retry_dedup=False)
            return
