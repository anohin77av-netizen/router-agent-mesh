"""ACP Agent Server (agent_mesh.acp_agent).

Implements the Inbound ACP v1 Server interface over AcpTransport,
strictly delegating execution through AcpClient + GuardianControlServer
within TaskService lifecycle & MK4 leaf constraints.
"""

from __future__ import annotations

import logging
from pathlib import Path
import secrets
import sys
import threading
from typing import Any, BinaryIO, TextIO

from .acp_client import AcpClient
from .acp_transport import AcpTransport
from .agent_profiles import AgentProfile, AgentProfileRegistry
from .bus_clocks import validate_budget
from .runtime_config import RuntimeConfig, is_leaf_context
from .task_service import TaskService

log = logging.getLogger(__name__)

_DEFAULT_NATIVE_MODES: list[dict[str, str]] = [
    {"id": "default", "name": "Default"},
    {"id": "auto", "name": "Auto"},
    {"id": "accept-edits", "name": "Accept Edits"},
    {"id": "plan", "name": "Plan"},
]


def _is_headless_adapter_profile(profile: AgentProfile) -> bool:
    if profile.id == "emulated_acp":
        return True
    argv_text = " ".join(str(part) for part in profile.argv)
    return "acp_headless_adapter" in argv_text


def _profile_mode_spec(profile: AgentProfile | None) -> tuple[list[dict[str, str]], bool]:
    """Returns (availableModes, supports_resume) truthful to the configured backend."""
    if profile is None:
        return [{"id": "default", "name": "Default"}], False
    if _is_headless_adapter_profile(profile):
        argv_text = " ".join(str(part) for part in profile.argv).lower()
        pid = profile.id.lower()
        if "cursor" in pid or "cursor" in argv_text:
            return [{"id": "plan", "name": "Plan"}], False
        if "codex" in pid or "codex" in argv_text:
            return [{"id": "read-only", "name": "Read-Only"}], False
        return [{"id": "default", "name": "Default"}], False

    observed_modes = profile.observed_capabilities.get("available_modes")
    if isinstance(observed_modes, list) and observed_modes:
        modes = [dict(m) for m in observed_modes if isinstance(m, dict) and m.get("id")]
        if not modes:
            modes = [dict(m) for m in _DEFAULT_NATIVE_MODES]
    else:
        modes = [dict(m) for m in _DEFAULT_NATIVE_MODES]
    supports_resume = bool(profile.observed_capabilities.get("native_conversation_continuation", True))
    return modes, supports_resume


class AcpAgentServer:
    """ACP v1 Server routing inbound ACP prompts/cancellations to TaskService."""

    def __init__(
        self,
        task_service: TaskService,
        in_stream: BinaryIO | TextIO | None = None,
        out_stream: BinaryIO | TextIO | None = None,
        config: RuntimeConfig | None = None,
        default_agent_profile: str | AgentProfile | None = None,
        legacy_compat: bool = False,
    ) -> None:
        self.task_service = task_service
        self.config = config
        self.default_agent_profile = default_agent_profile
        self.legacy_compat = legacy_compat

        self._closed = False
        self.initialized = False
        self.client_capabilities: dict[str, Any] = {}
        self.client_info: dict[str, Any] = {}

        self._sessions: dict[str, dict[str, Any]] = {}
        self._active_turns: dict[str, str] = {}  # sessionId -> taskId
        self._cancel_events: dict[str, threading.Event] = {}
        self._clients: dict[str, AcpClient] = {}
        self._lock = threading.RLock()

        self.transport = AcpTransport(
            in_stream=in_stream or sys.stdin,
            out_stream=out_stream or sys.stdout,
            on_request=self.handle_request,
            on_notification=self.handle_notification,
        )

    def start(self) -> None:
        self.transport.start()

    def close(self) -> dict[str, Any]:
        self.transport.close()
        with self._lock:
            self._closed = True
            for session_id, event in self._cancel_events.items():
                event.set()
                task_id = self._active_turns.get(session_id)
                if task_id:
                    self.task_service.cancel_permissions_for_task(task_id)
            clients = list(self._clients.items())
        for task_id, client in clients:
            receipt = client.close()
            if receipt.get("complete_tree") is True and receipt.get("cleanup_state") == "verified":
                with self._lock:
                    self._clients.pop(task_id, None)
        with self._lock:
            pending = len(self._clients) + len(self._active_turns)
        return {
            "cleanup_state": "verified" if pending == 0 else "unknown",
            "complete_tree": pending == 0,
            "unclosed_sessions_count": pending,
        }

    def _is_leaf(self) -> bool:
        if self.config is not None:
            return bool(self.config.leaf) or is_leaf_context()
        return is_leaf_context()

    def _resolve_profile(self, *, strict: bool = False) -> AgentProfile | None:
        configured = self.default_agent_profile
        if configured is None:
            if strict:
                raise ValueError("session/prompt requires an explicitly configured ACP profile")
            return None
        if isinstance(configured, str):
            registry = AgentProfileRegistry(self.task_service.workspace / "configs/agent_mesh_agents.json")
            profile = registry.get(configured)
            if profile is None:
                raise ValueError(f"Unknown configured ACP profile: {configured}")
        else:
            profile = configured
        if profile.transport != "acp_stdio":
            raise ValueError("configured ACP profile must use acp_stdio transport")
        return profile

    def handle_notification(self, msg: dict[str, Any]) -> None:
        method = msg.get("method")
        params = msg.get("params") or {}
        if method == "session/cancel":
            session_id = str(params.get("sessionId") or "")
            with self._lock:
                task_id = self._active_turns.get(session_id)
                cancel_ev = self._cancel_events.get(session_id)
            if cancel_ev is not None:
                cancel_ev.set()
            if task_id:
                try:
                    try:
                        self.task_service._book.request_cancel(task_id)
                    except Exception as exc:
                        log.warning(
                            "ACP session/cancel request_cancel failed for %s: %s",
                            task_id,
                            type(exc).__name__,
                        )
                        sys.stderr.write(
                            f"[acp_agent] cancel request error for {task_id}: {type(exc).__name__}\n"
                        )
                    try:
                        self.task_service.cancel_permissions_for_task(task_id)
                    except Exception as exc:
                        log.warning(
                            "ACP session/cancel cancel_permissions failed for %s: %s",
                            task_id,
                            type(exc).__name__,
                        )
                        sys.stderr.write(
                            f"[acp_agent] cancel permissions error for {task_id}: {type(exc).__name__}\n"
                        )
                finally:
                    if cancel_ev is not None:
                        cancel_ev.set()

    def handle_request(self, msg: dict[str, Any]) -> Any:
        method = msg.get("method")
        raw_params = msg.get("params")
        if raw_params is None:
            params: dict[str, Any] = {}
        elif isinstance(raw_params, dict):
            params = raw_params
        else:
            raise ValueError("Invalid params: 'params' must be a dictionary")

        if method == "initialize":
            return self._handle_initialize(params)

        if not self.initialized:
            raise RuntimeError("Not initialized: initialize must be called first")

        if method in ("session/new", "session/create" if self.legacy_compat else ""):
            return self._handle_session_new(params)

        if method in ("session/prompt", "prompt/send" if self.legacy_compat else ""):
            return self._handle_session_prompt(params)

        if method in ("session/set_mode", "session/setMode"):
            return self._handle_session_set_mode(params)

        if method == "session/resume":
            return self._handle_session_resume(params)

        if method == "session/load":
            raise NotImplementedError("session/load extension is not implemented")

        raise ValueError(f"Unsupported ACP method: {method}")

    def _handle_initialize(self, params: dict[str, Any]) -> dict[str, Any]:
        req_ver = params.get("protocolVersion")
        # ACP v1 requires integer 1
        if req_ver != 1 and req_ver != "1.0":
            raise ValueError(f"Unsupported protocolVersion: {req_ver}; expected 1")

        self.client_capabilities = dict(params.get("clientCapabilities") or {})
        self.client_info = dict(params.get("clientInfo") or {})
        profile = self._resolve_profile(strict=False)
        modes, supports_resume = _profile_mode_spec(profile)
        self.initialized = True

        return {
            "protocolVersion": 1,
            "agentInfo": {
                "name": "router-agent-mesh-acp-agent",
                "version": "1.0.0",
            },
            "agentCapabilities": {
                "sessions": True,
                "prompts": True,
                "cancel": True,
                "modes": len(modes) > 1,
                "resume": supports_resume,
            },
        }

    def _handle_session_new(self, params: dict[str, Any]) -> dict[str, Any]:
        profile = self._resolve_profile(strict=False)
        modes, _ = _profile_mode_spec(profile)
        default_mode = modes[0]["id"]
        with self._lock:
            session_id = f"sess_{secrets.token_hex(12)}"
            cwd = params.get("cwd") or str(self.task_service.workspace)
            session_rec = {
                "sessionId": session_id,
                "cwd": cwd,
                "modeId": default_mode,
                "mode": default_mode,
                "created_at": getattr(self.task_service, "controller_epoch", 0),
                "turns_count": 0,
            }
            self._sessions[session_id] = session_rec
            self.task_service.record_event(None, "acp_session_created", session_rec, session_id=session_id)
            return {
                "sessionId": session_id,
                "modes": {
                    "currentModeId": default_mode,
                    "availableModes": modes,
                },
            }

    def _handle_session_set_mode(self, params: dict[str, Any]) -> dict[str, Any]:
        profile = self._resolve_profile(strict=False)
        modes, _ = _profile_mode_spec(profile)
        supported_mode_ids = {m["id"] for m in modes}
        session_id = str(params.get("sessionId") or "")
        mode_id = params.get("modeId") or params.get("mode")
        with self._lock:
            if not session_id or session_id not in self._sessions:
                raise ValueError(f"Session not found: {session_id}")
            if not isinstance(mode_id, str) or mode_id not in supported_mode_ids:
                raise ValueError(
                    f"Unsupported modeId: {mode_id!r}; expected one of {sorted(supported_mode_ids)}"
                )
            self._sessions[session_id]["modeId"] = mode_id
            self._sessions[session_id]["mode"] = mode_id
            self.task_service.record_event(
                None,
                "acp_session_mode_changed",
                {"sessionId": session_id, "modeId": mode_id},
                session_id=session_id,
            )
        self.transport.send_notification(
            "session/update",
            {
                "sessionId": session_id,
                "update": {
                    "sessionUpdate": "current_mode_update",
                    "currentModeId": mode_id,
                },
            },
        )
        return {"sessionId": session_id, "modeId": mode_id}

    def _handle_session_resume(self, params: dict[str, Any]) -> dict[str, Any]:
        profile = self._resolve_profile(strict=False)
        modes, supports_resume = _profile_mode_spec(profile)
        session_id = str(params.get("sessionId") or "")
        with self._lock:
            if not session_id or session_id not in self._sessions:
                raise ValueError(f"Session not found: {session_id}")
            session = self._sessions[session_id]
            req_cwd = params.get("cwd")
            if req_cwd and str(req_cwd) != str(session.get("cwd")):
                raise ValueError(f"Session cwd mismatch for {session_id}")
            if not supports_resume:
                raise NotImplementedError(
                    "session/resume is not supported for this backend; durable provider continuation unavailable"
                )
            current_mode = session.get("modeId", modes[0]["id"])
        return {
            "sessionId": session_id,
            "modes": {
                "currentModeId": current_mode,
                "availableModes": modes,
            },
            "status": "resumed",
        }

    def _handle_session_prompt(self, params: dict[str, Any]) -> dict[str, Any]:
        if self._is_leaf():
            raise PermissionError("Leaf context refuses execution delegation (MK4)")
        if self.config is not None and self.config.role != "operator":
            raise PermissionError("Only an operator can delegate ACP execution")
        blocks = self._parse_prompt_blocks(params)
        profile = self._resolve_profile(strict=True)
        assert profile is not None
        modes, _ = _profile_mode_spec(profile)
        default_mode = modes[0]["id"]

        budget = validate_budget(
            profile.budgets.get("max_turn_budget_s"),
            default_s=self.task_service.budget_policy.default_turn_budget_s,
            policy_max_s=self.task_service.budget_policy.max_turn_budget_s,
            source="ACP profile",
        ).budget_s
        session_id = str(params.get("sessionId") or "")
        with self._lock:
            if self._closed:
                raise RuntimeError("ACP agent server is closed")
            session = self._sessions.get(session_id)
            if session is None:
                raise KeyError(f"Session not found: {session_id}")
            if session_id in self._active_turns:
                raise RuntimeError("Session busy: another turn is currently in progress")
            cwd = Path(session["cwd"]).resolve()
            if not cwd.is_dir() or not cwd.is_relative_to(self.task_service.workspace):
                raise PermissionError("ACP session cwd must be inside the configured workspace")
            selected_mode = str(session.get("modeId") or default_mode)
            task_id = f"task-acp-{secrets.token_hex(8)}"
            cancel = threading.Event()
            self._active_turns[session_id] = task_id
            self._cancel_events[session_id] = cancel

        owner = self.config.role if self.config else "operator"
        client: AcpClient | None = None
        turn = None
        error = None
        verified = False
        stop_reason = "error"

        def relay_update(update: dict[str, Any]) -> None:
            forwarded = dict(update)
            forwarded["sessionId"] = session_id
            self.transport.send_notification("session/update", forwarded)

        try:
            self.task_service.register_task(task_id, owner)
            self.task_service._book.claim_execution(task_id)
            client = AcpClient(
                profile,
                self.task_service.state_dir / "acp_runs" / task_id,
                workspace=cwd,
                task_service=self.task_service,
                turn_budget_s=budget,
            )
            with self._lock:
                self._clients[task_id] = client

            if not cancel.is_set():
                client.initialize()
                client.new_session()
                if selected_mode != default_mode and not _is_headless_adapter_profile(profile):
                    client.set_mode(selected_mode)
                client.tools.set_turn_context(
                    turn_id=None,
                    task_id=task_id,
                    session_id=client.session_id,
                    owner_key=owner,
                )
                live = client.guardian_client.inspect()
                self.task_service._book.note_process(task_id, live["child_pid"], live["child_create_time"])
                if not cancel.is_set():
                    turn = client.prompt(blocks, on_update=relay_update, cancel_event=cancel)
        except Exception as exc:
            error = exc
        finally:
            if client is not None:
                try:
                    close = client.close()
                except Exception as exc:
                    close = {
                        "cleanup_state": "unknown",
                        "complete_tree": False,
                        "reason": f"ACP provider close failed: {exc}",
                    }
                    if error is None:
                        error = exc
            else:
                close = {"cleanup_state": "verified", "complete_tree": True, "errors": []}
            verified = close.get("complete_tree") is True and close.get("cleanup_state") == "verified"
            canceled = cancel.is_set()
            turn_reason = (turn or {}).get("stop_reason", "error")
            if canceled:
                if turn_reason == "cancelled" or verified:
                    # A verified tree teardown is positive stop evidence even when the
                    # provider never acknowledged session/cancel: the process is gone.
                    stop_reason = "cancelled"
                else:
                    stop_reason = (
                        turn_reason
                        if turn_reason in {"cancelled", "cancel_unconfirmed"}
                        else "cancel_unconfirmed"
                    )
            else:
                stop_reason = turn_reason
            succeeded = error is None and stop_reason == "end_turn" and verified
            if canceled and stop_reason == "cancelled" and verified:
                state = "canceled"
            elif succeeded:
                state = "completed"
            else:
                state = "failed"
            execution = {**close, "outcome": state}
            artifact_payload: dict[str, Any] = {"execution": execution, "turn": turn}
            if isinstance(turn, dict):
                if "response_text" in turn:
                    artifact_payload["response_text"] = turn["response_text"]
                if "thought_text" in turn:
                    artifact_payload["thought_text"] = turn["thought_text"]
            try:
                self.task_service.finish_task(
                    task_id,
                    state=state,
                    artifact=artifact_payload,
                    cli_exit=None,
                    envelope_valid=None,
                    error_cause=str(error) if error else None,
                )
            except Exception as fin_exc:
                if error is None:
                    error = fin_exc
            with self._lock:
                if verified:
                    self._clients.pop(task_id, None)
                self._active_turns.pop(session_id, None)
                self._cancel_events.pop(session_id, None)
                if session_id in self._sessions:
                    self._sessions[session_id]["turns_count"] += 1
        if error is not None and not (cancel.is_set() and stop_reason == "cancelled" and verified):
            raise error
        if not verified:
            raise RuntimeError("ACP provider cleanup is unconfirmed; owner retained")
        if stop_reason not in {"end_turn", "cancelled"}:
            raise RuntimeError(f"ACP provider turn failed: {stop_reason}")
        return {"sessionId": session_id, "stopReason": stop_reason}

    def _parse_prompt_blocks(self, params: dict[str, Any]) -> list[dict[str, Any]]:
        raw_prompt = params.get("prompt")
        if raw_prompt is None:
            # Compat: check text
            if "text" in params and isinstance(params["text"], str):
                return [{"type": "text", "text": params["text"]}]
            raise ValueError("Prompt must contain 'prompt' content blocks or 'text'")

        if not isinstance(raw_prompt, list) or len(raw_prompt) == 0:
            raise ValueError("Prompt blocks must be a non-empty list")

        parsed: list[dict[str, Any]] = []
        for i, block in enumerate(raw_prompt):
            if not isinstance(block, dict):
                raise ValueError(f"Content block #{i} must be a dictionary")
            b_type = block.get("type")
            if b_type not in ("text", "resource_link"):
                raise ValueError(f"Unsupported content block type: {b_type!r}")
            if b_type == "text" and not isinstance(block.get("text"), str):
                raise ValueError(f"Text block #{i} missing string 'text'")
            parsed.append(block)
        return parsed
