"""Agent Mesh session mode contracts, capability matrix, and targeted delivery drivers.

Supports explicit `start`, `resume`, `fork`, and `deliver_existing` operations
with per-profile capabilities and fail-closed `delivery_unknown` reconciliation.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from pathlib import Path
import re
import secrets
import threading
import time
from typing import TYPE_CHECKING, Any, Callable, Protocol, runtime_checkable

from .acp_client import AcpClient, AcpClientError, AcpSessionNotFoundError, _extract_update_texts

UNSUPPORTED_ACP_OP_CODE = "UNSUPPORTED_ACP_OP"


class UnsupportedAcpOperationError(AcpClientError):
    """Fail-closed error for unsupported native ACP agents or operations (never falls back to shell)."""

    code: str = UNSUPPORTED_ACP_OP_CODE
    rpc_code: int = -32601
    http_status: int = 501
    allow_shell_fallback: bool = False

    def __init__(self, *, agent: str, operation: str, reason: str) -> None:
        self.agent = str(agent)
        self.operation = str(operation)
        self.reason = str(reason)
        super().__init__(
            f"{UNSUPPORTED_ACP_OP_CODE}: agent={self.agent!r}, operation={self.operation!r}: {self.reason}",
            rpc_code=type(self).rpc_code,
        )


if TYPE_CHECKING:
    from .agent_profiles import AgentProfile

VALID_SESSION_OPERATIONS = frozenset({"start", "resume", "fork", "deliver_existing"})
VALID_BUSY_POLICIES = frozenset({"reject", "queue"})
DELIVERY_STATES = frozenset(
    {
        "accepted",
        "waiting_for_session",
        "sending",
        "delivered",
        "completed",
        "busy",
        "expired",
        "failed",
        "canceled",
        "timed_out",
        "delivery_unknown",
    }
)
TERMINAL_HANDOFF_STATUSES = frozenset(
    {
        "completed",
        "failed",
        "canceled",
        "timed_out",
        "busy",
        "expired",
        "delivery_unknown",
    }
)

SAFE_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$")


def validate_session_id(value: str | None) -> str:
    """Validate an external provider session/conversation/thread ID safely."""
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError("target_session_id must be a non-empty trimmed string")
    if "\0" in value or not SAFE_SESSION_ID_RE.match(value):
        raise ValueError(
            "target_session_id contains unsupported characters or starts with an unsafe character"
        )
    return value


_NATIVE_READ_ONLY_SESSION_CAPABILITIES = {
    "start": True,
    "resume": True,
    "fork": False,
    "deliver_existing": True,
    "provider_dedup_guaranteed": False,
    "read_only_default": True,
    "model_session": True,
}

PROFILE_SESSION_CAPABILITIES: dict[str, dict[str, Any]] = {
    "codex": {
        "start": True,
        "resume": True,
        "fork": True,
        "deliver_existing": False,
        "provider_dedup_guaranteed": False,
        "read_only_default": True,
        "model_session": True,
    },
    "codex_acp": {**_NATIVE_READ_ONLY_SESSION_CAPABILITIES, "fork": True},
    "claude_acp": {**_NATIVE_READ_ONLY_SESSION_CAPABILITIES, "fork": True},
    "grok": {
        "start": True,
        "resume": True,
        "fork": True,
        "deliver_existing": False,
        "provider_dedup_guaranteed": False,
        "read_only_default": True,
        "default_model": "grok-4.7",
        "model_session": True,
    },
    "grok_acp": dict(_NATIVE_READ_ONLY_SESSION_CAPABILITIES),
    "qwen": {
        "start": True,
        "resume": True,
        "fork": True,
        "deliver_existing": False,
        "provider_dedup_guaranteed": False,
        "read_only_default": True,
        "model_session": True,
    },
    "qwen_acp": dict(_NATIVE_READ_ONLY_SESSION_CAPABILITIES),
    "qwen_shell": {
        "start": False,
        "resume": False,
        "fork": False,
        "deliver_existing": False,
        "provider_dedup_guaranteed": False,
        "model_session": False,
    },
    "agy": {
        "start": True,
        "resume": True,
        "fork": False,
        "deliver_existing": False,
        "provider_dedup_guaranteed": False,
        "read_only_default": True,
        "model_session": True,
    },
    "agy_acp": {**_NATIVE_READ_ONLY_SESSION_CAPABILITIES, "fork": True},
    "cursor": {
        "start": True,
        "resume": False,
        "fork": False,
        "deliver_existing": False,
        "provider_dedup_guaranteed": False,
        "read_only_default": True,
        "model_session": True,
    },
    "dsh": {
        "start": True,
        "resume": False,
        "fork": False,
        "deliver_existing": False,
        "provider_dedup_guaranteed": False,
        "read_only_default": True,
        "model_session": True,
    },
}


READONLY_SESSION_TEMPLATES: dict[tuple[str, str], list[str]] = {
    ("codex", "resume"): [
        "codex",
        "exec",
        "-s",
        "read-only",
        "resume",
        "--json",
        "--skip-git-repo-check",
        "--",
        "{session_id}",
        "{prompt}",
    ],
    ("codex", "fork"): [
        "codex",
        "exec",
        "-s",
        "read-only",
        "fork",
        "--json",
        "--skip-git-repo-check",
        "--",
        "{session_id}",
        "{prompt}",
    ],
    ("grok", "resume"): [
        "grok",
        "--tools",
        "read_file,grep,list_dir",
        "--max-turns",
        "5",
        "--output-format",
        "json",
        "--disable-web-search",
        "--no-subagents",
        "--resume",
        "{session_id}",
        "--prompt-file",
        "{payload_file}",
    ],
    ("grok", "fork"): [
        "grok",
        "--tools",
        "read_file,grep,list_dir",
        "--max-turns",
        "5",
        "--output-format",
        "json",
        "--disable-web-search",
        "--no-subagents",
        "--resume",
        "{session_id}",
        "--fork-session",
        "--prompt-file",
        "{payload_file}",
    ],
    ("qwen", "resume"): [
        "qwen",
        "--approval-mode",
        "plan",
        "--output-format",
        "json",
        "--max-subagent-depth",
        "1",
        "--resume",
        "{session_id}",
        "-p",
        "{prompt}",
    ],
    ("qwen", "fork"): [
        "qwen",
        "--approval-mode",
        "plan",
        "--output-format",
        "json",
        "--max-subagent-depth",
        "1",
        "--resume",
        "{session_id}",
        "--fork-session",
        "-p",
        "{prompt}",
    ],
    ("agy", "resume"): [
        "agy",
        "--mode",
        "plan",
        "--sandbox",
        "--output-format",
        "json",
        "--conversation",
        "{session_id}",
        "-p",
        "{prompt}",
    ],
}


def get_profile_session_capabilities(
    agent: str,
    *,
    has_delivery_driver: bool = False,
    provider_dedup_guaranteed: bool = False,
) -> dict[str, Any]:
    """Return a copy of session capabilities for a CLI profile."""
    key = (agent or "").lower().strip()
    base = dict(PROFILE_SESSION_CAPABILITIES.get(key, {}))
    if not base:
        base = {
            "start": False,
            "resume": False,
            "fork": False,
            "deliver_existing": False,
            "provider_dedup_guaranteed": False,
            "model_session": False,
        }
    if has_delivery_driver:
        base["deliver_existing"] = True
        base["provider_dedup_guaranteed"] = bool(provider_dedup_guaranteed)
    return base


@dataclass(frozen=True)
class DeliveryProbeResult:
    """Result of probing whether an existing provider session is reachable and idle."""

    available: bool
    busy: bool = False
    reason: str | None = None
    provider_session_id: str | None = None
    step_count: int | None = None
    cwd: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class DeliverySendResult:
    """Outcome reported by a DeliveryDriver after attempting targeted delivery."""

    delivered: bool
    completed: bool
    provider_session_id: str | None = None
    message_id: str | None = None
    result: dict[str, Any] | None = None
    error_cause: str | None = None
    busy: bool = False
    canceled: bool = False
    timed_out: bool = False
    stop_confirmed: bool = True
    dispatched: bool = False


@dataclass(frozen=True)
class HistoryCheckResult:
    """Result of querying provider history to reconcile an interrupted send."""

    found: bool
    authoritative: bool = False
    completed: bool = False
    message_id: str | None = None
    provider_session_id: str | None = None
    result: dict[str, Any] | None = None
    reason: str | None = None


@runtime_checkable
class DeliveryDriver(Protocol):
    """Protocol for targeted delivery into an already existing provider session."""

    supports_dedup: bool

    def probe_session(
        self,
        target_session_id: str,
        *,
        cwd: Path,
        workspace_id: str,
        timeout_s: float = 15.0,
    ) -> DeliveryProbeResult: ...

    def deliver(
        self,
        target_session_id: str,
        *,
        prompt: str,
        idempotency_key: str,
        cwd: Path,
        workspace_id: str,
        deadline_s: float,
        cancel_event: threading.Event,
        on_delivered: Callable[[str | None, dict[str, Any] | None], None],
    ) -> DeliverySendResult: ...

    def check_history(
        self,
        target_session_id: str,
        *,
        idempotency_key: str,
        message_id: str | None,
        prompt: str,
        cwd: Path,
        workspace_id: str,
        timeout_s: float = 15.0,
    ) -> HistoryCheckResult: ...


def _find_session_entry(list_res: dict[str, Any], target_session_id: str) -> dict[str, Any] | None:
    if not isinstance(list_res, dict):
        return None
    for container_key in ("sessions", "conversations", "items"):
        items = list_res.get(container_key)
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            for id_key in ("sessionId", "id", "conversationId", "session_id"):
                if item.get(id_key) == target_session_id:
                    return dict(item)
    return None


def _is_busy_entry(entry: dict[str, Any]) -> bool:
    if entry.get("busy") is True:
        return True
    for key in ("status", "state", "runStatus", "run_status", "cascadeRunStatus"):
        val = str(entry.get(key) or "").lower()
        if any(token in val for token in ("running", "busy", "in_progress", "active_turn")):
            return True
    return False


def _extract_step_count(entry: dict[str, Any] | None) -> int | None:
    if not isinstance(entry, dict):
        return None
    for key in ("stepCount", "step_count", "steps", "messageCount", "message_count"):
        val = entry.get(key)
        if type(val) is int and val >= 0:
            return val
    return None


def _extract_session_cwd(entry: dict[str, Any] | None) -> str | None:
    if not isinstance(entry, dict):
        return None
    for key in ("cwd", "workspace", "workspacePath", "directory"):
        val = entry.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def _extract_acp_output_text(prompt_result: dict[str, Any], updates: list[dict[str, Any]]) -> str:
    if isinstance(prompt_result, dict):
        for key in ("response_text", "output", "text", "response"):
            val = prompt_result.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
        msg = prompt_result.get("message")
        if isinstance(msg, str) and msg.strip():
            return msg.strip()
    return _extract_update_texts(updates)[0].strip()


class NativeAcpDeliveryDriver:
    """Targeted delivery driver over native ACP v1."""

    supports_dedup: bool = False

    def __init__(
        self,
        state_dir: str | Path,
        *,
        agent_id: str = "agy",
        profile: AgentProfile | None = None,
        client_factory: Callable[[AgentProfile, Path, Path], AcpClient] | None = None,
        rpc_timeout_s: float = 15.0,
        acp_guard: Any = None,
    ) -> None:
        norm_agent = str(agent_id or "").strip().lower()
        if not norm_agent:
            raise ValueError("agent_id must be a non-empty string")
        self.agent_id = norm_agent
        self.state_dir = Path(state_dir).resolve()
        self.runs_dir = self.state_dir / "acp_delivery_runs"
        self.runs_dir.mkdir(parents=True, exist_ok=True)
        if profile is None:
            from .agent_profiles import build_native_acp_profile

            profile = build_native_acp_profile(self.agent_id)
        self.profile = profile
        self._client_factory = client_factory
        self.rpc_timeout_s = float(rpc_timeout_s)
        self._acp_guard = acp_guard

    def _new_client(self, workspace: Path, deadline_s: float) -> AcpClient:
        run_dir = self.runs_dir / f"acp_{int(time.time())}_{secrets.token_hex(6)}"
        run_dir.mkdir(parents=True, exist_ok=True)
        if self._client_factory is not None:
            return self._client_factory(self.profile, run_dir, workspace)
        return AcpClient(
            self.profile,
            run_dir,
            workspace=workspace,
            turn_budget_s=deadline_s,
            session_budget_s=max(deadline_s + 60.0, 300.0),
        )

    def validate_operation(self, operation: str) -> None:
        """Fail-closed check for unsupported ACP operations (e.g. 'fork') without shell fallback."""
        norm_op = str(operation or "").strip().lower()
        if self._acp_guard is not None:
            self._acp_guard.assert_operation_supported(self.agent_id, norm_op)
            return
        from .acp_contract_guard import ACP_SUPPORTED_OPERATIONS

        allowed_ops = ACP_SUPPORTED_OPERATIONS.get(self.agent_id)
        if allowed_ops is None or not norm_op or norm_op not in allowed_ops:
            raise UnsupportedAcpOperationError(
                agent=self.agent_id,
                operation=norm_op or "<empty>",
                reason=(
                    f"operation is not supported by {type(self).__name__} "
                    "(no silent shell fallback)"
                ),
            )

    def _close_client(self, client: AcpClient) -> bool:
        try:
            receipt = client.close()
            if not isinstance(receipt, dict):
                return False
            stop_ok = bool(receipt.get("stop_confirmed"))
            if self._acp_guard is not None or ("complete_tree" in receipt or "cleanup_state" in receipt):
                return (
                    stop_ok
                    and receipt.get("complete_tree") is True
                    and str(receipt.get("cleanup_state") or "").lower() == "verified"
                )
            return stop_ok
        except Exception:
            return False

    def probe_session(
        self,
        target_session_id: str,
        *,
        cwd: Path,
        workspace_id: str,
        timeout_s: float = 15.0,
    ) -> DeliveryProbeResult:
        del workspace_id
        clean_id = validate_session_id(target_session_id)
        client = self._new_client(cwd, max(float(timeout_s), 5.0))
        try:
            client.initialize(timeout_s=timeout_s)
            listed = client.list_sessions(cwd=cwd, timeout_s=timeout_s)
            entry = _find_session_entry(listed, clean_id)
            if entry is None:
                return DeliveryProbeResult(
                    available=False,
                    reason=f"session not found in ACP session/list: {clean_id}",
                )
            return DeliveryProbeResult(
                available=True,
                busy=_is_busy_entry(entry),
                provider_session_id=clean_id,
                step_count=_extract_step_count(entry),
                cwd=_extract_session_cwd(entry),
                metadata=entry,
            )
        except Exception as exc:
            return DeliveryProbeResult(available=False, reason=f"ACP probe failed: {exc}")
        finally:
            self._close_client(client)

    def _attach_session(self, client: AcpClient, target_session_id: str, cwd: Path, timeout_s: float) -> str:
        if client.supports_session_operation("resume", timeout_s):
            client.resume_session(target_session_id, cwd=cwd, timeout_s=timeout_s)
            restore_method = "session/resume"
        elif client.supports_session_operation("load", timeout_s):
            client.load_session(target_session_id, cwd=cwd, timeout_s=timeout_s)
            restore_method = "session/load"
        else:
            raise UnsupportedAcpOperationError(
                agent=self.agent_id,
                operation="resume",
                reason="ACP server advertises neither session/resume nor session/load (no silent shell fallback)",
            )
        if client.session_id != target_session_id:
            raise AcpClientError(
                f"ACP attached to wrong session {client.session_id!r}, expected {target_session_id!r}"
            )
        return restore_method

    def deliver(
        self,
        target_session_id: str,
        *,
        prompt: str,
        idempotency_key: str,
        cwd: Path,
        workspace_id: str,
        deadline_s: float,
        cancel_event: threading.Event,
        on_delivered: Callable[[str | None, dict[str, Any] | None], None],
    ) -> DeliverySendResult:
        del workspace_id
        clean_id = validate_session_id(target_session_id)
        if self._acp_guard is not None:
            self._acp_guard.validate_delivery_request(
                agent=self.agent_id,
                operation="deliver_existing",
                prompt=prompt,
            )
        client = self._new_client(cwd, deadline_s)
        delivered_flag = False
        delivered_lock = threading.Lock()
        msg_id_box: list[str | None] = [None]
        updates_seen: list[dict[str, Any]] = []
        dispatched_flag = False
        res_obj: DeliverySendResult | None = None
        stop_confirmed = False
        try:
            client.initialize(timeout_s=min(self.rpc_timeout_s, deadline_s))
            listed = client.list_sessions(cwd=cwd, timeout_s=min(self.rpc_timeout_s, deadline_s))
            entry = _find_session_entry(listed, clean_id)
            if entry is None:
                res_obj = DeliverySendResult(
                    delivered=False,
                    completed=False,
                    error_cause=f"target session not found: {clean_id}",
                )
            elif _is_busy_entry(entry):
                res_obj = DeliverySendResult(
                    delivered=False,
                    completed=False,
                    busy=True,
                    provider_session_id=clean_id,
                    error_cause=f"target session is busy: {clean_id}",
                )
            else:
                step_before = _extract_step_count(entry)
                restore_method = self._attach_session(client, clean_id, cwd, min(self.rpc_timeout_s, deadline_s))

                def _mark_delivered(candidate_id: str | None, meta: dict[str, Any] | None = None) -> None:
                    nonlocal delivered_flag
                    with delivered_lock:
                        if delivered_flag:
                            return
                        delivered_flag = True
                        msg_id_box[0] = candidate_id
                    on_delivered(candidate_id, meta)

                def _on_update(upd: dict[str, Any]) -> None:
                    updates_seen.append(upd)
                    raw_inner = upd.get("update")
                    inner: dict[str, Any] = raw_inner if isinstance(raw_inner, dict) else {}
                    cand_msg_id = (
                        upd.get("messageId")
                        or upd.get("message_id")
                        or inner.get("messageId")
                        or inner.get("message_id")
                        or upd.get("turnId")
                        or idempotency_key
                    )
                    _mark_delivered(str(cand_msg_id), {"session_id": clean_id})

                dispatched_flag = True
                turn = client.prompt(
                    prompt,
                    session_id=clean_id,
                    turn_budget_s=deadline_s,
                    on_update=_on_update,
                    cancel_event=cancel_event,
                )
                stop_reason = str(turn.get("stopReason") or turn.get("stop_reason") or "").lower()
                raw_prompt_res = turn.get("result")
                prompt_res: dict[str, Any] = raw_prompt_res if isinstance(raw_prompt_res, dict) else {}
                if isinstance(prompt_res, dict) and str(prompt_res.get("stopReason") or "").lower():
                    stop_reason = str(prompt_res["stopReason"]).lower()

                if cancel_event.is_set() or stop_reason in {"canceled", "cancelled"}:
                    res_obj = DeliverySendResult(
                        delivered=delivered_flag,
                        completed=False,
                        provider_session_id=clean_id,
                        message_id=msg_id_box[0],
                        canceled=True,
                        dispatched=True,
                        error_cause="canceled_after_delivery" if delivered_flag else "task canceled",
                    )
                elif stop_reason != "end_turn":
                    err_detail = ""
                    if isinstance(prompt_res, dict) and prompt_res.get("error"):
                        err_detail = str(prompt_res["error"])
                    res_obj = DeliverySendResult(
                        delivered=delivered_flag,
                        completed=False,
                        provider_session_id=clean_id,
                        message_id=msg_id_box[0],
                        dispatched=True,
                        error_cause=err_detail or f"unexpected ACP stopReason: {stop_reason or 'unknown'}",
                    )
                else:
                    out_text = str(turn.get("response_text") or "").strip() or _extract_acp_output_text(prompt_res, updates_seen)
                    thought_text = str(turn.get("thought_text") or "")
                    if not out_text:
                        res_obj = DeliverySendResult(
                            delivered=delivered_flag,
                            completed=False,
                            provider_session_id=clean_id,
                            message_id=msg_id_box[0],
                            dispatched=True,
                            error_cause="ACP turn completed with empty output",
                            result={
                                "provider_session_id": clean_id,
                                "reply_text": "",
                                "response_text": "",
                                "thought_text": thought_text,
                                "stopReason": stop_reason,
                            },
                        )
                    else:
                        turn_msg_id = (
                            (prompt_res.get("messageId") or prompt_res.get("message_id"))
                            if isinstance(prompt_res, dict)
                            else None
                        )
                        _mark_delivered(
                            str(turn_msg_id or turn.get("turn_id") or idempotency_key),
                            {"session_id": clean_id},
                        )

                        step_after = None
                        try:
                            post_list = client.list_sessions(cwd=cwd, timeout_s=min(self.rpc_timeout_s, 10.0))
                            post_entry = _find_session_entry(post_list, clean_id)
                            step_after = _extract_step_count(post_entry)
                        except Exception:
                            step_after = None

                        res_obj = DeliverySendResult(
                            delivered=True,
                            completed=True,
                            provider_session_id=clean_id,
                            message_id=msg_id_box[0],
                            dispatched=True,
                            result={
                                "provider_session_id": clean_id,
                                "reply_text": out_text,
                                "response_text": out_text,
                                "thought_text": thought_text,
                                "stopReason": stop_reason,
                                "restore_method": restore_method,
                                "history_step_before": step_before,
                                "history_step_after": step_after,
                                "turn_id": turn.get("turn_id"),
                            },
                        )
        except AcpSessionNotFoundError:
            res_obj = DeliverySendResult(
                delivered=delivered_flag,
                completed=False,
                provider_session_id=clean_id,
                dispatched=dispatched_flag,
                error_cause=f"target session not found: {clean_id}",
            )
        except TimeoutError as exc:
            res_obj = DeliverySendResult(
                delivered=delivered_flag,
                completed=False,
                provider_session_id=clean_id,
                message_id=msg_id_box[0],
                timed_out=True,
                dispatched=dispatched_flag,
                error_cause=f"ACP prompt timed out: {exc}",
            )
        except UnsupportedAcpOperationError:
            raise
        except Exception as exc:
            res_obj = DeliverySendResult(
                delivered=delivered_flag,
                completed=False,
                provider_session_id=clean_id,
                message_id=msg_id_box[0],
                dispatched=dispatched_flag,
                error_cause=f"ACP delivery failed: {type(exc).__name__}: {exc}",
            )
        finally:
            stop_confirmed = self._close_client(client)

        assert res_obj is not None
        return replace(res_obj, stop_confirmed=stop_confirmed)

    def _run_acp_session_turn(
        self,
        *,
        operation: str,
        prompt: str,
        idempotency_key: str,
        cwd: Path,
        deadline_s: float,
        cancel_event: threading.Event,
        target_session_id: str | None = None,
        on_delivered: Callable[[str | None, dict[str, Any] | None], None] | None = None,
    ) -> DeliverySendResult:
        clean_id = validate_session_id(target_session_id) if operation == "resume" else None
        if self._acp_guard is not None:
            self._acp_guard.validate_delivery_request(
                agent=self.agent_id,
                operation=operation,
                prompt=prompt,
            )
        client = self._new_client(cwd, deadline_s)
        delivered_flag = False
        delivered_lock = threading.Lock()
        msg_id_box: list[str | None] = [None]
        updates_seen: list[dict[str, Any]] = []
        dispatched_flag = False
        res_obj: DeliverySendResult | None = None
        active_sid = clean_id
        restore_method: str | None = None
        stop_confirmed = False

        def _mark_delivered(mid: str | None, extra: dict[str, Any] | None = None) -> None:
            nonlocal delivered_flag
            with delivered_lock:
                msg_id_box[0] = msg_id_box[0] or mid
                if delivered_flag:
                    return
                delivered_flag = True
            if on_delivered is not None:
                on_delivered(msg_id_box[0], extra)

        def _on_update(upd: dict[str, Any]) -> None:
            updates_seen.append(upd)
            raw_inner = upd.get("update")
            inner: dict[str, Any] = raw_inner if isinstance(raw_inner, dict) else {}
            cand = (
                inner.get("messageId")
                or inner.get("message_id")
                or upd.get("messageId")
                or upd.get("message_id")
                or upd.get("turnId")
            )
            if cand:
                _mark_delivered(str(cand), {"session_id": active_sid})

        try:
            rpc_timeout = min(self.rpc_timeout_s, deadline_s)
            client.initialize(timeout_s=rpc_timeout)
            if operation == "start":
                client.new_session(cwd=cwd, timeout_s=rpc_timeout)
                active_sid = client.session_id
                if not active_sid:
                    raise AcpClientError("ACP session/new did not return sessionId")
            else:
                assert clean_id is not None
                restore_method = self._attach_session(client, clean_id, cwd, rpc_timeout)
                active_sid = clean_id

            dispatched_flag = True
            turn = client.prompt(
                prompt,
                session_id=active_sid,
                turn_budget_s=deadline_s,
                on_update=_on_update,
                cancel_event=cancel_event,
            )
            stop_reason = str(turn.get("stopReason") or turn.get("stop_reason") or "").lower()
            raw_prompt_res = turn.get("result")
            prompt_res: dict[str, Any] = raw_prompt_res if isinstance(raw_prompt_res, dict) else {}
            if str(prompt_res.get("stopReason") or "").lower():
                stop_reason = str(prompt_res["stopReason"]).lower()

            if cancel_event.is_set() or stop_reason in {"canceled", "cancelled"}:
                res_obj = DeliverySendResult(
                    delivered=delivered_flag,
                    completed=False,
                    provider_session_id=active_sid,
                    message_id=msg_id_box[0],
                    canceled=True,
                    dispatched=True,
                    error_cause="canceled_after_delivery" if delivered_flag else "task canceled",
                )
            elif stop_reason != "end_turn":
                err_detail = str(prompt_res.get("error") or "")
                res_obj = DeliverySendResult(
                    delivered=delivered_flag,
                    completed=False,
                    provider_session_id=active_sid,
                    message_id=msg_id_box[0],
                    dispatched=True,
                    error_cause=err_detail or f"unexpected ACP stopReason: {stop_reason or 'unknown'}",
                )
            else:
                out_text = (
                    str(turn.get("response_text") or "").strip()
                    or _extract_acp_output_text(prompt_res, updates_seen)
                )
                thought_text = str(turn.get("thought_text") or "")
                if not out_text:
                    res_obj = DeliverySendResult(
                        delivered=delivered_flag,
                        completed=False,
                        provider_session_id=active_sid,
                        message_id=msg_id_box[0],
                        dispatched=True,
                        error_cause="ACP turn completed with empty output",
                        result={
                            "provider_session_id": active_sid,
                            "reply_text": "",
                            "response_text": "",
                            "thought_text": thought_text,
                            "stopReason": stop_reason,
                            "restore_method": restore_method,
                        },
                    )
                else:
                    turn_msg_id = prompt_res.get("messageId") or prompt_res.get("message_id")
                    _mark_delivered(
                        str(turn_msg_id or turn.get("turn_id") or idempotency_key),
                        {"session_id": active_sid},
                    )
                    res_obj = DeliverySendResult(
                        delivered=True,
                        completed=True,
                        provider_session_id=active_sid,
                        message_id=msg_id_box[0],
                        dispatched=True,
                        result={
                            "provider_session_id": active_sid,
                            "reply_text": out_text,
                            "response_text": out_text,
                            "thought_text": thought_text,
                            "stopReason": stop_reason,
                            "restore_method": restore_method,
                            "turn_id": turn.get("turn_id"),
                        },
                    )
        except AcpSessionNotFoundError:
            res_obj = DeliverySendResult(
                delivered=delivered_flag,
                completed=False,
                provider_session_id=active_sid,
                dispatched=dispatched_flag,
                error_cause=f"target session not found: {active_sid}",
            )
        except TimeoutError as exc:
            res_obj = DeliverySendResult(
                delivered=delivered_flag,
                completed=False,
                provider_session_id=active_sid,
                message_id=msg_id_box[0],
                timed_out=True,
                dispatched=dispatched_flag,
                error_cause=f"ACP prompt timed out: {exc}",
            )
        except UnsupportedAcpOperationError:
            raise
        except Exception as exc:
            res_obj = DeliverySendResult(
                delivered=delivered_flag,
                completed=False,
                provider_session_id=active_sid,
                message_id=msg_id_box[0],
                dispatched=dispatched_flag,
                error_cause=f"ACP operation {operation!r} failed: {type(exc).__name__}: {exc}",
            )
        finally:
            stop_confirmed = self._close_client(client)

        assert res_obj is not None
        return replace(res_obj, stop_confirmed=stop_confirmed)

    def start_session(
        self,
        *,
        prompt: str,
        idempotency_key: str,
        cwd: Path,
        workspace_id: str,
        deadline_s: float,
        cancel_event: threading.Event,
        on_delivered: Callable[[str | None, dict[str, Any] | None], None] | None = None,
    ) -> DeliverySendResult:
        del workspace_id
        return self._run_acp_session_turn(
            operation="start",
            prompt=prompt,
            idempotency_key=idempotency_key,
            cwd=cwd,
            deadline_s=deadline_s,
            cancel_event=cancel_event,
            on_delivered=on_delivered,
        )

    def resume_session(
        self,
        target_session_id: str,
        *,
        prompt: str,
        idempotency_key: str,
        cwd: Path,
        workspace_id: str,
        deadline_s: float,
        cancel_event: threading.Event,
        on_delivered: Callable[[str | None, dict[str, Any] | None], None] | None = None,
    ) -> DeliverySendResult:
        del workspace_id
        return self._run_acp_session_turn(
            operation="resume",
            prompt=prompt,
            idempotency_key=idempotency_key,
            cwd=cwd,
            deadline_s=deadline_s,
            cancel_event=cancel_event,
            target_session_id=target_session_id,
            on_delivered=on_delivered,
        )

    def check_history(
        self,
        target_session_id: str,
        *,
        idempotency_key: str,
        message_id: str | None,
        prompt: str,
        cwd: Path,
        workspace_id: str,
        timeout_s: float = 15.0,
    ) -> HistoryCheckResult:
        del prompt, workspace_id
        clean_id = validate_session_id(target_session_id)
        client = self._new_client(cwd, max(float(timeout_s), 5.0))
        try:
            client.initialize(timeout_s=timeout_s)
            listed = client.list_sessions(cwd=cwd, timeout_s=timeout_s)
            entry = _find_session_entry(listed, clean_id)
            history_payload: dict[str, Any] | None = entry
            if entry is not None and not any(k in entry for k in ("messages", "turns", "history")):
                try:
                    loaded = client.load_session(clean_id, cwd=cwd, timeout_s=timeout_s)
                    if isinstance(loaded, dict):
                        history_payload = loaded
                except Exception:
                    pass

            if not isinstance(history_payload, dict):
                return HistoryCheckResult(
                    found=False,
                    authoritative=False,
                    provider_session_id=clean_id,
                    reason="acp_history_not_authoritative",
                )

            messages = None
            for key in ("messages", "turns", "history"):
                cand = history_payload.get(key)
                if isinstance(cand, list):
                    messages = cand
                    break

            if messages is None:
                return HistoryCheckResult(
                    found=False,
                    authoritative=False,
                    provider_session_id=clean_id,
                    reason="acp_history_not_authoritative",
                )

            for item in reversed(messages):
                if not isinstance(item, dict):
                    continue
                item_mid = item.get("messageId") or item.get("message_id") or item.get("id")
                item_key = item.get("idempotency_key") or item.get("idempotencyKey")
                if (message_id and item_mid == message_id) or (item_key and item_key == idempotency_key):
                    item_status = str(item.get("status") or item.get("stopReason") or "").lower()
                    reply_val = item.get("reply") or item.get("response") or item.get("output")
                    is_done = bool(item.get("completed")) or item_status in {"completed", "end_turn"}
                    res_obj = (
                        {"provider_session_id": clean_id, "reply_text": str(reply_val), "message_id": item_mid}
                        if is_done and isinstance(reply_val, str) and reply_val.strip()
                        else None
                    )
                    return HistoryCheckResult(
                        found=True,
                        authoritative=True,
                        completed=bool(is_done and res_obj is not None),
                        message_id=str(item_mid) if item_mid else message_id,
                        provider_session_id=clean_id,
                        result=res_obj,
                        reason="matched_in_acp_history",
                    )

            if history_payload.get("authoritativeHistory") is True:
                return HistoryCheckResult(
                    found=False,
                    authoritative=True,
                    provider_session_id=clean_id,
                    reason="absent_from_authoritative_acp_history",
                )
            return HistoryCheckResult(
                found=False,
                authoritative=False,
                provider_session_id=clean_id,
                reason="acp_history_not_authoritative",
            )
        except Exception as exc:
            return HistoryCheckResult(
                found=False,
                authoritative=False,
                provider_session_id=clean_id,
                reason=f"acp_history_probe_failed: {exc}",
            )
        finally:
            self._close_client(client)


class AgyAcpDeliveryDriver(NativeAcpDeliveryDriver):
    """Backward-compatible wrapper for Antigravity native ACP delivery driver."""

    def __init__(
        self,
        state_dir: str | Path,
        *,
        profile: AgentProfile | None = None,
        client_factory: Callable[[AgentProfile, Path, Path], AcpClient] | None = None,
        rpc_timeout_s: float = 15.0,
        acp_guard: Any = None,
    ) -> None:
        super().__init__(
            state_dir,
            agent_id="agy",
            profile=profile,
            client_factory=client_factory,
            rpc_timeout_s=rpc_timeout_s,
            acp_guard=acp_guard,
        )


DEFAULT_DELEGATE_INLINE_BYTES: int = 8192


def _utf8_clip_with_marker(text: str, max_bytes: int, marker: str = "\n...[TRUNCATED]") -> tuple[str, bool]:
    if max_bytes <= 0:
        return "", bool(text)
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text, False
    marker_b = marker.encode("utf-8")
    if max_bytes <= len(marker_b):
        return marker_b[:max_bytes].decode("utf-8", errors="ignore"), True
    keep = max_bytes - len(marker_b)
    return raw[:keep].decode("utf-8", errors="ignore") + marker, True


def compact_delegate_output(
    raw_text: str,
    *,
    max_bytes: int = DEFAULT_DELEGATE_INLINE_BYTES,
    objective: str = "",
    preserve_errors: bool = True,
    prefer_pruner: bool = True,
) -> dict[str, Any]:
    """Trim delegate stdout/reply text strictly within `max_bytes` UTF-8.

    Compatible with `ops.dsh.compaction_pruner` (`dsh_compaction_pruner.prune_context`)
    when available, with deterministic secret-redacted UTF-8 fallback otherwise.
    """
    from .events import redact_secrets

    if not isinstance(raw_text, str):
        raw_text = str(raw_text or "")
    budget = int(max_bytes)
    if budget <= 0:
        raise ValueError("max_bytes must be positive")
    clean_text = redact_secrets(raw_text)
    original_bytes = len(clean_text.encode("utf-8"))
    if original_bytes <= budget:
        return {
            "status": "success",
            "compacted": False,
            "truncated": False,
            "original_bytes": original_bytes,
            "pruned_bytes": original_bytes,
            "compression_ratio": 1.0,
            "scoring_mode": "passthrough",
            "pruned_text": clean_text,
            "blocks_total": 1 if clean_text else 0,
            "blocks_retained": 1 if clean_text else 0,
            "blocks_omitted": 0,
            "fallback_reason": None,
        }

    fallback_reason: str | None = None
    if prefer_pruner:
        try:
            from dsh_compaction_pruner import prune_context

            pruned = prune_context(
                clean_text,
                objective=objective,
                max_bytes=budget,
                preserve_errors=preserve_errors,
                force_cpu=True,
            )
            pruned_text = redact_secrets(str(getattr(pruned, "pruned_text", "") or ""))
            pruned_text, clipped = _utf8_clip_with_marker(pruned_text, budget)
            pruned_bytes = len(pruned_text.encode("utf-8"))
            return {
                "status": str(getattr(pruned, "status", "success") or "success"),
                "compacted": True,
                "truncated": bool(clipped or pruned_bytes < original_bytes),
                "original_bytes": original_bytes,
                "pruned_bytes": pruned_bytes,
                "compression_ratio": round(original_bytes / max(1, pruned_bytes), 2),
                "scoring_mode": str(getattr(pruned, "scoring_mode", "dsh_compaction_pruner")),
                "pruned_text": pruned_text,
                "blocks_total": int(getattr(pruned, "blocks_total", 0) or 0),
                "blocks_retained": int(getattr(pruned, "blocks_retained", 0) or 0),
                "blocks_omitted": int(getattr(pruned, "blocks_omitted", 0) or 0),
                "fallback_reason": getattr(pruned, "fallback_reason", None),
            }
        except Exception as exc:
            fallback_reason = f"pruner_unavailable: {type(exc).__name__}"

    lines = clean_text.splitlines()
    prioritized: list[str] = []
    regular: list[str] = []
    error_markers = ("traceback", "error:", "failed", "exception", "assert")
    for ln in lines:
        low = ln.lower()
        if preserve_errors and any(tok in low for tok in error_markers):
            prioritized.append(ln)
        else:
            regular.append(ln)
    ordered = prioritized + (["---"] if prioritized and regular else []) + regular if prioritized else lines
    assembled = "\n".join(ordered) if ordered else clean_text
    trimmed_text, truncated = _utf8_clip_with_marker(assembled, budget)
    trimmed_text = redact_secrets(trimmed_text)
    trimmed_text, clipped_after_redact = _utf8_clip_with_marker(trimmed_text, budget)
    pruned_bytes = len(trimmed_text.encode("utf-8"))
    kept_lines = len(trimmed_text.splitlines())
    return {
        "status": "success",
        "compacted": True,
        "truncated": bool(truncated or clipped_after_redact),
        "original_bytes": original_bytes,
        "pruned_bytes": pruned_bytes,
        "compression_ratio": round(original_bytes / max(1, pruned_bytes), 2),
        "scoring_mode": "lexical_utf8_fallback",
        "pruned_text": trimmed_text,
        "blocks_total": len(lines),
        "blocks_retained": kept_lines,
        "blocks_omitted": max(0, len(lines) - kept_lines),
        "fallback_reason": fallback_reason,
    }


__all__ = [
    "AgyAcpDeliveryDriver",
    "DEFAULT_DELEGATE_INLINE_BYTES",
    "DELIVERY_STATES",
    "DeliveryDriver",
    "DeliveryProbeResult",
    "DeliverySendResult",
    "HistoryCheckResult",
    "NativeAcpDeliveryDriver",
    "PROFILE_SESSION_CAPABILITIES",
    "READONLY_SESSION_TEMPLATES",
    "SAFE_SESSION_ID_RE",
    "TERMINAL_HANDOFF_STATUSES",
    "UNSUPPORTED_ACP_OP_CODE",
    "UnsupportedAcpOperationError",
    "VALID_BUSY_POLICIES",
    "VALID_SESSION_OPERATIONS",
    "compact_delegate_output",
    "get_profile_session_capabilities",
    "validate_session_id",
]
