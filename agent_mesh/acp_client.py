"""Router Agent Mesh ACP Client.

Orchestrates external ACP-enabled CLI agents (Cursor, Codex ACP adapter, etc.)
over GuardianControl (WindowsJob containment & IPC):
- Initializes ACP v1 handshake (strictly integer protocolVersion: 1).
- Creates isolated sessions (session/new).
- Dispatches turns (session/prompt) with ContentBlock[] arrays.
- Streams live session/update events from Guardian append-only spools.
- Maintains single process PID and integer creation_time across multiple turns (no restart).
- Validates DelegatedResponseEnvelope when required.
- Emits separate turn_receipt and session_close_receipt with verified process lifecycle proof.
"""

from __future__ import annotations

from collections.abc import Sequence
import json
import logging
import os
from pathlib import Path
import re
import secrets
import time
from typing import Any, Callable

from .acp_client_tools import AcpClientTools
from .agent_profiles import AgentProfile
from .events import EventProvenance, redact_secrets
from .guardian_control import GuardianControlClient, GuardianControlServer
from .task_service import TaskService

logger = logging.getLogger(__name__)

try:
    from scripts.redaction import redact as _repo_redact_fn
except Exception:
    _repo_redact_fn = None

_AUDIT_SECRET_PATTERNS = (
    re.compile(r"Bearer\s+[A-Za-z0-9._\-]{16,}"),
    re.compile(r"sk-[A-Za-z0-9_\-]{16,}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{16,}"),
    re.compile(r"AIza[0-9A-Za-z\-_]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),
    re.compile(r"https?://[^\s:@/]+:[^\s@/]+@"),
)


def _redact_audit_text(text: str) -> str:
    out = str(redact_secrets(text))
    if _repo_redact_fn is not None:
        try:
            out = str(_repo_redact_fn(out, generic=False))
        except TypeError:
            out = str(_repo_redact_fn(out))
        except Exception:
            pass
    for pat in _AUDIT_SECRET_PATTERNS:
        out = pat.sub("<redacted>", out)
    return out


def _redact_audit_value(val: Any) -> Any:
    if isinstance(val, str):
        return _redact_audit_text(val)
    if isinstance(val, list):
        return [_redact_audit_value(item) for item in val]
    if isinstance(val, dict):
        return {k: _redact_audit_value(v) for k, v in val.items()}
    return val

AUTO_COMPACT_OVERRIDE_ENV = "AGY_CLI_AUTO_COMPACT_OVERRIDE"

_PROTECTED_ENV_KEYS = frozenset(
    {
        "MESH_ROLE",
        "MESH_LEAF",
        "ROUTER_BUS_HOP",
        "ROUTER_V6_DELEGATION_DEPTH",
        "MESH_TOKEN_FILE",
        "ROUTER_V6_GATEWAY_TOKEN",
        "ROUTER_V6_GATEWAY_TOKEN_FILE",
        "ROUTER_V6_SHARED_MCP_TOKEN",
        "ROUTER_ACP_CLEAN_READONLY",
        "CLAUDE_CODE_SAFE_MODE",
        AUTO_COMPACT_OVERRIDE_ENV,
    }
)
_NATIVE_READ_ONLY_PROFILES = frozenset({"agy_acp", "grok_acp", "qwen_acp", "codex_acp", "claude_acp"})
_DEFAULT_STDERR_TAIL_LINES = 40

_COMPACT_INT_RE = re.compile(r"^[1-9]\d*$")
_COMPACT_SUFFIX_RE = re.compile(r"^(?:[1-9]\d*(?:\.\d+)?|0\.\d+)([KkMm])$")
_COMPACT_PCT_RE = re.compile(r"^(?:[1-9]\d*(?:\.\d+)?|0\.\d+)%$")
_SESSION_RPC_METHODS = frozenset(
    {
        "session/load",
        "session/resume",
        "session/prompt",
        "session/close",
        "session/delete",
        "session/set_mode",
        "session/fork",
        "session/set_model",
        "session/set_config_option",
    }
)
_SESSION_NOT_FOUND_MARKERS = (
    "fs_not_found",
    "path not found",
    "no rollout found for thread id",
    "invalid session id",
    "does not match any session",
    "no conversation found",
    "unknown sessionid",
    "session not found",
)


def _is_session_not_found(method: str, code: int, message: Any, data: Any) -> bool:
    if method not in _SESSION_RPC_METHODS:
        return False
    if code == -32002:
        return True
    if code not in (-32603, -32602):
        return False
    diagnostics = [message]
    if isinstance(data, dict):
        if str(data.get("code") or "").upper() == "FS_NOT_FOUND":
            return True
        diagnostics.extend((data.get("details"), data.get("message")))
    return any(
        marker in str(diagnostic).lower()
        for diagnostic in diagnostics
        for marker in _SESSION_NOT_FOUND_MARKERS
    )


def validate_auto_compact_override(value: str) -> str:
    """Validate and normalize AGY_CLI_AUTO_COMPACT_OVERRIDE (700000, 800K, 0.5M, 80%)."""
    if not isinstance(value, str):
        raise ValueError(f"{AUTO_COMPACT_OVERRIDE_ENV} must be a string")
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{AUTO_COMPACT_OVERRIDE_ENV} must not be empty")
    if _COMPACT_INT_RE.fullmatch(cleaned):
        return cleaned
    suffix_match = _COMPACT_SUFFIX_RE.fullmatch(cleaned)
    if suffix_match is not None and float(cleaned[:-1]) > 0.0:
        return f"{cleaned[:-1]}{suffix_match.group(1).upper()}"
    if _COMPACT_PCT_RE.fullmatch(cleaned):
        pct = float(cleaned[:-1])
        if 0.0 < pct <= 100.0:
            return cleaned
    raise ValueError(
        f"Invalid {AUTO_COMPACT_OVERRIDE_ENV} value {value!r}; "
        "expected positive token count (700000), K/M shorthand (800K, 0.5M), or percentage (1%-100%)"
    )


def _extract_token_usage(result: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(result, dict):
        return None
    for key in ("usage", "tokenUsage", "token_usage"):
        val = result.get(key)
        if isinstance(val, dict) and val:
            return dict(val)
    meta = result.get("meta")
    if isinstance(meta, dict):
        for key in ("usage", "tokenUsage", "token_usage"):
            val = meta.get(key)
            if isinstance(val, dict) and val:
                return dict(val)
    return None


def _extract_tool_call_errors(updates: list[dict[str, Any]]) -> list[dict[str, Any]]:
    errors: list[dict[str, Any]] = []
    for upd in updates:
        if not isinstance(upd, dict):
            continue
        inner = upd.get("update") if isinstance(upd.get("update"), dict) else upd
        if not isinstance(inner, dict):
            continue
        status = str(inner.get("status") or "").strip().lower()
        raw_err = inner.get("error")
        err_msg: str | None = None
        if isinstance(raw_err, str) and raw_err.strip():
            err_msg = raw_err.strip()
        elif isinstance(raw_err, dict):
            msg = raw_err.get("message") or raw_err.get("error") or raw_err.get("reason")
            if isinstance(msg, str) and msg.strip():
                err_msg = msg.strip()
        if status in {"failed", "error"} or err_msg is not None:
            if err_msg is None:
                content = inner.get("content")
                if isinstance(content, str) and content.strip():
                    err_msg = content.strip()
                elif isinstance(content, dict) and isinstance(content.get("text"), str):
                    err_msg = content["text"].strip()
            errors.append(
                {
                    "tool_call_id": inner.get("toolCallId") or inner.get("tool_call_id"),
                    "title": inner.get("title") or inner.get("name"),
                    "status": status or "error",
                    "error": (err_msg or "tool call failed without message")[:1024],
                }
            )
            if len(errors) >= 64:
                break
    return errors


def _extract_chunk_text(inner: dict[str, Any]) -> str:
    content = inner.get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, dict):
        text = content.get("text")
        if isinstance(text, str):
            return text
    elif isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict) and isinstance(item.get("text"), str):
                parts.append(item["text"])
        if parts:
            return "".join(parts)
    text = inner.get("text")
    return text if isinstance(text, str) else ""


def _partition_update_segments(updates: list[dict[str, Any]]) -> tuple[list[str], str]:
    segments: list[str] = []
    current_chunks: list[str] = []
    thought_chunks: list[str] = []
    for upd in updates:
        if not isinstance(upd, dict):
            continue
        inner = upd.get("update") if isinstance(upd.get("update"), dict) else upd
        if not isinstance(inner, dict):
            continue
        kind = str(inner.get("sessionUpdate") or "").strip()
        if kind == "agent_message_chunk":
            chunk = _extract_chunk_text(inner)
            if chunk:
                current_chunks.append(chunk)
        elif kind in ("tool_call", "tool_call_update"):
            if current_chunks:
                segments.append("".join(current_chunks))
                current_chunks = []
        elif kind == "agent_thought_chunk":
            chunk = _extract_chunk_text(inner)
            if chunk:
                thought_chunks.append(chunk)
    if current_chunks:
        segments.append("".join(current_chunks))
    non_empty_segments = [s for s in segments if s.strip()]
    return non_empty_segments, "".join(thought_chunks)


def _extract_update_texts(updates: list[dict[str, Any]]) -> tuple[str, str]:
    non_empty_segments, thought_text = _partition_update_segments(updates)
    if not non_empty_segments:
        return "", thought_text
    return non_empty_segments[-1].strip(), thought_text


def _extract_update_metadata(updates: list[dict[str, Any]]) -> dict[str, Any]:
    non_empty_segments, _ = _partition_update_segments(updates)
    message_ids: list[str] = []
    seen_ids: set[str] = set()
    for upd in updates:
        if not isinstance(upd, dict):
            continue
        inner = upd.get("update") if isinstance(upd.get("update"), dict) else upd
        if not isinstance(inner, dict):
            continue
        inner_meta = inner.get("_meta") if isinstance(inner.get("_meta"), dict) else {}
        for cand in (upd.get("messageId"), inner.get("messageId"), inner_meta.get("messageId")):
            if isinstance(cand, str):
                clean = cand.strip()[:256]
                if clean and clean not in seen_ids:
                    seen_ids.add(clean)
                    message_ids.append(clean)
    return {
        "message_ids": message_ids,
        "last_message_id": message_ids[-1] if message_ids else None,
        "narration_segments": [s[:512] for s in non_empty_segments[:-1][:16]],
    }


def _find_meta_key(node: Any, target_key: str, depth: int = 0) -> Any:
    if depth > 6 or not isinstance(node, dict):
        return None
    if target_key in node:
        val = node[target_key]
        if isinstance(val, dict) and val:
            return dict(val)
        if isinstance(val, str) and val.strip():
            return val.strip()
    for val in node.values():
        if isinstance(val, dict):
            found = _find_meta_key(val, target_key, depth + 1)
            if found is not None:
                return found
    return None


def _extract_session_failure(updates: list[dict[str, Any]]) -> dict[str, Any] | str | None:
    failure: dict[str, Any] | str | None = None
    for upd in updates:
        if not isinstance(upd, dict):
            continue
        inner = upd.get("update") if isinstance(upd.get("update"), dict) else upd
        if not isinstance(inner, dict):
            continue
        if str(inner.get("sessionUpdate") or "").strip() != "session_info_update":
            continue
        for err_cand in (inner.get("error"), upd.get("error")):
            if isinstance(err_cand, dict) and err_cand:
                failure = dict(err_cand)
            elif isinstance(err_cand, str) and err_cand.strip():
                failure = err_cand.strip()
        for meta_cand in (inner.get("_meta"), upd.get("_meta")):
            found = _find_meta_key(meta_cand, "sessionFailure")
            if found is not None:
                failure = found
    return failure


class AcpClientError(Exception):
    """Raised when an ACP client protocol or execution error occurs."""

    def __init__(
        self,
        message: str,
        *,
        rpc_code: int | None = None,
        rpc_data: Any = None,
        method: str | None = None,
    ) -> None:
        super().__init__(message)
        self.rpc_code: int | None = (
            rpc_code if rpc_code is not None else getattr(type(self), "rpc_code", None)
        )
        self.rpc_data = rpc_data
        self.method = method


class AcpSessionNotFoundError(AcpClientError):
    """Raised when ACP reports a nonexistent sessionId (-32002 agy/qwen, or -32603 FS_NOT_FOUND grok)."""


_CODEX_HOOK_FEATURE_KEYS = frozenset({"hooks", "codex_hooks"})
_CODEX_TOP_LEVEL_STRIP_KEYS = frozenset(
    {"features", "hooks", "codex_hooks", "features.hooks", "features.codex_hooks"}
)


def clean_codex_config(ambient: str | None) -> str:
    """CODEX_CONFIG for clean read-only mode: keep the operator's other settings, force hooks off.

    The adapter reads this JSON at startup, so an ambient value must never leave hooks enabled.
    """
    base: dict[str, Any] = {}
    if ambient:
        try:
            parsed = json.loads(ambient)
        except (ValueError, RecursionError):
            parsed = None
        if isinstance(parsed, dict):
            base = parsed
    features = base.get("features")
    merged = {
        k: v
        for k, v in base.items()
        if k.lower() not in _CODEX_TOP_LEVEL_STRIP_KEYS
    }
    clean_features = (
        {
            k: v
            for k, v in features.items()
            if k.lower() not in _CODEX_HOOK_FEATURE_KEYS
        }
        if isinstance(features, dict)
        else {}
    )
    clean_features["hooks"] = False
    merged["features"] = clean_features
    try:
        return json.dumps(merged, allow_nan=False)
    except (ValueError, RecursionError):
        return '{"features":{"hooks":false}}'


class AcpClient:
    """Client driving an external ACP CLI under GuardianControl supervision."""

    def __init__(
        self,
        profile: AgentProfile,
        run_dir: Path,
        *,
        workspace: Path | None = None,
        task_service: TaskService | None = None,
        session_budget_s: float = 3600.0,
        turn_budget_s: float = 120.0,
        client_info: dict[str, Any] | None = None,
        auto_compact_override: str | None = None,
        allow_fs_read: bool = True,
        allow_write: bool = False,
        allowed_change_scope: Sequence[str] = (),
        clean_read_only: bool = False,
    ) -> None:
        self.profile = profile
        self.run_dir = Path(run_dir).resolve()
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.workspace = Path(workspace).resolve() if workspace else self.run_dir
        self.task_service = task_service
        self.session_budget_s = session_budget_s
        self.turn_budget_s = turn_budget_s
        self.client_info = client_info or {"name": "router-acp-client", "version": "1.0.0"}
        self.auto_compact_override: str | None = (
            validate_auto_compact_override(auto_compact_override)
            if auto_compact_override is not None
            else None
        )
        self._allow_fs_read = bool(allow_fs_read)

        self._is_native_acp = self.profile.id in _NATIVE_READ_ONLY_PROFILES
        self._allow_write = bool(allow_write) and bool(
            isinstance(self.profile.workspace_policy, dict)
            and self.profile.workspace_policy.get("allow_write", False)
        )
        self._native_read_only = self._is_native_acp and not self._allow_write
        self._clean_read_only = bool(clean_read_only)
        self._turn_audit_context: dict[str, Any] | None = None
        self._audit_write_errors = 0
        eff_permission_policy = dict(self.profile.permissions_policy)
        eff_change_scope = tuple(allowed_change_scope)
        if self._allow_write:
            eff_permission_policy["use_structured_evaluator"] = True
            if not eff_change_scope:
                eff_change_scope = ("*",)
        self.tools = AcpClientTools(
            workspace=self.workspace,
            permission_policy=eff_permission_policy,
            allow_terminals=False if self._is_native_acp else True,
            allow_fs_read=self._allow_fs_read,
            task_service=self.task_service,
            allowed_change_scope=eff_change_scope,
        )

        self.session_id: str | None = None
        self.active_mode: str | None = None
        self.active_turn_id: str | None = None
        self.server: GuardianControlServer | None = None
        self.guardian_client: GuardianControlClient | None = None

        self.server_info: dict[str, Any] = {}
        self.server_capabilities: dict[str, Any] = {}
        self.server_meta: dict[str, Any] = {}
        self.last_session_modes: dict[str, Any] = {}
        self.last_session_models: dict[str, Any] = {}
        self.last_session_config_options: list[dict[str, Any]] = []
        self._initialized = False
        # Whether the provider actually declared an agentCapabilities object. An absent
        # one means a legacy v1 peer that cannot advertise session capabilities: support
        # is unknown, so session/* operations fail closed instead of being assumed.
        self._capabilities_declared = True
        self.turns_count = 0
        self.req_counter = 0
        self.read_cursor = 0
        self._pending_updates: list[dict[str, Any]] = []
        self._turn_callbacks: list[dict[str, Any]] = []
        self.last_load_history_updates: list[dict[str, Any]] = []
        self._closed_stderr_tail: list[str] = []

    def set_turn_audit_context(
        self,
        *,
        task_id: str | None = None,
        correlation_id: str | None = None,
        audit_log_path: Path | None = None,
    ) -> None:
        self._turn_audit_context = {
            "task_id": task_id,
            "correlation_id": correlation_id or task_id,
            "audit_log_path": Path(audit_log_path) if audit_log_path is not None else None,
        }

    def clear_turn_audit_context(self) -> None:
        self._turn_audit_context = None

    def start(self) -> None:
        """Spawns CLI inside GuardianControl and initializes IPC."""
        if self.server is not None:
            return

        session_id = f"acp_sess_{secrets.token_hex(10)}"
        from .guardian import worker_env
        child_env = worker_env(dict(os.environ))
        _ci_norm_keys = {"CODEX_CONFIG", "CLAUDE_CODE_SAFE_MODE", "CLAUDE_PROJECT_DIR"}
        for key, value in self.profile.env_overrides.items():
            key_upper = key.upper()
            if key_upper in _PROTECTED_ENV_KEYS:
                continue
            if os.name == "nt" or key_upper in _ci_norm_keys:
                for existing_key in [k for k in child_env if k.upper() == key_upper]:
                    child_env.pop(existing_key, None)
                child_env[key_upper] = value
            else:
                child_env[key] = value
        for name in (
            "MESH_TOKEN_FILE",
            "ROUTER_V6_GATEWAY_TOKEN",
            "ROUTER_V6_GATEWAY_TOKEN_FILE",
            "ROUTER_V6_SHARED_MCP_TOKEN",
            "ROUTER_BUS_HOP",
            AUTO_COMPACT_OVERRIDE_ENV,
        ):
            child_env.pop(name, None)
        child_env.update(MESH_ROLE="worker", MESH_LEAF="1", ROUTER_V6_DELEGATION_DEPTH="1")
        effective_argv = list(self.profile.argv)
        if self._clean_read_only:
            child_env["ROUTER_ACP_CLEAN_READONLY"] = "1"
            if self.profile.id == "claude_acp":
                child_env.setdefault("CLAUDE_PROJECT_DIR", str(self.workspace))
                for existing_key in [k for k in child_env if k.upper() == "CLAUDE_CODE_SAFE_MODE"]:
                    child_env.pop(existing_key, None)
                child_env["CLAUDE_CODE_SAFE_MODE"] = "1"
            elif self.profile.id == "codex_acp":
                exact_codex_cfg = child_env.pop("CODEX_CONFIG", None)
                fallback_codex_cfg: str | None = None
                for existing_key in sorted(k for k in child_env if k.upper() == "CODEX_CONFIG"):
                    val = child_env.pop(existing_key)
                    if fallback_codex_cfg is None:
                        fallback_codex_cfg = val
                raw_codex_cfg = (
                    exact_codex_cfg if exact_codex_cfg is not None else fallback_codex_cfg
                )
                child_env["CODEX_CONFIG"] = clean_codex_config(raw_codex_cfg)
            elif self.profile.id == "agy_acp":
                normalized_argv: list[str] = []
                skip_next = False
                for arg in effective_argv:
                    if skip_next:
                        skip_next = False
                        continue
                    if arg == "--include-default-customizations":
                        skip_next = True
                        continue
                    if arg.startswith("--include-default-customizations="):
                        continue
                    normalized_argv.append(arg)
                normalized_argv.append("--include-default-customizations=false")
                effective_argv = normalized_argv
        if self.auto_compact_override is not None:
            child_env[AUTO_COMPACT_OVERRIDE_ENV] = self.auto_compact_override
        self.server = GuardianControlServer(
            session_id=session_id,
            run_dir=self.run_dir,
            argv=effective_argv,
            cwd=self.workspace,
            env=worker_env(child_env),
            session_budget_s=self.session_budget_s,
            turn_budget_s=self.turn_budget_s,
        )
        self.server.start()

        assert self.server.ipc_port is not None
        self.guardian_client = GuardianControlClient(
            port=self.server.ipc_port,
            token=self.server.ipc_token,
            epoch=1,
        )
        self.guardian_client.claim_controller(epoch=1)

    def read_stderr_tail(self, max_lines: int = _DEFAULT_STDERR_TAIL_LINES) -> list[str]:
        """Read separate Guardian stderr frames; retain the default tail after close."""
        if max_lines <= 0:
            return []
        if self.server is not None:
            frames = getattr(self.server, "stderr_lines", None)
            if isinstance(frames, list):
                return [
                    str(frame["text"] if isinstance(frame, dict) else frame)
                    for frame in frames[-max_lines:]
                ]
        if self.guardian_client is not None and hasattr(self.guardian_client, "read_frames"):
            try:
                resp = self.guardian_client.read_frames("stderr", from_seq=0, max_frames=max(200, max_lines))
                if isinstance(resp, dict) and resp.get("status") == "ok":
                    raw_frames = resp.get("frames") or []
                    out: list[str] = []
                    for item in raw_frames[-max_lines:]:
                        if isinstance(item, dict):
                            inner = item.get("frame")
                            text = inner.get("text") if isinstance(inner, dict) else inner
                            out.append(str(text or ""))
                    return out
            except Exception:
                logger.warning("guardian read_frames stderr failed", exc_info=True)
        return self._closed_stderr_tail[-max_lines:]

    def _record_client_callback(
        self,
        request: dict[str, Any],
        response: dict[str, Any],
        *,
        turn_id: str | None = None,
        session_id: str | None = None,
    ) -> None:
        params = request.get("params") if isinstance(request.get("params"), dict) else {}
        tool_call = params.get("toolCall") if isinstance(params.get("toolCall"), dict) else {}
        raw_input = tool_call.get("rawInput") if isinstance(tool_call.get("rawInput"), dict) else {}
        locations = tool_call.get("locations") if isinstance(tool_call.get("locations"), list) else []
        loc_path = next(
            (loc.get("path") for loc in locations if isinstance(loc, dict) and loc.get("path")),
            None,
        )
        raw_path = (
            params.get("path")
            or raw_input.get("path")
            or raw_input.get("file_path")
            or raw_input.get("filePath")
            or raw_input.get("target_file")
            or raw_input.get("dir_path")
            or raw_input.get("directory")
            or loc_path
        )
        path_basename: str | None = None
        inside_workspace: bool | None = None
        rel_path: str | None = None
        if raw_path is not None:
            raw_path_str = raw_path if isinstance(raw_path, str) else str(raw_path)
            tools = getattr(self, "tools", None)
            if tools is not None and hasattr(tools, "inspect_path_boundary"):
                try:
                    path_basename, inside_workspace = tools.inspect_path_boundary(raw_path_str)
                except Exception:
                    path_basename, inside_workspace = Path(raw_path_str).name, False
            else:
                try:
                    path_basename = Path(raw_path_str).name
                except Exception:
                    path_basename = ""
            if (
                inside_workspace is True
                and str(request.get("method") or "") == "fs/write_text_file"
                and tools is not None
                and hasattr(tools, "_resolve_safe_path")
            ):
                try:
                    resolved_rel = tools._resolve_safe_path(raw_path_str).relative_to(self.workspace).as_posix()
                    if resolved_rel and resolved_rel != ".":
                        rel_path = resolved_rel
                except Exception:
                    rel_path = None
        is_error = isinstance(response, dict) and "error" in response
        error_code: Any = None
        error_message: str | None = None
        outcome = "ok"
        if is_error:
            outcome = "error"
            err = response.get("error")
            if isinstance(err, dict):
                error_code = err.get("code")
                raw_err_msg = err.get("message")
            else:
                raw_err_msg = err
            if inside_workspace is False or (error_code == -32001 and str(request.get("method") or "").startswith("fs/")):
                if error_code == -32001 and inside_workspace is False:
                    error_message = "Access denied: path outside workspace"
                elif raw_err_msg is not None:
                    ws = getattr(self, "workspace", None)
                    sanitized = str(raw_err_msg)
                    if ws is not None:
                        sanitized = sanitized.replace(str(ws), "<workspace>")
                    if raw_path is not None and inside_workspace is False:
                        sanitized = sanitized.replace(str(raw_path), path_basename or "<outside>")
                    error_message = _redact_audit_text(sanitized)[:512]
            elif raw_err_msg is not None:
                ws = getattr(self, "workspace", None)
                sanitized = str(raw_err_msg)
                if ws is not None:
                    sanitized = sanitized.replace(str(ws), "<workspace>")
                error_message = _redact_audit_text(sanitized)[:512]
        elif isinstance(response, dict) and isinstance(response.get("result"), dict):
            perm_res = response["result"].get("outcome")
            if isinstance(perm_res, str):
                if perm_res.strip().lower() in {"deny", "denied", "reject", "cancel", "cancelled", "canceled"}:
                    outcome = "denied"
            elif isinstance(perm_res, dict):
                perm_status = str(perm_res.get("outcome") or "").strip().lower()
                if perm_status in {"cancelled", "canceled", "rejected", "denied"}:
                    outcome = "denied"
                elif perm_status == "selected":
                    opt_id = perm_res.get("optionId")
                    options = params.get("options") if isinstance(params.get("options"), list) else []
                    opt_kind = next(
                        (
                            str(o.get("kind") or "").strip().lower()
                            for o in options
                            if isinstance(o, dict) and o.get("optionId") == opt_id
                        ),
                        "",
                    )
                    if opt_kind in {"reject_once", "reject_always"} or str(opt_id or "").strip().lower() in {
                        "cancel",
                        "reject",
                        "reject_once",
                        "reject_always",
                        "deny",
                    }:
                        outcome = "denied"
        tc_meta = tool_call.get("_meta") if isinstance(tool_call.get("_meta"), dict) else {}
        tool_name = tc_meta.get("toolName") or tool_call.get("kind")
        entry = {
            "ts": time.time(),
            "turn_id": turn_id or getattr(self, "active_turn_id", None),
            "session_id": session_id or getattr(self, "session_id", None),
            "rpc_id": request.get("id"),
            "method": str(request.get("method") or ""),
            "tool_name": str(tool_name) if tool_name else None,
            "path_basename": path_basename,
            "inside_workspace": inside_workspace,
            "outcome": outcome,
            "error_code": error_code,
            "error_message": error_message,
            **({"rel_path": rel_path} if rel_path is not None else {}),
        }
        turn_cbs = getattr(self, "_turn_callbacks", None)
        if isinstance(turn_cbs, list):
            turn_cbs.append(entry)
        run_dir = getattr(self, "run_dir", None)
        if run_dir is not None:
            log_path: Path | None = None
            try:
                log_path = Path(run_dir) / "client_callbacks.jsonl"
                log_path.parent.mkdir(parents=True, exist_ok=True)
                with open(log_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(entry, ensure_ascii=True, default=str) + "\n")
                    fh.flush()
            except (OSError, TypeError, ValueError):
                logger.warning(
                    "Failed to append ACP client callback record to %s",
                    log_path or run_dir,
                    exc_info=True,
                )
        audit_ctx = getattr(self, "_turn_audit_context", None)
        audit_log_path = audit_ctx.get("audit_log_path") if isinstance(audit_ctx, dict) else None
        if audit_log_path is not None:
            audit_path: Path | None = None
            try:
                decision = (
                    "allow"
                    if outcome in {"approved", "ok"} and error_code is None
                    else (
                        "deny"
                        if outcome in {"denied", "cancelled"} or error_code is not None
                        else str(outcome or "unknown")
                    )
                )
                audit_row = {
                    "ts_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "task_id": audit_ctx.get("task_id"),
                    "correlation_id": audit_ctx.get("correlation_id"),
                    "profile_id": self.profile.id,
                    "method": str(request.get("method") or ""),
                    "tool_name": str(tool_name or request.get("method") or "unknown"),
                    "decision": decision,
                    "reason": str(error_message or outcome or ""),
                }
                audit_path = Path(audit_log_path)
                audit_path.parent.mkdir(parents=True, exist_ok=True)
                with open(audit_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(audit_row, ensure_ascii=True, default=str) + "\n")
                    fh.flush()
            except (OSError, TypeError, ValueError):
                self._audit_write_errors += 1
                logger.warning(
                    "Failed to append ACP child tool audit record to %s",
                    audit_path or audit_log_path,
                    exc_info=True,
                )

    def _handle_callback(self, request: dict[str, Any]) -> dict[str, Any]:
        if self._native_read_only and request.get("method") == "fs/write_text_file":
            resp = {
                "jsonrpc": "2.0",
                "id": request["id"],
                "error": {"code": -32001, "message": "File writes are disabled for this ACP profile"},
            }
        else:
            resp = self.tools.handle_request(request)
        self._record_client_callback(request, resp)
        return resp

    def _next_req_id(self) -> int:
        self.req_counter += 1
        return self.req_counter

    def _call_acp(
        self,
        method: str,
        params: dict[str, Any],
        timeout_s: float = 15.0,
        *,
        capture_updates: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        assert self.guardian_client is not None
        req_id = self._next_req_id()
        frame = {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": params,
        }
        op_id = f"op_{method}_{req_id}_{secrets.token_hex(4)}"
        turn_id = self.active_turn_id or "init"
        submit_res = self.guardian_client.submit_frame(op_id, turn_id, frame)
        if submit_res.get("status") != "ok":
            raise AcpClientError(f"Guardian submit_frame failed: {submit_res.get('error')}")

        deadline = time.monotonic() + timeout_s
        iters = 0
        while time.monotonic() < deadline:
            frames_resp = self.guardian_client.read_frames("stdout", from_seq=self.read_cursor, max_frames=50)
            if frames_resp.get("status") == "ok":
                frames = frames_resp.get("frames", [])
                for f in frames:
                    self.read_cursor = max(self.read_cursor, f["seq"] + 1)
                    parsed = f.get("frame")
                    if isinstance(parsed, dict):
                        if parsed.get("method") and parsed.get("id") is not None and parsed.get("method") != "session/update":
                            tool_resp = self._handle_callback(parsed)
                            tool_op_id = f"op_cb_{parsed['id']}_{secrets.token_hex(4)}"
                            self.guardian_client.submit_frame(tool_op_id, self.active_turn_id or "init", tool_resp)
                        elif parsed.get("method") == "session/update":
                            upd_params = parsed.get("params") or {}
                            if hasattr(self.tools, "record_tool_call_update"):
                                self.tools.record_tool_call_update(upd_params)
                            if capture_updates is not None:
                                capture_updates.append(upd_params)
                            else:
                                self._pending_updates.append(upd_params)
                        elif parsed.get("id") == req_id:
                            if self.guardian_client is not None and self.active_turn_id is None:
                                try:
                                    self.guardian_client.complete_turn(turn_id)
                                except Exception:
                                    logger.warning("guardian complete_turn failed for turn %s", turn_id, exc_info=True)
                            if "error" in parsed:
                                err = parsed["error"]
                                raw_code = err.get("code") if isinstance(err, dict) else -32000
                                code = raw_code if type(raw_code) is int else -32000
                                msg = err.get("message") if isinstance(err, dict) else str(err)
                                data = err.get("data") if isinstance(err, dict) else None
                                if _is_session_not_found(method, code, msg, data):
                                    raise AcpSessionNotFoundError(
                                        f"ACP RPC Error [{code}]: {msg}",
                                        rpc_code=code,
                                        rpc_data=data,
                                        method=method,
                                    )
                                raise AcpClientError(
                                    f"ACP RPC Error [{code}]: {msg}",
                                    rpc_code=code,
                                    rpc_data=data,
                                    method=method,
                                )
                            result = parsed.get("result")
                            if not isinstance(result, dict):
                                raise AcpClientError(f"ACP {method} returned no valid result object")
                            return result
            iters += 1
            time.sleep(0.005 if iters <= 20 else (0.02 if iters <= 50 else 0.05))
        raise TimeoutError(f"ACP RPC timed out waiting for response to {method} (id={req_id})")

    def initialize(self, timeout_s: float = 15.0) -> dict[str, Any]:
        """Performs ACP v1 initialize handshake."""
        self.start()
        res = self._call_acp(
            "initialize",
            {
                "protocolVersion": 1,
                "clientInfo": self.client_info,
                "clientCapabilities": {
                    "fs": {
                        "readTextFile": self._allow_fs_read,
                        "writeTextFile": not self._native_read_only,
                        "readFile": self._allow_fs_read,
                        "writeFile": not self._native_read_only,
                    },
                    "terminal": False if self._is_native_acp else (not self._native_read_only),
                    "permissions": True,
                },
            },
            timeout_s=timeout_s,
        )
        proto_ver = res.get("protocolVersion")
        if proto_ver != 1 and proto_ver != "1.0":
            raise AcpClientError(f"ACP handshake returned unsupported protocolVersion: {proto_ver!r}")

        self.server_info = dict(res.get("agentInfo") or {})
        self.server_capabilities = dict(res.get("agentCapabilities") or {})
        self.server_meta = dict(res.get("_meta") or {})
        if "version" not in self.server_info and self.server_meta.get("agentVersion"):
            self.server_info["version"] = str(self.server_meta["agentVersion"])
        if self.server_meta.get("grokShell"):
            self.server_info.setdefault("name", "grok-acp")
        self._capabilities_declared = "agentCapabilities" in res
        self._initialized = True
        return res

    def _ensure_initialized(self, timeout_s: float = 15.0) -> None:
        """Run the v1 handshake unless it already happened.

        Only ``self._initialized`` proves the handshake: ``server_info`` is a side
        effect of it, not a handshake marker. Tests that inject a handshake must set
        ``_initialized = True`` explicitly instead of relying on a populated field.
        """
        if not self._initialized:
            self.initialize(timeout_s=timeout_s)

    def _session_caps_dict(self) -> dict[str, Any]:
        for key in ("sessionCapabilities", "session_capabilities"):
            val = self.server_capabilities.get(key)
            if isinstance(val, dict):
                return val
        return {}

    def supports_http_mcp(self) -> bool:
        """Return True if initialize advertised HTTP MCP server support."""
        for key in ("mcpCapabilities", "mcp_capabilities"):
            caps = self.server_capabilities.get(key)
            if isinstance(caps, dict) and caps.get("http") is True:
                return True
        return False

    def supports_auto_review(self) -> bool:
        """Return True if initialize advertised Antigravity autoReview metadata."""
        meta = self.server_capabilities.get("_meta")
        agy = meta.get("antigravity") if isinstance(meta, dict) else None
        return isinstance(agy, dict) and agy.get("autoReview") is True

    def supports_system_prompt_append(self) -> bool:
        """Return True if initialize advertised Antigravity systemPrompt.append metadata."""
        meta = self.server_capabilities.get("_meta")
        agy = meta.get("antigravity") if isinstance(meta, dict) else None
        sp = agy.get("systemPrompt") if isinstance(agy, dict) else None
        return isinstance(sp, dict) and sp.get("append") is True

    def supports_session_operation(self, operation: str, timeout_s: float = 15.0) -> bool:
        self._ensure_initialized(timeout_s)
        if not self._capabilities_declared:
            # A legacy v1 peer that omits agentCapabilities says nothing about
            # session/* support; unknown support is never treated as support.
            return False
        capabilities = self._session_caps_dict()
        if operation == "load":
            return (
                self.server_capabilities.get("loadSession") is True
                or self.server_capabilities.get("load_session") is True
                or isinstance(capabilities.get("load"), dict)
            )
        cap = capabilities.get(operation)
        return cap is True or isinstance(cap, dict)

    def _additional_directories_param(
        self,
        dirs: list[str | Path] | None,
        timeout_s: float,
    ) -> list[str] | None:
        if not dirs:
            return None
        resolved: list[str] = []
        for entry in dirs:
            path = Path(entry)
            if not path.is_absolute() or not path.is_dir():
                raise AcpClientError(
                    f"additional directory must be an existing absolute directory: {entry}"
                )
            resolved.append(str(path.resolve()))
        if not self.supports_session_operation("additionalDirectories", timeout_s):
            raise AcpClientError(
                "ACP agent did not advertise sessionCapabilities.additionalDirectories"
            )
        return resolved

    def _session_system_prompt_param(self) -> dict[str, Any] | None:
        override = getattr(self.profile, "system_prompt_override", None)
        if isinstance(override, str) and override.strip():
            caps = self._session_caps_dict()
            sp_cap = caps.get("systemPrompt")
            has_override_cap = (
                isinstance(sp_cap, dict)
                and isinstance(sp_cap.get("mode"), dict)
                and "override" in sp_cap["mode"]
            )
            mode = "append" if (self.supports_system_prompt_append() and not has_override_cap) else "override"
            return {
                "mode": mode,
                "content": [{"type": "text", "text": override}],
            }
        return None

    def _prepare_session_mcp_servers(
        self, mcp_servers: list[dict[str, Any]] | None
    ) -> list[dict[str, Any]]:
        if not mcp_servers:
            return []
        servers = [dict(item) for item in mcp_servers]
        needs_http = any(
            isinstance(item, dict)
            and (
                str(item.get("type") or "").lower() == "http"
                or any(k in item for k in ("url", "serverUrl", "server_url"))
            )
            for item in servers
        )
        if needs_http and not self.supports_http_mcp():
            raise AcpClientError("ACP agent did not advertise mcpCapabilities.http")
        return servers

    def new_session(
        self,
        cwd: str | Path | None = None,
        timeout_s: float = 15.0,
        *,
        mcp_servers: list[dict[str, Any]] | None = None,
        session_meta: dict[str, Any] | None = None,
        additional_directories: list[str | Path] | None = None,
    ) -> str:
        """Creates an ACP session (session/new)."""
        self._ensure_initialized(timeout_s)

        params: dict[str, Any] = {
            "cwd": str(cwd or self.workspace),
            "mcpServers": self._prepare_session_mcp_servers(mcp_servers),
        }
        sys_prompt = self._session_system_prompt_param()
        if sys_prompt is not None:
            params["systemPrompt"] = sys_prompt
        extra_dirs = self._additional_directories_param(additional_directories, timeout_s)
        if extra_dirs is not None:
            params["additionalDirectories"] = extra_dirs
        if session_meta is not None:
            params["_meta"] = dict(session_meta)

        res = self._call_acp(
            "session/new",
            params,
            timeout_s=timeout_s,
        )
        session_id = str(res.get("sessionId") or "")
        if not session_id:
            raise AcpClientError(f"session/new did not return a valid sessionId: {res}")
        self.session_id = session_id
        raw_modes = res.get("modes")
        self.last_session_modes = dict(raw_modes) if isinstance(raw_modes, dict) else {}
        raw_models = res.get("models")
        self.last_session_models = dict(raw_models) if isinstance(raw_models, dict) else {}
        raw_opts = res.get("configOptions")
        self.last_session_config_options = (
            [dict(opt) for opt in raw_opts if isinstance(opt, dict)]
            if isinstance(raw_opts, list)
            else []
        )
        current_mode = self.last_session_modes.get("currentModeId") or res.get("mode")
        if current_mode:
            self.active_mode = str(current_mode)
        return session_id

    def set_mode(self, mode: str, session_id: str | None = None, timeout_s: float = 15.0) -> dict[str, Any]:
        """Sets active session execution mode (session/set_mode, e.g. auto, accept-edits)."""
        target_sess_id = session_id or self.session_id
        if not target_sess_id:
            raise AcpClientError("Cannot set mode: no active session")
        res = self._call_acp(
            "session/set_mode",
            {
                "sessionId": target_sess_id,
                "modeId": mode,
                "mode": mode,
            },
            timeout_s=timeout_s,
        )
        if not isinstance(res, dict):
            raise AcpClientError(f"session/set_mode returned invalid response: {res!r}")
        resolved = res.get("modeId") or res.get("mode") or mode
        self.active_mode = str(resolved)
        return res

    def list_sessions(
        self,
        cwd: str | Path | None = None,
        timeout_s: float = 15.0,
    ) -> dict[str, Any]:
        """Lists ACP sessions (session/list)."""
        self._ensure_initialized(timeout_s)

        res = self._call_acp(
            "session/list",
            {"cwd": str(cwd or self.workspace)},
            timeout_s=timeout_s,
        )
        if not isinstance(res, dict):
            raise AcpClientError(f"session/list returned invalid response: {res!r}")
        return res

    def load_session(
        self,
        session_id: str,
        cwd: str | Path | None = None,
        timeout_s: float = 30.0,
        *,
        mcp_servers: list[dict[str, Any]] | None = None,
        session_meta: dict[str, Any] | None = None,
        additional_directories: list[str | Path] | None = None,
    ) -> dict[str, Any]:
        """Loads an existing ACP session (session/load), restoring mode."""
        if not self.supports_session_operation("load", timeout_s):
            raise AcpClientError("ACP agent did not advertise session/load")

        replay_updates: list[dict[str, Any]] = []
        # Bind tool context prior to session/load so active permission/question prompts
        # forwarded during history replay (agy 1.5.15+) resolve against the target session.
        self.tools.set_turn_context(turn_id=f"load_{secrets.token_hex(4)}", session_id=session_id)
        try:
            params: dict[str, Any] = {
                "sessionId": session_id,
                "cwd": str(cwd or self.workspace),
                "mcpServers": self._prepare_session_mcp_servers(mcp_servers),
            }
            sys_prompt = self._session_system_prompt_param()
            if sys_prompt is not None:
                params["systemPrompt"] = sys_prompt
            extra_dirs = self._additional_directories_param(additional_directories, timeout_s)
            if extra_dirs is not None:
                params["additionalDirectories"] = extra_dirs
            if session_meta is not None:
                params["_meta"] = dict(session_meta)
            res = self._call_acp(
                "session/load",
                params,
                timeout_s=timeout_s,
                capture_updates=replay_updates,
            )
        finally:
            self.last_load_history_updates = list(replay_updates)
        if not isinstance(res, dict):
            raise AcpClientError(f"session/load returned invalid response: {res!r}")
        ret_sid = res.get("sessionId")
        if ret_sid is not None and str(ret_sid) != session_id:
            raise AcpClientError(
                f"session/load returned mismatched sessionId: {ret_sid!r} != {session_id!r}"
            )
        self.session_id = session_id
        raw_modes = res.get("modes")
        modes_info: dict[str, Any] = raw_modes if isinstance(raw_modes, dict) else {}
        if modes_info:
            self.last_session_modes = dict(modes_info)
        raw_models = res.get("models")
        if isinstance(raw_models, dict):
            self.last_session_models = dict(raw_models)
        if isinstance(res.get("configOptions"), list):
            self.last_session_config_options = [
                dict(opt) for opt in res["configOptions"] if isinstance(opt, dict)
            ]
        current_mode = modes_info.get("currentModeId") or res.get("mode")
        if current_mode:
            self.active_mode = str(current_mode)
        return res

    def close_session(
        self,
        session_id: str | None = None,
        timeout_s: float = 15.0,
    ) -> dict[str, Any]:
        """Closes/detaches an ACP session handle (session/close)."""
        if not self.supports_session_operation("close", timeout_s):
            raise AcpClientError("ACP agent did not advertise session/close")

        target_sess_id = session_id or self.session_id
        if not target_sess_id:
            raise AcpClientError("Cannot close session: no active sessionId")
        res = self._call_acp(
            "session/close",
            {"sessionId": target_sess_id},
            timeout_s=timeout_s,
        )
        if not isinstance(res, dict):
            raise AcpClientError(f"session/close returned invalid response: {res!r}")
        if target_sess_id == self.session_id:
            self.session_id = None
            self.active_mode = None
            self.active_turn_id = None
        return res

    def delete_session(
        self,
        session_id: str | None = None,
        timeout_s: float = 15.0,
    ) -> dict[str, Any]:
        """Deletes an ACP session (session/delete)."""
        if not self.supports_session_operation("delete", timeout_s):
            raise AcpClientError("ACP agent did not advertise session/delete")

        target = session_id or self.session_id
        if not target:
            raise AcpClientError("Cannot delete session: no active sessionId")
        res = self._call_acp(
            "session/delete",
            {"sessionId": target},
            timeout_s=timeout_s,
        )
        if not isinstance(res, dict):
            raise AcpClientError(f"session/delete returned invalid response: {res!r}")
        if target == self.session_id:
            self.session_id = None
            self.active_mode = None
            self.active_turn_id = None
        return res

    def resume_session(
        self,
        session_id: str,
        cwd: str | Path | None = None,
        timeout_s: float = 15.0,
        *,
        mcp_servers: list[dict[str, Any]] | None = None,
        session_meta: dict[str, Any] | None = None,
        additional_directories: list[str | Path] | None = None,
    ) -> dict[str, Any]:
        """Resumes an existing ACP session (session/resume), restoring mode."""
        if not self.supports_session_operation("resume", timeout_s):
            raise AcpClientError("ACP agent did not advertise session/resume")

        replay_updates: list[dict[str, Any]] = []
        self.tools.set_turn_context(turn_id=f"resume_{secrets.token_hex(4)}", session_id=session_id)
        try:
            params: dict[str, Any] = {
                "sessionId": session_id,
                "cwd": str(cwd or self.workspace),
                "mcpServers": self._prepare_session_mcp_servers(mcp_servers),
            }
            sys_prompt = self._session_system_prompt_param()
            if sys_prompt is not None:
                params["systemPrompt"] = sys_prompt
            extra_dirs = self._additional_directories_param(additional_directories, timeout_s)
            if extra_dirs is not None:
                params["additionalDirectories"] = extra_dirs
            if session_meta is not None:
                params["_meta"] = dict(session_meta)
            res = self._call_acp(
                "session/resume",
                params,
                timeout_s=timeout_s,
                capture_updates=replay_updates,
            )
        finally:
            self.last_load_history_updates = list(replay_updates)
        if not isinstance(res, dict):
            raise AcpClientError(f"session/resume failed or unsupported: {res!r}")
        if "status" in res and res.get("status") != "resumed":
            raise AcpClientError(f"session/resume failed or unsupported: {res!r}")
        ret_sid = res.get("sessionId")
        if ret_sid is not None and str(ret_sid) != session_id:
            raise AcpClientError(
                f"session/resume failed or unsupported: mismatched sessionId {ret_sid!r} != {session_id!r}"
            )
        if self.session_id != session_id:
            self.active_mode = None
        self.session_id = session_id
        raw_modes = res.get("modes")
        modes_info: dict[str, Any] = raw_modes if isinstance(raw_modes, dict) else {}
        if modes_info:
            self.last_session_modes = dict(modes_info)
        raw_models = res.get("models")
        if isinstance(raw_models, dict):
            self.last_session_models = dict(raw_models)
        if isinstance(res.get("configOptions"), list):
            self.last_session_config_options = [
                dict(opt) for opt in res["configOptions"] if isinstance(opt, dict)
            ]
        current_mode = modes_info.get("currentModeId") or res.get("mode")
        if current_mode:
            self.active_mode = str(current_mode)
        return res

    def fork_session(
        self,
        session_id: str | None = None,
        cwd: str | Path | None = None,
        timeout_s: float = 15.0,
        *,
        mcp_servers: list[dict[str, Any]] | None = None,
        session_meta: dict[str, Any] | None = None,
        additional_directories: list[str | Path] | None = None,
    ) -> dict[str, Any]:
        """Forks an existing ACP session (session/fork), binding the new session and mode."""
        if not self.supports_session_operation("fork", timeout_s):
            raise AcpClientError("ACP agent did not advertise session/fork")

        source_sid = session_id or self.session_id
        if not source_sid:
            raise AcpClientError("Cannot fork session: no active sessionId")

        params: dict[str, Any] = {
            "sessionId": source_sid,
            "cwd": str(cwd or self.workspace),
            "mcpServers": self._prepare_session_mcp_servers(mcp_servers),
        }
        sys_prompt = self._session_system_prompt_param()
        if sys_prompt is not None:
            params["systemPrompt"] = sys_prompt
        extra_dirs = self._additional_directories_param(additional_directories, timeout_s)
        if extra_dirs is not None:
            params["additionalDirectories"] = extra_dirs
        if session_meta is not None:
            params["_meta"] = dict(session_meta)

        res = self._call_acp("session/fork", params, timeout_s=timeout_s)
        raw_sid = res.get("sessionId") if isinstance(res, dict) else None
        if not isinstance(raw_sid, str) or not raw_sid.strip():
            raise AcpClientError(f"session/fork did not return a valid sessionId: {res!r}")
        forked_sid = raw_sid

        self.session_id = forked_sid
        raw_modes = res.get("modes")
        modes_info: dict[str, Any] = raw_modes if isinstance(raw_modes, dict) else {}
        if modes_info:
            self.last_session_modes = dict(modes_info)
        raw_models = res.get("models")
        if isinstance(raw_models, dict):
            self.last_session_models = dict(raw_models)
        if isinstance(res.get("configOptions"), list):
            self.last_session_config_options = [
                dict(opt) for opt in res["configOptions"] if isinstance(opt, dict)
            ]
        current_mode = modes_info.get("currentModeId") or res.get("mode")
        if current_mode:
            self.active_mode = str(current_mode)
        elif forked_sid != source_sid:
            self.active_mode = None
        return res

    def _collect_available_models(self) -> list[str]:
        candidates: list[str] = []
        seen: set[str] = set()

        def _add(raw_val: Any) -> None:
            if isinstance(raw_val, str):
                clean = raw_val.strip()
                if clean and clean not in seen:
                    seen.add(clean)
                    candidates.append(clean)

        def _walk_model_items(items: Any) -> None:
            if not isinstance(items, list):
                return
            for item in items:
                if isinstance(item, str):
                    _add(item)
                elif isinstance(item, dict):
                    for key in ("modelId", "value", "id"):
                        if isinstance(item.get(key), str):
                            _add(item.get(key))
                            break
                    nested = item.get("options")
                    if isinstance(nested, list):
                        _walk_model_items(nested)

        raw_models = getattr(self, "last_session_models", None)
        if isinstance(raw_models, dict):
            _walk_model_items(raw_models.get("availableModels"))
        for opt in getattr(self, "last_session_config_options", ()):
            if not isinstance(opt, dict):
                continue
            if opt.get("category") == "model" or opt.get("id") == "model":
                _walk_model_items(opt.get("options"))
        return candidates

    def set_model(
        self,
        model_id: str,
        session_id: str | None = None,
        timeout_s: float = 15.0,
    ) -> dict[str, Any]:
        """Selects the model for an ACP session (session/set_model)."""
        target_sess_id = session_id or self.session_id
        if not target_sess_id:
            raise AcpClientError("Cannot set model: no active session")
        resolved_model = model_id
        available = self._collect_available_models()
        if available:
            bracket_prefix = f"{model_id}["
            bracket_matches = (
                [cand for cand in available if cand.startswith(bracket_prefix)]
                if "[" not in model_id
                else []
            )
            if bracket_matches and (
                self.profile.id == "codex_acp" or any("[" in cand for cand in available)
            ):
                preferred = f"{model_id}[medium]"
                resolved_model = preferred if preferred in bracket_matches else bracket_matches[0]
            elif model_id in available:
                resolved_model = model_id
            else:
                raise AcpClientError(
                    f"INVALID_MODEL: unsupported model {model_id!r}; available={available}",
                    rpc_code=-32602,
                    method="session/set_model",
                )
        res = self._call_acp(
            "session/set_model",
            {"sessionId": target_sess_id, "modelId": resolved_model},
            timeout_s=timeout_s,
        )
        if not isinstance(res, dict):
            raise AcpClientError(f"session/set_model returned invalid response: {res!r}")
        return res

    def set_config_option(
        self,
        config_id: str,
        value: Any,
        session_id: str | None = None,
        timeout_s: float = 15.0,
    ) -> dict[str, Any]:
        """Sets a session configuration option (session/set_config_option)."""
        target_sess_id = session_id or self.session_id
        if not target_sess_id:
            raise AcpClientError("Cannot set config option: no active session")
        res = self._call_acp(
            "session/set_config_option",
            {"sessionId": target_sess_id, "configId": config_id, "value": value},
            timeout_s=timeout_s,
        )
        if not isinstance(res, dict):
            raise AcpClientError(f"session/set_config_option returned invalid response: {res!r}")
        return res

    def apply_reasoning_effort(
        self,
        effort: str,
        session_id: str | None = None,
        timeout_s: float = 15.0,
    ) -> dict[str, Any] | None:
        """Apply a reasoning effort/thought_level value using session configOptions metadata."""
        matched: dict[str, Any] | None = None
        for opt in self.last_session_config_options:
            if not isinstance(opt, dict):
                continue
            if opt.get("category") == "thought_level" or opt.get("id") in {
                "thought_level",
                "reasoning_effort",
            }:
                matched = opt
                break
        if matched is not None:
            opt_id = str(matched["id"])
            raw_opts = matched.get("options")
            if isinstance(raw_opts, list) and raw_opts:
                allowed = {
                    str(item["value"])
                    for item in raw_opts
                    if isinstance(item, dict) and item.get("value") is not None
                }
                if allowed and effort not in allowed:
                    if effort == "medium":
                        if "high" in allowed:
                            effort = "high"
                        elif "low" in allowed:
                            effort = "low"
                        else:
                            raise AcpClientError(
                                f"Unsupported reasoning effort {effort!r} for {opt_id!r}; allowed={sorted(allowed)}"
                            )
                    else:
                        raise AcpClientError(
                            f"Unsupported reasoning effort {effort!r} for {opt_id!r}; allowed={sorted(allowed)}"
                        )
        else:
            pid = (self.profile.id or "").lower()
            if "agy" in pid:
                opt_id = "thought_level"
            elif any(tok in pid for tok in ("grok", "qwen", "codex")):
                opt_id = "reasoning_effort"
            else:
                return None
        return self.set_config_option(opt_id, effort, session_id=session_id, timeout_s=timeout_s)

    def prompt(
        self,
        prompt: str | list[dict[str, Any]],
        *,
        session_id: str | None = None,
        turn_budget_s: float | None = None,
        on_update: Callable[[dict[str, Any]], None] | None = None,
        cancel_event: Any = None,
        persist_receipt: bool = True,
    ) -> dict[str, Any]:
        """Runs a single turn (session/prompt) and returns turn receipt."""
        if self.active_turn_id is not None:
            raise AcpClientError(f"Cannot start a prompt with unresolved turn {self.active_turn_id}")
        if self.session_id is None:
            self.new_session()

        target_sess_id = session_id or self.session_id
        assert target_sess_id is not None
        assert self.guardian_client is not None

        turn_id = f"turn_{self.turns_count + 1}_{secrets.token_hex(4)}"
        self.active_turn_id = turn_id
        self._turn_callbacks = []
        turn_start = time.monotonic()

        # Format prompt blocks
        if isinstance(prompt, str):
            prompt_blocks = [{"type": "text", "text": prompt}]
        else:
            prompt_blocks = list(prompt)

        req_id = self._next_req_id()
        frame = {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "session/prompt",
            "params": {
                "sessionId": target_sess_id,
                "prompt": prompt_blocks,
            },
        }

        effective_budget = turn_budget_s or self.turn_budget_s
        op_id = f"op_prompt_{turn_id}"
        self.active_turn_id = turn_id
        audit_ctx = getattr(self, "_turn_audit_context", None)
        self.tools.set_turn_context(
            turn_id=turn_id,
            task_id=audit_ctx.get("task_id") if isinstance(audit_ctx, dict) else None,
            session_id=target_sess_id,
        )
        if isinstance(self.guardian_client, GuardianControlClient):
            submit_res = self.guardian_client.submit_frame(
                op_id, turn_id, frame, turn_budget_s=effective_budget
            )
        else:
            submit_res = self.guardian_client.submit_frame(op_id, turn_id, frame)
        if isinstance(submit_res, dict) and "status" in submit_res and submit_res["status"] != "ok":
            self.active_turn_id = None
            raise AcpClientError("Guardian rejected the ACP prompt frame")

        deadline = turn_start + effective_budget
        final_result = None
        stop_reason = "unknown"
        cancel_requested = False
        updates_collected: list[dict[str, Any]] = []
        iters = 0
        max_frames = 50
        next_inspect_at = 0.0

        def _process_update(params: dict[str, Any]) -> None:
            event_sess_id = params.get("sessionId")
            if event_sess_id and event_sess_id != target_sess_id:
                if self.task_service:
                    self.task_service.record_mesh_event(
                        session_id=target_sess_id,
                        turn_id=turn_id,
                        kind="protocol_anomaly",
                        producer="agent_model",
                        provenance=EventProvenance.AGENT_REPORTED,
                        payload={
                            "reason": "unmatched_session_id",
                            "expected": target_sess_id,
                            "received": event_sess_id,
                            "raw_params": params,
                        },
                    )
            else:
                if hasattr(self.tools, "record_tool_call_update"):
                    self.tools.record_tool_call_update(params)
                updates_collected.append(params)
                if self.task_service:
                    self.task_service.record_mesh_event(
                        session_id=target_sess_id,
                        turn_id=turn_id,
                        kind="session_update",
                        producer="agent_model",
                        provenance=EventProvenance.AGENT_REPORTED,
                        payload=params,
                    )
                if on_update:
                    on_update(params)

        if self._pending_updates:
            pending = list(self._pending_updates)
            self._pending_updates.clear()
            for p_upd in pending:
                _process_update(p_upd)

        while True:
            now = time.monotonic()
            if not cancel_requested and (
                now >= deadline or (cancel_event is not None and cancel_event.is_set())
            ):
                cancel_requested = True
                self.guardian_client.submit_frame(f"op_cancel_{turn_id}", turn_id, {
                    "jsonrpc": "2.0",
                    "method": "session/cancel",
                    "params": {"sessionId": target_sess_id},
                })
                deadline = now + 0.25 if now >= deadline else min(deadline, now + 5.0)
            if time.monotonic() >= deadline:
                break
            frames_resp = self.guardian_client.read_frames(
                "stdout", from_seq=self.read_cursor, max_frames=max_frames,
            )
            frames = []
            if frames_resp.get("status") == "ok":
                frames = frames_resp.get("frames", [])
                for f in frames:
                    self.read_cursor = max(self.read_cursor, f["seq"] + 1)
                    parsed = f.get("frame")
                    if isinstance(parsed, dict):
                        # Incoming agent callback request to client
                        if parsed.get("method") and parsed.get("id") is not None and parsed.get("method") != "session/update":
                            if cancel_requested and parsed["method"] == "session/request_permission":
                                tool_resp = {
                                    "jsonrpc": "2.0", "id": parsed["id"],
                                    "result": {"outcome": {"outcome": "cancelled"}},
                                }
                                self._record_client_callback(
                                    parsed, tool_resp, turn_id=turn_id, session_id=target_sess_id
                                )
                            else:
                                tool_resp = self._handle_callback(parsed)
                            tool_op_id = f"op_cb_{parsed['id']}_{secrets.token_hex(4)}"
                            self.guardian_client.submit_frame(tool_op_id, turn_id, tool_resp)
                        # Notification update
                        elif parsed.get("method") == "session/update":
                            _process_update(parsed.get("params") or {})
                        # Response to prompt
                        elif parsed.get("id") == req_id:
                            if "error" in parsed:
                                err = parsed["error"]
                                code = err.get("code") if isinstance(err, dict) else -32000
                                msg = err.get("message") if isinstance(err, dict) else str(err)
                                stop_reason = "cancel_unconfirmed" if cancel_requested else "error"
                                final_result = {"error": f"[{code}] {msg}"}
                            else:
                                result = parsed.get("result")
                                final_result = result if isinstance(result, dict) else {}
                                stop_reason = final_result.get(
                                    "stopReason", "cancel_unconfirmed" if cancel_requested else "unknown"
                                )
                                if not isinstance(stop_reason, str) or not stop_reason:
                                    stop_reason = "cancel_unconfirmed" if cancel_requested else "unknown"
                            break
            if final_result is not None:
                break
            if frames:
                next_inspect_at = 0.0
                if len(frames) >= max_frames:
                    continue
            elif time.monotonic() >= next_inspect_at:
                current = self.guardian_client.inspect()
                next_inspect_at = time.monotonic() + 0.1
                if current.get("active_processes") == 0 or current.get("session_state") in {"closed", "quarantined"}:
                    stop_reason = "error"
                    final_result = {"error": "ACP provider stopped before returning a prompt result"}
                    break
            iters += 1
            time.sleep(0.005 if iters <= 20 else (0.02 if iters <= 50 else 0.05))

        turn_elapsed = time.monotonic() - turn_start
        self.turns_count += 1
        if cancel_requested and final_result is None:
            stop_reason = "cancel_unconfirmed"
        if stop_reason != "cancel_unconfirmed":
            self.active_turn_id = None
            if self.guardian_client is not None:
                try:
                    self.guardian_client.complete_turn(turn_id)
                except Exception:
                    logger.warning("guardian complete_turn failed for turn %s", turn_id, exc_info=True)

        response_text, thought_text = _extract_update_texts(updates_collected)
        if not response_text and isinstance(final_result, dict):
            for _key in ("response_text", "output", "text", "response", "message"):
                _val = final_result.get(_key)
                if isinstance(_val, str) and _val:
                    response_text = _val
                    break

        update_meta = _extract_update_metadata(updates_collected)
        session_failure = _extract_session_failure(updates_collected)
        inspect_info = self.guardian_client.inspect()
        receipt = {
            "turn_id": turn_id,
            "session_id": target_sess_id,
            "turn_index": self.turns_count,
            "elapsed_s": round(turn_elapsed, 4),
            "stop_reason": stop_reason,
            "result": final_result,
            "response_text": response_text,
            "thought_text": thought_text,
            "session_failure": session_failure,
            "message_ids": update_meta["message_ids"],
            "last_message_id": update_meta["last_message_id"],
            "narration_segments": update_meta["narration_segments"],
            "client_callbacks": list(self._turn_callbacks),
            "updates_count": len(updates_collected),
            "token_usage": _extract_token_usage(final_result),
            "tool_call_errors": _extract_tool_call_errors(updates_collected),
            "child_pid": inspect_info.get("child_pid"),
            "child_create_time": inspect_info.get("child_create_time"),
            "launch_count": inspect_info.get("launch_count"),
            "active_processes": inspect_info.get("active_processes"),
        }

        if persist_receipt:
            self.save_turn_receipt(receipt)
        return receipt

    def save_turn_receipt(self, receipt: dict[str, Any]) -> None:
        turn_file = self.run_dir / f"turn_receipt_{int(receipt['turn_index'])}.json"
        safe_receipt = _redact_audit_value(receipt)
        turn_file.write_text(json.dumps(safe_receipt, indent=2), encoding="utf-8")

    def close(self) -> dict[str, Any]:
        """Close only with positive tree evidence; retain owners for retry on unknown."""
        previous = getattr(self, "_close_receipt", None)
        if self.guardian_client is None and self.server is None and previous:
            return dict(previous)
        inspect_info = {}
        errors = []
        proof = None
        if self.guardian_client:
            try:
                inspect_info = self.guardian_client.inspect()
            except Exception as exc:
                errors.append(f"inspect: {type(exc).__name__}: {exc}")
            try:
                proof = self.guardian_client.close_session()
            except Exception as exc:
                errors.append(f"IPC close: {type(exc).__name__}: {exc}")
        if self.server:
            try:
                # Local owner remains authoritative even if the IPC connection failed.
                proof = self.server.close()
            except Exception as exc:
                errors.append(f"owner close: {type(exc).__name__}: {exc}")
                proof = None
        no_launch = self.server is None and self.guardian_client is None and previous is None
        verified = no_launch or (isinstance(proof, dict)
                                 and proof.get("cleanup_state") == "verified"
                                 and proof.get("complete_tree") is True)
        if verified:
            if self.server is not None:
                self._closed_stderr_tail = self.read_stderr_tail()
            if self.guardian_client:
                try:
                    self.guardian_client.disconnect()
                except Exception as exc:
                    errors.append(f"disconnect: {type(exc).__name__}: {exc}")
                self.guardian_client = None
            self.server = None
        close_receipt = {
            "session_id": self.session_id,
            "total_turns": self.turns_count,
            "child_pid": inspect_info.get("child_pid"),
            "child_create_time": inspect_info.get("child_create_time"),
            "launch_count": inspect_info.get("launch_count"),
            "closed_at": time.time(),
            "cleanup_state": "verified" if verified else "unknown",
            "complete_tree": verified,
            "stop_confirmed": verified,
            "active_processes": proof.get("active_processes") if isinstance(proof, dict) else None,
            "errors": errors,
        }
        self._close_receipt = close_receipt
        close_file = self.run_dir / "session_close_receipt.json"
        close_file.write_text(json.dumps(close_receipt, indent=2), encoding="utf-8")
        return close_receipt
