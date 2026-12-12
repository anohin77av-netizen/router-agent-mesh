"""Centralized idempotent HandoffAdapter bridging Gemini ingress surfaces to Agent Mesh.

Single Execution Authority invariant:
- ExecutionManager + TaskService (+ Windows Job Object) own all processes, attempts,
  deadlines, cancellations, and verified cleanup state.
- External surfaces (Web Gemini, Desktop MCP, Desktop UI) never spawn their own schedulers
  or shell processes; they submit strictly through HandoffAdapter.
"""

from __future__ import annotations

import atexit
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import dataclass, replace
import hashlib
import inspect
import json
import math
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import sys
import threading
import time
from typing import Any, Callable

from .bus_clocks import MAX_EXECUTION_BUDGET_S, validate_budget
from .events import redact_secrets
from .execution import ExecutionManager
from .qwen_shell_transport import MAX_COMMAND_LENGTH, estimate_wrapped_length
from .session_modes import (
    DEFAULT_DELEGATE_INLINE_BYTES,
    DeliveryDriver,
    DeliveryProbeResult,
    HistoryCheckResult,
    NativeAcpDeliveryDriver,
    READONLY_SESSION_TEMPLATES,
    TERMINAL_HANDOFF_STATUSES,
    VALID_BUSY_POLICIES,
    VALID_SESSION_OPERATIONS,
    compact_delegate_output,
    get_profile_session_capabilities,
    validate_session_id,
)
from .task_service import TaskService

VALID_SURFACES = frozenset({"web_gemini", "desktop_mcp", "desktop_ui", "cli"})
_REPO_DSH_HEADLESS = (Path(__file__).resolve().parent.parent / "scripts" / "dsh_headless.py").resolve()
_DSH_LEAF_TEMPLATE: list[str] = (
    [sys.executable, str(_REPO_DSH_HEADLESS), "--json", "{prompt}"]
    if _REPO_DSH_HEADLESS.is_file()
    else [sys.executable, "-m", "agent_mesh.dsh_headless", "--json", "{prompt}"]
)
_NATIVE_ACP_PROFILE_IDS = frozenset({"agy_acp", "grok_acp", "codex_acp", "claude_acp", "qwen_acp"})
_FORBIDDEN_AGY_SETTINGS_KEYS = frozenset(
    {
        "allowwrite",
        "allow_write",
        "dangerouslyskippermissions",
        "dangerously_skip_permissions",
        "autoapprove",
        "auto_approve",
    }
)
READONLY_LEAF_TEMPLATES: dict[str, list[str]] = {
    "agy": [
        "agy",
        "--mode",
        "plan",
        "--sandbox",
        "--output-format",
        "stream-json",
        "--print-timeout",
        "{print_timeout}",
        "-p",
        "{prompt}",
    ],
    "codex": [
        "codex",
        "exec",
        "-s",
        "read-only",
        "--json",
        "--skip-git-repo-check",
        "--",
        "{prompt}",
    ],
    "grok": [
        "grok",
        "--tools",
        "read_file,grep,list_dir",
        "--max-turns",
        "15",
        "--reasoning-effort",
        "medium",
        "--output-format",
        "streaming-json",
        "--disable-web-search",
        "--no-subagents",
        "--prompt-file",
        "{payload_file}",
    ],
    "qwen": ["qwen", "--approval-mode", "plan", "--output-format", "json", "--max-subagent-depth", "1", "-p", "{prompt}"],
    "dsh": list(_DSH_LEAF_TEMPLATE),
}
WRITE_LEAF_TEMPLATES: dict[str, list[str]] = {
    "codex": ["codex", "exec", "-s", "workspace-write", "--json", "--skip-git-repo-check", "--", "{prompt}"],
    "grok": [
        "grok",
        "--max-turns",
        "35",
        "--reasoning-effort",
        "high",
        "--output-format",
        "streaming-json",
        "--disable-web-search",
        "--no-subagents",
        "--prompt-file",
        "{payload_file}",
    ],
    "agy": [
        "agy",
        "--mode",
        "accept-edits",
        "--sandbox",
        "--output-format",
        "stream-json",
        "--print-timeout",
        "{print_timeout}",
        "-p",
        "{prompt}",
    ],
    "dsh": list(_DSH_LEAF_TEMPLATE),
    "qwen": [
        "qwen", "--approval-mode", "auto-edit", "--output-format", "json", "--max-subagent-depth", "1",
        "-p", "{prompt}",
    ],
}
_VALID_GROK_REASONING_EFFORTS = frozenset({"medium", "high"})
_VALID_GROK_OUTPUT_FORMATS = frozenset({"streaming-json", "stream-json"})
_GROK_MAX_TURNS_CEILING = 60
_AGY_AUTO_STREAM_INPUT_CHARS = 6000
_FORBIDDEN_WRITE_TOKENS = frozenset(
    {
        "--dangerously-skip-permissions",
        "--full-auto",
        "shell=true",
        "--write",
        "--edit",
    }
)


class HandoffError(RuntimeError):
    """Base error for HandoffAdapter."""


class HandoffConflictError(HandoffError):
    """Raised when an idempotency_key is reused with a different request payload."""


class HandoffWorkspaceError(PermissionError):
    """Raised when a caller attempts to access a handoff from another workspace."""


class HandoffNotFoundError(KeyError):
    """Raised when ingress_handoff_id does not exist."""


class HandoffValidationError(ValueError):
    """Raised when request fields violate safety or schema constraints."""


@dataclass(frozen=True)
class HandoffRequest:
    idempotency_key: str
    workspace_id: str
    source_surface: str
    agent: str
    prompt: str
    cwd: str | Path | None = None
    browser_conversation_id: str | None = None
    deadline_s: float = 120.0
    read_only: bool = True
    expect_json: bool = True
    exec_argv: tuple[str, ...] | None = None
    metadata: dict[str, Any] | None = None
    operation: str = "start"
    target_session_id: str | None = None
    on_busy: str = "reject"
    queue_ttl_s: float | None = None
    launch_profile: str | None = None


def _canonical_sha256(req: HandoffRequest, resolved_cwd: Path) -> str:
    payload = {
        "source_surface": req.source_surface,
        "workspace_id": req.workspace_id,
        "agent": req.agent,
        "prompt": req.prompt,
        "read_only": bool(req.read_only),
        "expect_json": bool(req.expect_json),
        "cwd": str(resolved_cwd),
        "browser_conversation_id": req.browser_conversation_id or "",
        "exec_argv": list(req.exec_argv) if req.exec_argv else None,
        "operation": (req.operation or "start").lower().strip(),
        "target_session_id": req.target_session_id or "",
        "on_busy": (req.on_busy or "reject").lower().strip(),
        "launch_profile": req.launch_profile or "",
    }
    encoded = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _unwrap_win32_cmd_wrapper(cmd_path: str) -> list[str]:
    """Resolve Windows .cmd/.bat wrappers without CreateProcessW failure or cmd.exe quoting hazards."""
    path = Path(cmd_path)
    if os.name != "nt" or path.suffix.lower() not in {".cmd", ".bat"}:
        return [cmd_path]

    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        content = ""

    # 1. Standard npm shim: "%_prog%" "%dp0%\node_modules\..." %*
    m = re.search(r'"%dp0%[\\/](node_modules[\\/][^"]+)"', content, flags=re.IGNORECASE)
    if m:
        entry_js = (path.parent / m.group(1)).resolve()
        local_node = path.parent / "node.exe"
        node_exe = str(local_node) if local_node.exists() else (shutil.which("node") or "node")
        if entry_js.exists():
            return [node_exe, str(entry_js)]

    # 2. PowerShell-backed launcher shim (e.g. cursor-agent.cmd -> cursor-agent.ps1)
    ps1_sibling = path.with_suffix(".ps1")
    if ps1_sibling.exists():
        ps_exe = (
            shutil.which("powershell.exe")
            or shutil.which("powershell")
            or str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe")
        )
        return [ps_exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(ps1_sibling)]

    # 3. Generic cmd fallback
    comspec = os.environ.get("COMSPEC") or shutil.which("cmd.exe") or "cmd.exe"
    return [comspec, "/d", "/c", cmd_path]


_ALWAYS_FORBIDDEN_AGY_SETTINGS_KEYS = frozenset(
    {"hooks", "mcpservers", "subagents", "maxsubagentdepth", "exec", "command", "shell"}
)
_READONLY_FORBIDDEN_AGY_SETTINGS_KEYS = frozenset(
    {
        "allowwrite",
        "dangerouslyskippermissions",
        "autoapprove",
        "bypasspermissions",
        "skippermissions",
        "permissions",
        "permissionmode",
        "approvalmode",
        "write",
        "edited",
    }
)


def _norm_agy_setting_key(key: str) -> str:
    return re.sub(r"[-_\s]", "", str(key)).casefold()


def _validate_agy_settings_recursive(node: Any, *, read_only: bool) -> None:
    if isinstance(node, str) and "\x00" in node:
        raise HandoffValidationError("agy settings must not contain NUL bytes")
    if isinstance(node, Mapping):
        for key, val in node.items():
            if not isinstance(key, str) or not key.strip():
                raise HandoffValidationError("agy settings keys must be non-empty strings")
            if "\x00" in key:
                raise HandoffValidationError("agy settings must not contain NUL bytes")
            nk = _norm_agy_setting_key(key)
            if nk in _ALWAYS_FORBIDDEN_AGY_SETTINGS_KEYS:
                raise HandoffValidationError(f"forbidden agy setting key: {key!r}")
            if nk == "depth":
                if isinstance(val, bool) or not isinstance(val, (int, str)):
                    raise HandoffValidationError("agy settings depth must be integer <= 1")
                try:
                    dv = int(val) if isinstance(val, int) else int(val.strip())
                except ValueError as exc:
                    raise HandoffValidationError(f"invalid agy settings depth: {val!r}") from exc
                if dv < 0 or dv > 1:
                    raise HandoffValidationError("agy settings depth violates MK4 recursion limit (<= 1)")
            if read_only:
                if nk in _READONLY_FORBIDDEN_AGY_SETTINGS_KEYS:
                    raise HandoffValidationError(f"forbidden write setting {key!r} in read_only agy launch")
                if nk == "sandbox" and (
                    val is False
                    or val is None
                    or val == 0
                    or not isinstance(val, (bool, str))
                    or (isinstance(val, str) and val.strip().casefold() in {"", "false", "0", "off", "no", "none", "disabled"})
                ):
                    raise HandoffValidationError("agy settings cannot disable sandbox in read_only mode")
                if nk == "mode" and (not isinstance(val, str) or val.strip().casefold() != "plan"):
                    raise HandoffValidationError("agy settings.mode must be 'plan' in read_only mode")
            _validate_agy_settings_recursive(val, read_only=read_only)
    elif isinstance(node, (list, tuple)):
        for item in node:
            _validate_agy_settings_recursive(item, read_only=read_only)


def _mk7_redact_fallback(text: str) -> str:
    cleaned = redact_secrets(text)
    for pat, repl in (
        (r"(-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE)-----[\s\S]*?-----END [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE)-----)", "[REDACTED]"),
        (r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b", "[REDACTED]"),
        (r"\bAIza[0-9A-Za-z\-_]{25,}\b|\bAKIA[0-9A-Z]{16}\b", "[REDACTED]"),
        (r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b", "[REDACTED]"),
        (r"\bsk-[A-Za-z0-9\-_]{10,}\b", "[REDACTED_KEY]"),
        (r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{8,}", r"\1[REDACTED]"),
        (r"([A-Za-z][A-Za-z0-9+.-]*://[^/\s:@]+:)([^/\s@]+)(@)", r"\1[REDACTED]\3"),
        (r"(?i)(['\"]?(?:api[_-]?key|password|passwd|secret|token|private[_-]?key)['\"]?\s*[:=]\s*['\"]?)([^\s'\",;}{]{6,})", r"\1[REDACTED]"),
    ):
        cleaned = re.sub(pat, repl, cleaned)
    return cleaned


def _build_agy_settings_args(raw_settings: Any, *, read_only: bool) -> list[str]:
    if not isinstance(raw_settings, Mapping) or not raw_settings:
        raise HandoffValidationError("agy settings must be a non-empty JSON object mapping")
    _validate_agy_settings_recursive(raw_settings, read_only=read_only)
    try:
        from scripts.agy_protocol import build_session_settings_args

        return build_session_settings_args(raw_settings, read_only=read_only)
    except ImportError:
        pass
    except Exception as exc:
        raise HandoffValidationError(str(exc)) from exc
    try:
        serialized = json.dumps(dict(raw_settings), ensure_ascii=False, separators=(",", ":"), sort_keys=True, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise HandoffValidationError(f"agy settings is not valid JSON: {exc}") from exc
    if "\x00" in serialized:
        raise HandoffValidationError("agy settings must not contain NUL bytes")
    if _mk7_redact_fallback(serialized) != serialized:
        raise HandoffValidationError("agy settings must not contain secret-like material")
    if len(serialized.encode("utf-8")) > 16384:
        raise HandoffValidationError("agy settings exceeds 16384B limit")
    return ["--settings", serialized]


def _build_agy_stream_input(prompt: str) -> bytes:
    try:
        from scripts.agy_protocol import build_stream_input

        return build_stream_input(prompt)
    except ImportError:
        message = {
            "event": "user",
            "message": {"role": "user", "content": [{"type": "text", "text": prompt}]},
        }
        return (json.dumps(message, ensure_ascii=False) + "\n").encode("utf-8")


def _resolve_agy_options(
    agent: str,
    metadata: dict[str, Any] | None,
    *,
    read_only: bool,
) -> tuple[list[str], bool]:
    if agent != "agy" or not isinstance(metadata, dict):
        return [], False
    settings_args: list[str] = []
    raw_settings = metadata.get("settings") if metadata.get("settings") is not None else metadata.get("agy_settings")
    if raw_settings is not None:
        settings_args = _build_agy_settings_args(raw_settings, read_only=read_only)
    raw_fmt = metadata.get("input_format")
    use_stream = bool(metadata.get("stream_json_input"))
    if raw_fmt is not None:
        norm_fmt = str(raw_fmt).strip().lower()
        if norm_fmt not in {"text", "stream-json"}:
            raise HandoffValidationError(f"unsupported agy input_format: {raw_fmt!r}")
        if norm_fmt == "stream-json":
            use_stream = True
    return settings_args, use_stream


def _resolve_grok_options(
    agent: str,
    metadata: dict[str, Any] | None,
    *,
    read_only: bool,
) -> tuple[str | None, int | None, str | None, str | None]:
    """Validate optional grok overrides: (reasoning_effort, max_turns, tools, output_format)."""
    if agent != "grok" or not isinstance(metadata, dict):
        return None, None, None, None
    effort: str | None = None
    raw_effort = metadata.get("reasoning_effort")
    if raw_effort is not None:
        norm_effort = str(raw_effort).strip().lower()
        if norm_effort not in _VALID_GROK_REASONING_EFFORTS:
            raise HandoffValidationError(
                f"invalid grok metadata.reasoning_effort={raw_effort!r}; "
                f"expected one of {sorted(_VALID_GROK_REASONING_EFFORTS)}"
            )
        effort = norm_effort
    max_turns: int | None = None
    raw_turns = metadata.get("max_turns")
    if raw_turns is not None:
        if (
            isinstance(raw_turns, bool)
            or not isinstance(raw_turns, int)
            or not (1 <= raw_turns <= _GROK_MAX_TURNS_CEILING)
        ):
            raise HandoffValidationError(
                f"invalid grok metadata.max_turns={raw_turns!r}; "
                f"expected int in 1..{_GROK_MAX_TURNS_CEILING}"
            )
        max_turns = raw_turns
    tools: str | None = None
    raw_tools = metadata.get("tools")
    if raw_tools is not None:
        if read_only:
            raise HandoffValidationError(
                "metadata.tools override is forbidden for read_only grok launches"
            )
        cleaned_tools = str(raw_tools).strip()
        if not cleaned_tools or any(ch.isspace() or ch in ";&|" for ch in cleaned_tools):
            raise HandoffValidationError(f"invalid grok metadata.tools={raw_tools!r}")
        tools = cleaned_tools
    out_fmt: str | None = None
    raw_fmt = metadata.get("output_format")
    if raw_fmt is not None:
        norm_fmt = str(raw_fmt).strip().lower()
        if norm_fmt not in _VALID_GROK_OUTPUT_FORMATS:
            raise HandoffValidationError(
                f"invalid grok metadata.output_format={raw_fmt!r}; "
                f"expected one of {sorted(_VALID_GROK_OUTPUT_FORMATS)}"
            )
        out_fmt = norm_fmt
    return effort, max_turns, tools, out_fmt


def _parse_delegate_inline_budget(metadata: dict[str, Any] | None) -> int | None:
    if not isinstance(metadata, dict) or "max_inline_bytes" not in metadata:
        return None
    raw_budget = metadata.get("max_inline_bytes")
    if raw_budget is None:
        return None
    if isinstance(raw_budget, bool):
        raise HandoffValidationError("metadata.max_inline_bytes must be a positive integer")
    if isinstance(raw_budget, int):
        parsed = raw_budget
    elif isinstance(raw_budget, str):
        stripped = raw_budget.strip()
        if not stripped:
            raise HandoffValidationError("metadata.max_inline_bytes must be a positive integer")
        try:
            parsed = int(stripped, 10)
        except ValueError as exc:
            raise HandoffValidationError(
                f"invalid metadata.max_inline_bytes: {raw_budget!r}"
            ) from exc
    else:
        raise HandoffValidationError(f"invalid metadata.max_inline_bytes: {raw_budget!r}")
    if parsed <= 0:
        raise HandoffValidationError("metadata.max_inline_bytes must be > 0")
    return max(256, min(parsed, 16384))


def _apply_delegate_compaction(parsed_obj: Any, metadata: dict[str, Any] | None) -> Any:
    if not isinstance(parsed_obj, dict) or not isinstance(metadata, dict):
        return parsed_obj
    compact_opt = bool(metadata.get("compact_output"))
    parsed_budget = _parse_delegate_inline_budget(metadata)
    if not compact_opt and parsed_budget is None:
        return parsed_obj
    budget = DEFAULT_DELEGATE_INLINE_BYTES if parsed_budget is None else parsed_budget
    objective = str(metadata.get("compaction_objective") or "")
    out = dict(parsed_obj)
    latest_report: dict[str, Any] | None = None
    for text_key in ("reply_text", "text", "response", "output"):
        val = out.get(text_key)
        if isinstance(val, str) and len(val.encode("utf-8")) > budget:
            report = compact_delegate_output(val, max_bytes=budget, objective=objective)
            out[text_key] = report["pruned_text"]
            if latest_report is None:
                latest_report = {k: v for k, v in report.items() if k != "pruned_text"}
    if latest_report is not None:
        out["compaction"] = latest_report
    return out


def _extract_json_payload(raw_text: str) -> dict[str, Any] | None:
    inner = raw_text.strip()
    if not inner:
        return None
    if inner.startswith("```"):
        lines = inner.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        inner = "\n".join(lines).strip()
    try:
        obj = json.loads(inner)
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        return None


_TEXT_BLOCK_TYPES = frozenset({"text", "output_text"})


def _join_text_blocks(content: Any) -> str | None:
    """Collect text/output_text blocks. A plain string is returned as-is."""
    if isinstance(content, str):
        return content
    if not isinstance(content, list):
        return None
    parts: list[str] = []
    for block in content:
        if not isinstance(block, dict):
            continue
        if block.get("type") not in _TEXT_BLOCK_TYPES:
            continue
        text = block.get("text")
        if isinstance(text, str):
            parts.append(text)
    if not parts:
        return None
    return "\n".join(parts)


def _extract_text_candidate(event: dict[str, Any]) -> str | None:
    if event.get("type") in {"thinking", "thought", "reasoning"}:
        return None
    for key in ("response", "result", "text"):
        if isinstance(event.get(key), str):
            return str(event[key])
    nested_res = event.get("result")
    if isinstance(nested_res, dict):
        for key in ("response", "result", "text", "output", "message"):
            if isinstance(nested_res.get(key), str):
                return str(nested_res[key])
    item = event.get("item")
    if isinstance(item, dict):
        if isinstance(item.get("text"), str):
            return str(item["text"])
        blocked = _join_text_blocks(item.get("content"))
        if blocked is not None:
            return blocked
    blocked = _join_text_blocks(event.get("content"))
    if blocked is not None:
        return blocked
    msg = event.get("message")
    if isinstance(msg, dict):
        if isinstance(msg.get("content"), str):
            return str(msg["content"])
        blocked = _join_text_blocks(msg.get("content"))
        if blocked is not None:
            return blocked
    return None


def _readonly_exec_tokens(exec_argv: tuple[str, ...] | list[str] | None) -> set[str]:
    """Normalize exec_argv only: `--flag=value` contributes the flag, `-w` is `--write`."""
    tokens: set[str] = set()
    for raw in exec_argv or ():
        if not isinstance(raw, str):
            continue
        low = raw.lower()
        tokens.add(low)
        flag, sep, _value = low.partition("=")
        if sep:
            tokens.add(flag)
        if flag == "-w":
            tokens.add("--write")
    return tokens


def _extract_event_session_id(obj: Any) -> tuple[str, str] | None:
    if not isinstance(obj, dict):
        return None
    for k in ("provider_session_id", "conversation_id", "session_id", "sessionId", "thread_id"):
        val = obj.get(k)
        if isinstance(val, str) and val.strip():
            return k, val.strip()
    for nested_key, fallback_key in (("thread", "thread_id"), ("session", "session_id")):
        nested = obj.get(nested_key)
        if isinstance(nested, dict):
            val = nested.get("id")
            if isinstance(val, str) and val.strip():
                return fallback_key, val.strip()
    res = obj.get("result")
    if isinstance(res, dict):
        return _extract_event_session_id(res)
    return None


def _extract_session_id_from_parsed(parsed_obj: Any) -> str | None:
    found = _extract_event_session_id(parsed_obj)
    return found[1] if found is not None else None


def _extract_structured_payload(event: dict[str, Any]) -> dict[str, Any] | None:
    """Return pre-validated schema output from grok (`structuredOutput`) or agy (`result.structured_output`)."""
    for key in ("structuredOutput", "structured_output"):
        candidate = event.get(key)
        if isinstance(candidate, dict) and candidate:
            return candidate
    res = event.get("result")
    if isinstance(res, dict):
        for key in ("structured_output", "structuredOutput"):
            candidate = res.get(key)
            if isinstance(candidate, dict) and candidate:
                return candidate
    return None


def _parse_dsh_ndjson_events(
    events: list[dict[str, Any]],
    parsed: dict[str, Any],
) -> tuple[bool, dict[str, Any], str | None]:
    if _extract_event_session_id(parsed) is None:
        for ev in events:
            found = _extract_event_session_id(ev)
            if found is not None:
                parsed[found[0]] = found[1]
                break

    if any(ev.get("type") == "error" for ev in events):
        return False, parsed, "executor emitted a DSH error event"

    final_events = [ev for ev in events if ev.get("type") == "final"]
    if len(final_events) != 1:
        return False, parsed, "incomplete DSH NDJSON output: missing terminal final event"
    final_ev = final_events[0]

    reason = final_ev.get("reason")
    if reason is not None:
        if isinstance(reason, dict):
            kind = str(reason.get("kind") or reason.get("status") or "").strip().lower()
            if kind and kind != "completed":
                return False, parsed, f"executor terminal reason.kind={kind}"
        elif isinstance(reason, str):
            kind = reason.strip().lower()
            if kind and kind != "completed":
                return False, parsed, f"executor terminal reason={kind}"

    status_val = str(final_ev.get("status") or parsed.get("status") or "").strip().lower()
    if status_val in {"error", "failed"}:
        return False, parsed, f"executor reported status={status_val}"

    struct_obj = _extract_structured_payload(final_ev)
    raw_final_text = final_ev.get("text")
    final_text = raw_final_text if isinstance(raw_final_text, str) and raw_final_text.strip() else ""
    text_chunks = [
        ev["text"]
        for ev in events
        if ev.get("type") == "text" and isinstance(ev.get("text"), str)
    ]
    joined_text = "".join(text_chunks)

    reply_text: str | None = None
    if final_text:
        reply_text = final_text
    elif joined_text.strip():
        reply_text = joined_text
    elif struct_obj is not None:
        reply_text = json.dumps(struct_obj, ensure_ascii=False)

    envelope_obj = struct_obj
    if envelope_obj is None and reply_text is not None:
        envelope_obj = _extract_json_payload(reply_text)

    if reply_text is None and envelope_obj is None:
        return False, parsed, "empty DSH terminal response"

    if envelope_obj is not None:
        parsed["envelope"] = envelope_obj
    if reply_text is not None:
        parsed["reply_text"] = reply_text
    return True, parsed, None


def extract_dsh_ndjson_result(raw_stdout: bytes | str) -> tuple[bool, dict[str, Any], str | None] | None:
    """Parse multiline DSH `--json` NDJSON if present; returns None for plain non-JSON output."""
    text = raw_stdout.decode("utf-8", errors="replace").strip() if isinstance(raw_stdout, bytes) else str(raw_stdout).strip()
    if not text:
        return None
    events: list[dict[str, Any]] = []
    try:
        top = json.loads(text)
        if isinstance(top, dict):
            events = [top]
        elif isinstance(top, list):
            events = [item for item in top if isinstance(item, dict)]
    except json.JSONDecodeError:
        for line in text.splitlines():
            clean = line.strip()
            if not clean.startswith("{"):
                continue
            try:
                cand = json.loads(clean)
            except json.JSONDecodeError:
                continue
            if isinstance(cand, dict):
                events.append(cand)
    if not events:
        return None
    dsh_types = {"session", "status", "thinking", "tool_call", "tool_result", "text", "final", "error"}
    if not any(ev.get("type") in dsh_types for ev in events):
        return None
    return _parse_dsh_ndjson_events(events, dict(events[-1]))


def _parse_agent_response(
    raw_stdout: bytes,
    *,
    expect_json: bool,
    require_agy_terminal: bool = False,
) -> tuple[bool, Any, str | None]:
    text = raw_stdout.decode("utf-8", errors="replace").strip()
    if not text:
        if expect_json:
            return False, None, "empty response from executor"
        return True, {"text": ""}, None
    if not expect_json:
        return True, {"text": text}, None

    events: list[dict[str, Any]] = []
    try:
        top = json.loads(text)
        if isinstance(top, dict):
            events = [top]
        elif isinstance(top, list):
            events = [item for item in top if isinstance(item, dict)]
            if not events:
                return False, None, "executor JSON array contains no event objects"
        else:
            return False, None, "executor JSON response must be an object or event list"
    except json.JSONDecodeError:
        for line in text.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                cand = json.loads(line)
                if isinstance(cand, dict):
                    events.append(cand)
            except json.JSONDecodeError:
                continue
        if not events:
            return False, None, "invalid JSON response from executor"

    parsed = dict(events[-1])
    ev_types = {ev.get("type") for ev in events if isinstance(ev.get("type"), str)}
    is_dsh_stream = (
        "final" in ev_types
        or "thinking" in ev_types
        or any(ev.get("type") == "status" and isinstance(ev.get("phase"), str) for ev in events)
        or (
            any(ev.get("type") == "session" and "sessionId" in ev for ev in events)
            and not (ev_types & {"end", "result", "turn.completed"})
        )
    )
    if is_dsh_stream:
        return _parse_dsh_ndjson_events(events, parsed)

    reply_text: str | None = None
    envelope_obj: dict[str, Any] | None = None
    for ev in reversed(events):
        if envelope_obj is None:
            struct_obj = _extract_structured_payload(ev)
            if struct_obj is not None:
                envelope_obj = struct_obj
        cand_text = _extract_text_candidate(ev)
        if cand_text is None:
            if envelope_obj is not None and reply_text is not None:
                break
            continue
        if isinstance(parsed.get("response"), str) and not cand_text.strip():
            return False, parsed, "empty nested response from executor"
        if reply_text is None and cand_text.strip():
            reply_text = cand_text
        if envelope_obj is None:
            inner_obj = _extract_json_payload(cand_text)
            if inner_obj is not None:
                envelope_obj = inner_obj
        if envelope_obj is not None and reply_text is not None:
            break
    if envelope_obj is not None:
        parsed["envelope"] = envelope_obj
    if reply_text is not None:
        parsed["reply_text"] = reply_text

    # Preserve session/thread metadata across stream events (e.g. codex thread.started)
    if _extract_event_session_id(parsed) is None:
        for ev in events:
            found = _extract_event_session_id(ev)
            if found is not None:
                parsed[found[0]] = found[1]
                break

    if isinstance(parsed.get("response"), str) and not parsed["response"].strip():
        return False, parsed, "empty nested response from executor"
    nested_res = parsed.get("result")
    if isinstance(nested_res, dict):
        if isinstance(nested_res.get("response"), str) and not nested_res["response"].strip():
            return False, parsed, "empty nested response from executor"
        nested_status = str(nested_res.get("status") or "").lower()
        if nested_status in {"error", "failed"}:
            return False, parsed, f"executor reported status={nested_status}"
    status_val = str(parsed.get("status") or "").lower()
    if status_val in {"error", "failed"}:
        return False, parsed, f"executor reported status={status_val}"
    agy_events = {ev.get("event") for ev in events if isinstance(ev.get("event"), str)}
    if require_agy_terminal or (agy_events & {"init", "step_update", "error", "result"}):
        if any(ev.get("event") == "error" for ev in events):
            return False, parsed, "executor emitted an error event"
        if events[-1].get("event") != "result" or sum(1 for ev in events if ev.get("event") == "result") != 1:
            return False, parsed, "incomplete AGY stream-json output: missing terminal result event"
        term_res = events[-1].get("result")
        if not isinstance(term_res, dict):
            return False, parsed, "invalid AGY terminal result payload"
        term_status = str(term_res.get("status") or "").lower()
        if term_status != "success":
            return False, parsed, f"executor terminal status={term_status or 'missing'}"
        if not str(term_res.get("response") or "").strip() and not (
            term_res.get("structured_output") or term_res.get("structuredOutput")
        ):
            return False, parsed, "empty AGY terminal response"
    return True, parsed, None


_HANDOFF_BINDING_MIGRATIONS: tuple[tuple[str, str], ...] = (
    ("operation", "TEXT NOT NULL DEFAULT 'start'"),
    ("target_session_id", "TEXT"),
    ("parent_session_id", "TEXT"),
    ("delivery_state", "TEXT NOT NULL DEFAULT 'accepted'"),
    ("on_busy", "TEXT NOT NULL DEFAULT 'reject'"),
    ("queue_expires_at", "REAL"),
    ("provider_dedup_guaranteed", "INTEGER NOT NULL DEFAULT 0"),
    ("sending_started_at", "REAL"),
    ("delivered_at", "REAL"),
    ("delivery_confirmed", "INTEGER NOT NULL DEFAULT 0"),
    ("delivery_message_id", "TEXT"),
    ("completed_at", "REAL"),
    ("launch_profile", "TEXT"),
    ("cwd", "TEXT"),
    ("prompt_text", "TEXT"),
    ("reconcile_reason", "TEXT"),
)


def _row_get(row: sqlite3.Row, key: str, default: Any = None) -> Any:
    try:
        return row[key]
    except (IndexError, KeyError):
        return default


def _session_key(workspace_id: str, agent: str, provider_session_id: str) -> str:
    return f"{workspace_id}\0{agent}\0{provider_session_id}"


class HandoffAdapter:
    """Durable, idempotent handoff gateway sitting strictly on top of TaskService."""

    def __init__(
        self,
        state_dir: str | Path,
        workspace: str | Path,
        *,
        task_service: TaskService | None = None,
        execution_manager: ExecutionManager | None = None,
        provider: str = "direct",
        supervisor: Any = None,
        allow_custom_argv: bool = False,
        trusted_readonly_argv: tuple[tuple[str, ...], ...] = (),
        max_workers: int = 4,
        max_inflight: int | None = None,
        delivery_drivers: dict[str, DeliveryDriver] | None = None,
    ) -> None:
        self.state_dir = Path(state_dir).resolve()
        self.workspace = Path(workspace).resolve()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.workspace.mkdir(parents=True, exist_ok=True)
        if self.state_dir == self.workspace or self.state_dir.is_relative_to(self.workspace):
            raise HandoffValidationError("state_dir must reside outside the execution workspace")

        self.execution_manager = execution_manager or ExecutionManager(
            state_dir=self.state_dir,
            workspace=self.workspace,
            provider=provider,
            supervisor=supervisor,
        )
        self.task_service = task_service or TaskService(
            state_dir=self.state_dir,
            workspace=self.workspace,
            execution_manager=self.execution_manager,
        )
        self.db_path = self.state_dir / "handoff.sqlite3"
        self.allow_custom_argv = bool(allow_custom_argv)
        # Only the adapter owner can authorize an exact custom read-only command.
        self._trusted_readonly_argv = frozenset(trusted_readonly_argv)

        if type(max_workers) is not int or max_workers < 1:
            raise HandoffValidationError("max_workers must be an int >= 1")
        inflight_limit = max_workers if max_inflight is None else max_inflight
        if type(inflight_limit) is not int or inflight_limit < 1:
            raise HandoffValidationError("max_inflight must be an int >= 1")
        self._max_workers = max_workers
        self._max_inflight = inflight_limit
        self._executor = ThreadPoolExecutor(max_workers=self._max_workers, thread_name_prefix="handoff")
        atexit.register(self._shutdown_executor)

        self._lock = threading.RLock()
        self._cond = threading.Condition(self._lock)
        self._session_cond = threading.Condition(self._lock)
        self._inflight: dict[str, Any] = {}
        self._reconciling: set[str] = set()
        self._cancel_events: dict[str, threading.Event] = {}
        self._session_active: dict[tuple[str, str, str], str] = {}
        self._delivery_drivers: dict[str, DeliveryDriver] = {
            k.lower().strip(): v for k, v in (delivery_drivers or {}).items()
        }
        self._auto_acp_drivers: dict[tuple[str, tuple[str, ...]], NativeAcpDeliveryDriver] = {}
        self._auto_acp_guards: dict[frozenset[str], Any] = {}
        self._init_db()

    def _allowed_workspace_roots(self) -> tuple[Path, ...]:
        roots: list[Path] = [self.workspace]
        for raw in os.getenv("ADDITIONAL_PROJECT_ROOTS", "").split(os.pathsep):
            clean = raw.strip()
            if not clean:
                continue
            try:
                extra = Path(clean).resolve()
            except OSError:
                continue
            if extra.exists() and extra.is_dir() and extra not in roots:
                roots.append(extra)
        return tuple(roots)

    def _default_acp_guard(self) -> Any:
        from .acp_contract_guard import AcpContractGuard, resolve_acp_native_allowlist

        allowlist = resolve_acp_native_allowlist()
        with self._lock:
            guard = self._auto_acp_guards.get(allowlist)
            if guard is None:
                guard = AcpContractGuard(
                    state_dir=self.state_dir,
                    repo_root=Path(__file__).resolve().parents[1],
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
        from .session_modes import PROFILE_SESSION_CAPABILITIES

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

    def _shutdown_executor(self) -> None:
        try:
            self._executor.shutdown(wait=False, cancel_futures=True)
        except Exception:
            return

    def _await_worker(self, worker: Any, timeout: float) -> None:
        if worker is None:
            return
        result = getattr(worker, "result", None)
        if callable(result):
            try:
                result(timeout=timeout)
            except Exception:
                return
            return
        join = getattr(worker, "join", None)
        if callable(join):
            join(timeout=timeout)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=10000")
        return conn

    def _init_db(self) -> None:
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute(
                    """
                    CREATE TABLE IF NOT EXISTS handoff_bindings (
                        ingress_handoff_id TEXT PRIMARY KEY,
                        idempotency_key TEXT NOT NULL UNIQUE,
                        payload_sha256 TEXT NOT NULL,
                        mesh_task_id TEXT NOT NULL UNIQUE,
                        workspace_id TEXT NOT NULL,
                        source_surface TEXT NOT NULL,
                        browser_conversation_id TEXT,
                        agent_session_id TEXT,
                        agent TEXT NOT NULL,
                        status TEXT NOT NULL,
                        result_json TEXT,
                        error_cause TEXT,
                        created_at REAL NOT NULL,
                        updated_at REAL NOT NULL
                    )
                    """
                )
                existing_cols = {
                    row["name"]
                    for row in db.execute("PRAGMA table_info(handoff_bindings)").fetchall()
                }
                for col_name, col_def in _HANDOFF_BINDING_MIGRATIONS:
                    if col_name not in existing_cols:
                        db.execute(
                            f"ALTER TABLE handoff_bindings ADD COLUMN {col_name} {col_def}"
                        )
                db.execute(
                    "CREATE INDEX IF NOT EXISTS idx_handoff_ws ON handoff_bindings (workspace_id, updated_at DESC)"
                )
                db.execute(
                    """
                    CREATE TABLE IF NOT EXISTS mesh_sessions (
                        session_key TEXT PRIMARY KEY,
                        provider_session_id TEXT NOT NULL,
                        workspace_id TEXT NOT NULL,
                        agent TEXT NOT NULL,
                        launch_profile TEXT NOT NULL,
                        cwd TEXT NOT NULL,
                        parent_session_id TEXT,
                        created_by_task_id TEXT NOT NULL,
                        last_task_id TEXT NOT NULL,
                        status TEXT NOT NULL DEFAULT 'active',
                        created_at REAL NOT NULL,
                        updated_at REAL NOT NULL,
                        UNIQUE(workspace_id, agent, provider_session_id)
                    )
                    """
                )
                db.execute(
                    "CREATE INDEX IF NOT EXISTS idx_mesh_sessions_ws ON mesh_sessions (workspace_id, updated_at DESC)"
                )
                db.execute(
                    "CREATE INDEX IF NOT EXISTS idx_mesh_sessions_pid ON mesh_sessions (provider_session_id)"
                )
                db.execute("COMMIT")
            except BaseException:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                raise

    @staticmethod
    def _session_row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "provider_session_id": row["provider_session_id"],
            "workspace_id": row["workspace_id"],
            "agent": row["agent"],
            "launch_profile": row["launch_profile"],
            "cwd": row["cwd"],
            "parent_session_id": row["parent_session_id"],
            "created_by_task_id": row["created_by_task_id"],
            "last_task_id": row["last_task_id"],
            "status": row["status"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def register_session(
        self,
        *,
        workspace_id: str,
        agent: str,
        provider_session_id: str,
        cwd: str | Path,
        launch_profile: str = "",
        parent_session_id: str | None = None,
        task_id: str = "external",
    ) -> dict[str, Any]:
        if not workspace_id or not workspace_id.strip():
            raise HandoffValidationError("workspace_id is required")
        agent_key = (agent or "").lower().strip()
        if not agent_key:
            raise HandoffValidationError("agent is required")
        try:
            clean_sid = validate_session_id(provider_session_id)
        except ValueError as exc:
            raise HandoffValidationError(str(exc)) from exc
        resolved_cwd = Path(cwd).resolve()
        if (
            not resolved_cwd.exists()
            or not resolved_cwd.is_dir()
            or not any(resolved_cwd.is_relative_to(root) for root in self._allowed_workspace_roots())
        ):
            raise HandoffValidationError(f"cwd must exist inside workspace {self.workspace}")
        clean_parent: str | None = None
        if parent_session_id:
            try:
                clean_parent = validate_session_id(parent_session_id)
            except ValueError as exc:
                raise HandoffValidationError(str(exc)) from exc

        now = time.time()
        s_key = _session_key(workspace_id, agent_key, clean_sid)
        eff_profile = launch_profile or agent_key
        with self._lock:
            with closing(self._connect()) as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    other = db.execute(
                        "SELECT * FROM mesh_sessions WHERE provider_session_id = ? AND workspace_id != ? LIMIT 1",
                        (clean_sid, workspace_id),
                    ).fetchone()
                    if other is not None:
                        db.execute("ROLLBACK")
                        raise HandoffWorkspaceError("session already bound to another workspace")
                    db.execute(
                        """
                        INSERT INTO mesh_sessions (
                            session_key, provider_session_id, workspace_id, agent,
                            launch_profile, cwd, parent_session_id,
                            created_by_task_id, last_task_id, status, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)
                        ON CONFLICT(session_key) DO UPDATE SET
                            launch_profile = excluded.launch_profile,
                            cwd = excluded.cwd,
                            parent_session_id = COALESCE(mesh_sessions.parent_session_id, excluded.parent_session_id),
                            last_task_id = excluded.last_task_id,
                            status = 'active',
                            updated_at = excluded.updated_at
                        """,
                        (
                            s_key,
                            clean_sid,
                            workspace_id,
                            agent_key,
                            eff_profile,
                            str(resolved_cwd),
                            clean_parent,
                            task_id,
                            task_id,
                            now,
                            now,
                        ),
                    )
                    row = db.execute(
                        "SELECT * FROM mesh_sessions WHERE session_key = ?",
                        (s_key,),
                    ).fetchone()
                    db.execute("COMMIT")
                except BaseException:
                    if db.in_transaction:
                        db.execute("ROLLBACK")
                    raise
        assert row is not None
        return self._session_row_to_dict(row)

    def get_session(
        self,
        provider_session_id: str,
        *,
        workspace_id: str,
        agent: str | None = None,
    ) -> dict[str, Any]:
        if not workspace_id or not workspace_id.strip():
            raise HandoffValidationError("workspace_id is required")
        try:
            clean_sid = validate_session_id(provider_session_id)
        except ValueError as exc:
            raise HandoffValidationError(str(exc)) from exc
        agent_key = agent.lower().strip() if agent else None
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT * FROM mesh_sessions WHERE provider_session_id = ?",
                (clean_sid,),
            ).fetchall()
        if not rows:
            raise HandoffNotFoundError(f"session not found: {clean_sid}")
        ws_rows = [r for r in rows if r["workspace_id"] == workspace_id]
        if not ws_rows:
            raise HandoffWorkspaceError("session workspace access denied")
        if agent_key:
            matched = [r for r in ws_rows if r["agent"] == agent_key]
            if not matched:
                raise HandoffValidationError(
                    f"session {clean_sid!r} belongs to agent {ws_rows[0]['agent']!r}, not {agent_key!r}"
                )
            return self._session_row_to_dict(matched[0])
        return self._session_row_to_dict(ws_rows[0])

    def list_sessions(
        self,
        workspace_id: str,
        *,
        agent: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        if not workspace_id or not workspace_id.strip():
            raise HandoffValidationError("workspace_id is required")
        with closing(self._connect()) as db:
            if agent:
                rows = db.execute(
                    "SELECT * FROM mesh_sessions WHERE workspace_id = ? AND agent = ? ORDER BY updated_at DESC LIMIT ?",
                    (workspace_id, agent.lower().strip(), int(limit)),
                ).fetchall()
            else:
                rows = db.execute(
                    "SELECT * FROM mesh_sessions WHERE workspace_id = ? ORDER BY updated_at DESC LIMIT ?",
                    (workspace_id, int(limit)),
                ).fetchall()
        return [self._session_row_to_dict(r) for r in rows]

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

        allowed_roots = self._allowed_workspace_roots()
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

    def _row_to_receipt(
        self,
        row: sqlite3.Row,
        *,
        deduplicated: bool = False,
        include_task: bool = True,
    ) -> dict[str, Any]:
        mesh_task_id = str(row["mesh_task_id"])
        task = self.task_service.get_task(mesh_task_id) if include_task else None
        result_obj = json.loads(row["result_json"]) if row["result_json"] else None
        agent_sid = row["agent_session_id"]
        receipt: dict[str, Any] = {
            "ingress_handoff_id": row["ingress_handoff_id"],
            "idempotency_key": row["idempotency_key"],
            "mesh_task_id": mesh_task_id,
            "workspace_id": row["workspace_id"],
            "source_surface": row["source_surface"],
            "browser_conversation_id": row["browser_conversation_id"],
            "agent_session_id": agent_sid,
            "provider_session_id": agent_sid,
            "agent": row["agent"],
            "operation": _row_get(row, "operation", "start") or "start",
            "target_session_id": _row_get(row, "target_session_id"),
            "parent_session_id": _row_get(row, "parent_session_id"),
            "launch_profile": _row_get(row, "launch_profile"),
            "cwd": _row_get(row, "cwd"),
            "delivery_state": _row_get(row, "delivery_state") or row["status"],
            "on_busy": _row_get(row, "on_busy", "reject") or "reject",
            "queue_expires_at": _row_get(row, "queue_expires_at"),
            "provider_dedup_guaranteed": bool(_row_get(row, "provider_dedup_guaranteed", 0)),
            "sending_started_at": _row_get(row, "sending_started_at"),
            "delivered_at": _row_get(row, "delivered_at"),
            "delivery_confirmed": bool(_row_get(row, "delivery_confirmed", 0)),
            "delivery_message_id": _row_get(row, "delivery_message_id"),
            "completed_at": _row_get(row, "completed_at"),
            "reconcile_reason": _row_get(row, "reconcile_reason"),
            "status": row["status"],
            "deduplicated": deduplicated,
            "result": result_obj,
            "error_cause": row["error_cause"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }
        if task is not None:
            receipt["mesh_state"] = task.get("state")
            receipt["mesh_outcome"] = task.get("outcome")
            receipt["cli_exit"] = task.get("cli_exit")
            receipt["stop_confirmed"] = bool(task.get("stop_confirmed"))
            receipt["cleanup_state"] = task.get("cleanup_state")
            attempt = task.get("attempt") or {}
            receipt["attempt_nonce"] = attempt.get("nonce")
            receipt["job_name"] = attempt.get("job_name")
        return redact_secrets(receipt)

    def _load_binding(self, ingress_handoff_id: str, *, workspace_id: str) -> sqlite3.Row:
        if not workspace_id or not workspace_id.strip():
            raise HandoffValidationError("workspace_id is required")
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT * FROM handoff_bindings WHERE ingress_handoff_id = ?",
                (ingress_handoff_id,),
            ).fetchone()
        if row is None:
            raise HandoffNotFoundError(f"handoff not found: {ingress_handoff_id}")
        if row["workspace_id"] != workspace_id:
            raise HandoffWorkspaceError("workspace access denied")
        return row

    def _find_binding_by_key(self, idempotency_key: str) -> sqlite3.Row | None:
        with closing(self._connect()) as db:
            return db.execute(
                "SELECT * FROM handoff_bindings WHERE idempotency_key = ?",
                (idempotency_key,),
            ).fetchone()

    def _validate_existing_binding(
        self,
        existing: sqlite3.Row,
        req: HandoffRequest,
        payload_sha: str,
    ) -> None:
        if existing["workspace_id"] != req.workspace_id:
            raise HandoffWorkspaceError("workspace access denied for idempotency_key")
        if existing["payload_sha256"] != payload_sha:
            raise HandoffConflictError(
                f"idempotency_key conflict for {req.idempotency_key!r}: payload differs"
            )

    def _mark_binding_sending(self, ingress_handoff_id: str) -> float:
        now = time.time()
        with self._lock:
            with closing(self._connect()) as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute(
                    """
                    UPDATE handoff_bindings
                       SET status = 'running',
                           delivery_state = 'sending',
                           sending_started_at = COALESCE(sending_started_at, ?),
                           updated_at = ?
                     WHERE ingress_handoff_id = ?
                    """,
                    (now, now, ingress_handoff_id),
                )
                db.execute("COMMIT")
        return now

    def _mark_binding_waiting(self, ingress_handoff_id: str) -> None:
        now = time.time()
        with self._lock:
            with closing(self._connect()) as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute(
                    """
                    UPDATE handoff_bindings
                       SET status = 'running',
                           delivery_state = 'waiting_for_session',
                           sending_started_at = NULL,
                           updated_at = ?
                     WHERE ingress_handoff_id = ?
                    """,
                    (now, ingress_handoff_id),
                )
                db.execute("COMMIT")

    def _mark_delivered_cb(self, ingress_handoff_id: str) -> Callable[[str | None, dict[str, Any] | None], None]:
        def _on_delivered(message_id: str | None, _meta: dict[str, Any] | None = None) -> None:
            now = time.time()
            with self._lock:
                with closing(self._connect()) as db:
                    db.execute("BEGIN IMMEDIATE")
                    db.execute(
                        """
                        UPDATE handoff_bindings
                           SET delivery_state = 'delivered',
                               delivery_confirmed = 1,
                               delivered_at = COALESCE(delivered_at, ?),
                               delivery_message_id = COALESCE(?, delivery_message_id),
                               updated_at = ?
                         WHERE ingress_handoff_id = ?
                        """,
                        (now, message_id, now, ingress_handoff_id),
                    )
                    db.execute("COMMIT")

        return _on_delivered

    def _finish_binding_and_task(
        self,
        *,
        ingress_handoff_id: str,
        mesh_task_id: str,
        final_status: str,
        delivery_state: str,
        final_result: dict[str, Any] | None = None,
        final_error: str | None = None,
        agent_session_id: str | None = None,
        parent_session_id: str | None = None,
        delivery_confirmed: int | None = None,
        delivered_at: float | None = None,
        delivery_message_id: str | None = None,
        completed_at: float | None = None,
        reconcile_reason: str | None = None,
        cli_exit: int | None = None,
        envelope_valid: bool = False,
        cleanup_verified: bool = False,
        defer_task_finish: bool = False,
    ) -> None:
        if not defer_task_finish:
            task_state = (
                "canceled"
                if final_status == "canceled"
                else ("completed" if final_status == "completed" else "failed")
            )
            cur_task = self.task_service.get_task(mesh_task_id) or {}
            if cur_task.get("outcome") not in {"completed", "failed", "canceled"}:
                self.task_service.finish_task(
                    mesh_task_id,
                    state=task_state,
                    artifact={"handoff_result": final_result, "status": final_status},
                    transport_status="ok" if final_status == "completed" else "error",
                    cli_exit=cli_exit,
                    envelope_valid=envelope_valid,
                    error_cause=final_error,
                    cleanup_verified=cleanup_verified,
                )

        now = time.time()
        with self._lock:
            with closing(self._connect()) as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute(
                    """
                    UPDATE handoff_bindings
                       SET status = ?,
                           delivery_state = ?,
                           result_json = COALESCE(?, result_json),
                           error_cause = ?,
                           agent_session_id = COALESCE(?, agent_session_id),
                           parent_session_id = COALESCE(?, parent_session_id),
                           delivery_confirmed = COALESCE(?, delivery_confirmed),
                           delivered_at = COALESCE(?, delivered_at),
                           delivery_message_id = COALESCE(?, delivery_message_id),
                           completed_at = COALESCE(?, completed_at),
                           reconcile_reason = COALESCE(?, reconcile_reason),
                           updated_at = ?
                     WHERE ingress_handoff_id = ?
                    """,
                    (
                        final_status,
                        delivery_state,
                        json.dumps(final_result, ensure_ascii=False) if final_result is not None else None,
                        final_error,
                        agent_session_id,
                        parent_session_id,
                        delivery_confirmed,
                        delivered_at,
                        delivery_message_id,
                        completed_at,
                        reconcile_reason,
                        now,
                        ingress_handoff_id,
                    ),
                )
                db.execute("COMMIT")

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
                            if (operation == "deliver_existing" and getattr(active_drv, "supports_dedup", False))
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
                        if session_key is not None and self._session_active.get(session_key) == ingress_handoff_id:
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

    def start_session(
        self,
        req: HandoffRequest,
        *,
        wait: bool = True,
        on_complete: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        return self.submit_handoff(replace(req, operation="start"), wait=wait, on_complete=on_complete)

    def resume_session(
        self,
        req: HandoffRequest,
        *,
        wait: bool = True,
        on_complete: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        return self.submit_handoff(replace(req, operation="resume"), wait=wait, on_complete=on_complete)

    def fork_session(
        self,
        req: HandoffRequest,
        *,
        wait: bool = True,
        on_complete: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        return self.submit_handoff(replace(req, operation="fork"), wait=wait, on_complete=on_complete)

    def deliver_existing(
        self,
        req: HandoffRequest,
        *,
        wait: bool = True,
        on_complete: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        return self.submit_handoff(
            replace(req, operation="deliver_existing"), wait=wait, on_complete=on_complete
        )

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
                        target_session_id, cwd=cwd, workspace_id=workspace_id,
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
                rec = self.task_service.note_execution_started(mesh_task_id, attempt, int(pid), int(create_time))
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
            if stdin_bytes is not None and "stdin_bytes" in inspect.signature(self.execution_manager.execute).parameters:
                exec_kwargs["stdin_bytes"] = stdin_bytes
            res = self.execution_manager.execute(argv, **exec_kwargs)
            cli_exit = res.exit_code
            ex = dict(res.execution or {})
            cleanup_verified = ex.get("cleanup_state") == "verified" and ex.get("complete_tree") is True
            task_snapshot = self.task_service.get_task(mesh_task_id) or {}

            if cancel_event.is_set() or task_snapshot.get("cancel_requested") or ex.get("outcome") == "canceled":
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
                            final_error = (
                                f"session resume ID mismatch: expected {req.target_session_id!r}, got {observed_sid!r}"
                            )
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
                            final_error = (
                                f"fork returned parent session id unchanged: {observed_sid!r}"
                            )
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
        if drv is None or not callable(getattr(drv, "start_session", None)) or not callable(
            getattr(drv, "resume_session", None)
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
        payload = _apply_delegate_compaction(send_res.result or {"provider_session_id": observed_sid}, req.metadata)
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
            already_delivered = bool(send_res.delivered or int(_row_get(current, "delivery_confirmed", 0) or 0) == 1)

            if send_res.busy and not already_delivered:
                if on_busy == "queue" and queue_expires_at is not None and time.time() < queue_expires_at and not cancel_event.is_set():
                    with self._lock:
                        if session_key is not None and self._session_active.get(session_key) == ingress_handoff_id:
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
                    final_error="canceled_after_delivery" if already_delivered else (send_res.error_cause or "task canceled"),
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
                        final_result=redact_secrets(send_res.result or {"provider_session_id": str(target_sid)}),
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

    def process_start_count(self, mesh_task_id: str) -> int:
        events = self.task_service.get_mesh_events(task_id=mesh_task_id)
        return sum(1 for e in events if getattr(e, "kind", None) == "execution_started")
