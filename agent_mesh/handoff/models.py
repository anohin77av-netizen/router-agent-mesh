"""Handoff requests, validation helpers and CLI options."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import sys
from typing import Any

from ..gateway.cli_options import (
    _ALWAYS_FORBIDDEN_AGY_SETTINGS_KEYS as _ALWAYS_FORBIDDEN_AGY_SETTINGS_KEYS,
    _READONLY_FORBIDDEN_AGY_SETTINGS_KEYS as _READONLY_FORBIDDEN_AGY_SETTINGS_KEYS,
    _gateway_agy_settings_args as _shared_agy_settings_args,
    _gateway_agy_stream_input as _build_agy_stream_input,  # noqa: F401
    _mk7_redact_fallback as _mk7_redact_fallback,
    _norm_agy_key as _norm_agy_setting_key,  # noqa: F401
    _validate_agy_settings_recursive as _shared_validate_agy_settings,
)
from ..session_modes import (
    DEFAULT_DELEGATE_INLINE_BYTES,
    compact_delegate_output,
)


VALID_SURFACES = frozenset({"web_gemini", "desktop_mcp", "desktop_ui", "cli"})
_REPO_DSH_HEADLESS = (Path(__file__).resolve().parents[2] / "scripts" / "dsh_headless.py").resolve()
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
    "qwen": [
        "qwen",
        "--approval-mode",
        "plan",
        "--output-format",
        "json",
        "--max-subagent-depth",
        "1",
        "-p",
        "{prompt}",
    ],
    "dsh": list(_DSH_LEAF_TEMPLATE),
}
WRITE_LEAF_TEMPLATES: dict[str, list[str]] = {
    "codex": ["codex", "exec", "-s", "workspace-write", "--no-subagents", "--json", "--skip-git-repo-check", "--", "{prompt}"],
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
        "qwen",
        "--approval-mode",
        "auto-edit",
        "--output-format",
        "json",
        "--max-subagent-depth",
        "1",
        "-p",
        "{prompt}",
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
            or str(
                Path(os.environ.get("SystemRoot", r"C:\Windows"))
                / "System32"
                / "WindowsPowerShell"
                / "v1.0"
                / "powershell.exe"
            )
        )
        return [ps_exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(ps1_sibling)]

    # 3. Generic cmd fallback
    comspec = os.environ.get("COMSPEC") or shutil.which("cmd.exe") or "cmd.exe"
    return [comspec, "/d", "/c", cmd_path]


def _validate_agy_settings_recursive(node: Any, *, read_only: bool) -> None:
    _shared_validate_agy_settings(
        node,
        read_only=read_only,
        exc_cls=HandoffValidationError,
        readonly_label="read_only",
    )


def _build_agy_settings_args(raw_settings: Any, *, read_only: bool) -> list[str]:
    return _shared_agy_settings_args(
        raw_settings,
        read_only=read_only,
        exc_cls=HandoffValidationError,
        readonly_label="read_only",
        limit_label="16384B limit",
    )


def _resolve_agy_options(
    agent: str,
    metadata: dict[str, Any] | None,
    *,
    read_only: bool,
) -> tuple[list[str], bool]:
    if agent != "agy" or not isinstance(metadata, dict):
        return [], False
    settings_args: list[str] = []
    raw_settings = (
        metadata.get("settings") if metadata.get("settings") is not None else metadata.get("agy_settings")
    )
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
                f"invalid grok metadata.max_turns={raw_turns!r}; expected int in 1..{_GROK_MAX_TURNS_CEILING}"
            )
        max_turns = raw_turns
    tools: str | None = None
    raw_tools = metadata.get("tools")
    if raw_tools is not None:
        if read_only:
            raise HandoffValidationError("metadata.tools override is forbidden for read_only grok launches")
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
            raise HandoffValidationError(f"invalid metadata.max_inline_bytes: {raw_budget!r}") from exc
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


def _row_get(row: sqlite3.Row, key: str, default: Any = None) -> Any:
    try:
        return row[key]
    except (IndexError, KeyError):
        return default


def _session_key(workspace_id: str, agent: str, provider_session_id: str) -> str:
    return f"{workspace_id}\0{agent}\0{provider_session_id}"
