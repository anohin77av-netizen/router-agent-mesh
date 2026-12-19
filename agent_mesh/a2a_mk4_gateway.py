"""A2A Protocol v1.0 JSON-RPC 2.0 Gateway backed by QwenServeSupervisor (MK4).

Exposes:
- ``GET /.well-known/agent-card.json`` and ``GET /agent-card.json``
- ``GET /health`` (MK7-safe supervisor snapshot)
- ``POST /`` or ``POST /a2a/v1`` (JSON-RPC 2.0: ``message/send``, ``tasks/send``,
  ``tasks/get``, ``tasks/cancel``, ``tasks/wait_any``; skill ``delegate_acp_session``)
- ``POST /mcp`` (JSON-RPC 2.0 MCP tools: task delegation and protected board/inbox)
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from concurrent.futures import Future
from contextlib import nullcontext
from datetime import datetime, timezone
from http.client import HTTPConnection, HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import asyncio
from functools import partial
import hashlib
import importlib
import inspect
import ipaddress
import json
import os
from pathlib import Path
import posixpath
import re
import secrets
import shutil
import sys
import threading
import time
from typing import Any
from urllib.parse import parse_qs, urlsplit

from agent_mesh.bus_clocks import MAX_EXECUTION_BUDGET_S, validate_budget
from agent_mesh.a2a_versions import dispatch_a2a
from agent_mesh.bus_config import ScopedTokenRegistry, _has_scope, write_private_file
from agent_mesh.events import EventProvenance, redact_secrets
from agent_mesh.worker_telemetry import WorkerRun, observe_acp
from agent_mesh.verification import WorktreeLease, WorktreeLeaseBusyError, verify_tests
from agent_mesh.bus_lifecycle import (
    authorize,
    owner_key_for_token,
    sign_hop,
    verify_hop,
)
from agent_mesh.deterministic_dispatcher import (
    get_process_create_time,
    is_same_live_process,
    kill_verified_process_tree,
    snapshot_process_tree,
)
from agent_mesh.qwen_serve_supervisor import (
    QwenTransportError,
)
from agent_mesh.qwen_shell_transport import (
    MAX_COMMAND_LENGTH,
    estimate_wrapped_length,
)
from agent_mesh.task_service import TaskService
from agent_mesh.worktree_isolation import GitWorktreeManager

PROJECT_ROOT = Path(__file__).resolve().parents[1]
_MESH_META_METHODS = frozenset({
    "mesh.catalog_index", "mesh.capability_schema", "mesh.exposed_tools", "mesh.invoke",
})
_MODULAR_CALL_METHODS = frozenset({"mesh.invoke", "mesh/invoke", "tools/call"})
_STAGE_CONTROL_METHODS = {
    alias: handler
    for action, handler in (
        ("slot", "stage_slot"), ("request", "request_stage_capability"),
        ("assign", "assign_stage_kit"), ("get", "get_stage_kit"),
        ("history", "stage_kit_history"), ("advise", "advise_stage_budget"),
    )
    for alias in (f"mesh.stage_kit.{action}", f"mesh/stage_kit/{action}")
}

_INVOCATION_METADATA_KEYS = frozenset({
    "stage_task_id", "board_task_id", "session_id",
    "allowed_modules", "authority_epoch", "correlation_id", "explicit_user_opt_in",
    "idempotency_key", "permit_id", "staging_id", "preview_token", "approval_token",
    "worktree_path", "workspace_id", "task_id", "antigravity.google/root_conversation_id",
    "root_conversation_id", "rootConversationId", "tool_call_id", "toolCallId",
})

__all__ = [
    "MK4A2AGateway",
    "build_agent_card",
    "get_process_create_time",
    "is_same_live_process",
    "kill_verified_process_tree",
    "snapshot_process_tree",
]

_REPO_DSH_HEADLESS = (Path(__file__).resolve().parent.parent / "scripts" / "dsh_headless.py").resolve()
_DSH_HEADLESS_TEMPLATE: list[str] = (
    [sys.executable, str(_REPO_DSH_HEADLESS), "--json", "{prompt}"]
    if _REPO_DSH_HEADLESS.is_file()
    else [sys.executable, "-m", "agent_mesh.dsh_headless", "--json", "{prompt}"]
)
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
_ACP_SESSION_SKILL = "delegate_acp_session"
_PIPELINE_SKILL = "mesh_pipeline_run"
_ASYNC_CAPABLE_SKILLS = frozenset({_ACP_SESSION_SKILL, _PIPELINE_SKILL, "isolated_worktree_task"})
_PIPELINE_NAMES = frozenset({"cli_verify_bundle", "acp_feedback_review", "cross_review_repair"})
_ACP_PROFILES = frozenset({"codex_acp", "claude_acp", "grok_acp", "qwen_acp", "agy_acp"})
_ACP_VALID_OPERATIONS = frozenset({"start", "resume", "fork"})
_ACP_VALID_REASONING_EFFORTS = frozenset({"none", "low", "medium", "high", "xhigh", "max"})
_ACP_SUMMARY_MAX_BYTES = 1536
_ACP_MAX_FALLBACKS = 4
_ACP_SAFE_TASK_DIR_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_ACP_WORKER_OWNER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_ACP_BOARD_MCP_TOOLS: tuple[str, ...] = (
    "forum_read",
    "forum_write",
    "board_read",
    "board_summary",
    "board_post",
    "board_claim_task",
    "inbox_send",
    "inbox_lease",
    "inbox_ack",
)
_WAIT_ANY_MAX_IDS = 64
_WAIT_ANY_TERMINAL_STATES = frozenset({
    "completed", "failed", "canceled", "cancel_unconfirmed", "error", "expired",
})


def _trim_utf8(text: str, max_bytes: int) -> str:
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    marker = " …[truncated]"
    budget = max(0, max_bytes - len(marker.encode("utf-8")))
    return raw[:budget].decode("utf-8", errors="ignore") + marker


def _clean_opt_str(value: Any, field: str, *, max_len: int = 256) -> str | None:
    if value is None:
        return None
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > max_len
        or any(ch in value for ch in ("\r", "\n", "\0"))
    ):
        raise ValueError(f"{field} must be a single-line string of at most {max_len} characters")
    return value.strip()


def _bounded_float(value: Any, field: str, *, default: float, low: float, high: float) -> float:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field} must be a number")
    num = float(value)
    if num != num or num < low or num > high:
        raise ValueError(f"{field} must be within [{low}, {high}]")
    return num


def _norm_agy_key(key: str) -> str:
    return re.sub(r"[-_\s]", "", str(key)).casefold()


def _validate_agy_settings_recursive(node: Any, *, read_only: bool) -> None:
    if isinstance(node, str) and "\x00" in node:
        raise QwenTransportError("agy settings must not contain NUL bytes")
    if isinstance(node, Mapping):
        for key, val in node.items():
            if not isinstance(key, str) or not key.strip():
                raise QwenTransportError("agy settings keys must be non-empty strings")
            if "\x00" in key:
                raise QwenTransportError("agy settings must not contain NUL bytes")
            nk = _norm_agy_key(key)
            if nk in _ALWAYS_FORBIDDEN_AGY_SETTINGS_KEYS:
                raise QwenTransportError(f"forbidden agy setting key: {key!r}")
            if nk == "depth":
                if isinstance(val, bool) or not isinstance(val, (int, str)):
                    raise QwenTransportError("agy settings depth must be integer <= 1")
                try:
                    dv = int(val) if isinstance(val, int) else int(val.strip())
                except ValueError as exc:
                    raise QwenTransportError(f"invalid agy settings depth: {val!r}") from exc
                if dv < 0 or dv > 1:
                    raise QwenTransportError("agy settings depth violates MK4 recursion limit (<= 1)")
            if read_only:
                if nk in _READONLY_FORBIDDEN_AGY_SETTINGS_KEYS:
                    raise QwenTransportError(f"forbidden write setting {key!r} in read-only agy launch")
                if nk == "sandbox" and (
                    val is False
                    or val is None
                    or val == 0
                    or not isinstance(val, (bool, str))
                    or (isinstance(val, str) and val.strip().casefold() in {"", "false", "0", "off", "no", "none", "disabled"})
                ):
                    raise QwenTransportError("agy settings cannot disable sandbox in read-only mode")
                if nk == "mode" and (not isinstance(val, str) or val.strip().casefold() != "plan"):
                    raise QwenTransportError("agy settings.mode must be 'plan' in read-only mode")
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


def _gateway_agy_settings_args(raw_settings: Any, *, read_only: bool = True) -> list[str]:
    if not isinstance(raw_settings, Mapping) or not raw_settings:
        raise QwenTransportError("agy settings must be a non-empty JSON object mapping")
    _validate_agy_settings_recursive(raw_settings, read_only=read_only)
    try:
        from scripts.agy_protocol import build_session_settings_args

        return build_session_settings_args(raw_settings, read_only=read_only)
    except ImportError:
        pass
    except Exception as exc:
        raise QwenTransportError(str(exc)) from exc
    try:
        serialized = json.dumps(dict(raw_settings), ensure_ascii=False, separators=(",", ":"), sort_keys=True, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise QwenTransportError(f"agy settings is not valid JSON: {exc}") from exc
    if "\x00" in serialized:
        raise QwenTransportError("agy settings must not contain NUL bytes")
    if _mk7_redact_fallback(serialized) != serialized:
        raise QwenTransportError("agy settings must not contain secret-like material")
    if len(serialized.encode("utf-8")) > 16384:
        raise QwenTransportError("agy settings exceeds inline limit (16384 B)")
    return ["--settings", serialized]


def _gateway_agy_stream_input(prompt: str) -> bytes:
    try:
        from scripts.agy_protocol import build_stream_input

        return build_stream_input(prompt)
    except ImportError:
        message = {
            "event": "user",
            "message": {"role": "user", "content": [{"type": "text", "text": prompt}]},
        }
        return (json.dumps(message, ensure_ascii=False) + "\n").encode("utf-8")


AGENT_ARGV_TEMPLATES: dict[str, list[str]] = {
    "grok": [
        "grok",
        "--output-format",
        "streaming-json",
        "--tools",
        "read_file,grep,list_dir",
        "--max-turns",
        "15",
        "--prompt-file",
        "{payload_file}",
        "--disable-web-search",
        "--no-subagents",
    ],
    "dsh": list(_DSH_HEADLESS_TEMPLATE),
    "cursor": ["cursor-agent", "-p", "--mode", "plan", "--output-format", "json", "--trust", "{prompt}"],
    "qwen": [
        "qwen",
        "--approval-mode",
        "plan",
        "--allowed-tools",
        "read_file",
        "grep",
        "glob",
        "list_directory",
        "--output-format",
        "json",
        "--max-subagent-depth",
        "1",
        "-p",
        "{prompt}",
    ],
    "claude": ["claude", "-p", "--output-format", "json", "--permission-mode", "plan", "{prompt}"],
    "agy": ["agy", "--mode", "plan", "--sandbox", "--output-format", "json", "-p", "{prompt}"],
    "codex": ["codex", "exec", "-s", "read-only", "--ephemeral", "--json", "--", "{prompt}"],
    "pytest": ["python", "-m", "pytest", "-q"],
    "ruff": ["python", "-m", "ruff", "check", "."],
}


def _extract_headless_cli_output(agent: str, stdout: str) -> tuple[str | None, dict[str, Any] | None]:
    """Best-effort extraction of readable reply & metadata from streaming/JSON CLI stdout."""
    raw = (stdout or "").strip()
    if not raw:
        return None, None

    if agent == "qwen":
        try:
            events = json.loads(raw)
        except json.JSONDecodeError:
            events = None
        if isinstance(events, list):
            result_text = None
            sid = None
            for ev in reversed(events):
                if isinstance(ev, dict):
                    if sid is None and isinstance(ev.get("session_id"), str):
                        sid = ev["session_id"]
                    if result_text is None and ev.get("type") == "result" and isinstance(ev.get("result"), str):
                        result_text = ev["result"]
            if result_text is not None:
                return result_text, ({"session_id": sid} if sid else None)

    if agent == "claude":
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            obj = None
        if isinstance(obj, dict):
            res = obj.get("result")
            if isinstance(res, str):
                meta = {}
                if isinstance(obj.get("session_id"), str):
                    meta["session_id"] = obj["session_id"]
                if "structured_output" in obj:
                    meta["structured_output"] = obj["structured_output"]
                return res, (meta or None)

    if agent == "grok":
        chunks: list[str] = []
        final_text: str | None = None
        for line in raw.splitlines():
            s = line.strip()
            if not s or not s.startswith("{"):
                continue
            try:
                ev = json.loads(s)
            except json.JSONDecodeError:
                continue
            if not isinstance(ev, dict):
                continue
            for key in ("result", "text", "content", "delta"):
                val = ev.get(key)
                if isinstance(val, str) and val:
                    if key == "result":
                        final_text = val
                    else:
                        chunks.append(val)
            msg = ev.get("message")
            if isinstance(msg, dict) and isinstance(msg.get("content"), str) and msg["content"]:
                chunks.append(msg["content"])
        if final_text is not None:
            return final_text, None
        if chunks:
            return "".join(chunks), None

    if agent == "codex":
        messages: list[str] = []
        for line in raw.splitlines():
            s = line.strip()
            if not s or not s.startswith("{"):
                continue
            try:
                ev = json.loads(s)
            except json.JSONDecodeError:
                continue
            if not isinstance(ev, dict):
                continue
            item = ev.get("item")
            if isinstance(item, dict) and item.get("type") == "agent_message" and isinstance(item.get("text"), str):
                messages.append(item["text"])
            elif isinstance(ev.get("msg"), dict):
                m = ev["msg"]
                if isinstance(m.get("message"), str):
                    messages.append(m["message"])
                elif isinstance(m.get("last_agent_message"), str):
                    messages.append(m["last_agent_message"])
        if messages:
            return messages[-1], None

    return None, None


def build_agent_card(host: str = "127.0.0.1", port: int = 4940) -> dict[str, Any]:
    return {
        "name": "router-v6-mk4-a2a-bus",
        "description": (
            "Router v6 Multi-Agent Bus over MK4 QwenServeSupervisor "
            "(SHA-256 demux, 8-slot concurrency, per-worktree SessionPool quarantine)."
        ),
        "url": f"http://{host}:{port}",
        "version": "1.0.0",
        "protocolVersion": "1.0",
        "supportedInterfaces": [
            {"url": f"http://{host}:{port}/a2a/v1", "protocolBinding": "JSONRPC", "protocolVersion": version}
            for version in ("1.0", "0.3")
        ],
        "capabilities": {
            "streaming": False,
            "pushNotifications": False,
            "stateTransitionHistory": True,
        },
        "defaultInputModes": ["application/json", "text/plain"],
        "defaultOutputModes": ["application/json", "text/plain"],
        "skills": [
            {
                "id": "exec_argv",
                "name": "Execute Safe Argv in Worktree",
                "description": "Execute strict argv list via MK4 demux wrapper with SHA-256 verification.",
                "tags": ["mk4", "shell", "verification"],
            },
            {
                "id": "delegate_cli_agent",
                "name": "Delegate Task to CLI Agent (Grok, Cursor, DSH, Qwen, agy)",
                "description": "Spill prompt to temporary worktree file and invoke target CLI agent safely.",
                "tags": ["a2a", "grok", "cursor", "dsh", "qwen", "agy"],
            },
            {
                "id": "isolated_worktree_task",
                "name": "Run Agent inside Fresh Git Worktree + Verification Gate",
                "description": "Create .worktrees/T_<id>, run CLI agent, run pytest verification, return git diff artifact.",
                "tags": ["worktree", "git", "verification-gate"],
            },
        ],
    }


class MK4A2AGateway:
    """Core A2A JSON-RPC 2.0 dispatcher integrated with QwenServeSupervisor."""

    def __init__(
        self,
        supervisor: Any,
        *,
        repo_root: Path = PROJECT_ROOT,
        token_registry: ScopedTokenRegistry | None = None,
        task_service: TaskService | None = None,
        state_dir: Path | None = None,
        allow_custom_argv: bool = False,
        test_runner_dispatch: Any = None,
        test_tree_observer: Any = None,
        test_backend_requires_attestation: bool = False,
        contract_hook: Any = None,
        acp_dispatcher: Any = None,
        acp_dispatcher_factory: Callable[[], Any] | None = None,
        gateway_url: str | None = None,
    ) -> None:
        # ACP sessions: ``acp_dispatcher`` is an object with ``dispatch(request)``
        # or a plain ``callable(request)``; ``acp_dispatcher_factory`` builds one
        # lazily on first use. Neither is required by existing callers.
        self.acp_dispatcher = acp_dispatcher
        self.acp_dispatcher_factory = acp_dispatcher_factory
        self._acp_dispatcher_lock = threading.Lock()
        self.gateway_url = (
            gateway_url.rstrip("/")
            if isinstance(gateway_url, str) and gateway_url.strip()
            else None
        )
        self._acp_worker_tokens_lock = threading.Lock()
        self._acp_worker_tokens: dict[str, tuple[str, Path]] = {}
        self.allow_custom_argv = allow_custom_argv
        self.test_runner_dispatch = test_runner_dispatch
        self.test_tree_observer = test_tree_observer
        self.test_backend_requires_attestation = test_backend_requires_attestation
        self.contract_hook = contract_hook
        self.supervisor = supervisor
        self.repo_root = repo_root.resolve()
        self.worktree_mgr = GitWorktreeManager(self.repo_root, self.supervisor)
        self.token_registry = token_registry or ScopedTokenRegistry(
            tokens_by_role={
                "operator": secrets.token_urlsafe(32),
                "worker": secrets.token_urlsafe(32),
                "observer": secrets.token_urlsafe(32),
            }
        )
        from agent_mesh.workspace_runtime import resolve_runtime_paths

        s_dir = state_dir or resolve_runtime_paths(workspace=self.repo_root).state_dir
        self.state_dir = s_dir
        self.task_service = task_service or TaskService(state_dir=s_dir, workspace=self.repo_root)
        self._book = self.task_service._book
        self._hop_secret = secrets.token_bytes(32)
        self._cancel_events: dict[str, threading.Event] = {}
        self._stop_locks: dict[str, threading.Lock] = {}
        self._verification_attempts: dict[str, dict[str, Any]] = {}

    def _allowed_workspace_roots(self) -> tuple[Path, ...]:
        roots: list[Path] = [self.repo_root]
        for raw in os.getenv("ADDITIONAL_PROJECT_ROOTS", "").split(os.pathsep):
            raw = raw.strip()
            if not raw:
                continue
            try:
                extra = Path(raw).resolve()
            except OSError:
                continue
            if extra.exists() and extra.is_dir() and extra not in roots:
                roots.append(extra)
        return tuple(roots)

    def _validate_cwd(self, raw_cwd: str | None) -> Path:
        target = Path(raw_cwd).resolve() if raw_cwd else self.repo_root
        if not target.exists() or not target.is_dir():
            raise QwenTransportError(f"Target cwd does not exist: {target}")
        if not any(target.is_relative_to(root) for root in self._allowed_workspace_roots()):
            raise QwenTransportError(
                f"Security policy violation: cwd {target} must be inside {self.repo_root}"
            )
        return target

    def execute_argv_skill(
        self, payload: dict[str, Any], *, execution_claimed: bool = False,
    ) -> dict[str, Any]:
        if not self.allow_custom_argv:
            raise QwenTransportError("custom argv is disabled by policy")
        argv = payload.get("argv")
        if not isinstance(argv, list) or not argv:
            raise QwenTransportError("exec_argv requires non-empty 'argv' list")
        work_dir = self._validate_cwd(payload.get("cwd"))
        deadline_s = self._check_budget(float(payload.get("deadline_s", 120.0)))
        t0 = time.monotonic()
        res = self._invoke(
            str(payload.get("_task_id") or ""), list(argv), work_dir, deadline_s,
            execution_claimed=execution_claimed,
        )
        return res.to_a2a_dict(cwd=work_dir, elapsed_s=time.monotonic() - t0)

    def delegate_cli_skill(self, payload: dict[str, Any]) -> dict[str, Any]:
        agent = str(payload.get("agent") or "qwen").lower()
        if agent not in AGENT_ARGV_TEMPLATES:
            raise QwenTransportError(f"Unsupported agent profile: {agent!r}")
        prompt = str(payload.get("prompt") or "")
        if not prompt.strip():
            raise QwenTransportError("delegate_cli_agent requires non-empty 'prompt'")
        work_dir = self._validate_cwd(payload.get("cwd"))
        deadline_s = self._check_budget(float(payload.get("deadline_s", 300.0)))

        if payload.get("read_only") is False:
            raise QwenTransportError("delegate_cli_agent enforces read_only=True")
        template = list(AGENT_ARGV_TEMPLATES[agent])
        stdin_bytes: bytes | None = None
        settings_args: list[str] = []
        if agent == "grok":
            if "--tools" not in template:
                template = [template[0], "--tools", "read_file,grep,list_dir", "--max-turns", "5", *template[1:]]
        if agent == "agy":
            raw_settings = payload.get("settings") if payload.get("settings") is not None else payload.get("agy_settings")
            if raw_settings is not None:
                settings_args = _gateway_agy_settings_args(raw_settings, read_only=True)
            raw_fmt = payload.get("input_format")
            use_stream = bool(payload.get("stream_json_input"))
            if raw_fmt is not None:
                norm_fmt = str(raw_fmt).strip().lower()
                if norm_fmt not in {"text", "stream-json"}:
                    raise QwenTransportError(f"Unsupported agy input_format: {raw_fmt!r}")
                if norm_fmt == "stream-json":
                    use_stream = True
            if use_stream:
                template = [part for part in template if part not in {"{prompt}", "-p"}]
                if "--output-format" in template:
                    out_idx = template.index("--output-format") + 1
                    if out_idx < len(template):
                        template[out_idx] = "stream-json"
                else:
                    template += ["--output-format", "stream-json"]
                if "--input-format" not in template:
                    template += ["--input-format", "stream-json"]
                stdin_bytes = _gateway_agy_stream_input(prompt)

        resolved = shutil.which(template[0]) or shutil.which(f"{template[0]}.cmd")
        if resolved:
            template[0] = resolved

        prompt_path: Path | None = None
        try:
            if any("{payload_file}" in part for part in template):
                prompt_path = work_dir / f".bus_prompt_{secrets.token_hex(4)}.txt"
                prompt_path.write_text(prompt, encoding="utf-8")
            argv: list[str] = []
            for part in template:
                val = part
                if prompt_path is not None:
                    val = val.replace("{payload_file}", str(prompt_path))
                val = val.replace("{prompt}", prompt)
                argv.append(val)
            if settings_args:
                if "-p" in argv:
                    idx_p = argv.index("-p")
                    argv = argv[:idx_p] + settings_args + argv[idx_p:]
                else:
                    argv = argv + settings_args
            wrapped_len = estimate_wrapped_length(argv)
            if wrapped_len > MAX_COMMAND_LENGTH:
                raise QwenTransportError(
                    f"Wrapped command length {wrapped_len} exceeds MAX_COMMAND_LENGTH={MAX_COMMAND_LENGTH} for agent {agent!r}"
                )
            t0 = time.monotonic()
            raw_exec_claimed = bool(payload.get("_execution_claimed"))
            res = self._invoke(
                str(payload.get("_task_id") or ""),
                argv,
                work_dir,
                deadline_s,
                stdin_bytes=stdin_bytes,
                execution_claimed=raw_exec_claimed,
            )
            out = res.to_a2a_dict(cwd=work_dir, elapsed_s=time.monotonic() - t0)
            if isinstance(out.get("stdout"), str):
                if agent == "dsh" and out.get("exitCode") == 0:
                    from agent_mesh.handoff_adapter import extract_dsh_ndjson_result

                    dsh_res = extract_dsh_ndjson_result(out["stdout"])
                    if dsh_res is not None:
                        dsh_ok, dsh_parsed, dsh_err = dsh_res
                        if not dsh_ok:
                            out["exitCode"] = 1
                            out["error"] = dsh_err or "invalid DSH NDJSON output"
                            out["output"] = ""
                            out["text"] = ""
                            if isinstance(out.get("execution"), dict):
                                out["execution"] = {**out["execution"], "outcome": "failed"}
                        else:
                            reply = dsh_parsed.get("reply_text")
                            if isinstance(reply, str):
                                out["output"] = reply
                                out["text"] = reply
                            if "envelope" in dsh_parsed:
                                out["structured_output"] = dsh_parsed["envelope"]
                            sid = dsh_parsed.get("sessionId") or dsh_parsed.get("session_id")
                            if isinstance(sid, str) and sid:
                                out["session_id"] = sid
                elif agent in {"grok", "qwen", "claude", "codex"}:
                    extracted_text, extracted_meta = _extract_headless_cli_output(agent, out["stdout"])
                    if isinstance(extracted_text, str) and extracted_text.strip():
                        if out.get("exitCode") == 0:
                            out["output"] = extracted_text
                            out["text"] = extracted_text
                        else:
                            out["partial_streaming_output"] = extracted_text
                    if isinstance(extracted_meta, dict):
                        for k, v in extracted_meta.items():
                            out.setdefault(k, v)
            if payload.get("compact_output") or payload.get("max_inline_bytes") is not None:
                from agent_mesh.session_modes import DEFAULT_DELEGATE_INLINE_BYTES, compact_delegate_output

                raw_budget = payload.get("max_inline_bytes")
                budget = (
                    DEFAULT_DELEGATE_INLINE_BYTES
                    if raw_budget is None
                    else max(256, min(int(raw_budget), 16384))
                )
                objective = str(payload.get("compaction_objective") or "")
                for key in ("stdout", "output", "text"):
                    val = out.get(key)
                    if isinstance(val, str) and len(val.encode("utf-8")) > budget:
                        report = compact_delegate_output(val, max_bytes=budget, objective=objective)
                        out[key] = report["pruned_text"]
                        out["compaction"] = {k: v for k, v in report.items() if k != "pruned_text"}
            return out
        finally:
            if prompt_path is not None:
                prompt_path.unlink(missing_ok=True)

    def isolated_worktree_skill(self, payload: dict[str, Any]) -> dict[str, Any]:
        agent = str(payload.get("agent") or "dsh").lower()
        prompt = str(payload.get("prompt") or "")
        verification = payload.get("verification")
        assigned_task_id = payload.get("_task_id")
        if verification is None:
            if not self.allow_custom_argv:
                raise QwenTransportError("custom argv is disabled by policy")
        else:
            if self.test_runner_dispatch is None or self.test_tree_observer is None:
                raise QwenTransportError("Router test verification backend is unavailable")
            if (
                payload.get("verify_argv") is not None
                or not isinstance(verification, dict)
                or verification.keys() - {"path", "filter"}
                or not isinstance(verification.get("path"), str)
                or not verification["path"].strip()
                or (verification.get("filter") is not None and not isinstance(verification["filter"], str))
            ):
                raise QwenTransportError("verification requires a test path and optional filter")
            selector = Path(verification["path"])
            if selector.is_absolute() or selector.drive or selector.root or selector.anchor or ".." in selector.parts:
                raise QwenTransportError("verification path must be relative to the assigned worktree")
            if assigned_task_id and payload.get("task_id") not in (None, assigned_task_id):
                raise QwenTransportError("verification must use the task assigned by Mesh")
        wt = self.worktree_mgr.create_task_worktree(
            agent=agent,
            task_id=assigned_task_id if verification is not None else payload.get("task_id"),
        )
        exec_mode = str(payload.get("execution_mode") or "headless").strip().lower()
        if exec_mode not in {"headless", "acp"}:
            raise QwenTransportError(f"Unsupported execution_mode: {exec_mode!r}")
        acp_profile_map = {
            "codex": "codex_acp",
            "claude": "claude_acp",
            "grok": "grok_acp",
            "qwen": "qwen_acp",
            "agy": "agy_acp",
        }
        if exec_mode == "acp" or agent in _ACP_PROFILES or agent == "claude":
            prof_id = agent if agent in _ACP_PROFILES else acp_profile_map.get(agent)
            if not prof_id:
                raise QwenTransportError(f"ACP worktree execution unsupported for agent {agent!r}")
            acp_sub_id = f"{assigned_task_id or wt.path.name}-acp"
            agent_out = self.execute_acp_session_skill(
                {
                    "profile_id": prof_id,
                    "prompt": prompt,
                    "read_only": False,
                    "worktree_path": str(wt.path),
                    "deadline_s": payload.get("deadline_s", 300.0),
                    "_task_id": acp_sub_id,
                }
            )
        else:
            agent_out = self.delegate_cli_skill(
                {
                    "agent": agent,
                    "prompt": prompt,
                    "cwd": str(wt.path),
                    "deadline_s": payload.get("deadline_s", 300.0),
                    "_task_id": assigned_task_id,
                    "_execution_claimed": bool(payload.get("_execution_claimed")),
                }
            )
        if assigned_task_id and self._execution_canceled(assigned_task_id):
            verify_out = {"disposition": "INCOMPLETE", "reason": "task_canceled"}
            verification_passed = False
            diff_artifact = self.worktree_mgr.capture_diff_artifact(wt)
        elif verification is None:
            verify_out = self.execute_argv_skill(
                {
                    "argv": payload.get("verify_argv") or ["python", "-m", "pytest", "-q"],
                    "cwd": str(wt.path),
                    "deadline_s": payload.get("verify_deadline_s", 120.0),
                    "_task_id": assigned_task_id,
                },
                execution_claimed=bool(assigned_task_id),
            )
            verification_passed = verify_out["exitCode"] == 0
            diff_artifact = self.worktree_mgr.capture_diff_artifact(wt)
        else:
            task_id = payload.get("_task_id")
            verify_out = {"disposition": "INCOMPLETE", "reason": "agent_execution_failed"}
            if agent_out["exitCode"] != 0:
                diff_artifact = self.worktree_mgr.capture_diff_artifact(wt)
            else:
                req_id = f"{task_id or wt.path.name}:tests"
                dispatch = partial(self.test_runner_dispatch, request_id=req_id)
                base_state_dir = getattr(self, "state_dir", None)
                lease_dir = (base_state_dir / "leases") if isinstance(base_state_dir, Path) else None
                try:
                    with WorktreeLease(wt.path, lease_dir=lease_dir) as lease:
                        verify_out = asyncio.run(verify_tests(
                            workspace=wt.path,
                            path=verification["path"],
                            test_filter=verification.get("filter"),
                            dispatch=dispatch,
                            observe_tree=self.test_tree_observer,
                            require_attestation=bool(getattr(self, "test_backend_requires_attestation", False)),
                            expected_request_id=req_id,
                            lease_held=True,
                            lease_id=lease.lease_id,
                        ))
                        diff_artifact = self.worktree_mgr.capture_diff_artifact(wt)
                except WorktreeLeaseBusyError:
                    verify_out = {
                        "disposition": "INCOMPLETE",
                        "reason": "worktree_lease_busy",
                        "lease_exclusive": False,
                    }
                    diff_artifact = self.worktree_mgr.capture_diff_artifact(wt)
            if task_id:
                provenance = (
                    EventProvenance.INDEPENDENTLY_VERIFIED
                    if verify_out["disposition"] == "PASS"
                    and verify_out.get("attestation") == "router_signed_receipt"
                    else EventProvenance.CLIENT_EXECUTED
                )
                self.task_service.record_mesh_event(
                    task_id=task_id,
                    kind="test_verification",
                    producer="mesh",
                    provenance=provenance,
                    payload=verify_out,
                )
            verification_passed = verify_out["disposition"] == "PASS"
        exit_code = 0 if agent_out["exitCode"] == 0 and verification_passed else 1
        execution = (
            verify_out.get("execution") if "exitCode" in verify_out
            else agent_out.get("execution")
        )
        if execution and execution.get("outcome") in {"completed", "failed"}:
            execution = {
                **execution,
                "outcome": "completed" if exit_code == 0 else "failed",
            }
        return {
            "exitCode": exit_code,
            "execution": execution,
            "agent_result": agent_out,
            "verification_result": verify_out,
            "worktree": diff_artifact,
        }

    # ------------------------------------------------------------------
    # delegate_acp_session (A2A skill)
    # ------------------------------------------------------------------
    def _normalize_acp_session_payload(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Validate a ``delegate_acp_session`` payload. Raises ValueError (-> -32602)."""
        profile_id = payload.get("profile_id")
        if not isinstance(profile_id, str) or profile_id not in _ACP_PROFILES:
            raise ValueError(f"profile_id must be one of {sorted(_ACP_PROFILES)}")
        prompt = payload.get("prompt")
        if not isinstance(prompt, str) or not prompt.strip():
            raise ValueError("delegate_acp_session requires a non-empty 'prompt'")
        mode = payload.get("mode", "sync")
        if mode not in {"sync", "async"}:
            raise ValueError("mode must be 'sync' or 'async'")
        read_only = payload.get("read_only", True)
        if not isinstance(read_only, bool):
            raise ValueError("read_only must be a boolean")
        raw_allow_fs_read = payload.get("allow_fs_read")
        if raw_allow_fs_read is not None and not isinstance(raw_allow_fs_read, bool):
            raise ValueError("allow_fs_read must be a boolean")
        allow_fs_read = True if raw_allow_fs_read is None else raw_allow_fs_read
        deadline_s = _bounded_float(
            payload.get("deadline_s"), "deadline_s",
            default=120.0, low=1e-3, high=float(MAX_EXECUTION_BUDGET_S),
        )
        session_id = _clean_opt_str(payload.get("session_id"), "session_id")
        raw_op = payload.get("operation")
        operation: str | None = None
        if raw_op is not None:
            if not isinstance(raw_op, str) or raw_op.strip().lower() not in _ACP_VALID_OPERATIONS:
                raise ValueError(f"operation must be one of {sorted(_ACP_VALID_OPERATIONS)}")
            operation = raw_op.strip().lower()
            if operation in {"resume", "fork"} and not session_id:
                raise ValueError(f"operation={operation!r} requires a non-empty 'session_id'")
        fork_message_id = _clean_opt_str(payload.get("fork_message_id"), "fork_message_id", max_len=256)
        if fork_message_id is not None:
            if operation != "fork":
                raise ValueError("fork_message_id is only valid with operation='fork'")
            if not re.fullmatch(r"[A-Za-z0-9._:@/\-]+", fork_message_id):
                raise ValueError("fork_message_id contains invalid characters")
        model_id = _clean_opt_str(payload.get("model_id"), "model_id")
        requested_mode = _clean_opt_str(payload.get("requested_mode"), "requested_mode")
        reasoning_effort = _clean_opt_str(payload.get("reasoning_effort"), "reasoning_effort")
        if reasoning_effort is not None:
            reasoning_effort = reasoning_effort.lower()
            if reasoning_effort not in _ACP_VALID_REASONING_EFFORTS:
                raise ValueError(
                    f"reasoning_effort must be one of {sorted(_ACP_VALID_REASONING_EFFORTS)}"
                )
        affinity = _clean_opt_str(payload.get("session_affinity_key"), "session_affinity_key")
        context_pack_uri = _clean_opt_str(payload.get("context_pack_uri"), "context_pack_uri", max_len=2048)
        if context_pack_uri != payload.get("context_pack_uri"):
            raise ValueError("invalid context URI")
        raw_fallbacks = payload.get("fallback_profiles")
        fallbacks: list[str] = []
        if raw_fallbacks is not None:
            if not isinstance(raw_fallbacks, list) or len(raw_fallbacks) > _ACP_MAX_FALLBACKS:
                raise ValueError(f"fallback_profiles must be a list of at most {_ACP_MAX_FALLBACKS} profiles")
            for item in raw_fallbacks:
                if not isinstance(item, str) or item not in _ACP_PROFILES:
                    raise ValueError(f"fallback profile must be one of {sorted(_ACP_PROFILES)}")
                if item != profile_id and item not in fallbacks:
                    fallbacks.append(item)
        watchdog = payload.get("watchdog")
        if watchdog is not None and not isinstance(watchdog, dict):
            raise ValueError("watchdog must be an object")
        raw_wt = payload.get("worktree_path")
        worktree_path: str | None = None
        if raw_wt is not None:
            if not isinstance(raw_wt, str) or not raw_wt.strip() or "\0" in raw_wt:
                raise ValueError("worktree_path must be a non-empty string")
            try:
                resolved = self._validate_cwd(raw_wt)
            except QwenTransportError as exc:
                raise ValueError(str(exc)) from exc
            worktree_path = str(resolved)
        if not read_only:
            # Write sessions run only inside an isolated .worktrees/T_<id> tree.
            if worktree_path is None:
                raise ValueError("WORKTREE_SCOPE_INVALID: read_only=False requires worktree_path")
            wt_path = Path(worktree_path)
            in_worktrees = any(
                wt_path.is_relative_to(root) and ".worktrees" in wt_path.relative_to(root).parts
                for root in self._allowed_workspace_roots()
            )
            if not in_worktrees:
                raise ValueError(
                    "WORKTREE_SCOPE_INVALID: read_only=False requires an isolated .worktrees/<task> path"
                )
        if any(k in payload for k in ("mcp_servers", "mcpServers", "gateway_url", "session_meta", "_meta")):
            raise ValueError("mcp_servers, gateway_url, and session_meta/_meta overrides are not allowed in delegate_acp_session")
        raw_board_mcp = payload.get("board_mcp")
        if raw_board_mcp is not None and not isinstance(raw_board_mcp, bool):
            raise ValueError("board_mcp must be a boolean")
        worker_owner_id = _clean_opt_str(payload.get("worker_owner_id"), "worker_owner_id", max_len=64)
        if worker_owner_id is not None:
            if not _ACP_WORKER_OWNER_RE.fullmatch(worker_owner_id):
                raise ValueError("worker_owner_id must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
            if self._collides_with_non_worker_owner(worker_owner_id):
                raise ValueError("worker_owner_id cannot collide with non-worker principal owner_id")
        if raw_board_mcp is False and worker_owner_id is not None:
            raise ValueError("board_mcp=False cannot be combined with worker_owner_id")
        board_mcp = bool(raw_board_mcp) if raw_board_mcp is not None else (worker_owner_id is not None)
        normalized = dict(payload)
        normalized.update(
            skill=_ACP_SESSION_SKILL,
            profile_id=profile_id,
            prompt=prompt,
            mode=mode,
            read_only=read_only,
            allow_fs_read=allow_fs_read,
            deadline_s=deadline_s,
            fallback_profiles=fallbacks,
            board_mcp=board_mcp,
        )
        for key, val in (
            ("operation", operation),
            ("session_id", session_id),
            ("fork_message_id", fork_message_id),
            ("model_id", model_id),
            ("reasoning_effort", reasoning_effort),
            ("requested_mode", requested_mode),
            ("session_affinity_key", affinity),
            ("context_pack_uri", context_pack_uri),
            ("worktree_path", worktree_path),
            ("watchdog", watchdog),
            ("worker_owner_id", worker_owner_id),
        ):
            if val is None:
                normalized.pop(key, None)
            else:
                normalized[key] = val
        return normalized

    def _collides_with_non_worker_owner(self, candidate: str) -> bool:
        return candidate in self.token_registry.non_worker_owner_ids()

    def _ensure_acp_worker_mcp_server(self, *, worker_owner_id: str) -> dict[str, Any]:
        if not self.gateway_url:
            raise ValueError("gateway_url is not configured for board_mcp")
        with self._acp_worker_tokens_lock:
            cached = self._acp_worker_tokens.get(worker_owner_id)
            if cached is not None:
                tok, token_path = cached
                if not token_path.is_file():
                    write_private_file(token_path, tok)
            else:
                tok = secrets.token_urlsafe(32)
                self.token_registry.add_token("worker", tok, owner_id=worker_owner_id)
                digest = hashlib.sha256(worker_owner_id.encode("utf-8")).hexdigest()[:24]
                token_path = (
                    Path(self.state_dir).resolve()
                    / "credentials"
                    / "acp_workers"
                    / f"{digest}.token"
                )
                write_private_file(token_path, tok)
                self._acp_worker_tokens[worker_owner_id] = (tok, token_path)
        return {
            "name": "router-bus-board",
            "command": sys.executable,
            "args": [
                "-B",
                "-m",
                "agent_mesh.router_bus_mcp_bridge",
                "--workspace",
                str(self.repo_root),
                "--state-dir",
                str(Path(self.state_dir).resolve()),
                "--gateway-url",
                self.gateway_url,
                "--role",
                "worker",
                "--token-file",
                str(token_path),
                "--board-only",
            ],
            "env": [
                {"name": "PYTHONPATH", "value": str(Path(__file__).resolve().parent.parent)},
                {"name": "MESH_ROLE", "value": "worker"},
                {"name": "MESH_LEAF", "value": "1"},
                {"name": "ROUTER_V6_DELEGATION_DEPTH", "value": "1"},
            ],
        }

    @staticmethod
    def _load_default_acp_dispatcher(repo_root: Path, state_dir: Path) -> Any:
        """Lazily build ``WarmAcpDispatcher`` if the module is importable; else None."""
        cls = None
        for mod_name in ("agent_mesh.acp_pipeline_orchestrator", "acp_pipeline_orchestrator"):
            try:
                module = importlib.import_module(mod_name)
            except ImportError:
                continue
            cls = getattr(module, "WarmAcpDispatcher", None)
            if cls is not None:
                break
        if cls is None:
            return None
        try:
            disp = cls(workspace=repo_root, repo_root=repo_root, state_dir=state_dir)
        except TypeError:
            try:
                disp = cls(workspace=repo_root, state_dir=state_dir)
            except TypeError:
                try:
                    disp = cls(repo_root=repo_root, state_dir=state_dir)
                except TypeError:
                    disp = cls()
        if getattr(disp, "write_turn", None) is None:
            guard = getattr(disp, "guard", None)
            write_fn = getattr(guard, "execute_write_turn", None)
            if callable(write_fn):
                disp.write_turn = write_fn
        return disp

    def shutdown_acp_dispatcher(self, grace_s: float = 5.0) -> None:
        try:
            disp = self.acp_dispatcher
            if disp is not None:
                shutdown_fn = getattr(disp, "shutdown", None)
                if callable(shutdown_fn):
                    try:
                        shutdown_fn(grace_s=grace_s)
                    except Exception:
                        pass
                else:
                    guard = getattr(disp, "guard", None)
                    guard_shutdown = getattr(guard, "shutdown", None)
                    if callable(guard_shutdown):
                        try:
                            guard_shutdown(grace_s=grace_s)
                        except Exception:
                            pass
        finally:
            with self._acp_worker_tokens_lock:
                for _owner, (_tok, token_path) in list(self._acp_worker_tokens.items()):
                    try:
                        token_path.unlink(missing_ok=True)
                    except OSError:
                        pass
                self._acp_worker_tokens.clear()

    def _resolve_acp_dispatcher(self) -> Callable[[dict[str, Any]], Any]:
        disp = self.acp_dispatcher
        if disp is None:
            with self._acp_dispatcher_lock:
                if self.acp_dispatcher is None:
                    if self.acp_dispatcher_factory is not None:
                        self.acp_dispatcher = self.acp_dispatcher_factory()
                    else:
                        self.acp_dispatcher = self._load_default_acp_dispatcher(
                            self.repo_root, Path(self.state_dir),
                        )
                disp = self.acp_dispatcher
        if disp is None:
            raise QwenTransportError("ACP dispatcher is unavailable")
        call = getattr(disp, "dispatch_request", None) or getattr(disp, "dispatch", None)
        if callable(call):
            return call
        if callable(disp):
            return disp
        raise QwenTransportError("ACP dispatcher has no dispatch(request) entry point")

    def _acp_artifact_path(self, task_id: str) -> Path:
        base = (Path(self.state_dir) / "artifacts" / "tasks").resolve()
        safe = task_id if _ACP_SAFE_TASK_DIR_RE.fullmatch(task_id) else (
            "t-" + hashlib.sha256(task_id.encode("utf-8")).hexdigest()[:32]
        )
        target = (base / safe).resolve()
        if not target.is_relative_to(base) or target == base:
            raise QwenTransportError("artifact path escapes the state directory")
        return target / "acp_output.md"

    def execute_acp_session_skill(self, payload: dict[str, Any], *, review: bool = False) -> dict[str, Any]:
        """Run one ACP session turn and return a compact MK6-compatible result.

        Override in tests or subclasses. The full output goes to
        ``<state_dir>/artifacts/tasks/<task_id>/acp_output.md``; only a trimmed
        summary (<= 1536 UTF-8 bytes) travels inline.
        """
        if payload.get("context_pack_uri") is not None:
            raise ValueError("unresolved context URI")
        norm = self._normalize_acp_session_payload(payload)
        task_id = str(payload.get("_task_id") or f"acp-{secrets.token_hex(8)}")
        request: dict[str, Any] = {
            "task_id": task_id,
            "profile_id": norm["profile_id"],
            "prompt": norm["prompt"],
            "read_only": norm["read_only"],
            "allow_fs_read": norm["allow_fs_read"],
            "deadline_s": norm["deadline_s"],
            "fallback_profiles": list(norm["fallback_profiles"]),
            "cwd": norm.get("worktree_path") or str(self.repo_root),
            "operation": norm.get("operation"),
            "session_id": norm.get("session_id"),
            "fork_message_id": norm.get("fork_message_id"),
            "model_id": norm.get("model_id"),
            "reasoning_effort": norm.get("reasoning_effort"),
            "requested_mode": norm.get("requested_mode"),
            "session_affinity_key": norm.get("session_affinity_key"),
            "context_pack_uri": norm.get("context_pack_uri"),
            "watchdog": norm.get("watchdog"),
            # MK4: the ACP agent is a leaf and must not open another CLI hop.
            "mk4_leaf": True,
        }
        worker_owner_id: str | None = None
        if norm.get("board_mcp"):
            raw_owner = norm.get("worker_owner_id") or (
                f"acp-{norm['profile_id']}-{norm.get('session_affinity_key') or task_id}"
            )
            worker_owner_id = re.sub(r"[^A-Za-z0-9._-]", "-", str(raw_owner))[:64]
            if not _ACP_WORKER_OWNER_RE.fullmatch(worker_owner_id):
                worker_owner_id = f"acp-worker-{secrets.token_hex(6)}"
            if self._collides_with_non_worker_owner(worker_owner_id):
                raise ValueError("worker_owner_id cannot collide with non-worker principal owner_id")
            request["board_mcp"] = True
            request["worker_owner_id"] = worker_owner_id
            request["allowed_mcp_tools"] = _ACP_BOARD_MCP_TOOLS
            if norm["profile_id"] == "qwen_acp" and request.get("requested_mode") is None:
                # Qwen plan mode blocks non-readOnly MCP tools before permission callback;
                # "default" delegates every non-readOnly call to AcpClientTools (fail-closed).
                request["requested_mode"] = "default"
            if self.gateway_url:
                request["mcp_servers"] = [
                    self._ensure_acp_worker_mcp_server(worker_owner_id=worker_owner_id)
                ]
        dispatch = self._resolve_acp_dispatcher()
        t0 = time.monotonic()
        raw = dispatch(request)
        elapsed = time.monotonic() - t0
        if not isinstance(raw, dict):
            raw = {"output": "" if raw is None else str(raw)}

        observe_acp(raw)
        text: str | None = None
        for key in ("output", "text", "stdout", "response", "summary"):
            val = raw.get(key)
            if isinstance(val, str):
                text = val
                break
        if text is None:
            text = json.dumps(raw, ensure_ascii=False, default=str)
        text = str(redact_secrets(text))

        exit_code = _as_int(raw.get("exitCode", raw.get("exit_code")))
        if exit_code is None:
            exit_code = 0 if str(raw.get("status") or "ok").lower() in {"ok", "completed", "success"} else 1
        session_id = raw.get("session_id") or raw.get("sessionId") or norm.get("session_id")
        profile_used = raw.get("profile_id") or norm["profile_id"]

        out_path = self._acp_artifact_path(task_id)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        header = (
            f"# ACP session output\n\n- task_id: {task_id}\n- profile_id: {profile_used}\n"
            f"- session_id: {session_id or ''}\n- exitCode: {exit_code}\n\n"
        )
        blob = (header + text).encode("utf-8")
        tmp_path = out_path.with_suffix(".md.tmp")
        tmp_path.write_bytes(blob)
        os.replace(tmp_path, out_path)
        digest = hashlib.sha256(blob).hexdigest()

        outcome = "completed" if exit_code == 0 else "failed"
        status = "ok" if exit_code == 0 else "error"
        raw_exec = raw.get("execution") if isinstance(raw.get("execution"), dict) else {}
        raw_complete = (
            raw_exec.get("complete_tree")
            if isinstance(raw_exec.get("complete_tree"), bool)
            else (raw.get("complete_tree") if isinstance(raw.get("complete_tree"), bool) else None)
        )
        raw_cleanup = raw_exec.get("cleanup_state") or raw.get("cleanup_state")
        stop_confirmed = (
            raw_exec.get("stop_confirmed")
            if isinstance(raw_exec.get("stop_confirmed"), bool)
            else (raw.get("stop_confirmed") if isinstance(raw.get("stop_confirmed"), bool) else None)
        )
        if raw_complete is True and stop_confirmed is not False and (
            raw_cleanup == "verified" or (raw_cleanup is None and stop_confirmed is True)
        ):
            complete_tree = True
            cleanup_state = "verified"
        elif raw_cleanup == "verified":
            complete_tree = False
            cleanup_state = "unknown"
        elif raw_cleanup in {"session_open", "not_applicable", "unverified", "unknown", "pending"}:
            complete_tree = False
            cleanup_state = str(raw_cleanup)
        else:
            complete_tree = False
            cleanup_state = "unverified"
        raw_files = raw.get("files_modified")
        files_modified = (
            [str(f) for f in raw_files if isinstance(f, str) and f.strip()][:64]
            if isinstance(raw_files, (list, tuple))
            else []
        )
        res_payload: dict[str, Any] = {
            "status": status,
            "summary": _trim_utf8(text, _ACP_SUMMARY_MAX_BYTES),
            "files_modified": files_modified,
            "action_items": [],
            "exitCode": exit_code,
            "profile_id": profile_used,
            "session_id": session_id,
            "artifact_uri": out_path.as_uri(),
            "artifact_sha256": digest,
            "elapsed_s": round(elapsed, 4),
            "execution": {"complete_tree": complete_tree, "cleanup_state": cleanup_state, "outcome": outcome},
        }
        if review:
            from .review_outcome import parse_feedback
            # Parse the full redacted response before the inline summary loses its tail.
            if (raw.get("status", "ok") not in ("ok", "completed", "success")
                    or profile_used != norm["profile_id"]
                    or raw_exec.get("outcome", "completed") != "completed"
                    or any(key in raw and _as_int(raw[key]) != 0 for key in ("exitCode", "exit_code"))):
                raise ValueError("reviewer failed or returned a different profile")
            res_payload["feedback"] = parse_feedback(text if exit_code == 0 else "")
        if raw.get("restore_method") is not None:
            res_payload["restore_method"] = raw["restore_method"]
        if raw.get("last_message_id") is not None:
            res_payload["last_message_id"] = raw["last_message_id"]
        if worker_owner_id is not None:
            res_payload["worker_owner_id"] = worker_owner_id
        return res_payload

    def _finish_acp_result(
        self, task_id: str, result_data: dict[str, Any], stop_lock: threading.Lock,
    ) -> dict[str, Any]:
        with stop_lock:
            cur = self.task_service.get_task(task_id) or {}
            if cur.get("cancel_requested"):
                state = "canceled" if cur.get("stop_confirmed") else "cancel_unconfirmed"
                execution = result_data.get("execution")
                if isinstance(execution, dict):
                    result_data["execution"] = {**execution, "outcome": "canceled"}
            else:
                state = "completed" if result_data.get("exitCode") == 0 else "failed"
            try:
                from .board_projector import project_board_event

                prof = str(result_data.get("profile_id") or result_data.get("pipeline") or "acp")
                summ = str(result_data.get("summary") or "").strip()
                project_board_event(
                    self.state_dir,
                    channel="cli:verify",
                    sender=f"acp:{prof}",
                    role="worker",
                    summary=f"[{prof}] {state}: {summ}" if summ else f"[{prof}] {state}",
                    artifact_path=result_data.get("artifact_uri"),
                    tags=["acp", prof, state],
                )
            except Exception:
                pass
            return self.task_service.finish_task(
                task_id,
                state=state,
                artifact=result_data,
                transport_status="ok",
                cli_exit=_as_int(result_data.get("exitCode")),
                envelope_valid=True,
                error_cause=None,
                require_cleanup_proof=bool(cur.get("cancel_requested")),
            )

    def execute_pipeline_run_skill(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Run a structured multi-CLI verification or cross-model review pipeline."""
        from concurrent.futures import ThreadPoolExecutor

        pipeline = str(payload.get("pipeline") or "").strip().lower()
        if pipeline not in _PIPELINE_NAMES:
            raise ValueError(f"Unsupported pipeline {pipeline!r}; expected one of {sorted(_PIPELINE_NAMES)}")
        task_id = str(payload.get("_task_id") or f"pipe-{secrets.token_hex(6)}")
        work_dir = self._validate_cwd(payload.get("worktree_path") or payload.get("cwd"))
        deadline_s = self._check_budget(float(payload.get("deadline_s", 240.0)))
        t0 = time.monotonic()

        if pipeline == "cli_verify_bundle":
            test_path = str(payload.get("test_path") or "").strip()
            test_filter = str(payload.get("test_filter") or "").strip()
            run_ruff = bool(payload.get("run_ruff", True))
            checks_run: list[dict[str, Any]] = []
            defects: list[dict[str, Any]] = []
            if test_path:
                try:
                    if not self.allow_custom_argv and self.test_runner_dispatch is not None and self.test_tree_observer is not None:
                        req_id = f"{task_id}:tests"
                        dispatch = partial(self.test_runner_dispatch, request_id=req_id)
                        base_state_dir = getattr(self, "state_dir", None)
                        lease_dir = (base_state_dir / "leases") if isinstance(base_state_dir, Path) else None
                        with WorktreeLease(work_dir, lease_dir=lease_dir) as lease:
                            vout = asyncio.run(
                                verify_tests(
                                    workspace=work_dir,
                                    path=test_path,
                                    test_filter=test_filter or None,
                                    dispatch=dispatch,
                                    observe_tree=self.test_tree_observer,
                                    require_attestation=bool(getattr(self, "test_backend_requires_attestation", False)),
                                    expected_request_id=req_id,
                                    lease_held=True,
                                    lease_id=lease.lease_id,
                                )
                            )
                        passed = vout.get("disposition") == "PASS"
                        checks_run.append({"check": "pytest", "target": test_path, "disposition": vout.get("disposition"), "passed": passed})
                        if not passed:
                            defects.append({
                                "id": "PYTEST_FAIL",
                                "severity": "HIGH",
                                "source": "pytest",
                                "file": test_path,
                                "detail": _trim_utf8(json.dumps(vout, ensure_ascii=False, default=str), 600),
                            })
                    else:
                        pytest_argv = [sys.executable, "-m", "pytest", "-q", test_path]
                        if test_filter:
                            pytest_argv.extend(["-k", test_filter])
                        res = self.execute_argv_skill(
                            {"argv": pytest_argv, "cwd": str(work_dir), "deadline_s": deadline_s, "_task_id": task_id},
                            execution_claimed=True,
                        )
                        passed = int(res.get("exitCode", 1)) == 0
                        checks_run.append({"check": "pytest", "target": test_path, "exitCode": res.get("exitCode"), "passed": passed})
                        if not passed:
                            defects.append({
                                "id": "PYTEST_FAIL",
                                "severity": "HIGH",
                                "source": "pytest",
                                "file": test_path,
                                "detail": _trim_utf8(str(res.get("output") or res.get("stdout") or res.get("stderr") or ""), 600),
                            })
                except Exception as exc:
                    checks_run.append({"check": "pytest", "target": test_path, "exitCode": 1, "passed": False})
                    defects.append({"id": "PYTEST_ERROR", "severity": "HIGH", "source": "pytest", "file": test_path, "detail": str(exc)[:300]})
            if run_ruff and self.allow_custom_argv:
                ruff_targets = payload.get("ruff_paths")
                if isinstance(ruff_targets, list) and ruff_targets:
                    clean_ruff = [str(x).strip() for x in ruff_targets if isinstance(x, str) and x.strip()][:16]
                else:
                    clean_ruff = ["."]
                ruff_argv = [sys.executable, "-m", "ruff", "check", *clean_ruff]
                try:
                    res = self.execute_argv_skill(
                        {"argv": ruff_argv, "cwd": str(work_dir), "deadline_s": min(deadline_s, 90.0), "_task_id": task_id},
                        execution_claimed=True,
                    )
                    passed = int(res.get("exitCode", 1)) == 0
                    checks_run.append({"check": "ruff", "targets": clean_ruff, "exitCode": res.get("exitCode"), "passed": passed})
                    if not passed:
                        defects.append({
                            "id": "RUFF_FAIL",
                            "severity": "MEDIUM",
                            "source": "ruff",
                            "detail": _trim_utf8(str(res.get("output") or res.get("stdout") or res.get("stderr") or ""), 600),
                        })
                except Exception as exc:
                    checks_run.append({"check": "ruff", "exitCode": 1, "passed": False})
                    defects.append({"id": "RUFF_ERROR", "severity": "MEDIUM", "source": "ruff", "detail": str(exc)[:300]})
            if not checks_run:
                raise ValueError("cli_verify_bundle requires test_path or run_ruff=True")
            all_ok = all(item["passed"] for item in checks_run)
            summary_txt = f"cli_verify_bundle: {sum(1 for c in checks_run if c['passed'])}/{len(checks_run)} checks passed"
            out_path = self._acp_artifact_path(task_id)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(
                json.dumps({"checks_run": checks_run, "defects": defects}, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            return {
                "status": "ok" if all_ok else "error",
                "verdict": "pass" if all_ok else "fail",
                "exitCode": 0 if all_ok else 1,
                "pipeline": pipeline,
                "checks_run": checks_run,
                "defects": defects,
                "summary": summary_txt,
                "files_modified": [],
                "action_items": [d["id"] for d in defects[:8]],
                "artifact_uri": out_path.as_uri(),
                "elapsed_s": round(time.monotonic() - t0, 4),
                "execution": {"complete_tree": False, "cleanup_state": "session_open", "outcome": "completed" if all_ok else "failed"},
            }

        if pipeline == "acp_feedback_review":
            prompt = str(payload.get("prompt") or "").strip()
            if not prompt:
                raise ValueError("acp_feedback_review requires non-empty 'prompt'")
            from .review_outcome import REQUEST, aggregate
            profiles = payload.get("profiles", ["qwen_acp", "codex_acp", "claude_acp", "grok_acp"])
            if (not isinstance(profiles, list) or not 1 <= len(profiles) <= 4
                    or any(not isinstance(p, str) or p not in _ACP_PROFILES for p in profiles)
                    or len(set(profiles)) != len(profiles)):
                raise ValueError("expected 1..4 distinct supported ACP profiles")

            def _run_one(prof: str) -> dict[str, Any]:
                sub_id = f"{task_id}-{prof}"
                try:
                    res = self.execute_acp_session_skill({
                        "profile_id": prof,
                        "prompt": prompt + REQUEST,
                        "fallback_profiles": [],
                        "read_only": True,
                        "worktree_path": str(work_dir),
                        "deadline_s": min(deadline_s, 180.0),
                        "_task_id": sub_id,
                    }, review=True)
                    return {"profile_id": prof, **res}
                except Exception as exc:
                    return {"profile_id": prof, "status": "error", "exitCode": 1, "summary": redact_secrets(str(exc))}

            with ThreadPoolExecutor(max_workers=len(profiles), thread_name_prefix="acp-review") as pool:
                reviews = list(pool.map(_run_one, profiles))

            decision = aggregate(reviews)
            checks_run = [
                {"profile_id": r["profile_id"], "status": r.get("status"),
                 "verdict": (r.get("feedback") or {}).get("verdict", "inconclusive"),
                 "exitCode": r.get("exitCode"), "artifact_uri": r.get("artifact_uri")}
                for r in reviews
            ]
            # Transport success is distinct from approval. wait_any also needs the verdict in summary.
            any_ok = any(r.get("status") == "ok" for r in reviews)
            out_path = self._acp_artifact_path(task_id)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps({"reviews": reviews, **decision}, ensure_ascii=False, indent=2), encoding="utf-8")
            compact_notes = [
                f"[{r['profile_id']}={r.get('status')}] {_trim_utf8(str(r.get('summary') or ''), 220)}"
                for r in reviews
            ]
            return {
                "status": "ok" if any_ok else "error",
                "exitCode": 0 if any_ok else 1,
                "pipeline": pipeline,
                "checks_run": checks_run,
                **decision,
                "summary": _trim_utf8(f"verdict={decision['verdict']} | " + " | ".join(compact_notes),
                                      _ACP_SUMMARY_MAX_BYTES),
                "files_modified": [],
                "action_items": [],
                "artifact_uri": out_path.as_uri(),
                "elapsed_s": round(time.monotonic() - t0, 4),
                "execution": {"complete_tree": False, "cleanup_state": "session_open", "outcome": "completed" if any_ok else "failed"},
            }

        # cross_review_repair
        from agent_mesh.acp_pipeline_orchestrator import CrossModelPipeline

        prompt = str(payload.get("prompt") or "").strip()
        if not prompt:
            raise ValueError("cross_review_repair requires non-empty 'prompt'")
        implement_profile = str(payload.get("implement_profile") or "codex_acp")
        review_profile = str(payload.get("review_profile") or "claude_acp")
        self._resolve_acp_dispatcher()
        assert self.acp_dispatcher is not None

        def _family(prof: str) -> str:
            low = prof.lower()
            for fam in ("codex", "claude", "grok", "qwen", "agy"):
                if fam in low:
                    return fam
            return ""

        pipe = CrossModelPipeline(state_dir=Path(self.state_dir), dispatcher=self.acp_dispatcher, model_family=_family)
        res = pipe.run(
            task_id=task_id,
            prompt=prompt,
            implement_profile=implement_profile,
            review_profile=review_profile,
            use_fork_for_repair=bool(payload.get("use_fork_for_repair", False)),
        )
        ok = res.get("status") == "ok"
        return {
            **res,
            "exitCode": 0 if ok else 1,
            "pipeline": pipeline,
            "files_modified": [],
            "action_items": [],
            "summary": _trim_utf8(json.dumps(res.get("verification") or {}, ensure_ascii=False), _ACP_SUMMARY_MAX_BYTES),
            "elapsed_s": round(time.monotonic() - t0, 4),
            "execution": {"complete_tree": False, "cleanup_state": "session_open", "outcome": "completed" if ok else "failed"},
        }

    def _run_acp_session_async(
        self,
        task_id: str,
        payload: dict[str, Any],
        stop_lock: threading.Lock,
        dispatch_ctx: Any,
        context_level: object = None,
    ) -> None:
        result_data: dict[str, Any] | None = None
        exec_error: Exception | None = None
        record: dict[str, Any] | None = None
        run = WorkerRun(AGENT_ARGV_TEMPLATES)
        try:
            skill = str(payload.get("skill") or _ACP_SESSION_SKILL)
            if skill == _PIPELINE_SKILL:
                result_data = self.execute_pipeline_run_skill(payload)
            elif skill == "isolated_worktree_task":
                result_data = self.isolated_worktree_skill({**payload, "_execution_claimed": True})
            else:
                result_data = self.execute_acp_session_skill(payload)
            record = self._finish_acp_result(task_id, result_data, stop_lock)
        except Exception as exc:  # worker must always settle the task
            exec_error = exc
            try:
                with stop_lock:
                    record = self.task_service.finish_task(
                        task_id,
                        state="failed",
                        artifact=None,
                        transport_status="error",
                        cli_exit=None,
                        envelope_valid=False,
                        error_cause=redact_secrets(str(exc)),
                    )
            except Exception:
                record = None
        finally:
            with stop_lock:
                self._cancel_events.pop(task_id, None)
                self._stop_locks.pop(task_id, None)
            run.finish(self.state_dir, task_id, payload, context_level, record, result_data, exec_error)
        if self.contract_hook is not None and dispatch_ctx is not None:
            try:
                self.contract_hook.after_dispatch(
                    dispatch_ctx, gateway_record=record, result_data=result_data, error=exec_error,
                )
            except Exception:
                pass

    def _start_async_acp_session(
        self,
        req_id: Any,
        task_id: str,
        payload: dict[str, Any],
        stop_lock: threading.Lock,
        dispatch_ctx: Any,
        context_level: object = None,
    ) -> dict[str, Any]:
        if not self._book.claim_execution(task_id):
            with stop_lock:
                self._cancel_events.pop(task_id, None)
                self._stop_locks.pop(task_id, None)
            if self.contract_hook is not None and dispatch_ctx is not None:
                self.contract_hook.abort_pre_dispatch(dispatch_ctx, reason_code="GATEWAY_EXECUTION_NOT_CLAIMED")
            return _rpc_error(req_id, -32002, "Task was canceled or already started")
        worker = threading.Thread(
            target=self._run_acp_session_async,
            args=(task_id, {**payload, "_task_id": task_id}, stop_lock, dispatch_ctx, context_level),
            name=f"acp-session-{task_id[:32]}",
            daemon=True,
        )
        worker.start()
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "id": task_id,
                "status": {"state": "submitted"},
                "mode": "async",
                "skill": str(payload.get("skill") or _ACP_SESSION_SKILL),
                "profile_id": payload.get("profile_id") or payload.get("agent") or payload.get("pipeline"),
            },
        }

    # ------------------------------------------------------------------
    # tasks/wait_any (A2A JSON-RPC)
    # ------------------------------------------------------------------
    def _rpc_tasks_wait_any(
        self,
        *,
        req_id: Any,
        params: dict[str, Any],
        role: str | None,
        scopes: Any,
        max_depth: int,
        caller: str | None,
        hop_depth: int | None,
    ) -> dict[str, Any]:
        if caller is None:
            return _rpc_error(req_id, -32002, "authentication required")
        raw_ids = params.get("task_ids") if "task_ids" in params else params.get("ids")
        if (
            not isinstance(raw_ids, list)
            or not raw_ids
            or len(raw_ids) > _WAIT_ANY_MAX_IDS
            or any(not isinstance(t, str) or not t or len(t) > 256 for t in raw_ids)
        ):
            return _rpc_error(
                req_id, -32602,
                f"task_ids must be a non-empty list of at most {_WAIT_ANY_MAX_IDS} task id strings",
            )
        try:
            timeout_s = _bounded_float(params.get("timeout_s"), "timeout_s", default=30.0, low=0.0, high=300.0)
            poll_s = _bounded_float(
                params.get("poll_interval_s"), "poll_interval_s", default=0.05, low=0.01, high=2.0,
            )
        except ValueError as exc:
            return _rpc_error(req_id, -32602, str(exc))
        task_ids = list(dict.fromkeys(raw_ids))
        for tid in task_ids:
            decision = authorize(
                role=role,
                scopes=scopes,
                max_depth=max_depth,
                method="tasks/get",
                hop_depth=hop_depth,
                task_owner=self._book.owner_of(tid),
                caller_owner=caller,
            )
            if not decision.allowed:
                return _rpc_error(req_id, -32002, decision.reason)

        start = time.monotonic()
        deadline = start + timeout_s
        while True:
            completed: list[dict[str, Any]] = []
            pending: list[dict[str, Any]] = []
            unknown: list[str] = []
            for tid in task_ids:
                rec = self._book.get(tid)
                if rec is None:
                    unknown.append(tid)
                    continue
                if rec.get("owner_key") not in (None, caller):
                    # Ownership changed under us; never leak another principal's task.
                    return _rpc_error(req_id, -32002, "task owner mismatch")
                status = rec.get("status") if isinstance(rec.get("status"), dict) else {}
                state = status.get("state")
                if state in _WAIT_ANY_TERMINAL_STATES:
                    entry: dict[str, Any] = {
                        "id": tid,
                        "state": state,
                        "outcome": rec.get("outcome"),
                        "cli_exit": rec.get("cli_exit"),
                    }
                    if rec.get("error_cause"):
                        entry["error_cause"] = rec.get("error_cause")
                    for art in rec.get("artifacts") or []:
                        for part in (art.get("parts") or []) if isinstance(art, dict) else []:
                            data = part.get("data") if isinstance(part, dict) else None
                            if isinstance(data, dict):
                                for key in ("summary", "artifact_uri", "artifact_sha256", "session_id"):
                                    if data.get(key) is not None:
                                        entry[key] = data[key]
                    completed.append(entry)
                else:
                    pending.append({"id": tid, "state": state})
            now = time.monotonic()
            if completed or not pending or now >= deadline:
                break
            time.sleep(max(0.0, min(poll_s, deadline - now)))
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "completed": completed,
                "pending": pending,
                "unknown": unknown,
                "elapsed_s": round(time.monotonic() - start, 4),
            },
        }

    @staticmethod
    def _extract_payload(params: dict[str, Any]) -> dict[str, Any]:
        message = params.get("message") or {}
        parts = message.get("parts") or []
        for part in parts:
            if part.get("kind") == "data" and isinstance(part.get("data"), dict):
                return part["data"]
            if "text" in part and isinstance(part["text"], str):
                text = part["text"].strip()
                try:
                    parsed = json.loads(text)
                    if isinstance(parsed, dict):
                        return parsed
                except ValueError:
                    pass
                return {"skill": "delegate_cli_agent", "agent": "qwen", "prompt": text}
        if isinstance(params.get("data"), dict):
            return params["data"]
        raise QwenTransportError("No valid A2A message part found")

    def issue_hop(self, depth: int = 1) -> str:
        """Server-signed hop. JSON and environment cannot mint one."""
        return sign_hop(self._hop_secret, depth)

    def handle_jsonrpc(
        self,
        rpc: dict[str, Any],
        *,
        authorization: str | None = None,
        hop_token: str | None = None,
        root_conversation_id: str | None = None,
        tool_call_id: str | None = None,
        strict_cancel: bool = False,
    ) -> dict[str, Any]:
        req_id = rpc.get("id")
        method = str(rpc.get("method") or "")
        params = rpc.get("params", {})
        if not isinstance(params, dict):
            return _rpc_error(req_id, -32602, "params must be an object")
        principal = self.token_registry.authenticate(_bearer(authorization))
        if hop_token:
            hop_depth = verify_hop(self._hop_secret, hop_token)
            if hop_depth is None:
                return _rpc_error(req_id, -32002, "authentication required")
        else:
            hop_depth = None
        role = None if principal is None else principal.role
        scopes = None if principal is None else principal.scopes
        max_depth = 0 if principal is None else principal.max_depth
        caller = None if principal is None else owner_key_for_token(principal.token)
        stage_actor = None
        if principal is not None:
            raw_owner = (getattr(principal, "owner_id", "") or "").strip()
            default_owner_hash = hashlib.sha256(principal.token.encode("utf-8")).hexdigest()[:32]
            stage_actor = raw_owner if (raw_owner and raw_owner != default_owner_hash) else caller
        task_id = str(params.get("id") or "")
        task_owner = self._book.owner_of(task_id) if task_id else None
        decision = authorize(
            role=role,
            scopes=scopes,
            max_depth=max_depth,
            method=method,
            hop_depth=hop_depth,
            task_owner=task_owner,
            caller_owner=caller,
        )
        if method in {"tasks/get", "tasks/cancel"} and not decision.allowed:
            return _rpc_error(req_id, -32002, decision.reason)
        if (
            method in {"message/send", "tasks/send"}
            and not decision.allowed
            and (self.contract_hook is None or caller is None)
        ):
            return _rpc_error(req_id, -32002, decision.reason)

        if method == "tasks/wait_any":
            return self._rpc_tasks_wait_any(
                req_id=req_id,
                params=params,
                role=role,
                scopes=scopes,
                max_depth=max_depth,
                caller=caller,
                hop_depth=hop_depth,
            )

        if method == "tasks/get":
            task = self._book.get(task_id)
            if task is None:
                return _rpc_error(req_id, -32001, f"Task not found: {task_id}")
            from agent_mesh import acp_activity

            activity = acp_activity.get(task_id)
            if activity is not None:
                task = {**task, "activity": activity}
            return {"jsonrpc": "2.0", "id": req_id, "result": task}

        if method == "tasks/cancel":
            return self._rpc_tasks_cancel(
                req_id=req_id,
                task_id=task_id,
                params=params,
                role=role,
                scopes=scopes,
                caller=caller,
                hop_depth=hop_depth,
                root_conversation_id=root_conversation_id,
                tool_call_id=tool_call_id,
                strict_cancel=strict_cancel,
            )

        if method in _STAGE_CONTROL_METHODS:
            if caller is None or role is None:
                return _rpc_error(req_id, -32002, "authentication required")
            name = _STAGE_CONTROL_METHODS[method]
            handler = getattr(self.contract_hook, name, None)
            if not callable(handler):
                return _rpc_error(req_id, -32601, f"Method not found: {method}")
            depth = int(hop_depth or 0)
            if name == "advise_stage_budget" and (role not in {"operator", "orchestrator"} or depth):
                return _rpc_error(req_id, -32002, "STAGE_KIT_OPERATOR_ONLY")
            kwargs = {**params, "principal_role": role, "hop_depth": depth}
            if name == "request_stage_capability":
                if not stage_actor or set(params) - {"task_id", "session_id", "capability", "reason", "ttl_s"}:
                    return _rpc_error(req_id, -32602, "Invalid grant request")
                if root_conversation_id and root_conversation_id != params.get("session_id"):
                    return _rpc_error(req_id, -32002, "Session mismatch")
                kwargs["agent_id"] = stage_actor
            if name == "assign_stage_kit":
                if role not in {"operator", "orchestrator"} or depth:
                    return _rpc_error(req_id, -32002, "STAGE_KIT_OPERATOR_ONLY")
                if params.get("expected_rev") is None:
                    return _rpc_error(req_id, -32602, "expected_rev required")
                kwargs["actor"] = stage_actor or caller
            try:
                result = handler(**kwargs)
            except (ValueError, TypeError) as exc:
                return _rpc_error(req_id, -32602, str(exc))
            except Exception as exc:
                rpc_err = _rpc_error_from_exception(req_id, exc)
                if rpc_err is None:
                    raise
                return rpc_err
            return {"jsonrpc": "2.0", "id": req_id, "result": result}

        if method in {"mesh.catalog_index", "mesh/catalog_index"}:
            return self._rpc_catalog_index(
                req_id=req_id,
                params=params,
                role=role,
                scopes=scopes,
                caller=stage_actor,
                hop_depth=hop_depth,
                root_conversation_id=root_conversation_id,
            )

        if method in {"mesh.capability_schema", "mesh/capability_schema"}:
            return self._rpc_capability_schema(
                req_id=req_id,
                params=params,
                role=role,
                scopes=scopes,
                caller=stage_actor,
                hop_depth=hop_depth,
                root_conversation_id=root_conversation_id,
            )

        if method in {"mesh.exposed_tools", "mesh/exposed_tools"}:
            return self._rpc_exposed_tools(
                req_id=req_id,
                params=params,
                role=role,
                scopes=scopes,
                caller=stage_actor,
                hop_depth=hop_depth,
                root_conversation_id=root_conversation_id,
            )

        modular_call = method in _MODULAR_CALL_METHODS
        if modular_call or method in ("message/send", "tasks/send"):
            hook_snap = (
                self.contract_hook.policy_snapshot()
                if self.contract_hook is not None and hasattr(self.contract_hook, "policy_snapshot")
                else None
            )
            modular_enabled = (
                getattr(hook_snap, "modular_adapters_enabled", None)
                if hook_snap is not None
                else None
            )
            if modular_enabled is None:
                modular_enabled = getattr(self.contract_hook, "modular_adapters_enabled", False)
            context_level: object = None
            if modular_call and not modular_enabled:
                return _rpc_error(req_id, -32601, f"Method not found: {method}")
            if caller is None:
                return _rpc_error(req_id, -32002, "authentication required")
            metadata = params.get("metadata") if isinstance(params.get("metadata"), dict) else {}
            if modular_call:
                if "metadata" in params and not isinstance(params["metadata"], dict):
                    return _rpc_error(req_id, -32602, "metadata must be an object")
                metadata = {key: value for key, value in metadata.items() if key in _INVOCATION_METADATA_KEYS}
            raw_task_id = params.get("id") or (metadata.get("task_id") if modular_call else None)
            if modular_call and raw_task_id is not None and (
                not isinstance(raw_task_id, str) or not 4 <= len(raw_task_id) <= 128
                or raw_task_id != raw_task_id.strip()
            ):
                return _rpc_error(req_id, -32602, "task_id must be a trimmed string of 4 to 128 characters")
            task_id = str(raw_task_id or f"task-{secrets.token_hex(8)}")
            try:
                if modular_call:
                    is_mesh_invoke = method in {"mesh.invoke", "mesh/invoke"}
                    capability_name = params.get("canonical_id") if is_mesh_invoke else params.get("name")
                    if not isinstance(capability_name, str) or not isinstance(params.get("arguments"), dict):
                        return _rpc_error(
                            req_id,
                            -32602,
                            "canonical_id and arguments object are required"
                            if is_mesh_invoke
                            else "name and arguments object are required",
                        )
                    try:
                        active_catalog = hook_snap.catalog if hook_snap is not None else self.contract_hook.catalog
                        capability = active_catalog.resolve(capability_name)
                    except KeyError:
                        return _rpc_error(req_id, -32602, "Unknown capability")
                    if (
                        is_mesh_invoke
                        and capability.exposure not in {"eager", "on_demand"}
                        and self.contract_hook is None
                    ):
                        return _rpc_error(req_id, -32002, "Capability is unavailable through mesh.invoke")
                    if capability.name_mapping.canonical_id == "mesh.tasks.cancel":
                        self.contract_hook.validate_modular_arguments(capability, params["arguments"])
                        return self.handle_jsonrpc(
                            {**rpc, "method": "tasks/cancel", "params": {
                                "id": params["arguments"]["task_id"], "metadata": metadata,
                            }},
                            authorization=authorization, hop_token=hop_token,
                            root_conversation_id=root_conversation_id, tool_call_id=tool_call_id,
                            strict_cancel=True,
                        )
                    payload = {
                        "capability": capability.name_mapping.canonical_id,
                        "arguments": params["arguments"],
                        **{key: metadata[key] for key in (
                            "worktree_path", "staging_id", "preview_token", "approval_token",
                            "explicit_user_opt_in",
                        ) if key in metadata},
                    }
                else:
                    payload = dict(self._extract_payload(params))
                    # Policy lookup and dispatch must refer to the same operation.
                    raw_skill = payload.get("skill", "exec_argv")
                    if not isinstance(raw_skill, str) or not raw_skill.strip():
                        return _rpc_error(req_id, -32602, "Invalid skill")
                    skill = raw_skill.strip()
                    if "skill" in payload:
                        payload["skill"] = skill
                    declared = payload.get("capability")
                    if declared is None:
                        declared = metadata.get("capability")
                    if declared is not None and skill in {
                        "exec_argv", "delegate_cli_agent", "isolated_worktree_task", _ACP_SESSION_SKILL,
                    }:
                        catalog = getattr(hook_snap, "catalog", None)
                        try:
                            same = (isinstance(declared, str) and bool(declared.strip()) and
                                    catalog.resolve(declared.strip()).name_mapping.canonical_id
                                    == catalog.resolve(skill).name_mapping.canonical_id)
                        except (AttributeError, KeyError, ValueError):
                            same = False
                        if not same:
                            return _rpc_error(req_id, -32602, "CAPABILITY_SKILL_MISMATCH")
                    for field in ("context_pack_uri", "context_tokens"):
                        if payload.get(field) is None:
                            payload.pop(field, None)
                context_level = payload.get("context_level", "L1" if payload.get("context_pack_uri") else None)
                payload.pop("_task_id", None)
                payload.pop("current_depth", None)
                if not modular_call and payload.get("skill") == _ACP_SESSION_SKILL:
                    payload = self._normalize_acp_session_payload(payload)
                canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False)
                if not modular_call and payload.get("skill") in (
                    "delegate_cli_agent", "isolated_worktree_task", _ACP_SESSION_SKILL,
                ) and any(k in payload for k in ("context_level", "context_tokens", "context_pack_uri")):
                    from agent_mesh.delegation_context import pack_delegation

                    if not decision.allowed:
                        return _rpc_error(req_id, -32002, decision.reason)
                    if payload.get("skill") != _ACP_SESSION_SKILL and str(payload.get("agent")).lower() == "cursor":
                        raise ValueError("context options unsupported for this profile")
                    payload = pack_delegation(
                        payload, owner=caller, can_read=_has_scope(scopes, "task:get"),
                        lookup=self.task_service.get_task,
                    )
            except (QwenTransportError, ValueError, TypeError) as exc:
                err_msg = str(exc)
                if err_msg.startswith("WORKTREE_SCOPE_INVALID"):
                    return _rpc_error(req_id, -32002, err_msg)
                return _rpc_error(req_id, -32602, "invalid task payload")
            except Exception as exc:
                if modular_call:
                    rpc_err = _rpc_error_from_exception(req_id, exc)
                    if rpc_err is not None:
                        return rpc_err
                raise
            request_sha256 = hashlib.sha256(canonical.encode()).hexdigest()
            is_acp_session = not modular_call and payload.get("skill") in {_ACP_SESSION_SKILL, _PIPELINE_SKILL}
            if is_acp_session and not decision.allowed:
                # MK4: an ACP session is a CLI hop; leaf/depth-exhausted callers
                # cannot open one even when a contract hook is installed.
                return _rpc_error(req_id, -32002, decision.reason)
            effective_root_convo = (
                root_conversation_id
                or metadata.get("rootConversationId")
                or metadata.get("root_conversation_id")
                or metadata.get("antigravity.google/root_conversation_id")
                or ""
            )
            effective_tc_id = (
                tool_call_id
                or metadata.get("toolCallId")
                or metadata.get("tool_call_id")
                or ""
            )
            if modular_call and any(
                not isinstance(value, str) or len(value) > 256 or "\r" in value or "\n" in value
                for value in (effective_root_convo, effective_tc_id)
            ):
                return _rpc_error(req_id, -32602, "Invalid conversation or tool-call identifier")
            dispatch_ctx = None
            if self.contract_hook is not None:
                try:
                    before_kwargs: dict[str, Any] = {}
                    if modular_call:
                        before_kwargs["modular_call"] = True
                        before_kwargs["root_conversation_id"] = str(effective_root_convo)
                    before_params = inspect.signature(self.contract_hook.before_dispatch).parameters
                    if hook_snap is not None and "_snapshot" in before_params:
                        before_kwargs["_snapshot"] = hook_snap
                    if stage_actor is not None and "stage_agent_id" in before_params:
                        before_kwargs["stage_agent_id"] = stage_actor
                    dispatch_ctx = self.contract_hook.before_dispatch(
                        task_id=task_id,
                        payload=payload,
                        metadata=metadata,
                        request_sha256=request_sha256,
                        canonical_payload_bytes=len(canonical.encode("utf-8")),
                        role=role,
                        scopes=scopes,
                        caller=caller,
                        hop_depth=hop_depth,
                        hop_token=hop_token,
                        correlation_id=effective_tc_id or effective_root_convo or None,
                        **before_kwargs,
                    )
                except Exception as exc:
                    rpc_err = _rpc_error_from_exception(req_id, exc, include_reason=modular_call)
                    if rpc_err is not None:
                        return rpc_err
                    raise
                if not decision.allowed and not dispatch_ctx.catalog_matched:
                    self.contract_hook.abort_pre_dispatch(
                        dispatch_ctx, reason_code="LEGACY_DELEGATION_DENIED"
                    )
                    return _rpc_error(req_id, -32002, decision.reason)
                if dispatch_ctx.replayed_task:
                    deadline = time.monotonic() + min(10.0, MAX_EXECUTION_BUDGET_S)
                    while time.monotonic() < deadline:
                        if self._book.get(dispatch_ctx.ledger_task_id) is not None:
                            break
                        if self.contract_hook.ledger.get_evidence_receipt(task_id=dispatch_ctx.ledger_task_id) is not None:
                            break
                        time.sleep(0.005)
                    self._book.wait_settled(dispatch_ctx.ledger_task_id, MAX_EXECUTION_BUDGET_S)
                    receipt_deadline = time.monotonic() + min(5.0, MAX_EXECUTION_BUDGET_S)
                    while time.monotonic() < receipt_deadline:
                        if self.contract_hook.ledger.get_evidence_receipt(task_id=dispatch_ctx.ledger_task_id) is not None:
                            break
                        cur_att = self.contract_hook.ledger.get_attempt(dispatch_ctx.attempt_id)
                        if cur_att is not None and cur_att.get("attempt_state") not in {
                            "CREATED", "AUTHORIZED", "DISPATCHING", "RUNNING", "COMPLETED_RAW",
                        }:
                            break
                        time.sleep(0.005)
                    if modular_call and self._book.owner_of(dispatch_ctx.ledger_task_id) != caller:
                        return _rpc_error(req_id, -32002, "Idempotency key belongs to a different caller")
                    existing_rec = self.task_service.get_task(dispatch_ctx.ledger_task_id)
                    replay_rec = self.contract_hook.build_replay_result(
                        dispatch_ctx,
                        gateway_record=existing_rec,
                    )
                    if modular_call and existing_rec:
                        for item in existing_rec.get("artifacts", []):
                            for part in item.get("parts", []):
                                if isinstance(part.get("data"), dict):
                                    replay_rec["tool_result"] = part["data"].get("tool_result", part["data"])
                                    break
                    return {"jsonrpc": "2.0", "id": req_id, "result": replay_rec}
            try:
                outcome, record = self._book.register_queued(
                    task_id,
                    caller,
                    root_conversation_id=effective_root_convo,
                    tool_call_id=effective_tc_id,
                    metadata=redact_secrets(metadata) if modular_call else metadata,
                    request_sha256=request_sha256,
                )
                if outcome == "exists":
                    if self.contract_hook is not None and dispatch_ctx is not None:
                        self.contract_hook.abort_pre_dispatch(
                            dispatch_ctx, reason_code="GATEWAY_TASK_EXISTS"
                        )
                    self._book.wait_settled(task_id, MAX_EXECUTION_BUDGET_S)
                    current = self.task_service.get_task(task_id) or record
                    return {"jsonrpc": "2.0", "id": req_id, "result": current}
                if outcome == "conflict":
                    if self.contract_hook is not None and dispatch_ctx is not None:
                        self.contract_hook.abort_pre_dispatch(
                            dispatch_ctx, reason_code="GATEWAY_TASK_ID_CONFLICT"
                        )
                    return _rpc_error(req_id, -32002, "task id already registered")
                if outcome == "request_conflict":
                    if self.contract_hook is not None and dispatch_ctx is not None:
                        self.contract_hook.abort_pre_dispatch(
                            dispatch_ctx, reason_code="GATEWAY_REQUEST_CONFLICT"
                        )
                    self.task_service.record_event(task_id, "task_request_conflict", {"request_sha256": request_sha256})
                    return _rpc_error(req_id, -32010, "task request conflicts with the registered request")
                event_payload: dict[str, Any] = {"owner": caller, "outcome": outcome}
                if effective_root_convo:
                    event_payload["root_conversation_id"] = effective_root_convo
                if effective_tc_id:
                    event_payload["tool_call_id"] = effective_tc_id
                self.task_service.record_event(task_id, "task_registered", event_payload)
            except PermissionError:
                if self.contract_hook is not None and dispatch_ctx is not None:
                    self.contract_hook.abort_pre_dispatch(
                        dispatch_ctx, reason_code="GATEWAY_PERMISSION_CONFLICT"
                    )
                return _rpc_error(req_id, -32002, "task id already registered")
            except (ValueError, TypeError):
                if self.contract_hook is not None and dispatch_ctx is not None:
                    self.contract_hook.abort_pre_dispatch(dispatch_ctx, reason_code="GATEWAY_INVALID_TASK_METADATA")
                return _rpc_error(req_id, -32602, "Invalid task metadata")
            self._cancel_events.setdefault(task_id, threading.Event())
            stop_lock = self._stop_locks.setdefault(task_id, threading.Lock())
            is_async_skill = (
                not modular_call
                and payload.get("skill") in _ASYNC_CAPABLE_SKILLS
                and payload.get("mode") == "async"
            )
            if is_async_skill:
                return self._start_async_acp_session(req_id, task_id, payload, stop_lock, dispatch_ctx, context_level)
            run = WorkerRun(AGENT_ARGV_TEMPLATES)
            result_data: dict[str, Any] | None = None
            exec_error: Exception | None = None
            try:
                payload["_task_id"] = task_id
                skill = payload.get("skill", "exec_argv")
                if modular_call:
                    if not self._book.claim_execution(task_id):
                        self.contract_hook.abort_pre_dispatch(dispatch_ctx, reason_code="GATEWAY_EXECUTION_NOT_CLAIMED")
                        return _rpc_error(req_id, -32002, "Task was canceled or already started")
                    dispatch_kwargs: dict[str, Any] = (
                        {"_snapshot": hook_snap}
                        if hook_snap is not None and "_snapshot" in inspect.signature(self.contract_hook.dispatch_capability).parameters
                        else {}
                    )
                    result_data = self.contract_hook.dispatch_capability(
                        dispatch_ctx, {**payload, "metadata": metadata}, **dispatch_kwargs,
                    )
                elif skill == "exec_argv":
                    result_data = self.execute_argv_skill(payload)
                elif skill == "delegate_cli_agent":
                    result_data = self.delegate_cli_skill(payload)
                elif skill == "isolated_worktree_task":
                    result_data = self.isolated_worktree_skill(payload)
                elif skill == _PIPELINE_SKILL:
                    if not self._book.claim_execution(task_id):
                        raise QwenTransportError("Task was canceled or already started")
                    result_data = self.execute_pipeline_run_skill(payload)
                elif skill == _ACP_SESSION_SKILL:
                    if not self._book.claim_execution(task_id):
                        raise QwenTransportError("Task was canceled or already started")
                    result_data = self.execute_acp_session_skill(payload)
                elif (
                    self.contract_hook is not None
                    and dispatch_ctx is not None
                    and (
                        dispatch_ctx.canonical_id in hook_snap.handlers
                        if hook_snap is not None
                        else self.contract_hook.has_handler(dispatch_ctx.canonical_id)
                    )
                ):
                    dispatch_kwargs = (
                        {"_snapshot": hook_snap}
                        if hook_snap is not None and "_snapshot" in inspect.signature(self.contract_hook.dispatch_capability).parameters
                        else {}
                    )
                    direct_payload = payload
                    if (
                        dispatch_ctx.modular_adapters_enabled
                        and dispatch_ctx.capability is not None
                        and dispatch_ctx.capability.exposure == "eager"
                        and not isinstance(payload.get("arguments"), dict)
                    ):
                        _direct_meta_keys = {
                            "capability", "skill", "deadline_s", "worktree_path",
                            "workspace_id", "permit_id", "_task_id",
                        }
                        direct_payload = {
                            "capability": dispatch_ctx.canonical_id,
                            "arguments": {k: v for k, v in payload.items() if k not in _direct_meta_keys},
                            "metadata": metadata,
                        }
                    result_data = self.contract_hook.dispatch_capability(
                        dispatch_ctx, direct_payload, **dispatch_kwargs,
                    )
                else:
                    raise QwenTransportError(f"Unknown skill: {skill!r}")
                busy = modular_call and result_data.get("status") == "busy" and result_data.get("error_code") == "KOMPAS_WORKER_BUSY"
                if not busy and not result_data.get("execution"):
                    result_data["execution"] = {
                        "complete_tree": False,
                        "cleanup_state": "unknown",
                        "outcome": "failed",
                        "reason": "provider did not supply process-tree cleanup evidence",
                    }
                task_artifact = result_data
                if modular_call and result_data.get("execution", {}).get("cleanup_state") == "not_applicable":
                    # The legacy task book interprets every execution block as a process-tree claim.
                    task_artifact = {"tool_result": result_data}
                with stop_lock:
                    cur = self.task_service.get_task(task_id) or {}
                    if cur.get("cancel_requested"):
                        state = "canceled" if cur.get("stop_confirmed") else "cancel_unconfirmed"
                        if (
                            skill in {"isolated_worktree_task", _ACP_SESSION_SKILL}
                            and (result_data.get("execution") or {}).get("outcome") in {"completed", "failed"}
                        ):
                            result_data["execution"]["outcome"] = "canceled"
                    elif busy:
                        state = "waiting_for_session"
                    else:
                        state = "completed" if result_data.get("exitCode") == 0 else "failed"
                    record = self.task_service.finish_task(
                        task_id,
                        state=state,
                        artifact=task_artifact,
                        transport_status="ok",
                        cli_exit=_as_int(result_data.get("exitCode")),
                        envelope_valid=True,
                        error_cause=None,
                        require_cleanup_proof=(
                            skill not in {_ACP_SESSION_SKILL, _PIPELINE_SKILL}
                            and payload.get("execution_mode") != "acp"
                            or bool(cur.get("cancel_requested"))
                        ),
                    )
                    if not modular_call and skill in {"isolated_worktree_task", _ACP_SESSION_SKILL, _PIPELINE_SKILL}:
                        try:
                            from .board_projector import project_board_event

                            actor = str(
                                payload.get("profile_id") or payload.get("agent") or payload.get("pipeline") or skill
                            )
                            chan = "worktree:wave" if skill == "isolated_worktree_task" else "cli:verify"
                            summ = str(result_data.get("summary") or "").strip()
                            project_board_event(
                                self.state_dir,
                                channel=chan,
                                sender=f"mesh:{actor}",
                                role="worker",
                                summary=f"[{actor}] {state}: {summ}" if summ else f"[{actor}] {state} (task={task_id})",
                                artifact_path=result_data.get("artifact_uri"),
                                tags=[skill, actor, state],
                            )
                        except Exception:
                            pass
            except Exception as exc:
                exec_error = exc
                with stop_lock:
                    artifact = None
                    if task_id in self._verification_attempts:
                        artifact = {
                            "verification_result": {},
                            "execution": {"complete_tree": False, "cleanup_state": "unknown"},
                        }
                    record = self.task_service.finish_task(
                        task_id,
                        state="failed",
                        artifact=artifact,
                        transport_status="error",
                        cli_exit=None,
                        envelope_valid=False,
                        error_cause=redact_secrets(str(exc)),
                    )
            finally:
                with stop_lock:
                    self._verification_attempts.pop(task_id, None)
                    self._cancel_events.pop(task_id, None)
                    self._stop_locks.pop(task_id, None)
                run.finish(self.state_dir, task_id, payload, context_level, record, result_data, exec_error,
                           modular=modular_call)
            if self.contract_hook is not None and dispatch_ctx is not None:
                post_res = self.contract_hook.after_dispatch(
                    dispatch_ctx,
                    gateway_record=record,
                    result_data=result_data,
                    error=exec_error,
                )
                if post_res is not None and isinstance(record, dict):
                    record = {**record, "wp1_contract": post_res.to_dict()}
            if modular_call and exec_error is not None:
                rpc_err = _rpc_error_from_exception(req_id, exec_error)
                if rpc_err is not None:
                    return rpc_err
            if modular_call and result_data is not None:
                record = {**record, "tool_result": result_data}
            return {"jsonrpc": "2.0", "id": req_id, "result": record}

        return _rpc_error(req_id, -32601, f"Method not found: {method}")

    def _rpc_tasks_cancel(
        self,
        *,
        req_id: Any,
        task_id: str,
        params: dict[str, Any],
        role: str | None,
        scopes: Any,
        caller: str | None,
        hop_depth: int | None,
        root_conversation_id: str | None,
        tool_call_id: str | None,
        strict_cancel: bool,
    ) -> dict[str, Any]:
        current = self._book.get(task_id)
        if current is None:
            return _rpc_error(req_id, -32001, f"Task not found: {task_id}")

        cancel_auth: Any = None
        if self.contract_hook is not None and hasattr(self.contract_hook, "authorize_cancel"):
            raw_meta = params.get("metadata")
            meta: dict[str, Any] = dict(raw_meta) if isinstance(raw_meta, dict) else {}
            if "authority_epoch" not in meta and "authority_epoch" in params:
                meta["authority_epoch"] = params["authority_epoch"]
            if "workspace_id" not in meta and "workspace_id" in params:
                meta["workspace_id"] = params["workspace_id"]
            if "permit_id" not in meta and "permit_id" in params:
                meta["permit_id"] = params["permit_id"]
            corr = (
                tool_call_id
                or root_conversation_id
                or meta.get("correlation_id")
                or None
            )
            try:
                cancel_kwargs: dict[str, Any] = {}
                cancel_snap = (
                    self.contract_hook.policy_snapshot()
                    if hasattr(self.contract_hook, "policy_snapshot")
                    else None
                )
                if cancel_snap is not None and "_snapshot" in inspect.signature(self.contract_hook.authorize_cancel).parameters:
                    cancel_kwargs["_snapshot"] = cancel_snap
                cancel_auth = self.contract_hook.authorize_cancel(
                    task_id=task_id,
                    role=role,
                    scopes=scopes,
                    caller=caller,
                    hop_depth=hop_depth,
                    metadata=meta,
                    correlation_id=corr,
                    **cancel_kwargs,
                )
            except Exception as exc:
                rpc_err = _rpc_error_from_exception(req_id, exc)
                if rpc_err is not None:
                    return rpc_err
                raise

        cancel_epoch = getattr(cancel_auth, "authority_epoch", None)
        if strict_cancel and current.get("cleanup_state") == "unknown" and current.get("outcome") is None:
            if not current.get("execution_started"):
                return {"jsonrpc": "2.0", "id": req_id, "result": current}
            res = self._cancel(task_id, caller=caller, authority_epoch=cancel_epoch)
            return {"jsonrpc": "2.0", "id": req_id, "result": self._attach_cancel_auth(res, cancel_auth)}
        if strict_cancel and current.get("outcome") in {"completed", "failed", "canceled", "timed_out", "rejected"}:
            return _rpc_error(req_id, -32002, "TaskNotCancelableError")
        if strict_cancel and current.get("status", {}).get("state") in {"completed", "failed", "canceled", "rejected"}:
            return _rpc_error(req_id, -32002, "TaskNotCancelableError")
        if current.get("outcome") in {"completed", "failed"} or current.get("status", {}).get("state") in {"completed", "failed"}:
            return {"jsonrpc": "2.0", "id": req_id, "result": current}
        res = self._cancel(task_id, caller=caller, authority_epoch=cancel_epoch)
        return {"jsonrpc": "2.0", "id": req_id, "result": self._attach_cancel_auth(res, cancel_auth)}

    @staticmethod
    def _attach_cancel_auth(res: dict[str, Any], cancel_auth: Any) -> dict[str, Any]:
        if cancel_auth is not None and hasattr(cancel_auth, "to_dict") and isinstance(res, dict):
            return {**res, "cancel_authority": cancel_auth.to_dict()}
        return res

    def _stage_discovery_context(
        self, caller: str, params: dict[str, Any], meta: dict[str, Any], root_conversation_id: str | None,
    ) -> dict[str, Any]:
        if getattr(self.contract_hook, "stage_kit_policy", None) is None:
            return {}
        task = meta.get("stage_task_id") or meta.get("board_task_id") or params.get("stage_task_id")
        session = str(root_conversation_id or "").strip() or str(
            params.get("session_id") or meta.get("session_id") or ""
        ).strip()
        return {
            "agent_id": caller,
            "task_id": (task.strip() or None) if isinstance(task, str) else None,
            "session_id": session or None,
        }

    def _rpc_catalog_index(
        self,
        *,
        req_id: Any,
        params: dict[str, Any],
        role: str | None,
        scopes: Any,
        caller: str | None,
        hop_depth: int | None,
        root_conversation_id: str | None = None,
    ) -> dict[str, Any]:
        if caller is None or role is None:
            return _rpc_error(req_id, -32002, "authentication required")
        if self.contract_hook is None or not hasattr(self.contract_hook, "catalog_index"):
            return _rpc_error(req_id, -32601, "Method not found: mesh.catalog_index")
        meta = params.get("metadata") if isinstance(params.get("metadata"), dict) else {}
        allowed_modules = params.get("allowed_modules", meta.get("allowed_modules"))
        try:
            result = self.contract_hook.catalog_index(
                allowed_modules=allowed_modules,
                principal_role=role,
                principal_scopes=scopes,
                hop_depth=int(hop_depth or 0),
                **self._stage_discovery_context(caller, params, meta, root_conversation_id),
                module=params.get("module"),
                query=params.get("query"),
                effect=params.get("effect"),
                include_schemas=params.get("include_schemas", False),
            )
        except Exception as exc:
            rpc_err = _rpc_error_from_exception(req_id, exc)
            if rpc_err is not None:
                return rpc_err
            raise
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    def _rpc_capability_schema(
        self,
        *,
        req_id: Any,
        params: dict[str, Any],
        role: str | None,
        scopes: Any,
        caller: str | None,
        hop_depth: int | None,
        root_conversation_id: str | None = None,
    ) -> dict[str, Any]:
        if caller is None or role is None:
            return _rpc_error(req_id, -32002, "authentication required")
        if self.contract_hook is None or not hasattr(self.contract_hook, "capability_schema"):
            return _rpc_error(req_id, -32601, "Method not found: mesh.capability_schema")
        meta = params.get("metadata") if isinstance(params.get("metadata"), dict) else {}
        allowed_modules = params.get("allowed_modules", meta.get("allowed_modules"))
        try:
            result = self.contract_hook.capability_schema(
                params.get("canonical_id", ""),
                allowed_modules=allowed_modules,
                principal_role=role,
                principal_scopes=scopes,
                hop_depth=int(hop_depth or 0),
                **self._stage_discovery_context(caller, params, meta, root_conversation_id),
            )
        except Exception as exc:
            rpc_err = _rpc_error_from_exception(req_id, exc)
            if rpc_err is not None:
                return rpc_err
            raise
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    def _rpc_exposed_tools(
        self,
        *,
        req_id: Any,
        params: dict[str, Any],
        role: str | None,
        scopes: Any,
        caller: str | None,
        hop_depth: int | None,
        root_conversation_id: str | None = None,
    ) -> dict[str, Any]:
        if caller is None or role is None:
            return _rpc_error(req_id, -32002, "authentication required")
        if self.contract_hook is None or not hasattr(self.contract_hook, "get_exposed_tools_for_context"):
            return _rpc_error(req_id, -32601, "Method not found: mesh.exposed_tools")
        meta = params.get("metadata") if isinstance(params.get("metadata"), dict) else {}
        allowed_modules = params.get("allowed_modules", meta.get("allowed_modules"))
        try:
            tools = self.contract_hook.get_exposed_tools_for_context(
                allowed_modules,
                role,
                principal_scopes=scopes,
                hop_depth=int(hop_depth or 0),
                **self._stage_discovery_context(caller, params, meta, root_conversation_id),
                include_meta_tools=bool(params.get("include_meta_tools", True)),
            )
        except Exception as exc:
            rpc_err = _rpc_error_from_exception(req_id, exc)
            if rpc_err is not None:
                return rpc_err
            raise
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools, "count": len(tools)}}

    def _check_budget(self, deadline_s: float) -> float:
        eff = validate_budget(
            deadline_s,
            default_s=120.0,
            policy_max_s=MAX_EXECUTION_BUDGET_S,
            source="gateway",
        )
        return eff.budget_s

    def _execution_canceled(self, task_id: str) -> bool:
        event = self._cancel_events.get(task_id)
        current = self.task_service.get_task(task_id) or {}
        return bool((event is not None and event.is_set()) or current.get("cancel_requested"))

    def _invoke(
        self,
        task_id: str,
        argv: list[str],
        cwd: Path,
        deadline_s: float,
        *,
        stdin_bytes: bytes | None = None,
        execution_claimed: bool = False,
    ) -> Any:
        lock = self._stop_locks.get(task_id) or threading.Lock()
        event = None
        attempt = None
        if task_id:
            with lock:
                if (
                    (not execution_claimed and not self._book.claim_execution(task_id))
                    or self._execution_canceled(task_id)
                ):
                    raise QwenTransportError("task canceled before start")
                event = self._cancel_events.get(task_id)
                if execution_claimed:
                    # The provider dispatches each attempt only once. Keep the
                    # verification run separate from the durable parent attempt.
                    attempt = self.task_service.execution_manager.prepare(task_id)
                    self._book.note_process(task_id, 0, 0)
                    self._verification_attempts[task_id] = attempt
                else:
                    attempt = self.task_service.prepare_attempt(task_id, requested_budget_s=deadline_s)

        def _started(pid: int, create_time: int) -> None:
            with lock:
                if task_id and attempt and not execution_claimed:
                    rec = self.task_service.note_execution_started(
                        task_id, attempt, int(pid), int(create_time)
                    )
                    needs_stop = bool(rec.get("cancel_requested"))
                else:
                    needs_stop = bool(task_id) and self._book.note_process(
                        task_id, int(pid), int(create_time)
                    )
            if needs_stop:
                self._cancel(task_id)

        kwargs: dict[str, Any] = {"cwd": cwd, "deadline_s": deadline_s}
        parameters = inspect.signature(self.supervisor.execute).parameters
        has_var_kw = any(
            param.kind == inspect.Parameter.VAR_KEYWORD for param in parameters.values()
        )
        if attempt is not None and (has_var_kw or "attempt" in parameters):
            kwargs["attempt"] = attempt
        if event is not None and (has_var_kw or "cancel_event" in parameters):
            kwargs["cancel_event"] = event
        if has_var_kw or "on_started" in parameters:
            kwargs["on_started"] = _started
        if has_var_kw or "drop_env" in parameters:
            kwargs["drop_env"] = [
                "ROUTER_V6_GATEWAY_TOKEN",
                "ROUTER_V6_DELEGATION_DEPTH",
                "ROUTER_BUS_HOP",
                "MESH_TOKEN_FILE",
                "ROUTER_V6_GATEWAY_TOKEN_FILE",
                "ROUTER_V6_SHARED_MCP_TOKEN",
            ]
        if has_var_kw or "extra_env" in parameters:
            extra_env = {"ROUTER_V6_DELEGATION_DEPTH": "1", "MESH_LEAF": "1"}
            if task_id:
                extra_env["ROUTER_BUS_HOP"] = self.issue_hop(1)
            kwargs["extra_env"] = extra_env
        if stdin_bytes is not None:
            if "stdin_bytes" in parameters or has_var_kw:
                kwargs["stdin_bytes"] = stdin_bytes
            elif len(stdin_bytes) > 0:
                raise QwenTransportError("supervisor.execute does not support required stdin_bytes")
        return self.supervisor.execute(list(argv), **kwargs)

    def _stop_verification(
        self, attempt: dict[str, Any], task: dict[str, Any],
    ) -> dict[str, Any]:
        manager = self.task_service.execution_manager
        manager.request_cancel(attempt)
        evidence = manager.collect(attempt, wait_s=0.5).execution or {}
        if (
            evidence.get("complete_tree") is True
            and evidence.get("cleanup_state") == "verified"
        ) or evidence.get("outcome") == "running":
            return evidence

        pid, create_time = task.get("pid"), task.get("create_time")
        if not pid or not create_time:
            return evidence
        try:
            identities = snapshot_process_tree(pid)
        except Exception:
            return {"reason": "verification descendant snapshot unavailable"}
        if any(p <= 0 or c <= 0 for p, c in identities):
            return {"reason": "unknown verification descendant identity"}
        if not kill_verified_process_tree(pid, create_time):
            return {"reason": "verification process kill unconfirmed"}
        identities.append((pid, create_time))
        deadline = time.monotonic() + 5.0
        while any(is_same_live_process(p, c) for p, c in identities):
            if time.monotonic() >= deadline:
                return {"reason": "verification processes still running"}
            time.sleep(0.05)
        return {"complete_tree": True, "cleanup_state": "verified"}

    def _cancel(
        self,
        task_id: str,
        *,
        caller: str | None = None,
        authority_epoch: int | None = None,
    ) -> dict[str, Any]:
        lock = self._stop_locks.get(task_id)
        with lock if lock is not None else nullcontext():
            event = self._cancel_events.get(task_id)
            if event is not None:
                event.set()
            verification_attempt = self._verification_attempts.get(task_id)
            evidence = None
            task = self.task_service.get_task(task_id) or {}
            for artifact in task.get("artifacts", []):
                for part in artifact.get("parts", []):
                    data = part.get("data")
                    if isinstance(data, dict) and "verification_result" in data:
                        evidence = data.get("execution") or {}
            if evidence is None and verification_attempt is not None and task.get("outcome") is None:
                evidence = self._stop_verification(verification_attempt, task)
            res = self.task_service.cancel_task(task_id, caller=caller, evidence=evidence)
        if self.contract_hook is not None:
            try:
                self.contract_hook.on_cancel_observed(
                    task_id=task_id,
                    cancel_record=res,
                    caller=caller,
                    authority_epoch=authority_epoch,
                )
            except TypeError:
                self.contract_hook.on_cancel_observed(
                    task_id=task_id,
                    cancel_record=res,
                    caller=caller,
                )
        return res

    def handle_reload_policy_http(
        self,
        method: str,
        path: str,
        headers: dict[str, Any],
        body: bytes = b"",
    ) -> tuple[int, dict[str, str], bytes]:
        """Operator-only HTTP endpoint for atomic runtime policy hot-reload."""
        def _json_resp(status: int, data: dict[str, Any]) -> tuple[int, dict[str, str], bytes]:
            safe = redact_secrets(data)
            return status, {"Content-Type": "application/json"}, json.dumps(safe).encode("utf-8")

        if method.upper() != "POST":
            return _json_resp(405, {"error": "method_not_allowed"})

        hdrs = {str(k).lower(): str(v) for k, v in headers.items()}
        principal = self.token_registry.authenticate(_bearer(hdrs.get("authorization")))
        if principal is None:
            return _json_resp(401, {"error": "authentication_required"})
        if principal.role != "operator":
            return _json_resp(403, {"error": "operator_role_required"})
        if getattr(principal, "max_depth", 1) < 1 or not (
            principal.has_scope("governance:reload") or principal.has_scope("task:send")
        ):
            return _json_resp(403, {"error": "insufficient_operator_scope"})

        if len(body) > 4096:
            return _json_resp(413, {"error": "request_body_too_large"})

        hop_token = hdrs.get("x-router-bus-hop")
        if hop_token:
            hop_depth = verify_hop(self._hop_secret, hop_token)
            if hop_depth is None or hop_depth > 0:
                return _json_resp(403, {"error": "operator_root_context_required"})

        try:
            raw_text = body.decode("utf-8", errors="strict") if body else ""
        except UnicodeDecodeError:
            return _json_resp(400, {"error": "invalid_utf8"})

        if not raw_text.strip():
            payload: dict[str, Any] = {}
        else:
            try:
                parsed = json.loads(raw_text)
            except ValueError:
                return _json_resp(400, {"error": "invalid_json"})
            if not isinstance(parsed, dict):
                return _json_resp(400, {"error": "request_body_must_be_object"})
            payload = parsed

        allowed_keys = {"authority_mode", "enforce_all_catalog", "catalog_path", "reload_drivers"}
        unknown = sorted(set(payload.keys()) - allowed_keys)
        if unknown:
            return _json_resp(400, {"error": f"unsupported_fields: {', '.join(unknown)}"})

        if "reload_drivers" in payload and not isinstance(payload["reload_drivers"], bool):
            return _json_resp(400, {"error": "reload_drivers_must_be_bool"})

        reload_drivers_requested = payload.get("reload_drivers") is True
        only_reload_drivers = reload_drivers_requested and set(payload.keys()) == {"reload_drivers"}
        has_contract_reload = self.contract_hook is not None and hasattr(
            self.contract_hook, "reload_policy"
        )
        if not has_contract_reload and not only_reload_drivers:
            return _json_resp(503, {"error": "governance_reload_unavailable"})

        raw_mode = payload.get("authority_mode")
        if isinstance(raw_mode, str) and raw_mode.strip().lower() == "off":
            return _json_resp(400, {"error": "authority_mode_off_disallowed_over_http"})

        drivers_snap: dict[str, Any] | None = None
        if reload_drivers_requested:
            try:
                try:
                    from agent_mesh.drivers import DriverManifestRegistry
                except ImportError:
                    from agent_mesh.drivers.registry import DriverManifestRegistry

                drivers_snap = DriverManifestRegistry(state_dir=self.state_dir).status_snapshot()
            except ImportError:
                return _json_resp(503, {"error": "drivers_registry_unavailable"})
            except (ValueError, TypeError, RuntimeError, OSError) as exc:
                return _json_resp(400, {"error": str(exc)})

        if not has_contract_reload:
            return _json_resp(
                200,
                {
                    "drivers_reloaded": True,
                    "drivers": drivers_snap,
                },
            )

        try:
            result = self.contract_hook.reload_policy(
                authority_mode=raw_mode,
                enforce_all_catalog=payload.get("enforce_all_catalog"),
                catalog_path=payload.get("catalog_path"),
            )
        except (ValueError, TypeError, RuntimeError) as exc:
            return _json_resp(400, {"error": str(exc)})

        resp_payload: dict[str, Any] = {
            "previous_authority_mode": result["previous_authority_mode"],
            "authority_mode": result["authority_mode"],
            "enforce_count": result["enforce_count"],
            "catalog_digest": result["catalog_digest"],
        }
        if reload_drivers_requested:
            resp_payload["drivers_reloaded"] = True
            resp_payload["drivers"] = drivers_snap
        return _json_resp(200, resp_payload)


def _bearer(header: str | None) -> str:
    if not header:
        return ""
    text = header.strip()
    if text.lower().startswith("bearer "):
        return text[7:].strip()
    return ""


def _rpc_error(
    req_id: Any,
    code: int,
    message: str,
    *,
    reason: str | None = None,
    data: Any = None,
) -> dict[str, Any]:
    error: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        safe_data = redact_secrets(data)
        if isinstance(safe_data, dict):
            merged = dict(safe_data)
            if reason and "code" not in merged:
                merged["code"] = reason
            error["data"] = merged
        elif reason:
            error["data"] = {"code": reason, "detail": safe_data}
        else:
            error["data"] = safe_data
    elif reason:
        error["data"] = {"code": reason}
    return {"jsonrpc": "2.0", "id": req_id, "error": error}


def _rpc_error_from_exception(
    req_id: Any,
    exc: Exception,
    *,
    include_reason: bool = True,
) -> dict[str, Any] | None:
    rpc_code = getattr(exc, "rpc_code", None)
    if not isinstance(rpc_code, int):
        return None
    raw_msg = getattr(exc, "message", None)
    message = redact_secrets(str(raw_msg if raw_msg is not None else exc))
    raw_reason = getattr(exc, "code", None) if include_reason else None
    reason = raw_reason if isinstance(raw_reason, str) and raw_reason else None
    data = getattr(exc, "data", None)
    return _rpc_error(req_id, rpc_code, message, reason=reason, data=data)


class _SharedMcpHealthProbe:
    """Thread-safe, TTL-cached HTTP GET probe for Shared MCP /healthz."""

    def __init__(self, *, timeout_s: float = 0.8, default_ttl_s: float = 1.5) -> None:
        self._timeout_s = min(1.0, max(0.05, float(timeout_s)))
        self._default_ttl_s = max(0.0, float(default_ttl_s))
        self._lock = threading.Lock()
        self._generation = 0
        self._inflight: dict[tuple[int, str], Future[dict[str, Any]]] = {}
        self._cached_at: float | None = None
        self._cached_url: str | None = None
        self._cached_result: dict[str, Any] | None = None
        self._last_ok_at: str | None = None

    @staticmethod
    def resolve_port() -> int:
        raw_port = (os.environ.get("ROUTER_SHARED_MCP_PORT") or "8766").strip()
        try:
            port = int(raw_port)
            if 1 <= port <= 65535:
                return port
        except ValueError:
            pass
        return 8766

    @staticmethod
    def resolve_url() -> str:
        explicit = (os.environ.get("ROUTER_SHARED_MCP_HEALTH_URL") or "").strip()
        if explicit:
            return explicit
        return f"http://127.0.0.1:{_SharedMcpHealthProbe.resolve_port()}/healthz"

    def _effective_ttl(self) -> float:
        raw_ttl = (os.environ.get("ROUTER_HEALTH_CACHE_TTL_S") or "").strip()
        if not raw_ttl:
            return self._default_ttl_s
        try:
            return max(0.0, float(raw_ttl))
        except ValueError:
            return self._default_ttl_s

    def _probe_once(self, url: str) -> tuple[str, float]:
        t0 = time.monotonic()
        state = "DOWN"
        conn: HTTPConnection | None = None
        try:
            parsed = urlsplit(url)
            scheme = parsed.scheme.lower()
            host = parsed.hostname
            if scheme not in {"http", "https"} or not host:
                raise ValueError(f"Invalid shared MCP health URL: {url!r}")
            port = parsed.port or (443 if scheme == "https" else 80)
            req_path = parsed.path or "/"
            if parsed.query:
                req_path = f"{req_path}?{parsed.query}"
            conn_cls = HTTPSConnection if scheme == "https" else HTTPConnection
            conn = conn_cls(host, port, timeout=self._timeout_s)
            conn.request("GET", req_path, headers={"Accept": "application/json", "Connection": "close"})
            resp = conn.getresponse()
            raw_body = resp.read(65536)
            if resp.status == 200:
                body: Any = None
                if raw_body:
                    try:
                        body = json.loads(raw_body.decode("utf-8"))
                    except (ValueError, UnicodeError):
                        body = None
                if isinstance(body, dict):
                    raw_state = str(body.get("state") or "").strip().lower()
                    raw_status = str(body.get("status") or "").strip().lower()
                    if raw_state == "warming":
                        state = "WARMING"
                    elif raw_state in {"ready", "ok", "up", "healthy"} or raw_status == "ok" or body.get("ok") is True:
                        state = "READY"
                    else:
                        state = "DOWN"
                else:
                    state = "DOWN"
            else:
                state = "DOWN"
        except Exception:
            state = "DOWN"
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
        latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
        return state, latency_ms

    def __call__(self, *, force: bool = False, include_meta: bool = False) -> dict[str, Any]:
        url = self.resolve_url()
        ttl_s = self._effective_ttl()
        with self._lock:
            now_mono = time.monotonic()
            if (
                not force
                and ttl_s > 0.0
                and self._cached_result is not None
                and self._cached_at is not None
                and self._cached_url == url
                and (now_mono - self._cached_at) < ttl_s
            ):
                cached = dict(self._cached_result)
                if include_meta:
                    cached["_from_cache"] = True
                return cached

            key = (self._generation, url)
            flight = self._inflight.get(key)
            leader = flight is None
            if flight is None:
                flight = self._inflight[key] = Future()

        if leader:
            try:
                state, latency_ms = self._probe_once(url)
                with self._lock:
                    current = key[0] == self._generation
                    if current and state == "READY":
                        self._last_ok_at = datetime.now(timezone.utc).isoformat()
                    result = {
                        "state": state,
                        "latency_ms": latency_ms,
                        "last_ok_at": self._last_ok_at,
                    }
                    if current:
                        self._cached_at = time.monotonic()
                        self._cached_url = url
                        self._cached_result = dict(result)
                flight.set_result(result)
            except BaseException as exc:
                flight.set_exception(exc)
                raise
            finally:
                with self._lock:
                    self._inflight.pop(key, None)

        result = dict(flight.result())
        if include_meta:
            result["_from_cache"] = False
        return result

    def invalidate(self) -> None:
        with self._lock:
            self._generation += 1
            self._cached_at = None
            self._cached_result = None


def _as_int(value: Any) -> int | None:
    return value if type(value) is int else None


def create_a2a_http_server(
    supervisor: Any,
    *,
    host: str = "127.0.0.1",
    port: int = 4940,
    token_registry: ScopedTokenRegistry | None = None,
    repo_root: Path | None = None,
    state_dir: Path | None = None,
    allow_custom_argv: bool = False,
    shared_token_provider: Any = None,
    include_kompas_pipe: bool = False,
    test_runner_dispatch: Any = None,
    test_tree_observer: Any = None,
    contract_hook: Any = None,
    modular_mcp_tools: bool | None = None,
    enforce_all_catalog: bool = False,
    enforce_read_only_and_cancel: bool = False,
    worktree_verifier: Any = None,
    shared_mcp_health_probe: Callable[[], dict[str, Any]] | None = None,
    role_default_scopes: Mapping[str, tuple[str, ...]] | None = None,
    post_run_filter: Any = None,
    enable_default_stage3_guards: bool = True,
    auto_issue_two_step_permits: bool | None = None,
    trusted_readonly_argv: tuple[tuple[str, ...], ...] = (),
) -> ThreadingHTTPServer:
    """Create the unified ThreadingHTTPServer serving A2A, /mcp, /mcp/gemini, and /api/gemini-web/*."""
    from agent_mesh.registry import AppRegistry, McpAppModule, RouteSpec, RuntimeContext
    from agent_mesh.chatgpt_web_ingress import (
        ChatGptConsultationStore,
        ChatGptOperatorModule,
        ChatGptWebIngress,
    )
    from agent_mesh.codex_message_board_mcp import CodexMessageBoard
    from agent_mesh.adapters.persistent_staging import PersistentStagingStore, StagingIsolationError
    from agent_mesh.gateway_contract_hook import GatewayContractHook, wp4_production_enforce_requested
    from agent_mesh.gemini_desktop_ui_adapter import GeminiDesktopUIAdapter
    from agent_mesh.gemini_mcp_ingress import GeminiMcpIngress
    from agent_mesh.gemini_web_ingress import GeminiWebIngress
    from agent_mesh.router_bus_mcp import RouterBusMcpServer, modular_tools_enabled

    context = RuntimeContext.create(repo_root=repo_root or PROJECT_ROOT, state_dir=state_dir,
                                    allow_custom_argv=allow_custom_argv,
                                    trusted_readonly_argv=trusted_readonly_argv)
    modular_enabled = modular_tools_enabled() if modular_mcp_tools is None else modular_mcp_tools
    enforce_requested = os.getenv("AUTHORITY_MODE", "shadow").lower() == "enforce"
    enable_contract_hook = worktree_verifier is not None or os.getenv("CAPABILITY_CATALOG_PATH") or modular_enabled or (
        enforce_requested and (
            enforce_all_catalog or enforce_read_only_and_cancel or wp4_production_enforce_requested()
        )
    )
    if contract_hook is None and enable_contract_hook:
        from agent_mesh.contracts.execution_contracts import AuthorityMode
        from agent_mesh.storage.authority_store import SQLiteV7AuthorityClient

        mode = AuthorityMode(os.environ.get("AUTHORITY_MODE", "shadow").lower())
        v7_client = (
            SQLiteV7AuthorityClient(state_dir=context.state_dir, repo_root=context.workspace)
            if mode == AuthorityMode.ENFORCE else None
        )
        eff_auto_issue = (
            os.environ.get("ROUTER_AUTO_ISSUE_TWO_STEP_PERMITS", "0").strip().lower()
            in {"1", "true", "yes", "on"}
            if auto_issue_two_step_permits is None
            else bool(auto_issue_two_step_permits)
        )
        try:
            contract_hook = GatewayContractHook.from_runtime(
                repo_root=context.workspace, state_dir=context.state_dir,
                authority_mode=mode, v7_client=v7_client,
                enforce_all_catalog=enforce_all_catalog,
                enforce_read_only_and_cancel=enforce_read_only_and_cancel,
                role_default_scopes=role_default_scopes,
                grant_operator_catalog_scopes=(role_default_scopes is None),
                worktree_verifier=worktree_verifier,
                auto_issue_two_step_permits=eff_auto_issue,
                post_run_filter=post_run_filter,
            )
        except FileNotFoundError as exc:
            raise FileNotFoundError(
                f"Standalone Agent Mesh core does not bundle the Router workstation capability catalog: {exc}. "
                "Set CAPABILITY_CATALOG_PATH or run without MODULAR_MCP_TOOLS / AUTHORITY_MODE=enforce."
            ) from exc
    elif contract_hook is not None and worktree_verifier is not None:
        contract_hook.worktree_verifier = worktree_verifier
    if contract_hook is not None and post_run_filter is not None:
        contract_hook.post_run_filter = post_run_filter
    from agent_mesh.stage_kit_board import BoardLease, StageKitPolicy, stage_kits_enabled
    stage_enabled = stage_kits_enabled()
    if stage_enabled and contract_hook is None:
        raise ValueError("MESH_STAGE_KITS_ENABLED requires a contract hook and capability catalog")
    if stage_enabled and getattr(contract_hook, "stage_kit_policy", None) is None:
        try:
            import router_mesh_extensions.adapters.stage_kit_bridge as stage_kit_bridge

        except ModuleNotFoundError as exc:
            if exc.name not in {"router_mesh_extensions", "router_mesh_extensions.adapters",
                                "router_mesh_extensions.adapters.stage_kit_bridge"}:
                raise
            from agent_mesh import stage_kit_board as stage_kit_bridge
        loaded_policy = stage_kit_bridge.load_stage_kit_policy_from_env()
        if loaded_policy is None:
            raise ValueError("Stage policy enabled but no policy loaded")
        contract_hook.stage_kit_policy = loaded_policy
    active_policy = getattr(contract_hook, "stage_kit_policy", None)
    if stage_enabled:
        domains = getattr(active_policy, "governed_modules", None) or ()
        prefixes = getattr(active_policy, "governed_prefixes", None) or ()
        if not any(isinstance(v, str) and v.strip() for v in (*domains, *prefixes)):
            raise ValueError("Loaded stage kit policy has empty governed scope")
    if isinstance(active_policy, StageKitPolicy):
        active_policy.current_epoch = contract_hook.stage_authority_epoch
    adapter_client = None
    execution_client = None
    staging_store: PersistentStagingStore | None = None
    if (
        contract_hook is not None and not getattr(contract_hook, "modular_adapters_enabled", False)
        and getattr(getattr(contract_hook, "catalog", None), "catalog_version", None) == "3.0.0"
    ):
        try:
            from router_mesh_extensions.adapters.mcp_http_client import McpHttpClient
            from router_mesh_extensions.adapters.registry import AdapterRegistry
            from router_mesh_extensions.adapters.two_step_adapter import TwoStepProposeConfirmAdapter
        except ModuleNotFoundError:
            try:
                from agent_mesh.adapters.mcp_http_client import McpHttpClient
                from agent_mesh.adapters.registry import AdapterRegistry
                from agent_mesh.adapters.two_step_adapter import TwoStepProposeConfirmAdapter
            except ModuleNotFoundError as exc:
                raise RuntimeError(
                    "Workstation modular adapters (router_mesh_extensions.adapters or agent_mesh.adapters) "
                    "are not bundled in the standalone Agent Mesh core wheel. "
                    "Run in standalone mode or install the Router workstation package."
                ) from exc

        provider = shared_token_provider or (lambda: os.environ.get("ROUTER_V6_SHARED_MCP_TOKEN", ""))
        shared_mcp_port = _SharedMcpHealthProbe.resolve_port()
        client_options: dict[str, Any] = {"port": shared_mcp_port}
        explicit_tok = os.environ.get("ROUTER_SHARED_MCP_TOKEN_FILE", "").strip()
        try:
            from router_mesh_extensions.adapters.mcp_http_client import load_token_resolver_from_file
        except ImportError:
            load_token_resolver_from_file = None
        if (
            explicit_tok and load_token_resolver_from_file is not None
            and "token_resolver" in inspect.signature(McpHttpClient.__init__).parameters
        ):
            client_options["token_resolver"] = load_token_resolver_from_file(Path(explicit_tok))
        adapter_client = McpHttpClient(provider, context.state_dir, **client_options)
        # The runtime anomaly broker deadline is 2400 seconds, including serial samples.
        execution_client = McpHttpClient(
            provider, context.state_dir, pool_size=2, timeout_s=2410, **client_options
        )
        if enable_default_stage3_guards:
            from agent_mesh.adapters.worktree_verifier import WorktreeEvidenceVerifier
            from agent_mesh.pipeline_anomaly_filter import PostRunEgressFilter

            try:
                outside_workspace = not context.state_dir.resolve().is_relative_to(context.workspace.resolve())
            except (OSError, RuntimeError, ValueError):
                outside_workspace = False
            if outside_workspace:
                try:
                    staging_store = PersistentStagingStore(
                        context.state_dir / "two_step_staging.sqlite3", forbidden_worktrees=(context.workspace,),
                    )
                except StagingIsolationError:
                    pass
            if getattr(contract_hook, "worktree_verifier", None) is None:
                contract_hook.worktree_verifier = WorktreeEvidenceVerifier(adapter_client)
            scripts_dir = context.workspace
            if (
                getattr(contract_hook, "post_run_filter", None) is None
                and ((scripts_dir / "config_anomaly.py").is_file() or (scripts_dir / "scripts").is_dir())
            ):
                default_filter = PostRunEgressFilter(
                    scripts_dir=scripts_dir,
                    mode=contract_hook.policy_snapshot().mode,
                    allow_inline_suppress=False,
                    artifact_dir=context.state_dir / "egress_artifacts",
                )
                contract_hook.post_run_filter = default_filter
                contract_hook._default_stage3_post_run_filter = default_filter
        adapter_registry = AdapterRegistry(
            adapter_client, context.workspace, execution_client=execution_client, staging_store=staging_store,
        )
        adapter_registry.two_step = TwoStepProposeConfirmAdapter(
            adapter_client,
            context.workspace,
            staging_store=staging_store,
            local_single_file_writes=True,
        )
        adapter_registry.bind_to_hook(contract_hook)
    use_shared_router = (
        test_runner_dispatch is None and test_tree_observer is None and shared_token_provider is not None
    )
    if use_shared_router:
        from agent_mesh.router_test_backend import dispatch_router_test, observe_router_test_workspace

        test_runner_dispatch = partial(dispatch_router_test, token_provider=shared_token_provider)
        test_tree_observer = observe_router_test_workspace
    gateway = MK4A2AGateway(supervisor, repo_root=context.workspace,
                           token_registry=token_registry, state_dir=context.state_dir,
                           task_service=context.task_service, allow_custom_argv=allow_custom_argv,
                           test_runner_dispatch=test_runner_dispatch, test_tree_observer=test_tree_observer,
                           test_backend_requires_attestation=use_shared_router,
                           contract_hook=contract_hook)
    registry = AppRegistry(context)
    board = CodexMessageBoard(storage_path=context.state_dir / "message_board.sqlite3")
    mcp_server = RouterBusMcpServer(
        gateway_url=f"http://{host}:{port}", bearer_token="", board=board,
        token_registry=gateway.token_registry, require_auth=True,
        gateway_dispatch_fn=gateway.handle_jsonrpc,
        contract_hook=contract_hook, modular_mcp_tools=modular_enabled,
    )
    handoff_adapter = context.handoff_adapter
    from agent_mesh.acp_contract_guard import (
        ACP_SUPPORTED_OPERATIONS,
        AcpContractGuard,
        resolve_acp_native_allowlist,
    )
    from agent_mesh.session_modes import NativeAcpDeliveryDriver

    native_allowlist = resolve_acp_native_allowlist()
    acp_guard = AcpContractGuard(
        state_dir=context.state_dir,
        repo_root=context.workspace,
        native_allowlist=native_allowlist,
        single_agent_pilot=False,
    )
    for agent_id in sorted(native_allowlist):
        if agent_id in ACP_SUPPORTED_OPERATIONS:
            handoff_adapter.register_delivery_driver(
                agent_id,
                NativeAcpDeliveryDriver(
                    state_dir=context.state_dir,
                    agent_id=agent_id,
                    acp_guard=acp_guard,
                ),
            )
    if "codex_acp" in native_allowlist and "codex_acp" in ACP_SUPPORTED_OPERATIONS:
        handoff_adapter.register_delivery_driver(
            "codex",
            NativeAcpDeliveryDriver(
                state_dir=context.state_dir,
                agent_id="codex_acp",
                acp_guard=acp_guard,
            ),
        )
    handoff_adapter.reconcile_deliveries(auto_retry_dedup=False)
    gemini_desktop_ui = GeminiDesktopUIAdapter(handoff_adapter, state_dir=context.state_dir)
    gemini_mcp = GeminiMcpIngress(handoff_adapter, token_registry=gateway.token_registry,
                                base_url=f"http://{host}:{port}",
                                desktop_ui_adapter=gemini_desktop_ui, app_registry=registry)
    gemini_web = GeminiWebIngress(handoff_adapter, token_registry=gateway.token_registry,
                                 allowed_origins={"https://gemini.google.com"}, strict_origin=True)
    consult_store = ChatGptConsultationStore(context.task_service)
    chatgpt_operator = ChatGptOperatorModule(consult_store, token_registry=gateway.token_registry)
    chatgpt_web = ChatGptWebIngress(
        consult_store, token_registry=gateway.token_registry, base_url=f"http://{host}:{port}",
    )
    registry.register(gemini_mcp)
    registry.register(gemini_web)
    registry.register(chatgpt_operator)
    registry.register(chatgpt_web)
    from agent_mesh.registry.loader import load_optional_modules

    load_optional_modules(registry, context, shared_token_provider=shared_token_provider,
                          include_pipe=include_kompas_pipe)

    probe_lock = threading.Lock()
    custom_last_ok_at: str | None = None
    default_shared_mcp_probe = _SharedMcpHealthProbe()

    def _collect_shared_mcp_clients() -> list[Any]:
        clients: list[Any] = []
        seen_ids: set[int] = set()

        def _add_client(candidate: Any) -> None:
            if candidate is not None and id(candidate) not in seen_ids:
                seen_ids.add(id(candidate))
                clients.append(candidate)

        _add_client(adapter_client)
        _add_client(execution_client)
        hook_obj = gateway.contract_hook
        if hook_obj is not None:
            _add_client(getattr(hook_obj, "client", None))
            _add_client(getattr(hook_obj, "mcp_client", None))
            for reg_attr in ("_adapter_registry", "adapter_registry"):
                reg = getattr(hook_obj, reg_attr, None)
                if reg is not None:
                    _add_client(getattr(reg, "client", None))
                    _add_client(getattr(reg, "execution_client", None))
                    _add_client(getattr(getattr(reg, "execution", None), "client", None))
        return clients

    def _invalidate_health_cache_on_failure(_reason: str) -> None:
        default_shared_mcp_probe.invalidate()

    def _should_probe_shared_mcp() -> bool:
        raw_flag = (os.environ.get("ROUTER_HEALTH_PROBE_SHARED_MCP") or "").strip().lower()
        if raw_flag in {"0", "false", "no", "off"}:
            return False
        if raw_flag in {"1", "true", "yes", "on"}:
            return True
        if _collect_shared_mcp_clients():
            return True
        return any(
            (os.environ.get(name) or "").strip()
            for name in (
                "ROUTER_SHARED_MCP_HEALTH_URL",
                "ROUTER_SHARED_MCP_PORT",
                "ROUTER_SHARED_MCP_STATE_DIR",
                "ROUTER_SHARED_MCP_TOKEN_FILE",
                "ROUTER_V6_SHARED_MCP_TOKEN",
            )
        )

    for _client in _collect_shared_mcp_clients():
        _add_listener = getattr(_client, "add_failure_listener", None)
        if callable(_add_listener):
            _add_listener(_invalidate_health_cache_on_failure)

    def json_response(
        value: Any,
        status: int = 200,
        *,
        catalog_schema: bool = False,
        exposed_tools_schema: bool = False,
        catalog_index_schema: bool = False,
    ):
        public = redact_secrets(value)
        if (
            catalog_schema
            and isinstance(value, dict)
            and isinstance(value.get("result"), dict)
            and isinstance(public, dict)
            and isinstance(public.get("result"), dict)
        ):
            # These keys describe the trusted local catalog, not invocation data.
            for name in ("input_schema", "output_schema"):
                if name in value["result"]:
                    public["result"][name] = value["result"][name]
            if (
                isinstance(value["result"].get("structuredContent"), dict)
                and isinstance(public["result"].get("structuredContent"), dict)
            ):
                for name in ("input_schema", "output_schema"):
                    if name in value["result"]["structuredContent"]:
                        public["result"]["structuredContent"][name] = value["result"]["structuredContent"][name]
        if (
            exposed_tools_schema
            and isinstance(value, dict)
            and isinstance(value.get("result"), dict)
            and isinstance(value["result"].get("tools"), list)
            and isinstance(public, dict)
            and isinstance(public.get("result"), dict)
            and isinstance(public["result"].get("tools"), list)
        ):
            for orig_tool, pub_tool in zip(value["result"]["tools"], public["result"]["tools"]):
                if isinstance(orig_tool, dict) and isinstance(pub_tool, dict):
                    for schema_key in ("inputSchema", "outputSchema"):
                        if schema_key in orig_tool:
                            pub_tool[schema_key] = orig_tool[schema_key]
        if (
            catalog_index_schema
            and isinstance(value, dict)
            and isinstance(value.get("result"), dict)
            and isinstance(public, dict)
            and isinstance(public.get("result"), dict)
        ):
            def _restore_index_items(orig_obj: Any, pub_obj: Any) -> None:
                if not (isinstance(orig_obj, dict) and isinstance(pub_obj, dict)):
                    return
                orig_items = orig_obj.get("items")
                pub_items = pub_obj.get("items")
                if isinstance(orig_items, list) and isinstance(pub_items, list):
                    for orig_item, pub_item in zip(orig_items, pub_items):
                        if isinstance(orig_item, dict) and isinstance(pub_item, dict):
                            if "input_schema" in orig_item:
                                pub_item["input_schema"] = orig_item["input_schema"]

            _restore_index_items(value["result"], public["result"])
            _restore_index_items(
                value["result"].get("structuredContent"),
                public["result"].get("structuredContent"),
            )
            if (
                isinstance(value["result"].get("content"), list)
                and isinstance(public["result"].get("content"), list)
                and isinstance(value["result"].get("structuredContent"), dict)
            ):
                for orig_c, pub_c in zip(value["result"]["content"], public["result"]["content"]):
                    if isinstance(orig_c, dict) and isinstance(pub_c, dict) and orig_c.get("type") == "text":
                        pub_c["text"] = orig_c["text"]
        return status, {"Content-Type": "application/json"}, json.dumps(public).encode("utf-8")

    def health(method, path, headers, body):
        nonlocal custom_last_ok_at
        raw_snap = supervisor.health_snapshot()
        snapshot = dict(raw_snap) if isinstance(raw_snap, Mapping) else {}
        sup_state_raw = snapshot.get("state")
        sup_status_raw = snapshot.get("status")
        if not snapshot.get("pid"):
            snapshot.setdefault("status", "stopped_lazy")
        wp1_contract: dict[str, Any] | None = None
        if gateway.contract_hook is not None:
            wp1_contract = gateway.contract_hook.health_snapshot()
            snapshot["wp1_contract"] = wp1_contract

        query = parse_qs(urlsplit(path).query)
        force_probe = (query.get("force", [""])[0] or "").strip().lower() in {"1", "true", "yes"}

        if shared_mcp_health_probe is None and not _should_probe_shared_mcp():
            with probe_lock:
                skipped_last_ok = custom_last_ok_at
            probe_from_cache = True
            shared_mcp_info: dict[str, Any] = {
                "state": "SKIPPED",
                "latency_ms": None,
                "last_ok_at": skipped_last_ok,
            }
        elif shared_mcp_health_probe is not None:
            probe_from_cache = False
            t0 = time.monotonic()
            explicit_last_ok: Any = None
            try:
                raw_probe = shared_mcp_health_probe()
                latency_ms: float | None = round((time.monotonic() - t0) * 1000.0, 2)
                if isinstance(raw_probe, Mapping):
                    raw_s = raw_probe.get("state")
                    if isinstance(raw_s, str) and raw_s.strip():
                        norm_s = raw_s.strip().upper()
                        if norm_s in {"OK", "UP", "HEALTHY"}:
                            sm_state = "READY"
                        elif norm_s in {"READY", "WARMING", "DOWN", "SKIPPED"}:
                            sm_state = norm_s
                        elif norm_s in {"ERROR", "FAILED", "UNHEALTHY"}:
                            sm_state = "DOWN"
                        else:
                            sm_state = norm_s
                    elif raw_probe.get("ok") is True or str(raw_probe.get("status") or "").strip().lower() == "ok":
                        sm_state = "READY"
                    elif raw_probe.get("ok") is False:
                        sm_state = "DOWN"
                    else:
                        sm_state = "READY"
                    raw_lat = raw_probe.get("latency_ms")
                    if isinstance(raw_lat, (int, float)) and not isinstance(raw_lat, bool):
                        latency_ms = float(raw_lat)
                    explicit_last_ok = raw_probe.get("last_ok_at")
                else:
                    sm_state = "DOWN"
            except Exception:
                latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
                sm_state = "DOWN"
            with probe_lock:
                if isinstance(explicit_last_ok, str) and explicit_last_ok:
                    custom_last_ok_at = explicit_last_ok
                elif sm_state == "READY":
                    custom_last_ok_at = datetime.now(timezone.utc).isoformat()
                last_ok_val = custom_last_ok_at
            shared_mcp_info = {
                "state": sm_state,
                "latency_ms": latency_ms,
                "last_ok_at": last_ok_val,
            }
        else:
            raw_default = default_shared_mcp_probe(force=force_probe, include_meta=True)
            probe_from_cache = bool(raw_default.pop("_from_cache", False))
            shared_mcp_info = raw_default

        shared_mcp_state = str(shared_mcp_info.get("state") or "DOWN").upper()
        if not probe_from_cache and shared_mcp_state in {"READY", "DOWN"}:
            cb_method = "mark_backend_up" if shared_mcp_state == "READY" else "mark_backend_down"
            for client in _collect_shared_mcp_clients():
                fn = getattr(client, cb_method, None)
                if callable(fn):
                    try:
                        fn()
                    except Exception:
                        pass

        def _is_degraded(mapping: Any) -> bool:
            if not isinstance(mapping, Mapping):
                return False
            if mapping.get("degraded") is True:
                return True
            for key in ("state", "status"):
                val = mapping.get(key)
                if isinstance(val, str) and val.strip().upper() == "DEGRADED":
                    return True
            return False

        is_degraded = _is_degraded(
            {"state": sup_state_raw, "status": sup_status_raw, "degraded": snapshot.get("degraded")}
        ) or _is_degraded(wp1_contract)

        if shared_mcp_state == "DOWN":
            overall_state = "DOWN"
        elif shared_mcp_state == "WARMING":
            overall_state = "WARMING"
        elif is_degraded:
            overall_state = "DEGRADED"
        else:
            overall_state = "READY"

        snapshot["state"] = overall_state
        backends = dict(snapshot.get("backends")) if isinstance(snapshot.get("backends"), Mapping) else {}
        backends["shared_mcp"] = shared_mcp_info
        snapshot["backends"] = backends
        http_status = 503 if overall_state == "DOWN" else 200
        return json_response(snapshot, status=http_status)

    def card(method, path, headers, body):
        return json_response(build_agent_card(host, port))

    def rpc_handler(method, path, headers, body):
        try:
            request = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeError):
            return json_response(_rpc_error(None, -32700, "Parse error"))
        if not isinstance(request, dict):
            return json_response(_rpc_error(None, -32600, "Invalid Request"))
        if "id" not in request:
            return 204, {}, b""
        headers = {key.lower(): value for key, value in headers.items()}
        rpc_method = request.get("method")
        req_path = path.split("?", 1)[0]
        try:
            context = dict(authorization=headers.get("authorization", ""),
                           hop_token=headers.get("x-router-bus-hop"),
                           root_conversation_id=headers.get("x-root-conversation-id"),
                           tool_call_id=headers.get("x-tool-call-id"))
            if req_path == "/mcp":
                result = mcp_server.handle_rpc(request, **context)
            elif (headers.get("a2a-version", "").strip() == "1.0"
                  and isinstance(rpc_method, str) and (rpc_method in _MESH_META_METHODS or rpc_method in _STAGE_CONTROL_METHODS)):
                result = gateway.handle_jsonrpc(request, **context)
            else:
                result = dispatch_a2a(request, headers.get("a2a-version", ""), gateway.handle_jsonrpc, **context)
        except Exception:
            result = _rpc_error(request.get("id"), -32603, "Internal error")
        if "id" not in request or result is None:
            return 204, {}, b""
        req_params = request.get("params")
        is_catalog_schema = isinstance(rpc_method, str) and (
            rpc_method in {"mesh.capability_schema", "mesh/capability_schema"}
            or (
                req_path == "/mcp"
                and rpc_method == "tools/call"
                and isinstance(req_params, dict)
                and req_params.get("name") in {"mesh.capability_schema", "mesh_capability_schema"}
            )
        )
        is_catalog_index = isinstance(rpc_method, str) and (
            rpc_method in {"mesh.catalog_index", "mesh/catalog_index"}
            or (
                req_path == "/mcp"
                and rpc_method == "tools/call"
                and isinstance(req_params, dict)
                and req_params.get("name") in {"mesh.catalog_index", "mesh_catalog_index"}
            )
        )
        is_exposed_tools = isinstance(rpc_method, str) and rpc_method in {
            "tools/list", "mesh.exposed_tools", "mesh/exposed_tools",
        }
        return json_response(
            result,
            catalog_schema=is_catalog_schema,
            exposed_tools_schema=is_exposed_tools,
            catalog_index_schema=is_catalog_index,
        )

    registry.register(McpAppModule(name="gateway", routes=[RouteSpec("GET", "/health")], handler=health))
    registry.register(McpAppModule(name="agent_card", routes=[RouteSpec("GET", "/.well-known/agent-card.json"),
                                                            RouteSpec("GET", "/agent-card.json")], handler=card))
    registry.register(McpAppModule(name="router_bus", routes=[RouteSpec("POST", "/mcp"),
                                                            RouteSpec("POST", "/"),
                                                            RouteSpec("POST", "/a2a/v1")], handler=rpc_handler))
    registry.register(
        McpAppModule(
            name="governance_reload",
            routes=[RouteSpec("POST", "/internal/governance/reload-policy", max_body_bytes=4096)],
            handler=gateway.handle_reload_policy_http,
            handle_notification_204=False,
        )
    )

    class _Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        request_timeout_s = 10.0

        def handle_one_request(self) -> None:
            # A short-lived ACP worker may reset an idle HTTP/1.1 socket.
            # Propagate errors once a request has actually started.
            self.raw_requestline = b""
            try:
                super().handle_one_request()
            except (ConnectionResetError, ConnectionAbortedError):
                if self.raw_requestline:
                    raise
                self.close_connection = True

        def setup(self) -> None:
            self.request.settimeout(self.request_timeout_s)
            super().setup()

        def _send_empty_status(self, status: int) -> None:
            self.close_connection = True
            self.send_response(status)
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()

        def _valid_peer_headers(self) -> bool:
            def loopback(value: str, origin: bool = False) -> bool:
                try:
                    parsed = urlsplit(value if origin else "//" + value)
                    if parsed.username or parsed.password or not parsed.hostname:
                        return False
                    if origin and (parsed.scheme not in {"http", "https"} or parsed.path not in {"", "/"} or parsed.query or parsed.fragment):
                        return False
                    if not origin and (parsed.path or parsed.query or parsed.fragment):
                        return False
                    _ = parsed.port
                    return parsed.hostname.lower() == "localhost" or ipaddress.ip_address(parsed.hostname).is_loopback
                except ValueError:
                    return False
            host_headers = self.headers.get_all("Host", [])
            if len(host_headers) != 1 or not loopback(host_headers[0]):
                return False
            if len(self.headers.get_all("Authorization", [])) > 1:
                return False
            if len(self.headers.get_all("X-Router-Bus-Hop", [])) > 1:
                return False
            origins = self.headers.get_all("Origin", [])
            if len(origins) > 1:
                return False
            origin = origins[0] if origins else None
            raw_path = urlsplit(self.path).path
            segments = raw_path.split("/")
            if ".." in segments or "." in segments or "\\" in raw_path:
                return False
            normalized_path = posixpath.normpath(raw_path)
            if normalized_path == "/api/gemini-web" or normalized_path.startswith("/api/gemini-web/"):
                return True
            return origin is None or loopback(origin, True)

        def _reject_unexpected_body(self) -> bool:
            if self.headers.get_all("Transfer-Encoding", []):
                self._send_empty_status(400)
                return True
            cl_headers = self.headers.get_all("Content-Length", [])
            if len(cl_headers) > 1:
                self._send_empty_status(400)
                return True
            if len(cl_headers) == 1:
                cl_val = cl_headers[0].strip()
                if not cl_val.isdigit() or int(cl_val) != 0:
                    self._send_empty_status(400)
                    return True
            return False

        def _write_ingress_response(self, status: int, resp_hdrs: dict[str, str], resp_body: bytes) -> bool:
            try:
                self.send_response(status)
                for key, value in resp_hdrs.items():
                    if key.lower() not in {"content-length", "transfer-encoding"}:
                        self.send_header(key, value)
                self.send_header("Content-Length", str(0 if status == 204 else len(resp_body)))
                self.end_headers()
                if status != 204 and resp_body:
                    self.wfile.write(resp_body)
                    self.wfile.flush()
                return True
            except (BrokenPipeError, ConnectionResetError, OSError):
                return False

        def _dispatch(self, body: bytes = b"") -> None:
            try:
                status, headers, response = registry.dispatch(self.command, self.path, dict(self.headers), body)
            except Exception:
                status, headers, response = json_response({"error": "internal_error"}, 500)
            if not self._write_ingress_response(status, headers, response):
                registry.delivery_failed(self.command, self.path, status, response)

        def do_GET(self) -> None:
            if not self._valid_peer_headers():
                self._send_empty_status(403)
                return
            if self._reject_unexpected_body():
                return
            self._dispatch()

        def do_OPTIONS(self) -> None:
            if not self._valid_peer_headers():
                self._send_empty_status(403)
                return
            if self._reject_unexpected_body():
                return
            self._dispatch()

        def do_POST(self) -> None:
            if not self._valid_peer_headers():
                self._send_empty_status(403)
                return
            resolved = registry.resolve("POST", self.path)
            if resolved is None:
                self._send_empty_status(404)
                return
            if self.headers.get("Transfer-Encoding") or len(self.headers.get_all("Content-Length", [])) > 1:
                self._send_empty_status(400)
                return
            length_header = self.headers.get("Content-Length")
            if length_header is None:
                self._send_empty_status(411)
                return
            try:
                length = int(length_header)
            except ValueError:
                self._send_empty_status(400)
                return
            if length < 0:
                self._send_empty_status(400)
                return
            if length > resolved[1].max_body_bytes:
                self._send_empty_status(413)
                return
            deadline = time.monotonic() + self.request_timeout_s
            raw = bytearray()
            try:
                while len(raw) < length:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError
                    self.connection.settimeout(remaining)
                    chunk = self.rfile.read1(min(length - len(raw), 65536))
                    if not chunk:
                        break
                    raw.extend(chunk)
                if time.monotonic() >= deadline:
                    raise TimeoutError
            except OSError:
                self.connection.settimeout(self.request_timeout_s)
                self._send_empty_status(408)
                return
            self.connection.settimeout(self.request_timeout_s)
            if len(raw) != length:
                self._send_empty_status(400)
                return
            self._dispatch(bytes(raw))

        def log_message(self, fmt: str, *args: Any) -> None:
            return

    class RegistryHttpServer(ThreadingHTTPServer):
        def __init__(self, address, handler):
            self._handler_slots = threading.BoundedSemaphore(32)
            super().__init__(address, handler)

        def process_request(self, request, client_address):
            if not self._handler_slots.acquire(blocking=False):
                try:
                    request.settimeout(0.1)
                    request.sendall(
                        b"HTTP/1.1 503 Service Unavailable\r\n"
                        b"Content-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                except OSError:
                    pass
                finally:
                    self.shutdown_request(request)
                return
            try:
                super().process_request(request, client_address)
            except BaseException:
                self._handler_slots.release()
                raise

        def process_request_thread(self, request, client_address):
            try:
                super().process_request_thread(request, client_address)
            finally:
                self._handler_slots.release()

        def server_close(self):
            try:
                super().server_close()
            finally:
                try:
                    gateway.shutdown_acp_dispatcher()
                finally:
                    try:
                        registry.shutdown()
                    finally:
                        try:
                            if adapter_client is not None:
                                adapter_client.close_all()
                            if execution_client is not None:
                                execution_client.close_all()
                        finally:
                            try:
                                if staging_store is not None:
                                    staging_store.close()
                            finally:
                                if lease is not None:
                                    lease.close()

    board_path = getattr(getattr(active_policy, "board", None), "db_path", None)
    lease = None
    if board_path is not None:
        lease = BoardLease(Path(board_path))
    try:
        server = RegistryHttpServer((host, port), _Handler)
    except BaseException:
        if lease is not None:
            lease.close()
        raise
    connect_host = "127.0.0.1" if host in {"0.0.0.0", "::", ""} else host
    gateway.gateway_url = f"http://{connect_host}:{int(server.server_address[1])}"
    server.app_registry = registry
    server.runtime_context = context
    server.gateway = gateway
    return server


def serve_a2a_gateway(
    supervisor: Any,
    *,
    host: str = "127.0.0.1",
    port: int = 4940,
    token_registry: ScopedTokenRegistry | None = None,
    repo_root: Path | None = None,
    state_dir: Path | None = None,
    shared_token_provider: Any = None,
    shared_mcp_health_probe: Callable[[], dict[str, Any]] | None = None,
) -> None:
    server = create_a2a_http_server(
        supervisor,
        host=host,
        port=port,
        token_registry=token_registry,
        repo_root=repo_root,
        state_dir=state_dir,
        shared_token_provider=shared_token_provider,
        shared_mcp_health_probe=shared_mcp_health_probe,
        auto_issue_two_step_permits=(
            os.environ.get("ROUTER_AUTO_ISSUE_TWO_STEP_PERMITS", "1").strip().lower()
            not in {"0", "false", "no", "off"}
        ),
    )
    print(f"[MK4 A2A Gateway] listening on http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
