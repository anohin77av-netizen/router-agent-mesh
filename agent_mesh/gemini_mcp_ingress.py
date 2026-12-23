"""Streamable HTTP MCP Ingress + Stage/Preview tools for Desktop Gemini Connected Apps (Track A).

Exposes:
- GET  /.well-known/oauth-protected-resource
- POST /mcp/gemini (JSON-RPC 2.0 MCP: initialize, ping, tools/list, tools/call)

Tools (5 Stage & Preview tools over HandoffAdapter):
1. ask_workspace_readonly
2. stage_handoff
3. send_handoff_and_resume
4. get_handoff_result
5. cancel_handoff
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import asyncio
import inspect
import json
from pathlib import Path
import re
import secrets
import threading
import time
from typing import Any

from .bus_config import PrincipalIdentity, ScopedTokenRegistry
from .mcp_protocol import LATEST_MCP_PROTOCOL_VERSION, negotiate_mcp_protocol_version
from .mcp_stdio_base import extract_bearer as _bearer
from .redaction import redact_secrets, redact_text
from .gemini_desktop_ui_adapter import (
    DEFAULT_CHAT_PREFIX,
    GeminiDesktopUIAdapter,
    UIAdapterError,
    UISecretBlockedError,
)
from .qwen_desktop_cdp_adapter import (
    DEFAULT_QWEN_CDP_ENDPOINT,
    DEFAULT_QWEN_MODEL,
    CdpProtocolError,
    CdpUnavailableError,
    QwenDesktopCdpAdapter,
)
from .chatgpt_desktop_ui_adapter import ChatGptDesktopUIAdapter, ChatGptDriverError
from .handoff_adapter import (
    HandoffAdapter,
    HandoffConflictError,
    HandoffNotFoundError,
    HandoffRequest,
    HandoffValidationError,
    HandoffWorkspaceError,
)

MCP_PROTOCOL_VERSION = LATEST_MCP_PROTOCOL_VERSION
DEFAULT_STAGING_TTL_S = 300.0
_FORBIDDEN_MCP_KEYS = frozenset(
    {
        "shell",
        "shell_command",
        "auto_approve",
        "dangerously_skip_permissions",
        "bypass_auth",
        "role",
        "scopes",
    }
)


def _clip_utf8(text: str, max_bytes: int, marker: str = "...[TRUNCATED]") -> tuple[str, bool]:
    if max_bytes <= 0:
        return "", bool(text)
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text, False
    marker_b = marker.encode("utf-8")
    if max_bytes <= len(marker_b):
        return marker_b[:max_bytes].decode("utf-8", errors="ignore"), True
    return raw[: max_bytes - len(marker_b)].decode("utf-8", errors="ignore") + marker, True


def _redact_mk7_text(text: str) -> str:
    cleaned = str(text)
    try:
        from scripts.redaction import redact

        cleaned = redact(cleaned, generic=False)
    except Exception:
        pass
    return redact_text(cleaned, replacement="[REDACTED]")


def _redact_mk7_value(value: Any) -> Any:
    if isinstance(value, str):
        return _redact_mk7_text(value)
    return redact_secrets(value, replacement="[REDACTED]")


def _extract_desktop_context_text(desktop_context: str | Mapping[str, Any] | None) -> str:
    if desktop_context is None:
        return ""
    if isinstance(desktop_context, str):
        return desktop_context.strip()
    if isinstance(desktop_context, Mapping):
        for key in ("reply", "text", "summary", "last_reply", "conversation_summary"):
            val = desktop_context.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
        messages = desktop_context.get("messages")
        if isinstance(messages, list) and messages:
            tail_parts: list[str] = []
            for item in messages[-4:]:
                if isinstance(item, str) and item.strip():
                    tail_parts.append(item.strip())
                elif isinstance(item, Mapping):
                    txt = item.get("text") or item.get("content")
                    if isinstance(txt, str) and txt.strip():
                        role = str(item.get("role") or "msg").strip()
                        tail_parts.append(f"{role}: {txt.strip()}")
            if tail_parts:
                return "\n".join(tail_parts)
    return ""


def build_delegate_brief_with_workspace_snapshot(
    task_prompt: str,
    *,
    workspace: str | Path,
    desktop_context: str | Mapping[str, Any] | None = None,
    snapshot_probe_fn: Callable[[Path], Mapping[str, Any]] | None = None,
    max_snapshot_bytes: int = 1536,
    max_context_bytes: int = 1536,
    max_brief_bytes: int = 6144,
) -> tuple[str, dict[str, Any]]:
    """Build a bounded, secret-redacted delegate prompt with compact workspace snapshot."""
    clean_task = _redact_mk7_text(str(task_prompt or "")).strip()
    if not clean_task:
        raise HandoffValidationError("prompt must be non-empty")

    ws_root = Path(workspace).resolve()
    if not ws_root.is_dir():
        raise HandoffValidationError(f"workspace directory does not exist: {ws_root}")

    snap_budget = max(256, min(int(max_snapshot_bytes), 4096))
    ctx_budget = max(0, min(int(max_context_bytes), 4096))
    brief_budget = max(512, min(int(max_brief_bytes), 8800))

    branch: str | None = None
    head_sha: str | None = None
    snap_truncated = False

    def _run_coro_sync(coro: Any) -> Any:
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(coro)
        with ThreadPoolExecutor(max_workers=1) as pool:
            return pool.submit(asyncio.run, coro).result(timeout=5.0)

    def _consume_snap_mapping(snap_map: Mapping[str, Any]) -> str:
        nonlocal branch, head_sha, snap_truncated
        inner = snap_map.get("result") if isinstance(snap_map.get("result"), Mapping) else snap_map
        reported_ws = inner.get("workspace")
        if isinstance(reported_ws, str) and Path(reported_ws).resolve() != ws_root:
            raise HandoffValidationError("WORKTREE_SPOOF_DETECTED: snapshot workspace mismatch")
        if isinstance(inner.get("branch"), str):
            branch = inner["branch"]
        if isinstance(inner.get("head_sha"), str):
            head_sha = inner["head_sha"]
        snap_text = inner.get("snapshot") if isinstance(inner.get("snapshot"), str) else None
        if not snap_text or not snap_text.strip():
            snap_text = inner.get("summary_text") if isinstance(inner.get("summary_text"), str) else None
        if not snap_text or not snap_text.strip():
            snap_text = json.dumps(dict(inner), ensure_ascii=False, separators=(",", ":"), default=str)
        if branch is None or head_sha is None:
            m_git = re.search(r"\bgit:\s+branch=(\S+)\s+head=(\S+)", snap_text)
            if m_git:
                branch = branch or m_git.group(1)
                head_sha = head_sha or m_git.group(2)
        snap_truncated = bool(inner.get("truncated", False))
        return snap_text

    if snapshot_probe_fn is not None:
        raw_probe = snapshot_probe_fn(ws_root)
        if inspect.isawaitable(raw_probe):
            raw_probe = _run_coro_sync(raw_probe)
        if not isinstance(raw_probe, Mapping):
            raise HandoffValidationError("snapshot_probe_fn must return a mapping")
        raw_summary = _consume_snap_mapping(raw_probe)
    else:
        try:
            from tool_broker.fast_workspace_ops import build_workspace_snapshot

            snap_res = build_workspace_snapshot(ws_root, max_bytes=snap_budget, budget_ms=400, redactor=_redact_mk7_text)
            if inspect.isawaitable(snap_res):
                snap_res = _run_coro_sync(snap_res)
            if isinstance(snap_res, Mapping):
                raw_summary = _consume_snap_mapping(snap_res)
            else:
                raw_summary = str(snap_res or f"workspace={ws_root}")
        except Exception:
            raw_summary = f"workspace={ws_root}"

    snap_summary = _redact_mk7_text(raw_summary).strip()
    snap_summary, snap_clipped = _clip_utf8(snap_summary, snap_budget)
    snap_truncated = snap_truncated or snap_clipped

    raw_ctx = _redact_mk7_text(_extract_desktop_context_text(desktop_context))
    ctx_summary, ctx_clipped = _clip_utf8(raw_ctx, ctx_budget) if raw_ctx and ctx_budget > 0 else ("", False)

    def _render(s_txt: str, c_txt: str, t_txt: str) -> str:
        sections = [f"[WORKSPACE SNAPSHOT]\n{s_txt}"]
        if c_txt:
            sections.append(f"[GEMINI DESKTOP CONTEXT]\n{c_txt}")
        sections.append(f"[DELEGATE TASK]\n{t_txt}")
        return "\n\n".join(sections)

    brief = _render(snap_summary, ctx_summary, clean_task)
    overall_clipped = False
    if len(brief.encode("utf-8")) > brief_budget:
        overall_clipped = True
        overhead = len(_render("", "", clean_task).encode("utf-8")) + 64
        avail = max(128, brief_budget - overhead)
        snap_share = min(snap_budget, max(128, avail // 2))
        snap_summary, _ = _clip_utf8(snap_summary, snap_share)
        ctx_share = max(0, avail - len(snap_summary.encode("utf-8")))
        ctx_summary, _ = _clip_utf8(ctx_summary, ctx_share) if ctx_summary and ctx_share > 64 else ("", True)
        brief = _render(snap_summary, ctx_summary, clean_task)
        if len(brief.encode("utf-8")) > brief_budget:
            brief, _ = _clip_utf8(brief, brief_budget)

    meta: dict[str, Any] = {
        "workspace": str(ws_root),
        "branch": branch,
        "head_sha": head_sha,
        "snapshot_bytes": len(snap_summary.encode("utf-8")),
        "context_bytes": len(ctx_summary.encode("utf-8")),
        "brief_bytes": len(brief.encode("utf-8")),
        "truncated": bool(snap_truncated or ctx_clipped or overall_clipped),
    }
    return _redact_mk7_text(brief), meta


@dataclass
class StagedHandoff:
    staging_id: str
    confirmation_nonce: str
    workspace_id: str
    idempotency_key: str
    agent: str
    prompt: str
    cwd: str | None
    browser_conversation_id: str | None
    deadline_s: float
    read_only: bool
    exec_argv: tuple[str, ...] | None
    expect_json: bool
    created_at: float
    expires_at: float
    operation: str = "start"
    target_session_id: str | None = None
    on_busy: str = "reject"
    queue_ttl_s: float | None = None
    launch_profile: str | None = None
    metadata: dict[str, Any] | None = None
    snapshot_meta: dict[str, Any] | None = None
    used: bool = False


class GeminiMcpIngress:
    """Authenticated Streamable HTTP MCP ingress for Desktop Gemini / Connected Apps."""

    TOOLS = [
        {
            "name": "ask_workspace_readonly",
            "description": "Run a read-only leaf agent query through Agent Mesh (never executes shell or write flags).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace_id": {"type": "string"},
                    "agent": {"type": "string", "default": "agy"},
                    "prompt": {"type": "string"},
                    "idempotency_key": {"type": "string"},
                    "cwd": {"type": "string"},
                    "deadline_s": {"type": "number", "default": 120.0},
                    "wait": {"type": "boolean", "default": True},
                    "operation": {
                        "type": "string",
                        "enum": ["start", "resume", "fork", "deliver_existing"],
                        "default": "start",
                    },
                    "target_session_id": {"type": "string"},
                    "on_busy": {"type": "string", "enum": ["reject", "queue"], "default": "reject"},
                    "queue_ttl_s": {"type": "number"},
                    "launch_profile": {"type": "string"},
                    "inject_workspace_snapshot": {"type": "boolean", "default": False},
                    "desktop_context": {"description": "Optional excerpt or object from read_desktop_gemini_ui"},
                    "snapshot_max_bytes": {"type": "integer", "minimum": 256, "maximum": 4096, "default": 1536},
                    "compact_output": {"type": "boolean", "default": False},
                    "max_inline_bytes": {"type": "integer", "minimum": 256, "maximum": 8800},
                },
                "required": ["workspace_id", "prompt", "idempotency_key"],
            },
        },
        {
            "name": "stage_handoff",
            "description": "Stage and preview a handoff request without spawning any process; returns staging_id and confirmation_nonce.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace_id": {"type": "string"},
                    "agent": {"type": "string", "default": "agy"},
                    "prompt": {"type": "string"},
                    "idempotency_key": {"type": "string"},
                    "cwd": {"type": "string"},
                    "browser_conversation_id": {"type": "string"},
                    "deadline_s": {"type": "number", "default": 120.0},
                    "read_only": {"type": "boolean", "default": True},
                    "operation": {
                        "type": "string",
                        "enum": ["start", "resume", "fork", "deliver_existing"],
                        "default": "start",
                    },
                    "target_session_id": {"type": "string"},
                    "on_busy": {"type": "string", "enum": ["reject", "queue"], "default": "reject"},
                    "queue_ttl_s": {"type": "number"},
                    "launch_profile": {"type": "string"},
                    "inject_workspace_snapshot": {"type": "boolean", "default": False},
                    "desktop_context": {"description": "Optional excerpt or object from read_desktop_gemini_ui"},
                    "snapshot_max_bytes": {"type": "integer", "minimum": 256, "maximum": 4096, "default": 1536},
                    "compact_output": {"type": "boolean", "default": False},
                    "max_inline_bytes": {"type": "integer", "minimum": 256, "maximum": 8800},
                },
                "required": ["workspace_id", "prompt", "idempotency_key"],
            },
        },
        {
            "name": "send_handoff_and_resume",
            "description": "Confirm a previously staged handoff using one-time staging_id and confirmation_nonce.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace_id": {"type": "string"},
                    "staging_id": {"type": "string"},
                    "confirmation_nonce": {"type": "string"},
                    "wait": {"type": "boolean", "default": True},
                },
                "required": ["workspace_id", "staging_id", "confirmation_nonce"],
            },
        },
        {
            "name": "get_handoff_result",
            "description": "Query handoff status, result, stop_confirmed and cleanup_state scoped to workspace_id.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace_id": {"type": "string"},
                    "ingress_handoff_id": {"type": "string"},
                },
                "required": ["workspace_id", "ingress_handoff_id"],
            },
        },
        {
            "name": "cancel_handoff",
            "description": "Cancel an in-flight handoff in Agent Mesh and verify empty Job cleanup.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace_id": {"type": "string"},
                    "ingress_handoff_id": {"type": "string"},
                },
                "required": ["workspace_id", "ingress_handoff_id"],
            },
        },
        {
            "name": "ask_desktop_gemini_ui",
            "description": (
                "Send a prompt to the open Gemini.exe desktop window via interactive WinSta0 UIA "
                "and return Gemini's complete stabilized reply."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace_id": {"type": "string"},
                    "prompt": {"type": "string"},
                    "new_chat": {"type": "boolean", "default": False},
                    "title_prefix": {"type": "string", "default": DEFAULT_CHAT_PREFIX},
                    "reply_timeout_s": {"type": "number", "default": 120.0, "maximum": 300.0},
                    "stable_ms": {"type": "integer", "default": 2500},
                    "wait": {"type": "boolean", "default": True},
                },
                "required": ["workspace_id", "prompt"],
            },
        },
        {
            "name": "ask_desktop_qwen_ui",
            "description": (
                "Send a prompt to the open Qwen.exe desktop Electron <webview> over local CDP "
                f"({DEFAULT_QWEN_CDP_ENDPOINT}) without focus hijack and return Qwen's stabilized reply."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace_id": {"type": "string"},
                    "prompt": {"type": "string"},
                    "new_chat": {"type": "boolean", "default": False},
                    "reply_timeout_s": {"type": "number", "default": 150.0, "maximum": 300.0},
                    "stable_ms": {"type": "integer", "default": 1800},
                    "model": {"type": "string", "default": DEFAULT_QWEN_MODEL},
                    "wait": {"type": "boolean", "default": True},
                },
                "required": ["workspace_id", "prompt"],
            },
        },
        {
            "name": "read_desktop_gemini_ui",
            "description": "Read the open Gemini desktop chat without submitting a prompt or changing it.",
            "inputSchema": {
                "type": "object",
                "properties": {"workspace_id": {"type": "string"}},
                "required": ["workspace_id"],
            },
        },
        {
            "name": "ask_desktop_chatgpt_ui",
            "description": (
                "Send a prompt to the open ChatGPT desktop window (WebCatalog wrapper) via UIA "
                "and return ChatGPT's stabilized reply. The window must be started with "
                "--force-renderer-accessibility (scripts/start_chatgpt_ui.cmd)."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace_id": {"type": "string"},
                    "prompt": {"type": "string"},
                    "new_chat": {"type": "boolean", "default": False},
                    "reply_timeout_s": {"type": "number", "default": 90.0, "maximum": 300.0},
                    "stable_ms": {"type": "integer", "default": 1500},
                    "wait": {"type": "boolean", "default": True},
                    "attachments": {
                        "type": "array",
                        "items": {"type": "string"},
                        "maxItems": 5,
                        "description": "Absolute local file paths attached through the page's + menu.",
                    },
                },
                "required": ["workspace_id", "prompt"],
            },
        },
        {
            "name": "read_desktop_chatgpt_ui",
            "description": "Read the open ChatGPT desktop chat without submitting a prompt.",
            "inputSchema": {
                "type": "object",
                "properties": {"workspace_id": {"type": "string"}},
                "required": ["workspace_id"],
            },
        },
        {
            "name": "get_desktop_job",
            "description": "Poll or wait for an async Desktop UI/CDP generation job (including staged files when auto-staged).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace_id": {"type": "string"},
                    "job_id": {"type": "string"},
                    "wait_s": {"type": "number", "minimum": 0, "maximum": 30, "default": 0},
                },
                "required": ["workspace_id", "job_id"],
            },
        },
        {
            "name": "desktop_author_to_worktree",
            "description": (
                "Generate code via Qwen Desktop CDP, Gemini Desktop UI, or ChatGPT Desktop UI and safely "
                "extract+stage it into an isolated worktree with MK1 COM and MK7 secret checks. "
                "Defaults to wait=false (async split-lease + get_desktop_job) to avoid the 3m0s MCP call deadline."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace_id": {"type": "string"},
                    "worktree_path": {"type": "string"},
                    "target_rel_path": {"type": "string"},
                    "prompt": {"type": "string"},
                    "app": {"type": "string", "enum": ["qwen", "gemini", "chatgpt"], "default": "qwen"},
                    "language": {"type": "string", "default": "python"},
                    "block_index": {"type": "integer", "default": 0},
                    "allowed_targets": {"type": "array", "items": {"type": "string"}},
                    "repair_feedback": {"type": "string"},
                    "inject_workspace_snapshot": {"type": "boolean", "default": False},
                    "new_chat": {"type": "boolean", "default": False},
                    "model": {"type": "string", "default": DEFAULT_QWEN_MODEL},
                    "title_prefix": {"type": "string", "default": DEFAULT_CHAT_PREFIX},
                    "reply_timeout_s": {"type": "number", "default": 180.0, "maximum": 300.0},
                    "stable_ms": {"type": "integer", "default": 1800},
                    "wait": {"type": "boolean", "default": False},
                },
                "required": ["workspace_id", "worktree_path", "target_rel_path", "prompt"],
            },
        },
    ]

    def __init__(
        self,
        handoff_adapter: HandoffAdapter,
        *,
        token_registry: ScopedTokenRegistry,
        base_url: str = "http://127.0.0.1:4940",
        staging_ttl_s: float = DEFAULT_STAGING_TTL_S,
        authorization_servers: list[str] | None = None,
        desktop_ui_adapter: GeminiDesktopUIAdapter | None = None,
        qwen_cdp_adapter: QwenDesktopCdpAdapter | None = None,
        chatgpt_ui_adapter: ChatGptDesktopUIAdapter | None = None,
        app_registry: Any = None,
        audience: str | None = None,
        snapshot_probe_fn: Callable[[Path], Mapping[str, Any]] | None = None,
    ) -> None:
        self.adapter = handoff_adapter
        self.desktop_ui_adapter = (
            desktop_ui_adapter
            if desktop_ui_adapter is not None
            else GeminiDesktopUIAdapter(handoff_adapter, state_dir=handoff_adapter.state_dir)
        )
        self.qwen_cdp_adapter = qwen_cdp_adapter if qwen_cdp_adapter is not None else QwenDesktopCdpAdapter()
        # Constructed on first use: the driver touches Win32/UIA and must not run at import time.
        self.chatgpt_ui_adapter = chatgpt_ui_adapter
        self.token_registry = token_registry
        self.base_url = base_url.rstrip("/")
        self.staging_ttl_s = float(staging_ttl_s)
        self.authorization_servers = list(authorization_servers or [])
        self.app_registry = app_registry
        self.audience = audience
        self._snapshot_probe_fn = snapshot_probe_fn
        self._lock = threading.RLock()
        self._staged: dict[str, StagedHandoff] = {}
        self._jobs_lock = threading.Lock()
        self._desktop_jobs: dict[str, dict[str, Any]] = {}
        from .registry.contracts import RouteSpec

        self.routes = [
            RouteSpec("POST", "/mcp/gemini"),
            RouteSpec("GET", "/.well-known/oauth-protected-resource"),
        ]

    name = "gemini_mcp"
    transport = "inproc"
    lifecycle = "eager"
    idle_ttl_s = 0.0
    resource_lock = None
    tool_namespace = ""
    required_scopes = frozenset()
    sort_index = 10
    handle_notification_204 = True

    def healthcheck(self) -> dict[str, Any]:
        return {"status": "ok"}

    def shutdown(self) -> None:
        with self._lock:
            self._staged.clear()

    def on_delivery_failed(self, route: str, status: int, resp_body: bytes) -> None:
        return

    def call_tool(self, name: str, args: dict[str, Any], principal: PrincipalIdentity | None = None) -> dict[str, Any]:
        if principal is None:
            raise PermissionError("authentication required")
        response = self._dispatch_tool(None, name, args, principal)
        if "error" in response:
            return {"isError": True, "content": [{"type": "text", "text": json.dumps(response["error"])}]}
        return response["result"]

    def protected_resource_metadata(self) -> dict[str, Any]:
        return {
            "resource": f"{self.base_url}/mcp/gemini",
            "authorization_servers": self.authorization_servers,
            "bearer_methods_supported": ["header"],
            "scopes_supported": ["mcp:read", "mcp:stage", "mcp:execute", "mcp:approve_write"],
        }

    def _authenticate(self, authorization: str | None) -> PrincipalIdentity | None:
        tok = _bearer(authorization)
        if not tok:
            return None
        return self.token_registry.authenticate(tok)

    def _rpc_err(self, req_id: Any, code: int, message: str, *, data: Any = None) -> dict[str, Any]:
        err: dict[str, Any] = {"code": code, "message": _redact_mk7_text(message)}
        if data is not None:
            err["data"] = _redact_mk7_value(data)
        return {"jsonrpc": "2.0", "id": req_id, "error": err}

    def _tool_result(self, req_id: Any, payload: dict[str, Any], *, is_error: bool = False) -> dict[str, Any]:
        safe = _redact_mk7_value(payload)
        res: dict[str, Any] = {
            "content": [{"type": "text", "text": json.dumps(safe, ensure_ascii=False)}],
            "structuredContent": safe,
        }
        if is_error:
            res["isError"] = True
        return {"jsonrpc": "2.0", "id": req_id, "result": res}

    def handle_http(
        self,
        method: str,
        raw_path: str,
        headers: dict[str, str] | Any,
        body_bytes: bytes = b"",
    ) -> tuple[int, dict[str, str], bytes]:
        path = raw_path.split("?", 1)[0].rstrip("/") or "/"
        hdrs = {str(k).lower(): str(v) for k, v in (headers.items() if hasattr(headers, "items") else [])}
        upper = method.upper()

        if upper == "GET" and path == "/.well-known/oauth-protected-resource":
            out = json.dumps(self.protected_resource_metadata(), ensure_ascii=False).encode("utf-8")
            return 200, {"Content-Type": "application/json", "Cache-Control": "no-store"}, out

        principal = self._authenticate(hdrs.get("authorization"))
        if principal is None:
            return (
                401,
                {
                    "Content-Type": "application/json",
                    "WWW-Authenticate": (
                        f'Bearer realm="router-v6-gemini-mcp", '
                        f'resource_metadata="{self.base_url}/.well-known/oauth-protected-resource"'
                    ),
                },
                b'{"error":"authentication_required"}',
            )
        if principal.role == "chatgpt_web":
            return 403, {"Content-Type": "application/json", "Cache-Control": "no-store"}, b'{"error":"insufficient_role"}'

        if upper != "POST" or path != "/mcp/gemini":
            return 404, {"Content-Type": "application/json"}, b'{"error":"not_found"}'

        try:
            rpc_req = json.loads(body_bytes.decode("utf-8"))
        except Exception:
            out = json.dumps(self._rpc_err(None, -32700, "Parse error")).encode("utf-8")
            return 200, {"Content-Type": "application/json"}, out

        resp = self.handle_rpc(rpc_req, principal=principal)
        if resp is None:
            return 204, {}, b""
        out = json.dumps(redact_secrets(resp), ensure_ascii=False).encode("utf-8")
        return 200, {"Content-Type": "application/json", "Cache-Control": "no-store"}, out

    def handle_rpc(
        self,
        rpc_req: dict[str, Any],
        *,
        authorization: str | None = None,
        principal: PrincipalIdentity | None = None,
    ) -> dict[str, Any] | None:
        if not isinstance(rpc_req, dict):
            return self._rpc_err(None, -32600, "Invalid Request")
        req_id = rpc_req.get("id")
        method = str(rpc_req.get("method") or "")
        params = rpc_req.get("params") or {}

        if principal is None:
            principal = self._authenticate(authorization)
        if principal is None:
            return self._rpc_err(req_id, -32002, "authentication required")
        if principal.role == "chatgpt_web":
            return self._rpc_err(req_id, -32002, "insufficient role for /mcp/gemini")

        if "id" not in rpc_req:
            return None

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "initialize":
            requested_proto = params.get("protocolVersion") if isinstance(params, dict) else None
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": negotiate_mcp_protocol_version(requested_proto),
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "router-v6-gemini-mcp-ingress", "version": "1.0.0"},
                },
            }

        if method == "tools/list":
            tools = list(self.TOOLS)
            if self.app_registry is not None:
                builtin_names = {t["name"] for t in self.TOOLS}
                extra_tools = [
                    t
                    for t in self.app_registry.list_tools(principal=principal, exclude_module=self)
                    if t.get("name") not in builtin_names
                ]
                tools.extend(extra_tools)
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools}}

        if method == "tools/call":
            if not isinstance(params, dict):
                return self._rpc_err(req_id, -32602, "Invalid params")
            tool_name = str(params.get("name") or "")
            args = params.get("arguments") or {}
            if not isinstance(args, dict):
                return self._rpc_err(req_id, -32602, "arguments must be an object")
            if set(args.keys()) & _FORBIDDEN_MCP_KEYS:
                return self._rpc_err(req_id, -32602, "forbidden control/override field in arguments")
            return self._dispatch_tool(req_id, tool_name, args, principal)

        return self._rpc_err(req_id, -32601, f"Method not found: {method}")

    def _allowed_workspace_roots(self) -> tuple[Path, ...]:
        fn = getattr(self.adapter, "_allowed_workspace_roots", None)
        if callable(fn):
            return tuple(fn())
        from .allowed_roots import resolve_extra_allowed_roots

        primary = Path(self.adapter.workspace).resolve()
        return (primary, *resolve_extra_allowed_roots(primary, state_dir=getattr(self.adapter, "state_dir", None)))

    def _prepare_prompt_and_meta(self, args: dict[str, Any]) -> tuple[str, dict[str, Any] | None, dict[str, Any] | None]:
        raw_prompt = str(args.get("prompt") or "")
        inject_snap = bool(args.get("inject_workspace_snapshot", False))
        desktop_ctx = args.get("desktop_context")
        snapshot_meta: dict[str, Any] | None = None
        if inject_snap or desktop_ctx is not None:
            raw_cwd = args.get("cwd")
            ws_target = Path(raw_cwd).resolve() if raw_cwd is not None else self.adapter.workspace
            if not any(ws_target.is_relative_to(root) for root in self._allowed_workspace_roots()):
                raise HandoffValidationError(f"cwd must exist inside workspace {self.adapter.workspace}")
            snap_max = int(args.get("snapshot_max_bytes", 1536))
            raw_prompt, snapshot_meta = build_delegate_brief_with_workspace_snapshot(
                raw_prompt,
                workspace=ws_target,
                desktop_context=desktop_ctx,
                snapshot_probe_fn=self._snapshot_probe_fn,
                max_snapshot_bytes=snap_max,
            )
        req_meta: dict[str, Any] = {}
        if args.get("compact_output"):
            req_meta["compact_output"] = True
        if args.get("max_inline_bytes") is not None:
            req_meta["max_inline_bytes"] = int(args["max_inline_bytes"])
        if snapshot_meta is not None:
            req_meta["workspace_snapshot"] = snapshot_meta
        return raw_prompt, (req_meta or None), snapshot_meta

    def _dispatch_tool(
        self,
        req_id: Any,
        name: str,
        args: dict[str, Any],
        principal: PrincipalIdentity,
    ) -> dict[str, Any]:
        now = time.time()
        with self._lock:
            expired = self._staged.get(str(args.get("staging_id") or ""))
            self._staged = {key: value for key, value in self._staged.items() if value.expires_at >= now}
        if name == "send_handoff_and_resume" and expired is not None and expired.expires_at < now:
            return self._rpc_err(req_id, -32001, "APPROVAL_TOKEN_EXPIRED")
        required_scope = {
            "ask_workspace_readonly": "mcp:execute",
            "stage_handoff": "mcp:stage",
            "send_handoff_and_resume": "mcp:execute",
            "get_handoff_result": "mcp:read",
            "cancel_handoff": "mcp:execute",
            "ask_desktop_gemini_ui": "mcp:execute",
            "ask_desktop_qwen_ui": "mcp:execute",
            "ask_desktop_chatgpt_ui": "mcp:execute",
            "desktop_author_to_worktree": "mcp:execute",
            "get_desktop_job": "mcp:read",
            "read_desktop_gemini_ui": "mcp:read",
            "read_desktop_chatgpt_ui": "mcp:read",
        }.get(name)
        if required_scope is not None and not self._has_scope(principal, required_scope):
            return self._rpc_err(req_id, -32002, f"insufficient scope: {required_scope}")
        if self.audience and not (
            principal.has_scope(f"audience:{self.audience}")
            or getattr(principal, "audience", None) == self.audience
            or self.audience in getattr(principal, "audiences", ())
        ):
            return self._rpc_err(req_id, -32002, "invalid audience")
        if name in {"read_desktop_gemini_ui", "read_desktop_chatgpt_ui"}:
            read_adapter = (
                self.desktop_ui_adapter if name == "read_desktop_gemini_ui" else self._chatgpt_adapter()
            )
            read_fn = getattr(read_adapter, "read_desktop_chat", None)
            if not callable(read_fn):
                return self._rpc_err(req_id, -32000, "Desktop read unavailable", data={"error_code": "READ_DESKTOP_UNAVAILABLE"})
            workspace_id = str(args.get("workspace_id") or "").strip()
            if not workspace_id:
                return self._rpc_err(req_id, -32602, "workspace_id is required")
            try:
                return self._tool_result(req_id, read_fn(workspace_id=workspace_id))
            except UIAdapterError as exc:
                return self._rpc_err(req_id, -32000, str(exc), data={"error_code": exc.code})
            except Exception:
                return self._rpc_err(
                    req_id,
                    -32000,
                    "Desktop UI adapter execution failed",
                    data={"error_code": "UI_ADAPTER_ERROR"},
                )
        if name == "ask_workspace_readonly":
            if principal.role == "observer":
                return self._rpc_err(req_id, -32002, "insufficient role for ask_workspace_readonly")
            if args.get("read_only") is False:
                return self._rpc_err(req_id, -32602, "ask_workspace_readonly requires read_only=True")
            try:
                exec_argv = tuple(args["exec_argv"]) if isinstance(args.get("exec_argv"), list) else None
                raw_q_ttl = args.get("queue_ttl_s")
                if raw_q_ttl is not None and (isinstance(raw_q_ttl, bool) or not isinstance(raw_q_ttl, (int, float))):
                    raise HandoffValidationError("queue_ttl_s must be a finite positive number")
                prompt_text, req_meta, _snap_meta = self._prepare_prompt_and_meta(args)
                req = HandoffRequest(
                    idempotency_key=str(args.get("idempotency_key") or ""),
                    workspace_id=str(args.get("workspace_id") or ""),
                    source_surface="desktop_mcp",
                    agent=str(args.get("agent") or "agy"),
                    prompt=prompt_text,
                    cwd=args.get("cwd"),
                    deadline_s=float(args.get("deadline_s", 120.0)),
                    read_only=True,
                    expect_json=bool(args.get("expect_json", True)),
                    exec_argv=exec_argv,
                    metadata=req_meta,
                    operation=str(args.get("operation") or "start"),
                    target_session_id=(
                        str(args["target_session_id"]) if args.get("target_session_id") is not None else None
                    ),
                    on_busy=str(args.get("on_busy") or "reject"),
                    queue_ttl_s=float(raw_q_ttl) if raw_q_ttl is not None else None,
                    launch_profile=(
                        str(args["launch_profile"]) if args.get("launch_profile") is not None else None
                    ),
                )
                receipt = self.adapter.submit_handoff(req, wait=bool(args.get("wait", True)))
                return self._tool_result(req_id, receipt)
            except HandoffNotFoundError as exc:
                return self._rpc_err(req_id, -32001, str(exc))
            except HandoffConflictError as exc:
                return self._rpc_err(req_id, -32009, str(exc))
            except HandoffWorkspaceError as exc:
                return self._rpc_err(req_id, -32003, str(exc))
            except (HandoffValidationError, ValueError, TypeError) as exc:
                return self._rpc_err(req_id, -32602, str(exc))

        if name == "stage_handoff":
            if principal.role == "observer":
                return self._rpc_err(req_id, -32002, "insufficient role for stage_handoff")
            try:
                exec_argv = tuple(args["exec_argv"]) if isinstance(args.get("exec_argv"), list) else None
                raw_q_ttl = args.get("queue_ttl_s")
                if raw_q_ttl is not None and (isinstance(raw_q_ttl, bool) or not isinstance(raw_q_ttl, (int, float))):
                    raise HandoffValidationError("queue_ttl_s must be a finite positive number")
                prompt_text, req_meta, snapshot_meta = self._prepare_prompt_and_meta(args)
                req = HandoffRequest(
                    idempotency_key=str(args.get("idempotency_key") or ""),
                    workspace_id=str(args.get("workspace_id") or ""),
                    source_surface="desktop_mcp",
                    agent=str(args.get("agent") or "agy"),
                    prompt=prompt_text,
                    cwd=args.get("cwd"),
                    browser_conversation_id=(
                        str(args["browser_conversation_id"]) if args.get("browser_conversation_id") else None
                    ),
                    deadline_s=float(args.get("deadline_s", 120.0)),
                    read_only=bool(args.get("read_only", True)),
                    expect_json=bool(args.get("expect_json", True)),
                    exec_argv=exec_argv,
                    metadata=req_meta,
                    operation=str(args.get("operation") or "start"),
                    target_session_id=(
                        str(args["target_session_id"]) if args.get("target_session_id") is not None else None
                    ),
                    on_busy=str(args.get("on_busy") or "reject"),
                    queue_ttl_s=float(raw_q_ttl) if raw_q_ttl is not None else None,
                    launch_profile=(
                        str(args["launch_profile"]) if args.get("launch_profile") is not None else None
                    ),
                )
                validated_cwd, _ = self.adapter._validate_request(req)
            except HandoffNotFoundError as exc:
                return self._rpc_err(req_id, -32001, str(exc))
            except HandoffWorkspaceError as exc:
                return self._rpc_err(req_id, -32003, str(exc))
            except (HandoffValidationError, ValueError, TypeError) as exc:
                return self._rpc_err(req_id, -32602, str(exc))

            now = time.time()
            token = f"stg-{secrets.token_urlsafe(16)}"
            nonce = secrets.token_hex(8)
            staged = StagedHandoff(
                staging_id=token,
                confirmation_nonce=nonce,
                workspace_id=req.workspace_id,
                idempotency_key=req.idempotency_key,
                agent=req.agent,
                prompt=req.prompt,
                cwd=str(validated_cwd) if not req.read_only else (str(req.cwd) if req.cwd is not None else None),
                browser_conversation_id=req.browser_conversation_id,
                deadline_s=req.deadline_s,
                read_only=req.read_only,
                exec_argv=req.exec_argv,
                expect_json=req.expect_json,
                created_at=now,
                expires_at=now + self.staging_ttl_s,
                operation=req.operation,
                target_session_id=req.target_session_id,
                on_busy=req.on_busy,
                queue_ttl_s=req.queue_ttl_s,
                launch_profile=req.launch_profile,
                metadata=req_meta,
                snapshot_meta=snapshot_meta,
            )
            with self._lock:
                self._staged[token] = staged
            stage_payload: dict[str, Any] = {
                "staged": True,
                "staging_id": token,
                "confirmation_nonce": nonce,
                "workspace_id": staged.workspace_id,
                "idempotency_key": staged.idempotency_key,
                "agent": staged.agent,
                "operation": staged.operation,
                "target_session_id": staged.target_session_id,
                "read_only": staged.read_only,
                "expires_at": staged.expires_at,
                "preview_prompt": staged.prompt[:240],
                "snapshot_injected": snapshot_meta is not None,
            }
            if snapshot_meta is not None:
                stage_payload["snapshot_meta"] = snapshot_meta
            return self._tool_result(req_id, stage_payload)

        if name == "send_handoff_and_resume":
            if principal.role == "observer":
                return self._rpc_err(req_id, -32002, "insufficient role for send_handoff_and_resume")
            token = str(args.get("staging_id") or "").strip()
            nonce = str(args.get("confirmation_nonce") or "").strip()
            ws_id = str(args.get("workspace_id") or "").strip()
            if not token or not nonce or not ws_id:
                return self._rpc_err(req_id, -32001, "APPROVAL_REQUIRED: staging_id, confirmation_nonce, workspace_id required")
            with self._lock:
                staged = self._staged.get(token)
                if staged is None:
                    return self._rpc_err(req_id, -32001, "APPROVAL_REQUIRED: unknown staging_id")
                if staged.workspace_id != ws_id:
                    return self._rpc_err(req_id, -32003, "workspace mismatch for staging_id")
                if staged.used:
                    return self._rpc_err(req_id, -32001, "APPROVAL_TOKEN_ALREADY_USED")
                if time.time() > staged.expires_at:
                    return self._rpc_err(req_id, -32001, "APPROVAL_TOKEN_EXPIRED")
                if not secrets.compare_digest(staged.confirmation_nonce, nonce):
                    return self._rpc_err(req_id, -32001, "APPROVAL_ARGUMENTS_MISMATCH")
                if not staged.read_only and not principal.has_scope("mcp:approve_write"):
                    return self._rpc_err(req_id, -32002, "insufficient scope: mcp:approve_write")
                staged.used = True
            try:
                req = HandoffRequest(
                    idempotency_key=staged.idempotency_key,
                    workspace_id=staged.workspace_id,
                    source_surface="desktop_mcp",
                    agent=staged.agent,
                    prompt=staged.prompt,
                    cwd=staged.cwd,
                    browser_conversation_id=staged.browser_conversation_id,
                    deadline_s=staged.deadline_s,
                    read_only=staged.read_only,
                    expect_json=staged.expect_json,
                    exec_argv=staged.exec_argv,
                    metadata=staged.metadata,
                    operation=staged.operation,
                    target_session_id=staged.target_session_id,
                    on_busy=staged.on_busy,
                    queue_ttl_s=staged.queue_ttl_s,
                    launch_profile=staged.launch_profile,
                )
                receipt = self.adapter.submit_handoff(req, wait=bool(args.get("wait", True)))
                return self._tool_result(req_id, receipt)
            except HandoffNotFoundError as exc:
                return self._rpc_err(req_id, -32001, str(exc))
            except HandoffConflictError as exc:
                return self._rpc_err(req_id, -32009, str(exc))
            except HandoffWorkspaceError as exc:
                return self._rpc_err(req_id, -32003, str(exc))
            except HandoffValidationError as exc:
                return self._rpc_err(req_id, -32602, str(exc))

        if name == "get_handoff_result":
            hid = str(args.get("ingress_handoff_id") or "").strip()
            ws_id = str(args.get("workspace_id") or "").strip()
            try:
                return self._tool_result(req_id, self.adapter.get_handoff_status(hid, workspace_id=ws_id))
            except HandoffNotFoundError as exc:
                return self._rpc_err(req_id, -32001, str(exc))
            except HandoffWorkspaceError as exc:
                return self._rpc_err(req_id, -32003, str(exc))
            except HandoffValidationError as exc:
                return self._rpc_err(req_id, -32602, str(exc))

        if name == "cancel_handoff":
            if principal.role == "observer":
                return self._rpc_err(req_id, -32002, "insufficient role for cancel_handoff")
            hid = str(args.get("ingress_handoff_id") or "").strip()
            ws_id = str(args.get("workspace_id") or "").strip()
            try:
                return self._tool_result(req_id, self.adapter.cancel_handoff(hid, workspace_id=ws_id))
            except HandoffNotFoundError as exc:
                return self._rpc_err(req_id, -32001, str(exc))
            except HandoffWorkspaceError as exc:
                return self._rpc_err(req_id, -32003, str(exc))
            except HandoffValidationError as exc:
                return self._rpc_err(req_id, -32602, str(exc))

        if name in {"ask_desktop_gemini_ui", "ask_desktop_qwen_ui", "ask_desktop_chatgpt_ui"}:
            return self._handle_desktop_chat_tool(req_id, name, principal, args)

        if name == "get_desktop_job":
            return self._handle_get_desktop_job(req_id, args)

        if name == "desktop_author_to_worktree":
            return self._handle_desktop_author_to_worktree(req_id, principal, args)

        if self.app_registry is not None:
            from .chatgpt_web_ingress import (
                ConsultAccessError,
                ConsultConflictError,
                ConsultNotFoundError,
                ConsultValidationError,
            )

            try:
                return {"jsonrpc": "2.0", "id": req_id, "result": self.app_registry.call_tool(name, args, principal)}
            except KeyError:
                pass
            except PermissionError as exc:
                return self._rpc_err(req_id, -32002, str(exc))
            except ConsultNotFoundError as exc:
                return self._rpc_err(req_id, -32001, str(exc))
            except ConsultAccessError as exc:
                return self._rpc_err(req_id, -32003, str(exc))
            except ConsultConflictError as exc:
                return self._rpc_err(req_id, -32009, str(exc))
            except (ConsultValidationError, ValueError) as exc:
                return self._rpc_err(req_id, -32602, str(exc))
            except Exception:
                return self._rpc_err(req_id, -32000, "Tool execution failed")
        return self._rpc_err(req_id, -32601, f"Unknown tool: {name}")

    def _has_scope(self, principal: PrincipalIdentity, scope: str) -> bool:
        if principal.has_scope(scope):
            return True
        # Preserve the published default role grants; explicit restricted registries
        # never gain permissions merely from their role name.
        defaults = ScopedTokenRegistry.DEFAULT_SCOPES.get(principal.role)
        if defaults is None or principal.scopes != frozenset(defaults):
            return False
        return scope in ({"mcp:read", "mcp:stage", "mcp:execute"} if principal.role == "operator" else {"mcp:read"})

    def _chatgpt_adapter(self) -> ChatGptDesktopUIAdapter:
        """Lazily build the ChatGPT desktop adapter: its driver binds Win32/UIA on creation."""
        if self.chatgpt_ui_adapter is None:
            try:
                self.chatgpt_ui_adapter = ChatGptDesktopUIAdapter()
            except ChatGptDriverError as exc:
                err = UIAdapterError("ChatGPT Desktop UI adapter is unavailable")
                err.code = "CHATGPT_UNAVAILABLE"
                raise err from exc
        return self.chatgpt_ui_adapter

    def _stage_worktree_from_reply(
        self,
        *,
        reply_text: str,
        worktree_root: Path,
        target_rel_path: str,
        language: str,
        block_index: int,
        allowed_targets: list[str] | None,
    ) -> dict[str, Any]:
        import subprocess
        from .desktop_code_pipeline import stage_desktop_authored_bundle

        staged = stage_desktop_authored_bundle(
            reply_text,
            target_rel_path,
            worktree_root,
            language=language,
            block_index=block_index,
            allowed_targets=allowed_targets,
        )
        rel_staged = [p.resolve().relative_to(worktree_root).as_posix() for p in staged]
        diff_stat = ""
        try:
            if rel_staged and self._can_read_git_diff(worktree_root):
                from .safe_git import git_command, git_env

                proc = subprocess.run(
                    git_command(worktree_root, "diff", "--stat", "--", *rel_staged),
                    stdin=subprocess.DEVNULL,
                    capture_output=True, text=True, encoding="utf-8", errors="replace",
                    timeout=5, check=False, env=git_env(),
                )
                if proc.returncode == 0:
                    diff_stat = (proc.stdout or "").strip()
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
            # A missing optional summary must not undo already staged files.
            diff_stat = ""
        return {
            "staged_files": rel_staged,
            "diff_stat": diff_stat,
        }

    def _spawn_desktop_job(
        self,
        *,
        workspace_id: str,
        app: str,
        prompt: str,
        new_chat: bool,
        reply_timeout_s: float,
        stable_ms: int,
        model: str = DEFAULT_QWEN_MODEL,
        title_prefix: str = DEFAULT_CHAT_PREFIX,
        stage_spec: dict[str, Any] | None = None,
        attachments: list[str] | None = None,
    ) -> dict[str, Any]:
        job_id = f"djob-{secrets.token_hex(6)}"
        done_event = threading.Event()
        submit_meta: dict[str, Any] = {}
        use_split_lease = False

        if app == "qwen":
            submit_fn = getattr(self.qwen_cdp_adapter, "submit_desktop_chat", None)
            await_fn = getattr(self.qwen_cdp_adapter, "await_desktop_chat_reply", None)
            if callable(submit_fn) and callable(await_fn):
                submit_meta = submit_fn(workspace_id=workspace_id, prompt=prompt, new_chat=new_chat, model=model)
                use_split_lease = True
        elif app == "chatgpt":
            chatgpt_adapter = self._chatgpt_adapter()
            if chatgpt_adapter is None:
                err = UIAdapterError("ChatGPT Desktop UI adapter is not configured")
                err.code = "CHATGPT_UNAVAILABLE"
                raise err
            submit_fn = getattr(chatgpt_adapter, "submit_desktop_chat", None)
            await_fn = getattr(chatgpt_adapter, "await_desktop_chat_reply", None)
            if callable(submit_fn) and callable(await_fn):
                cand = submit_fn(
                    workspace_id=workspace_id,
                    prompt=prompt,
                    new_chat=new_chat,
                    attachments=attachments,
                )
                if isinstance(cand, dict) and "hwnd" in cand:
                    submit_meta = cand
                    use_split_lease = True
        else:
            submit_fn = getattr(self.desktop_ui_adapter, "submit_desktop_chat", None)
            await_fn = getattr(self.desktop_ui_adapter, "await_desktop_chat_reply", None)
            if callable(submit_fn) and callable(await_fn):
                submit_meta = submit_fn(
                    workspace_id=workspace_id, prompt=prompt, title_prefix=title_prefix, new_chat=new_chat
                )
                use_split_lease = True

        job_rec: dict[str, Any] = {
            "job_id": job_id,
            "workspace_id": workspace_id,
            "app": app,
            "status": "running",
            "created_at": time.time(),
            "done_event": done_event,
        }
        with self._jobs_lock:
            self._desktop_jobs[job_id] = job_rec

        def _worker() -> None:
            try:
                if app == "qwen":
                    if use_split_lease:
                        res = self.qwen_cdp_adapter.await_desktop_chat_reply(
                            ws_url=submit_meta["ws_url"],
                            url=submit_meta["url"],
                            title=submit_meta["title"],
                            prev_count=submit_meta["prev_count"],
                            prev_reply=submit_meta["prev_reply"],
                            used_model=submit_meta.get("used_model", ""),
                            reply_timeout_s=reply_timeout_s,
                            stable_ms=stable_ms,
                        )
                    else:
                        res = self.qwen_cdp_adapter.ask_desktop_chat(
                            workspace_id=workspace_id,
                            prompt=prompt,
                            new_chat=new_chat,
                            reply_timeout_s=reply_timeout_s,
                            stable_ms=stable_ms,
                            model=model,
                        )
                elif app == "chatgpt":
                    if use_split_lease:
                        res = chatgpt_adapter.await_desktop_chat_reply(
                            workspace_id=workspace_id,
                            hwnd=submit_meta["hwnd"],
                            window_title=submit_meta.get("window_title") or "",
                            previous=submit_meta.get("previous") or "",
                            prompt=prompt,
                            ready_before=int(submit_meta.get("ready_before") or 0),
                            reply_timeout_s=reply_timeout_s,
                            stable_ms=stable_ms,
                            attached=submit_meta.get("attached"),
                            new_chat=bool(submit_meta.get("new_chat", new_chat)),
                        )
                    else:
                        res = chatgpt_adapter.ask_desktop_chat(
                            workspace_id=workspace_id,
                            prompt=prompt,
                            new_chat=new_chat,
                            reply_timeout_s=reply_timeout_s,
                            stable_ms=stable_ms,
                            **({"attachments": attachments} if attachments is not None else {}),
                        )
                else:
                    if use_split_lease:
                        res = self.desktop_ui_adapter.await_desktop_chat_reply(
                            workspace_id=workspace_id,
                            hwnd=submit_meta["hwnd"],
                            chat_title=submit_meta.get("chat_title") or "",
                            prev_reply=submit_meta.get("prev_reply") or "",
                            prompt=prompt,
                            reply_timeout_s=reply_timeout_s,
                            stable_ms=stable_ms,
                            clear_verified=submit_meta.get("clear_verified"),
                        )
                    else:
                        res = self.desktop_ui_adapter.ask_desktop_chat(
                            workspace_id=workspace_id,
                            prompt=prompt,
                            title_prefix=title_prefix,
                            new_chat=new_chat,
                            reply_timeout_s=reply_timeout_s,
                            stable_ms=stable_ms,
                        )
                out_res = dict(res)
                if stage_spec is not None:
                    staged_info = self._stage_worktree_from_reply(
                        reply_text=str(out_res.get("reply") or ""),
                        **stage_spec,
                    )
                    out_res.update(staged_info)
                    out_res["worktree_path"] = str(stage_spec["worktree_root"])
                try:
                    from .board_projector import project_board_event

                    st_dir = getattr(self.adapter, "state_dir", None)
                    staged = out_res.get("staged_files") or []
                    msg = (
                        f"[{app}->worktree] staged {', '.join(staged[:4])}"
                        if staged
                        else f"[{app}] reply ready ({len(str(out_res.get('reply') or ''))} chars)"
                    )
                    project_board_event(st_dir, channel="desktop:author", sender=f"desktop:{app}", role="worker", summary=msg, tags=["desktop", app, "async"])
                except Exception:
                    pass
                with self._jobs_lock:
                    job_rec["status"] = "completed"
                    job_rec["result"] = out_res
            except Exception as exc:
                err_code = getattr(exc, "code", None) or "DESKTOP_JOB_ERROR"
                with self._jobs_lock:
                    job_rec["status"] = "failed"
                    job_rec["error"] = str(redact_secrets(str(exc)))
                    job_rec["error_code"] = str(err_code)
            finally:
                done_event.set()

        th = threading.Thread(target=_worker, name=f"desktop-job-{job_id}", daemon=True)
        th.start()
        return {"ok": True, "mode": "async", "job_id": job_id, "status": "running", "app": app}

    def _handle_get_desktop_job(self, req_id: Any, args: dict[str, Any]) -> dict[str, Any]:
        ws_id = str(args.get("workspace_id") or "").strip()
        job_id = str(args.get("job_id") or "").strip()
        if not ws_id or not job_id:
            return self._rpc_err(req_id, -32602, "workspace_id and job_id are required")
        try:
            wait_s = float(args.get("wait_s", 0.0))
        except (TypeError, ValueError):
            return self._rpc_err(req_id, -32602, "wait_s must be a number")
        if not (0.0 <= wait_s <= 30.0):
            return self._rpc_err(req_id, -32602, "wait_s must be within [0.0, 30.0]")
        with self._jobs_lock:
            job = self._desktop_jobs.get(job_id)
            if job is None:
                return self._rpc_err(req_id, -32001, f"Unknown desktop job: {job_id}")
            if job["workspace_id"] != ws_id:
                return self._rpc_err(req_id, -32003, "workspace mismatch for desktop job")
            done_event = job["done_event"]
        if wait_s > 0.0:
            done_event.wait(timeout=wait_s)
        with self._jobs_lock:
            job = self._desktop_jobs[job_id]
            snapshot: dict[str, Any] = {
                "job_id": job_id,
                "app": job["app"],
                "status": job["status"],
                "elapsed_s": round(time.time() - float(job["created_at"]), 3),
            }
            if job["status"] == "completed":
                snapshot["ok"] = True
                snapshot["result"] = redact_secrets(job["result"])
            elif job["status"] == "failed":
                snapshot["ok"] = False
                snapshot["error"] = job.get("error") or "Desktop job failed"
                snapshot["error_code"] = job.get("error_code") or "DESKTOP_JOB_ERROR"
            else:
                snapshot["ok"] = True
        return self._tool_result(req_id, snapshot)

    def _writable_workspace_roots(self) -> tuple[Path, ...]:
        write_roots = getattr(self.adapter, "_allowed_write_roots", None)
        if callable(write_roots):
            roots = tuple(write_roots())
        elif callable(getattr(self.adapter, "_allowed_workspace_roots", None)):
            roots = self._allowed_workspace_roots()
        else:
            from .allowed_roots import resolve_extra_allowed_roots

            primary = Path(self.adapter.workspace).resolve()
            roots = (primary, *resolve_extra_allowed_roots(primary, explicit_env_only=True))
        return roots

    def _can_read_git_diff(self, root: Path) -> bool:
        from .gui.git_trust import (
            _has_unsafe_git_config, _is_link_or_reparse, _trusted_worktree_root, _worktree_is_trusted,
        )

        roots = self._writable_workspace_roots()
        marker = root / ".git"
        if root in roots and not _is_link_or_reparse(marker) and marker.is_dir():
            return not _has_unsafe_git_config(marker, marker)
        parent = root.parent
        if parent.name != ".worktrees" or parent.parent not in roots:
            return False
        return _worktree_is_trusted(root, parent, _trusted_worktree_root(parent.parent))

    def _resolve_safe_worktree_root(self, raw_worktree_path: str) -> Path:
        raw = str(raw_worktree_path or "").strip()
        if not raw:
            raise ValueError("worktree_path is required")
        p = Path(raw).expanduser()
        roots = self._writable_workspace_roots()
        if not roots:
            raise PermissionError("No writable workspace roots")
        resolved = (p if p.is_absolute() else (roots[0] / p)).resolve()
        if not any(resolved == r or resolved.is_relative_to(r) for r in roots):
            raise PermissionError(f"worktree_path {raw!r} escapes allowed workspace roots")
        return resolved

    def _handle_desktop_author_to_worktree(
        self,
        req_id: Any,
        principal: PrincipalIdentity,
        args: dict[str, Any],
    ) -> dict[str, Any]:
        from .desktop_code_pipeline import DesktopCodePipelineError, _validate_target_path

        if principal.role == "observer":
            return self._rpc_err(req_id, -32002, "insufficient role for desktop_author_to_worktree")
        ws_id = str(args.get("workspace_id") or "").strip()
        if not ws_id:
            return self._rpc_err(req_id, -32602, "workspace_id is required")
        app = str(args.get("app") or "qwen").strip().lower()
        if app not in {"qwen", "gemini", "chatgpt"}:
            return self._rpc_err(req_id, -32602, "app must be 'qwen', 'gemini', or 'chatgpt'")
        target_rel = str(args.get("target_rel_path") or "").strip()
        prompt = str(args.get("prompt") or "")
        if not target_rel or not prompt.strip():
            return self._rpc_err(req_id, -32602, "target_rel_path and non-empty prompt are required")
        language = str(args.get("language") or "python").strip() or "python"
        block_index = int(args.get("block_index", 0))
        allowed_targets = args.get("allowed_targets")
        if allowed_targets is not None and (
            not isinstance(allowed_targets, list) or not all(isinstance(x, str) and x.strip() for x in allowed_targets)
        ):
            return self._rpc_err(req_id, -32602, "allowed_targets must be a list of strings")
        try:
            wt_root = self._resolve_safe_worktree_root(str(args.get("worktree_path") or ""))
            _validate_target_path(target_rel, wt_root)
            if allowed_targets:
                for rel_item in allowed_targets:
                    _validate_target_path(rel_item, wt_root)
        except PermissionError as exc:
            return self._rpc_err(req_id, -32003, str(exc))
        except (ValueError, DesktopCodePipelineError) as exc:
            return self._rpc_err(req_id, -32602, str(exc))

        try:
            reply_timeout_s = float(args.get("reply_timeout_s", 180.0))
            default_stable = 1800 if app == "qwen" else (1500 if app == "chatgpt" else 2500)
            stable_ms = int(args.get("stable_ms", default_stable))
        except (TypeError, ValueError) as exc:
            return self._rpc_err(req_id, -32602, f"invalid timing parameter: {exc}")
        if not (0.1 <= reply_timeout_s <= 300.0):
            return self._rpc_err(req_id, -32602, "reply_timeout_s must be within [0.1, 300.0]")

        prepared_prompt, _, _ = self._prepare_prompt_and_meta(args)
        feedback = str(args.get("repair_feedback") or "").strip()
        if feedback:
            prepared_prompt = (
                f"{prepared_prompt}\n\n--- CLI VERIFICATION FEEDBACK TO FIX ---\n{redact_secrets(feedback)}"
            )
        new_chat = bool(args.get("new_chat", False))
        wait = bool(args.get("wait", False))
        model = str(args.get("model") or DEFAULT_QWEN_MODEL).strip() or DEFAULT_QWEN_MODEL
        title_prefix = str(args.get("title_prefix") or DEFAULT_CHAT_PREFIX).strip() or DEFAULT_CHAT_PREFIX
        stage_spec = {
            "worktree_root": wt_root,
            "target_rel_path": target_rel,
            "language": language,
            "block_index": block_index,
            "allowed_targets": allowed_targets,
        }
        try:
            if not wait:
                return self._tool_result(
                    req_id,
                    self._spawn_desktop_job(
                        workspace_id=ws_id,
                        app=app,
                        prompt=prepared_prompt,
                        new_chat=new_chat,
                        reply_timeout_s=reply_timeout_s,
                        stable_ms=stable_ms,
                        model=model,
                        title_prefix=title_prefix,
                        stage_spec=stage_spec,
                    ),
                )
            if app == "qwen":
                chat_res = self.qwen_cdp_adapter.ask_desktop_chat(
                    workspace_id=ws_id,
                    prompt=prepared_prompt,
                    new_chat=new_chat,
                    reply_timeout_s=reply_timeout_s,
                    stable_ms=stable_ms,
                    model=model,
                )
            elif app == "chatgpt":
                chatgpt_adapter = self._chatgpt_adapter()
                if chatgpt_adapter is None:
                    err = UIAdapterError("ChatGPT Desktop UI adapter is not configured")
                    err.code = "CHATGPT_UNAVAILABLE"
                    raise err
                chat_res = chatgpt_adapter.ask_desktop_chat(
                    workspace_id=ws_id,
                    prompt=prepared_prompt,
                    new_chat=new_chat,
                    reply_timeout_s=reply_timeout_s,
                    stable_ms=stable_ms,
                )
            else:
                chat_res = self.desktop_ui_adapter.ask_desktop_chat(
                    workspace_id=ws_id,
                    prompt=prepared_prompt,
                    title_prefix=title_prefix,
                    new_chat=new_chat,
                    reply_timeout_s=reply_timeout_s,
                    stable_ms=stable_ms,
                )
            reply_txt = str(chat_res.get("reply") or "")
            staged_info = self._stage_worktree_from_reply(reply_text=reply_txt, **stage_spec)
            preview = reply_txt if len(reply_txt) <= 400 else reply_txt[:397] + "..."
            try:
                from .board_projector import project_board_event

                project_board_event(
                    getattr(self.adapter, "state_dir", None),
                    channel="desktop:author",
                    sender=f"desktop:{app}",
                    role="worker",
                    summary=f"[{app}->worktree] staged {', '.join(staged_info.get('staged_files') or [])}",
                    tags=["desktop", app, "worktree"],
                )
            except Exception:
                pass
            payload: dict[str, Any] = {
                "ok": True,
                "app": app,
                "worktree_path": str(wt_root),
                **staged_info,
                "reply_chars": len(reply_txt),
                "reply_preview": preview,
            }
            if chat_res.get("model"):
                payload["model"] = chat_res["model"]
            if chat_res.get("requested_model"):
                payload["requested_model"] = chat_res["requested_model"]
            if "model_matched" in chat_res:
                payload["model_matched"] = chat_res["model_matched"]
            return self._tool_result(req_id, payload)
        except DesktopCodePipelineError as exc:
            return self._rpc_err(req_id, -32602, str(exc), data={"error_code": exc.code})
        except UISecretBlockedError as exc:
            return self._rpc_err(req_id, -32602, str(exc), data={"error_code": exc.code})
        except (UIAdapterError, CdpUnavailableError, CdpProtocolError) as exc:
            return self._rpc_err(req_id, -32000, str(exc), data={"error_code": exc.code})
        except Exception:
            return self._rpc_err(
                req_id,
                -32000,
                "Desktop authoring to worktree failed",
                data={"error_code": "DESKTOP_AUTHOR_ERROR"},
            )

    def _handle_desktop_chat_tool(
        self,
        req_id: Any,
        name: str,
        principal: PrincipalIdentity,
        args: dict[str, Any],
    ) -> dict[str, Any]:
        if principal.role == "observer":
            return self._rpc_err(req_id, -32002, f"insufficient role for {name}")
        ws_id = str(args.get("workspace_id") or "").strip()
        prompt = str(args.get("prompt") or "")
        if not ws_id:
            return self._rpc_err(req_id, -32602, "workspace_id is required")
        if not prompt.strip():
            return self._rpc_err(req_id, -32602, "prompt must be a non-empty string")
        new_chat = bool(args.get("new_chat", False))
        wait = bool(args.get("wait", True))
        default_stable = {"ask_desktop_gemini_ui": 2500, "ask_desktop_chatgpt_ui": 1500}.get(name, 1800)
        if not wait and name in {"ask_desktop_gemini_ui", "ask_desktop_qwen_ui"}:
            default_timeout = 240.0
            max_timeout_s = 360.0
        else:
            default_timeout = (
                120.0
                if name == "ask_desktop_gemini_ui"
                else (90.0 if name == "ask_desktop_chatgpt_ui" else 150.0)
            )
            max_timeout_s = 300.0
        try:
            reply_timeout_s = float(args.get("reply_timeout_s", default_timeout))
            stable_ms = int(args.get("stable_ms", default_stable))
        except (TypeError, ValueError) as exc:
            return self._rpc_err(req_id, -32602, f"invalid timing parameter: {exc}")
        if not (0.1 <= reply_timeout_s <= max_timeout_s):
            return self._rpc_err(req_id, -32602, f"reply_timeout_s must be within [0.1, {max_timeout_s}]")
        if not (50 <= stable_ms <= 30000):
            return self._rpc_err(req_id, -32602, "stable_ms must be within [50, 30000]")
        try:
            if name in {"ask_desktop_gemini_ui", "ask_desktop_qwen_ui", "ask_desktop_chatgpt_ui"} and not wait:
                if name == "ask_desktop_chatgpt_ui":
                    attachments = args.get("attachments")
                    if attachments is not None and (
                        not isinstance(attachments, list)
                        or not all(isinstance(item, str) for item in attachments)
                    ):
                        return self._rpc_err(req_id, -32602, "attachments must be a list of paths")
                    app = "chatgpt"
                else:
                    attachments = None
                    app = "gemini" if name == "ask_desktop_gemini_ui" else "qwen"
                model = str(args.get("model") or DEFAULT_QWEN_MODEL).strip() or DEFAULT_QWEN_MODEL
                title_prefix = str(args.get("title_prefix") or DEFAULT_CHAT_PREFIX).strip() or DEFAULT_CHAT_PREFIX
                return self._tool_result(
                    req_id,
                    self._spawn_desktop_job(
                        workspace_id=ws_id,
                        app=app,
                        prompt=prompt,
                        new_chat=new_chat,
                        reply_timeout_s=reply_timeout_s,
                        stable_ms=stable_ms,
                        model=model,
                        title_prefix=title_prefix,
                        attachments=attachments,
                    ),
                )
            if name == "ask_desktop_gemini_ui":
                title_prefix = str(args.get("title_prefix") or DEFAULT_CHAT_PREFIX).strip() or DEFAULT_CHAT_PREFIX
                result = self.desktop_ui_adapter.ask_desktop_chat(
                    workspace_id=ws_id,
                    prompt=prompt,
                    title_prefix=title_prefix,
                    new_chat=new_chat,
                    reply_timeout_s=reply_timeout_s,
                    stable_ms=stable_ms,
                )
            elif name == "ask_desktop_qwen_ui":
                model = str(args.get("model") or DEFAULT_QWEN_MODEL).strip() or DEFAULT_QWEN_MODEL
                result = self.qwen_cdp_adapter.ask_desktop_chat(
                    workspace_id=ws_id,
                    prompt=prompt,
                    new_chat=new_chat,
                    reply_timeout_s=reply_timeout_s,
                    stable_ms=stable_ms,
                    model=model,
                )
            else:
                attachments = args.get("attachments")
                if attachments is not None and (
                    not isinstance(attachments, list)
                    or not all(isinstance(item, str) for item in attachments)
                ):
                    return self._rpc_err(req_id, -32602, "attachments must be a list of paths")
                result = self._chatgpt_adapter().ask_desktop_chat(
                    workspace_id=ws_id,
                    prompt=prompt,
                    new_chat=new_chat,
                    reply_timeout_s=reply_timeout_s,
                    stable_ms=stable_ms,
                    attachments=attachments,
                )
            return self._tool_result(req_id, result)
        except UISecretBlockedError as exc:
            return self._rpc_err(req_id, -32602, str(exc), data={"error_code": exc.code})
        except (UIAdapterError, CdpUnavailableError, CdpProtocolError) as exc:
            return self._rpc_err(req_id, -32000, str(exc), data={"error_code": exc.code})
        except Exception:
            return self._rpc_err(
                req_id,
                -32000,
                "Desktop UI adapter execution failed",
                data={"error_code": "UI_ADAPTER_ERROR"},
            )
