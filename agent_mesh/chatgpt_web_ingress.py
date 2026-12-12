"""Dedicated ChatGPT Web consultation participant for Agent Mesh (`/mcp/chatgpt`).

Security & protocol invariants:
- Separate least-privilege credential (`role="chatgpt_web"`, scopes `consult:read`, `consult:submit`, `max_depth=0`).
- `/mcp/chatgpt` exposes strictly two tools: `get_assigned_task(task_id)` and `submit_task_result(task_id, result)`.
- Access is restricted to the specifically assigned `task_id` (`recipient == "chatgpt_web"`); unknown or foreign
  task IDs are rejected fail-closed.
- Zero shell, repository, worktree, or delegation access; canonical Mesh envelope always enforces `files_modified: []`
  and `untrusted_advice: True`.
- Repeat submissions are idempotent: the original receipt is returned with `idempotent_replay=True` without
  overwriting or duplicating results.
- Supports both `mcp_tunnel` delivery (over `/mcp/chatgpt`) and `manual` fallback (`submit_chatgpt_manual_result`)
  through the exact same `task_id`.
"""

from __future__ import annotations

import json
import re
import secrets
import sqlite3
from contextlib import closing
import threading
import time
from typing import Any

from .bus_config import PrincipalIdentity, ScopedTokenRegistry
from .events import EventProvenance, redact_secrets
from .mcp_protocol import LATEST_MCP_PROTOCOL_VERSION, negotiate_mcp_protocol_version
from .task_service import TaskService

MCP_PROTOCOL_VERSION = LATEST_MCP_PROTOCOL_VERSION
_TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_FORBIDDEN_KEYS = frozenset({
    "shell",
    "shell_command",
    "auto_approve",
    "dangerously_skip_permissions",
    "bypass_auth",
    "role",
    "scopes",
})
_DELIVERY_MODES = frozenset({"mcp_tunnel", "manual"})
_MAX_PROMPT_CHARS = 32768
_MAX_EXCERPTS = 16
_MAX_EXCERPT_CHARS = 16384
_MAX_RESULT_CHARS = 65536


class ConsultError(Exception):
    """Base error for ChatGPT Web consultation operations."""


class ConsultNotFoundError(ConsultError):
    """Raised when the requested task ID does not exist."""


class ConsultAccessError(ConsultError):
    """Raised when the task ID belongs to another participant or caller lacks access."""


class ConsultValidationError(ConsultError):
    """Raised when task or result arguments violate consultation constraints."""


class ConsultConflictError(ConsultError):
    """Raised when a duplicate task ID is registered with conflicting intent."""


def _bearer(header: str | None) -> str:
    if not isinstance(header, str):
        return ""
    stripped = header.strip()
    if stripped.lower().startswith("bearer "):
        return stripped[7:].strip()
    return ""


def _validate_task_id(value: object) -> str:
    if not isinstance(value, str):
        raise ConsultValidationError("task_id must be a non-empty string")
    cleaned = value.strip()
    if not _TASK_ID_RE.fullmatch(cleaned):
        raise ConsultValidationError("task_id contains invalid characters or length")
    return cleaned


def _normalize_excerpts(excerpts: object) -> list[dict[str, str]]:
    if excerpts is None:
        return []
    if not isinstance(excerpts, list) or len(excerpts) > _MAX_EXCERPTS:
        raise ConsultValidationError(f"excerpts must be a list of at most {_MAX_EXCERPTS} items")
    normalized: list[dict[str, str]] = []
    for idx, item in enumerate(excerpts, start=1):
        if isinstance(item, str):
            label, content = f"excerpt_{idx}", item
        elif isinstance(item, dict):
            if set(item.keys()) & _FORBIDDEN_KEYS:
                raise ConsultValidationError("forbidden control field in excerpt")
            label = str(item.get("label") or f"excerpt_{idx}").strip()[:128] or f"excerpt_{idx}"
            raw_content = item.get("content")
            if not isinstance(raw_content, str):
                raise ConsultValidationError("excerpt dict must contain string 'content'")
            content = raw_content
        else:
            raise ConsultValidationError("each excerpt must be a string or {label, content} object")
        if len(content) > _MAX_EXCERPT_CHARS:
            raise ConsultValidationError(f"excerpt exceeds {_MAX_EXCERPT_CHARS} characters")
        safe_content = redact_secrets(content)
        normalized.append({"label": label, "content": str(safe_content)})
    return normalized


def _normalize_result(
    result: object,
    *,
    observed_model_arg: object = None,
) -> tuple[str, str, list[str], str | None]:
    clean_model: str | None = None
    if observed_model_arg is not None:
        if not isinstance(observed_model_arg, str) or len(observed_model_arg.strip()) > 128:
            raise ConsultValidationError("observed_model must be a string up to 128 characters")
        clean_model = observed_model_arg.strip() or None

    if isinstance(result, str):
        text = str(redact_secrets(result)).strip()
        if not text:
            raise ConsultValidationError("result text must be non-empty")
        if len(text) > _MAX_RESULT_CHARS:
            raise ConsultValidationError(f"result exceeds {_MAX_RESULT_CHARS} characters")
        summary = text.splitlines()[0][:240]
        return summary, text, [], clean_model

    if not isinstance(result, dict):
        raise ConsultValidationError("result must be a non-empty string or JSON object")
    if set(result.keys()) & _FORBIDDEN_KEYS:
        raise ConsultValidationError("forbidden control field in result")
    if "files_modified" in result:
        fm = result["files_modified"]
        if not isinstance(fm, list) or len(fm) != 0:
            raise ConsultValidationError("chatgpt_web consultation is read-only: files_modified must be []")

    if clean_model is None and result.get("observed_model") is not None:
        raw_model = result["observed_model"]
        if not isinstance(raw_model, str) or len(raw_model.strip()) > 128:
            raise ConsultValidationError("observed_model must be a string up to 128 characters")
        clean_model = raw_model.strip() or None

    raw_response = result.get("response_text")
    if raw_response is None:
        raw_response = result.get("answer") or result.get("summary")
    if not isinstance(raw_response, str) or not raw_response.strip():
        raise ConsultValidationError("result object must include non-empty 'response_text' or 'summary'")
    response_text = str(redact_secrets(raw_response)).strip()
    if len(response_text) > _MAX_RESULT_CHARS:
        raise ConsultValidationError(f"result exceeds {_MAX_RESULT_CHARS} characters")

    raw_summary = result.get("summary")
    summary = str(redact_secrets(raw_summary)).strip()[:400] if isinstance(raw_summary, str) and raw_summary.strip() else response_text.splitlines()[0][:240]

    raw_actions = result.get("action_items")
    action_items: list[str] = []
    if raw_actions is not None:
        if not isinstance(raw_actions, list) or len(raw_actions) > 32:
            raise ConsultValidationError("action_items must be a list of up to 32 strings")
        for item in raw_actions:
            if not isinstance(item, str):
                raise ConsultValidationError("action_items must contain strings")
            cleaned = str(redact_secrets(item)).strip()
            if cleaned:
                action_items.append(cleaned[:500])

    return summary, response_text, action_items, clean_model


def _has_operator_scope(principal: PrincipalIdentity, scope: str) -> bool:
    if principal.has_scope(scope):
        return True
    defaults = ScopedTokenRegistry.DEFAULT_SCOPES.get(principal.role)
    if defaults is None or principal.scopes != frozenset(defaults):
        return False
    return scope in ({"mcp:read", "mcp:stage", "mcp:execute"} if principal.role == "operator" else {"mcp:read"})


class ChatGptConsultationStore:
    """Durable consultation task store integrated with Mesh TaskService."""

    def __init__(self, task_service: TaskService) -> None:
        self.task_service = task_service
        self.db_path = task_service.db_path
        self._lock = threading.RLock()
        self._init_table()

    def _init_table(self) -> None:
        with closing(sqlite3.connect(self.db_path, timeout=10)) as db, db:
            db.execute("PRAGMA busy_timeout=10000")
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS chatgpt_consult_tasks (
                    task_id TEXT PRIMARY KEY,
                    recipient TEXT NOT NULL,
                    owner_key TEXT NOT NULL,
                    workspace_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    prompt TEXT NOT NULL,
                    excerpts_json TEXT NOT NULL,
                    delivery_mode TEXT,
                    observed_model TEXT,
                    receipt_id TEXT,
                    envelope_json TEXT,
                    created_at REAL NOT NULL,
                    completed_at REAL
                )
                """
            )
            db.commit()

    def create_task(
        self,
        *,
        owner_key: str,
        workspace_id: str,
        prompt: str,
        excerpts: list[Any] | None = None,
        task_id: str | None = None,
        recipient: str = "chatgpt_web",
    ) -> dict[str, Any]:
        ws_id = str(workspace_id or "").strip()
        if not ws_id:
            raise ConsultValidationError("workspace_id is required")
        if not isinstance(prompt, str) or not prompt.strip():
            raise ConsultValidationError("prompt must be a non-empty string")
        if len(prompt) > _MAX_PROMPT_CHARS:
            raise ConsultValidationError(f"prompt exceeds {_MAX_PROMPT_CHARS} characters")
        clean_recipient = str(recipient or "chatgpt_web").strip() or "chatgpt_web"
        clean_task_id = _validate_task_id(task_id) if task_id is not None else f"gpt_{secrets.token_hex(6)}"
        safe_prompt = str(redact_secrets(prompt)).strip()
        safe_excerpts = _normalize_excerpts(excerpts)
        excerpts_json = json.dumps(safe_excerpts, ensure_ascii=False)
        now = time.time()

        with self._lock:
            existing_task = self.task_service.get_task(clean_task_id)
            if existing_task is not None:
                raise ConsultConflictError(f"task_id already exists in TaskService: {clean_task_id}")
            try:
                self.task_service.register_task(
                    clean_task_id,
                    owner_key,
                    metadata={
                        "kind": "chatgpt_consult",
                        "recipient": clean_recipient,
                        "workspace_id": ws_id,
                    },
                )
            except PermissionError as exc:
                raise ConsultConflictError(f"task_id already registered: {clean_task_id}") from exc

            with closing(sqlite3.connect(self.db_path, timeout=10)) as db, db:
                db.execute("PRAGMA busy_timeout=10000")
                db.execute(
                    """
                    INSERT INTO chatgpt_consult_tasks (
                        task_id, recipient, owner_key, workspace_id, status,
                        prompt, excerpts_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (clean_task_id, clean_recipient, owner_key, ws_id, "queued", safe_prompt, excerpts_json, now),
                )
                db.commit()

            self.task_service.record_mesh_event(
                task_id=clean_task_id,
                kind="chatgpt_consult_created",
                producer="operator",
                provenance=EventProvenance.AGENT_REPORTED,
                payload={
                    "recipient": clean_recipient,
                    "workspace_id": ws_id,
                    "excerpts_count": len(safe_excerpts),
                    "http_status": 202,
                },
            )

        return {
            "accepted": True,
            "http_status": 202,
            "status": "queued",
            "task_id": clean_task_id,
            "recipient": clean_recipient,
            "workspace_id": ws_id,
            "excerpts_count": len(safe_excerpts),
            "browser_prompt": f"Используй Agent Mesh, разбери задачу {clean_task_id} и верни результат в Mesh",
            "manual_fallback_hint": (
                f"If MCP connector access is unavailable, copy ChatGPT's reply and call "
                f"submit_chatgpt_manual_result(workspace_id={ws_id!r}, task_id={clean_task_id!r}, result=...)."
            ),
        }

    def _fetch_for_recipient(self, task_id: str, expected_recipient: str) -> sqlite3.Row:
        clean_id = _validate_task_id(task_id)
        with closing(sqlite3.connect(self.db_path, timeout=10)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA busy_timeout=10000")
            row = db.execute(
                "SELECT * FROM chatgpt_consult_tasks WHERE task_id = ?",
                (clean_id,),
            ).fetchone()
        if row is None:
            if self.task_service.get_task(clean_id) is not None:
                raise ConsultAccessError(f"Task {clean_id!r} is assigned to another participant")
            raise ConsultNotFoundError(f"Assigned task not found: {clean_id}")
        if row["recipient"] != expected_recipient:
            raise ConsultAccessError(f"Task {clean_id!r} is assigned to {row['recipient']!r}, not {expected_recipient!r}")
        return row

    def get_assigned_task(self, task_id: str, *, expected_recipient: str = "chatgpt_web") -> dict[str, Any]:
        with self._lock:
            row = self._fetch_for_recipient(task_id, expected_recipient)
            excerpts = json.loads(row["excerpts_json"])
            self.task_service.record_mesh_event(
                task_id=row["task_id"],
                kind="chatgpt_consult_fetched",
                producer=expected_recipient,
                provenance=EventProvenance.AGENT_REPORTED,
                payload={"recipient": expected_recipient, "status": row["status"]},
            )
            return {
                "task_id": row["task_id"],
                "recipient": row["recipient"],
                "status": row["status"],
                "prompt": row["prompt"],
                "excerpts": excerpts,
                "rules": [
                    "consultation_only",
                    "no_shell_access",
                    "no_repo_access",
                    "no_delegation",
                    "files_modified must be []",
                ],
            }

    def submit_result(
        self,
        task_id: str,
        result: object,
        *,
        delivery_mode: str,
        expected_recipient: str = "chatgpt_web",
        observed_model: object = None,
    ) -> dict[str, Any]:
        if delivery_mode not in _DELIVERY_MODES:
            raise ConsultValidationError(f"delivery_mode must be one of {sorted(_DELIVERY_MODES)}")
        clean_id = _validate_task_id(task_id)
        summary, response_text, action_items, clean_model = _normalize_result(
            result, observed_model_arg=observed_model,
        )

        with self._lock:
            row = self._fetch_for_recipient(clean_id, expected_recipient)
            if row["status"] == "completed" and row["envelope_json"]:
                existing_envelope = json.loads(row["envelope_json"])
                self.task_service.record_mesh_event(
                    task_id=clean_id,
                    kind="chatgpt_consult_duplicate_suppressed",
                    producer=expected_recipient,
                    provenance=EventProvenance.AGENT_REPORTED,
                    payload={
                        "receipt_id": row["receipt_id"],
                        "original_delivery_mode": row["delivery_mode"],
                        "attempted_delivery_mode": delivery_mode,
                    },
                )
                return {
                    "ok": True,
                    "idempotent_replay": True,
                    "duplicate": True,
                    "receipt_id": row["receipt_id"],
                    "task_id": clean_id,
                    "recipient": row["recipient"],
                    "status": "completed",
                    "delivery_mode": row["delivery_mode"],
                    "observed_model": row["observed_model"],
                    "untrusted_advice": True,
                    "envelope": existing_envelope,
                }

            now = time.time()
            receipt_id = f"rcpt_gpt_{secrets.token_hex(8)}"
            envelope: dict[str, Any] = {
                "status": "ok",
                "summary": summary,
                "files_modified": [],
                "action_items": action_items,
                "data": {
                    "task_id": clean_id,
                    "recipient": expected_recipient,
                    "delivery_mode": delivery_mode,
                    "observed_model": clean_model,
                    "untrusted_advice": True,
                    "response_text": response_text,
                    "receipt_id": receipt_id,
                    "submitted_at": now,
                },
            }
            envelope_json = json.dumps(envelope, ensure_ascii=False)
            with closing(sqlite3.connect(self.db_path, timeout=10)) as db, db:
                db.execute("PRAGMA busy_timeout=10000")
                cur = db.execute(
                    """
                    UPDATE chatgpt_consult_tasks
                       SET status = 'completed',
                           delivery_mode = ?,
                           observed_model = ?,
                           receipt_id = ?,
                           envelope_json = ?,
                           completed_at = ?
                     WHERE task_id = ? AND status != 'completed'
                    """,
                    (delivery_mode, clean_model, receipt_id, envelope_json, now, clean_id),
                )
                db.commit()
                if cur.rowcount != 1:
                    raise ConsultConflictError(f"concurrent completion detected for {clean_id}")

            self.task_service.finish_task(
                clean_id,
                state="completed",
                artifact=envelope,
                transport_status="ok",
                cli_exit=0,
                envelope_valid=True,
                error_cause=None,
            )
            self.task_service.record_mesh_event(
                task_id=clean_id,
                kind="chatgpt_consult_result",
                producer=expected_recipient if delivery_mode == "mcp_tunnel" else "operator",
                provenance=EventProvenance.AGENT_REPORTED,
                payload={
                    "receipt_id": receipt_id,
                    "delivery_mode": delivery_mode,
                    "observed_model": clean_model,
                    "files_modified": [],
                    "untrusted_advice": True,
                },
            )
            return {
                "ok": True,
                "idempotent_replay": False,
                "duplicate": False,
                "receipt_id": receipt_id,
                "task_id": clean_id,
                "recipient": expected_recipient,
                "status": "completed",
                "delivery_mode": delivery_mode,
                "observed_model": clean_model,
                "untrusted_advice": True,
                "envelope": envelope,
            }

    def get_result(self, task_id: str) -> dict[str, Any]:
        with self._lock:
            row = self._fetch_for_recipient(task_id, "chatgpt_web")
            envelope = json.loads(row["envelope_json"]) if row["envelope_json"] else None
            return {
                "task_id": row["task_id"],
                "recipient": row["recipient"],
                "workspace_id": row["workspace_id"],
                "status": row["status"],
                "delivery_mode": row["delivery_mode"],
                "observed_model": row["observed_model"],
                "receipt_id": row["receipt_id"],
                "untrusted_advice": True,
                "created_at": row["created_at"],
                "completed_at": row["completed_at"],
                "envelope": envelope,
            }


class ChatGptWebIngress:
    """Narrow two-tool Streamable HTTP MCP ingress (`/mcp/chatgpt`) for ChatGPT Web."""

    TOOLS = [
        {
            "name": "get_assigned_task",
            "description": "Read the single Mesh consultation task explicitly assigned to chatgpt_web by task_id.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "task_id": {"type": "string"},
                },
                "required": ["task_id"],
                "additionalProperties": False,
            },
        },
        {
            "name": "submit_task_result",
            "description": "Submit the final read-only consultation answer for the assigned task_id (files_modified must be []).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "task_id": {"type": "string"},
                    "result": {
                        "oneOf": [
                            {"type": "string"},
                            {
                                "type": "object",
                                "properties": {
                                    "summary": {"type": "string"},
                                    "response_text": {"type": "string"},
                                    "action_items": {"type": "array", "items": {"type": "string"}},
                                    "observed_model": {"type": "string"},
                                    "files_modified": {"type": "array", "maxItems": 0},
                                },
                            },
                        ],
                    },
                },
                "required": ["task_id", "result"],
                "additionalProperties": False,
            },
        },
    ]

    name = "chatgpt_web_mcp"
    transport = "inproc"
    lifecycle = "eager"
    idle_ttl_s = 0.0
    resource_lock = None
    tool_namespace = ""
    required_scopes = frozenset({"consult:read", "consult:submit"})
    sort_index = 20
    handle_notification_204 = True

    def __init__(
        self,
        store: ChatGptConsultationStore,
        *,
        token_registry: ScopedTokenRegistry,
        base_url: str = "http://127.0.0.1:4940",
    ) -> None:
        self.store = store
        self.token_registry = token_registry
        self.base_url = base_url.rstrip("/")
        from .registry.contracts import RouteSpec

        self.routes = [
            RouteSpec("POST", "/mcp/chatgpt"),
            RouteSpec("GET", "/.well-known/oauth-protected-resource/mcp/chatgpt"),
        ]

    def healthcheck(self) -> dict[str, Any]:
        return {"status": "ok"}

    def shutdown(self) -> None:
        return

    def on_delivery_failed(self, route: str, status: int, resp_body: bytes) -> None:
        return

    def protected_resource_metadata(self) -> dict[str, Any]:
        return {
            "resource": f"{self.base_url}/mcp/chatgpt",
            "bearer_methods_supported": ["header"],
            "scopes_supported": ["consult:read", "consult:submit"],
        }

    def _authenticate(self, authorization: str | None) -> PrincipalIdentity | None:
        tok = _bearer(authorization)
        if not tok:
            return None
        return self.token_registry.authenticate(tok)

    def _is_authorized(self, principal: PrincipalIdentity) -> bool:
        return (
            principal.role == "chatgpt_web"
            and principal.has_scope("consult:read")
            and principal.has_scope("consult:submit")
        )

    @staticmethod
    def _rpc_err(req_id: Any, code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": redact_secrets(message)}}

    @staticmethod
    def _tool_result(req_id: Any, payload: dict[str, Any]) -> dict[str, Any]:
        safe = redact_secrets(payload)
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(safe, ensure_ascii=False)}],
                "structuredContent": safe,
            },
        }

    def call_tool(self, name: str, args: dict[str, Any], principal: PrincipalIdentity | None = None) -> dict[str, Any]:
        if principal is None or not self._is_authorized(principal):
            raise PermissionError("insufficient role or scope for /mcp/chatgpt")
        resp = self._dispatch_tool(None, name, args)
        if "error" in resp:
            return {"isError": True, "content": [{"type": "text", "text": json.dumps(resp["error"])}]}
        return resp["result"]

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

        if upper == "GET" and path == "/.well-known/oauth-protected-resource/mcp/chatgpt":
            out = json.dumps(self.protected_resource_metadata(), ensure_ascii=False).encode("utf-8")
            return 200, {"Content-Type": "application/json", "Cache-Control": "no-store"}, out

        principal = self._authenticate(hdrs.get("authorization"))
        if principal is None:
            return (
                401,
                {
                    "Content-Type": "application/json",
                    "WWW-Authenticate": (
                        f'Bearer realm="router-v6-chatgpt-mcp", '
                        f'resource_metadata="{self.base_url}/.well-known/oauth-protected-resource/mcp/chatgpt"'
                    ),
                },
                b'{"error":"authentication_required"}',
            )
        if not self._is_authorized(principal):
            return 403, {"Content-Type": "application/json", "Cache-Control": "no-store"}, b'{"error":"insufficient_role"}'

        if upper != "POST" or path != "/mcp/chatgpt":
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
        if not self._is_authorized(principal):
            return self._rpc_err(req_id, -32002, "insufficient role or scope for /mcp/chatgpt")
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
                    "serverInfo": {"name": "router-v6-chatgpt-web-mcp", "version": "1.0.0"},
                },
            }
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": list(self.TOOLS)}}
        if method == "tools/call":
            if not isinstance(params, dict):
                return self._rpc_err(req_id, -32602, "Invalid params")
            tool_name = str(params.get("name") or "")
            args = params.get("arguments") or {}
            if not isinstance(args, dict):
                return self._rpc_err(req_id, -32602, "arguments must be an object")
            if set(args.keys()) & _FORBIDDEN_KEYS:
                return self._rpc_err(req_id, -32602, "forbidden control/override field in arguments")
            return self._dispatch_tool(req_id, tool_name, args)
        return self._rpc_err(req_id, -32601, f"Method not found: {method}")

    def _dispatch_tool(self, req_id: Any, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "get_assigned_task":
            extra = set(args.keys()) - {"task_id"}
            if extra:
                return self._rpc_err(req_id, -32602, f"unexpected arguments: {sorted(extra)}")
            try:
                return self._tool_result(req_id, self.store.get_assigned_task(str(args.get("task_id") or "")))
            except ConsultNotFoundError as exc:
                return self._rpc_err(req_id, -32001, str(exc))
            except ConsultAccessError as exc:
                return self._rpc_err(req_id, -32003, str(exc))
            except ConsultValidationError as exc:
                return self._rpc_err(req_id, -32602, str(exc))

        if name == "submit_task_result":
            extra = set(args.keys()) - {"task_id", "result"}
            if extra:
                return self._rpc_err(req_id, -32602, f"unexpected arguments: {sorted(extra)}")
            if "result" not in args:
                return self._rpc_err(req_id, -32602, "result is required")
            try:
                receipt = self.store.submit_result(
                    str(args.get("task_id") or ""),
                    args["result"],
                    delivery_mode="mcp_tunnel",
                )
                return self._tool_result(req_id, receipt)
            except ConsultNotFoundError as exc:
                return self._rpc_err(req_id, -32001, str(exc))
            except ConsultAccessError as exc:
                return self._rpc_err(req_id, -32003, str(exc))
            except ConsultValidationError as exc:
                return self._rpc_err(req_id, -32602, str(exc))
            except ConsultConflictError as exc:
                return self._rpc_err(req_id, -32009, str(exc))

        return self._rpc_err(req_id, -32601, f"Unknown tool: {name}")


class ChatGptOperatorModule:
    """Operator MCP tools & REST endpoints (`/api/chatgpt/tasks*`) exposed to Antigravity."""

    TOOLS = [
        {
            "name": "create_chatgpt_task",
            "description": (
                "Queue a read-only consultation task for chatgpt_web (202 Accepted) and return task_id plus "
                "the exact browser prompt and manual fallback instructions."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace_id": {"type": "string"},
                    "prompt": {"type": "string"},
                    "excerpts": {
                        "type": "array",
                        "items": {
                            "oneOf": [
                                {"type": "string"},
                                {
                                    "type": "object",
                                    "properties": {
                                        "label": {"type": "string"},
                                        "content": {"type": "string"},
                                    },
                                    "required": ["content"],
                                },
                            ],
                        },
                    },
                    "task_id": {"type": "string"},
                },
                "required": ["workspace_id", "prompt"],
            },
        },
        {
            "name": "get_chatgpt_task_result",
            "description": "Retrieve chatgpt_web consultation status, delivery_mode, receipt_id, and canonical envelope by task_id.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace_id": {"type": "string"},
                    "task_id": {"type": "string"},
                },
                "required": ["workspace_id", "task_id"],
            },
        },
        {
            "name": "submit_chatgpt_manual_result",
            "description": (
                "Submit ChatGPT's reply manually into Agent Mesh under the exact same task_id "
                "(delivery_mode='manual', canonical envelope with files_modified=[])."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace_id": {"type": "string"},
                    "task_id": {"type": "string"},
                    "result": {
                        "oneOf": [
                            {"type": "string"},
                            {
                                "type": "object",
                                "properties": {
                                    "summary": {"type": "string"},
                                    "response_text": {"type": "string"},
                                    "action_items": {"type": "array", "items": {"type": "string"}},
                                    "observed_model": {"type": "string"},
                                    "files_modified": {"type": "array", "maxItems": 0},
                                },
                            },
                        ],
                    },
                    "observed_model": {"type": "string"},
                },
                "required": ["workspace_id", "task_id", "result"],
            },
        },
    ]

    name = "chatgpt_operator"
    transport = "inproc"
    lifecycle = "eager"
    idle_ttl_s = 0.0
    resource_lock = None
    tool_namespace = ""
    required_scopes = frozenset({"mcp:read"})
    sort_index = 15
    handle_notification_204 = False

    def __init__(
        self,
        store: ChatGptConsultationStore,
        *,
        token_registry: ScopedTokenRegistry,
    ) -> None:
        self.store = store
        self.token_registry = token_registry
        from .registry.contracts import RouteSpec

        self.routes = [
            RouteSpec("POST", "/api/chatgpt/tasks"),
            RouteSpec("POST", "/api/chatgpt/tasks/manual"),
            RouteSpec("GET", "/api/chatgpt/tasks/*"),
        ]

    def healthcheck(self) -> dict[str, Any]:
        return {"status": "ok"}

    def shutdown(self) -> None:
        return

    def on_delivery_failed(self, route: str, status: int, resp_body: bytes) -> None:
        return

    def call_tool(self, name: str, args: dict[str, Any], principal: PrincipalIdentity | None = None) -> dict[str, Any]:
        if principal is None or principal.role == "chatgpt_web":
            raise PermissionError("insufficient role for chatgpt_operator tool")
        if name in {"create_chatgpt_task", "submit_chatgpt_manual_result"}:
            if principal.role == "observer" or not _has_operator_scope(principal, "mcp:execute"):
                raise PermissionError(f"insufficient role or scope for {name}")
        elif name == "get_chatgpt_task_result":
            if not _has_operator_scope(principal, "mcp:read"):
                raise PermissionError("insufficient scope for get_chatgpt_task_result")
        else:
            raise KeyError(name)

        if name == "create_chatgpt_task":
            payload = self.store.create_task(
                owner_key=principal.owner_id or principal.role,
                workspace_id=str(args.get("workspace_id") or ""),
                prompt=str(args.get("prompt") or ""),
                excerpts=args.get("excerpts"),
                task_id=args.get("task_id"),
            )
            return self._wrap_mcp(payload)
        if name == "get_chatgpt_task_result":
            ws_id = str(args.get("workspace_id") or "").strip()
            if not ws_id:
                raise ValueError("workspace_id is required")
            payload = self.store.get_result(str(args.get("task_id") or ""))
            return self._wrap_mcp(payload)
        if name == "submit_chatgpt_manual_result":
            ws_id = str(args.get("workspace_id") or "").strip()
            if not ws_id:
                raise ValueError("workspace_id is required")
            if "result" not in args:
                raise ValueError("result is required")
            payload = self.store.submit_result(
                str(args.get("task_id") or ""),
                args["result"],
                delivery_mode="manual",
                observed_model=args.get("observed_model"),
            )
            return self._wrap_mcp(payload)
        raise KeyError(name)

    @staticmethod
    def _wrap_mcp(payload: dict[str, Any]) -> dict[str, Any]:
        safe = redact_secrets(payload)
        return {
            "content": [{"type": "text", "text": json.dumps(safe, ensure_ascii=False)}],
            "structuredContent": safe,
        }

    def handle_http(
        self,
        method: str,
        raw_path: str,
        headers: dict[str, str] | Any,
        body_bytes: bytes = b"",
    ) -> tuple[int, dict[str, str], bytes]:
        path = raw_path.split("?", 1)[0].rstrip("/") or "/"
        hdrs = {str(k).lower(): str(v) for k, v in (headers.items() if hasattr(headers, "items") else [])}
        principal = self.token_registry.authenticate(_bearer(hdrs.get("authorization")))
        if principal is None:
            return 401, {"Content-Type": "application/json"}, b'{"error":"authentication_required"}'
        if principal.role == "chatgpt_web":
            return 403, {"Content-Type": "application/json"}, b'{"error":"insufficient_role"}'

        upper = method.upper()
        if upper == "GET" and path.startswith("/api/chatgpt/tasks/"):
            task_id = path[len("/api/chatgpt/tasks/"):]
            try:
                res = self.store.get_result(task_id)
                return 200, {"Content-Type": "application/json"}, json.dumps(redact_secrets(res), ensure_ascii=False).encode("utf-8")
            except ConsultNotFoundError as exc:
                return 404, {"Content-Type": "application/json"}, json.dumps({"error": str(exc)}).encode("utf-8")
            except ConsultAccessError as exc:
                return 403, {"Content-Type": "application/json"}, json.dumps({"error": str(exc)}).encode("utf-8")
            except ConsultValidationError as exc:
                return 400, {"Content-Type": "application/json"}, json.dumps({"error": str(exc)}).encode("utf-8")

        if upper != "POST" or path not in {"/api/chatgpt/tasks", "/api/chatgpt/tasks/manual"}:
            return 404, {"Content-Type": "application/json"}, b'{"error":"not_found"}'

        if principal.role == "observer" or not _has_operator_scope(principal, "mcp:execute"):
            return 403, {"Content-Type": "application/json"}, b'{"error":"insufficient_role"}'
        try:
            body = json.loads(body_bytes.decode("utf-8"))
            if not isinstance(body, dict):
                raise ValueError("JSON body must be an object")
        except Exception:
            return 400, {"Content-Type": "application/json"}, b'{"error":"invalid_json"}'

        if path == "/api/chatgpt/tasks":
            try:
                res = self.store.create_task(
                    owner_key=principal.owner_id or principal.role,
                    workspace_id=str(body.get("workspace_id") or "router_v6"),
                    prompt=str(body.get("prompt") or ""),
                    excerpts=body.get("excerpts"),
                    task_id=body.get("task_id"),
                )
                return 202, {"Content-Type": "application/json"}, json.dumps(redact_secrets(res), ensure_ascii=False).encode("utf-8")
            except ConsultConflictError as exc:
                return 409, {"Content-Type": "application/json"}, json.dumps({"error": str(exc)}).encode("utf-8")
            except ConsultValidationError as exc:
                return 400, {"Content-Type": "application/json"}, json.dumps({"error": str(exc)}).encode("utf-8")

        try:
            res = self.store.submit_result(
                str(body.get("task_id") or ""),
                body.get("result"),
                delivery_mode="manual",
                observed_model=body.get("observed_model"),
            )
            return 200, {"Content-Type": "application/json"}, json.dumps(redact_secrets(res), ensure_ascii=False).encode("utf-8")
        except ConsultNotFoundError as exc:
            return 404, {"Content-Type": "application/json"}, json.dumps({"error": str(exc)}).encode("utf-8")
        except ConsultAccessError as exc:
            return 403, {"Content-Type": "application/json"}, json.dumps({"error": str(exc)}).encode("utf-8")
        except ConsultValidationError as exc:
            return 400, {"Content-Type": "application/json"}, json.dumps({"error": str(exc)}).encode("utf-8")
        except ConsultConflictError as exc:
            return 409, {"Content-Type": "application/json"}, json.dumps({"error": str(exc)}).encode("utf-8")
