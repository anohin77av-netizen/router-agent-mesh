"""Loopback HTTP + long-poll ingress for Web Gemini -> HandoffAdapter -> Agent Mesh.

Security invariants:
- Binds strictly to loopback (`127.0.0.1`, `localhost`, `::1`).
- Requires ScopedTokenRegistry Bearer authentication on every route.
- Enforces strict `Origin` allowlist (`https://gemini.google.com` and configured extensions).
- Enforces workspace isolation via HandoffAdapter and redacts secrets on all responses (MK7).
"""

from __future__ import annotations

from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import threading
import time
from typing import Any
from urllib.parse import parse_qs, urlparse

from .bus_config import PrincipalIdentity, ScopedTokenRegistry
from .events import redact_secrets
from .handoff_adapter import (
    HandoffAdapter,
    HandoffConflictError,
    HandoffNotFoundError,
    HandoffRequest,
    HandoffValidationError,
    HandoffWorkspaceError,
)

DEFAULT_ALLOWED_ORIGINS = frozenset({"https://gemini.google.com"})
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
MAX_BODY_BYTES = 1024 * 1024
MAX_LONG_POLL_S = 25.0


def _bearer(header: str | None) -> str:
    if not isinstance(header, str):
        return ""
    stripped = header.strip()
    if stripped.lower().startswith("bearer "):
        return stripped[7:].strip()
    return ""


def _normalize_headers(headers: dict[str, str] | Any) -> dict[str, str]:
    out: dict[str, str] = {}
    if not headers:
        return out
    items = headers.items() if hasattr(headers, "items") else []
    for k, v in items:
        out[str(k).lower()] = str(v)
    return out


_MISSING = object()


def _parse_bool_arg(val: Any, default: bool, field: str) -> bool:
    if val is _MISSING:
        return default
    if isinstance(val, bool):
        return val
    if isinstance(val, int) and val in (0, 1):
        return bool(val)
    if isinstance(val, str):
        norm = val.strip().lower()
        if norm in ("1", "true", "yes", "on"):
            return True
        if norm in ("0", "false", "no", "off"):
            return False
    raise HandoffValidationError(f"{field} must be a boolean")


def _parse_finite_float_arg(val: Any, default: float, field: str) -> float:
    if val is _MISSING:
        return default
    if isinstance(val, bool):
        raise HandoffValidationError(f"{field} must be a finite number")
    try:
        out = float(val)
    except (TypeError, ValueError) as exc:
        raise HandoffValidationError(f"{field} must be a finite number") from exc
    if not math.isfinite(out):
        raise HandoffValidationError(f"{field} must be a finite number")
    return out


class GeminiWebIngress:
    """In-process and HTTP dispatcher for Web Gemini browser bridge."""

    def __init__(
        self,
        handoff_adapter: HandoffAdapter,
        *,
        token_registry: ScopedTokenRegistry,
        allowed_origins: frozenset[str] | set[str] | list[str] | None = None,
        strict_origin: bool = True,
    ) -> None:
        self.adapter = handoff_adapter
        self.token_registry = token_registry
        raw_origins = allowed_origins if allowed_origins is not None else DEFAULT_ALLOWED_ORIGINS
        self.allowed_origins = frozenset(
            str(item).strip().rstrip("/").lower() for item in raw_origins if str(item).strip()
        )
        self.strict_origin = bool(strict_origin)
        self._lock = threading.RLock()
        self._cond = threading.Condition(self._lock)
        self._events_by_ws: dict[str, deque[dict[str, Any]]] = {}
        self._acks: dict[str, dict[str, Any]] = {}
        from .registry.contracts import RouteSpec

        self.routes = [
            RouteSpec("POST", "/api/gemini-web/submit", MAX_BODY_BYTES),
            RouteSpec("GET", "/api/gemini-web/next", MAX_BODY_BYTES),
            RouteSpec("POST", "/api/gemini-web/result", MAX_BODY_BYTES),
            RouteSpec("GET", "/api/gemini-web/status/*", MAX_BODY_BYTES),
            RouteSpec("POST", "/api/gemini-web/cancel/*", MAX_BODY_BYTES),
            RouteSpec("GET", "/api/gemini-web/sessions", MAX_BODY_BYTES),
            RouteSpec("OPTIONS", "/api/gemini-web/*", MAX_BODY_BYTES),
        ]

    name = "gemini_web"
    transport = "inproc"
    lifecycle = "eager"
    idle_ttl_s = 0.0
    resource_lock = None
    tool_namespace = ""
    audience = None
    required_scopes = frozenset()
    sort_index = 20
    handle_notification_204 = False
    max_body_bytes = MAX_BODY_BYTES

    def healthcheck(self) -> dict[str, Any]:
        return {"status": "ok"}

    def shutdown(self) -> None:
        return

    def on_delivery_failed(self, route: str, status: int, resp_body: bytes) -> None:
        if route.split("?", 1)[0].rstrip("/") != "/api/gemini-web/next" or status != 200:
            return
        try:
            body = json.loads(resp_body.decode("utf-8"))
            events = body.get("events")
            workspace_id = str(body.get("workspace_id") or "")
            if workspace_id and isinstance(events, list):
                self.requeue_events(workspace_id, events)
        except (ValueError, UnicodeError, AttributeError):
            return

    def _is_origin_allowed(self, origin: str | None) -> bool:
        if not origin:
            return not self.strict_origin
        clean = origin.strip().rstrip("/").lower()
        if clean in self.allowed_origins:
            return True
        if clean.startswith("chrome-extension://") and any(
            clean == allowed or allowed == "chrome-extension://*"
            for allowed in self.allowed_origins
        ):
            return True
        return False

    def requeue_events(self, ws_id: str, events: list[dict[str, Any]]) -> None:
        """Restore undelivered long-poll events to the front of the workspace queue on socket failure."""
        if not ws_id or not events:
            return
        with self._cond:
            q = self._events_by_ws.setdefault(ws_id, deque(maxlen=256))
            for ev in reversed(events):
                if len(q) >= (q.maxlen or 256):
                    break
                q.appendleft(ev)
            self._cond.notify_all()

    def _authenticate(self, auth_header: str | None) -> PrincipalIdentity | None:
        tok = _bearer(auth_header)
        if not tok:
            return None
        return self.token_registry.authenticate(tok)

    def _on_handoff_complete(self, receipt: dict[str, Any]) -> None:
        ws_id = str(receipt.get("workspace_id") or "")
        event = redact_secrets(
            {
                "event": "result",
                "ingress_handoff_id": receipt.get("ingress_handoff_id"),
                "mesh_task_id": receipt.get("mesh_task_id"),
                "browser_conversation_id": receipt.get("browser_conversation_id"),
                "workspace_id": ws_id,
                "status": receipt.get("status"),
                "response": receipt.get("result"),
                "error_cause": receipt.get("error_cause"),
                "stop_confirmed": receipt.get("stop_confirmed"),
                "cleanup_state": receipt.get("cleanup_state"),
                "ts": time.time(),
            }
        )
        with self._cond:
            q = self._events_by_ws.setdefault(ws_id, deque(maxlen=256))
            q.append(event)
            self._cond.notify_all()

    def _json_response(
        self,
        status: int,
        body: dict[str, Any],
        *,
        origin: str | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        payload = json.dumps(redact_secrets(body), ensure_ascii=False).encode("utf-8")
        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Cache-Control": "no-store",
            "Vary": "Origin",
        }
        if origin and self._is_origin_allowed(origin):
            headers["Access-Control-Allow-Origin"] = origin
        return status, headers, payload

    def handle_http(
        self,
        method: str,
        raw_path: str,
        headers: dict[str, str] | Any,
        body_bytes: bytes = b"",
    ) -> tuple[int, dict[str, str], bytes]:
        hdrs = _normalize_headers(headers)
        origin = hdrs.get("origin")
        if not self._is_origin_allowed(origin):
            return self._json_response(403, {"error": "forbidden_origin"}, origin=origin)

        if method.upper() == "OPTIONS":
            cors_headers: dict[str, str] = {
                "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
                "Access-Control-Allow-Headers": "Authorization, Content-Type",
                "Access-Control-Max-Age": "600",
                "Vary": "Origin",
            }
            if origin and self._is_origin_allowed(origin):
                cors_headers["Access-Control-Allow-Origin"] = origin
            return 204, cors_headers, b""

        if len(body_bytes) > MAX_BODY_BYTES:
            return self._json_response(413, {"error": "payload_too_large"}, origin=origin)

        principal = self._authenticate(hdrs.get("authorization"))
        if principal is None:
            st, auth_hdrs, auth_body = self._json_response(
                401, {"error": "authentication_required"}, origin=origin
            )
            auth_hdrs["WWW-Authenticate"] = 'Bearer realm="router-v6-gemini-web"'
            return st, auth_hdrs, auth_body

        parsed = urlparse(raw_path)
        path = parsed.path.rstrip("/") or "/"
        qs = parse_qs(parsed.query)
        upper_method = method.upper()

        def _parse_json_body() -> tuple[dict[str, Any] | None, tuple[int, dict[str, str], bytes] | None]:
            if not body_bytes:
                return {}, None
            try:
                val = json.loads(body_bytes.decode("utf-8"))
                if not isinstance(val, dict):
                    return None, self._json_response(400, {"error": "body_must_be_object"}, origin=origin)
                return val, None
            except Exception:
                return None, self._json_response(400, {"error": "invalid_json"}, origin=origin)

        if upper_method == "POST" and path == "/api/gemini-web/submit":
            if principal.role != "operator":
                return self._json_response(403, {"error": "insufficient_role"}, origin=origin)
            data, err_resp = _parse_json_body()
            if err_resp is not None:
                return err_resp
            assert data is not None
            try:
                raw_exec = data.get("exec_argv")
                if raw_exec is not None and (
                    not isinstance(raw_exec, list) or not all(isinstance(x, str) for x in raw_exec)
                ):
                    raise HandoffValidationError("exec_argv must be a list of strings")
                exec_argv = tuple(raw_exec) if raw_exec is not None else None
                deadline_s = _parse_finite_float_arg(
                    data["deadline_s"] if "deadline_s" in data else _MISSING,
                    120.0,
                    "deadline_s",
                )
                read_only = _parse_bool_arg(
                    data["read_only"] if "read_only" in data else _MISSING,
                    True,
                    "read_only",
                )
                expect_json = _parse_bool_arg(
                    data["expect_json"] if "expect_json" in data else _MISSING,
                    True,
                    "expect_json",
                )
                wait_flag = _parse_bool_arg(
                    data["wait"] if "wait" in data else _MISSING,
                    False,
                    "wait",
                )
                raw_q_ttl = data.get("queue_ttl_s")
                queue_ttl_s = (
                    _parse_finite_float_arg(raw_q_ttl, 0.0, "queue_ttl_s")
                    if raw_q_ttl is not None
                    else None
                )
                req = HandoffRequest(
                    idempotency_key=str(data.get("idempotency_key") or ""),
                    workspace_id=str(data.get("workspace_id") or ""),
                    source_surface="web_gemini",
                    agent=str(data.get("agent") or "agy"),
                    prompt=str(data.get("prompt") or ""),
                    cwd=data.get("cwd"),
                    browser_conversation_id=(
                        str(data["browser_conversation_id"]) if data.get("browser_conversation_id") else None
                    ),
                    deadline_s=deadline_s,
                    read_only=read_only,
                    expect_json=expect_json,
                    exec_argv=exec_argv,
                    operation=str(data.get("operation") or "start"),
                    target_session_id=(
                        str(data["target_session_id"]) if data.get("target_session_id") is not None else None
                    ),
                    on_busy=str(data.get("on_busy") or "reject"),
                    queue_ttl_s=queue_ttl_s,
                    launch_profile=(
                        str(data["launch_profile"]) if data.get("launch_profile") is not None else None
                    ),
                )
                receipt = self.adapter.submit_handoff(
                    req,
                    wait=wait_flag,
                    on_complete=None if wait_flag else self._on_handoff_complete,
                )
                return self._json_response(200, receipt, origin=origin)
            except HandoffNotFoundError:
                return self._json_response(404, {"error": "not_found"}, origin=origin)
            except HandoffConflictError:
                return self._json_response(409, {"error": "idempotency_conflict"}, origin=origin)
            except HandoffWorkspaceError:
                return self._json_response(403, {"error": "workspace_denied"}, origin=origin)
            except HandoffValidationError:
                return self._json_response(400, {"error": "validation_error"}, origin=origin)

        if upper_method == "GET" and path == "/api/gemini-web/next":
            if principal.role not in {"operator", "observer"}:
                return self._json_response(403, {"error": "insufficient_role"}, origin=origin)
            ws_id = (qs.get("workspace_id") or [""])[0].strip()
            if not ws_id:
                return self._json_response(400, {"error": "workspace_id_required"}, origin=origin)
            try:
                raw_timeout = float((qs.get("timeout_s") or ["0"])[0])
            except ValueError:
                return self._json_response(400, {"error": "invalid_timeout_s"}, origin=origin)
            if not math.isfinite(raw_timeout) or raw_timeout < 0.0:
                return self._json_response(400, {"error": "invalid_timeout_s"}, origin=origin)
            timeout_s = min(MAX_LONG_POLL_S, raw_timeout)

            deadline = time.monotonic() + timeout_s
            events_out: list[dict[str, Any]] = []
            with self._cond:
                while True:
                    q = self._events_by_ws.get(ws_id)
                    if q:
                        while q:
                            events_out.append(q.popleft())
                        break
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        break
                    self._cond.wait(timeout=min(rem, 0.25))
            return self._json_response(200, {"workspace_id": ws_id, "events": events_out}, origin=origin)

        if upper_method == "POST" and path == "/api/gemini-web/result":
            if principal.role != "operator":
                return self._json_response(403, {"error": "insufficient_role"}, origin=origin)
            data, err_resp = _parse_json_body()
            if err_resp is not None:
                return err_resp
            assert data is not None
            hid = str(data.get("ingress_handoff_id") or "").strip()
            ws_id = str(data.get("workspace_id") or "").strip()
            if not hid or not ws_id:
                return self._json_response(400, {"error": "ingress_handoff_id_and_workspace_id_required"}, origin=origin)
            try:
                receipt = self.adapter.get_handoff_status(hid, workspace_id=ws_id)
            except HandoffNotFoundError:
                return self._json_response(404, {"error": "not_found"}, origin=origin)
            except HandoffWorkspaceError:
                return self._json_response(403, {"error": "workspace_denied"}, origin=origin)
            ack = {
                "ingress_handoff_id": hid,
                "mesh_task_id": receipt["mesh_task_id"],
                "workspace_id": ws_id,
                "browser_conversation_id": data.get("browser_conversation_id") or receipt.get("browser_conversation_id"),
                "ui_ack": bool(data.get("ui_ack", True)),
                "acknowledged_at": time.time(),
            }
            with self._lock:
                self._acks[hid] = ack
            return self._json_response(200, ack, origin=origin)

        if upper_method == "GET" and path.startswith("/api/gemini-web/status/"):
            hid = path[len("/api/gemini-web/status/") :].strip()
            ws_id = (qs.get("workspace_id") or [""])[0].strip()
            if not ws_id:
                return self._json_response(400, {"error": "workspace_id_required"}, origin=origin)
            try:
                return self._json_response(200, self.adapter.get_handoff_status(hid, workspace_id=ws_id), origin=origin)
            except HandoffNotFoundError:
                return self._json_response(404, {"error": "not_found"}, origin=origin)
            except HandoffWorkspaceError:
                return self._json_response(403, {"error": "workspace_denied"}, origin=origin)

        if upper_method == "POST" and path.startswith("/api/gemini-web/cancel/"):
            if principal.role != "operator":
                return self._json_response(403, {"error": "insufficient_role"}, origin=origin)
            hid = path[len("/api/gemini-web/cancel/") :].strip()
            data, err_resp = _parse_json_body()
            if err_resp is not None:
                return err_resp
            assert data is not None
            ws_id = str(data.get("workspace_id") or (qs.get("workspace_id") or [""])[0]).strip()
            if not ws_id:
                return self._json_response(400, {"error": "workspace_id_required"}, origin=origin)
            try:
                return self._json_response(200, self.adapter.cancel_handoff(hid, workspace_id=ws_id), origin=origin)
            except HandoffNotFoundError:
                return self._json_response(404, {"error": "not_found"}, origin=origin)
            except HandoffWorkspaceError:
                return self._json_response(403, {"error": "workspace_denied"}, origin=origin)

        if upper_method == "GET" and path == "/api/gemini-web/sessions":
            if principal.role not in {"operator", "observer"}:
                return self._json_response(403, {"error": "insufficient_role"}, origin=origin)
            ws_id = (qs.get("workspace_id") or [""])[0].strip()
            if not ws_id:
                return self._json_response(400, {"error": "workspace_id_required"}, origin=origin)
            agent_filter = (qs.get("agent") or [""])[0].strip() or None
            try:
                return self._json_response(
                    200,
                    {"workspace_id": ws_id, "sessions": self.adapter.list_sessions(ws_id, agent=agent_filter)},
                    origin=origin,
                )
            except HandoffValidationError:
                return self._json_response(400, {"error": "validation_error"}, origin=origin)

        return self._json_response(404, {"error": "not_found"}, origin=origin)


def create_web_ingress_server(
    ingress: GeminiWebIngress,
    *,
    host: str = "127.0.0.1",
    port: int = 0,
) -> ThreadingHTTPServer:
    if host not in LOOPBACK_HOSTS:
        raise ValueError(f"GeminiWebIngress must bind strictly to loopback, got {host!r}")

    class _Handler(BaseHTTPRequestHandler):
        def _dispatch(self, method: str) -> None:
            length = 0
            if method == "POST":
                raw_len = self.headers.get("Content-Length")
                try:
                    length = int(raw_len or "0")
                except ValueError:
                    self.send_response(400)
                    self.end_headers()
                    return
                if length < 0 or length > MAX_BODY_BYTES:
                    self.send_response(413 if length > MAX_BODY_BYTES else 400)
                    self.end_headers()
                    return
            body = self.rfile.read(length) if length > 0 else b""
            hdrs = {k: v for k, v in self.headers.items()}
            try:
                status, resp_hdrs, resp_body = ingress.handle_http(method, self.path, hdrs, body)
            except Exception:
                status, resp_hdrs, resp_body = ingress._json_response(
                    500, {"error": "internal_error"}
                )
            try:
                self.send_response(status)
                for k, v in resp_hdrs.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(resp_body)))
                self.end_headers()
                self.wfile.write(resp_body)
            except (BrokenPipeError, ConnectionResetError, OSError):
                ingress.on_delivery_failed(self.path, status, resp_body)

        def do_GET(self) -> None:
            self._dispatch("GET")

        def do_POST(self) -> None:
            self._dispatch("POST")

        def log_message(self, format: str, *args: Any) -> None:
            return

    return ThreadingHTTPServer((host, port), _Handler)
