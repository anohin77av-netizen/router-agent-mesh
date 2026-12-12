"""Lazy MCP HTTP proxy; credentials never cross the downstream boundary."""
from __future__ import annotations

from contextlib import nullcontext
import json
import re
import threading
import urllib.error
import urllib.parse
import urllib.request

from .runtime_context import ResourceBusyError, resource_lock


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # pragma: no cover - security guard
        return None


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler())
_MAX_RESPONSE_BYTES = 16 * 1024 * 1024


def _request(method, url, headers, body, timeout_s):
    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with _NO_REDIRECT_OPENER.open(request, timeout=timeout_s) as response:
            raw = response.read(_MAX_RESPONSE_BYTES + 1)
            if len(raw) > _MAX_RESPONSE_BYTES:
                raise RuntimeError("shared MCP response too large")
            return response.status, dict(response.headers), raw
    except urllib.error.HTTPError as exc:
        raw = exc.read(_MAX_RESPONSE_BYTES + 1)
        if len(raw) > _MAX_RESPONSE_BYTES:
            raise RuntimeError("shared MCP response too large")
        return exc.code, dict(exc.headers), raw


def _parse_response(headers, body):
    content_type = next((v for k, v in headers.items() if k.lower() == "content-type"), "application/json")
    if "text/event-stream" not in content_type.lower():
        return json.loads(body) if body else None
    # SSE data may span several lines; comments and event/id fields are ignored.
    data = []
    frames = []
    for line in body.decode("utf-8").replace("\r\n", "\n").split("\n") + [""]:
        if line.startswith("data:"):
            data.append(line[5:].lstrip(" "))
        elif not line and data:
            payload = "\n".join(data)
            data = []
            if payload != "[DONE]":
                frames.append(json.loads(payload))
    return next((frame for frame in reversed(frames) if isinstance(frame, dict) and
                 ("result" in frame or "error" in frame)), None)


def _busy_result():
    return {"isError": True, "content": [{"type": "text", "text": json.dumps({
        "error_code": "RESOURCE_BUSY", "retry_after_ms": 2000,
        "message": "KOMPAS resource is busy"})}]}


_BUSY_PATTERNS = re.compile(
    r"\b(resource_busy|kompasworkerbusyerror|queuetimeouterror|resource\s+is\s+busy|kompas\s+resource\s+is\s+busy|resource\s+busy)\b",
    re.IGNORECASE,
)


def _is_busy(value):
    if not isinstance(value, dict):
        return False
    is_error = (
        "error" in value
        or bool(value.get("isError"))
        or (isinstance(value.get("result"), dict) and bool(value["result"].get("isError")))
    )
    if not is_error:
        return False
    err = value.get("error")
    if isinstance(err, str) and err.strip().lower() == "busy":
        return True
    if isinstance(err, dict) and (
        str(err.get("message", "")).strip().lower() == "busy"
        or str(err.get("code", "")).strip().upper() == "RESOURCE_BUSY"
    ):
        return True
    for container in (value, value.get("result") if isinstance(value.get("result"), dict) else None):
        if not isinstance(container, dict):
            continue
        content = container.get("content")
        if not isinstance(content, list):
            continue
        for item in content:
            if not isinstance(item, dict) or not isinstance(item.get("text"), str):
                continue
            raw_text = item["text"].strip()
            if raw_text.lower() == "busy":
                return True
            if raw_text.startswith("{"):
                try:
                    parsed = json.loads(raw_text)
                except ValueError:
                    parsed = None
                if isinstance(parsed, dict) and (
                    str(parsed.get("error", "")).strip().lower() == "busy"
                    or str(parsed.get("error_code", "")).strip().upper() == "RESOURCE_BUSY"
                    or str(parsed.get("message", "")).strip().lower() == "busy"
                ):
                    return True
    text = json.dumps(value).lower()
    return bool(_BUSY_PATTERNS.search(text))


class HttpProxyModule:
    name = "kompas3d_v22"
    routes = []
    tools = []
    transport = "http_proxy"
    lifecycle = "lazy"
    idle_ttl_s = 60.0
    resource_lock = "kompas_single_instance"
    tool_namespace = "kompas3d__"
    audience = None
    required_scopes = frozenset({"mcp:execute"})
    sort_index = 100
    handle_notification_204 = True

    def __init__(self, *, token_provider, endpoint="http://127.0.0.1:8766/mcp",
                 context=None, request_fn=None, timeout_s=180.0, audience=None):
        parsed = urllib.parse.urlsplit(endpoint)
        if parsed.scheme != "http" or parsed.hostname != "127.0.0.1" or parsed.port != 8766:
            raise ValueError("KOMPAS proxy requires the loopback shared MCP endpoint")
        self.endpoint = endpoint
        self.context = context
        self.token_provider = token_provider
        self.request_fn = request_fn or _request
        self.timeout_s = max(0.1, min(float(timeout_s), 180.0))
        self.audience = audience
        self._session_id = None
        self._initialized = False
        self._init_lock = threading.RLock()
        self._catalog = []

    def _headers(self):
        token = self.token_provider()
        if not isinstance(token, str) or not token:
            raise PermissionError("shared MCP credential unavailable")
        # Construct from scratch: Gateway Authorization and Host are never forwarded.
        headers = {"Host": "127.0.0.1:8766", "Authorization": "Bearer " + token,
                   "Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        with self._init_lock:
            session_id = self._session_id
        if session_id:
            headers["Mcp-Session-Id"] = session_id
        return headers

    def _post(self, frame, *, headers=None):
        req_headers = headers if headers is not None else self._headers()
        status, resp_headers, body = self.request_fn("POST", self.endpoint, req_headers,
                                                    json.dumps(frame).encode(), self.timeout_s)
        session = next((v for k, v in resp_headers.items() if k.lower() == "mcp-session-id"), None)
        if status < 400 and isinstance(session, str) and session and "\r" not in session and "\n" not in session:
            with self._init_lock:
                self._session_id = session
        return status, _parse_response(resp_headers, body)

    def _initialize(self):
        with self._init_lock:
            if self._initialized:
                return
            status, response = self._post({"jsonrpc": "2.0", "id": "init", "method": "initialize",
                "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                           "clientInfo": {"name": "agent-mesh-kompas-proxy", "version": "1.0"}}})
            if status >= 400 or not isinstance(response, dict) or "error" in response:
                raise RuntimeError("shared MCP initialization failed")
            # A missing Mcp-Session-Id is valid for the stateless daemon.
            status, _ = self._post({"jsonrpc": "2.0", "method": "notifications/initialized"})
            if status >= 400:
                raise RuntimeError("shared MCP initialization notification failed")
            self._initialized = True

    def rpc(self, frame, *, headers=None):
        """Return one JSON-RPC frame; client headers are intentionally unused."""
        is_notification = "id" not in frame
        method = frame.get("method")
        is_call = method == "tools/call"
        lock = (self.context.resource_lock(self.resource_lock) if self.context else
                resource_lock(self.resource_lock)) if is_call else nullcontext()
        try:
            with lock:
                self._initialize()
                tokens: set[str] = set()
                req_headers = self._headers()
                used_token = req_headers["Authorization"].removeprefix("Bearer ")
                if used_token:
                    tokens.add(used_token)
                sent_session_id = req_headers.get("Mcp-Session-Id")
                status, response = self._post(frame, headers=req_headers)
                if status == 404 and sent_session_id:
                    # Session expiry is a pre-dispatch rejection, safe to reinitialize once.
                    with self._init_lock:
                        if self._session_id == sent_session_id:
                            self._session_id = None
                            self._initialized = False
                            self._initialize()
                    req_headers = self._headers()
                    used_token = req_headers["Authorization"].removeprefix("Bearer ")
                    if used_token:
                        tokens.add(used_token)
                    status, response = self._post(frame, headers=req_headers)
                if is_call and (status in {409, 423, 429, 503} or _is_busy(response)):
                    if is_notification:
                        return None
                    return {"jsonrpc": "2.0", "id": frame.get("id"), "result": _busy_result()}
                if status >= 400:
                    raise RuntimeError("shared MCP HTTP failure")
                if response is None:
                    return None
                if not isinstance(response, dict):
                    raise ValueError("invalid shared MCP frame")
                # Replace both exact credential and generic secret forms in upstream data.
                try:
                    current_token = self.token_provider()
                except Exception:
                    current_token = None
                if isinstance(current_token, str) and current_token:
                    tokens.add(current_token)
                encoded = json.dumps(response)
                for tok in tokens:
                    encoded = encoded.replace(tok, "[REDACTED]")
                from agent_mesh.events import redact_secrets
                return redact_secrets(json.loads(encoded))
        except ResourceBusyError:
            if is_notification:
                return None
            return {"jsonrpc": "2.0", "id": frame.get("id"), "result": _busy_result()}
        except Exception as exc:
            if is_notification:
                return None
            if is_call and any(marker in type(exc).__name__.lower() for marker in ("busy", "queuetimeout")):
                return {"jsonrpc": "2.0", "id": frame.get("id"), "result": _busy_result()}
            # Never include exception text: transports may echo Authorization in it.
            return {"jsonrpc": "2.0", "id": frame.get("id"),
                    "error": {"code": -32000, "message": "Shared MCP backend unavailable"}}

    def healthcheck(self):
        try:
            status, _, _ = self.request_fn("GET", "http://127.0.0.1:8766/healthz",
                                          {"Host": "127.0.0.1:8766"}, None, min(5.0, self.timeout_s))
            return {"status": "ok" if status == 200 else "unavailable"}
        except Exception:
            return {"status": "unavailable"}

    def list_tools(self):
        response = self.rpc({"jsonrpc": "2.0", "id": "list", "method": "tools/list"})
        if not isinstance(response, dict) or "error" in response:
            return []
        result = response.get("result")
        if not isinstance(result, dict):
            return []
        tools = result.get("tools")
        if not isinstance(tools, list):
            return []
        catalog = []
        for tool in tools:
            if not isinstance(tool, dict):
                continue
            name = self.tool_namespace + str(tool.get("name", ""))
            if len(name) > 64:
                continue
            catalog.append({**tool, "name": name})
        self._catalog = catalog
        return list(catalog)

    def call_tool(self, name, args, principal=None):
        if not name.startswith(self.tool_namespace):
            raise KeyError("unknown KOMPAS proxy tool")
        response = self.rpc({"jsonrpc": "2.0", "id": "call", "method": "tools/call",
                             "params": {"name": name[len(self.tool_namespace):], "arguments": args}})
        if not response or "error" in response:
            return {"isError": True, "content": [{"type": "text", "text": "Shared MCP backend unavailable"}]}
        return response["result"]

    def shutdown(self):
        with self._init_lock:
            self._session_id = None
            self._initialized = False
            self._catalog = []


HttpProxy = HttpProxyModule
