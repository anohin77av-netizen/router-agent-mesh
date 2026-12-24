"""Shared cross-platform Stdio-to-HTTP MCP bridge base & Bearer parser for Agent Mesh.

Deduplicates ``router_bus_mcp_bridge.py``, ``gemini_mcp_bridge.py``, and repeated
``_bearer`` / ``_extract_bearer`` helpers across ``router_bus_mcp.py``,
``gemini_mcp_ingress.py``, and ``gemini_web_ingress.py``.

Design invariants:
- Pure Python stdlib; 100% Linux/POSIX and Windows compatible (zero Win32 imports).
- MK7 secret safety: redacts secrets in error strings and gateway responses via
  ``agent_mesh.redaction.redact_secrets`` (falling back to ``events.redact_secrets``).
- Backward compatible: ``_KeepAliveHttpPoster`` alias preserved for existing imports.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import select
import threading
import time
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request

from .http_loopback import open_loopback_safe
from .mcp_protocol import LATEST_MCP_PROTOCOL_VERSION

try:
    from .redaction import redact_secrets
except ImportError:
    from .events import redact_secrets

HttpPostFn = Callable[[str, dict[str, str], bytes, float], tuple[int, bytes]]


def extract_bearer(header: str | None) -> str:
    """Extract Bearer token from an Authorization header (case-insensitive, fail-closed)."""
    if not isinstance(header, str):
        return ""
    stripped = header.strip()
    if stripped.lower().startswith("bearer "):
        return stripped[7:].strip()
    return ""


class KeepAliveHttpPoster:
    """Thread-safe HTTP/1.1 Keep-Alive client for loopback MCP requests (POSIX + Windows)."""

    def __init__(self, *, max_idle_s: float = 25.0, max_connections: int = 8) -> None:
        self._lock = threading.Lock()
        self._max_idle_s = float(max_idle_s)
        self._pool: list[tuple[tuple[str, int], float, http.client.HTTPConnection]] = []
        self._slots = threading.BoundedSemaphore(max(1, int(max_connections)))
        self._generation = 0

    @property
    def _conn(self) -> http.client.HTTPConnection | None:
        """Last idle connection, retained for diagnostics compatibility."""
        with self._lock:
            return self._pool[-1][2] if self._pool else None

    def close(self) -> None:
        with self._lock:
            idle, self._pool = self._pool, []
            self._generation += 1
        for _, _, conn in idle:
            try:
                conn.close()
            except OSError:
                pass

    def __call__(
        self,
        url: str,
        headers: dict[str, str],
        body: bytes,
        timeout_s: float,
    ) -> tuple[int, bytes]:
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme != "http" or not parsed.hostname:
            req = urllib.request.Request(url, data=body, headers=headers, method="POST")
            try:
                with open_loopback_safe(req, timeout=float(timeout_s)) as resp:
                    return int(resp.status), resp.read()
            except urllib.error.HTTPError as exc:
                return int(exc.code), exc.read()

        host = "127.0.0.1" if parsed.hostname.lower() == "localhost" else parsed.hostname
        port = parsed.port or 80
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        key = (host, port)
        req_headers = dict(headers)
        req_headers.setdefault("Connection", "keep-alive")

        if not self._slots.acquire(timeout=float(timeout_s)):
            raise TimeoutError("HTTP connection pool exhausted")
        conn: http.client.HTTPConnection | None = None
        reusable = False
        generation = 0
        try:
            with self._lock:
                candidate = self._pool.pop() if self._pool else None
                generation = self._generation
            if candidate is not None:
                old_key, last_used, conn = candidate
                reused = old_key == key and (time.monotonic() - last_used) <= self._max_idle_s
            else:
                reused = False
            if reused and conn is not None and conn.sock is not None:
                try:
                    readable, _, _ = select.select([conn.sock], [], [], 0.0)
                    reused = not readable
                except (OSError, ValueError):
                    reused = False
            if not reused:
                if conn is not None:
                    conn.close()
                conn = http.client.HTTPConnection(host, port, timeout=float(timeout_s))
            else:
                assert conn is not None
                conn.timeout = float(timeout_s)
                if conn.sock is not None:
                    conn.sock.settimeout(float(timeout_s))
            conn.request("POST", path, body=body, headers=req_headers)
            resp = conn.getresponse()
            resp_body = resp.read()
            reusable = (
                (resp.getheader("Connection") or "").lower() != "close"
                and not getattr(resp, "will_close", False)
            )
            return int(resp.status), resp_body
        finally:
            if conn is not None:
                if reusable:
                    with self._lock:
                        if generation == self._generation:
                            self._pool.append((key, time.monotonic(), conn))
                            conn = None
                if conn is not None:
                    try:
                        conn.close()
                    except OSError:
                        pass
            self._slots.release()


# Backward-compatible alias
_KeepAliveHttpPoster = KeepAliveHttpPoster

_DEFAULT_HTTP_POSTER = KeepAliveHttpPoster()
_CONTROL_POSTER = KeepAliveHttpPoster()


def default_http_post(
    url: str,
    headers: dict[str, str],
    body: bytes,
    timeout_s: float,
) -> tuple[int, bytes]:
    return _DEFAULT_HTTP_POSTER(url, headers, body, timeout_s)


class StdioHttpMcpBridge:
    """Reusable line-delimited JSON-RPC 2.0 MCP stdio-to-HTTP bridge."""

    server_name: str = "router-agent-mesh-stdio-bridge"
    server_version: str = "1.0.0"

    def __init__(
        self,
        *,
        runtime_config: Any,
        endpoint_path: str,
        http_post: HttpPostFn | None = None,
        call_timeout_s: float = 300.0,
        control_timeout_s: float = 5.0,
    ) -> None:
        self.runtime_config = runtime_config
        base = str(getattr(runtime_config, "gateway_url", "http://127.0.0.1:4940")).rstrip("/")
        ep = endpoint_path if endpoint_path.startswith("/") else f"/{endpoint_path}"
        self.endpoint_url = f"{base}{ep}"
        self.http_post: HttpPostFn = http_post or default_http_post
        self.call_timeout_s = float(call_timeout_s)
        self.control_timeout_s = float(control_timeout_s)

    def _pre_forward_frame(self, frame: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any] | None]:
        """Hook to enrich or short-circuit a frame before forwarding.

        Returns ``(frame_to_forward, immediate_response_or_None)``.
        """
        return frame, None

    def _post_forward_response(
        self,
        frame: dict[str, Any],
        resp: dict[str, Any] | None,
    ) -> dict[str, Any] | None:
        """Hook to filter/transform a successful gateway response."""
        return resp

    def _on_auth_failure(self) -> None:
        """Drop any credential-bound state in subclasses."""

    def _request_headers(self) -> dict[str, str]:
        token = self.runtime_config.read_token()
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        }
        hop_token = getattr(self.runtime_config, "hop_token", None)
        if hop_token:
            headers["X-Router-Bus-Hop"] = str(hop_token)
        return headers

    def _forward_rpc(
        self,
        frame: dict[str, Any],
        *,
        timeout_s: float,
        headers: dict[str, str] | None = None,
    ) -> tuple[bool, dict[str, Any] | None, str | None]:
        try:
            if headers is None:
                headers = self._request_headers()
        except Exception as exc:
            self._on_auth_failure()
            return False, None, f"credential error: {redact_secrets(str(exc))}"

        payload = json.dumps(frame, ensure_ascii=False).encode("utf-8")
        try:
            poster = self.http_post
            if poster is default_http_post and frame.get("method") in {"ping", "initialize", "tools/list"}:
                poster = _CONTROL_POSTER
            status, resp_bytes = poster(self.endpoint_url, headers, payload, timeout_s)
        except (http.client.HTTPException, urllib.error.URLError, OSError, TimeoutError) as exc:
            return (
                False,
                None,
                (
                    f"Agent Mesh Gateway is unreachable at {self.endpoint_url} "
                    f"({redact_secrets(str(exc))}). "
                    "Start it via Desktop shortcut 'Agent Mesh Gateway' or `python -B -m agent_mesh serve`."
                ),
            )

        if status >= 400:
            if status in (401, 403):
                self._on_auth_failure()
            detail = redact_secrets(resp_bytes.decode("utf-8", errors="replace"))
            return False, None, f"Gateway HTTP {status}: {detail}"
        if status == 204 or not resp_bytes:
            if frame.get("method") == "tools/list":
                return False, None, "gateway returned no tools/list response"
            return True, None, None
        try:
            parsed = json.loads(resp_bytes.decode("utf-8"))
        except Exception as exc:
            return False, None, f"invalid JSON from gateway: {redact_secrets(str(exc))}"
        if not isinstance(parsed, dict):
            return False, None, "gateway response is not a JSON object"
        return True, redact_secrets(parsed), None

    def handle_frame(self, frame: dict[str, Any]) -> dict[str, Any] | None:
        """Forward a single JSON-RPC 2.0 frame with offline control fallbacks."""
        if not isinstance(frame, dict):
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}

        req_id = frame.get("id")
        method = str(frame.get("method") or "")
        if method == "notifications/initialized":
            return None

        outbound, short_circuit = self._pre_forward_frame(frame)
        if short_circuit is not None:
            return short_circuit

        timeout_s = self.call_timeout_s if method == "tools/call" else self.control_timeout_s
        ok, resp, err_msg = self._forward_rpc(outbound, timeout_s=timeout_s)
        if ok:
            return self._post_forward_response(outbound, resp)

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": LATEST_MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": self.server_name, "version": self.server_version},
                },
            }
        if method == "tools/call":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps({"error": err_msg}, ensure_ascii=False)}],
                    "isError": True,
                },
            }
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": str(err_msg or "bridge error")}}


def serve_stdio_stream(
    bridge: Any,
    stdin: Any,
    stdout: Any,
    *,
    max_workers: int = 8,
    thread_prefix: str = "mesh-mcp-stdio",
) -> None:
    """Process newline-delimited JSON-RPC frames concurrently without serializing parallel calls."""
    stdout_lock = threading.Lock()

    def _emit(obj: dict[str, Any]) -> None:
        line_out = json.dumps(obj, ensure_ascii=False) + "\n"
        with stdout_lock:
            stdout.write(line_out)
            stdout.flush()

    def _dispatch(frame_obj: dict[str, Any]) -> None:
        try:
            resp_obj = bridge.handle_frame(frame_obj)
        except Exception as exc:
            resp_obj = {
                "jsonrpc": "2.0",
                "id": frame_obj.get("id") if isinstance(frame_obj, dict) else None,
                "error": {"code": -32000, "message": redact_secrets(str(exc))},
            }
        if resp_obj is not None:
            _emit(resp_obj)

    with ThreadPoolExecutor(max_workers=max(1, int(max_workers)), thread_name_prefix=thread_prefix) as pool:
        in_flight: set[Any] = set()
        in_flight_lock = threading.Lock()
        for raw_line in stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                frame = json.loads(line)
            except json.JSONDecodeError:
                _emit({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
                continue
            method = str(frame.get("method") or "") if isinstance(frame, dict) else ""
            if method == "initialize":
                _dispatch(frame)
            else:
                fut = pool.submit(_dispatch, frame)
                with in_flight_lock:
                    in_flight.add(fut)

                def _discard_done(done_fut: Any) -> None:
                    with in_flight_lock:
                        in_flight.discard(done_fut)

                fut.add_done_callback(_discard_done)
        with in_flight_lock:
            pending = list(in_flight)
        for fut in pending:
            fut.result()


__all__ = [
    "HttpPostFn",
    "KeepAliveHttpPoster",
    "StdioHttpMcpBridge",
    "_KeepAliveHttpPoster",
    "default_http_post",
    "extract_bearer",
    "serve_stdio_stream",
]
