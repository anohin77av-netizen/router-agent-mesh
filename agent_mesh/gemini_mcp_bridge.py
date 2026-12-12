"""Stdio-to-HTTP MCP bridge for Antigravity/CLI clients connecting to Desktop Gemini MCP (`/mcp/gemini`).

Design invariants:
- Single Execution Authority: never runs HandoffAdapter locally; forwards all tool calls to the
  unified `agent_mesh serve` daemon (`http://127.0.0.1:4940/mcp/gemini` by default).
- MK7 secret safety: loads operator token strictly in-memory at runtime via `RuntimeConfig` and
  never persists or logs Bearer tokens in `mcp_config.json`, stderr, or MCP responses.
- MK4 leaf fail-closed: refuses to load operator credentials inside a leaf CLI (`is_leaf_context()`).
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import os
import select
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

from .events import redact_secrets
from .gemini_mcp_ingress import GeminiMcpIngress, MCP_PROTOCOL_VERSION
from .runtime_config import RuntimeConfig, add_runtime_arguments, config_from_namespace

HttpPostFn = Callable[[str, dict[str, str], bytes, float], tuple[int, bytes]]


class _KeepAliveHttpPoster:
    """Thread-safe HTTP/1.1 Keep-Alive client for loopback /mcp/gemini requests."""

    def __init__(self, *, max_idle_s: float = 25.0, max_connections: int = 8) -> None:
        self._lock = threading.Lock()
        self._max_idle_s = float(max_idle_s)
        self._pool: list[tuple[tuple[str, int], float, http.client.HTTPConnection]] = []
        self._slots = threading.BoundedSemaphore(max(1, int(max_connections)))
        self._generation = 0

    @property
    def _conn(self) -> http.client.HTTPConnection | None:
        """Last idle connection, retained for compatibility with diagnostics."""
        with self._lock:
            return self._pool[-1][2] if self._pool else None

    def close(self) -> None:
        with self._lock:
            idle, self._pool = self._pool, []
            self._generation += 1
        for _, _, conn in idle:
            conn.close()

    def __call__(self, url: str, headers: dict[str, str], body: bytes, timeout_s: float) -> tuple[int, bytes]:
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme != "http" or not parsed.hostname:
            req = urllib.request.Request(url, data=body, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=float(timeout_s)) as resp:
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
        conn = None
        reusable = False
        try:
            with self._lock:
                candidate = self._pool.pop() if self._pool else None
                generation = self._generation
            if candidate is not None:
                old_key, last_used, conn = candidate
                reused = old_key == key and time.monotonic() - last_used <= self._max_idle_s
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
                conn.timeout = float(timeout_s)
                if conn.sock is not None:
                    conn.sock.settimeout(float(timeout_s))
            conn.request("POST", path, body=body, headers=req_headers)
            resp = conn.getresponse()
            resp_body = resp.read()
            reusable = (resp.getheader("Connection") or "").lower() != "close" and not getattr(resp, "will_close", False)
            return int(resp.status), resp_body
        finally:
            if conn is not None:
                if reusable:
                    with self._lock:
                        if generation == self._generation:
                            self._pool.append((key, time.monotonic(), conn))
                            conn = None
                if conn is not None:
                    conn.close()
            self._slots.release()


_DEFAULT_HTTP_POSTER = _KeepAliveHttpPoster()
_CONTROL_POSTER = _KeepAliveHttpPoster()


def _default_http_post(url: str, headers: dict[str, str], body: bytes, timeout_s: float) -> tuple[int, bytes]:
    return _DEFAULT_HTTP_POSTER(url, headers, body, timeout_s)


def _filter_stdio_tools_list(resp: dict[str, Any] | None) -> dict[str, Any] | None:
    """Filter duplicate/disabled tool schemas from stdio `tools/list` responses only."""
    if not isinstance(resp, dict):
        return resp
    result = resp.get("result")
    if not isinstance(result, dict):
        return resp
    tools = result.get("tools")
    if not isinstance(tools, list):
        return resp

    include_kompas_proxy = os.environ.get("GEMINI_MESH_INCLUDE_KOMPAS_PROXY", "0") == "1"
    include_chatgpt = os.environ.get("GEMINI_MESH_INCLUDE_CHATGPT", "0") == "1"
    if include_kompas_proxy and include_chatgpt:
        return resp

    filtered: list[Any] = []
    for tool in tools:
        name = str(tool.get("name") or "") if isinstance(tool, dict) else ""
        if not include_kompas_proxy and name.startswith("kompas3d__"):
            continue
        if not include_chatgpt and "chatgpt" in name.lower():
            continue
        filtered.append(tool)

    return {**resp, "result": {**result, "tools": filtered}}


class GeminiMcpStdioBridge:
    """Line-delimited JSON-RPC 2.0 MCP stdio bridge forwarding to `/mcp/gemini`."""

    def __init__(
        self,
        *,
        runtime_config: RuntimeConfig,
        http_post: HttpPostFn | None = None,
        call_timeout_s: float = 300.0,
        control_timeout_s: float = 5.0,
    ) -> None:
        self.runtime_config = runtime_config
        self.endpoint_url = f"{runtime_config.gateway_url.rstrip('/')}/mcp/gemini"
        self.http_post: HttpPostFn = http_post or _default_http_post
        self.call_timeout_s = float(call_timeout_s)
        self.control_timeout_s = float(control_timeout_s)

    def _forward_rpc(self, frame: dict[str, Any], *, timeout_s: float) -> tuple[bool, dict[str, Any] | None, str | None]:
        try:
            token = self.runtime_config.read_token()
        except Exception as exc:
            return False, None, f"credential error: {redact_secrets(str(exc))}"

        payload = json.dumps(frame, ensure_ascii=False).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        }
        try:
            poster = self.http_post
            if poster is _default_http_post and frame.get("method") in {"ping", "initialize", "tools/list"}:
                poster = _CONTROL_POSTER
            status, resp_bytes = poster(self.endpoint_url, headers, payload, timeout_s)
        except (http.client.HTTPException, urllib.error.URLError, OSError, TimeoutError) as exc:
            return (
                False,
                None,
                (
                    f"Agent Mesh Gateway is unreachable at {self.endpoint_url} ({redact_secrets(str(exc))}). "
                    "Start it via Desktop shortcut 'Agent Mesh Gateway' or `python -B -m agent_mesh serve`."
                ),
            )

        if status == 204 or not resp_bytes:
            return True, None, None
        if status >= 400:
            detail = redact_secrets(resp_bytes.decode("utf-8", errors="replace"))
            return False, None, f"Gateway HTTP {status}: {detail}"
        try:
            parsed = json.loads(resp_bytes.decode("utf-8"))
        except Exception as exc:
            return False, None, f"invalid JSON from gateway: {exc}"
        if not isinstance(parsed, dict):
            return False, None, "gateway response is not a JSON object"
        return True, redact_secrets(parsed), None

    def handle_frame(self, frame: dict[str, Any]) -> dict[str, Any] | None:
        if not isinstance(frame, dict):
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}

        req_id = frame.get("id")
        method = str(frame.get("method") or "")
        if method == "notifications/initialized":
            return None

        timeout_s = self.call_timeout_s if method == "tools/call" else self.control_timeout_s
        ok, resp, err_msg = self._forward_rpc(frame, timeout_s=timeout_s)
        if ok:
            if method == "tools/list":
                return _filter_stdio_tools_list(resp)
            return resp

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "router-v6-gemini-mcp-bridge", "version": "1.0.0"},
                },
            }
        if method == "tools/list":
            if err_msg and err_msg.startswith(("Agent Mesh Gateway is unreachable", "Gateway HTTP 502:", "Gateway HTTP 503:", "Gateway HTTP 504:")):
                return _filter_stdio_tools_list(
                    {"jsonrpc": "2.0", "id": req_id, "result": {"tools": list(GeminiMcpIngress.TOOLS)}}
                )
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": str(err_msg or "bridge error")}}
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
    bridge: GeminiMcpStdioBridge,
    stdin: Any,
    stdout: Any,
    *,
    max_workers: int = 8,
) -> None:
    """Process newline-delimited JSON-RPC frames concurrently so parallel desktop/handoff calls never serialize."""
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

    with ThreadPoolExecutor(max_workers=max(1, int(max_workers)), thread_name_prefix="gemini-mcp") as pool:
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


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description="Stdio-to-HTTP bridge for Desktop Gemini MCP (/mcp/gemini)")
    add_runtime_arguments(parser)
    args, _ = parser.parse_known_args(argv)
    if getattr(args, "workspace", None) is None:
        args.workspace = str(Path(__file__).resolve().parent.parent)
    if getattr(args, "role", None) is None:
        args.role = "operator"
    cfg = config_from_namespace(args)
    bridge = GeminiMcpStdioBridge(runtime_config=cfg)
    serve_stdio_stream(bridge, sys.stdin, sys.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
