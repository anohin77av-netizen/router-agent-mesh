"""PR 2 tests: shared StdioHttpMcpBridge, KeepAliveHttpPoster, extract_bearer,
and cross-platform Linux/POSIX + Windows process_control compatibility.
"""

from __future__ import annotations

from dataclasses import dataclass
import http.server
import io
import json
import os
import threading
from typing import Any

from agent_mesh.mcp_stdio_base import (
    KeepAliveHttpPoster,
    StdioHttpMcpBridge,
    extract_bearer,
    serve_stdio_stream,
)
from agent_mesh.process_control import filetime_to_unix_seconds, query_process_create_time_raw


@dataclass
class _FakeCfg:
    gateway_url: str = "http://127.0.0.1:4940"
    hop_token: str | None = None

    def read_token(self) -> str:
        return "tok-secret-1234567890"


def test_extract_bearer_handles_case_and_invalid_inputs() -> None:
    assert extract_bearer("Bearer abc123") == "abc123"
    assert extract_bearer("  bearer   xyz-999  ") == "xyz-999"
    assert extract_bearer("Basic dXNlcjpwYXNz") == ""
    assert extract_bearer(None) == ""
    assert extract_bearer("") == ""


def test_stdio_bridge_offline_fallbacks_and_redaction() -> None:
    def failing_post(url: str, headers: dict[str, str], body: bytes, timeout_s: float) -> tuple[int, bytes]:
        raise OSError("connection refused with Bearer leaked-tok-999999")

    bridge = StdioHttpMcpBridge(
        runtime_config=_FakeCfg(),
        endpoint_path="/mcp",
        http_post=failing_post,
    )
    assert bridge.handle_frame({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    assert bridge.handle_frame({"jsonrpc": "2.0", "id": 1, "method": "ping"}) == {
        "jsonrpc": "2.0",
        "id": 1,
        "result": {},
    }
    init_resp = bridge.handle_frame({"jsonrpc": "2.0", "id": 2, "method": "initialize"})
    assert init_resp is not None and "protocolVersion" in init_resp["result"]

    call_resp = bridge.handle_frame({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "x"}})
    assert call_resp is not None and call_resp["result"]["isError"] is True
    assert "leaked-tok-999999" not in call_resp["result"]["content"][0]["text"]


def test_keep_alive_poster_and_serve_stdio_stream_real_loopback() -> None:
    received: list[dict[str, Any]] = []

    class _Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args: Any) -> None:
            pass

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            frame = json.loads(raw.decode("utf-8"))
            received.append(frame)
            resp = json.dumps({"jsonrpc": "2.0", "id": frame.get("id"), "result": {"echo": frame.get("method")}}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            self.wfile.write(resp)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_port
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    poster = KeepAliveHttpPoster()
    try:
        bridge = StdioHttpMcpBridge(
            runtime_config=_FakeCfg(gateway_url=f"http://127.0.0.1:{port}"),
            endpoint_path="/mcp",
            http_post=poster,
        )
        stdin = io.StringIO(
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}) + "\n"
            + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}) + "\n"
            + "not-json\n"
        )
        stdout = io.StringIO()
        serve_stdio_stream(bridge, stdin, stdout, max_workers=2)
        lines = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]
        assert len(lines) == 3
        assert any(r.get("id") == 1 and r["result"]["echo"] == "initialize" for r in lines)
        assert any(r.get("id") == 2 and r["result"]["echo"] == "tools/list" for r in lines)
        assert any(r.get("error", {}).get("code") == -32700 for r in lines)
    finally:
        poster.close()
        srv.shutdown()
        srv.server_close()


def test_cross_platform_process_create_time_helper() -> None:
    assert query_process_create_time_raw(-1) == 0
    assert query_process_create_time_raw(0) == 0
    assert filetime_to_unix_seconds(0) is None
    # On Linux with /proc or on Windows, current PID must return a positive integer timestamp
    ts = query_process_create_time_raw(os.getpid())
    if os.name == "nt" or os.path.isfile("/proc/self/stat"):
        assert ts > 0
