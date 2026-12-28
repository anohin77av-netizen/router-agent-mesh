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
import hashlib
import json
import os
import sys
import threading
import time
from copy import deepcopy
from pathlib import Path
from typing import Any

from .gemini_mcp_ingress import GeminiMcpIngress, MCP_PROTOCOL_VERSION
from .mcp_view import VALID_VIEWS, bridge_response
from .mcp_stdio_base import (
    HttpPostFn as HttpPostFn,
    StdioHttpMcpBridge,
    _CONTROL_POSTER as _CONTROL_POSTER,
    _DEFAULT_HTTP_POSTER as _DEFAULT_HTTP_POSTER,
    _KeepAliveHttpPoster as _KeepAliveHttpPoster,
    default_http_post as _default_http_post,
    serve_stdio_stream as _shared_serve_stdio_stream,
)
from .runtime_config import RuntimeConfig, add_runtime_arguments, config_from_namespace

__all__ = [
    "GeminiMcpStdioBridge",
    "HttpPostFn",
    "_CONTROL_POSTER",
    "_DEFAULT_HTTP_POSTER",
    "_KeepAliveHttpPoster",
    "_default_http_post",
    "_filter_stdio_tools_list",
    "main",
    "serve_stdio_stream",
]


def _filter_stdio_tools_list(
    resp: dict[str, Any] | None, *, flags: tuple[bool, bool] | None = None,
) -> dict[str, Any] | None:
    """Filter duplicate/disabled tool schemas from stdio `tools/list` responses only."""
    if not isinstance(resp, dict):
        return resp
    result = resp.get("result")
    if not isinstance(result, dict):
        return resp
    tools = result.get("tools")
    if not isinstance(tools, list):
        return resp

    include_kompas_proxy, include_chatgpt = flags or _tool_flags()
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


def _tool_flags() -> tuple[bool, bool]:
    include_kompas_proxy = os.environ.get("GEMINI_MESH_INCLUDE_KOMPAS_PROXY", "0") == "1"
    include_chatgpt = os.environ.get("GEMINI_MESH_INCLUDE_CHATGPT", "0") == "1"
    return include_kompas_proxy, include_chatgpt


class GeminiMcpStdioBridge(StdioHttpMcpBridge):
    """Line-delimited JSON-RPC 2.0 MCP stdio bridge forwarding to `/mcp/gemini`."""

    server_name: str = "router-v6-gemini-mcp-bridge"
    server_version: str = "1.0.0"

    def __init__(
        self,
        *,
        runtime_config: RuntimeConfig,
        http_post: HttpPostFn | None = None,
        call_timeout_s: float = 300.0,
        control_timeout_s: float = 5.0,
        mcp_view: str = "full",
        compact_results: bool = False,
    ) -> None:
        super().__init__(
            runtime_config=runtime_config,
            endpoint_path="/mcp/gemini",
            http_post=http_post,
            call_timeout_s=call_timeout_s,
            control_timeout_s=control_timeout_s,
        )
        if mcp_view not in VALID_VIEWS:
            raise ValueError("invalid MCP view")
        self.mcp_view = mcp_view
        self.compact_results = compact_results or mcp_view == "compact"
        self._tools_lock = threading.Lock()
        self._tools_generation = 0
        self._tools_cache: tuple[bytes, float, dict[str, Any]] | None = None

    def _invalidate_tools(self) -> None:
        with self._tools_lock:
            self._tools_generation += 1
            self._tools_cache = None

    def _on_auth_failure(self) -> None:
        self._invalidate_tools()

    def _post_forward_response(
        self,
        frame: dict[str, Any],
        resp: dict[str, Any] | None,
    ) -> dict[str, Any] | None:
        method = str(frame.get("method") or "")
        if method == "tools/list":
            return _filter_stdio_tools_list(resp)
        if method == "tools/call" and isinstance(resp, dict):
            params = frame.get("params")
            return bridge_response(method, resp, self.mcp_view, set(), compact_results=self.compact_results,
                                   tool_name=params.get("name") if isinstance(params, dict) else None)
        return resp

    def handle_frame(self, frame: dict[str, Any]) -> dict[str, Any] | None:
        if isinstance(frame, dict):
            method = str(frame.get("method") or "")
            req_id = frame.get("id")
            if method in {"initialize", "tools/list"}:
                outbound, short_circuit = self._pre_forward_frame(frame)
                if short_circuit is not None:
                    return short_circuit
                flags = _tool_flags()
                if method == "initialize":
                    self._invalidate_tools()
                with self._tools_lock:
                    self._tools_generation += 1
                    generation = self._tools_generation
                try:
                    headers = self._request_headers()
                except Exception:
                    self._invalidate_tools()
                    return {"jsonrpc": "2.0", "id": req_id,
                            "error": {"code": -32000, "message": "credential error"}}
                # Bind to the exact headers sent, without retaining credentials.
                context = (self.endpoint_url, self.mcp_view, flags, headers, outbound.get("params", {}))
                key = hashlib.sha256(json.dumps(context, sort_keys=True).encode()).digest()
                with self._tools_lock:
                    if generation == self._tools_generation and self._tools_cache and self._tools_cache[0] != key:
                        self._tools_cache = None
                ok, resp, err_msg = self._forward_rpc(outbound, timeout_s=self.control_timeout_s, headers=headers)
                if ok:
                    if method == "initialize":
                        return self._post_forward_response(outbound, resp)
                    response = _filter_stdio_tools_list(resp, flags=flags)
                    result = response.get("result") if response and "error" not in response else None
                    with self._tools_lock:
                        if generation == self._tools_generation:
                            self._tools_cache = None
                            if response and isinstance(result, dict) and isinstance(result.get("tools"), list):
                                self._tools_cache = (key, time.monotonic(), deepcopy(response))
                    return response
                if method == "initialize":
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "protocolVersion": MCP_PROTOCOL_VERSION,
                            "capabilities": {"tools": {"listChanged": False}},
                            "serverInfo": {"name": self.server_name, "version": self.server_version},
                        },
                    }
                if err_msg and err_msg.startswith(
                    (
                        "Agent Mesh Gateway is unreachable",
                        "Gateway HTTP 502:",
                        "Gateway HTTP 503:",
                        "Gateway HTTP 504:",
                    )
                ):
                    with self._tools_lock:
                        cached = self._tools_cache
                        if cached and cached[0] == key and time.monotonic() - cached[1] <= 60.0:
                            return {**deepcopy(cached[2]), "id": req_id}
                    return _filter_stdio_tools_list(
                        {"jsonrpc": "2.0", "id": req_id, "result": {"tools": list(GeminiMcpIngress.TOOLS)}}, flags=flags
                    )
                self._invalidate_tools()
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32000, "message": str(err_msg or "bridge error")},
                }
        return super().handle_frame(frame)


def serve_stdio_stream(
    bridge: GeminiMcpStdioBridge,
    stdin: Any,
    stdout: Any,
    *,
    max_workers: int = 8,
) -> None:
    """Process newline-delimited JSON-RPC frames concurrently so parallel desktop/handoff calls never serialize."""
    _shared_serve_stdio_stream(
        bridge,
        stdin,
        stdout,
        max_workers=max_workers,
        thread_prefix="gemini-mcp",
    )


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description="Stdio-to-HTTP bridge for Desktop Gemini MCP (/mcp/gemini)")
    add_runtime_arguments(parser)
    default_view = os.getenv("GEMINI_MESH_MCP_VIEW", "full").strip().lower() or "full"
    parser.add_argument(
        "--mcp-view",
        choices=("agent", "minimal", "structured", "full", "compact"),
        default=default_view,
    )
    parser.add_argument("--compact-results", action="store_true")
    args, _ = parser.parse_known_args(argv)
    if getattr(args, "workspace", None) is None:
        args.workspace = str(Path(__file__).resolve().parent.parent)
    if getattr(args, "role", None) is None:
        args.role = "operator"
    cfg = config_from_namespace(args)
    bridge = GeminiMcpStdioBridge(runtime_config=cfg, mcp_view=args.mcp_view, compact_results=args.compact_results)
    serve_stdio_stream(bridge, sys.stdin, sys.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
