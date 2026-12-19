"""Stdio-to-HTTP MCP bridge for Antigravity/CLI clients connecting to Router Bus MCP (`/mcp`).

Design invariants:
- Single Execution Authority: forwards all JSON-RPC 2.0 MCP calls to the unified
  `agent_mesh serve` daemon (`http://127.0.0.1:4940/mcp` by default).
- MK7 secret safety: loads the bearer token dynamically in-memory at runtime via
  `RuntimeConfig` and never persists or logs Bearer tokens in `mcp_config.json`,
  stderr, or MCP responses.
- MK4 leaf fail-closed: refuses to load operator credentials inside a leaf CLI
  (`is_leaf_context()`).
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import http.client
import json
import os
import sys
import threading
import urllib.error
import uuid
from pathlib import Path
from typing import Any

from .mcp_view import VALID_VIEWS, _PROFILES, bridge_response
from .events import redact_secrets
from .gemini_mcp_bridge import HttpPostFn, _KeepAliveHttpPoster
from .router_bus_mcp import MCP_PROTOCOL_VERSION, RouterBusMcpServer, _BOARD_INBOX_TOOLS
from .runtime_config import RuntimeConfig, add_runtime_arguments, config_from_namespace

_DEFAULT_HTTP_POSTER = _KeepAliveHttpPoster()
_CONTROL_POSTER = _KeepAliveHttpPoster()

def _default_http_post(url: str, headers: dict[str, str], body: bytes, timeout_s: float) -> tuple[int, bytes]:
    return _DEFAULT_HTTP_POSTER(url, headers, body, timeout_s)


class RouterBusMcpStdioBridge:
    """Line-delimited JSON-RPC 2.0 MCP stdio bridge forwarding to `/mcp`."""

    def __init__(
        self,
        *,
        runtime_config: RuntimeConfig,
        http_post: HttpPostFn | None = None,
        call_timeout_s: float = 300.0,
        control_timeout_s: float = 5.0,
        board_only: bool = False,
        mcp_view: str = "full",
        pins: tuple[str, ...] = (),
        hide_operator_only: bool = False,
        allowed_modules: tuple[str, ...] = (),
    ) -> None:
        self.runtime_config = runtime_config
        self.endpoint_url = f"{runtime_config.gateway_url.rstrip('/')}/mcp"
        self.http_post: HttpPostFn = http_post or _default_http_post
        self.call_timeout_s = float(call_timeout_s)
        self.control_timeout_s = float(control_timeout_s)
        self._cached_tools_list: dict[str, Any] | None = None
        self._cached_tools_lists: dict[tuple[str, ...], dict[str, Any]] = {}
        self.board_only = bool(board_only)
        if mcp_view not in VALID_VIEWS:
            raise ValueError("invalid MCP view")
        self.mcp_view = mcp_view
        self.pins = set(pins)
        self.hide_operator_only = bool(hide_operator_only)
        self.allowed_modules = tuple(m.strip() for m in allowed_modules if isinstance(m, str) and m.strip())

    def _is_isolated_worktree(self, path: Path) -> bool:
        try:
            resolved = path.resolve(strict=False)
        except (OSError, RuntimeError):
            return False
        parts = [p.lower() for p in resolved.parts]
        return ".worktrees" in parts and parts.index(".worktrees") + 1 < len(parts)

    def _inject_session_context(self, frame: dict[str, Any]) -> dict[str, Any]:
        """Inject non-privileged session defaults into MCP _meta without overwriting caller values.

        Security invariant: never injects role, scopes, authority_epoch, or permit_id;
        leaf/worker contexts only receive worktree_path when workspace is an isolated .worktrees/<task>.
        """
        method = frame.get("method")
        if method not in ("tools/list", "tools/call"):
            return frame
        params = frame.get("params")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            return frame
        existing_meta = params.get("_meta")
        meta: dict[str, Any] = dict(existing_meta) if isinstance(existing_meta, dict) else {}
        # These are routing hints only. Identity still comes from the authenticated token.
        task = os.getenv("MESH_STAGE_TASK_ID", "").strip()
        session = os.getenv("MESH_STAGE_SESSION_ID", "").strip()

        def present(*keys: str) -> bool:
            for src in (meta, params):
                for key in keys:
                    value = src.get(key)
                    if value is not None and (not isinstance(value, str) or value.strip()):
                        return True
            return False

        if task and not present("stage_task_id", "board_task_id"):
            meta["stage_task_id"] = task
        if session and not present("session_id"):
            meta["session_id"] = session
        if self.allowed_modules and not present("allowed_modules"):
            meta["allowed_modules"] = list(self.allowed_modules)
        if method == "tools/list":
            if meta == existing_meta or not meta:
                return frame
            return {**frame, "params": {**params, "_meta": meta}}
        ws = getattr(self.runtime_config, "workspace", None)
        is_leaf_or_worker = bool(getattr(self.runtime_config, "leaf", False)) or (
            str(getattr(self.runtime_config, "role", "")).strip().lower() == "worker"
        )
        if ws is not None:
            ws_path = Path(ws)
            if (not present("stage_task_id", "board_task_id") and "workspace_id" not in meta
                    and ws_path.name):
                meta["workspace_id"] = ws_path.name
            if "worktree_path" not in meta:
                if not is_leaf_or_worker or self._is_isolated_worktree(ws_path):
                    try:
                        if ws_path.is_dir():
                            meta["worktree_path"] = str(ws_path.resolve())
                    except OSError:
                        pass
        if "correlation_id" not in meta:
            meta["correlation_id"] = f"bridge-{uuid.uuid4().hex[:12]}"
        new_params = dict(params)
        new_params["_meta"] = meta
        return {**frame, "params": new_params}

    def _forward_rpc(
        self,
        frame: dict[str, Any],
        *,
        timeout_s: float,
    ) -> tuple[bool, dict[str, Any] | None, str | None]:
        try:
            token = self.runtime_config.read_token()
        except Exception as exc:
            return False, None, f"credential error: {redact_secrets(str(exc))}"

        payload = json.dumps(frame, ensure_ascii=False).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        }
        if self.runtime_config.hop_token:
            headers["X-Router-Bus-Hop"] = self.runtime_config.hop_token

        try:
            poster = self.http_post
            if poster is _default_http_post and frame.get("method") in {"ping", "initialize", "tools/list"}:
                poster = _CONTROL_POSTER
            status, resp_bytes = poster(self.endpoint_url, headers, payload, timeout_s)
        except urllib.error.HTTPError as exc:
            raw_err = exc.read() if hasattr(exc, "read") else b""
            detail = redact_secrets((raw_err or str(exc).encode("utf-8", errors="replace")).decode("utf-8", errors="replace"))
            return False, None, f"Gateway HTTP {exc.code}: {detail}"
        except (http.client.HTTPException, urllib.error.URLError, OSError, TimeoutError) as exc:
            return (
                False,
                None,
                (
                    f"Agent Mesh Gateway is unreachable at {self.endpoint_url} ({redact_secrets(str(exc))}). "
                    "Start it via Desktop shortcut 'Agent Mesh Gateway' or `python -B -m agent_mesh serve`."
                ),
            )

        if status >= 400:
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
        """Forward a single JSON-RPC 2.0 frame to `/mcp` with offline control fallbacks."""
        if not isinstance(frame, dict):
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}

        req_id = frame.get("id")
        method = str(frame.get("method") or "")
        if method == "notifications/initialized":
            return None

        if self.board_only and method == "tools/call":
            raw_params = frame.get("params")
            tool_name = str(raw_params.get("name") or "") if isinstance(raw_params, dict) else ""
            if tool_name not in _BOARD_INBOX_TOOLS:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(
                                    {"error": "Tool not permitted in board-only worker bridge"},
                                    ensure_ascii=False,
                                ),
                            }
                        ],
                        "isError": True,
                    },
                }

        timeout_s = self.call_timeout_s if method == "tools/call" else self.control_timeout_s
        enriched = self._inject_session_context(frame)
        cache_key: tuple[str, ...] = ()
        if method == "tools/list":
            raw_params = enriched.get("params") if isinstance(enriched.get("params"), dict) else {}
            raw_meta = raw_params.get("_meta") if isinstance(raw_params.get("_meta"), dict) else {}
            raw_mods = raw_meta.get("allowed_modules")
            if isinstance(raw_mods, (list, tuple)):
                cache_key = tuple(sorted(str(m).strip() for m in raw_mods if isinstance(m, str) and m.strip()))
        ok, resp, err_msg = self._forward_rpc(enriched, timeout_s=timeout_s)
        offline_list = method == "tools/list" and not ok and (err_msg or "").startswith(
            "Agent Mesh Gateway is unreachable"
        )
        if offline_list:
            cached = self._cached_tools_lists.get(cache_key)
            if cached is not None:
                return {**deepcopy(cached), "id": req_id}
            # Static tools lack the discovery trio that activates profile filtering in selected_tools.
            profile = _PROFILES.get(self.mcp_view)
            tools = [
                deepcopy(t) for t in RouterBusMcpServer.TOOLS
                if t["name"] in self.pins or t.get("canonical_id") in self.pins
                or ((profile is None or t["name"] in profile)
                    and not (self.hide_operator_only and t.get("exposure") == "operator_only"))
            ]
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools}}
        if ok or offline_list:
            if not isinstance(resp, dict):
                return resp
            resp = bridge_response(
                method, resp, self.mcp_view, self.pins, hide_operator_only=self.hide_operator_only,
            )
            result = resp.get("result")
            if (method == "tools/list" and "error" not in resp and isinstance(result, dict)
                    and isinstance(result.get("tools"), list)):
                if self.board_only:
                    filtered = [t for t in result["tools"]
                                if isinstance(t, dict) and t.get("name") in _BOARD_INBOX_TOOLS]
                    result = {**result, "tools": filtered}
                    if "count" in result:
                        result["count"] = len(filtered)
                    resp = {**resp, "result": result}
                if ok:
                    self._cached_tools_lists[cache_key] = deepcopy(resp)
                    self._cached_tools_list = self._cached_tools_lists[cache_key]
            return resp

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "router-v6-router-bus-mcp-bridge", "version": "1.0.0"},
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
    bridge: RouterBusMcpStdioBridge,
    stdin: Any,
    stdout: Any,
    *,
    max_workers: int = 8,
) -> None:
    """Process newline-delimited JSON-RPC frames concurrently so parallel tool calls never serialize."""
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

    with ThreadPoolExecutor(max_workers=max(1, int(max_workers)), thread_name_prefix="router-bus-mcp") as pool:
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
    parser = argparse.ArgumentParser(description="Stdio-to-HTTP bridge for Router Bus MCP (/mcp)")
    add_runtime_arguments(parser)
    parser.add_argument(
        "--board-only",
        action="store_true",
        help="Restrict exposed/callable tools to shared board and inbox tools only.",
    )
    parser.add_argument(
        "--mcp-view",
        choices=sorted(VALID_VIEWS),
        default="full",
    )
    parser.add_argument("--pin", action="append", default=[], help="Keep a canonical capability in tools/list")
    parser.add_argument(
        "--hide-operator-only",
        action="store_true",
        help="Also hide operator_only schemas from tools/list (callable via mesh_invoke)",
    )
    parser.add_argument(
        "--module",
        action="append",
        default=[],
        help="Restrict exposed/callable catalog modules (repeatable)",
    )
    args, _ = parser.parse_known_args(argv)
    if getattr(args, "workspace", None) is None:
        args.workspace = str(Path(__file__).resolve().parent.parent)
    if getattr(args, "role", None) is None:
        args.role = "operator"
    cfg = config_from_namespace(args)
    bridge = RouterBusMcpStdioBridge(
        runtime_config=cfg,
        board_only=bool(args.board_only),
        mcp_view=args.mcp_view,
        pins=tuple(args.pin),
        hide_operator_only=bool(args.hide_operator_only),
        allowed_modules=tuple(args.module),
    )
    serve_stdio_stream(bridge, sys.stdin, sys.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
