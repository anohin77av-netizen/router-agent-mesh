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
import hashlib
import http.client
import json
import os
import sys
import threading
import time
import urllib.error
import uuid
from pathlib import Path
from typing import Any, TypeGuard

from .bus_config import ScopedTokenRegistry
from .mcp_view import VALID_VIEWS, _PROFILES, bridge_response
from .events import redact_secrets
from .gemini_mcp_bridge import HttpPostFn, _KeepAliveHttpPoster
from .router_bus_mcp import (
    MCP_PROTOCOL_VERSION,
    RouterBusMcpServer,
    _ACP_WORKER_READ_TOOLS,
    _BOARD_INBOX_TOOLS,
    _TOOL_SCOPES,
)
from .runtime_config import RuntimeConfig, add_runtime_arguments, config_from_namespace

_DEFAULT_HTTP_POSTER = _KeepAliveHttpPoster()
_CONTROL_POSTER = _KeepAliveHttpPoster()
_LIST_TTL_S = 60.0
_OPERATOR_CROSS_ROOT_READ_TOOLS: frozenset[str] = frozenset({
    "code_slicer",
    "code.source.slice",
    "universal_code_search",
    "code.universal.search",
    "router_ast_search",
    "code.ast.search",
    "lsp_navigate",
    "code.lsp.navigate",
    "code_anomaly_check",
    "code.anomaly.check",
    "code_lint_and_format",
    "code.quality.lint_format",
})


def _nonempty_str(value: Any) -> TypeGuard[str]:
    return isinstance(value, str) and bool(value.strip())


def _operator_should_skip_default_worktree(params: dict[str, Any], ws_resolved: Path) -> bool:
    """Skip injecting the bridge's default workspace when an operator targets another root."""
    tool_name = str(params.get("name") or "")
    raw_args = params.get("arguments")
    args = raw_args if isinstance(raw_args, dict) else {}
    if tool_name in {"mesh_invoke", "mesh.invoke"}:
        inv_meta = args.get("metadata")
        if isinstance(inv_meta, dict) and _nonempty_str(inv_meta.get("worktree_path")):
            return True
        eff_tool = str(args.get("canonical_id") or "")
        raw_eff_args = args.get("arguments")
        eff_args = raw_eff_args if isinstance(raw_eff_args, dict) else {}
    else:
        eff_tool = tool_name
        eff_args = args

    if _nonempty_str(eff_args.get("workspace")) or _nonempty_str(eff_args.get("worktree_path")):
        return True
    nested_params = eff_args.get("params")
    if isinstance(nested_params, dict) and (
        _nonempty_str(nested_params.get("workspace"))
        or _nonempty_str(nested_params.get("workspace_root"))
    ):
        return True

    if eff_tool in _OPERATOR_CROSS_ROOT_READ_TOOLS:
        path_candidates: list[str] = []
        for key in ("path", "target_path", "ref_path"):
            val = eff_args.get(key)
            if _nonempty_str(val):
                path_candidates.append(val)
        outline_paths = eff_args.get("outline_paths")
        if isinstance(outline_paths, (list, tuple)):
            for item in outline_paths:
                if _nonempty_str(item):
                    path_candidates.append(item)
        queries = eff_args.get("queries")
        if isinstance(queries, (list, tuple)):
            for item in queries:
                if isinstance(item, dict) and _nonempty_str(item.get("path")):
                    path_candidates.append(item["path"])
        for raw_p in path_candidates:
            cand = Path(raw_p).expanduser()
            if not cand.is_absolute():
                continue
            try:
                resolved_cand = cand.resolve(strict=False)
            except (OSError, RuntimeError):
                return False
            if not resolved_cand.is_relative_to(ws_resolved):
                return True
    return False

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
        read_tools: bool = False,
        mcp_view: str = "full",
        compact_results: bool = False,
        pins: tuple[str, ...] = (),
        core_tools: tuple[str, ...] = (),
        only_tools: tuple[str, ...] = (),
        hide_operator_only: bool = False,
        allowed_modules: tuple[str, ...] = (),
        worktree_path: str | Path | None = None,
    ) -> None:
        self.runtime_config = runtime_config
        self.endpoint_url = f"{runtime_config.gateway_url.rstrip('/')}/mcp"
        self.http_post: HttpPostFn = http_post or _default_http_post
        self.call_timeout_s = float(call_timeout_s)
        self.control_timeout_s = float(control_timeout_s)
        self._list_lock = threading.Lock()
        self._list_generation = 0
        self._last_list: tuple[bytes, float, dict[str, Any]] | None = None
        self.board_only = bool(board_only)
        self.read_tools = bool(read_tools)
        self.worktree_path = Path(worktree_path) if worktree_path else None
        if mcp_view not in VALID_VIEWS:
            raise ValueError("invalid MCP view")
        self.mcp_view = mcp_view
        self.compact_results = compact_results or mcp_view == "compact"
        self.pins = set(pins)
        self.core_tools: tuple[str, ...] = tuple(
            c for c in core_tools if isinstance(c, str) and c.strip()
        )
        if self.mcp_view == "adaptive":
            self.pins.update(self.core_tools)
        self._only = frozenset(only_tools)
        if self._only:
            broad = (_BOARD_INBOX_TOOLS if board_only else frozenset()) | (
                _ACP_WORKER_READ_TOOLS if read_tools else frozenset()
            )
            if not self._only.issubset(broad):
                raise ValueError("Task kit exceeds attached channel")
        self.hide_operator_only = bool(hide_operator_only)
        self.allowed_modules = tuple(m.strip() for m in allowed_modules if isinstance(m, str) and m.strip())

    @property
    def _worker_tool_allowlist(self) -> frozenset[str] | None:
        if self._only:
            return self._only
        if self.board_only and self.read_tools:
            return _BOARD_INBOX_TOOLS | _ACP_WORKER_READ_TOOLS
        if self.board_only:
            return _BOARD_INBOX_TOOLS
        if self.read_tools:
            return _ACP_WORKER_READ_TOOLS
        return None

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
            if self.mcp_view == "adaptive" and self.core_tools and not present("promote_on_demand"):
                meta["promote_on_demand"] = list(self.core_tools[:12])
            if meta == existing_meta or not meta:
                return frame
            return {**frame, "params": {**params, "_meta": meta}}
        ws = getattr(self.runtime_config, "workspace", None)
        is_leaf_or_worker = bool(getattr(self.runtime_config, "leaf", False)) or (
            str(getattr(self.runtime_config, "role", "")).strip().lower() == "worker"
        )
        if self.worktree_path is not None:
            if (not present("stage_task_id", "board_task_id") and "workspace_id" not in meta
                    and self.worktree_path.name):
                meta["workspace_id"] = self.worktree_path.name
            if "worktree_path" not in meta:
                try:
                    if self.worktree_path.is_dir():
                        meta["worktree_path"] = str(self.worktree_path.resolve())
                except OSError:
                    pass
        elif ws is not None:
            ws_path = Path(ws)
            skip_default_ws = False
            ws_resolved: Path | None = None
            if not is_leaf_or_worker:
                try:
                    ws_resolved = ws_path.resolve()
                    skip_default_ws = _operator_should_skip_default_worktree(params, ws_resolved)
                except OSError:
                    ws_resolved = None
                    skip_default_ws = False
            if not skip_default_ws:
                if (not present("stage_task_id", "board_task_id") and "workspace_id" not in meta
                        and ws_path.name):
                    meta["workspace_id"] = ws_path.name
                if "worktree_path" not in meta:
                    if not is_leaf_or_worker or self._is_isolated_worktree(ws_path):
                        try:
                            if ws_path.is_dir():
                                meta["worktree_path"] = str(
                                    ws_resolved if ws_resolved is not None else ws_path.resolve()
                                )
                        except OSError:
                            pass
        if "correlation_id" not in meta:
            meta["correlation_id"] = f"bridge-{uuid.uuid4().hex[:12]}"
        new_params = dict(params)
        new_params["_meta"] = meta
        return {**frame, "params": new_params}

    def _reset_list(self) -> None:
        with self._list_lock:
            self._list_generation += 1
            self._last_list = None

    def _offline_tools(self, frame: dict[str, Any]) -> list[dict[str, Any]]:
        # Schema hints only. Calls still require the live gateway.
        params = frame.get("params", {})
        if not isinstance(params, dict) or not isinstance(params.get("_meta", {}), dict):
            return []
        modules = params.get("allowed_modules", params.get("_meta", {}).get("allowed_modules"))
        profile = _PROFILES.get(self.mcp_view)
        role = getattr(self.runtime_config, "role", None)
        scopes = ScopedTokenRegistry.DEFAULT_SCOPES.get(role, set()) if role else None
        tools = list(RouterBusMcpServer.TOOLS)
        if self.mcp_view == "minimal":
            tools.extend(RouterBusMcpServer.CONTROL_PLANE_TOOLS)
        allowlist = self._worker_tool_allowlist
        visible = []
        for tool in tools:
            name = tool["name"]
            if not isinstance(name, str):
                continue
            if allowlist is not None and name not in allowlist:
                continue
            module = "board" if name in _BOARD_INBOX_TOOLS else "tasks"
            if modules is not None and (not isinstance(modules, (list, tuple)) or module not in modules):
                continue
            if scopes is not None and _TOOL_SCOPES.get(name) not in scopes:
                continue
            if name not in self.pins and tool.get("canonical_id") not in self.pins:
                if profile is not None and name not in profile:
                    continue
                if self.hide_operator_only and tool.get("exposure") == "operator_only":
                    continue
            visible.append(deepcopy(tool))
        return visible

    def _forward_rpc(
        self,
        frame: dict[str, Any],
        *,
        timeout_s: float,
    ) -> tuple[bool, dict[str, Any] | None, str | None]:
        listing = frame.get("method") == "tools/list"
        if frame.get("method") == "initialize":
            self._reset_list()
        if listing:
            with self._list_lock:
                self._list_generation += 1
                generation = self._list_generation
        try:
            token = self.runtime_config.read_token()
        except Exception as exc:
            self._reset_list()
            return False, None, f"credential error: {redact_secrets(str(exc))}"

        payload = json.dumps(frame, ensure_ascii=False).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        }
        if self.runtime_config.hop_token:
            headers["X-Router-Bus-Hop"] = self.runtime_config.hop_token

        if listing:
            # Bind to the actual request (including stage, modules and cursor).
            # Only the digest of the request context is retained.
            context = (self.endpoint_url, headers, frame.get("params", {}), getattr(self.runtime_config, "role", None))
            key = hashlib.sha256(json.dumps(context, sort_keys=True).encode()).digest()
        try:
            reply = self._post_rpc(frame, headers, payload, timeout_s)
        except http.client.IncompleteRead:
            self._reset_list()
            return False, None, "incomplete HTTP response from gateway"
        except (http.client.HTTPException, urllib.error.URLError, OSError, TimeoutError) as exc:
            if listing:
                with self._list_lock:
                    snapshot = self._last_list
                    if snapshot and snapshot[0] == key and time.monotonic() < snapshot[1]:
                        return True, {**deepcopy(snapshot[2]), "id": frame.get("id")}, None
                    if generation == self._list_generation:
                        self._last_list = None
                return True, {"jsonrpc": "2.0", "id": frame.get("id"),
                              "result": {"tools": self._offline_tools(frame)}}, None
            return (
                False,
                None,
                (
                    f"Agent Mesh Gateway is unreachable at {self.endpoint_url} ({redact_secrets(str(exc))}). "
                    "Start it via Desktop shortcut 'Agent Mesh Gateway' or `python -B -m agent_mesh serve`."
                ),
            )

        if listing:
            ok, resp, _ = reply
            matched = ok and resp is not None and "error" not in resp and resp.get("id") == frame.get("id")
            result = resp.get("result") if matched and resp else None
            tools = result.get("tools") if isinstance(result, dict) else None
            valid = isinstance(tools, list) and all(
                isinstance(t, dict) and isinstance(t.get("name"), str) for t in tools
            )
            # Parallel requests may finish in reverse order. Never hold the lock over HTTP.
            with self._list_lock:
                if generation == self._list_generation:
                    self._last_list = (
                        (key, time.monotonic() + _LIST_TTL_S, deepcopy(resp)) if valid and resp else None
                    )
        return reply

    def _post_rpc(
        self, frame: dict[str, Any], headers: dict[str, str], payload: bytes, timeout_s: float,
    ) -> tuple[bool, dict[str, Any] | None, str | None]:
        try:
            poster = self.http_post
            if poster is _default_http_post and frame.get("method") in {"ping", "initialize", "tools/list"}:
                poster = _CONTROL_POSTER
            status, resp_bytes = poster(self.endpoint_url, headers, payload, timeout_s)
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403):
                self._reset_list()
            try:
                raw_err = exc.read()
            except (OSError, http.client.HTTPException):
                # A truncated error body must not turn a denial into an offline listing.
                raw_err = b""
            detail = redact_secrets((raw_err or str(exc).encode("utf-8", errors="replace")).decode("utf-8", errors="replace"))
            return False, None, f"Gateway HTTP {exc.code}: {detail}"
        if status >= 400:
            if status in (401, 403):
                self._reset_list()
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

        allowlist = self._worker_tool_allowlist
        if allowlist is not None and method == "tools/call":
            raw_params = frame.get("params")
            tool_name = str(raw_params.get("name") or "") if isinstance(raw_params, dict) else ""
            if tool_name not in allowlist:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(
                                    {"error": "Tool not permitted in restricted worker bridge"},
                                    ensure_ascii=False,
                                ),
                            }
                        ],
                        "isError": True,
                    },
                }

        timeout_s = self.call_timeout_s if method == "tools/call" else self.control_timeout_s
        enriched = self._inject_session_context(frame)
        ok, resp, err_msg = self._forward_rpc(enriched, timeout_s=timeout_s)
        if ok:
            if not isinstance(resp, dict):
                return resp
            eff_view = "full" if self.read_tools else self.mcp_view
            params = frame.get("params")
            resp = bridge_response(
                method,
                resp,
                eff_view,
                self.pins,
                hide_operator_only=self.hide_operator_only,
                core_tools=self.core_tools,
                compact_results=self.compact_results,
                tool_name=params.get("name") if isinstance(params, dict) else None,
            )
            result = resp.get("result")
            if (allowlist is not None and method == "tools/list" and "error" not in resp
                    and isinstance(result, dict) and isinstance(result.get("tools"), list)):
                filtered = [t for t in result["tools"]
                            if isinstance(t, dict) and t.get("name") in allowlist]
                result = {**result, "tools": filtered}
                if "count" in result:
                    result["count"] = len(filtered)
                resp = {**resp, "result": result}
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


def _bridge_parser(*, migration: bool = False) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(allow_abbrev=not migration, add_help=not migration,
                                     exit_on_error=not migration, description="Stdio-to-HTTP bridge for Router Bus MCP (/mcp)")
    add_runtime_arguments(parser)
    parser.add_argument(
        "--board-only",
        action="store_true",
        help="Restrict exposed/callable tools to shared board and inbox tools only.",
    )
    parser.add_argument(
        "--read-tools",
        action="store_true",
        help="Allow read-only router code search tools (code_slicer, router_ast_search, universal_code_search).",
    )
    parser.add_argument(
        "--mcp-view",
        choices=sorted(VALID_VIEWS),
        default="full",
    )
    parser.add_argument("--compact-results", action="store_true", help="Shorten accepted results except get_task")
    parser.add_argument("--only-tool", action="append", default=[], help="Narrow worker transport")
    parser.add_argument("--core-tool", action="append", default=[], help="Locally selected adaptive tool")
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
    parser.add_argument(
        "--worktree-path",
        default=None,
        help="Assigned worktree path injected into _meta.worktree_path without changing --state-dir workspace binding.",
    )
    return parser


def validate_bridge_args(argv: list[str]) -> argparse.Namespace:
    """Validate managed client options without reading credentials or opening a connection."""
    if not isinstance(argv, list) or not all(isinstance(a, str) and a.strip() for a in argv):
        raise ValueError("Invalid bridge arguments")
    seen: set[str] = set()
    for arg in argv:
        if arg.startswith("--"):
            name = arg.partition("=")[0]
            if arg.endswith("=") or name in seen and name not in {"--pin", "--module", "--core-tool", "--only-tool"}:
                raise ValueError("Repeated bridge option")
            seen.add(name)
    try:
        args, unknown = _bridge_parser(migration=True).parse_known_args(argv)
    except argparse.ArgumentError:
        raise ValueError("Invalid bridge options") from None
    if unknown or not args.role:
        raise ValueError("Explicit role and recognized bridge options required")
    return args


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = _bridge_parser()
    args, _ = parser.parse_known_args(argv)
    if getattr(args, "workspace", None) is None:
        args.workspace = str(Path(__file__).resolve().parent.parent)
    if getattr(args, "role", None) is None:
        args.role = "operator"
    cfg = config_from_namespace(args)
    bridge = RouterBusMcpStdioBridge(
        runtime_config=cfg,
        board_only=bool(args.board_only),
        read_tools=bool(args.read_tools),
        mcp_view=args.mcp_view,
        compact_results=args.compact_results,
        pins=tuple(args.pin),
        core_tools=tuple(args.core_tool),
        only_tools=tuple(args.only_tool),
        hide_operator_only=bool(args.hide_operator_only),
        allowed_modules=tuple(args.module),
        worktree_path=args.worktree_path,
    )
    serve_stdio_stream(bridge, sys.stdin, sys.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
