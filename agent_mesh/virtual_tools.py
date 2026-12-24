"""Per-request MCP projection. Never retain credentials, tool results or an active slot."""

from __future__ import annotations

from copy import deepcopy
from typing import Any, Callable

from .mcp_view import success

TRIO = ("mesh_catalog_index", "mesh_capability_schema", "mesh_invoke")
# Only native reads with independent server-side authorization. No generic relay.
READS = {
    "local.read." + name: name
    for name in ("board_summary", "board_read", "forum_read", "get_task", "tasks_wait_any")
}


def project(reply: dict[str, Any], pins: set[str]) -> dict[str, Any]:
    if "error" in reply:
        return reply
    result = reply.get("result")
    if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
        return failure(reply.get("id"), "Invalid gateway listing")
    tools = result["tools"]
    if any(
        not isinstance(t, dict)
        or not isinstance(t.get("name"), str)
        or not isinstance(t.get("inputSchema"), dict)
        for t in tools
    ):
        return failure(reply.get("id"), "Invalid gateway tool schema")
    names = {t["name"] for t in tools}
    if len(names) != len(tools):
        return failure(reply.get("id"), "Ambiguous tool names")
    if not set(TRIO) <= names:
        return failure(reply.get("id"), "Virtual view requires the authorized discovery trio")
    out = []
    for tool in tools:
        name = tool["name"]
        if name not in TRIO and name not in pins and tool.get("canonical_id") not in pins:
            continue
        if name == TRIO[0]:
            tool = deepcopy(tool)
            props = tool["inputSchema"].get("properties")
            kind = props.get("task_kind") if isinstance(props, dict) else None
            if not isinstance(kind, dict) or not isinstance(kind.get("enum"), list):
                return failure(reply.get("id"), "Upgrade Gateway task discovery first")
            if "coordination" not in kind["enum"]:
                kind["enum"].append("coordination")
            tool["description"] = (
                "Discover by task_kind or query. Use coordination for native board/forum/task "
                "reads. When task_kind+query yields 0 matches, search widens across allowed "
                "capabilities with widened_search=true. "
                "include_schemas=true for up to 3 matches. Omit filters for WP3."
            )
        out.append(tool)
    return {**reply, "result": {**result, "tools": out, "count": len(out)}}


def failure(req_id: Any, reason: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": reason}}


def route(request: dict[str, Any], dispatch: Callable[..., Any], pins: set[str], **context: Any) -> Any:
    """Discover against the current principal, then reuse the original native call path."""
    method = request.get("method")
    if method == "tools/list":
        return project(dispatch(request, **context), pins)
    params = request.get("params")
    if method != "tools/call" or not isinstance(params, dict):
        return dispatch(request, **context)
    name = params.get("name")
    args = params.get("arguments")
    if name not in TRIO or not isinstance(args, dict):
        return dispatch(request, **context)
    cid = args.get("canonical_id")
    index = name == TRIO[0] and args.get("task_kind") == "coordination"
    if not index and not (name in TRIO[1:] and isinstance(cid, str) and cid.startswith("local.read.")):
        return dispatch(request, **context)
    rid = request.get("id")
    meta = params.get("_meta") or args.get("_meta") or request.get("_meta") or {}
    if not isinstance(meta, dict) or "metadata" in args:
        return failure(rid, "Use MCP _meta for native reads")
    discovery = {**params, "_meta": meta}
    discovery.pop("arguments", None)
    discovery.pop("name", None)
    raw = dispatch({**request, "method": "tools/list", "params": discovery}, **context)
    check = project(raw, pins)
    if "error" in check:
        return check
    visible = {t["name"]: t for t in raw["result"]["tools"]}
    allowed = {key: visible[n] for key, n in READS.items() if n in visible}

    def ok(data: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": rid, "result": success(data, "virtual")}

    if index:
        q = args.get("query", "")
        inline = args.get("include_schemas", False)
        if (
            set(args) - {"task_kind", "query", "include_schemas", "_meta"}
            or not isinstance(q, str)
            or len(q) > 128
            or not isinstance(inline, bool)
        ):
            return failure(rid, "Use only query and include_schemas with coordination")
        items = [
            {"canonical_id": key, "name": READS[key], "effect": "read_only"}
            for key in allowed
            if q.strip().lower() in key
        ]
        if inline and len(items) <= 3:
            for item in items:
                item["input_schema"] = allowed[item["canonical_id"]]["inputSchema"]
        return ok({"namespace": "local.read", "count": len(items), "items": items})
    if cid not in allowed:
        return failure(rid, "Native read not available")
    if name == TRIO[1]:
        if set(args) - {"canonical_id", "_meta"}:
            return failure(rid, "Unexpected schema parameters")
        return ok({"canonical_id": cid, "effect": "read_only", "input_schema": allowed[cid]["inputSchema"]})
    body = args.get("arguments")
    if (
        set(args) - {"canonical_id", "arguments", "_meta"}
        or not isinstance(body, dict)
        or {"_meta", "metadata", "authorization"} & body.keys()
    ):
        return failure(rid, "Invalid native read arguments")
    native = {**params, "name": READS[cid], "arguments": body, "_meta": meta}
    return dispatch({**request, "params": native}, **context)
