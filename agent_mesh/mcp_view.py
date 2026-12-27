"""Presentation of already authorized MCP results. Never modify the gateway record."""

from __future__ import annotations

from collections.abc import Iterable
import json
from typing import Any

_DISCOVERY = {"mesh_catalog_index", "mesh_capability_schema", "mesh_invoke"}
_ORCHESTRATOR_CORE_TOOLS = frozenset({
    "mesh_catalog_index",
    "mesh_capability_schema",
    "mesh_invoke",
    "mesh_batch_invoke",
    "acp_dispatch",
    "mesh_pipeline_run",
    "isolated_worktree_task",
    "get_task",
    "cancel_task",
    "tasks_wait_any",
    "board_summary",
    "board_post",
    "board_read",
    "board_claim_task",
    "inbox_send",
    "inbox_lease",
    "inbox_ack",
    "forum_read",
    "forum_write",
})
_PROFILES = {
    "adaptive": _DISCOVERY | {"acp_dispatch", "tasks_wait_any", "board_summary", "get_task", "cancel_task"},
    "task": _ORCHESTRATOR_CORE_TOOLS,
    "minimal": _DISCOVERY | {"board_summary", "tasks_wait_any"},
    "worker": _DISCOVERY | {"board_summary", "forum_read", "forum_write", "inbox_lease", "inbox_ack"},
    "reviewer": _DISCOVERY | {"board_summary", "board_read", "forum_read", "forum_write", "get_task"},
    "orchestrator": _ORCHESTRATOR_CORE_TOOLS - {"inbox_send", "inbox_lease", "inbox_ack", "board_claim_task"},
}
VALID_VIEWS = frozenset({"agent", "structured", "full", *_PROFILES})


def selected_tools(
    tools: dict[str, dict[str, Any]],
    pins: set[str],
    *,
    hide_operator_only: bool = False,
    view: str = "agent",
    preserve_tools: frozenset[str] | set[str] = frozenset(),
) -> list[dict[str, Any]]:
    if view not in _PROFILES and not _DISCOVERY.issubset(tools):
        return list(tools.values())
    hidden_exposures = {"eager", "operator_only"} if hide_operator_only else {"eager"}
    result = []
    for name, tool in tools.items():
        if view in _PROFILES:
            if name in _PROFILES[view] or name in pins or tool.get("canonical_id") in pins:
                result.append(tool)
            continue
        if name in preserve_tools:
            result.append(tool)
            continue
        cid = tool.get("canonical_id")
        if (
            name not in _DISCOVERY
            and isinstance(cid, str)
            and cid
            and tool.get("exposure") in hidden_exposures
            and cid not in pins
        ):
            continue
        result.append(tool)
    return result


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def single_copy(payload: dict[str, Any], path: str = "#") -> dict[str, Any]:
    """Only collapse an exact MK4 data mirror. Other parts and proof fields survive."""
    artifacts = payload.get("artifacts")
    value = payload.get("tool_result")
    if not isinstance(artifacts, list) or not isinstance(value, dict):
        return payload
    encoded = _json(value)
    output = list(artifacts)
    for i, artifact in enumerate(artifacts):
        if not isinstance(artifact, dict) or artifact.get("name") != "mk4_bus_artifact":
            continue
        parts = artifact.get("parts")
        if not isinstance(parts, list):
            continue
        updated = list(parts)
        for j, part in enumerate(parts):
            if not isinstance(part, dict) or part.get("kind") != "data":
                continue
            data = part.get("data")
            if not isinstance(data, dict):
                continue
            ref = {"$ref": path + "/tool_result"}
            if _json(data) == encoded:
                updated[j] = {**part, "data": ref}
            elif "tool_result" in data and _json(data["tool_result"]) == encoded:
                updated[j] = {**part, "data": {**data, "tool_result": ref}}
        output[i] = {**artifact, "parts": updated}
    return {**payload, "artifacts": output}


def _nested(payload: dict[str, Any], path: str = "#", depth: int = 0) -> dict[str, Any]:
    """Visit known batch envelopes only. Never rewrite arbitrary user data in tool_result."""
    if depth >= 16:
        return payload
    for key, marker in (("results", "ok_count"), ("tasks", "pending_ids")):
        rows = payload.get(key)
        if marker not in payload or not isinstance(rows, list):
            continue
        updated = list(rows)
        for i, row in enumerate(rows):
            if isinstance(row, dict) and isinstance(row.get("result"), dict):
                child = row["result"]
                pointer = f"{path}/{key}/{i}/result"
                updated[i] = {**row, "result": _nested(single_copy(child, pointer), pointer, depth + 1)}
        payload = {**payload, key: updated}
    return payload


def success(payload: dict[str, Any], view: str, *, task: bool = False) -> dict[str, Any]:
    if view == "full":
        return {
            "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
            "structuredContent": payload,
            "isError": False,
        }
    if task:
        payload = single_copy(payload)
    payload = _nested(payload)
    if view == "structured":
        return {"content": [], "structuredContent": payload, "isError": False}
    return {"content": [{"type": "text", "text": _json(payload)}], "isError": False}


def listing_result(
    result: dict[str, Any],
    listed: list[dict[str, Any]],
    view: str,
    *,
    core_tools: Iterable[str] = (),
) -> dict[str, Any]:
    """Report partial discovery and unresolved adaptive core names without leaking hidden tools."""
    updated = {**result, "tools": listed}
    if "count" in updated:
        updated["count"] = len(listed)
    if view in _PROFILES:
        missing = sorted(_DISCOVERY.difference(t["name"] for t in listed))
        profile_info: dict[str, Any] = {"view": view}
        if missing:
            profile_info["missing"] = missing
        if view == "adaptive" and core_tools:
            listed_ids: set[str] = set()
            for t in listed:
                nm = t.get("name")
                if isinstance(nm, str) and nm:
                    listed_ids.add(nm)
                cid = t.get("canonical_id")
                if isinstance(cid, str) and cid:
                    listed_ids.add(cid)
            missing_core = sorted(
                {c for c in core_tools if isinstance(c, str) and c and c not in listed_ids}
            )
            if missing_core:
                profile_info["missing_core"] = missing_core
        if len(profile_info) > 1:
            meta = result.get("_meta")
            updated["_meta"] = {
                **(meta if isinstance(meta, dict) else {}),
                "router-agent-mesh/profile": profile_info,
            }
    return updated


def bridge_response(
    method: str,
    response: dict[str, Any],
    view: str,
    pins: set[str],
    *,
    hide_operator_only: bool = False,
    core_tools: Iterable[str] = (),
) -> dict[str, Any]:
    """Adapt only known Router Bus frames after the bridge's existing redaction."""
    result = response.get("result")
    if view == "full" or not isinstance(result, dict):
        return response
    if method == "tools/list":
        tools = result.get("tools")
        if view in _PROFILES and isinstance(tools, list):
            tools = [t for t in tools if isinstance(t, dict) and isinstance(t.get("name"), str)]
        if not isinstance(tools, list) or not all(
            isinstance(t, dict) and isinstance(t.get("name"), str) for t in tools
        ):
            return response
        listed = selected_tools(
            {t["name"]: t for t in tools},
            pins,
            hide_operator_only=(hide_operator_only or view in {"minimal", "orchestrator"}),
            view=view,
        )
        return {**response, "result": listing_result(result, listed, view, core_tools=core_tools)}
    payload = result.get("structuredContent")
    if method != "tools/call" or result.get("isError") not in (False, None) or not isinstance(payload, dict):
        return response
    # Keep distinct text, annotations, images, and unknown content intact.
    content = result.get("content")
    if content != [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}]:
        return response
    updated = {**result, **success(payload, view, task=True)}
    if view != "structured":
        updated.pop("structuredContent", None)
    return {**response, "result": updated}
