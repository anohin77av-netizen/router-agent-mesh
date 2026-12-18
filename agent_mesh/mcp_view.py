"""Presentation of already authorized MCP results. Never modify the gateway record."""

from __future__ import annotations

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
VALID_VIEWS = frozenset({"agent", "minimal", "orchestrator", "structured", "full"})


def selected_tools(
    tools: dict[str, dict[str, Any]],
    pins: set[str],
    *,
    hide_operator_only: bool = False,
    preserve_tools: frozenset[str] | set[str] = frozenset(),
) -> list[dict[str, Any]]:
    if not _DISCOVERY.issubset(tools):
        return list(tools.values())
    hidden_exposures = {"eager", "operator_only"} if hide_operator_only else {"eager"}
    result = []
    for name, tool in tools.items():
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


def single_copy(payload: dict[str, Any]) -> dict[str, Any]:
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
            ref = {"$ref": "#/tool_result"}
            if _json(data) == encoded:
                updated[j] = {**part, "data": ref}
            elif "tool_result" in data and _json(data["tool_result"]) == encoded:
                updated[j] = {**part, "data": {**data, "tool_result": ref}}
        output[i] = {**artifact, "parts": updated}
    return {**payload, "artifacts": output}


def success(payload: dict[str, Any], view: str, *, task: bool = False) -> dict[str, Any]:
    if view == "full":
        return {
            "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
            "structuredContent": payload,
            "isError": False,
        }
    if task:
        payload = single_copy(payload)
    if view == "structured":
        return {"content": [], "structuredContent": payload, "isError": False}
    return {"content": [{"type": "text", "text": _json(payload)}], "isError": False}


def bridge_response(
    method: str,
    response: dict[str, Any],
    view: str,
    pins: set[str],
    *,
    hide_operator_only: bool = False,
) -> dict[str, Any]:
    """Adapt only known Router Bus frames after the bridge's existing redaction."""
    result = response.get("result")
    if view == "full" or not isinstance(result, dict):
        return response
    if method == "tools/list":
        tools = result.get("tools")
        if not isinstance(tools, list) or not all(
            isinstance(t, dict) and isinstance(t.get("name"), str) for t in tools
        ):
            return response
        listed = selected_tools(
            {t["name"]: t for t in tools},
            pins,
            hide_operator_only=(hide_operator_only or view in {"minimal", "orchestrator"}),
            preserve_tools=_ORCHESTRATOR_CORE_TOOLS if view == "orchestrator" else frozenset(),
        )
        updated = {**result, "tools": listed}
        if "count" in updated:
            updated["count"] = len(listed)
        return {**response, "result": updated}
    payload = result.get("structuredContent")
    if method != "tools/call" or result.get("isError") not in (False, None) or not isinstance(payload, dict):
        return response
    # Keep distinct text, annotations, images, and unknown content intact.
    content = result.get("content")
    if content != [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}]:
        return response
    updated = {**result, **success(payload, view, task=True)}
    if view in {"agent", "minimal", "orchestrator"}:
        updated.pop("structuredContent", None)
    return {**response, "result": updated}
