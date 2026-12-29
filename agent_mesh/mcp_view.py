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
VALID_VIEWS = frozenset({"agent", "compact", "structured", "full", *_PROFILES})


def selected_tools(
    tools: dict[str, dict[str, Any]],
    pins: set[str],
    *,
    hide_operator_only: bool = False,
    view: str = "agent",
    preserve_tools: frozenset[str] | set[str] = frozenset(),
) -> list[dict[str, Any]]:
    if view == "compact":
        return [t for t in tools.values() if not hide_operator_only or t.get("exposure") != "operator_only"]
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


_COMPACT_DROP = frozenset({
    "owner_key", "metadata", "root_conversation_id", "tool_call_id", "created_at", "updated_at", "request_sha256",
})
_COMPACT_DEFAULTS = {
    "transport_status": "ok", "cli_exit": 0, "envelope_valid": True, "error_cause": None,
    "cancel_requested": False, "outcome": "completed", "pid": None, "create_time": None, "attempt": None,
    "execution_started": True, "stop_confirmed": True, "complete_tree": True, "cleanup_state": "verified",
}
_CONTRACT_KEYS = frozenset({
    "receipt_id", "receipt_sha256", "task_id", "attempt_id", "canonical_id", "schema_digest", "authority_mode",
    "authority_epoch", "attempt_state", "task_state", "acceptance_state", "shadow_diff",
})


def _ordinary_receipt(contract: Any) -> bool:
    return (
        isinstance(contract, dict) and contract.keys() <= _CONTRACT_KEYS
        and isinstance(contract.get("receipt_id"), str) and bool(contract["receipt_id"].strip())
        and contract.get("authority_mode", "enforce") == "enforce"
        and contract.get("acceptance_state", "ACCEPTED") == "ACCEPTED"
        and contract.get("task_state", "ACCEPTED") == "ACCEPTED"
        and contract.get("attempt_state", "COMPLETED_RAW") == "COMPLETED_RAW"
    )


def _is_mirror(artifacts: Any, encoded: str) -> bool:
    if not isinstance(artifacts, list) or not artifacts:
        return False
    for artifact in artifacts:
        if not isinstance(artifact, dict) or artifact.keys() != {"name", "parts"}:
            return False
        parts = artifact["parts"]
        if artifact["name"] != "mk4_bus_artifact" or not isinstance(parts, list) or not parts:
            return False
        for part in parts:
            if not isinstance(part, dict) or part.keys() != {"kind", "data"} or part["kind"] != "data":
                return False
            data = part["data"]
            if _json(data) == encoded:
                continue
            if not isinstance(data, dict) or data.keys() != {"tool_result"} or _json(data["tool_result"]) != encoded:
                return False
    return True


def compact_task(payload: dict[str, Any]) -> dict[str, Any]:
    """Project only a completed, accepted task with a retrievable identity."""
    value, status = payload.get("tool_result"), payload.get("status")
    if (not isinstance(value, dict) or not isinstance(status, dict) or status.get("state") != "completed"
            or payload.get("acceptance") != "ACCEPTED"
            or not isinstance(payload.get("id"), str) or not payload["id"].strip()):
        return payload
    out = {}
    for key, item in payload.items():
        if key in _COMPACT_DROP:
            continue
        if key in _COMPACT_DEFAULTS and not (
            "verification_result" in value and key in {"complete_tree", "stop_confirmed", "cleanup_state", "cli_exit"}
        ):
            default = _COMPACT_DEFAULTS[key]
            if type(item) is type(default) and item == default:
                continue
        if key == "artifacts" and _is_mirror(item, _json(value)):
            continue
        if (key == "wp1_contract" and "receipt_id" not in payload and "shadow_diff" not in payload
                and _ordinary_receipt(item)):
            out["receipt_id"] = item["receipt_id"]
            if item.get("shadow_diff") is not None:
                out["shadow_diff"] = item["shadow_diff"]
            continue
        out[key] = item
    return out


def call_view(view: str, tool_name: Any, *, compact_results: bool = False) -> str:
    """Resolve the text alias without changing full or structured delivery."""
    if tool_name == "get_task":
        return "agent" if view == "compact" else view
    return "compact" if compact_results and view not in {"full", "structured"} else view


def _nested(payload: dict[str, Any], path: str = "#", depth: int = 0, *,
            compact: bool = False, task: bool = True) -> dict[str, Any]:
    """Visit known batch envelopes only. Never rewrite arbitrary user data in tool_result."""
    if depth >= 16:
        return payload
    if task and "tool_result" in payload:
        if compact:
            projected = compact_task(payload)
            if projected is payload:
                return payload
            payload = projected
        return single_copy(payload, path)
    for key, marker in (("results", "ok_count"), ("tasks", "pending_ids")):
        rows = payload.get(key)
        if marker not in payload or not isinstance(rows, list):
            continue
        updated = list(rows)
        for i, row in enumerate(rows):
            if isinstance(row, dict) and isinstance(row.get("result"), dict):
                child = row["result"]
                pointer = f"{path}/{key}/{i}/result"
                updated[i] = {**row, "result": _nested(child, pointer, depth + 1, compact=compact)}
        payload = {**payload, key: updated}
    return payload


def success(payload: dict[str, Any], view: str, *, task: bool = False,
            compact_results: bool = False, tool_name: Any = None) -> dict[str, Any]:
    view = call_view(view, tool_name, compact_results=compact_results)
    compact = compact_results or view == "compact"
    if tool_name != "get_task" and (compact or view != "full"):
        payload = _nested(payload, compact=compact, task=task)
    if view == "full":
        return {
            "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
            "structuredContent": payload,
            "isError": False,
        }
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
    compact_results: bool = False,
    tool_name: Any = None,
) -> dict[str, Any]:
    """Adapt only known Router Bus frames after the bridge's existing redaction."""
    result = response.get("result")
    if not isinstance(result, dict) or (view == "full" and (method != "tools/call" or not compact_results)):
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
    if method != "tools/call" or "error" in response or result.get("isError") not in (False, None):
        return response
    # Keep distinct text, annotations, images, and unknown content intact.
    content = result.get("content")
    compact = compact_results or view == "compact"
    if isinstance(payload, dict):
        if content != [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}]:
            if not (compact and content == [] and result.get("isError") is False):
                return response
    elif (compact and result.get("isError") is False and "structuredContent" not in result
          and isinstance(content, list) and len(content) == 1
          and isinstance(content[0], dict) and isinstance(content[0].get("text"), str)):
        try:
            payload = json.loads(content[0]["text"])
        except (ValueError, RecursionError):
            return response
        if not isinstance(payload, dict) or content != [{"type": "text", "text": _json(payload)}]:
            return response
    else:
        return response
    updated = {**result, **success(payload, view, task=True, compact_results=compact, tool_name=tool_name)}
    if view not in {"structured", "full"}:
        updated.pop("structuredContent", None)
    return {**response, "result": updated}
