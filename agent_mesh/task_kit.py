"""Small task-local ACP assignments. These can only narrow existing worker channels."""
from __future__ import annotations

from collections.abc import Mapping, Set as AbstractSet
from typing import Any

SKILLS = {
    "locate": "Search narrowly, then read the smallest relevant slice. Cite path and line.",
    "review": "Prioritize reproducible defects. Separate evidence from assumptions. No edits.",
    "verify": "Report checks actually run, their results and any checks still missing.",
    "handoff": "Return one concise delta, evidence and blockers. Do not repeat prior messages.",
    "edit": "Change only assigned files and preserve unrelated edits. Summarize the diff.",
}
FIELDS = ("task_tools", "task_skills")


def checked(values: Any, allowed: AbstractSet[str], key: str) -> list[str]:
    if (not isinstance(values, list) or len(values) > len(allowed)
            or any(not isinstance(v, str) or v not in allowed for v in values)
            or len(set(values)) != len(values)):
        raise ValueError(f"Invalid or duplicate {key}")
    return sorted(values)


def assignment(data: Mapping[str, Any]) -> tuple[list[str], list[str]] | None:
    if not any(k in data for k in FIELDS):
        return None
    from .router_bus_mcp import _ACP_WORKER_ALLOWED_MCP_TOOLS, _ACP_WORKER_READ_TOOLS

    tools = checked(data.get("task_tools", []), _ACP_WORKER_ALLOWED_MCP_TOOLS, "task_tools")
    skills = checked(data.get("task_skills", []), set(SKILLS), "task_skills")
    if data.get("session_id") or data.get("operation") not in (None, "start"):
        raise ValueError("Task kits require a new ACP session")
    read_only = data.get("read_only", True)
    if not isinstance(read_only, bool):
        raise ValueError("read_only must be a boolean")
    if "edit" in skills and (read_only or "review" in skills):
        raise ValueError("Edit skill requires a writable non-review assignment")
    if set(tools) & _ACP_WORKER_READ_TOOLS and (
        data.get("allow_fs_read") is False or data.get("read_tools_mcp") is not True
    ):
        raise ValueError("Task kit exceeds read channel")
    if set(tools) - _ACP_WORKER_READ_TOOLS and data.get("board_mcp") is not True:
        raise ValueError("Task kit needs board_mcp=true")
    return tools, skills


def attach(parent: Mapping[str, Any], item: Mapping[str, Any], target: dict[str, Any]) -> None:
    if not any(k in parent or k in item for k in FIELDS):
        return
    from .router_bus_mcp import _ACP_WORKER_ALLOWED_MCP_TOOLS

    for key, allowed in zip(FIELDS, (_ACP_WORKER_ALLOWED_MCP_TOOLS, set(SKILLS)), strict=True):
        values = checked(item.get(key, parent.get(key, [])), allowed, key)
        if any(k in parent for k in FIELDS) and not set(values).issubset(checked(parent.get(key, []), allowed, key)):
            raise ValueError(f"Batch child exceeds {key}")
        target[key] = values
    if parent.get("board_mcp") is False:
        target["board_mcp"] = False
    if "tasks" in parent and parent.get("read_only") is True and not target["read_only"]:
        raise ValueError("Batch child exceeds read_only")
    assignment(target)
