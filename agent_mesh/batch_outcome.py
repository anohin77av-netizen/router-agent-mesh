"""Per-call accounting for mesh_batch_invoke. A response alone is not success."""

from typing import Any

_PENDING = {"submitted", "queued", "running", "working", "waiting_for_session", "input-required", "pending"}


def classify(body: Any) -> str:
    if not isinstance(body, dict) or not body:
        return "error"
    status = body.get("status", body.get("state"))
    if isinstance(status, dict):
        status = status.get("state")
    if not isinstance(status, str):
        return "error"
    if status in _PENDING:
        return "pending"
    if status not in {"completed", "ok", "success"}:
        return "error"
    tool = body.get("tool_result")
    for record in [body, tool] if isinstance(tool, dict) else [body]:
        if (
            record.get("error")
            or record.get("isError")
            or record.get("ok") is False
            or record.get("exitCode", 0) != 0
            or record.get("cli_exit") not in (0, None)
            or record.get("outcome") in ("failed", "canceled", "rejected")
            or record.get("approved") is False
            or record.get("verdict") in ("fail", "changes_requested", "inconclusive")
        ):
            return "error"
    if isinstance(tool, dict) and "status" in tool:
        nested = tool["status"]
        if isinstance(nested, dict):
            nested = nested.get("state")
        if nested not in ("ok", "success", "completed"):
            return "error"
    return "ok"
