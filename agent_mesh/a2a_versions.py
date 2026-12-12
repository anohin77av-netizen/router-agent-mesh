"""Translate supported A2A wire versions into the existing Mesh task operations."""

from __future__ import annotations


_V1_METHODS = {"SendMessage": "message/send", "GetTask": "tasks/get", "CancelTask": "tasks/cancel"}
_V1_STATES = {
    "queued": "TASK_STATE_SUBMITTED", "running": "TASK_STATE_WORKING",
    "completed": "TASK_STATE_COMPLETED", "failed": "TASK_STATE_FAILED",
    "canceled": "TASK_STATE_CANCELED", "rejected": "TASK_STATE_REJECTED",
    "cancel_unconfirmed": "TASK_STATE_WORKING",
}


def _error(request, code, message):
    return {"jsonrpc": "2.0", "id": request.get("id"), "error": {"code": code, "message": message}}


def _v1_task(task):
    state = _V1_STATES.get(task.get("status", {}).get("state"), "TASK_STATE_UNSPECIFIED")
    if task.get("cleanup_state") == "unknown" and task.get("outcome") is None:
        state = "TASK_STATE_WORKING"
    artifacts = [
        {"artifactId": f"{task['id']}-{index}", "name": artifact.get("name", ""),
         "parts": [{k: v for k, v in part.items() if k != "kind"} for part in artifact["parts"]]}
        for index, artifact in enumerate(task.get("artifacts", []), start=1)
    ]
    return {
        "id": task["id"], "contextId": task.get("root_conversation_id") or task["id"],
        "status": {"state": state}, "artifacts": artifacts,
        "metadata": {key: task.get(key) for key in ("outcome", "cleanup_state", "stop_confirmed")},
    }


def dispatch_a2a(request, version, dispatch, **kwargs):
    """Dispatch v1.0 through the same authorization and durable task path as v0.3."""
    version = version.strip() or "0.3"
    if version not in {"0.3", "1.0"}:
        return _error(request, -32009, "VersionNotSupportedError")
    if version == "0.3":
        return dispatch(request, **kwargs)

    method = request.get("method")
    if not isinstance(method, str) or method not in _V1_METHODS:
        return _error(request, -32601, "Method not found")
    params = request.get("params")
    if not isinstance(params, dict):
        return _error(request, -32602, "Invalid params")
    if method == "SendMessage":
        message = params.get("message")
        if not isinstance(message, dict) or message.get("role") != "ROLE_USER":
            return _error(request, -32602, "A user message is required")
        message_id, parts = message.get("messageId"), message.get("parts")
        if not isinstance(message_id, str) or not message_id.strip() or len(message_id) > 256:
            return _error(request, -32602, "A valid messageId is required")
        if message.get("taskId") or message.get("contextId"):
            return _error(request, -32004, "Continuation is not supported by this interface")
        if not isinstance(parts, list) or len(parts) != 1 or not isinstance(parts[0], dict):
            return _error(request, -32602, "A single text or data part is required")
        part = parts[0]
        if isinstance(part.get("data"), dict):
            part = {"kind": "data", "data": part["data"]}
        elif isinstance(part.get("text"), str):
            part = {"kind": "text", "text": part["text"]}
        else:
            return _error(request, -32602, "A single text or data part is required")
        params = {"id": message_id, "message": {"parts": [part]}}
    elif not isinstance(params.get("id"), str) or not params["id"]:
        return _error(request, -32602, "A task id is required")

    if method == "CancelTask":
        kwargs["strict_cancel"] = True
    result = dispatch({**request, "method": _V1_METHODS[method], "params": params}, **kwargs)
    if "result" not in result:
        return result
    task = _v1_task(result["result"])
    if method == "CancelTask" and task["status"]["state"] in {"TASK_STATE_COMPLETED", "TASK_STATE_FAILED"}:
        return _error(request, -32002, "TaskNotCancelableError")
    return {**result, "result": {"task": task} if method == "SendMessage" else task}
