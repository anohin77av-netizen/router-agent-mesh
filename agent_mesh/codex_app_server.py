"""Read one known Codex turn from an existing local App Server."""

from __future__ import annotations

from agent_mesh import __version__
import json
import time
from typing import Any
from urllib.parse import urlsplit


class CodexReadbackError(Exception):
    """The App Server did not provide matching observation evidence."""


_TERMINAL = frozenset({"completed", "interrupted", "failed"})


def _rpc(socket: Any, request_id: int, method: str, params: dict[str, Any], deadline: float) -> dict:
    socket.send(json.dumps({"id": request_id, "method": method, "params": params}))
    while (remaining := deadline - time.monotonic()) > 0:
        response = json.loads(socket.recv(timeout=remaining))
        if (
            not isinstance(response, dict)
            or "method" in response
            or type(response.get("id")) is not int
            or response["id"] != request_id
        ):
            continue
        result = response.get("result")
        if "error" in response or not isinstance(result, dict):
            raise CodexReadbackError(f"App Server rejected or malformed {method}")
        return result
    raise TimeoutError(f"App Server readback expired at {method}")


def read_codex_turn(
    endpoint: str, thread_id: str, turn_id: str, *, bearer_token: str | None = None,
) -> dict[str, Any]:
    """Read provider state. A terminal turn is not process cleanup evidence."""
    report = {
        "thread_id": thread_id, "turn_id": turn_id,
        "turn_status": None, "terminal": False, "cleanup_state": "unknown",
    }
    try:
        url = urlsplit(endpoint)
        if (
            any(ord(char) <= 32 or ord(char) == 127 for char in endpoint)
            or url.scheme not in {"ws", "wss"}
            or url.hostname not in {"127.0.0.1", "::1"}
            or not url.port
            or url.username is not None
            or url.password is not None
            or url.query
            or url.fragment
            or url.path not in {"", "/"}
        ):
            raise CodexReadbackError("Use an explicit numeric loopback WebSocket endpoint without credentials")
        if not thread_id.strip() or not turn_id.strip():
            raise CodexReadbackError("Both thread and turn IDs are required")
        if bearer_token is not None and not (
            bearer_token and all(33 <= ord(char) <= 126 for char in bearer_token)
        ):
            raise CodexReadbackError("App Server bearer credential is missing or malformed")

        from websockets.sync.client import connect

        headers = {"Authorization": f"Bearer {bearer_token}"} if bearer_token else None
        with connect(
            endpoint, additional_headers=headers, proxy=None,
            open_timeout=5, close_timeout=2, max_size=4 * 1024 * 1024,
        ) as socket:
            deadline = time.monotonic() + 10
            _rpc(socket, 1, "initialize", {"clientInfo": {"name": "agent-mesh", "version": __version__}}, deadline)
            socket.send(json.dumps({"method": "initialized"}))
            result = _rpc(socket, 2, "thread/read", {"threadId": thread_id, "includeTurns": True}, deadline)
        thread = result.get("thread")
        if not isinstance(thread, dict) or thread.get("id") != thread_id:
            raise CodexReadbackError("App Server returned a different thread")
        turns = thread.get("turns")
        if not isinstance(turns, list):
            raise CodexReadbackError("App Server did not return a turn snapshot")
        matching = [turn for turn in turns if isinstance(turn, dict) and turn.get("id") == turn_id]
        if len(matching) != 1:
            raise CodexReadbackError("Exactly one matching turn was not found in the thread snapshot")
        status = matching[0].get("status")
        if not isinstance(status, str) or (status not in _TERMINAL and status != "inProgress"):
            raise CodexReadbackError("App Server returned an unknown turn status")
        return {**report, "observation": "observed", "turn_status": status, "terminal": status in _TERMINAL}
    except CodexReadbackError as exc:
        return {**report, "observation": "unknown", "reason": str(exc)}
    except Exception as exc:
        # Transport/protocol errors can include remote frames or connection details.
        return {**report, "observation": "unknown", "reason": type(exc).__name__}
