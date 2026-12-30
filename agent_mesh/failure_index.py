"""Small, process-local fallback for test manifests that spill to a broker artifact."""
import json
import secrets
import threading
import time
from collections import OrderedDict
from collections.abc import Mapping

from .redaction import redact_secrets

_LOCK = threading.Lock()
_INDEX = OrderedDict()
_BUDGET = 16 * 1024**2
_TTL = 1800
_PAGE_BYTES = 4096


def _size(value):
    return len(json.dumps(value, ensure_ascii=False).encode("utf-8"))


def remember(task_id, rows):
    ids = tuple(redact_secrets(row["test_id"]) for row in rows
                if isinstance(row, Mapping) and isinstance(row.get("test_id"), str))
    size = sum(64 + 4 * len(x) for x in ids)
    ref = {"total": len(rows), "fetch": "artifact"}
    if not task_id or not ids or size > _BUDGET or len(ids) != len(rows):
        return ref
    # Reserve the complete response envelope, including worst-case offsets.
    overhead = _size({"task_id": task_id, "total": len(ids), "offset": len(ids),
                      "test_ids": [], "next_offset": max(len(ids), 1000)})
    if any(overhead + _size(value) > _PAGE_BYTES for value in ids):
        return ref
    token = secrets.token_hex(16)
    with _LOCK:
        now = time.monotonic()
        remaining = _BUDGET - size - sum(item[1] for item in _INDEX.values())
        while _INDEX and (remaining < 0 or len(_INDEX) >= 128 or next(iter(_INDEX.values()))[0] <= now):
            remaining += _INDEX.popitem(last=False)[1][1]
        _INDEX[task_id, token] = (now + _TTL, size, ids)
    return {**ref, "fetch": "get_task", "index": token, "ttl_s": _TTL}


def _references(task):
    yield task.get("tool_result")
    for artifact in task.get("artifacts") or ():
        if not isinstance(artifact, Mapping) or artifact.get("name") != "mk4_bus_artifact":
            continue
        for part in artifact.get("parts") or ():
            if isinstance(part, Mapping) and part.get("kind") == "data":
                data = part.get("data")
                if isinstance(data, Mapping):
                    yield data.get("tool_result", data)


def page(task_id, task, offset):
    if type(offset) is not int or offset < 0:
        raise ValueError("Invalid failure_offset")
    for result in _references(task):
        ref = result.get("failure_index") if isinstance(result, Mapping) else None
        if not isinstance(ref, Mapping) or not isinstance(ref.get("index"), str):
            continue
        with _LOCK:
            item = _INDEX.get((task_id, ref["index"]))
        if item and item[0] > time.monotonic():
            ids = item[2]
            if offset >= len(ids):
                raise ValueError("Invalid failure_offset")
            end = offset
            used = _size({"task_id": task_id, "total": len(ids), "offset": offset,
                          "test_ids": [], "next_offset": max(len(ids), 1000)})
            for value in ids[offset:offset + 64]:
                used += _size(value) + (2 if end != offset else 0)
                if used > _PAGE_BYTES:
                    break
                end += 1
            return {"task_id": task_id, "total": len(ids), "offset": offset, "test_ids": list(ids[offset:end]),
                    "next_offset": end if end < len(ids) else None}
    raise ValueError("No visible live failure index. Use the original verified broker artifact")
