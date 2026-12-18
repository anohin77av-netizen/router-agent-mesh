"""In-memory view of how active a running ACP turn is. Observation only: it never cancels or extends anything."""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from typing import Any

_KEYS = ("first_token_s", "idle_s", "max_gap_s", "events")
_MAX_RUNS = 512
_lock = threading.Lock()
_runs: OrderedDict[str, dict[str, Any]] = OrderedDict()


def update(task_id: str, beat: dict[str, Any]) -> None:
    """Keep only numbers and the stall code; raw agent output never enters this table."""
    if not isinstance(task_id, str) or not task_id or not isinstance(beat, dict):
        return
    entry: dict[str, Any] = {"updated_at": round(time.time(), 3)}
    for key in _KEYS:
        value = beat.get(key)
        valid = isinstance(value, (int, float)) and not isinstance(value, bool)
        entry[key] = value if valid else None
    reason = beat.get("reason")
    entry["reason"] = reason if reason in {"STOP_STALL_TTFT", "STOP_STALL_IDLE", "STOP_LOOP"} else None
    with _lock:
        _runs[task_id] = entry
        _runs.move_to_end(task_id)
        while len(_runs) > _MAX_RUNS:
            _runs.popitem(last=False)


def get(task_id: str) -> dict[str, Any] | None:
    with _lock:
        entry = _runs.get(task_id)
        return dict(entry) if entry else None
