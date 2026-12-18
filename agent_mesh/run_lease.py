"""Adaptive stall limits for forum ACP runs.

Replaces fixed 35 s / 45 s watchdog limits with limits derived from the agent's own recent history.
It only chooses numbers for the existing watchdog and deadline. It never grants rights, cancels a
run itself, or launches a model.
"""

from __future__ import annotations

import math
import re
import sqlite3
import time
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS forum_run_activity(
 run TEXT PRIMARY KEY, project TEXT, agent TEXT, finished REAL, outcome TEXT, stall TEXT,
 first_token_s REAL, max_gap_s REAL, events INTEGER, duration_s REAL);
CREATE INDEX IF NOT EXISTS forum_run_activity_agent ON forum_run_activity(project,agent,finished);
"""
STALL = re.compile(r"STOP_STALL_TTFT|STOP_STALL_IDLE|STOP_LOOP")
_MODES = ("off", "shadow", "adaptive")
_FIELDS = {"mode", "hard_cap_s", "ttft_s", "idle_s", "margin", "min_samples", "window", "relax", "max_repeat_tool_calls",
           "keepalive_grace_s"}


def _pair(value: Any, name: str) -> tuple[float, float]:
    if (not isinstance(value, (list, tuple)) or len(value) != 2
            or any(type(v) not in (int, float) or not math.isfinite(v) or v <= 0 for v in value)
            or value[0] > value[1]):
        raise ValueError(f"invalid {name}")
    return float(value[0]), float(value[1])


def _p95(values: list[float]) -> float:
    ordered = sorted(values)
    return ordered[max(0, math.ceil(0.95 * len(ordered)) - 1)]


class Lease:
    def __init__(self, *, mode: str = "off", hard_cap_s: float = 600.0, ttft_s=(60.0, 300.0),
                 idle_s=(90.0, 600.0), margin: float = 3.0, min_samples: int = 5, window: int = 20,
                 relax: float = 2.0, max_repeat_tool_calls: int = 4, keepalive_grace_s: float | None = None):
        if mode not in _MODES:
            raise ValueError("invalid lease mode")
        if type(hard_cap_s) not in (int, float) or not math.isfinite(hard_cap_s) or not 30 <= hard_cap_s <= 3000:
            raise ValueError("invalid hard cap")
        self.mode, self.hard_cap_s = mode, float(hard_cap_s)
        self.ttft, self.idle = _pair(ttft_s, "ttft_s"), _pair(idle_s, "idle_s")
        if self.ttft[1] > self.hard_cap_s or self.idle[1] > self.hard_cap_s:
            raise ValueError("limits must not exceed the hard cap")
        if type(margin) not in (int, float) or not math.isfinite(margin) or not 1 <= margin <= 10:
            raise ValueError("invalid margin")
        if type(relax) not in (int, float) or not math.isfinite(relax) or not 1 <= relax <= 4:
            raise ValueError("invalid relax factor")
        if type(min_samples) is not int or not 3 <= min_samples <= 100:
            raise ValueError("invalid sample minimum")
        if type(window) is not int or not min_samples <= window <= 200:
            raise ValueError("invalid window")
        if type(max_repeat_tool_calls) is not int or not 4 <= max_repeat_tool_calls <= 6:
            raise ValueError("invalid repeat limit")
        if keepalive_grace_s is None:
            keepalive_grace_s = min(300.0, self.hard_cap_s)
        if (type(keepalive_grace_s) not in (int, float) or not math.isfinite(keepalive_grace_s)
                or not 0 <= keepalive_grace_s <= hard_cap_s):
            raise ValueError("invalid keepalive grace")
        self.keepalive_grace = float(keepalive_grace_s)
        self.margin, self.relax = float(margin), float(relax)
        self.min_samples, self.window = min_samples, window
        self.max_repeat = max_repeat_tool_calls

    @classmethod
    def from_config(cls, options: Any) -> "Lease":
        if not isinstance(options, dict) or set(options) - _FIELDS or options.get("keepalive_grace_s", 0) is None:
            raise ValueError("invalid lease configuration")
        return cls(**options)

    def limits(self, db: sqlite3.Connection, project: str, agent: str) -> dict[str, Any]:
        rows = db.execute(
            """SELECT outcome,stall,first_token_s,max_gap_s FROM forum_run_activity
            WHERE project=? AND agent=? AND finished>=? ORDER BY finished DESC LIMIT ?""",
            (project, agent, time.time() - 30 * 86400, self.window),
        ).fetchall()
        clean = [r for r in rows if r[0] == "delivered"]
        ttft_samples = [r[2] for r in clean if r[2] is not None]
        gap_samples = [r[3] for r in clean if r[3] is not None]
        ttft, idle, basis = self.ttft[0], self.idle[0], "floor"
        if len(ttft_samples) >= self.min_samples:
            ttft, basis = max(ttft, self.margin * _p95(ttft_samples)), "history"
        if len(gap_samples) >= self.min_samples:
            idle, basis = max(idle, self.margin * _p95(gap_samples)), "history"
        stalls = [r[1] for r in rows if r[1]]
        ttft *= self.relax ** stalls.count("STOP_STALL_TTFT")
        idle *= self.relax ** stalls.count("STOP_STALL_IDLE")
        repeat = min(6, self.max_repeat + stalls.count("STOP_LOOP"))
        return {
            "deadline_s": self.hard_cap_s,
            "watchdog": {
                "ttft_timeout_s": round(min(ttft, self.ttft[1]), 1),
                "idle_timeout_s": round(min(idle, self.idle[1]), 1),
                "max_repeat_tool_calls": repeat,
                "suppress_repeated_status": True,
                "keepalive_grace_s": self.keepalive_grace,
            },
            "basis": basis,
            "samples": len(clean),
        }

    def record(self, db: sqlite3.Connection, project: str, agent: str, run: str, outcome: str,
               error: str, activity: Any, duration_s: float) -> None:
        stall = STALL.search(error or "")
        act = activity if isinstance(activity, dict) else {}
        num = lambda k: act.get(k) if type(act.get(k)) in (int, float) and 0 <= act[k] <= 1e9 else None  # noqa: E731
        now = time.time()
        db.execute(
            "INSERT OR REPLACE INTO forum_run_activity VALUES(?,?,?,?,?,?,?,?,?,?)",
            (run, project, agent, now, outcome, stall.group(0) if stall else None,
             num("first_token_s"), num("max_gap_s"), int(num("events") or 0), round(duration_s, 3)),
        )
        db.execute("DELETE FROM forum_run_activity WHERE finished<?", (now - 30 * 86400,))

    def report(self, db: sqlite3.Connection, project: str, agents: list[str]) -> dict[str, Any]:
        if self.mode == "off":
            return {"mode": "off", "agents": {}}
        return {"mode": self.mode, "agents": {a: self.limits(db, project, a) for a in agents}}
