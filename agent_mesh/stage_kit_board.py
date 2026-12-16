"""Persistent stage assignments and opt-in tool access policy."""

from __future__ import annotations

import json
import math
import os
import sqlite3
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from contextlib import closing
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


class StageKitTransitionError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True, slots=True)
class StageAssignment:
    agent_id: str
    task_id: str
    session_id: str
    authority_epoch: int
    kit: str
    rev: int
    assigned_by: str
    created_at: float
    updated_at: float
    expires_at: float
    previous_result: str
    artifact_ref: str | None


class StageKitBoard:
    def __init__(self, db_path: Path, default_ttl_s: float = 3600.0):
        self.db_path = Path(db_path)
        self.default_ttl_s = default_ttl_s
        self._lock = threading.RLock()
        self._init_storage()

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.db_path, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=10000")
        return db

    def _init_storage(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock, closing(self._connect()) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS stage_assignments (
                    agent_id TEXT PRIMARY KEY, task_id TEXT NOT NULL, session_id TEXT NOT NULL,
                    authority_epoch INTEGER NOT NULL, kit TEXT NOT NULL, rev INTEGER NOT NULL,
                    assigned_by TEXT NOT NULL, created_at REAL NOT NULL, updated_at REAL NOT NULL,
                    expires_at REAL NOT NULL, previous_result TEXT NOT NULL, artifact_ref TEXT
                );
                CREATE TABLE IF NOT EXISTS stage_events (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id TEXT NOT NULL,
                    task_id TEXT NOT NULL, session_id TEXT NOT NULL, authority_epoch INTEGER NOT NULL,
                    kit TEXT NOT NULL, rev INTEGER NOT NULL, actor TEXT NOT NULL,
                    previous_result TEXT NOT NULL, artifact_ref TEXT, created_at REAL NOT NULL
                );
            """)

    def assign(
        self, agent_id: str, task_id: str, kit: str, *,
        valid_kits: Iterable[str] | Mapping[str, Iterable[str]],
        session_id: str = "", authority_epoch: int = 1, ttl_s: float | None = None,
        expected_rev: int | None = None, previous_result: str = "",
        artifact_ref: str | None = None, verify_artifact_exists: bool = False,
        actor: str = "", in_flight_check: Callable[[str, str | None], bool] | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        def invalid(message: str) -> StageKitTransitionError:
            return StageKitTransitionError("INVALID_ASSIGNMENT", message)

        if not isinstance(agent_id, str) or not agent_id.strip() or len(agent_id) > 256 or "\0" in agent_id:
            raise invalid("Invalid agent_id")
        agent_id = agent_id.strip()
        if not isinstance(kit, str) or not kit.strip() or kit not in valid_kits:
            raise invalid("Unknown kit")
        if not isinstance(task_id, str) or (not task_id.strip() and (kit != "off" or task_id)):
            raise invalid("Invalid task_id")
        if not isinstance(session_id, str) or not isinstance(actor, str):
            raise invalid("Invalid session or actor")
        if type(authority_epoch) is not int or not 1 <= authority_epoch < 2**63:
            raise invalid("Invalid authority_epoch")
        if expected_rev is not None and (type(expected_rev) is not int or expected_rev < 0):
            raise invalid("Invalid expected_rev")
        ttl = self.default_ttl_s if ttl_s is None else ttl_s
        if type(ttl) not in (int, float) or not 0 < ttl < math.inf:
            raise invalid("Expected a finite positive TTL")
        if not isinstance(previous_result, str) or len(previous_result) > 4096:
            raise invalid("Invalid previous_result")
        if artifact_ref is not None:
            if (not isinstance(artifact_ref, str) or not artifact_ref.strip()
                    or "\0" in artifact_ref or ".." in Path(artifact_ref).parts):
                raise invalid("Invalid artifact_ref")
            if verify_artifact_exists and not Path(artifact_ref).exists():
                raise StageKitTransitionError("ARTIFACT_NOT_FOUND", "Missing artifact")
        if callable(in_flight_check) and in_flight_check(agent_id, session_id or None):
            raise StageKitTransitionError("ACTIVE_CALLS_IN_FLIGHT", "Agent has active calls")

        with self._lock, closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            stamp = time.time() if now is None else now
            if type(stamp) not in (int, float) or not math.isfinite(stamp + ttl):
                raise invalid("Invalid expiry")
            row = db.execute("SELECT * FROM stage_assignments WHERE agent_id=?", (agent_id,)).fetchone()
            rev = row["rev"] if row else 0
            if expected_rev is not None and rev != expected_rev:
                raise StageKitTransitionError("REVISION_CONFLICT", f"Expected rev {expected_rev}, found {rev}")
            if not task_id:
                if not row or row["expires_at"] <= stamp or row["kit"] == "off":
                    raise invalid("No active task to disable")
                task_id = row["task_id"]
            if (row and row["expires_at"] > stamp and row["kit"] != "off"
                    and kit != "off" and row["task_id"] != task_id):
                raise StageKitTransitionError("TASK_SWITCH_REQUIRES_OFF", "Disable the active kit first")
            assignment = StageAssignment(
                agent_id, task_id, session_id, authority_epoch, kit, rev + 1, actor,
                row["created_at"] if row else stamp, stamp, stamp + ttl, previous_result, artifact_ref,
            )
            values = asdict(assignment)
            db.execute("""
                INSERT INTO stage_assignments VALUES (
                    :agent_id,:task_id,:session_id,:authority_epoch,:kit,:rev,:assigned_by,
                    :created_at,:updated_at,:expires_at,:previous_result,:artifact_ref
                ) ON CONFLICT(agent_id) DO UPDATE SET
                    task_id=:task_id, session_id=:session_id, authority_epoch=:authority_epoch,
                    kit=:kit, rev=:rev, assigned_by=:assigned_by, updated_at=:updated_at,
                    expires_at=:expires_at, previous_result=:previous_result, artifact_ref=:artifact_ref
            """, values)
            event_id = db.execute("""
                INSERT INTO stage_events (
                    agent_id,task_id,session_id,authority_epoch,kit,rev,actor,
                    previous_result,artifact_ref,created_at
                ) VALUES (
                    :agent_id,:task_id,:session_id,:authority_epoch,:kit,:rev,:assigned_by,
                    :previous_result,:artifact_ref,:updated_at
                )
            """, values).lastrowid
        return {"assignment": values, "event_id": event_id, "tools_list_refresh_required": True}

    def current(
        self, agent_id: str, *, task_id: str | None = None, session_id: str | None = None,
        require_bound: bool = False, now: float | None = None,
    ) -> StageAssignment | None:
        if not isinstance(agent_id, str) or not agent_id.strip():
            return None
        with self._lock, closing(self._connect()) as db:
            row = db.execute("SELECT * FROM stage_assignments WHERE agent_id=?", (agent_id.strip(),)).fetchone()
        if not row or not row["expires_at"] > (time.time() if now is None else now):
            return None
        if require_bound:
            if row["task_id"] and row["task_id"] != (task_id or ""):
                return None
            if row["session_id"] and row["session_id"] != (session_id or ""):
                return None
        else:
            if task_id is not None and row["task_id"] != task_id:
                return None
            if session_id is not None and row["session_id"] and row["session_id"] != session_id:
                return None
        return StageAssignment(**row)

    def history(
        self, *, task_id: str | None = None, agent_id: str | None = None,
        since_event_id: int = 0, limit: int = 50,
    ) -> dict[str, Any]:
        query = "SELECT * FROM stage_events WHERE event_id > ?"
        params: list[Any] = [since_event_id]
        if task_id is not None:
            query += " AND task_id = ?"
            params.append(task_id)
        if agent_id is not None:
            query += " AND agent_id = ?"
            params.append(agent_id)
        query += " ORDER BY event_id ASC LIMIT ?"
        params.append(max(1, min(200, limit)))
        with self._lock, closing(self._connect()) as db:
            events = [dict(row) for row in db.execute(query, params)]
        return {"events": events, "next_cursor": events[-1]["event_id"] if events else since_event_id}


class StageKitPolicy:
    def __init__(
        self, board: StageKitBoard, kits: Mapping[str, Iterable[str]], *,
        governed_modules: Iterable[str] = (), governed_prefixes: Iterable[str] = (),
        exempt_agents: Iterable[str] = (),
    ):
        self.board = board
        self.kits = {name: frozenset(names) for name, names in kits.items()}
        self.kits["off"] = frozenset()
        self.governed_modules = frozenset(str(m).strip() for m in governed_modules if str(m).strip())
        self.governed_prefixes = tuple(str(p) for p in governed_prefixes if str(p))
        self.exempt_agents = frozenset(str(a).strip() for a in exempt_agents if str(a).strip())

    def is_governed(
        self, tool_name: str, *, module: str | None = None, canonical_id: str | None = None,
    ) -> bool:
        return (module in self.governed_modules or tool_name.startswith(self.governed_prefixes)
                or (canonical_id or "").startswith(self.governed_prefixes))

    def is_allowed(
        self, agent_id: str | None, tool_name: str, *, module: str | None = None,
        canonical_id: str | None = None, task_id: str | None = None,
        session_id: str | None = None, now: float | None = None,
    ) -> bool:
        if not self.is_governed(tool_name, module=module, canonical_id=canonical_id):
            return True
        aid = (agent_id or "").strip()
        if aid in self.exempt_agents:
            return True
        if not aid:
            return False
        assignment = self.board.current(
            aid, task_id=task_id, session_id=session_id, require_bound=True, now=now,
        )
        if assignment is None or assignment.kit == "off":
            return False
        allowed = self.kits.get(assignment.kit, frozenset())
        return tool_name in allowed or (canonical_id is not None and canonical_id in allowed)

    def assign(self, agent_id: str, task_id: str, kit: str, **kwargs: Any) -> dict[str, Any]:
        return self.board.assign(agent_id, task_id, kit, valid_kits=self.kits, **kwargs)


class StageBudgetAdvisor:
    @staticmethod
    def advise(
        *, used_tokens: int, budget_tokens: int, turns: int = 0, max_turns: int = 0,
        compact_ratio: float = 0.65, subagent_ratio: float = 0.85,
    ) -> dict[str, Any]:
        if budget_tokens <= 0 or used_tokens < 0 or not 0 < compact_ratio < subagent_ratio <= 1:
            raise ValueError("Invalid budget or thresholds")
        tokens = used_tokens / budget_tokens
        utilization = max(tokens, turns / max_turns) if max_turns > 0 else tokens
        if utilization >= subagent_ratio:
            action, reason = "subagent", "Handoff threshold reached"
        elif utilization >= compact_ratio:
            action, reason = "compact", "Compaction threshold reached"
        else:
            action, reason = "continue", "Below compaction threshold"
        return {
            "action": action, "utilization": round(utilization, 4),
            "token_utilization": round(tokens, 4), "reason": reason,
            "handoff_fields": ["previous_result", "artifact_ref"],
        }


def load_stage_kit_policy_from_env() -> StageKitPolicy | None:
    if os.getenv("MESH_STAGE_KITS_ENABLED", "").strip().lower() not in {"1", "true", "yes"}:
        return None
    board_raw = os.getenv("MESH_STAGE_KITS_BOARD", "").strip()
    if not board_raw:
        raise ValueError("MESH_STAGE_KITS_BOARD is required when MESH_STAGE_KITS_ENABLED is enabled")
    kits_raw = os.getenv("MESH_STAGE_KITS_PATH", "").strip()
    if not kits_raw:
        raise ValueError("MESH_STAGE_KITS_PATH is required when MESH_STAGE_KITS_ENABLED is enabled")
    kits = json.loads(Path(kits_raw).read_text(encoding="utf-8"))
    if not isinstance(kits, dict) or not all(
        isinstance(names, list) and all(isinstance(name, str) for name in names)
        for names in kits.values()
    ):
        raise ValueError("Stage kits must map names to lists of strings")
    if kits.get("off", []) != []:
        raise ValueError("The off kit must be empty")
    kits["off"] = []

    def entries(key: str) -> list[str]:
        return [item.strip() for item in os.getenv(key, "").split(",") if item.strip()]

    return StageKitPolicy(
        StageKitBoard(Path(board_raw)), kits,
        governed_modules=entries("MESH_STAGE_KITS_MODULES"),
        governed_prefixes=entries("MESH_STAGE_KITS_PREFIXES"),
        exempt_agents=entries("MESH_STAGE_KITS_EXEMPT_AGENTS"),
    )
