"""Persistent stage assignments and opt-in tool access policy."""

from __future__ import annotations

import hashlib
import json
from types import MappingProxyType
import math
import os
import sqlite3
import threading
import time
import uuid
from collections.abc import Callable, Iterable, Mapping
from contextlib import closing
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


def stage_kits_enabled() -> bool:
    raw = os.getenv("MESH_STAGE_KITS_ENABLED", "0").strip().lower()
    if raw in {"", "0", "false", "no", "off"}:
        return False
    if raw in {"1", "true", "yes"}:
        return True
    raise ValueError("Invalid MESH_STAGE_KITS_ENABLED")


def kit_digest(tools: Iterable[str]) -> str:
    if isinstance(tools, (str, bytes)):
        raise ValueError("Expected a sequence of tools")
    names = sorted(set(tools))
    if any(not isinstance(name, str) or not name.strip() for name in names):
        raise ValueError("Invalid tool name")
    return hashlib.sha256(json.dumps(names).encode()).hexdigest()


class BoardLease:
    """Hold the sidecar lock for the lifetime of the HTTP gateway."""

    def __init__(self, path: Path):
        lock_path = Path(str(path.resolve()) + ".lock")
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        self.file = lock_path.open("a+b")
        try:
            os.set_inheritable(self.file.fileno(), False)
        except (OSError, AttributeError):
            pass
        try:
            if os.name == "nt":
                import msvcrt
                self.file.seek(0, os.SEEK_END)
                if not self.file.tell():
                    self.file.write(b"0")
                    self.file.flush()
                self.file.seek(0)
                msvcrt.locking(self.file.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BaseException:
            self.file.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def close(self) -> None:
        if not self.file.closed:
            if os.name == "nt":
                import msvcrt
                try:
                    self.file.seek(0)
                    msvcrt.locking(self.file.fileno(), msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
            self.file.close()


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
    def __init__(self, db_path: Path, default_ttl_s: float = 3600.0, *, artifact_root: Path | None = None):
        self.artifact_root = (artifact_root or db_path.parent / "artifacts").resolve()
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
            from .mesh_schema import ensure_schema
            ensure_schema(db, "stage_kit_digests", """
                CREATE TABLE IF NOT EXISTS stage_assignments (
                    agent_id TEXT PRIMARY KEY, task_id TEXT NOT NULL, session_id TEXT NOT NULL,
                    authority_epoch INTEGER NOT NULL, kit TEXT NOT NULL, rev INTEGER NOT NULL,
                    assigned_by TEXT NOT NULL, created_at REAL NOT NULL, updated_at REAL NOT NULL,
                    expires_at REAL NOT NULL, previous_result TEXT NOT NULL, artifact_ref TEXT
                );
                CREATE TABLE IF NOT EXISTS stage_kit_digests (
                    agent_id TEXT NOT NULL, rev INTEGER NOT NULL, digest TEXT NOT NULL,
                    PRIMARY KEY (agent_id, rev)
                );
                CREATE TABLE IF NOT EXISTS stage_grants (
                    grant_id TEXT PRIMARY KEY, agent_id TEXT, task_id TEXT, session_id TEXT,
                    rev INTEGER, capability TEXT, reason TEXT, actor TEXT, created_at REAL,
                    expires_at REAL, revoked_at REAL
                );
                CREATE INDEX IF NOT EXISTS idx_stage_grants_lookup
                    ON stage_grants(agent_id,task_id,session_id,rev,expires_at);
                CREATE TABLE IF NOT EXISTS stage_events (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id TEXT NOT NULL,
                    task_id TEXT NOT NULL, session_id TEXT NOT NULL, authority_epoch INTEGER NOT NULL,
                    kit TEXT NOT NULL, rev INTEGER NOT NULL, actor TEXT NOT NULL,
                    previous_result TEXT NOT NULL, artifact_ref TEXT, created_at REAL NOT NULL
                );
            """)

    def revision(self, agent_id):
        with closing(self._connect()) as db:
            row = db.execute("SELECT rev FROM stage_assignments WHERE agent_id=?", (agent_id,)).fetchone()
            return row[0] if row else 0

    def active_grants(self, agent_id, task_id, session_id, rev, now=None):
        stamp = time.time() if now is None else now
        with closing(self._connect()) as db:
            return frozenset(r[0] for r in db.execute("""
                SELECT capability FROM stage_grants g JOIN stage_assignments a
                USING(agent_id,task_id,session_id,rev)
                WHERE agent_id=? AND task_id=? AND session_id=? AND rev=? AND a.kit!='off'
                AND g.revoked_at IS NULL AND g.created_at<=? AND g.expires_at>? AND a.expires_at>?""",
                (agent_id, task_id, session_id, rev, stamp, stamp, stamp)))

    def grant(self, row, capability, reason, ttl, actor):
        with self._lock, closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            stamp = time.time()
            if not db.execute("""SELECT 1 FROM stage_assignments WHERE agent_id=? AND task_id=?
                    AND session_id=? AND rev=? AND kit=? AND authority_epoch=? AND expires_at>?""",
                    (row.agent_id, row.task_id, row.session_id, row.rev, row.kit, row.authority_epoch, stamp)).fetchone():
                raise StageKitTransitionError("REVISION_CONFLICT", "Stage changed")
            end = min(row.expires_at, stamp + ttl)
            gid = uuid.uuid4().hex
            db.execute("INSERT INTO stage_grants VALUES(?,?,?,?,?,?,?,?,?,?,NULL)",
                       (gid, row.agent_id, row.task_id, row.session_id, row.rev, capability, reason, actor, stamp, end))
            db.execute("""INSERT INTO stage_events(agent_id,task_id,session_id,authority_epoch,kit,rev,actor,
                previous_result,created_at) VALUES(?,?,?,?,?,?,?,?,?)""",
                (row.agent_id, row.task_id, row.session_id, row.authority_epoch, row.kit, row.rev, actor,
                 "grant " + gid + " " + capability, stamp))
        return dict(grant_id=gid, rev=row.rev, expires_at=end, tools_list_refresh_required=True)

    def assigned_digest(self, agent_id: str, rev: int) -> str | None:
        """Diagnostic API. Decisions use a single joined read in current()."""
        with closing(self._connect()) as db:
            row = db.execute("SELECT digest FROM stage_kit_digests WHERE agent_id=? AND rev=?",
                             (agent_id, rev)).fetchone()
        return row[0] if row else None

    def assign(
        self, agent_id: str, task_id: str, kit: str, *,
        valid_kits: Mapping[str, Iterable[str]],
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
        if not isinstance(valid_kits, Mapping):
            raise invalid("valid_kits must map names to tool collections")
        if not isinstance(kit, str) or not kit.strip() or kit not in valid_kits:
            raise invalid("Unknown kit")
        if not isinstance(task_id, str) or (not task_id.strip() and (kit != "off" or task_id)):
            raise invalid("Invalid task_id")
        if not isinstance(session_id, str) or not isinstance(actor, str):
            raise invalid("Invalid session or actor")
        for field in (agent_id, task_id, session_id):
            if len(field) > 256 or any(ord(c) < 32 or ord(c) == 127 for c in field):
                raise invalid("Invalid assignment identifier")
        if task_id != task_id.strip() or session_id != session_id.strip():
            raise invalid("Untrimmed task or session")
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
                    or "\0" in artifact_ref or ".." in artifact_ref.replace("\\", "/").split("/")
                    or artifact_ref.startswith(("\\\\", "//"))
                    or (len(artifact_ref) >= 2 and artifact_ref[1] == ":" and not Path(artifact_ref).is_absolute())):
                raise invalid("Invalid artifact_ref")
            try:
                candidate = (self.artifact_root / artifact_ref).resolve()
            except (OSError, RuntimeError, ValueError) as exc:
                raise invalid("Invalid artifact_ref") from exc
            if not candidate.is_relative_to(self.artifact_root):
                raise invalid("Invalid artifact_ref")
            if verify_artifact_exists:
                try:
                    path = (self.artifact_root / artifact_ref).resolve(strict=True)
                    if not path.is_relative_to(self.artifact_root) or not path.is_file() or path.stat().st_size <= 0:
                        raise ValueError
                except (OSError, ValueError, RuntimeError) as exc:
                    raise StageKitTransitionError("ARTIFACT_NOT_FOUND", "Expected a nonempty file under artifact root") from exc
        elif verify_artifact_exists:
            raise invalid("Missing artifact reference")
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
            if kit == "off" and row and row["kit"] != "off" and row["expires_at"] > stamp:
                if task_id != row["task_id"] or session_id != row["session_id"]:
                    raise StageKitTransitionError("OFF_BINDING_MISMATCH", "Active task or session differs")
            if (row and row["expires_at"] > stamp and row["kit"] != "off"
                    and row["task_id"] != task_id):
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
            db.execute("INSERT INTO stage_kit_digests(agent_id,rev,digest) VALUES(?,?,?)",
                       (agent_id, rev + 1, kit_digest(valid_kits[kit])))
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
        expected_digests: Mapping[str, str] | None = None,
        require_bound: bool = False, now: float | None = None,
    ) -> StageAssignment | None:
        if not isinstance(agent_id, str) or not agent_id.strip():
            return None
        with self._lock, closing(self._connect()) as db:
            row = db.execute("""
                SELECT a.*, d.digest AS bound_digest FROM stage_assignments a
                LEFT JOIN stage_kit_digests d ON d.agent_id=a.agent_id AND d.rev=a.rev
                WHERE a.agent_id=?
            """, (agent_id.strip(),)).fetchone()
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
        data = dict(row)
        digest = data.pop("bound_digest")
        if expected_digests is not None and (not digest or expected_digests.get(row["kit"]) != digest):
            return None
        return StageAssignment(**data)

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
        max_grantable: Mapping[str, Iterable[str]] | None = None, max_grant_ttl_s: float = 300.0,
    ):
        self.board = board
        self.kits = {name: frozenset(names) for name, names in kits.items()}
        self.kits["off"] = frozenset()
        self.kits = MappingProxyType(self.kits)
        if type(max_grant_ttl_s) not in (int, float) or not 0 < max_grant_ttl_s <= 300:
            raise ValueError("Invalid grant ceiling")
        self.max_grant_ttl_s = max_grant_ttl_s
        grants = {}
        for kit, names in (max_grantable or {}).items():
            if kit not in self.kits or kit == "off" or not isinstance(names, (list, tuple, set, frozenset)):
                raise ValueError("Invalid grant policy")
            if any(not isinstance(n, str) or not n.strip() or "*" in n or len(n)>256 for n in names):
                raise ValueError("Explicit tool names required")
            grants[kit] = frozenset(names)
        self.max_grantable = MappingProxyType(grants)
        self._kit_digests = {name: kit_digest(tools) for name, tools in self.kits.items()}
        self.current_epoch: Callable[[], int] = lambda: 1
        self.governed_modules = frozenset(str(m).strip() for m in governed_modules if str(m).strip())
        self.governed_prefixes = tuple(str(p) for p in governed_prefixes if str(p))
        self._profile_bindings: dict[str, str] = {}
        self._profile_lock = threading.Lock()
        self.exempt_agents = frozenset(str(a).strip() for a in (exempt_agents or ()) if str(a).strip())

    def request_capability(self, agent_id, task_id, session_id, capability, reason, ttl_s=120.0, actor="agent"):
        from .redaction import redact_secrets
        row = self.board.current(agent_id, task_id=task_id, session_id=session_id,
                                 require_bound=True, expected_digests=self._kit_digests)
        if not row or not row.session_id or row.kit == "off" or row.authority_epoch != self.current_epoch():
            raise StageKitTransitionError("STAGE_NOT_ACTIVE", "Bound assignment required")
        if not isinstance(capability, str) or capability not in self.max_grantable.get(row.kit, ()):
            raise StageKitTransitionError("CAPABILITY_NOT_GRANTABLE", "Capability outside stage policy")
        if (type(ttl_s) not in (float, int) or not 0 < ttl_s < math.inf or
                not isinstance(reason, str) or not reason.strip() or len(reason) > 256):
            raise StageKitTransitionError("INVALID_GRANT", "Expected short reason and positive TTL")
        return self.board.grant(row, capability, redact_secrets(reason), min(ttl_s, self.max_grant_ttl_s), actor)

    def is_governed(
        self, tool_name: str, *, module: str | None = None, canonical_id: str | None = None,
    ) -> bool:
        return (module in self.governed_modules or tool_name.startswith(self.governed_prefixes)
                or (canonical_id or "").startswith(self.governed_prefixes))

    def bind_worker_profile(self, owner: str, profile: str) -> None:
        """Called only by the gateway after binding a credential. Empty means mixed profiles."""
        with self._profile_lock:
            if self._profile_bindings.setdefault(owner, profile) != profile:
                raise ValueError("ACP owner already bound to another profile")

    def is_exempt(
        self, agent_id: str | None, *, role: str | None = None, hop_depth: int = 0,
    ) -> bool:
        exempt = self.exempt_agents or ()
        aid = (agent_id or "").strip()
        reserved = {"operator", "orchestrator"}
        with self._profile_lock:
            profile = self._profile_bindings.get(aid)
        if profile is not None:
            return bool(profile and profile.removesuffix("_acp") not in reserved
                        and (profile in exempt or profile.removesuffix("_acp") in exempt))
        if aid and role != "worker" and aid.removesuffix("_acp") not in reserved:
            if aid in exempt or aid.removesuffix("_acp") in exempt:
                return True
        r = (role or "").strip()
        return r in {"operator", "orchestrator"} and int(hop_depth or 0) == 0 and r in exempt

    def is_allowed(
        self, agent_id: str | None, tool_name: str, *, module: str | None = None,
        canonical_id: str | None = None, task_id: str | None = None,
        session_id: str | None = None, now: float | None = None,
        role: str | None = None, hop_depth: int = 0,
    ) -> bool:
        return self.for_request(agent_id, task_id, session_id, now, role=role, hop_depth=hop_depth)(
            tool_name, module=module, canonical_id=canonical_id,
        )

    def matches_digest(self, assignment: StageAssignment) -> bool:
        expected = self._kit_digests.get(assignment.kit)
        return expected is not None and self.board.assigned_digest(assignment.agent_id, assignment.rev) == expected

    def for_request(self, agent_id, task_id, session_id, now=None, *, role=None, hop_depth=0):
        """One read per discovery request. Never retain a decision across requests."""
        aid = (agent_id or "").strip()
        exempt_hit = self.is_exempt(aid, role=role, hop_depth=hop_depth)
        allowed = None

        def check(tool_name, *, module=None, canonical_id=None):
            nonlocal allowed
            if not self.is_governed(tool_name, module=module, canonical_id=canonical_id):
                return True
            if exempt_hit:
                return True
            if not aid:
                return False
            if allowed is None:
                allowed = frozenset()
                row = self.board.current(aid, task_id=task_id, session_id=session_id,
                                         require_bound=True, now=now, expected_digests=self._kit_digests)
                if row and row.kit != "off" and row.authority_epoch == self.current_epoch():
                    allowed = self.kits[row.kit]
                    ceiling = self.max_grantable.get(row.kit)
                    if ceiling and row.session_id:
                        allowed |= ceiling & self.board.active_grants(aid, task_id, session_id, row.rev, now)
            return tool_name in allowed or canonical_id in allowed

        return check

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


def load_kit_definitions(path: Path) -> dict[str, list[str]]:
    """Read plain named lists or explicit compositions. Never execute package code."""
    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"Duplicate key: {key}")
            obj[key] = value
        return obj

    definitions: dict[str, Any] = {}
    for file in sorted(path.glob("*.json")) if path.is_dir() else [path]:
        if not file.is_file():
            raise ValueError(f"Expected a regular kit file: {file}")
        data = json.loads(file.read_text(encoding="utf-8-sig"), object_pairs_hook=unique)
        if not isinstance(data, dict):
            raise ValueError(f"Expected kit object in {file}")
        for name, spec in data.items():
            if not name or name.strip() != name or name in definitions:
                raise ValueError(f"Invalid or duplicate kit: {name}")
            definitions[name] = spec
    if definitions.get("off", []) != [] or not definitions.keys() - {"off"}:
        raise ValueError("Expected at least one kit and an empty or omitted off kit")

    resolved: dict[str, list[str]] = {"off": []}

    def resolve(name: str, stack: tuple[str, ...]) -> list[str]:
        if name in resolved:
            return resolved[name]
        if name in stack or name not in definitions or len(stack) >= 32:
            raise ValueError(f"Cyclic, deep or missing kit: {name}")
        spec = definitions[name]
        composed = isinstance(spec, dict) and set(spec) == {"include"}
        items = spec["include"] if composed else spec
        if not isinstance(items, list) or not items or not all(
            isinstance(item, str) and item and item.strip() == item and item != "off" for item in items
        ):
            raise ValueError(f"Invalid kit contents: {name}")
        if composed:
            items = [tool for part in items for tool in resolve(part, (*stack, name))]
        resolved[name] = list(dict.fromkeys(items))
        return resolved[name]

    for name in definitions:
        resolve(name, ())
    return resolved


def load_stage_kit_policy_from_env() -> StageKitPolicy | None:
    if not stage_kits_enabled():
        return None
    board_raw = os.getenv("MESH_STAGE_KITS_BOARD", "").strip()
    if not board_raw:
        raise ValueError("MESH_STAGE_KITS_BOARD is required when MESH_STAGE_KITS_ENABLED is enabled")
    kits_raw = os.getenv("MESH_STAGE_KITS_PATH", "").strip()
    if not kits_raw:
        raise ValueError("MESH_STAGE_KITS_PATH is required when MESH_STAGE_KITS_ENABLED is enabled")
    kits = load_kit_definitions(Path(kits_raw))

    def entries(key: str) -> list[str]:
        return [item.strip() for item in os.getenv(key, "").split(",") if item.strip()]

    modules = entries("MESH_STAGE_KITS_MODULES")
    prefixes = entries("MESH_STAGE_KITS_PREFIXES")
    if not modules and not prefixes:
        raise ValueError("Set MESH_STAGE_KITS_MODULES or MESH_STAGE_KITS_PREFIXES")
    return StageKitPolicy(
        StageKitBoard(Path(board_raw), artifact_root=Path(os.environ["MESH_STAGE_ARTIFACT_ROOT"])
                      if os.getenv("MESH_STAGE_ARTIFACT_ROOT") else None), kits,
        governed_modules=modules,
        governed_prefixes=prefixes,
        exempt_agents=entries("MESH_STAGE_KITS_EXEMPT_AGENTS"),
        max_grantable=json.loads(os.getenv("MESH_STAGE_GRANTABLE", "{}")),
    )
