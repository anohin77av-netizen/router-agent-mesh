"""Transactional task ownership, execution outcome and cleanup evidence.

Execution outcome is immutable once observed. Cancellation intent and cleanup
knowledge are independent; failed observations never manufacture a stop.
"""

from __future__ import annotations

from contextlib import closing
import copy
import hashlib
import json
import math
from pathlib import Path
import sqlite3
import threading
import time
from typing import Any, Callable

SCHEMA_VERSION = 3


def _backup_and_migrate_db(state_path: Path) -> None:
    """Safely back up and upgrade schema if needed."""
    if not state_path.exists():
        return
    # isolation_level=None: no implicit commits; DDL + copy + schema version are ONE explicit
    # transaction. Any failure closes the connection uncommitted, so SQLite rolls everything back.
    with closing(sqlite3.connect(state_path, timeout=10, isolation_level=None)) as db:
        db.execute("PRAGMA busy_timeout=10000")
        has_schema_meta = db.execute(
            "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='schema_meta'"
        ).fetchone()[0] > 0
        current_version = 1
        if has_schema_meta:
            row = db.execute("SELECT version FROM schema_meta LIMIT 1").fetchone()
            if row:
                current_version = int(row[0])

        if current_version == SCHEMA_VERSION:
            return

        if current_version > SCHEMA_VERSION:
            raise RuntimeError(
                f"Incompatible SQLite schema version {current_version} > {SCHEMA_VERSION}"
            )

        # Create physical backup before migration
        backup_path = state_path.with_name(f"{state_path.name}.bak.{int(time.time())}")
        with closing(sqlite3.connect(backup_path)) as bck:
            db.backup(bck)

        manifest = {
            "source": str(state_path),
            "backup": str(backup_path),
            "from_version": current_version,
            "to_version": SCHEMA_VERSION,
            "timestamp": time.time(),
            "source_sha256": hashlib.sha256(state_path.read_bytes()).hexdigest(),
        }
        manifest_path = state_path.with_name("migration_manifest.json")
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

        # Perform migration (single explicit transaction)
        db.execute("BEGIN IMMEDIATE")
        try:
            _migrate_schema_v3(db)
            db.execute("COMMIT")
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise


def _migrate_schema_v3(db: sqlite3.Connection) -> None:
    if True:
        db.execute("CREATE TABLE IF NOT EXISTS attempts (nonce TEXT PRIMARY KEY, task_id TEXT NOT NULL, record TEXT NOT NULL, created_at REAL NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS sessions (session_id TEXT PRIMARY KEY, record TEXT NOT NULL, updated_at REAL NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS turns (turn_id TEXT PRIMARY KEY, session_id TEXT NOT NULL, task_id TEXT NOT NULL, record TEXT NOT NULL)")

        # Handle events table schema upgrade
        has_events = db.execute(
            "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='events'"
        ).fetchone()[0] > 0
        if has_events:
            cols = [r[1] for r in db.execute("PRAGMA table_info(events)").fetchall()]
            if "event_id" not in cols:
                db.execute("ALTER TABLE events RENAME TO events_v2_backup")
                db.execute("""
                    CREATE TABLE events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        schema_version INTEGER NOT NULL DEFAULT 1,
                        event_id TEXT NOT NULL UNIQUE,
                        seq INTEGER NOT NULL,
                        task_id TEXT,
                        session_id TEXT,
                        turn_id TEXT,
                        attempt_nonce TEXT,
                        kind TEXT NOT NULL,
                        producer TEXT NOT NULL,
                        provenance TEXT NOT NULL,
                        payload_json TEXT NOT NULL,
                        artifact_ref TEXT,
                        created_at REAL NOT NULL
                    )
                """)
                db.execute("""
                    INSERT INTO events (id, task_id, session_id, kind, payload_json, created_at, schema_version, event_id, seq, producer, provenance)
                    SELECT id, task_id, session_id, event_type, payload, created_at, 1, 'evt_migrated_' || id, id, 'legacy', 'agent_reported'
                    FROM events_v2_backup
                """)
                db.execute("DROP TABLE events_v2_backup")
        else:
            db.execute("""
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    schema_version INTEGER NOT NULL DEFAULT 1,
                    event_id TEXT NOT NULL UNIQUE,
                    seq INTEGER NOT NULL,
                    task_id TEXT,
                    session_id TEXT,
                    turn_id TEXT,
                    attempt_nonce TEXT,
                    kind TEXT NOT NULL,
                    producer TEXT NOT NULL,
                    provenance TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    artifact_ref TEXT,
                    created_at REAL NOT NULL
                )
            """)

        db.execute("CREATE INDEX IF NOT EXISTS idx_events_task ON events(task_id, id)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_events_session ON events(session_id, id)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_events_turn ON events(turn_id, id)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_events_seq ON events(seq, id)")

        db.execute("""
            CREATE TABLE IF NOT EXISTS permissions (
                permission_id TEXT PRIMARY KEY,
                owner_key TEXT NOT NULL,
                session_id TEXT NOT NULL,
                turn_id TEXT NOT NULL,
                task_id TEXT,
                request_id TEXT NOT NULL,
                operation TEXT NOT NULL,
                operation_digest TEXT NOT NULL,
                options_json TEXT NOT NULL,
                status TEXT NOT NULL,
                selected_option_id TEXT,
                expires_at REAL NOT NULL,
                created_at REAL NOT NULL,
                resolved_at REAL
            )
        """)
        db.execute("CREATE INDEX IF NOT EXISTS idx_permissions_task ON permissions(task_id)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_permissions_owner ON permissions(owner_key, status)")
        db.execute("CREATE TABLE IF NOT EXISTS schema_meta (version INTEGER NOT NULL)")
        db.execute("DELETE FROM schema_meta")
        db.execute("INSERT INTO schema_meta (version) VALUES (?)", (SCHEMA_VERSION,))
        # No commit here: the caller commits the whole migration atomically.


class TaskBook:
    def __init__(self, state_path: str | Path | None = None) -> None:
        self._lock = threading.RLock()
        self._tasks: dict[str, dict[str, Any]] = {}
        self._settled: dict[str, threading.Event] = {}
        self.state_path = Path(state_path).resolve() if state_path is not None else None
        if self.state_path:
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            _backup_and_migrate_db(self.state_path)
            with closing(self._connection()) as db:
                db.execute("CREATE TABLE IF NOT EXISTS schema_meta (version INTEGER NOT NULL)")
                if db.execute("SELECT count(*) FROM schema_meta").fetchone()[0] == 0:
                    db.execute("INSERT INTO schema_meta (version) VALUES (?)", (SCHEMA_VERSION,))
                db.execute("CREATE TABLE IF NOT EXISTS tasks (id TEXT PRIMARY KEY, record TEXT NOT NULL)")
                db.execute("CREATE TABLE IF NOT EXISTS attempts (nonce TEXT PRIMARY KEY, task_id TEXT NOT NULL, record TEXT NOT NULL, created_at REAL NOT NULL)")
                db.execute("CREATE TABLE IF NOT EXISTS sessions (session_id TEXT PRIMARY KEY, record TEXT NOT NULL, updated_at REAL NOT NULL)")
                db.execute("CREATE TABLE IF NOT EXISTS turns (turn_id TEXT PRIMARY KEY, session_id TEXT NOT NULL, task_id TEXT NOT NULL, record TEXT NOT NULL)")
                db.execute("""
                    CREATE TABLE IF NOT EXISTS events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        schema_version INTEGER NOT NULL DEFAULT 1,
                        event_id TEXT NOT NULL UNIQUE,
                        seq INTEGER NOT NULL,
                        task_id TEXT,
                        session_id TEXT,
                        turn_id TEXT,
                        attempt_nonce TEXT,
                        kind TEXT NOT NULL,
                        producer TEXT NOT NULL,
                        provenance TEXT NOT NULL,
                        payload_json TEXT NOT NULL,
                        artifact_ref TEXT,
                        created_at REAL NOT NULL
                    )
                """)
                db.execute("CREATE INDEX IF NOT EXISTS idx_events_task ON events(task_id, id)")
                db.execute("CREATE INDEX IF NOT EXISTS idx_events_session ON events(session_id, id)")
                db.execute("CREATE INDEX IF NOT EXISTS idx_events_turn ON events(turn_id, id)")
                db.execute("CREATE INDEX IF NOT EXISTS idx_events_seq ON events(seq, id)")
                db.execute("""
                    CREATE TABLE IF NOT EXISTS permissions (
                        permission_id TEXT PRIMARY KEY,
                        owner_key TEXT NOT NULL,
                        session_id TEXT NOT NULL,
                        turn_id TEXT NOT NULL,
                        task_id TEXT,
                        request_id TEXT NOT NULL,
                        operation TEXT NOT NULL,
                        operation_digest TEXT NOT NULL,
                        options_json TEXT NOT NULL,
                        status TEXT NOT NULL,
                        selected_option_id TEXT,
                        expires_at REAL NOT NULL,
                        created_at REAL NOT NULL,
                        resolved_at REAL
                    )
                """)
                db.execute("CREATE INDEX IF NOT EXISTS idx_permissions_task ON permissions(task_id)")
                db.execute("CREATE INDEX IF NOT EXISTS idx_permissions_owner ON permissions(owner_key, status)")
                db.commit()

    def _connection(self) -> sqlite3.Connection:
        assert self.state_path is not None
        db = sqlite3.connect(self.state_path, timeout=10)
        db.execute("PRAGMA busy_timeout=10000")
        return db

    def _apply(self, task_id: str, change: Callable, *, write: bool = True) -> Any:
        with self._lock:
            if self.state_path is None:
                task = self._tasks.get(task_id)
                task, result = change(task)
                if write and task is not None:
                    self._tasks[task_id] = task
                return copy.deepcopy(result)
            db = self._connection()
            try:
                db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                row = db.execute("SELECT record FROM tasks WHERE id=?", (task_id,)).fetchone()
                task = json.loads(row[0]) if row else None
                task, result = change(task)
                if write and task is not None:
                    db.execute(
                        "INSERT INTO tasks(id,record) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET record=excluded.record",
                        (task_id, json.dumps(task, ensure_ascii=False, allow_nan=False)),
                    )
                db.commit()
                return copy.deepcopy(result)
            except BaseException:
                db.rollback()
                raise
            finally:
                db.close()

    def register_queued(
        self,
        task_id: str,
        owner: str,
        *,
        root_conversation_id: str | None = None,
        tool_call_id: str | None = None,
        metadata: dict[str, Any] | None = None,
        request_sha256: str | None = None,
    ) -> tuple[str, dict[str, Any]]:
        self._validate_task_id(task_id)
        if root_conversation_id and len(root_conversation_id) > 256:
            raise ValueError("root_conversation_id must be at most 256 characters")
        if tool_call_id and len(tool_call_id) > 256:
            raise ValueError("tool_call_id must be at most 256 characters")

        def change(task):
            if task is not None:
                if task["owner_key"] != owner:
                    return task, ("conflict", task)
                if request_sha256 is not None and task.get("request_sha256") != request_sha256:
                    return task, ("request_conflict", task)
                return task, ("exists", task)
            task = self._new_queued_record(
                task_id,
                owner,
                root_conversation_id=root_conversation_id,
                tool_call_id=tool_call_id,
                metadata=metadata,
                request_sha256=request_sha256,
            )
            self._settled.setdefault(task_id, threading.Event())
            return task, ("created", task)

        return self._apply(task_id, change)

    @staticmethod
    def _validate_task_id(task_id: str) -> None:
        if not isinstance(task_id, str) or not task_id or len(task_id) > 256:
            raise ValueError("task id must be a nonempty string of at most 256 characters")

    @classmethod
    def _new_queued_record(
        cls,
        task_id: str,
        owner: str,
        *,
        root_conversation_id: str | None = None,
        tool_call_id: str | None = None,
        metadata: dict[str, Any] | None = None,
        request_sha256: str | None = None,
    ) -> dict[str, Any]:
        cls._validate_task_id(task_id)
        meta = dict(metadata or {})
        if root_conversation_id:
            meta["root_conversation_id"] = root_conversation_id
        if tool_call_id:
            meta["tool_call_id"] = tool_call_id
        now_ts = time.time()
        task = {
            "id": task_id,
            "owner_key": owner,
            "status": {"state": "queued"},
            "artifacts": [],
            "transport_status": "pending",
            "cli_exit": None,
            "envelope_valid": None,
            "acceptance": "not_evaluated",
            "error_cause": None,
            "cancel_requested": False,
            "stop_confirmed": False,
            "cleanup_state": "not_started",
            "execution_started": False,
            "outcome": None,
            "pid": None,
            "create_time": None,
            "attempt": None,
            "metadata": meta,
            "root_conversation_id": root_conversation_id or meta.get("root_conversation_id", ""),
            "tool_call_id": tool_call_id or meta.get("tool_call_id", ""),
            "created_at": now_ts,
            "updated_at": now_ts,
        }
        if request_sha256 is not None:
            task["request_sha256"] = request_sha256
        return task

    def create_queued(
        self,
        task_id: str,
        owner: str,
        *,
        root_conversation_id: str | None = None,
        tool_call_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        outcome, record = self.register_queued(
            task_id,
            owner,
            root_conversation_id=root_conversation_id,
            tool_call_id=tool_call_id,
            metadata=metadata,
        )
        if outcome != "created":
            raise RuntimeError("task id already registered")
        return record

    def get(self, task_id: str) -> dict[str, Any] | None:
        return self._apply(task_id, lambda task: (task, task), write=False)

    def all(self) -> list[dict[str, Any]]:
        with self._lock:
            if self.state_path is None:
                return copy.deepcopy(list(self._tasks.values()))
            with closing(self._connection()) as db:
                return [
                    json.loads(row[0])
                    for row in db.execute("SELECT record FROM tasks ORDER BY id")
                ]

    def owner_of(self, task_id: str) -> str | None:
        task = self.get(task_id)
        return None if task is None else task.get("owner_key")

    def claim_execution(self, task_id: str) -> bool:
        def change(task):
            if (
                task is None
                or task.get("cancel_requested")
                or task.get("execution_started")
                or task.get("outcome") is not None
            ):
                return task, False
            task["execution_started"] = True
            task["status"] = {"state": "running"}
            task["updated_at"] = time.time()
            return task, True

        return self._apply(task_id, change)

    def execution_started(self, task_id: str) -> bool:
        return bool((self.get(task_id) or {}).get("execution_started"))

    def set_attempt(self, task_id: str, attempt: dict[str, Any]) -> None:
        def change(task):
            if task is None:
                raise KeyError(task_id)
            if task.get("attempt") is not None and task["attempt"] != attempt:
                raise RuntimeError("attempt identity is immutable")
            task["attempt"] = dict(attempt)
            return task, None

        nonce = attempt.get("nonce")
        with self._lock:
            if self.state_path is None:
                if nonce is not None and any(
                    other_id != task_id and (task.get("attempt") or {}).get("nonce") == nonce
                    for other_id, task in self._tasks.items()
                ):
                    raise RuntimeError("attempt nonce already bound to another task")
                self._apply(task_id, change)
                return
            if nonce is None:
                self._apply(task_id, change)
                return

            with closing(self._connection()) as db, db:
                db.execute("BEGIN IMMEDIATE")
                binding = db.execute(
                    "SELECT task_id FROM attempts WHERE nonce = ?", (nonce,)
                ).fetchone()
                if binding is not None and binding[0] != task_id:
                    raise RuntimeError("attempt nonce already bound to another task")
                row = db.execute("SELECT record FROM tasks WHERE id=?", (task_id,)).fetchone()
                task, _ = change(json.loads(row[0]) if row else None)
                db.execute(
                    "UPDATE tasks SET record=? WHERE id=?",
                    (json.dumps(task, ensure_ascii=False, allow_nan=False), task_id),
                )
                if binding is None:
                    db.execute(
                        "INSERT INTO attempts (nonce, task_id, record, created_at) VALUES (?, ?, ?, ?)",
                        (nonce, task_id, json.dumps(attempt, ensure_ascii=False), time.time()),
                    )

    def note_process(self, task_id: str, pid: int, create_time: int) -> bool:
        def change(task):
            if task is None:
                raise KeyError(task_id)
            task["pid"] = int(pid)
            task["create_time"] = int(create_time)
            task["execution_started"] = True
            task["updated_at"] = time.time()
            return task, bool(task.get("cancel_requested"))

        return self._apply(task_id, change)

    def mark_running(self, task_id: str, pid: int | None, create_time: int | None) -> None:
        def change(task):
            if task is None:
                raise KeyError(task_id)
            if pid is not None and create_time is not None:
                task["pid"] = int(pid)
                task["create_time"] = int(create_time)
            task["execution_started"] = True
            if not task.get("cancel_requested") and task.get("outcome") is None:
                task["status"] = {"state": "running"}
            task["updated_at"] = time.time()
            return task, None

        self._apply(task_id, change)

    def mark_input_required(self, task_id: str, reason: str = "") -> dict[str, Any]:
        def change(task):
            if task is None:
                raise KeyError(task_id)
            if not task.get("cancel_requested") and task.get("outcome") is None:
                task["status"] = {"state": "input-required", "message": reason}
                task["updated_at"] = time.time()
            return task, task

        return self._apply(task_id, change)

    def resume_from_input_required(self, task_id: str) -> dict[str, Any]:
        def change(task):
            if task is None:
                raise KeyError(task_id)
            if not task.get("cancel_requested") and task.get("outcome") is None:
                task["status"] = {"state": "running"}
                task["updated_at"] = time.time()
            return task, task

        return self._apply(task_id, change)

    def note_cancel_requested(self, task_id: str) -> bool:
        """Persist cancel_requested=True immediately before signaling cooperative cancellation."""
        def change(task):
            if task is None:
                raise KeyError(task_id)
            if task.get("outcome") is None and not task.get("cancel_requested"):
                task["cancel_requested"] = True
                task["updated_at"] = time.time()
            return task, bool(task.get("cancel_requested"))

        return self._apply(task_id, change)

    def request_cancel(self, task_id: str) -> bool:
        def change(task):
            if task is None:
                raise KeyError(task_id)
            task["cancel_requested"] = True
            task["updated_at"] = time.time()
            if task.get("outcome") is not None:
                return task, False
            started = bool(task.get("execution_started"))
            if not started:
                task.update(
                    stop_confirmed=True,
                    cleanup_state="verified",
                    complete_tree=True,
                    stop_source="canceled_before_start",
                    outcome="canceled",
                )
                task["status"] = {"state": "canceled"}
                self._settled.setdefault(task_id, threading.Event()).set()
            return task, started

        return self._apply(task_id, change)

    def canceled_requested(self, task_id: str) -> bool:
        return bool((self.get(task_id) or {}).get("cancel_requested"))

    def stop_is_confirmed(self, task_id: str) -> bool:
        return bool((self.get(task_id) or {}).get("stop_confirmed"))

    def mark_canceled(
        self, task_id: str, *, evidence: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        def change(task):
            if task is None:
                raise KeyError(task_id)
            outcome = task.get("outcome")
            if outcome is not None and (outcome != "canceled" or task.get("stop_confirmed") is True):
                return task, task
            proof = (
                evidence is not None
                and evidence.get("complete_tree") is True
                and evidence.get("cleanup_state", evidence.get("state")) == "verified"
            )
            if task["execution_started"] and not proof:
                task["status"] = {
                    "state": "cancel_unconfirmed",
                    "message": "stop evidence is unavailable",
                }
                task.update(
                    stop_confirmed=False,
                    cleanup_state="unknown",
                    complete_tree=False,
                    stop_source="cancel_unconfirmed",
                    updated_at=time.time(),
                )
                return task, task
            stop_src = (
                str(evidence.get("stop_source"))
                if isinstance(evidence, dict) and evidence.get("stop_source")
                else (
                    "cooperative_cancel"
                    if isinstance(evidence, dict) and evidence.get("reason") in {"canceled", "cancelled"}
                    else "verified_process_tree_kill"
                )
            )
            task.update(
                cancel_requested=True,
                stop_confirmed=True,
                cleanup_state="verified",
                complete_tree=True,
                stop_source=stop_src,
                outcome="canceled",
                updated_at=time.time(),
            )
            task["status"] = {"state": "canceled"}
            self._settled.setdefault(task_id, threading.Event()).set()
            return task, task

        return self._apply(task_id, change)

    def mark_stop_unconfirmed(self, task_id: str, reason: str) -> dict[str, Any]:
        def change(task):
            if task is None:
                raise KeyError(task_id)
            if task.get("outcome") is not None and task.get("stop_confirmed"):
                return task, task
            task.update(
                cleanup_state="unknown",
                stop_confirmed=False,
                complete_tree=False,
                stop_source="cancel_unconfirmed",
                error_cause=reason,
                updated_at=time.time(),
            )
            task["status"] = {
                "state": "cancel_unconfirmed" if task["cancel_requested"] else "failed",
                "message": reason,
            }
            return task, task

        return self._apply(task_id, change)

    def finish(
        self,
        task_id: str,
        *,
        state: str,
        artifact: dict[str, Any] | None,
        transport_status: str,
        cli_exit: int | None,
        envelope_valid: bool | None,
        error_cause: str | None,
        require_cleanup_proof: bool = True,
    ) -> dict[str, Any]:
        def change(task):
            if task is None:
                raise KeyError(task_id)
            if task.get("outcome") is not None:
                return task, task
            task.update(
                transport_status=transport_status,
                cli_exit=cli_exit,
                envelope_valid=envelope_valid,
                updated_at=time.time(),
            )
            execution = (artifact or {}).get("execution") or {}
            if artifact is not None:
                task["artifacts"] = [
                    {"name": "mk4_bus_artifact", "parts": [{"kind": "data", "data": artifact}]}
                ]
            if error_cause:
                task["error_cause"] = error_cause
            if execution:
                verified = (
                    execution.get("cleanup_state") == "verified"
                    and execution.get("complete_tree") is True
                )
                raw_cleanup = execution.get("cleanup_state")
                actual_outcome = execution.get("outcome")
                coop_canceled = (
                    not require_cleanup_proof
                    and actual_outcome == "canceled"
                    and execution.get("stop_confirmed") is True
                    and execution.get("reason") in {"canceled", "cancelled"}
                )
                if verified:
                    recorded_cleanup = "verified"
                elif (
                    not require_cleanup_proof
                    and (not task["cancel_requested"] or coop_canceled)
                    and isinstance(raw_cleanup, str)
                    and raw_cleanup != "verified"
                ):
                    recorded_cleanup = raw_cleanup
                else:
                    recorded_cleanup = "unknown"
                task.update(
                    stop_confirmed=verified or coop_canceled,
                    cleanup_state=recorded_cleanup,
                    complete_tree=bool(verified),
                )
                if verified and coop_canceled:
                    task["stop_source"] = "cooperative_cancel"
                elif coop_canceled:
                    task["stop_source"] = "cooperative_cancel_session_open"
                if verified and actual_outcome in {"completed", "failed", "canceled", "timed_out"}:
                    task["outcome"] = actual_outcome
                    task["status"] = {
                        "state": "failed" if actual_outcome == "timed_out" else actual_outcome
                    }
                elif coop_canceled:
                    task["outcome"] = "canceled"
                    task["status"] = {"state": "canceled"}
                elif (
                    not require_cleanup_proof
                    and not task["cancel_requested"]
                    and actual_outcome in {"completed", "failed"}
                ):
                    task["outcome"] = actual_outcome
                    task["status"] = {"state": actual_outcome}
                else:
                    task["status"] = {
                        "state": "cancel_unconfirmed" if (
                            task["cancel_requested"] or execution.get("reason") == "cancel_unconfirmed"
                        ) else "failed"
                    }
                    task["error_cause"] = (
                        execution.get("reason") or "cleanup evidence unconfirmed; attempt quarantined"
                    )
            elif task["cancel_requested"] and task["execution_started"]:
                task.update(stop_confirmed=False, cleanup_state="unknown")
                task["status"] = {"state": "cancel_unconfirmed"}
            else:
                task["outcome"] = state
                task["status"] = {"state": state}
            self._settled.setdefault(task_id, threading.Event()).set()
            return task, task

        return self._apply(task_id, change)

    def record_acceptance(
        self,
        task_id: str,
        acceptance_state: str,
        *,
        wp1_contract: dict[str, Any] | None = None,
        task_state: str | None = None,
    ) -> dict[str, Any] | None:
        """Persist final contract acceptance on the task record and reconcile status truth."""
        def change(task):
            if task is None:
                return None, None
            task["acceptance"] = str(acceptance_state)
            if wp1_contract is not None:
                task["wp1_contract"] = dict(wp1_contract)
                if isinstance(wp1_contract.get("apply_outcome"), dict):
                    task["apply_outcome"] = dict(wp1_contract["apply_outcome"])
            status = task.get("status")
            cur_state = status.get("state") if isinstance(status, dict) else None
            if cur_state in ("canceled", "cancelled", "cancel_unconfirmed"):
                pass  # what happened to the run is not rewritten by a later verdict
            elif acceptance_state == "REJECTED_VERIFICATION" or (
                task_state == "FAILED" and cur_state == "completed"
            ):
                if "raw_outcome" not in task:
                    task["raw_outcome"] = task.get("outcome")
                task["outcome"] = "failed"
                msg = f"verification_rejected:{acceptance_state}"
                task["status"] = {"state": "failed", "message": msg}
                if not task.get("error_cause"):
                    task["error_cause"] = msg
            elif (
                acceptance_state == "EVIDENCE_INCOMPLETE"
                and task_state == "QUARANTINED"
                and cur_state == "completed"
            ):
                if "raw_outcome" not in task:
                    task["raw_outcome"] = task.get("outcome")
                task["outcome"] = "failed"
                task["status"] = {"state": "failed", "message": "evidence_incomplete"}
                if not task.get("error_cause"):
                    task["error_cause"] = "evidence_incomplete"
            task["updated_at"] = time.time()
            return task, task

        return self._apply(task_id, change)

    def expire_queued(
        self,
        task_id: str,
        *,
        ttl_s: float,
        now: float | None = None,
    ) -> tuple[bool, str | None, dict[str, Any] | None]:
        if not math.isfinite(ttl_s) or ttl_s <= 0:
            return False, None, None
        current_now = time.time() if now is None else float(now)

        def change(task):
            if task is None:
                return None, (False, None, None)
            status = task.get("status")
            state = status.get("state") if isinstance(status, dict) else None
            if (
                state != "queued"
                or task.get("outcome") is not None
                or task.get("execution_started")
                or task.get("cancel_requested")
            ):
                return None, (False, None, task)
            created_raw = task.get("created_at")
            created_at: float | None
            if created_raw is None:
                created_at = None
            else:
                try:
                    created_at = float(created_raw)
                    if not math.isfinite(created_at):
                        created_at = None
                except (TypeError, ValueError):
                    created_at = None
            if created_at is None:
                reason = "queued_ttl_expired_legacy_no_timestamp"
            elif created_at + float(ttl_s) <= current_now:
                reason = "queued_ttl_expired"
            else:
                return None, (False, None, task)
            task["status"] = {"state": "expired"}
            task["outcome"] = "expired"
            task["error_cause"] = reason
            task["updated_at"] = current_now
            self._settled.setdefault(task_id, threading.Event()).set()
            return task, (True, reason, task)

        return self._apply(task_id, change)

    def wait_settled(self, task_id: str, timeout: float) -> None:
        with self._lock:
            event = self._settled.get(task_id)
            if event is None:
                task = self.get(task_id)
                status = task.get("status") if isinstance(task, dict) else None
                state = status.get("state") if isinstance(status, dict) else None
                if (
                    task is not None
                    and task.get("outcome") is None
                    and state not in {"completed", "failed", "canceled", "cancel_unconfirmed", "expired"}
                ):
                    event = self._settled.setdefault(task_id, threading.Event())
        if event is not None:
            event.wait(timeout)
