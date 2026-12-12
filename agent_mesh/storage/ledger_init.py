"""SQLite ledger initializer, migration runner, and ACID store for execution_ledger.sqlite3.

Target repo path: agent_mesh/storage/ledger_init.py
Companion DDL:    agent_mesh/storage/execution_ledger.sql

Invariants:
- External state_dir: DB must reside strictly outside repo_root (no symlink escape).
- Atomic migrations: schema_migrations pins normalized SHA-256 of applied DDL scripts.
- Explicit WAL transactions: isolation_level=None + BEGIN IMMEDIATE + synchronous=FULL + FK ON.
- Fail-closed state guards: blocks replay conflicts (-32010), re-running terminal attempts,
  confirming cancel without tree-proof, and closing tasks as ACCEPTED without valid evidence.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Any

from ..contracts.execution_contracts import (
    EvidenceReceipt,
    ExecutionAttemptEnvelope,
    utc_now_iso,
)

DEFAULT_LEDGER_FILENAME = "execution_ledger.sqlite3"
DEFAULT_DDL_PATH = Path(__file__).with_name("execution_ledger.sql")
INITIAL_MIGRATION_VERSION = "0001_initial_execution_ledger"

_MAX_WIN_DB_PATH_LEN = 240  # Leaves headroom for -wal / -shm suffixes under Windows 260 limit.

_TERMINAL_TASK_STATES = frozenset({"ACCEPTED", "FAILED", "CANCELED"})
_TERMINAL_ATTEMPT_STATES = frozenset(
    {
        "TIMED_OUT_CONFIRMED",
        "CANCELED_CONFIRMED",
        "FAILED_PRE_DISPATCH",
        "REJECTED_POLICY",
        "STOP_UNKNOWN",
    }
)
_INFLIGHT_ATTEMPT_STATES = frozenset({"DISPATCHING", "RUNNING", "CANCEL_REQUESTED"})

_SCHEMA_MIGRATIONS_DDL = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version         TEXT PRIMARY KEY,
    ddl_sha256      TEXT NOT NULL CHECK (length(ddl_sha256) = 64),
    applied_at_utc  TEXT NOT NULL
);
"""


class LedgerError(RuntimeError):
    code: str = "LEDGER_ERROR"


class LedgerBoundaryError(LedgerError):
    code: str = "WORKSPACE_BOUNDARY_VIOLATION"


class LedgerMigrationError(LedgerError):
    code: str = "LEDGER_MIGRATION_ERROR"


class LedgerIdempotencyConflictError(LedgerError):
    code: str = "REPLAY_CONFLICT"
    rpc_code: int = -32010


class LedgerTransitionError(LedgerError):
    code: str = "INVALID_STATE_TRANSITION"


def _strip_win_extended_prefix(p: Path) -> Path:
    s = str(p)
    if s[:8].upper() == "\\\\?\\UNC\\":
        return Path("\\\\" + s[8:])
    if s.startswith("\\\\?\\"):
        return Path(s[4:])
    return p


def validate_external_state_dir(
    state_dir: str | Path,
    *,
    repo_root: str | Path,
    db_filename: str = DEFAULT_LEDGER_FILENAME,
) -> Path:
    """Validate that state_dir is strictly outside repo_root and free of symlink escapes."""
    if (
        not db_filename
        or "/" in db_filename
        or "\\" in db_filename
        or ".." in db_filename
        or ":" in db_filename
    ):
        raise LedgerBoundaryError(f"Invalid ledger filename: {db_filename!r}")

    repo_res = _strip_win_extended_prefix(Path(repo_root).expanduser().resolve())
    raw_state = Path(state_dir).expanduser()
    state_res = _strip_win_extended_prefix(raw_state.resolve())

    if state_res.is_relative_to(repo_res):
        raise LedgerBoundaryError(
            f"state_dir {state_res} must reside strictly outside repo_root {repo_res}"
        )
    if repo_res.is_relative_to(state_res):
        raise LedgerBoundaryError(
            f"state_dir {state_res} cannot be a parent directory containing repo_root {repo_res}"
        )

    # Reject any existing symlink or junction component along state_dir that resolves inside repo_root.
    cur = raw_state
    while True:
        is_junction = (
            hasattr(os, "path")
            and hasattr(os.path, "isjunction")
            and os.path.isjunction(cur)
        )
        if cur.is_symlink() or is_junction:
            target = _strip_win_extended_prefix(cur.resolve())
            if target.is_relative_to(repo_res) or repo_res.is_relative_to(target):
                raise LedgerBoundaryError(
                    f"Symlink component {cur} -> {target} violates external state_dir boundary"
                )
        if cur == cur.parent:
            break
        cur = cur.parent

    db_path = state_res / db_filename
    if os.name == "nt" and len(str(db_path)) >= _MAX_WIN_DB_PATH_LEN:
        raise LedgerBoundaryError(
            f"Ledger DB path length ({len(str(db_path))}) exceeds safe Windows limit "
            f"({_MAX_WIN_DB_PATH_LEN})"
        )
    return state_res


def _normalize_sql_text(sql_text: str) -> str:
    return sql_text.replace("\r\n", "\n").replace("\r", "\n")


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _split_ddl_statements(sql_text: str) -> list[str]:
    """Split a DDL script into non-PRAGMA SQL statements safely for transactional execution."""
    statements: list[str] = []
    buf_lines: list[str] = []
    for line in _normalize_sql_text(sql_text).splitlines():
        stripped = line.strip()
        if not buf_lines and (not stripped or stripped.startswith("--")):
            continue
        buf_lines.append(line)
        candidate = "\n".join(buf_lines)
        if sqlite3.complete_statement(candidate):
            stmt = candidate.strip()
            buf_lines.clear()
            if stmt and not stmt.upper().startswith("PRAGMA "):
                statements.append(stmt)

    leftover = "\n".join(
        ln for ln in buf_lines if ln.strip() and not ln.strip().startswith("--")
    ).strip()
    if leftover:
        raise LedgerMigrationError(f"Incomplete trailing SQL statement in DDL: {leftover[:120]!r}")
    return statements


def _row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    return dict(row) if row is not None else None


class ExecutionLedgerStore:
    """Thread-safe, ACID SQLite ledger for tasks, attempts, receipts, and transitions."""

    def __init__(
        self,
        *,
        state_dir: str | Path,
        repo_root: str | Path,
        db_filename: str = DEFAULT_LEDGER_FILENAME,
        ddl_path: str | Path | None = None,
        auto_init: bool = True,
    ) -> None:
        self.repo_root = _strip_win_extended_prefix(Path(repo_root).expanduser().resolve())
        self.state_dir = validate_external_state_dir(
            state_dir,
            repo_root=self.repo_root,
            db_filename=db_filename,
        )
        self.db_path = self.state_dir / db_filename
        self.ddl_path = Path(ddl_path).resolve() if ddl_path else DEFAULT_DDL_PATH.resolve()
        self._lock = threading.RLock()

        if auto_init:
            self.initialize()

    def _connect(self) -> sqlite3.Connection:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        # isolation_level=None enables explicit BEGIN IMMEDIATE / COMMIT / ROLLBACK control.
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=5.0,
            isolation_level=None,
        )
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA synchronous = FULL;")
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute("PRAGMA busy_timeout = 5000;")
        except BaseException:
            conn.close()
            raise
        return conn

    @contextmanager
    def _write_tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            with closing(self._connect()) as conn:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    yield conn
                except BaseException:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                    raise
                else:
                    conn.execute("COMMIT;")

    @contextmanager
    def _read_conn(self) -> Iterator[sqlite3.Connection]:
        with closing(self._connect()) as conn:
            yield conn

    # ------------------------------------------------------------------
    # Schema initialization & migrations
    # ------------------------------------------------------------------
    def initialize(self) -> list[str]:
        """Initialize execution_ledger.sqlite3 and apply pending migrations atomically."""
        if not self.ddl_path.is_file():
            raise LedgerMigrationError(f"DDL file not found: {self.ddl_path}")

        ddl_text = _normalize_sql_text(self.ddl_path.read_text(encoding="utf-8"))
        ddl_digest = _sha256_text(ddl_text)
        statements = _split_ddl_statements(ddl_text)
        if not statements:
            raise LedgerMigrationError(f"DDL file contains no executable statements: {self.ddl_path}")

        applied_now: list[str] = []
        with self._write_tx() as conn:
            conn.execute(_SCHEMA_MIGRATIONS_DDL)
            existing = conn.execute(
                "SELECT ddl_sha256 FROM schema_migrations WHERE version = ?",
                (INITIAL_MIGRATION_VERSION,),
            ).fetchone()

            if existing is not None:
                if existing["ddl_sha256"] != ddl_digest:
                    raise LedgerMigrationError(
                        f"DDL checksum drift for {INITIAL_MIGRATION_VERSION}: "
                        f"db={existing['ddl_sha256']} vs disk={ddl_digest}"
                    )
                return applied_now

            for stmt in statements:
                conn.execute(stmt)

            conn.execute(
                """
                INSERT INTO schema_migrations (version, ddl_sha256, applied_at_utc)
                VALUES (?, ?, ?)
                """,
                (INITIAL_MIGRATION_VERSION, ddl_digest, utc_now_iso()),
            )
            applied_now.append(INITIAL_MIGRATION_VERSION)

        return applied_now

    def apply_migration(
        self,
        *,
        version: str,
        ddl_path: str | Path,
    ) -> bool:
        """Atomically apply an additive DDL migration pinned by normalized SHA-256."""
        clean_version = str(version or "").strip()
        if not clean_version:
            raise LedgerMigrationError("Migration version must be a non-empty string")

        ddl_file = Path(ddl_path).expanduser().resolve()
        if not ddl_file.is_file():
            raise LedgerMigrationError(f"DDL file not found: {ddl_file}")

        ddl_text = _normalize_sql_text(ddl_file.read_text(encoding="utf-8"))
        ddl_digest = _sha256_text(ddl_text)
        statements = _split_ddl_statements(ddl_text)
        if not statements:
            raise LedgerMigrationError(f"DDL file contains no executable statements: {ddl_file}")

        with self._write_tx() as conn:
            conn.execute(_SCHEMA_MIGRATIONS_DDL)
            existing = conn.execute(
                "SELECT ddl_sha256 FROM schema_migrations WHERE version = ?",
                (clean_version,),
            ).fetchone()
            if existing is not None:
                if existing["ddl_sha256"] != ddl_digest:
                    raise LedgerMigrationError(
                        f"DDL checksum drift for {clean_version}: "
                        f"db={existing['ddl_sha256']} vs disk={ddl_digest}"
                    )
                return False

            for stmt in statements:
                conn.execute(stmt)

            conn.execute(
                """
                INSERT INTO schema_migrations (version, ddl_sha256, applied_at_utc)
                VALUES (?, ?, ?)
                """,
                (clean_version, ddl_digest, utc_now_iso()),
            )
        return True

    def applied_migrations(self) -> list[dict[str, Any]]:
        with self._read_conn() as conn:
            rows = conn.execute(
                "SELECT version, ddl_sha256, applied_at_utc FROM schema_migrations ORDER BY version"
            ).fetchall()
            return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Tasks (create / idempotent lookup / read)
    # ------------------------------------------------------------------
    def create_or_get_task(
        self,
        *,
        task_id: str,
        workspace_id: str,
        idempotency_key: str,
        canonical_id: str,
        schema_digest: str,
        input_digest: str,
        effect: str,
        source_surface: str,
        principal_role: str,
        correlation_id: str,
        authority_epoch: int,
        actor: str = "task_service",
        parent_task_id: str | None = None,
        hop_depth: int = 0,
        worktree_path: str | None = None,
        base_git_head: str | None = None,
        initial_state: str = "NEW",
        staging_id: str | None = None,
        confirmation_nonce: str | None = None,
        staging_expires_at: float | None = None,
    ) -> tuple[dict[str, Any], bool]:
        """Idempotently create a task or return existing one; raise -32010 on payload conflict."""
        now = utc_now_iso()
        with self._write_tx() as conn:
            existing = conn.execute(
                "SELECT * FROM tasks WHERE workspace_id = ? AND idempotency_key = ?",
                (workspace_id, idempotency_key),
            ).fetchone()

            if existing is not None:
                if (
                    existing["input_digest"] != input_digest
                    or existing["canonical_id"] != canonical_id
                    or existing["schema_digest"] != schema_digest
                ):
                    raise LedgerIdempotencyConflictError(
                        f"Idempotency key {idempotency_key!r} in workspace {workspace_id!r} "
                        f"already bound to task {existing['task_id']!r} with a different payload/schema."
                    )
                return dict(existing), False

            conn.execute(
                """
                INSERT INTO tasks (
                    task_id, workspace_id, idempotency_key, canonical_id,
                    schema_digest, input_digest, effect, source_surface,
                    principal_role, correlation_id, parent_task_id, hop_depth,
                    worktree_path, base_git_head, task_state, acceptance_state,
                    active_attempt_id, staging_id, confirmation_nonce,
                    staging_expires_at, created_at_utc, updated_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', NULL, ?, ?, ?, ?, ?)
                """,
                (
                    task_id,
                    workspace_id,
                    idempotency_key,
                    canonical_id,
                    schema_digest,
                    input_digest,
                    effect,
                    source_surface,
                    principal_role,
                    correlation_id,
                    parent_task_id,
                    int(hop_depth),
                    worktree_path,
                    base_git_head,
                    initial_state,
                    staging_id,
                    confirmation_nonce,
                    staging_expires_at,
                    now,
                    now,
                ),
            )
            conn.execute(
                """
                INSERT INTO state_transitions (
                    entity_type, entity_id, from_state, to_state,
                    reason_code, actor, authority_epoch, correlation_id, created_at_utc
                ) VALUES ('task', ?, NULL, ?, 'TASK_CREATED', ?, ?, ?, ?)
                """,
                (task_id, initial_state, actor, int(authority_epoch), correlation_id, now),
            )
            created = conn.execute("SELECT * FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
            assert created is not None
            return dict(created), True

    def get_task(self, task_id: str) -> dict[str, Any] | None:
        with self._read_conn() as conn:
            row = conn.execute("SELECT * FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
            return _row_to_dict(row)

    def find_task_by_idempotency(
        self,
        *,
        workspace_id: str,
        idempotency_key: str,
    ) -> dict[str, Any] | None:
        with self._read_conn() as conn:
            row = conn.execute(
                "SELECT * FROM tasks WHERE workspace_id = ? AND idempotency_key = ?",
                (workspace_id, idempotency_key),
            ).fetchone()
            return _row_to_dict(row)

    def list_tasks(
        self,
        *,
        workspace_id: str | None = None,
        task_state: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if workspace_id is not None:
            clauses.append("workspace_id = ?")
            params.append(workspace_id)
        if task_state is not None:
            clauses.append("task_state = ?")
            params.append(task_state)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, int(limit)))
        with self._read_conn() as conn:
            rows = conn.execute(
                f"SELECT * FROM tasks {where} ORDER BY created_at_utc DESC LIMIT ?",
                params,
            ).fetchall()
            return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Attempts (create / transition / read / startup reconcile)
    # ------------------------------------------------------------------
    def create_attempt(
        self,
        envelope: ExecutionAttemptEnvelope,
        *,
        run_dir: str | Path,
        backend_plane: str | None = None,
        initial_cleanup_state: str = "PENDING",
        actor: str = "task_service",
    ) -> dict[str, Any]:
        """Reserve a new attempt under an existing non-terminal task."""
        attempts_root = _strip_win_extended_prefix((self.state_dir / "attempts").resolve())
        run_dir_res = _strip_win_extended_prefix(Path(run_dir).expanduser().resolve())
        if not run_dir_res.is_relative_to(attempts_root):
            raise LedgerBoundaryError(
                f"attempt run_dir {run_dir_res} must reside under {attempts_root}"
            )

        now = utc_now_iso()
        with self._write_tx() as conn:
            task = conn.execute(
                "SELECT task_state, workspace_id FROM tasks WHERE task_id = ?",
                (envelope.task_id,),
            ).fetchone()
            if task is None:
                raise KeyError(f"Task not found: {envelope.task_id!r}")
            if task["workspace_id"] != envelope.workspace_id:
                raise LedgerBoundaryError(
                    f"Attempt workspace_id {envelope.workspace_id!r} != task workspace_id {task['workspace_id']!r}"
                )
            if task["task_state"] in _TERMINAL_TASK_STATES or task["task_state"] == "STOP_UNKNOWN_HOLD":
                raise LedgerTransitionError(
                    f"Cannot create attempt for task {envelope.task_id!r} in state {task['task_state']!r}"
                )
            blocking_states = tuple(sorted(_INFLIGHT_ATTEMPT_STATES | {"DELIVERY_UNKNOWN"}))
            placeholders = ",".join("?" for _ in blocking_states)
            blocking = conn.execute(
                f"""
                SELECT attempt_id, attempt_state FROM attempts
                WHERE task_id = ? AND attempt_state IN ({placeholders})
                ORDER BY attempt_seq DESC LIMIT 1
                """,
                (envelope.task_id, *blocking_states),
            ).fetchone()
            if blocking is not None:
                raise LedgerTransitionError(
                    f"Cannot create attempt for task {envelope.task_id!r}: existing attempt "
                    f"{blocking['attempt_id']!r} is in state {blocking['attempt_state']!r}"
                )

            conn.execute(
                """
                INSERT INTO attempts (
                    attempt_id, task_id, attempt_seq, attempt_nonce, job_name,
                    run_dir, authority_epoch, permit_id, correlation_id, hop_signature,
                    session_mode, backend_plane, deadline_s, attempt_state,
                    delivery_state, cleanup_state, stop_confirmed, complete_tree,
                    started_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'RESERVED', 'NOT_SENT', ?, 0, 0, ?)
                """,
                (
                    envelope.attempt_id,
                    envelope.task_id,
                    int(envelope.attempt_seq),
                    envelope.attempt_nonce,
                    envelope.job_name,
                    str(run_dir_res),
                    int(envelope.authority_epoch),
                    envelope.permit_id,
                    envelope.correlation_id,
                    envelope.hop_signature,
                    envelope.session_mode.value,
                    backend_plane,
                    float(envelope.deadline_s),
                    initial_cleanup_state,
                    now,
                ),
            )
            conn.execute(
                """
                INSERT INTO state_transitions (
                    entity_type, entity_id, from_state, to_state,
                    reason_code, actor, authority_epoch, correlation_id, created_at_utc
                ) VALUES ('attempt', ?, NULL, 'RESERVED', 'ATTEMPT_RESERVED', ?, ?, ?, ?)
                """,
                (
                    envelope.attempt_id,
                    actor,
                    int(envelope.authority_epoch),
                    envelope.correlation_id,
                    now,
                ),
            )

            prev_task_state = task["task_state"]
            new_task_state = "IN_PROGRESS" if prev_task_state in {"NEW", "STAGED"} else prev_task_state
            conn.execute(
                """
                UPDATE tasks
                SET active_attempt_id = ?, task_state = ?, updated_at_utc = ?
                WHERE task_id = ?
                """,
                (envelope.attempt_id, new_task_state, now, envelope.task_id),
            )
            if new_task_state != prev_task_state:
                conn.execute(
                    """
                    INSERT INTO state_transitions (
                        entity_type, entity_id, from_state, to_state,
                        reason_code, actor, authority_epoch, correlation_id, created_at_utc
                    ) VALUES ('task', ?, ?, ?, 'ATTEMPT_CREATED', ?, ?, ?, ?)
                    """,
                    (
                        envelope.task_id,
                        prev_task_state,
                        new_task_state,
                        actor,
                        int(envelope.authority_epoch),
                        envelope.correlation_id,
                        now,
                    ),
                )

            row = conn.execute(
                "SELECT * FROM attempts WHERE attempt_id = ?", (envelope.attempt_id,)
            ).fetchone()
            assert row is not None
            return dict(row)

    def get_attempt(self, attempt_id: str) -> dict[str, Any] | None:
        with self._read_conn() as conn:
            row = conn.execute(
                "SELECT * FROM attempts WHERE attempt_id = ?", (attempt_id,)
            ).fetchone()
            return _row_to_dict(row)

    def list_attempts_for_task(self, task_id: str) -> list[dict[str, Any]]:
        with self._read_conn() as conn:
            rows = conn.execute(
                "SELECT * FROM attempts WHERE task_id = ? ORDER BY attempt_seq ASC",
                (task_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def update_attempt_state(
        self,
        *,
        attempt_id: str,
        to_attempt_state: str,
        reason_code: str,
        actor: str,
        authority_epoch: int,
        correlation_id: str,
        to_delivery_state: str | None = None,
        to_cleanup_state: str | None = None,
        stop_confirmed: bool | None = None,
        complete_tree: bool | None = None,
        raw_exit_code: int | None = None,
        failure_class: str | None = None,
    ) -> dict[str, Any]:
        """Transition an attempt with fail-closed invariants on terminal/cancel states."""
        now = utc_now_iso()
        with self._write_tx() as conn:
            cur = conn.execute(
                "SELECT * FROM attempts WHERE attempt_id = ?", (attempt_id,)
            ).fetchone()
            if cur is None:
                raise KeyError(f"Attempt not found: {attempt_id!r}")

            from_state = cur["attempt_state"]
            if from_state in _TERMINAL_ATTEMPT_STATES and to_attempt_state != from_state:
                raise LedgerTransitionError(
                    f"Attempt {attempt_id!r} is already terminal ({from_state}); "
                    f"cannot transition to {to_attempt_state!r}"
                )

            eff_delivery = to_delivery_state if to_delivery_state is not None else cur["delivery_state"]
            eff_cleanup = to_cleanup_state if to_cleanup_state is not None else cur["cleanup_state"]
            eff_stop = int(stop_confirmed) if stop_confirmed is not None else int(cur["stop_confirmed"])
            eff_tree = int(complete_tree) if complete_tree is not None else int(cur["complete_tree"])
            eff_exit = raw_exit_code if raw_exit_code is not None else cur["raw_exit_code"]
            eff_fail = failure_class if failure_class is not None else cur["failure_class"]

            if to_attempt_state in {"CANCELED_CONFIRMED", "TIMED_OUT_CONFIRMED"}:
                if not (eff_stop == 1 and eff_tree == 1 and eff_cleanup == "VERIFIED"):
                    raise LedgerTransitionError(
                        f"{to_attempt_state} requires stop_confirmed=True, complete_tree=True, "
                        "and cleanup_state='VERIFIED' (otherwise use STOP_UNKNOWN)."
                    )

            finished_at = (
                now
                if to_attempt_state in _TERMINAL_ATTEMPT_STATES or to_attempt_state == "COMPLETED_RAW"
                else cur["finished_at_utc"]
            )

            conn.execute(
                """
                UPDATE attempts
                SET attempt_state = ?,
                    delivery_state = ?,
                    cleanup_state = ?,
                    stop_confirmed = ?,
                    complete_tree = ?,
                    raw_exit_code = ?,
                    failure_class = ?,
                    finished_at_utc = ?
                WHERE attempt_id = ?
                """,
                (
                    to_attempt_state,
                    eff_delivery,
                    eff_cleanup,
                    eff_stop,
                    eff_tree,
                    eff_exit,
                    eff_fail,
                    finished_at,
                    attempt_id,
                ),
            )
            conn.execute(
                """
                INSERT INTO state_transitions (
                    entity_type, entity_id, from_state, to_state,
                    reason_code, actor, authority_epoch, correlation_id, created_at_utc
                ) VALUES ('attempt', ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    attempt_id,
                    from_state,
                    to_attempt_state,
                    reason_code,
                    actor,
                    int(authority_epoch),
                    correlation_id,
                    now,
                ),
            )

            if to_attempt_state == "STOP_UNKNOWN":
                task_row = conn.execute(
                    "SELECT task_state FROM tasks WHERE task_id = ?", (cur["task_id"],)
                ).fetchone()
                if task_row is not None and task_row["task_state"] != "STOP_UNKNOWN_HOLD":
                    conn.execute(
                        "UPDATE tasks SET task_state = 'STOP_UNKNOWN_HOLD', updated_at_utc = ? WHERE task_id = ?",
                        (now, cur["task_id"]),
                    )
                    conn.execute(
                        """
                        INSERT INTO state_transitions (
                            entity_type, entity_id, from_state, to_state,
                            reason_code, actor, authority_epoch, correlation_id, created_at_utc
                        ) VALUES ('task', ?, ?, 'STOP_UNKNOWN_HOLD', ?, ?, ?, ?, ?)
                        """,
                        (
                            cur["task_id"],
                            task_row["task_state"],
                            reason_code,
                            actor,
                            int(authority_epoch),
                            correlation_id,
                            now,
                        ),
                    )

            updated = conn.execute(
                "SELECT * FROM attempts WHERE attempt_id = ?", (attempt_id,)
            ).fetchone()
            assert updated is not None
            return dict(updated)

    def reconcile_inflight_on_startup(self, *, actor: str = "startup_reconcile") -> list[dict[str, Any]]:
        """Mark all in-flight attempts as DELIVERY_UNKNOWN on restart to forbid blind relaunch."""
        now = utc_now_iso()
        reconciled: list[dict[str, Any]] = []
        placeholders = ",".join("?" for _ in _INFLIGHT_ATTEMPT_STATES)
        with self._write_tx() as conn:
            rows = conn.execute(
                f"SELECT * FROM attempts WHERE attempt_state IN ({placeholders}) ORDER BY started_at_utc ASC",
                tuple(sorted(_INFLIGHT_ATTEMPT_STATES)),
            ).fetchall()
            for row in rows:
                conn.execute(
                    """
                    UPDATE attempts
                    SET attempt_state = 'DELIVERY_UNKNOWN',
                        delivery_state = 'DELIVERY_UNKNOWN'
                    WHERE attempt_id = ?
                    """,
                    (row["attempt_id"],),
                )
                conn.execute(
                    """
                    INSERT INTO state_transitions (
                        entity_type, entity_id, from_state, to_state,
                        reason_code, actor, authority_epoch, correlation_id, created_at_utc
                    ) VALUES ('attempt', ?, ?, 'DELIVERY_UNKNOWN', 'RESTART_RECONCILE', ?, ?, ?, ?)
                    """,
                    (
                        row["attempt_id"],
                        row["attempt_state"],
                        actor,
                        int(row["authority_epoch"]),
                        row["correlation_id"],
                        now,
                    ),
                )
                item = dict(row)
                item["attempt_state"] = "DELIVERY_UNKNOWN"
                item["delivery_state"] = "DELIVERY_UNKNOWN"
                reconciled.append(item)
        return reconciled

    reconcile_on_startup = reconcile_inflight_on_startup

    # ------------------------------------------------------------------
    # Evidence receipts & audit history
    # ------------------------------------------------------------------
    def record_evidence_receipt(
        self,
        receipt: EvidenceReceipt,
        *,
        task_state: str,
        acceptance_state: str,
        reason_code: str,
        actor: str = "task_service",
    ) -> None:
        """Persist a sealed EvidenceReceipt and advance task/acceptance states atomically."""
        if task_state == "ACCEPTED":
            if acceptance_state != "ACCEPTED":
                raise LedgerTransitionError("task_state='ACCEPTED' requires acceptance_state='ACCEPTED'")
            if receipt.verifier_verdict in {"FAIL", "STALE", "INCOMPLETE"}:
                raise LedgerTransitionError(
                    f"Cannot accept task with verifier_verdict={receipt.verifier_verdict!r}"
                )
            if receipt.cleanup_state.value in {"UNKNOWN", "PENDING", "QUARANTINED"}:
                raise LedgerTransitionError(
                    f"Cannot accept task with cleanup_state={receipt.cleanup_state.value!r}"
                )

        now = utc_now_iso()
        with self._write_tx() as conn:
            task = conn.execute(
                "SELECT task_state, acceptance_state FROM tasks WHERE task_id = ?",
                (receipt.task_id,),
            ).fetchone()
            if task is None:
                raise KeyError(f"Task not found: {receipt.task_id!r}")

            attempt = conn.execute(
                "SELECT task_id FROM attempts WHERE attempt_id = ?",
                (receipt.attempt_id,),
            ).fetchone()
            if attempt is None:
                raise KeyError(f"Attempt not found: {receipt.attempt_id!r}")
            if attempt["task_id"] != receipt.task_id:
                raise LedgerTransitionError(
                    f"Receipt attempt_id {receipt.attempt_id!r} belongs to task "
                    f"{attempt['task_id']!r}, expected {receipt.task_id!r}"
                )

            gpu_json = (
                json.dumps(receipt.gpu_profile_proof.model_dump(mode="json"), sort_keys=True)
                if receipt.gpu_profile_proof is not None
                else None
            )
            shadow_json = (
                json.dumps(receipt.shadow_diff, sort_keys=True, ensure_ascii=False)
                if receipt.shadow_diff is not None
                else None
            )

            conn.execute(
                """
                INSERT INTO evidence_receipts (
                    receipt_id, task_id, attempt_id, canonical_id, schema_digest,
                    input_digest, output_digest, authority_epoch, permit_id,
                    outcome, cleanup_state, complete_tree, candidate_sha256,
                    manifest_sha256, artifact_digest, verifier_verdict,
                    verifier_digest, fallback_used, fallback_reason,
                    gpu_profile_json, shadow_diff_json, receipt_sha256, created_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    receipt.receipt_id,
                    receipt.task_id,
                    receipt.attempt_id,
                    receipt.canonical_id,
                    receipt.schema_digest,
                    receipt.input_digest,
                    receipt.output_digest,
                    int(receipt.authority_epoch),
                    receipt.permit_id,
                    receipt.outcome,
                    receipt.cleanup_state.value,
                    1 if receipt.complete_tree else 0,
                    receipt.candidate_sha256,
                    receipt.manifest_sha256,
                    receipt.artifact_digest,
                    receipt.verifier_verdict,
                    receipt.verifier_digest,
                    1 if receipt.fallback_used else 0,
                    receipt.fallback_reason,
                    gpu_json,
                    shadow_json,
                    receipt.receipt_sha256,
                    receipt.created_at_utc,
                ),
            )
            conn.execute(
                """
                UPDATE tasks
                SET task_state = ?, acceptance_state = ?, updated_at_utc = ?
                WHERE task_id = ?
                """,
                (task_state, acceptance_state, now, receipt.task_id),
            )
            conn.execute(
                """
                INSERT INTO state_transitions (
                    entity_type, entity_id, from_state, to_state,
                    reason_code, actor, authority_epoch, correlation_id, created_at_utc
                ) VALUES ('acceptance', ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    receipt.task_id,
                    task["acceptance_state"],
                    acceptance_state,
                    reason_code,
                    actor,
                    int(receipt.authority_epoch),
                    receipt.receipt_id,
                    now,
                ),
            )
            if task["task_state"] != task_state:
                conn.execute(
                    """
                    INSERT INTO state_transitions (
                        entity_type, entity_id, from_state, to_state,
                        reason_code, actor, authority_epoch, correlation_id, created_at_utc
                    ) VALUES ('task', ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        receipt.task_id,
                        task["task_state"],
                        task_state,
                        reason_code,
                        actor,
                        int(receipt.authority_epoch),
                        receipt.receipt_id,
                        now,
                    ),
                )

    def get_evidence_receipt(
        self,
        *,
        attempt_id: str | None = None,
        task_id: str | None = None,
    ) -> dict[str, Any] | None:
        if (attempt_id is None) == (task_id is None):
            raise ValueError("Pass exactly one of attempt_id or task_id")
        with self._read_conn() as conn:
            if attempt_id is not None:
                row = conn.execute(
                    "SELECT * FROM evidence_receipts WHERE attempt_id = ?", (attempt_id,)
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT * FROM evidence_receipts WHERE task_id = ? ORDER BY created_at_utc DESC LIMIT 1",
                    (task_id,),
                ).fetchone()
            return _row_to_dict(row)

    def get_state_transitions(
        self,
        *,
        entity_type: str,
        entity_id: str,
    ) -> list[dict[str, Any]]:
        with self._read_conn() as conn:
            rows = conn.execute(
                """
                SELECT * FROM state_transitions
                WHERE entity_type = ? AND entity_id = ?
                ORDER BY seq_id ASC
                """,
                (entity_type, entity_id),
            ).fetchall()
            return [dict(r) for r in rows]
