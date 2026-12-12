"""External SQLite staging for single-use broker approvals."""

from __future__ import annotations

import hashlib
import math
import os
import sqlite3
import stat
import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field, fields, replace
from pathlib import Path
from threading import RLock
from typing import Literal

from .stateless_adapter import _normalize_win_path

StagingStatus = Literal["STAGED", "COMMITTING", "COMMITTED", "ABORTED", "EXPIRED"]

_SCHEMA = """
CREATE TABLE IF NOT EXISTS staging (
    staging_id TEXT NOT NULL PRIMARY KEY,
    idempotency_key TEXT NOT NULL,
    worktree_id TEXT NOT NULL,
    workspace_id TEXT NOT NULL,
    authority_epoch INTEGER NOT NULL,
    confirm_name TEXT NOT NULL,
    target_path TEXT,
    args_digest TEXT NOT NULL,
    precondition_sha256 TEXT,
    post_state_sha256 TEXT,
    status TEXT NOT NULL CHECK (status IN ('STAGED', 'COMMITTING', 'COMMITTED', 'ABORTED', 'EXPIRED')),
    created_at_utc REAL NOT NULL,
    expires_at_utc REAL NOT NULL,
    updated_at_utc REAL NOT NULL,
    broker_approval TEXT NOT NULL,
    last_error TEXT,
    authority_mode TEXT NOT NULL DEFAULT 'shadow',
    UNIQUE (workspace_id, idempotency_key)
)
"""


class StagingError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class StagingIsolationError(StagingError):
    def __init__(self) -> None:
        super().__init__("STAGING_ISOLATION_VIOLATION", "Staging storage must be outside the worktree")


def assert_staging_outside_worktree(ledger_path: str | Path, worktree_path: str | Path) -> None:
    for raw in (ledger_path, worktree_path):
        if isinstance(raw, str) and not raw.strip():
            raise StagingIsolationError()
        if isinstance(raw, Path) and not raw.parts:
            raise StagingIsolationError()
    try:
        ledger = _normalize_win_path(ledger_path)
        worktree = _normalize_win_path(worktree_path)
    except (OSError, RuntimeError, ValueError):
        raise StagingIsolationError() from None
    if ledger.is_relative_to(worktree):
        raise StagingIsolationError()


@dataclass(frozen=True, slots=True)
class PersistentStagingRecord:
    staging_id: str
    idempotency_key: str
    worktree_id: str
    workspace_id: str
    authority_epoch: int
    confirm_name: str
    target_path: str | None
    args_digest: str
    precondition_sha256: str | None
    post_state_sha256: str | None
    status: StagingStatus
    created_at_utc: float
    expires_at_utc: float
    updated_at_utc: float
    broker_approval: str = field(repr=False)
    last_error: str | None
    authority_mode: str = "shadow"


def _target_path(target_path: str | Path | None, worktree_root: Path | None) -> Path | None:
    if target_path is None:
        return None
    path = Path(target_path)
    if worktree_root is not None:
        path = worktree_root / path
    if not path.is_absolute():
        raise StagingError("WORKTREE_SCOPE_INVALID", "Staging requires an absolute or worktree-relative target")
    return path


def snapshot_target_sha256(target_path: str | Path | None, worktree_root: Path | None) -> str | None:
    """Hash a regular file by streaming, with None reserved for an absent target."""
    path = _target_path(target_path, worktree_root)
    if path is None:
        return None
    try:
        resolved = _normalize_win_path(path)
        if resolved != Path(os.path.abspath(path)) or (
            worktree_root is not None and not resolved.is_relative_to(_normalize_win_path(worktree_root))
        ):
            raise ValueError
        try:
            before = path.lstat()
        except FileNotFoundError:
            return None
        if not stat.S_ISREG(before.st_mode):
            raise ValueError
        with path.open("rb") as stream:
            opened = os.fstat(stream.fileno())
            if not os.path.samestat(before, opened) or not stat.S_ISREG(opened.st_mode):
                raise ValueError
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        after = path.lstat()
        if (
            not os.path.samestat(before, after)
            or before.st_size != after.st_size
            or before.st_mtime_ns != after.st_mtime_ns
            or before.st_ctime_ns != after.st_ctime_ns
            or _normalize_win_path(path) != resolved
        ):
            raise ValueError
    except (OSError, RuntimeError, ValueError):
        raise StagingError("PRECONDITION_MISMATCH", "The target file could not be safely observed") from None
    return digest


class PersistentStagingStore:
    """Persist a preview until one caller claims it. Protect the DB directory as credential storage."""

    def __init__(self, db_path: Path, forbidden_worktrees: Sequence[Path] = ()) -> None:
        self._db_path = _normalize_win_path(db_path)
        self._forbidden_worktrees = tuple(_normalize_win_path(root) for root in forbidden_worktrees)
        self.ensure_outside_worktree(None)
        self._lock = RLock()
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self._db_path, isolation_level=None, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        try:
            self._conn.execute("PRAGMA busy_timeout=5000")
            mode = self._conn.execute("PRAGMA journal_mode=WAL").fetchone()
            if mode is None or mode[0] != "wal":
                raise StagingError("STAGING_UNAVAILABLE", "Staging storage requires SQLite WAL mode")
            self._conn.execute("PRAGMA synchronous=FULL")
            self._conn.execute("PRAGMA secure_delete=ON")
            self._conn.execute(_SCHEMA)
            cols = {
                row["name"] for row in self._conn.execute("PRAGMA table_info(staging)").fetchall()
            }
            if "authority_mode" not in cols:
                self._conn.execute(
                    "ALTER TABLE staging ADD COLUMN authority_mode TEXT NOT NULL DEFAULT 'shadow'"
                )
        except BaseException:
            self._conn.close()
            raise

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def ensure_outside_worktree(self, worktree_root: Path | None) -> None:
        forbidden = self._forbidden_worktrees
        if worktree_root is not None:
            forbidden += (worktree_root,)
        for root in forbidden:
            assert_staging_outside_worktree(self._db_path, root)
            for suffix in ("-wal", "-shm", "-journal"):
                assert_staging_outside_worktree(self._db_path.with_name(self._db_path.name + suffix), root)

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield self._conn
                self._conn.commit()
            except BaseException:
                self._conn.rollback()
                raise

    @staticmethod
    def _transition(
        conn: sqlite3.Connection,
        staging_id: str,
        *,
        old: StagingStatus,
        new: StagingStatus,
        now: float,
        last_error: str | None = None,
    ) -> None:
        cursor = conn.execute(
            "UPDATE staging SET status = ?, updated_at_utc = ?, last_error = ?, broker_approval = '' "
            "WHERE staging_id = ? AND status = ?",
            (new, now, last_error, staging_id, old),
        )
        if cursor.rowcount != 1:
            raise StagingError("STAGING_UNAVAILABLE", "Staging handle is unknown or already consumed")

    def stage(
        self,
        *,
        staging_id: str,
        idempotency_key: str,
        worktree_id: str,
        workspace_id: str,
        authority_epoch: int,
        confirm_name: str,
        target_path: str | Path | None,
        args_digest: str,
        precondition_sha256: str | None,
        post_state_sha256: str | None,
        broker_approval: str,
        ttl_s: float = 300,
        worktree_root: Path | None = None,
        authority_mode: str = "shadow",
    ) -> PersistentStagingRecord:
        self.ensure_outside_worktree(worktree_root)
        if not math.isfinite(ttl_s) or ttl_s <= 0 or not broker_approval:
            raise StagingError("STAGING_INVALID", "Staging requires a positive TTL and a broker approval")
        eff_auth_mode = str(authority_mode or "shadow")
        target = _target_path(target_path, worktree_root)
        target_text = str(target) if target is not None else None
        with self._transaction() as conn:
            now = time.time()
            expires = now + ttl_s
            cursor = conn.execute(
                "INSERT INTO staging (staging_id, idempotency_key, worktree_id, workspace_id, authority_epoch, "
                "confirm_name, target_path, args_digest, precondition_sha256, post_state_sha256, status, "
                "created_at_utc, expires_at_utc, updated_at_utc, broker_approval, authority_mode) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'STAGED', ?, ?, ?, ?, ?) "
                "ON CONFLICT (workspace_id, idempotency_key) DO NOTHING",
                (staging_id, idempotency_key, worktree_id, workspace_id, authority_epoch, confirm_name,
                 target_text, args_digest, precondition_sha256, post_state_sha256, now, expires, now,
                 broker_approval, eff_auth_mode),
            )
            if cursor.rowcount != 1:
                raise StagingError("STAGING_IDEMPOTENCY_CONFLICT", "A preview already used this idempotency key")
        return PersistentStagingRecord(
            staging_id, idempotency_key, worktree_id, workspace_id, authority_epoch, confirm_name, target_text,
            args_digest, precondition_sha256, post_state_sha256, "STAGED", now, expires, now, "", None, eff_auth_mode,
        )

    def claim_for_commit(
        self,
        staging_id: str,
        *,
        worktree_id: str,
        workspace_id: str,
        authority_epoch: int,
        confirm_name: str,
        target_path: str | Path | None,
        args_digest: str,
        worktree_root: Path | None = None,
        authority_mode: str | None = None,
    ) -> PersistentStagingRecord:
        self.ensure_outside_worktree(worktree_root)
        target = _target_path(target_path, worktree_root)
        target_text = str(target) if target is not None else None
        with self._transaction() as conn:
            row = conn.execute("SELECT * FROM staging WHERE staging_id = ?", (staging_id,)).fetchone()
            if row is None or row["status"] != "STAGED":
                raise StagingError("STAGING_UNAVAILABLE", "Staging handle is unknown or already consumed")
            record = PersistentStagingRecord(**dict(row))
            now = time.time()
            if not record.created_at_utc <= now < record.expires_at_utc:
                error = StagingError("STAGING_UNAVAILABLE", "Staging handle has expired")
                status: StagingStatus = "EXPIRED"
            elif authority_mode == "enforce" and record.authority_mode != "enforce":
                raise StagingError(
                    "STAGING_MODE_MISMATCH",
                    "Staging handle was created under non-ENFORCE authority_mode",
                )
            elif (
                record.worktree_id != worktree_id or record.workspace_id != workspace_id
                or record.authority_epoch != authority_epoch or record.confirm_name != confirm_name
                or record.target_path != target_text or record.args_digest != args_digest
            ):
                raise StagingError("PERMIT_BINDING_MISMATCH", "Confirmation does not match the staged effect")
            else:
                status = "ABORTED"
                error = StagingError("PRECONDITION_MISMATCH", "The target file changed after preview")
                try:
                    current_sha256 = snapshot_target_sha256(target, worktree_root)
                except StagingError as exc:
                    error = exc
                else:
                    now = time.time()
                    if not record.created_at_utc <= now < record.expires_at_utc:
                        status = "EXPIRED"
                        error = StagingError("STAGING_UNAVAILABLE", "Staging handle has expired")
                    elif current_sha256 == record.precondition_sha256 and record.broker_approval:
                        self._transition(conn, staging_id, old="STAGED", new="COMMITTING", now=now)
                        return replace(record, status="COMMITTING", updated_at_utc=now)
            self._transition(conn, staging_id, old="STAGED", new=status, now=now, last_error=error.code)
        # Commit the terminal state before returning the refusal to the caller.
        raise error

    def mark_committed(self, staging_id: str) -> None:
        with self._transaction() as conn:
            self._transition(conn, staging_id, old="COMMITTING", new="COMMITTED", now=time.time())

    def mark_aborted(self, staging_id: str) -> None:
        with self._transaction() as conn:
            self._transition(
                conn, staging_id, old="COMMITTING", new="ABORTED", now=time.time(), last_error="CONFIRM_ABORTED",
            )

    def recover_stale_committing(self, max_age_s: float = 300) -> int:
        """Call on startup with an age threshold suitable for the deployment's in-flight calls."""
        if not math.isfinite(max_age_s) or max_age_s < 0:
            raise ValueError("Recovery age must be finite and nonnegative")
        with self._transaction() as conn:
            now = time.time()
            rows = conn.execute(
                "SELECT staging_id FROM staging WHERE status = 'COMMITTING' AND updated_at_utc <= ?",
                (now - max_age_s,),
            ).fetchall()
            for row in rows:
                self._transition(
                    conn, row["staging_id"], old="COMMITTING", new="ABORTED", now=now,
                    last_error="STALE_COMMITTING",
                )
            return len(rows)

    def export_manifest(self, staging_id: str) -> dict[str, object] | None:
        columns = ", ".join(item.name for item in fields(PersistentStagingRecord) if item.name != "broker_approval")
        with self._lock:
            row = self._conn.execute(f"SELECT {columns} FROM staging WHERE staging_id = ?", (staging_id,)).fetchone()
            return None if row is None else dict(row)

    def get_by_idempotency(self, workspace_id: str, idempotency_key: str) -> PersistentStagingRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM staging WHERE workspace_id = ? AND idempotency_key = ?", (workspace_id, idempotency_key),
            ).fetchone()
            if row is None:
                return None
            metadata = dict(row)
            metadata["broker_approval"] = ""
            return PersistentStagingRecord(**metadata)
