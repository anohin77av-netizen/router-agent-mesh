"""Epoch-Fenced Resource Leases with Canonical Path Normalization.

Supports:
- Canonical path keys (normcase + realpath) preventing case/symlink bypass.
- Monotonically increasing fencing tokens (Lamport timestamps) to fence stale writers.
- Multiprocess-safe SQLite WAL locking.
"""

from __future__ import annotations

import os
from contextlib import closing
from pathlib import Path
import sqlite3
import threading
import time

from .bus_config import state_dir


def canonical_resource_key(path: str | Path) -> str:
    """Returns lowercased realpath string to prevent alias collisions on Windows."""
    return os.path.normcase(os.path.realpath(str(path)))


class StaleFencingTokenError(Exception):
    """Raised when an operation is attempted with an outdated fencing token."""


class ResourceLockedError(Exception):
    """Raised when a resource cannot be acquired because it is actively held."""


class FileLeaseTable:
    """Tracks resource leases and monotonic fencing epochs in SQLite WAL."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self.db_path = (Path(db_path) if db_path else (state_dir() / "file_leases.sqlite3")).resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_db()

    def _init_db(self) -> None:
        with closing(sqlite3.connect(self.db_path, timeout=10)) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA busy_timeout=10000")
            db.execute("""
                CREATE TABLE IF NOT EXISTS resource_leases (
                    resource_key TEXT PRIMARY KEY,
                    raw_path TEXT NOT NULL,
                    owner TEXT NOT NULL,
                    fencing_token INTEGER NOT NULL,
                    acquired_at REAL NOT NULL,
                    lease_until REAL NOT NULL
                )
            """)
            db.execute("""
                CREATE TABLE IF NOT EXISTS fencing_counter (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT
                )
            """)
            db.commit()

    def acquire_lease(self, resource_path: str | Path, owner: str, ttl_s: float = 60.0) -> int:
        if ttl_s <= 0:
            raise ValueError("ttl_s must be positive")
        key = canonical_resource_key(resource_path)
        now = time.time()
        lease_until = now + ttl_s

        with self._lock:
            with closing(sqlite3.connect(self.db_path, timeout=10)) as db, db:
                db.execute("PRAGMA busy_timeout=10000")
                db.execute("BEGIN IMMEDIATE")
                row = db.execute(
                    "SELECT owner, fencing_token, lease_until FROM resource_leases WHERE resource_key = ?",
                    (key,),
                ).fetchone()

                if row and row[0] != owner and float(row[2]) > now:
                    return 0  # Actively held by another owner

                # Monotonically increment fencing counter
                cur = db.execute("INSERT INTO fencing_counter DEFAULT VALUES")
                token = int(cur.lastrowid)

                db.execute(
                    """
                    INSERT INTO resource_leases (resource_key, raw_path, owner, fencing_token, acquired_at, lease_until)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(resource_key) DO UPDATE SET
                        owner=excluded.owner,
                        fencing_token=excluded.fencing_token,
                        acquired_at=excluded.acquired_at,
                        lease_until=excluded.lease_until
                    """,
                    (key, str(resource_path), owner, token, now, lease_until),
                )
                db.commit()
                return token

    def verify_lease_for_write(self, resource_path: str | Path, owner: str, fencing_token: int) -> bool:
        key = canonical_resource_key(resource_path)
        now = time.time()

        with closing(sqlite3.connect(self.db_path, timeout=10)) as db, db:
            db.execute("PRAGMA busy_timeout=10000")
            row = db.execute(
                "SELECT owner, fencing_token, lease_until FROM resource_leases WHERE resource_key = ?",
                (key,),
            ).fetchone()

            if not row:
                raise StaleFencingTokenError(f"No active lease found for {resource_path}")

            curr_owner, curr_token, curr_until = row[0], int(row[1]), float(row[2])

            if now >= curr_until:
                raise StaleFencingTokenError(f"Lease for {resource_path} has expired")

            if curr_owner != owner:
                raise StaleFencingTokenError(f"Lease is held by '{curr_owner}', not '{owner}'")

            if fencing_token != curr_token:
                raise StaleFencingTokenError(
                    f"Stale fencing token {fencing_token} != current active token {curr_token}"
                )

            return True

    def release_lease(self, resource_path: str | Path, owner: str, fencing_token: int) -> bool:
        key = canonical_resource_key(resource_path)
        with self._lock:
            with closing(sqlite3.connect(self.db_path, timeout=10)) as db, db:
                db.execute("PRAGMA busy_timeout=10000")
                cur = db.execute(
                    "DELETE FROM resource_leases WHERE resource_key = ? AND owner = ? AND fencing_token = ?",
                    (key, owner, fencing_token),
                )
                db.commit()
                return cur.rowcount > 0

    def expire_leases(self, now: float | None = None) -> int:
        cur_time = now if now is not None else time.time()
        with self._lock:
            with closing(sqlite3.connect(self.db_path, timeout=10)) as db, db:
                db.execute("PRAGMA busy_timeout=10000")
                cur = db.execute(
                    "DELETE FROM resource_leases WHERE lease_until <= ?",
                    (cur_time,),
                )
                db.commit()
                return cur.rowcount
