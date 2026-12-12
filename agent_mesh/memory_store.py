"""Provenance Memory Store with Optimistic CAS Revisions and FTS Search.

Supports:
- Verified vs unverified fact separation (untrusted until proven with artifact hash).
- Optimistic CAS revisions (RevisionConflictError).
- Full audit history of fact revisions (fact_history).
- FTS5 full-text indexing with transparent LIKE fallback.
"""

from __future__ import annotations

import hashlib
from contextlib import closing
from pathlib import Path
import secrets
import sqlite3
import threading
import time
from typing import Any

from .bus_config import state_dir


class RevisionConflictError(Exception):
    """Raised when updating a fact whose current revision does not match expected_revision."""


class ProvenanceMemoryStore:
    """Persistent fact storage with CAS revisions and verification provenance."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self.db_path = (Path(db_path) if db_path else (state_dir() / "memory_store.sqlite3")).resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.has_fts = False
        self._init_db()

    def _init_db(self) -> None:
        with closing(sqlite3.connect(self.db_path, timeout=10)) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA busy_timeout=10000")
            db.execute("""
                CREATE TABLE IF NOT EXISTS facts (
                    fact_id TEXT PRIMARY KEY,
                    scope TEXT NOT NULL,
                    key TEXT NOT NULL,
                    content TEXT NOT NULL,
                    author TEXT NOT NULL,
                    source_artifact TEXT,
                    artifact_sha256 TEXT,
                    provenance TEXT NOT NULL,
                    verification_status TEXT NOT NULL,
                    revision INTEGER NOT NULL DEFAULT 1,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    expires_at REAL,
                    UNIQUE(scope, key)
                )
            """)
            db.execute("CREATE INDEX IF NOT EXISTS idx_facts_scope_key ON facts(scope, key)")
            db.execute("CREATE INDEX IF NOT EXISTS idx_facts_status ON facts(verification_status)")
            db.execute("""
                CREATE TABLE IF NOT EXISTS fact_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    fact_id TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    key TEXT NOT NULL,
                    content TEXT NOT NULL,
                    author TEXT NOT NULL,
                    source_artifact TEXT,
                    artifact_sha256 TEXT,
                    provenance TEXT NOT NULL,
                    verification_status TEXT NOT NULL,
                    revision INTEGER NOT NULL,
                    updated_at REAL NOT NULL
                )
            """)
            try:
                db.execute("""
                    CREATE VIRTUAL TABLE IF NOT EXISTS facts_fts USING fts5(
                        scope, key, content, tokenize='unicode61'
                    )
                """)
                self.has_fts = True
            except sqlite3.OperationalError:
                self.has_fts = False
            db.commit()

    def _verify_status(
        self,
        provenance: str,
        source_artifact: str | None,
        artifact_sha256: str | None,
    ) -> str:
        if source_artifact and artifact_sha256:
            p = Path(source_artifact)
            if p.is_file():
                try:
                    h = hashlib.sha256(p.read_bytes()).hexdigest()
                    if h.lower() == artifact_sha256.lower():
                        return "verified"
                except Exception:
                    pass
        return "unverified"

    def put_fact(
        self,
        scope: str,
        key: str,
        content: str,
        author: str,
        *,
        provenance: str = "agent_reported",
        source_artifact: str | None = None,
        artifact_sha256: str | None = None,
        expected_revision: int | None = None,
        ttl_s: float | None = None,
    ) -> dict[str, Any]:
        now = time.time()
        expires_at = now + ttl_s if ttl_s is not None else None
        v_status = self._verify_status(provenance, source_artifact, artifact_sha256)

        with self._lock:
            with closing(sqlite3.connect(self.db_path, timeout=10)) as db, db:
                db.execute("PRAGMA busy_timeout=10000")
                row = db.execute(
                    """
                    SELECT fact_id, revision, content, author, source_artifact, artifact_sha256,
                           provenance, verification_status
                    FROM facts WHERE scope = ? AND key = ?
                    """,
                    (scope, key),
                ).fetchone()

                if row:
                    fact_id, cur_rev = row[0], int(row[1])
                    if expected_revision is not None and cur_rev != expected_revision:
                        raise RevisionConflictError(
                            f"Revision conflict on ({scope}, {key}): expected {expected_revision}, current is {cur_rev}"
                        )

                    # Archive current revision to fact_history
                    db.execute(
                        """
                        INSERT INTO fact_history (
                            fact_id, scope, key, content, author, source_artifact,
                            artifact_sha256, provenance, verification_status, revision, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (fact_id, scope, key, row[2], row[3], row[4], row[5], row[6], row[7], cur_rev, now),
                    )

                    new_rev = cur_rev + 1
                    db.execute(
                        """
                        UPDATE facts SET
                            content = ?, author = ?, source_artifact = ?, artifact_sha256 = ?,
                            provenance = ?, verification_status = ?, revision = ?, updated_at = ?, expires_at = ?
                        WHERE fact_id = ?
                        """,
                        (content, author, source_artifact, artifact_sha256, provenance, v_status, new_rev, now, expires_at, fact_id),
                    )
                else:
                    if expected_revision is not None and expected_revision != 0:
                        raise RevisionConflictError(
                            f"Revision conflict on ({scope}, {key}): expected {expected_revision}, but fact does not exist"
                        )
                    fact_id = f"fact_{secrets.token_hex(8)}"
                    new_rev = 1
                    db.execute(
                        """
                        INSERT INTO facts (
                            fact_id, scope, key, content, author, source_artifact, artifact_sha256,
                            provenance, verification_status, revision, created_at, updated_at, expires_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (fact_id, scope, key, content, author, source_artifact, artifact_sha256, provenance, v_status, new_rev, now, now, expires_at),
                    )

                # Update FTS index if available
                if self.has_fts:
                    try:
                        db.execute("DELETE FROM facts_fts WHERE scope = ? AND key = ?", (scope, key))
                        db.execute(
                            "INSERT INTO facts_fts (scope, key, content) VALUES (?, ?, ?)",
                            (scope, key, content),
                        )
                    except Exception:
                        pass

                db.commit()

            return {
                "fact_id": fact_id,
                "scope": scope,
                "key": key,
                "content": content,
                "author": author,
                "source_artifact": source_artifact,
                "artifact_sha256": artifact_sha256,
                "provenance": provenance,
                "verification_status": v_status,
                "revision": new_rev,
                "created_at": now,
                "updated_at": now,
                "expires_at": expires_at,
            }

    def get_fact(self, scope: str, key: str) -> dict[str, Any] | None:
        with closing(sqlite3.connect(self.db_path, timeout=10)) as db, db:
            db.execute("PRAGMA busy_timeout=10000")
            row = db.execute(
                """
                SELECT fact_id, scope, key, content, author, source_artifact, artifact_sha256,
                       provenance, verification_status, revision, created_at, updated_at, expires_at
                FROM facts WHERE scope = ? AND key = ?
                """,
                (scope, key),
            ).fetchone()
            if not row:
                return None
            return {
                "fact_id": row[0],
                "scope": row[1],
                "key": row[2],
                "content": row[3],
                "author": row[4],
                "source_artifact": row[5],
                "artifact_sha256": row[6],
                "provenance": row[7],
                "verification_status": row[8],
                "revision": row[9],
                "created_at": row[10],
                "updated_at": row[11],
                "expires_at": row[12],
            }

    def search_facts(
        self,
        query: str,
        *,
        scope: str | None = None,
        verified_only: bool = False,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        with closing(sqlite3.connect(self.db_path, timeout=10)) as db, db:
            db.execute("PRAGMA busy_timeout=10000")
            results: list[dict[str, Any]] = []

            # Parameterized LIKE query works universally across all platforms
            sql = """
                SELECT fact_id, scope, key, content, author, source_artifact, artifact_sha256,
                       provenance, verification_status, revision, created_at, updated_at, expires_at
                FROM facts
                WHERE (content LIKE ? OR key LIKE ?)
            """
            params: list[Any] = [f"%{query}%", f"%{query}%"]
            if scope:
                sql += " AND scope = ?"
                params.append(scope)
            if verified_only:
                sql += " AND verification_status = 'verified'"
            sql += " ORDER BY updated_at DESC LIMIT ?"
            params.append(int(limit))

            rows = db.execute(sql, params).fetchall()
            for r in rows:
                results.append({
                    "fact_id": r[0],
                    "scope": r[1],
                    "key": r[2],
                    "content": r[3],
                    "author": r[4],
                    "source_artifact": r[5],
                    "artifact_sha256": r[6],
                    "provenance": r[7],
                    "verification_status": r[8],
                    "revision": r[9],
                    "created_at": r[10],
                    "updated_at": r[11],
                    "expires_at": r[12],
                })
            return results
