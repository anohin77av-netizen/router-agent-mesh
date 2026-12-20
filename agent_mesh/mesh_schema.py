"""Transactional version gate for additive board schemas, including legacy databases."""
from __future__ import annotations

import sqlite3

_TABLES = {
    "forum_checks": ("project topic task checker seq digest passed exit_code checked", "project task"),
    "forum_run_activity": ("run project agent finished outcome stall first_token_s max_gap_s events duration_s", "run"),
    "stage_kit_digests": ("agent_id rev digest", "agent_id rev"),
}
_GUARD = """CREATE TRIGGER mesh_verify_guard BEFORE UPDATE OF state ON forum_tasks
WHEN NEW.state='verify' AND EXISTS (
 SELECT 1 FROM forum_checks c WHERE c.project=OLD.project AND c.task=OLD.task AND
 (OLD.state IS NOT 'result' OR c.topic IS NOT OLD.topic OR c.seq IS NOT OLD.latest
  OR c.digest IS NOT OLD.sha256 OR c.passed IS NOT 1))
BEGIN SELECT RAISE(ABORT,'independent_check_required'); END"""


class SchemaError(RuntimeError):
    pass


def _validate(db: sqlite3.Connection, table: str) -> None:
    required, pk = _TABLES[table]
    cols = list(db.execute(f"PRAGMA table_info({table})"))
    keys = [c[1] for c in sorted(cols, key=lambda x: x[5]) if c[5]]
    if not set(required.split()) <= {c[1] for c in cols} or keys != pk.split():
        raise SchemaError(f"incompatible or missing {table}, restore a verified backup")
    if table == "forum_checks":
        trigger = db.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name='mesh_verify_guard'").fetchone()
        if not trigger or trigger[0] != _GUARD:
            raise SchemaError("missing or changed verify guard")


def ensure_schema(db: sqlite3.Connection, table: str, ddl: str) -> None:
    """Never recreate a missing versioned checks table as empty."""
    if table not in _TABLES:
        raise SchemaError("unknown component")
    with_version = db.execute("SELECT 1 FROM sqlite_master WHERE name='mesh_schema_versions'").fetchone()
    if with_version:
        row = db.execute("SELECT version FROM mesh_schema_versions WHERE component=?", (table,)).fetchone()
        if row:
            if row[0] != 1:
                raise SchemaError(f"unsupported schema for {table}")
            _validate(db, table)
            return
    own = not db.in_transaction
    if own:
        db.execute("BEGIN IMMEDIATE")
    try:
        db.execute("CREATE TABLE IF NOT EXISTS mesh_schema_versions(component TEXT PRIMARY KEY, version INTEGER NOT NULL)")
        # Another process may have completed the migration while we waited.
        row = db.execute("SELECT version FROM mesh_schema_versions WHERE component=?", (table,)).fetchone()
        if not row:
            statement = ""
            for line in ddl.splitlines(keepends=True):
                statement += line
                if sqlite3.complete_statement(statement):
                    db.execute(statement)
                    statement = ""
            if statement.strip():
                raise SchemaError("incomplete schema")
            if table == "forum_checks":
                db.execute(_GUARD)
            db.execute("INSERT INTO mesh_schema_versions VALUES (?,1)", (table,))
        elif row[0] != 1:
            raise SchemaError(f"unsupported schema for {table}")
        _validate(db, table)
        if own:
            db.commit()
    except Exception:
        if own:
            db.rollback()
        raise
