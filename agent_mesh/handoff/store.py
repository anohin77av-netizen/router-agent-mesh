"""SQLite persistence for handoff bindings and sessions."""

from __future__ import annotations

from contextlib import closing
import json
from pathlib import Path
import sqlite3
import time
from typing import Any, Callable

from ..events import redact_secrets
from ..session_modes import (
    validate_session_id,
)
from .models import (
    HandoffConflictError,
    HandoffWorkspaceError,
    HandoffNotFoundError,
    HandoffValidationError,
    HandoffRequest,
    _row_get,
    _session_key,
)


_HANDOFF_BINDING_MIGRATIONS: tuple[tuple[str, str], ...] = (
    ("operation", "TEXT NOT NULL DEFAULT 'start'"),
    ("target_session_id", "TEXT"),
    ("parent_session_id", "TEXT"),
    ("delivery_state", "TEXT NOT NULL DEFAULT 'accepted'"),
    ("on_busy", "TEXT NOT NULL DEFAULT 'reject'"),
    ("queue_expires_at", "REAL"),
    ("provider_dedup_guaranteed", "INTEGER NOT NULL DEFAULT 0"),
    ("sending_started_at", "REAL"),
    ("delivered_at", "REAL"),
    ("delivery_confirmed", "INTEGER NOT NULL DEFAULT 0"),
    ("delivery_message_id", "TEXT"),
    ("completed_at", "REAL"),
    ("launch_profile", "TEXT"),
    ("cwd", "TEXT"),
    ("prompt_text", "TEXT"),
    ("reconcile_reason", "TEXT"),
)


class HandoffStoreMixin:
    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=10000")
        return conn

    def _init_db(self) -> None:
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute(
                    """
                    CREATE TABLE IF NOT EXISTS handoff_bindings (
                        ingress_handoff_id TEXT PRIMARY KEY,
                        idempotency_key TEXT NOT NULL UNIQUE,
                        payload_sha256 TEXT NOT NULL,
                        mesh_task_id TEXT NOT NULL UNIQUE,
                        workspace_id TEXT NOT NULL,
                        source_surface TEXT NOT NULL,
                        browser_conversation_id TEXT,
                        agent_session_id TEXT,
                        agent TEXT NOT NULL,
                        status TEXT NOT NULL,
                        result_json TEXT,
                        error_cause TEXT,
                        created_at REAL NOT NULL,
                        updated_at REAL NOT NULL
                    )
                    """
                )
                existing_cols = {
                    row["name"] for row in db.execute("PRAGMA table_info(handoff_bindings)").fetchall()
                }
                for col_name, col_def in _HANDOFF_BINDING_MIGRATIONS:
                    if col_name not in existing_cols:
                        db.execute(f"ALTER TABLE handoff_bindings ADD COLUMN {col_name} {col_def}")
                db.execute(
                    "CREATE INDEX IF NOT EXISTS idx_handoff_ws ON handoff_bindings (workspace_id, updated_at DESC)"
                )
                db.execute(
                    """
                    CREATE TABLE IF NOT EXISTS mesh_sessions (
                        session_key TEXT PRIMARY KEY,
                        provider_session_id TEXT NOT NULL,
                        workspace_id TEXT NOT NULL,
                        agent TEXT NOT NULL,
                        launch_profile TEXT NOT NULL,
                        cwd TEXT NOT NULL,
                        parent_session_id TEXT,
                        created_by_task_id TEXT NOT NULL,
                        last_task_id TEXT NOT NULL,
                        status TEXT NOT NULL DEFAULT 'active',
                        created_at REAL NOT NULL,
                        updated_at REAL NOT NULL,
                        UNIQUE(workspace_id, agent, provider_session_id)
                    )
                    """
                )
                db.execute(
                    "CREATE INDEX IF NOT EXISTS idx_mesh_sessions_ws ON mesh_sessions (workspace_id, updated_at DESC)"
                )
                db.execute(
                    "CREATE INDEX IF NOT EXISTS idx_mesh_sessions_pid ON mesh_sessions (provider_session_id)"
                )
                db.execute("COMMIT")
            except BaseException:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                raise

    @staticmethod
    def _session_row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "provider_session_id": row["provider_session_id"],
            "workspace_id": row["workspace_id"],
            "agent": row["agent"],
            "launch_profile": row["launch_profile"],
            "cwd": row["cwd"],
            "parent_session_id": row["parent_session_id"],
            "created_by_task_id": row["created_by_task_id"],
            "last_task_id": row["last_task_id"],
            "status": row["status"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def register_session(
        self,
        *,
        workspace_id: str,
        agent: str,
        provider_session_id: str,
        cwd: str | Path,
        launch_profile: str = "",
        parent_session_id: str | None = None,
        task_id: str = "external",
    ) -> dict[str, Any]:
        if not workspace_id or not workspace_id.strip():
            raise HandoffValidationError("workspace_id is required")
        agent_key = (agent or "").lower().strip()
        if not agent_key:
            raise HandoffValidationError("agent is required")
        try:
            clean_sid = validate_session_id(provider_session_id)
        except ValueError as exc:
            raise HandoffValidationError(str(exc)) from exc
        resolved_cwd = Path(cwd).resolve()
        if (
            not resolved_cwd.exists()
            or not resolved_cwd.is_dir()
            or not any(resolved_cwd.is_relative_to(root) for root in self._allowed_workspace_roots())
        ):
            raise HandoffValidationError(f"cwd must exist inside workspace {self.workspace}")
        clean_parent: str | None = None
        if parent_session_id:
            try:
                clean_parent = validate_session_id(parent_session_id)
            except ValueError as exc:
                raise HandoffValidationError(str(exc)) from exc

        now = time.time()
        s_key = _session_key(workspace_id, agent_key, clean_sid)
        eff_profile = launch_profile or agent_key
        with self._lock:
            with closing(self._connect()) as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    other = db.execute(
                        "SELECT * FROM mesh_sessions WHERE provider_session_id = ? AND workspace_id != ? LIMIT 1",
                        (clean_sid, workspace_id),
                    ).fetchone()
                    if other is not None:
                        db.execute("ROLLBACK")
                        raise HandoffWorkspaceError("session already bound to another workspace")
                    db.execute(
                        """
                        INSERT INTO mesh_sessions (
                            session_key, provider_session_id, workspace_id, agent,
                            launch_profile, cwd, parent_session_id,
                            created_by_task_id, last_task_id, status, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)
                        ON CONFLICT(session_key) DO UPDATE SET
                            launch_profile = excluded.launch_profile,
                            cwd = excluded.cwd,
                            parent_session_id = COALESCE(mesh_sessions.parent_session_id, excluded.parent_session_id),
                            last_task_id = excluded.last_task_id,
                            status = 'active',
                            updated_at = excluded.updated_at
                        """,
                        (
                            s_key,
                            clean_sid,
                            workspace_id,
                            agent_key,
                            eff_profile,
                            str(resolved_cwd),
                            clean_parent,
                            task_id,
                            task_id,
                            now,
                            now,
                        ),
                    )
                    row = db.execute(
                        "SELECT * FROM mesh_sessions WHERE session_key = ?",
                        (s_key,),
                    ).fetchone()
                    db.execute("COMMIT")
                except BaseException:
                    if db.in_transaction:
                        db.execute("ROLLBACK")
                    raise
        assert row is not None
        return self._session_row_to_dict(row)

    def get_session(
        self,
        provider_session_id: str,
        *,
        workspace_id: str,
        agent: str | None = None,
    ) -> dict[str, Any]:
        if not workspace_id or not workspace_id.strip():
            raise HandoffValidationError("workspace_id is required")
        try:
            clean_sid = validate_session_id(provider_session_id)
        except ValueError as exc:
            raise HandoffValidationError(str(exc)) from exc
        agent_key = agent.lower().strip() if agent else None
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT * FROM mesh_sessions WHERE provider_session_id = ?",
                (clean_sid,),
            ).fetchall()
        if not rows:
            raise HandoffNotFoundError(f"session not found: {clean_sid}")
        ws_rows = [r for r in rows if r["workspace_id"] == workspace_id]
        if not ws_rows:
            raise HandoffWorkspaceError("session workspace access denied")
        if agent_key:
            matched = [r for r in ws_rows if r["agent"] == agent_key]
            if not matched:
                raise HandoffValidationError(
                    f"session {clean_sid!r} belongs to agent {ws_rows[0]['agent']!r}, not {agent_key!r}"
                )
            return self._session_row_to_dict(matched[0])
        return self._session_row_to_dict(ws_rows[0])

    def list_sessions(
        self,
        workspace_id: str,
        *,
        agent: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        if not workspace_id or not workspace_id.strip():
            raise HandoffValidationError("workspace_id is required")
        with closing(self._connect()) as db:
            if agent:
                rows = db.execute(
                    "SELECT * FROM mesh_sessions WHERE workspace_id = ? AND agent = ? ORDER BY updated_at DESC LIMIT ?",
                    (workspace_id, agent.lower().strip(), int(limit)),
                ).fetchall()
            else:
                rows = db.execute(
                    "SELECT * FROM mesh_sessions WHERE workspace_id = ? ORDER BY updated_at DESC LIMIT ?",
                    (workspace_id, int(limit)),
                ).fetchall()
        return [self._session_row_to_dict(r) for r in rows]

    def _row_to_receipt(
        self,
        row: sqlite3.Row,
        *,
        deduplicated: bool = False,
        include_task: bool = True,
    ) -> dict[str, Any]:
        mesh_task_id = str(row["mesh_task_id"])
        task = self.task_service.get_task(mesh_task_id) if include_task else None
        result_obj = json.loads(row["result_json"]) if row["result_json"] else None
        agent_sid = row["agent_session_id"]
        receipt: dict[str, Any] = {
            "ingress_handoff_id": row["ingress_handoff_id"],
            "idempotency_key": row["idempotency_key"],
            "mesh_task_id": mesh_task_id,
            "workspace_id": row["workspace_id"],
            "source_surface": row["source_surface"],
            "browser_conversation_id": row["browser_conversation_id"],
            "agent_session_id": agent_sid,
            "provider_session_id": agent_sid,
            "agent": row["agent"],
            "operation": _row_get(row, "operation", "start") or "start",
            "target_session_id": _row_get(row, "target_session_id"),
            "parent_session_id": _row_get(row, "parent_session_id"),
            "launch_profile": _row_get(row, "launch_profile"),
            "cwd": _row_get(row, "cwd"),
            "delivery_state": _row_get(row, "delivery_state") or row["status"],
            "on_busy": _row_get(row, "on_busy", "reject") or "reject",
            "queue_expires_at": _row_get(row, "queue_expires_at"),
            "provider_dedup_guaranteed": bool(_row_get(row, "provider_dedup_guaranteed", 0)),
            "sending_started_at": _row_get(row, "sending_started_at"),
            "delivered_at": _row_get(row, "delivered_at"),
            "delivery_confirmed": bool(_row_get(row, "delivery_confirmed", 0)),
            "delivery_message_id": _row_get(row, "delivery_message_id"),
            "completed_at": _row_get(row, "completed_at"),
            "reconcile_reason": _row_get(row, "reconcile_reason"),
            "status": row["status"],
            "deduplicated": deduplicated,
            "result": result_obj,
            "error_cause": row["error_cause"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }
        if task is not None:
            receipt["mesh_state"] = task.get("state")
            receipt["mesh_outcome"] = task.get("outcome")
            receipt["cli_exit"] = task.get("cli_exit")
            receipt["stop_confirmed"] = bool(task.get("stop_confirmed"))
            receipt["cleanup_state"] = task.get("cleanup_state")
            attempt = task.get("attempt") or {}
            receipt["attempt_nonce"] = attempt.get("nonce")
            receipt["job_name"] = attempt.get("job_name")
        return redact_secrets(receipt)

    def _load_binding(self, ingress_handoff_id: str, *, workspace_id: str) -> sqlite3.Row:
        if not workspace_id or not workspace_id.strip():
            raise HandoffValidationError("workspace_id is required")
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT * FROM handoff_bindings WHERE ingress_handoff_id = ?",
                (ingress_handoff_id,),
            ).fetchone()
        if row is None:
            raise HandoffNotFoundError(f"handoff not found: {ingress_handoff_id}")
        if row["workspace_id"] != workspace_id:
            raise HandoffWorkspaceError("workspace access denied")
        return row

    def _find_binding_by_key(self, idempotency_key: str) -> sqlite3.Row | None:
        with closing(self._connect()) as db:
            return db.execute(
                "SELECT * FROM handoff_bindings WHERE idempotency_key = ?",
                (idempotency_key,),
            ).fetchone()

    def _validate_existing_binding(
        self,
        existing: sqlite3.Row,
        req: HandoffRequest,
        payload_sha: str,
    ) -> None:
        if existing["workspace_id"] != req.workspace_id:
            raise HandoffWorkspaceError("workspace access denied for idempotency_key")
        if existing["payload_sha256"] != payload_sha:
            raise HandoffConflictError(
                f"idempotency_key conflict for {req.idempotency_key!r}: payload differs"
            )

    def _mark_binding_sending(self, ingress_handoff_id: str) -> float:
        now = time.time()
        with self._lock:
            with closing(self._connect()) as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute(
                    """
                    UPDATE handoff_bindings
                       SET status = 'running',
                           delivery_state = 'sending',
                           sending_started_at = COALESCE(sending_started_at, ?),
                           updated_at = ?
                     WHERE ingress_handoff_id = ?
                    """,
                    (now, now, ingress_handoff_id),
                )
                db.execute("COMMIT")
        return now

    def _mark_binding_waiting(self, ingress_handoff_id: str) -> None:
        now = time.time()
        with self._lock:
            with closing(self._connect()) as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute(
                    """
                    UPDATE handoff_bindings
                       SET status = 'running',
                           delivery_state = 'waiting_for_session',
                           sending_started_at = NULL,
                           updated_at = ?
                     WHERE ingress_handoff_id = ?
                    """,
                    (now, ingress_handoff_id),
                )
                db.execute("COMMIT")

    def _mark_delivered_cb(
        self, ingress_handoff_id: str
    ) -> Callable[[str | None, dict[str, Any] | None], None]:
        def _on_delivered(message_id: str | None, _meta: dict[str, Any] | None = None) -> None:
            now = time.time()
            with self._lock:
                with closing(self._connect()) as db:
                    db.execute("BEGIN IMMEDIATE")
                    db.execute(
                        """
                        UPDATE handoff_bindings
                           SET delivery_state = 'delivered',
                               delivery_confirmed = 1,
                               delivered_at = COALESCE(delivered_at, ?),
                               delivery_message_id = COALESCE(?, delivery_message_id),
                               updated_at = ?
                         WHERE ingress_handoff_id = ?
                        """,
                        (now, message_id, now, ingress_handoff_id),
                    )
                    db.execute("COMMIT")

        return _on_delivered

    def _finish_binding_and_task(
        self,
        *,
        ingress_handoff_id: str,
        mesh_task_id: str,
        final_status: str,
        delivery_state: str,
        final_result: dict[str, Any] | None = None,
        final_error: str | None = None,
        agent_session_id: str | None = None,
        parent_session_id: str | None = None,
        delivery_confirmed: int | None = None,
        delivered_at: float | None = None,
        delivery_message_id: str | None = None,
        completed_at: float | None = None,
        reconcile_reason: str | None = None,
        cli_exit: int | None = None,
        envelope_valid: bool = False,
        cleanup_verified: bool = False,
        defer_task_finish: bool = False,
    ) -> None:
        if not defer_task_finish:
            task_state = (
                "canceled"
                if final_status == "canceled"
                else ("completed" if final_status == "completed" else "failed")
            )
            cur_task = self.task_service.get_task(mesh_task_id) or {}
            if cur_task.get("outcome") not in {"completed", "failed", "canceled"}:
                self.task_service.finish_task(
                    mesh_task_id,
                    state=task_state,
                    artifact={"handoff_result": final_result, "status": final_status},
                    transport_status="ok" if final_status == "completed" else "error",
                    cli_exit=cli_exit,
                    envelope_valid=envelope_valid,
                    error_cause=final_error,
                    cleanup_verified=cleanup_verified,
                )

        now = time.time()
        with self._lock:
            with closing(self._connect()) as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute(
                    """
                    UPDATE handoff_bindings
                       SET status = ?,
                           delivery_state = ?,
                           result_json = COALESCE(?, result_json),
                           error_cause = ?,
                           agent_session_id = COALESCE(?, agent_session_id),
                           parent_session_id = COALESCE(?, parent_session_id),
                           delivery_confirmed = COALESCE(?, delivery_confirmed),
                           delivered_at = COALESCE(?, delivered_at),
                           delivery_message_id = COALESCE(?, delivery_message_id),
                           completed_at = COALESCE(?, completed_at),
                           reconcile_reason = COALESCE(?, reconcile_reason),
                           updated_at = ?
                     WHERE ingress_handoff_id = ?
                    """,
                    (
                        final_status,
                        delivery_state,
                        json.dumps(final_result, ensure_ascii=False) if final_result is not None else None,
                        final_error,
                        agent_session_id,
                        parent_session_id,
                        delivery_confirmed,
                        delivered_at,
                        delivery_message_id,
                        completed_at,
                        reconcile_reason,
                        now,
                        ingress_handoff_id,
                    ),
                )
                db.execute("COMMIT")
