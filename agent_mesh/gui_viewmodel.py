"""Read-only observer ViewModel and SQLite projection adapter for Agent Mesh GUI-01.

Invariants:
- Strictly read-only: opens SQLite via URI `?mode=ro` with `PRAGMA query_only = ON`.
- Never instantiates mutating `TaskBook(path)`, never creates directories/tables/columns,
  never invokes reconciliation, Windows Job open/kill, or supervisor start/stop.
- Enforces allowlist projection and deep MK7 secret redaction (`owner_key`, tokens,
  headers, env, signing material).
- Keeps `state`, `outcome`, `cancel_requested`, `cleanup_state`, and `stop_confirmed`
  explicit and distinct; never upgrades UNKNOWN/error/input-required into success.
"""

from __future__ import annotations

from agent_mesh.safe_git import git_command, git_env

from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import threading
import time
from typing import Any, Sequence

from agent_mesh.gui.git_trust import (
    _GIT_FLAGS as _GIT_FLAGS,
    _MAX_GIT_CONFIG_BYTES as _MAX_GIT_CONFIG_BYTES,
    _UNSAFE_GIT_CONFIG_SECTIONS as _UNSAFE_GIT_CONFIG_SECTIONS,
    _WIN_DRIVE_REL_RE as _WIN_DRIVE_REL_RE,
    _git_config_has_unsafe_section as _git_config_has_unsafe_section,
    _git_env as _git_env,
    _git_marker as _git_marker,
    _has_unsafe_git_config as _has_unsafe_git_config,
    _is_link_or_reparse as _is_link_or_reparse,
    _is_unsafe_git_pointer as _is_unsafe_git_pointer,
    _trusted_worktree_root as _trusted_worktree_root,
    _worktree_is_trusted as _worktree_is_trusted,
)
from agent_mesh.gui.sanitization import (
    MAX_TEXT_FIELD_CHARS as MAX_TEXT_FIELD_CHARS,
    PaginationError as PaginationError,
    _SECRET_VALUE_RE as _SECRET_VALUE_RE,
    _SENSITIVE_KEY_PARTS as _SENSITIVE_KEY_PARTS,
    _is_sensitive_key as _is_sensitive_key,
    _owner_fingerprint as _owner_fingerprint,
    _scrub_string as _scrub_string,
    sanitize_for_observer as sanitize_for_observer,
    truncate_text as truncate_text,
)
from agent_mesh.gui.sqlite_readers import (
    CORE_V2_ADAPTER_VERSION as CORE_V2_ADAPTER_VERSION,
    CORE_V3_ADAPTER_VERSION as CORE_V3_ADAPTER_VERSION,
    LEGACY_ADAPTER_VERSION as LEGACY_ADAPTER_VERSION,
    _VALID_PROVENANCES as _VALID_PROVENANCES,
    _compute_display_status as _compute_display_status,
    _extract_artifact_refs as _extract_artifact_refs,
    _load_attempts_by_task_key as _load_attempts_by_task_key,
    _normalize_task_record as _normalize_task_record,
    _open_readonly_sqlite as _open_readonly_sqlite,
    _read_sanitized_profiles as _read_sanitized_profiles,
    _read_sessions_from_db as _read_sessions_from_db,
    _read_supervisor_state as _read_supervisor_state,
    inspect_sqlite_schema as inspect_sqlite_schema,
)
from agent_mesh.observer_runtime import PoolObservationReader

VIEW_MODEL_VERSION = "gui-01.v1"

DEFAULT_PAGE_LIMIT = 100
MAX_PAGE_LIMIT = 500


class MeshGuiObserverReader:
    """Thread-safe, strictly read-only projection builder for Agent Mesh state."""

    def __init__(
        self,
        *,
        state_dir: Path,
        workspace: Path,
        extra_secrets: Sequence[str] = (),
    ) -> None:
        self.state_dir = Path(state_dir).resolve()
        self.workspace = Path(workspace).resolve()
        self._extra_secrets = tuple(s for s in extra_secrets if s)
        self._seq_lock = threading.Lock()
        self._sequence = 0

    def _next_sequence(self) -> tuple[int, str]:
        with self._seq_lock:
            self._sequence += 1
            seq = self._sequence
        return seq, f"snap-{seq:08d}"

    @staticmethod
    def validate_pagination(limit_raw: Any, offset_raw: Any) -> tuple[int, int]:
        if limit_raw is None or limit_raw == "":
            limit = DEFAULT_PAGE_LIMIT
        else:
            try:
                limit = int(limit_raw)
            except (TypeError, ValueError) as exc:
                raise PaginationError("Параметр limit должен быть целым числом") from exc
        if limit < 1 or limit > MAX_PAGE_LIMIT:
            raise PaginationError(
                f"Параметр limit={limit} выходит за допустимый диапазон 1..{MAX_PAGE_LIMIT}"
            )

        if offset_raw is None or offset_raw == "":
            offset = 0
        else:
            try:
                offset = int(offset_raw)
            except (TypeError, ValueError) as exc:
                raise PaginationError("Параметр offset должен быть целым неотрицательным числом") from exc
        if offset < 0:
            raise PaginationError("Параметр offset не может быть отрицательным")
        return limit, offset

    def _build_capabilities(self, schema_info: dict[str, Any] | None) -> dict[str, dict[str, Any]]:
        mode = (schema_info or {}).get("mode")
        has_sessions = bool((schema_info or {}).get("has_sessions_table"))
        has_events = bool((schema_info or {}).get("has_events_table"))
        has_perms = bool((schema_info or {}).get("has_permissions_table"))
        adapter = (schema_info or {}).get("adapter") or "none"

        tasks_ok = mode in {"legacy_c68", "core_v2", "core_v3", "empty_uninitialized", "state_dir_missing"}
        leases = self.read_leases_page(limit=1)
        memory = self.read_memory_summary(limit=1)
        inbox_path = self.state_dir / "message_board.sqlite3"
        has_inbox = inbox_path.is_file()

        pool_obs = PoolObservationReader.read_latest_pool(self.state_dir)
        pool_avail = pool_obs.get("availability", "unavailable")

        return {
            "tasks_snapshot": {
                "supported": tasks_ok,
                "availability": "available" if tasks_ok and mode in {"legacy_c68", "core_v2", "core_v3"} else ("empty" if mode == "empty_uninitialized" else "unavailable"),
                "source": adapter if mode in {"legacy_c68", "core_v2", "core_v3"} else str(mode or "unavailable"),
                "reason": None if tasks_ok else (schema_info or {}).get("reason"),
            },
            "terminal_history": {
                "supported": tasks_ok,
                "availability": "available" if tasks_ok else "unavailable",
                "source": adapter if mode in {"legacy_c68", "core_v2", "core_v3"} else str(mode or "unavailable"),
                "reason": None if tasks_ok else "История недоступна из-за ошибки схемы/чтения БД",
            },
            "sessions_list": {
                "supported": has_sessions,
                "availability": "available" if has_sessions else "unavailable",
                "source": adapter if has_sessions else "unavailable",
                "reason": None
                if has_sessions
                else "Не поддерживается этой версией ядра (таблица сессий отсутствует в БД)",
            },
            "canonical_event_journal": {
                "supported": has_events,
                "availability": "available" if has_events else "unavailable",
                "source": adapter if has_events else "degraded_snapshot_only",
                "reason": None
                if has_events
                else "Не поддерживается этой версией ядра: режим только снимков состояния (degraded snapshot-only)",
            },
            "permissions": {
                "supported": has_perms,
                "availability": "available" if has_perms else "unavailable",
                "source": adapter if has_perms else "unavailable",
                "reason": None if has_perms else "Таблица permissions отсутствует в БД",
            },
            "fenced_leases": {
                "supported": leases["supported"],
                "availability": leases["availability"],
                "source": "file_leases.sqlite3",
                "reason": leases.get("reason"),
            },
            "provenance_memory": {
                "supported": memory["supported"],
                "availability": memory["availability"],
                "source": "memory_store.sqlite3",
                "reason": memory.get("reason"),
            },
            "sqlite_inbox": {
                "supported": has_inbox,
                "availability": "available" if has_inbox else "unavailable",
                "source": "message_board.sqlite3" if has_inbox else "unavailable",
                "reason": None if has_inbox else "Файл message_board.sqlite3 отсутствует на диске",
            },
            "live_pool": {
                "supported": True,
                "availability": pool_avail,
                "source": "observer/pools/*.json",
                "reason": pool_obs.get("reason"),
            },
            "monotonic_budget_proof": {
                "supported": mode in {"core_v2", "core_v3"},
                "availability": "available" if mode in {"core_v2", "core_v3"} else "unavailable",
                "source": "guardian_monotonic" if mode in {"core_v2", "core_v3"} else "legacy_wall_clock_estimate",
                "reason": None
                if mode in {"core_v2", "core_v3"}
                else "На legacy c68 остаток бюджета оценивается по wall-clock, если нет прямого доказательства guardian",
            },
            "operator_actions_gui02": {
                "supported": False,
                "availability": "unavailable",
                "source": "disabled_by_contract_gui01",
                "reason": "Операторские действия (dispatch, cancel, approve, файловый браузер) отключены в поставке GUI-01",
            },
        }

    def _load_all_tasks_and_schema(
        self,
        *,
        now_wall: float,
    ) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]], list[str]]:
        """Return (source_info, all_normalized_tasks, sessions_items, warnings)."""
        warnings: list[str] = []
        db_path = self.state_dir / "tasks.sqlite3"

        if not self.state_dir.exists():
            return (
                {
                    "status": "state_dir_missing",
                    "mode": "state_dir_missing",
                    "schema_version": None,
                    "adapter": None,
                    "read_only": True,
                    "db_exists": False,
                    "message": "Каталог состояния ещё не создан (запустите agent-mesh init или укажите активный --state-dir)",
                },
                [],
                [],
                ["Каталог состояния отсутствует на диске; отображается пустое начальное представление."],
            )

        if not db_path.exists():
            return (
                {
                    "status": "empty_uninitialized",
                    "mode": "empty_uninitialized",
                    "schema_version": None,
                    "adapter": LEGACY_ADAPTER_VERSION,
                    "read_only": True,
                    "db_exists": False,
                    "message": "База задач tasks.sqlite3 ещё не создана (задач пока не поступало)",
                },
                [],
                [],
                [],
            )

        attempts_by_key = _load_attempts_by_task_key(
            self.state_dir, now_wall=now_wall, extra_secrets=self._extra_secrets
        )

        try:
            with closing(_open_readonly_sqlite(db_path)) as conn:
                schema_info = inspect_sqlite_schema(conn)
                if schema_info["mode"] == "schema_unknown":
                    reason = str(schema_info.get("reason") or "Неизвестная схема SQLite")
                    return (
                        {
                            "status": "schema_unknown",
                            "mode": "schema_unknown",
                            "schema_version": schema_info.get("schema_version"),
                            "adapter": None,
                            "read_only": True,
                            "db_exists": True,
                            "error_code": "SCHEMA_UNKNOWN",
                            "message": reason,
                        },
                        [],
                        [],
                        [reason],
                    )

                rows = conn.execute("SELECT id, record FROM tasks ORDER BY id ASC").fetchall()
                tasks: list[dict[str, Any]] = []
                corrupt_count = 0
                for row_id, rec_str in rows:
                    try:
                        parsed = json.loads(rec_str) if isinstance(rec_str, str) else None
                    except Exception:
                        parsed = None
                    if not isinstance(parsed, dict):
                        corrupt_count += 1
                        parsed = {
                            "id": str(row_id),
                            "status": {"state": "unknown"},
                            "outcome": None,
                            "cleanup_state": "unknown",
                            "stop_confirmed": False,
                            "error_cause": "Повреждённая JSON-запись в таблице tasks",
                        }
                    else:
                        parsed = dict(parsed)
                        parsed.setdefault("id", str(row_id))
                    tasks.append(
                        _normalize_task_record(
                            parsed,
                            attempts_by_key=attempts_by_key,
                            now_wall=now_wall,
                            extra_secrets=self._extra_secrets,
                        )
                    )

                if corrupt_count > 0:
                    warnings.append(f"Обнаружено повреждённых JSON-записей задач: {corrupt_count}")

                sessions_items: list[dict[str, Any]] = []
                if schema_info.get("has_sessions_table"):
                    sessions_items = _read_sessions_from_db(conn, extra_secrets=self._extra_secrets)

                if schema_info["mode"] == "legacy_c68":
                    warnings.append(
                        "Подключена БД legacy-c68 (без schema_version): сессии и канонический журнал событий не поддерживаются этой версией ядра."
                    )

                return (
                    {
                        "status": "ok",
                        "mode": schema_info["mode"],
                        "schema_version": schema_info.get("schema_version"),
                        "adapter": schema_info.get("adapter"),
                        "read_only": True,
                        "db_exists": True,
                        "has_sessions_table": bool(schema_info.get("has_sessions_table")),
                        "has_events_table": bool(schema_info.get("has_events_table")),
                        "has_permissions_table": bool(schema_info.get("has_permissions_table")),
                        "message": "Чтение из SQLite выполнено в режиме mode=ro / query_only=ON",
                    },
                    tasks,
                    sessions_items,
                    warnings,
                )
        except sqlite3.Error as exc:
            msg, _, _ = truncate_text(f"Ошибка чтения SQLite: {exc}", extra_secrets=self._extra_secrets)
            return (
                {
                    "status": "read_error",
                    "mode": "read_error",
                    "schema_version": None,
                    "adapter": None,
                    "read_only": True,
                    "db_exists": True,
                    "error_code": "SQLITE_READ_ERROR",
                    "message": msg or "Ошибка чтения SQLite",
                },
                [],
                [],
                [msg or "Ошибка чтения SQLite"],
            )

    @staticmethod
    def _compute_summary_counts(tasks: Sequence[dict[str, Any]]) -> dict[str, int]:
        counts = {
            "total": len(tasks),
            "queued": 0,
            "running": 0,
            "input_required": 0,
            "completed": 0,
            "failed": 0,
            "canceled": 0,
            "cancel_unconfirmed": 0,
            "cleanup_unknown": 0,
            "quarantined": 0,
        }
        for t in tasks:
            st = str(t.get("state") or "unknown").lower()
            out = str(t.get("outcome") or "").lower()
            cleanup = str(t.get("cleanup_state") or "unknown").lower()

            if st == "queued":
                counts["queued"] += 1
            elif st in {"running", "working"}:
                counts["running"] += 1
            elif st == "input-required":
                counts["input_required"] += 1
            elif st == "cancel_unconfirmed":
                counts["cancel_unconfirmed"] += 1

            if out == "completed" or (not out and st == "completed"):
                counts["completed"] += 1
            elif out in {"failed", "timed_out"} or (not out and st == "failed"):
                counts["failed"] += 1
            elif out == "canceled" or (not out and st == "canceled"):
                counts["canceled"] += 1

            if cleanup == "quarantined":
                counts["quarantined"] += 1
            elif cleanup == "unknown" and (
                t.get("execution_started") or t.get("outcome") is not None or t.get("cancel_requested")
            ):
                counts["cleanup_unknown"] += 1
        return counts

    def build_snapshot(
        self,
        *,
        status_filter: str | None = None,
        outcome_filter: str | None = None,
        cleanup_filter: str | None = None,
        agent_filter: str | None = None,
        context_filter: str | None = None,
        task_query: str | None = None,
        limit: int = DEFAULT_PAGE_LIMIT,
        offset: int = 0,
    ) -> dict[str, Any]:
        """Build a versioned, paginated, read-only ViewModel snapshot."""
        limit_val, offset_val = self.validate_pagination(limit, offset)
        now_wall = time.time()
        seq, snapshot_id = self._next_sequence()

        source_info, all_tasks, sessions_items, warnings = self._load_all_tasks_and_schema(now_wall=now_wall)
        capabilities = self._build_capabilities(source_info)
        summary_counts = self._compute_summary_counts(all_tasks)

        filtered = all_tasks
        if status_filter:
            sf = status_filter.strip().lower()
            filtered = [t for t in filtered if str(t.get("state") or "").lower() == sf]
        if outcome_filter:
            of = outcome_filter.strip().lower()
            filtered = [t for t in filtered if str(t.get("outcome") or "none").lower() == of]
        if cleanup_filter:
            cf = cleanup_filter.strip().lower()
            filtered = [t for t in filtered if str(t.get("cleanup_state") or "").lower() == cf]
        if agent_filter:
            af = agent_filter.strip().lower()
            filtered = [t for t in filtered if str(t.get("agent_id") or "").lower() == af]
        if context_filter:
            cxf = context_filter.strip().lower()
            filtered = [t for t in filtered if str(t.get("context_id") or "").lower() == cxf]
        if task_query:
            qf = task_query.strip().lower()
            filtered = [
                t
                for t in filtered
                if qf in str(t.get("task_id") or "").lower()
                or qf in str(t.get("agent_id") or "").lower()
                or qf in str(t.get("context_id") or "").lower()
            ]

        # Sort newest/active first, deterministic tie-breaker on task_id.
        filtered.sort(
            key=lambda item: (
                0 if item.get("state") in {"running", "working", "input-required", "queued"} else 1,
                -(float(item["created_at"]) if isinstance(item.get("created_at"), (int, float)) else 0.0),
                str(item.get("task_id") or ""),
            )
        )

        total_filtered = len(filtered)
        page_items = filtered[offset_val : offset_val + limit_val]

        sessions_supported = bool(capabilities["sessions_list"]["supported"])
        sessions_block = {
            "supported": sessions_supported,
            "reason": capabilities["sessions_list"]["reason"],
            "items": sessions_items if sessions_supported else [],
        }

        return {
            "view_model_version": VIEW_MODEL_VERSION,
            "snapshot_id": snapshot_id,
            "sequence": seq,
            "observed_at": now_wall,
            "workspace_name": self.workspace.name or str(self.workspace),
            "state_scope_label": self.state_dir.name or "state",
            "source": source_info,
            "capabilities": capabilities,
            "warnings": warnings,
            "summary_counts": summary_counts,
            "tasks": page_items,
            "pagination": {
                "limit": limit_val,
                "offset": offset_val,
                "returned": len(page_items),
                "total_filtered": total_filtered,
                "total_all": len(all_tasks),
                "has_more": (offset_val + len(page_items)) < total_filtered,
            },
            "sessions": sessions_block,
            "profiles": _read_sanitized_profiles(self.workspace, extra_secrets=self._extra_secrets),
            "supervisor": _read_supervisor_state(self.state_dir, extra_secrets=self._extra_secrets),
        }

    def get_task_detail(self, task_id: str) -> tuple[dict[str, Any] | None, dict[str, Any]]:
        """Fetch a single sanitized task detail record and source metadata."""
        now_wall = time.time()
        seq, _ = self._next_sequence()
        source_info, all_tasks, _, _ = self._load_all_tasks_and_schema(now_wall=now_wall)
        meta = {"sequence": seq, "observed_at": now_wall, "source": source_info}
        if source_info.get("status") in {"schema_unknown", "read_error"}:
            return None, meta
        for item in all_tasks:
            if item.get("task_id") == task_id:
                return item, meta
        return None, meta

    def read_events_page(
        self,
        *,
        after_seq: int = 0,
        after_id: int | str | None = None,
        task_id: str | None = None,
        session_id: str | None = None,
        provenance: str | None = None,
        producer: str | None = None,
        kind: str | None = None,
        limit: int = DEFAULT_PAGE_LIMIT,
    ) -> dict[str, Any]:
        """Read by global row id; seq remains scoped to its task, not a cursor."""
        limit_val, _ = self.validate_pagination(limit, 0)
        try:
            cursor_val = int(after_id if after_id is not None else after_seq)
        except (TypeError, ValueError) as exc:
            raise PaginationError("Параметр after_seq должен быть целым неотрицательным числом") from exc
        if cursor_val < 0 or cursor_val > 2**63 - 1:
            raise PaginationError("Курсор должен быть в диапазоне 0..9223372036854775807")

        now_wall = time.time()
        db_path = self.state_dir / "tasks.sqlite3"
        # File identity, not modification time/length: inserts must not invalidate
        # cursors. POSIX ctime is mutation time, so only use birthtime when present.
        try:
            source_stat = db_path.stat()
            incarnation = (source_stat.st_dev, source_stat.st_ino,
                           getattr(source_stat, "st_birthtime_ns", None))
            source_id = hashlib.sha256(repr(incarnation).encode("ascii")).hexdigest()[:24]
        except OSError:
            source_id = None
        if not self.state_dir.exists() or not db_path.exists():
            return {
                "supported": False,
                "source_id": source_id,
                "mode": "degraded_snapshot_only",
                "reason": "Не поддерживается этой версией ядра или база ещё не создана (degraded snapshot-only mode)",
                "events": [],
                "next_cursor": cursor_val,
                "next_after_id": str(cursor_val),
                "has_more": False,
                "observed_at": now_wall,
            }

        try:
            with closing(_open_readonly_sqlite(db_path)) as conn:
                schema_info = inspect_sqlite_schema(conn)
                if schema_info["mode"] == "schema_unknown":
                    return {
                        "supported": False,
                        "source_id": source_id,
                        "mode": "schema_unknown",
                        "error_code": "SCHEMA_UNKNOWN",
                        "reason": str(schema_info.get("reason") or "Неизвестная схема SQLite"),
                        "events": [],
                        "next_cursor": cursor_val,
                        "next_after_id": str(cursor_val),
                        "has_more": False,
                        "observed_at": now_wall,
                    }
                if not schema_info.get("has_events_table"):
                    return {
                        "supported": False,
                        "source_id": source_id,
                        "mode": "degraded_snapshot_only",
                        "reason": "Не поддерживается этой версией ядра (legacy c68): канонический журнал событий отсутствует, используется только снимок состояния",
                        "events": [],
                        "next_cursor": cursor_val,
                        "next_after_id": str(cursor_val),
                        "has_more": False,
                        "observed_at": now_wall,
                    }

                col_rows = conn.execute("PRAGMA table_info(events)").fetchall()
                cols = {str(r[1]) for r in col_rows}

                cursor_col = "id" if "id" in cols else "sequence"
                seq_col = "seq" if "seq" in cols else cursor_col
                payload_col = "payload_json" if "payload_json" in cols else ("payload" if "payload" in cols else "NULL")
                attempt_nonce_col = "attempt_nonce" if "attempt_nonce" in cols else "NULL"
                turn_id_col = "turn_id" if "turn_id" in cols else "NULL"
                artifact_ref_col = "artifact_ref" if "artifact_ref" in cols else "NULL"

                select_cols = [
                    cursor_col,
                    "event_id" if "event_id" in cols else f"CAST({cursor_col} AS TEXT)",
                    "task_id" if "task_id" in cols else "NULL",
                    "session_id" if "session_id" in cols else "NULL",
                    "kind",
                    "provenance" if "provenance" in cols else "'unknown'",
                    "created_at" if "created_at" in cols else "NULL",
                    payload_col,
                    seq_col,
                    attempt_nonce_col,
                    turn_id_col,
                    artifact_ref_col,
                    "producer" if "producer" in cols else "NULL",
                    "schema_version" if "schema_version" in cols else "NULL",
                ]
                clauses = [f"{cursor_col} > ?"]
                params: list[Any] = [cursor_val]
                if task_id and "task_id" in cols:
                    clauses.append("task_id = ?")
                    params.append(task_id)
                if session_id and "session_id" in cols:
                    clauses.append("session_id = ?")
                    params.append(session_id)
                for column, value in (("provenance", provenance), ("producer", producer), ("kind", kind)):
                    if value is not None:
                        # An unavailable column cannot satisfy an explicit filter.
                        clauses.append(f"{column} = ?" if column in cols else "0 = ?")
                        params.append(value if column in cols else 1)

                sql = (
                    f"SELECT {', '.join(select_cols)} FROM events "
                    f"WHERE {' AND '.join(clauses)} "
                    f"ORDER BY {cursor_col} ASC LIMIT ?"
                )
                params.append(limit_val + 1)
                raw_rows = conn.execute(sql, params).fetchall()

                has_more = len(raw_rows) > limit_val
                sliced_rows = raw_rows[:limit_val]

                seen_keys: set[tuple[int, str]] = set()
                events: list[dict[str, Any]] = []
                next_cursor = cursor_val

                for (
                    cursor_num,
                    ev_id,
                    t_id,
                    s_id,
                    kind,
                    prov,
                    created_at,
                    payload_raw,
                    seq_val,
                    attempt_nonce_raw,
                    turn_id_raw,
                    artifact_ref_raw,
                    producer_raw,
                    schema_version_raw,
                ) in sliced_rows:
                    seq_int = int(cursor_num)
                    seq_display = int(seq_val) if seq_val is not None else seq_int
                    ev_id_str = _scrub_string(
                        str(ev_id or f"ev-{seq_int}"), extra_secrets=self._extra_secrets
                    )
                    dedup_key = (seq_int, ev_id_str)
                    if dedup_key in seen_keys:
                        continue
                    seen_keys.add(dedup_key)
                    if seq_int > next_cursor:
                        next_cursor = seq_int

                    prov_str = str(prov or "unknown").lower()
                    if prov_str not in _VALID_PROVENANCES:
                        prov_str = "unknown"

                    attempt_ref: str | None = None
                    if attempt_nonce_raw:
                        attempt_ref = hashlib.sha256(f"attempt:{attempt_nonce_raw}".encode("utf-8")).hexdigest()[:12]

                    payload_obj: Any = None
                    payload_truncated = False
                    if isinstance(payload_raw, str):
                        try:
                            parsed_payload = json.loads(payload_raw)
                            payload_obj = sanitize_for_observer(
                                parsed_payload, extra_secrets=self._extra_secrets
                            )
                        except Exception:
                            txt, payload_truncated, _ = truncate_text(
                                payload_raw, extra_secrets=self._extra_secrets
                            )
                            payload_obj = txt
                    elif payload_raw is not None:
                        payload_obj = sanitize_for_observer(payload_raw, extra_secrets=self._extra_secrets)

                    events.append(
                        {
                            "sequence": str(seq_int) if cursor_col == "id" or seq_int > 2**53 - 1 else seq_int,
                            "id": str(seq_int),
                            "seq": str(seq_display),
                            "schema_version": schema_version_raw,
                            "producer": _scrub_string(str(producer_raw), extra_secrets=self._extra_secrets)
                            if producer_raw is not None else None,
                            "event_scope": {"type": "task", "task_id": _scrub_string(str(t_id), extra_secrets=self._extra_secrets)}
                            if t_id is not None else {"type": "unscoped"},
                            "event_id": ev_id_str,
                            "task_id": _scrub_string(str(t_id), extra_secrets=self._extra_secrets)
                            if t_id
                            else None,
                            "session_id": _scrub_string(str(s_id), extra_secrets=self._extra_secrets)
                            if s_id
                            else None,
                            "turn_id": _scrub_string(str(turn_id_raw), extra_secrets=self._extra_secrets)
                            if turn_id_raw
                            else None,
                            "attempt_ref": attempt_ref,
                            "artifact_ref": _scrub_string(str(artifact_ref_raw), extra_secrets=self._extra_secrets)
                            if artifact_ref_raw
                            else None,
                            "kind": _scrub_string(str(kind or "event"), extra_secrets=self._extra_secrets),
                            "provenance": prov_str,
                            "created_at": float(created_at) if isinstance(created_at, (int, float)) else None,
                            "payload": payload_obj,
                            "payload_truncated": payload_truncated,
                        }
                    )

                return {
                    "supported": True,
                    "source_id": source_id,
                    "mode": "canonical_journal",
                    "reason": None,
                    "events": events,
                    "next_cursor": str(next_cursor) if cursor_col == "id" or next_cursor > 2**53 - 1 else next_cursor,
                    "next_after_id": str(next_cursor),
                    "has_more": has_more,
                    "observed_at": now_wall,
                }
        except sqlite3.Error as exc:
            msg, _, _ = truncate_text(f"Ошибка чтения журнала: {exc}", extra_secrets=self._extra_secrets)
            return {
                "supported": False,
                "source_id": source_id,
                "mode": "read_error",
                "error_code": "SQLITE_READ_ERROR",
                "reason": msg or "Ошибка чтения журнала",
                "events": [],
                "next_cursor": cursor_val,
                "next_after_id": str(cursor_val),
                "has_more": False,
                "observed_at": now_wall,
            }

    def read_leases_page(
        self,
        *,
        limit: int = DEFAULT_PAGE_LIMIT,
        offset: int = 0,
    ) -> dict[str, Any]:
        limit_val, offset_val = self.validate_pagination(limit, offset)
        leases_path = self.state_dir / "file_leases.sqlite3"
        now_wall = time.time()

        if not leases_path.is_file():
            return {
                "supported": False,
                "availability": "unavailable",
                "reason": "Файл file_leases.sqlite3 отсутствует на диске",
                "items": [],
                "total": 0,
                "observed_at": now_wall,
            }

        try:
            with closing(_open_readonly_sqlite(leases_path)) as conn:
                tables = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if "resource_leases" not in tables:
                    return {
                        "supported": False,
                        "availability": "incompatible_schema",
                        "reason": "В file_leases.sqlite3 отсутствует таблица resource_leases",
                        "items": [],
                        "total": 0,
                        "observed_at": now_wall,
                    }

                total_row = conn.execute("SELECT count(*) FROM resource_leases").fetchone()
                total = int(total_row[0]) if total_row else 0

                sql = (
                    "SELECT resource_key, raw_path, owner, fencing_token, acquired_at, lease_until "
                    "FROM resource_leases ORDER BY acquired_at DESC LIMIT ? OFFSET ?"
                )
                rows = conn.execute(sql, [limit_val, offset_val]).fetchall()

                items = []
                for r_key, r_path, owner, token, acq_at, until in rows:
                    items.append({
                        "resource_key": _scrub_string(str(r_key), extra_secrets=self._extra_secrets),
                        "raw_path": _scrub_string(str(r_path or ""), extra_secrets=self._extra_secrets),
                        "owner_label": _owner_fingerprint(owner),
                        "fencing_token": str(token) if isinstance(token, int) and token > (2**53) else token,
                        "acquired_at": float(acq_at) if isinstance(acq_at, (int, float)) else None,
                        "lease_until": float(until) if isinstance(until, (int, float)) else None,
                        "is_expired": bool(now_wall > float(until)) if isinstance(until, (int, float)) else False,
                    })

                return {
                    "supported": True,
                    "availability": "available" if total > 0 else "empty",
                    "reason": None,
                    "items": items,
                    "total": total,
                    "observed_at": now_wall,
                }
        except sqlite3.Error as exc:
            return {
                "supported": False,
                "availability": "error",
                "reason": f"Ошибка чтения file_leases.sqlite3: {exc}",
                "items": [],
                "total": 0,
                "observed_at": now_wall,
            }

    def read_memory_summary(
        self,
        *,
        scope: str | None = None,
        search: str | None = None,
        limit: int = DEFAULT_PAGE_LIMIT,
        offset: int = 0,
    ) -> dict[str, Any]:
        limit_val, offset_val = self.validate_pagination(limit, offset)
        mem_path = self.state_dir / "memory_store.sqlite3"
        now_wall = time.time()

        if not mem_path.is_file():
            return {
                "supported": False,
                "availability": "unavailable",
                "reason": "Файл memory_store.sqlite3 отсутствует на диске",
                "items": [],
                "total_rows": 0,
                "verified_count": 0,
                "expired_count": 0,
                "active_count": 0,
                "global_revision": None,
                "revision_note": "Ревизия отслеживается per-fact; глобальной ревизии нет",
                "observed_at": now_wall,
            }

        try:
            with closing(_open_readonly_sqlite(mem_path)) as conn:
                tables = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if "facts" not in tables:
                    return {
                        "supported": False,
                        "availability": "incompatible_schema",
                        "reason": "В memory_store.sqlite3 отсутствует таблица facts",
                        "items": [],
                        "total_rows": 0,
                        "verified_count": 0,
                        "expired_count": 0,
                        "active_count": 0,
                        "global_revision": None,
                        "observed_at": now_wall,
                    }

                r_tot = conn.execute("SELECT count(*) FROM facts").fetchone()
                total = int(r_tot[0]) if r_tot else 0

                r_ver = conn.execute("SELECT count(*) FROM facts WHERE verification_status = 'verified'").fetchone()
                verified_count = int(r_ver[0]) if r_ver else 0

                r_exp = conn.execute("SELECT count(*) FROM facts WHERE expires_at IS NOT NULL AND expires_at <= ?", [now_wall]).fetchone()
                expired_count = int(r_exp[0]) if r_exp else 0
                active_count = max(0, total - expired_count)

                clauses = []
                params: list[Any] = []
                if scope:
                    clauses.append("scope = ?")
                    params.append(scope)
                if search:
                    clauses.append("(key LIKE ? OR content LIKE ?)")
                    s_pat = f"%{search}%"
                    params.extend([s_pat, s_pat])

                where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
                sql = (
                    f"SELECT fact_id, scope, key, content, author, provenance, verification_status, revision, created_at, updated_at, expires_at "
                    f"FROM facts {where_sql} ORDER BY updated_at DESC LIMIT ? OFFSET ?"
                )
                params.extend([limit_val, offset_val])
                rows = conn.execute(sql, params).fetchall()

                items = []
                for fid, sc, k, content, author, prov, status, rev, cr_at, up_at, ex_at in rows:
                    cnt_clean, cnt_trunc, _ = truncate_text(str(content or ""), extra_secrets=self._extra_secrets)
                    items.append({
                        "fact_id": str(fid),
                        "scope": str(sc),
                        "key": str(k),
                        "content": cnt_clean,
                        "content_truncated": cnt_trunc,
                        "author": str(author or ""),
                        "provenance": str(prov or "unknown"),
                        "verification_status": str(status or "unknown"),
                        "revision": int(rev) if isinstance(rev, int) else 1,
                        "created_at": float(cr_at) if isinstance(cr_at, (int, float)) else None,
                        "updated_at": float(up_at) if isinstance(up_at, (int, float)) else None,
                        "expires_at": float(ex_at) if isinstance(ex_at, (int, float)) else None,
                        "is_expired": bool(now_wall > float(ex_at)) if isinstance(ex_at, (int, float)) else False,
                    })

                return {
                    "supported": True,
                    "availability": "available" if total > 0 else "empty",
                    "reason": None,
                    "total_rows": total,
                    "verified_count": verified_count,
                    "expired_count": expired_count,
                    "active_count": active_count,
                    "global_revision": None,
                    "revision_note": "Ревизия отслеживается per-fact; глобальной ревизии нет",
                    "items": items,
                    "observed_at": now_wall,
                }
        except sqlite3.Error as exc:
            return {
                "supported": False,
                "availability": "error",
                "reason": f"Ошибка чтения memory_store.sqlite3: {exc}",
                "items": [],
                "total_rows": 0,
                "verified_count": 0,
                "expired_count": 0,
                "active_count": 0,
                "global_revision": None,
                "observed_at": now_wall,
            }

    def read_inbox_summary(
        self,
        *,
        channel: str | None = None,
        recipient: str | None = None,
        limit: int = DEFAULT_PAGE_LIMIT,
    ) -> dict[str, Any]:
        limit_val, _ = self.validate_pagination(limit, 0)
        inbox_path = self.state_dir / "message_board.sqlite3"
        now_wall = time.time()

        if not inbox_path.is_file():
            return {
                "supported": False,
                "availability": "unavailable",
                "reason": "Файл message_board.sqlite3 отсутствует на диске",
                "status_counts": {},
                "items": [],
                "observed_at": now_wall,
            }

        try:
            with closing(_open_readonly_sqlite(inbox_path)) as conn:
                tables = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if "inbox_messages" not in tables:
                    return {
                        "supported": False,
                        "availability": "incompatible_schema",
                        "reason": "В message_board.sqlite3 отсутствует таблица inbox_messages",
                        "status_counts": {},
                        "items": [],
                        "observed_at": now_wall,
                    }

                status_rows = conn.execute("SELECT status, count(*) FROM inbox_messages GROUP BY status").fetchall()
                counts = {str(st): int(c) for st, c in status_rows}

                clauses = []
                params: list[Any] = []
                if channel:
                    clauses.append("channel = ?")
                    params.append(channel)
                if recipient:
                    clauses.append("recipient = ?")
                    params.append(recipient)

                where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
                sql = (
                    f"SELECT msg_id, seq, channel, sender_owner, recipient, task_id, summary, status, created_at "
                    f"FROM inbox_messages {where_sql} ORDER BY created_at DESC LIMIT ?"
                )
                params.append(limit_val)
                rows = conn.execute(sql, params).fetchall()

                items = []
                for mid, s_num, ch, sender, rcpt, tid, summ, st, cr_at in rows:
                    items.append({
                        "msg_id": str(mid),
                        "seq": int(s_num) if isinstance(s_num, int) else None,
                        "channel": str(ch),
                        "sender_owner": _owner_fingerprint(sender),
                        "recipient": str(rcpt),
                        "task_id": _scrub_string(str(tid or ""), extra_secrets=self._extra_secrets) or None,
                        "summary": _scrub_string(str(summ or ""), extra_secrets=self._extra_secrets),
                        "status": str(st),
                        "created_at": float(cr_at) if isinstance(cr_at, (int, float)) else None,
                    })

                total = sum(counts.values())
                return {
                    "supported": True,
                    "availability": "available" if total > 0 else "empty",
                    "reason": None,
                    "status_counts": counts,
                    "total_messages": total,
                    "items": items,
                    "observed_at": now_wall,
                }
        except sqlite3.Error as exc:
            return {
                "supported": False,
                "availability": "error",
                "reason": f"Ошибка чтения message_board.sqlite3: {exc}",
                "status_counts": {},
                "items": [],
                "observed_at": now_wall,
            }

    def read_permissions_page(
        self,
        *,
        status: str | None = None,
        task_id: str | None = None,
        session_id: str | None = None,
        limit: int = DEFAULT_PAGE_LIMIT,
        offset: int = 0,
    ) -> dict[str, Any]:
        limit_val, offset_val = self.validate_pagination(limit, offset)
        db_path = self.state_dir / "tasks.sqlite3"
        now_wall = time.time()

        if not db_path.is_file():
            return {
                "supported": False,
                "availability": "unavailable",
                "reason": "База tasks.sqlite3 отсутствует на диске",
                "items": [],
                "total": 0,
                "observed_at": now_wall,
            }

        try:
            with closing(_open_readonly_sqlite(db_path)) as conn:
                tables = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if "permissions" not in tables:
                    return {
                        "supported": False,
                        "availability": "incompatible_schema",
                        "reason": "Таблица permissions отсутствует в tasks.sqlite3",
                        "items": [],
                        "total": 0,
                        "observed_at": now_wall,
                    }

                clauses = []
                params: list[Any] = []
                if status:
                    clauses.append("status = ?")
                    params.append(status)
                if task_id:
                    clauses.append("task_id = ?")
                    params.append(task_id)
                if session_id:
                    clauses.append("session_id = ?")
                    params.append(session_id)

                where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
                total_row = conn.execute(f"SELECT count(*) FROM permissions {where_sql}", params).fetchone()
                total = int(total_row[0]) if total_row else 0

                sql = (
                    f"SELECT permission_id, owner_key, session_id, turn_id, task_id, request_id, "
                    f"operation, operation_digest, options_json, status, selected_option_id, "
                    f"expires_at, created_at, resolved_at FROM permissions {where_sql} "
                    f"ORDER BY created_at DESC LIMIT ? OFFSET ?"
                )
                params_query = list(params) + [limit_val, offset_val]
                rows = conn.execute(sql, params_query).fetchall()

                items = []
                for pid, o_key, sid, tid, tsk_id, req_id, op, op_dig, opts_raw, st, sel_opt, exp_at, cr_at, res_at in rows:
                    opts_list = []
                    if opts_raw:
                        try:
                            parsed_opts = json.loads(opts_raw)
                            if isinstance(parsed_opts, list):
                                opts_list = parsed_opts
                        except Exception:
                            opts_list = []

                    is_expired = False
                    if st == "pending" and isinstance(exp_at, (int, float)) and now_wall > float(exp_at):
                        is_expired = True

                    items.append({
                        "permission_id": str(pid),
                        "owner_label": _owner_fingerprint(o_key),
                        "session_id": _scrub_string(str(sid or ""), extra_secrets=self._extra_secrets) or None,
                        "turn_id": _scrub_string(str(tid or ""), extra_secrets=self._extra_secrets) or None,
                        "task_id": _scrub_string(str(tsk_id or ""), extra_secrets=self._extra_secrets) or None,
                        "request_id": str(req_id or ""),
                        "operation": _scrub_string(str(op or ""), extra_secrets=self._extra_secrets),
                        "operation_digest": str(op_dig or ""),
                        "options": opts_list,
                        "status": str(st),
                        "selected_option_id": str(sel_opt) if sel_opt else None,
                        "expires_at": float(exp_at) if isinstance(exp_at, (int, float)) else None,
                        "created_at": float(cr_at) if isinstance(cr_at, (int, float)) else None,
                        "resolved_at": float(res_at) if isinstance(res_at, (int, float)) else None,
                        "observed_expired": is_expired,
                    })

                return {
                    "supported": True,
                    "availability": "available" if total > 0 else "empty",
                    "reason": None,
                    "items": items,
                    "total": total,
                    "observed_at": now_wall,
                }
        except sqlite3.Error as exc:
            return {
                "supported": False,
                "availability": "error",
                "reason": f"Ошибка чтения permissions: {exc}",
                "items": [],
                "total": 0,
                "observed_at": now_wall,
            }

    def read_pool_observation(self) -> dict[str, Any]:
        return PoolObservationReader.read_latest_pool(self.state_dir)

    def read_board_feed(
        self,
        *,
        channel: str | None = None,
        limit: int = DEFAULT_PAGE_LIMIT,
    ) -> dict[str, Any]:
        """Read-only projection of board_messages and task_claims from message_board.sqlite3."""
        limit_val, _ = self.validate_pagination(limit, 0)
        db_path = self.state_dir / "message_board.sqlite3"
        now_wall = time.time()
        if not db_path.is_file():
            return {
                "supported": False,
                "availability": "unavailable",
                "reason": "База message_board.sqlite3 отсутствует на диске",
                "channels": {},
                "claims": [],
                "items": [],
                "observed_at": now_wall,
            }
        try:
            with closing(_open_readonly_sqlite(db_path)) as conn:
                tables = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if "board_messages" not in tables:
                    return {
                        "supported": False,
                        "availability": "empty",
                        "reason": "Таблица board_messages ещё не создана",
                        "channels": {},
                        "claims": [],
                        "items": [],
                        "observed_at": now_wall,
                    }
                channels = {
                    str(ch): int(cnt)
                    for ch, cnt in conn.execute(
                        "SELECT channel, COUNT(*) FROM board_messages WHERE expires_at > ? GROUP BY channel ORDER BY channel",
                        (now_wall,),
                    ).fetchall()
                }
                sql = (
                    "SELECT seq, msg_id, channel, sender, role, summary, artifact_path, tags_json, created_at "
                    "FROM board_messages WHERE expires_at > ?"
                )
                params: list[Any] = [now_wall]
                if channel:
                    sql += " AND channel = ?"
                    params.append(channel)
                sql += " ORDER BY seq DESC LIMIT ?"
                params.append(limit_val)
                items = []
                for seq, mid, ch, sender, role, summ, art, raw_tags, cr_at in conn.execute(sql, params).fetchall():
                    tags_list: list[str] = []
                    if isinstance(raw_tags, str) and raw_tags.strip():
                        try:
                            parsed = json.loads(raw_tags)
                            if isinstance(parsed, list):
                                tags_list = [str(x) for x in parsed][:12]
                        except Exception:
                            tags_list = []
                    items.append({
                        "seq": int(seq),
                        "msg_id": str(mid),
                        "channel": str(ch),
                        "sender": _scrub_string(str(sender), extra_secrets=self._extra_secrets),
                        "role": str(role),
                        "summary": _scrub_string(str(summ or ""), extra_secrets=self._extra_secrets),
                        "artifact_path": _scrub_string(str(art or ""), extra_secrets=self._extra_secrets) or None,
                        "tags": tags_list,
                        "created_at": float(cr_at) if isinstance(cr_at, (int, float)) else None,
                    })
                claims = []
                if "task_claims" in tables:
                    for tid, oid, luntil, ftok in conn.execute(
                        "SELECT task_id, owner_id, lease_until, fencing_token FROM task_claims "
                        "WHERE lease_until > ? ORDER BY lease_until DESC LIMIT ?",
                        (now_wall, limit_val),
                    ).fetchall():
                        claims.append({
                            "task_id": _scrub_string(str(tid), extra_secrets=self._extra_secrets),
                            "owner": _scrub_string(str(oid), extra_secrets=self._extra_secrets),
                            "lease_until": float(luntil),
                            "fencing_token": int(ftok),
                        })
                return {
                    "supported": True,
                    "availability": "available" if (items or claims) else "empty",
                    "channels": channels,
                    "claims": claims,
                    "items": items,
                    "observed_at": now_wall,
                }
        except sqlite3.Error as exc:
            return {
                "supported": False,
                "availability": "error",
                "reason": f"Ошибка чтения board_messages: {exc}",
                "channels": {},
                "claims": [],
                "items": [],
                "observed_at": now_wall,
            }

    def read_forum_overview(self, *, limit: int = DEFAULT_PAGE_LIMIT) -> dict[str, Any]:
        """Read-only overview of forum topics, latest posts, and assigned forum tasks."""
        limit_val, _ = self.validate_pagination(limit, 0)
        db_path = self.state_dir / "message_board.sqlite3"
        now_wall = time.time()
        if not db_path.is_file():
            return {"supported": False, "availability": "unavailable", "topics": [], "posts": [], "tasks": [], "observed_at": now_wall}
        try:
            with closing(_open_readonly_sqlite(db_path)) as conn:
                tables = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if not {"forum_topics", "forum_posts"}.issubset(tables):
                    return {"supported": True, "availability": "empty", "topics": [], "posts": [], "tasks": [], "observed_at": now_wall}
                topics = [
                    {"project": str(p), "topic": str(t), "title": _scrub_string(str(ttl or ""), extra_secrets=self._extra_secrets), "state": str(st)}
                    for p, t, ttl, st in conn.execute("SELECT project, topic, title, state FROM forum_topics ORDER BY rowid DESC LIMIT ?", (limit_val,)).fetchall()
                ]
                posts = [
                    {
                        "seq": int(seq),
                        "project": str(p),
                        "topic": str(t),
                        "author": _scrub_string(str(auth), extra_secrets=self._extra_secrets),
                        "kind": str(kind),
                        "text": _scrub_string(str(txt or ""), extra_secrets=self._extra_secrets),
                        "created_at": float(cr) if isinstance(cr, (int, float)) else None,
                    }
                    for seq, p, t, auth, kind, txt, cr in conn.execute(
                        "SELECT seq, project, topic, author, kind, text, created FROM forum_posts ORDER BY seq DESC LIMIT ?",
                        (limit_val,),
                    ).fetchall()
                ]
                ftasks = []
                if "forum_tasks" in tables:
                    for p, t, tid, res, assg, st in conn.execute(
                        "SELECT project, topic, task, resource, assignee, state FROM forum_tasks ORDER BY latest DESC LIMIT ?",
                        (limit_val,),
                    ).fetchall():
                        ftasks.append({
                            "project": str(p), "topic": str(t), "task": str(tid),
                            "resource": _scrub_string(str(res or ""), extra_secrets=self._extra_secrets),
                            "assignee": _scrub_string(str(assg or ""), extra_secrets=self._extra_secrets),
                            "state": str(st),
                        })
                avail = "available" if (topics or posts or ftasks) else "empty"
                return {"supported": True, "availability": avail, "topics": topics, "posts": posts, "tasks": ftasks, "observed_at": now_wall}
        except sqlite3.Error as exc:
            return {"supported": False, "availability": "error", "reason": str(exc), "topics": [], "posts": [], "tasks": [], "observed_at": now_wall}

    def read_stage_kits(self, *, limit: int = DEFAULT_PAGE_LIMIT) -> dict[str, Any]:
        """Read-only snapshot of stage_kits.sqlite3 assignments and recent events."""
        limit_val, _ = self.validate_pagination(limit, 0)
        db_path = self.state_dir / "stage_kits.sqlite3"
        now_wall = time.time()
        if not db_path.is_file():
            return {"supported": False, "availability": "unavailable", "assignments": [], "events": [], "observed_at": now_wall}
        try:
            with closing(_open_readonly_sqlite(db_path)) as conn:
                tables = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if "stage_assignments" not in tables:
                    return {"supported": True, "availability": "empty", "assignments": [], "events": [], "observed_at": now_wall}
                assigns = [
                    {
                        "agent_id": str(a), "task_id": str(tid), "kit": str(kit),
                        "rev": int(rev), "assigned_by": _scrub_string(str(by), extra_secrets=self._extra_secrets),
                        "updated_at": float(upd), "expires_at": float(exp),
                    }
                    for a, tid, kit, rev, by, upd, exp in conn.execute(
                        "SELECT agent_id, task_id, kit, rev, assigned_by, updated_at, expires_at FROM stage_assignments ORDER BY updated_at DESC LIMIT ?",
                        (limit_val,),
                    ).fetchall()
                ]
                events = []
                if "stage_events" in tables:
                    for eid, a, tid, kit, rev, act, cr in conn.execute(
                        "SELECT event_id, agent_id, task_id, kit, rev, actor, created_at FROM stage_events ORDER BY event_id DESC LIMIT ?",
                        (limit_val,),
                    ).fetchall():
                        events.append({"event_id": int(eid), "agent_id": str(a), "task_id": str(tid), "kit": str(kit), "rev": int(rev), "actor": str(act), "created_at": float(cr)})
                return {"supported": True, "availability": "available" if (assigns or events) else "empty", "assignments": assigns, "events": events, "observed_at": now_wall}
        except sqlite3.Error as exc:
            return {"supported": False, "availability": "error", "reason": str(exc), "assignments": [], "events": [], "observed_at": now_wall}

    def read_worktree_diffs(self) -> dict[str, Any]:
        """Bounded read-only diff summary across active .worktrees/* folders in workspace."""
        import subprocess

        now_wall = time.time()
        wt_root = self.workspace / ".worktrees"
        try:
            if _is_link_or_reparse(wt_root):
                return {
                    "supported": True,
                    "availability": "available",
                    "worktrees": [{"name": ".worktrees", "status": "untrusted worktree: git not run", "diff_stat": ""}],
                    "observed_at": now_wall,
                }
            if not wt_root.is_dir():
                return {"supported": True, "availability": "empty", "worktrees": [], "observed_at": now_wall}
            entries = sorted(wt_root.iterdir())
        except OSError:
            return {"supported": True, "availability": "empty", "worktrees": [], "observed_at": now_wall}
        items: list[dict[str, Any]] = []
        trusted = _trusted_worktree_root(self.workspace)
        for entry in entries:
            if len(items) >= 24:
                break
            safe_name = _scrub_string(entry.name, extra_secrets=self._extra_secrets)
            if _is_link_or_reparse(entry):
                items.append({"name": safe_name, "status": "untrusted worktree: git not run", "diff_stat": ""})
                continue
            try:
                if not entry.is_dir():
                    continue
            except OSError:
                continue
            status_txt = ""
            diff_stat = ""
            if not _worktree_is_trusted(entry, wt_root, trusted):
                items.append({"name": safe_name, "status": "untrusted worktree: git not run", "diff_stat": ""})
                continue
            try:
                st = subprocess.run(
                    git_command(entry, "status", "--short", registry=trusted),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=3,
                    check=False,
                    env=git_env(), stdin=subprocess.DEVNULL,
                )
                df = subprocess.run(
                    git_command(entry, "diff", "--stat", registry=trusted),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=3,
                    check=False,
                    env=git_env(), stdin=subprocess.DEVNULL,
                )
                if st.returncode or df.returncode:
                    raise RuntimeError("git read failed")
                status_txt = _scrub_string((st.stdout or "").strip(), extra_secrets=self._extra_secrets)[:1024]
                diff_stat = _scrub_string((df.stdout or "").strip(), extra_secrets=self._extra_secrets)[:1024]
            except Exception:
                status_txt = "git status or diff unavailable"
            items.append({"name": safe_name, "status": status_txt, "diff_stat": diff_stat})
        return {"supported": True, "availability": "available" if items else "empty", "worktrees": items, "observed_at": now_wall}
