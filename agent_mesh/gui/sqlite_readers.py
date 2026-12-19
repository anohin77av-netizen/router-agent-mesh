"""Read-only SQLite and observer record normalization helpers for GUI ViewModel."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sqlite3
from typing import Any, Sequence

from agent_mesh.bus_config import load_agent_profiles

from .sanitization import (
    _owner_fingerprint,
    _scrub_string,
    sanitize_for_observer,
    truncate_text,
)

LEGACY_ADAPTER_VERSION = "legacy-c68-ro-v1"
CORE_V2_ADAPTER_VERSION = "core-v2-ro-v1"
CORE_V3_ADAPTER_VERSION = "core-v3-ro-v1"

_VALID_PROVENANCES = frozenset(
    {
        "agent_reported",
        "client_executed",
        "tool",
        "stdout",
        "stderr",
        "guardian",
        "guardian_observed",
        "independently_verified",
    }
)


def _open_readonly_sqlite(db_path: Path) -> sqlite3.Connection:
    uri = f"{db_path.resolve().as_uri()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=5.0)
    conn.execute("PRAGMA query_only = ON")
    conn.execute("PRAGMA busy_timeout = 3000")
    return conn


def inspect_sqlite_schema(conn: sqlite3.Connection) -> dict[str, Any]:
    """Classify SQLite schema without modifying any table or metadata."""
    rows = conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
    tables = {str(r[0]) for r in rows}

    schema_version: str | None = None
    if "schema_meta" in tables:
        sm_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(schema_meta)").fetchall()}
        if "version" in sm_cols:
            try:
                row = conn.execute("SELECT version FROM schema_meta LIMIT 1").fetchone()
                schema_version = str(row[0]) if row and row[0] is not None else None
            except sqlite3.Error:
                return {
                    "mode": "schema_unknown",
                    "schema_version": None,
                    "adapter": None,
                    "tables": sorted(tables),
                    "reason": "Таблица schema_meta повреждена или имеет неизвестный формат",
                }
        elif {"key", "value"}.issubset(sm_cols):
            try:
                meta_rows = dict(conn.execute("SELECT key, value FROM schema_meta").fetchall())
                schema_version = str(meta_rows.get("schema_version", "")) or None
            except sqlite3.Error:
                return {
                    "mode": "schema_unknown",
                    "schema_version": None,
                    "adapter": None,
                    "tables": sorted(tables),
                    "reason": "Таблица schema_meta повреждена или имеет неизвестный формат",
                }
        else:
            return {
                "mode": "schema_unknown",
                "schema_version": None,
                "adapter": None,
                "tables": sorted(tables),
                "reason": "Таблица schema_meta имеет неизвестную структуру",
            }
    elif "schema_version" in tables:
        try:
            ver_row = conn.execute("SELECT version FROM schema_version LIMIT 1").fetchone()
            schema_version = str(ver_row[0]) if ver_row else None
        except sqlite3.Error:
            return {
                "mode": "schema_unknown",
                "schema_version": None,
                "adapter": None,
                "tables": sorted(tables),
                "reason": "Таблица schema_version имеет неизвестную структуру",
            }

    if schema_version not in (None, "1", "2", "3", "v1", "v2", "v3", "legacy-c68"):
        return {
            "mode": "schema_unknown",
            "schema_version": schema_version,
            "adapter": None,
            "tables": sorted(tables),
            "reason": f"Неподдерживаемая версия схемы БД: {schema_version}",
        }

    if "tasks" not in tables:
        return {
            "mode": "schema_unknown",
            "schema_version": schema_version,
            "adapter": None,
            "tables": sorted(tables),
            "reason": "В файле tasks.sqlite3 отсутствует обязательная таблица tasks",
        }

    col_rows = conn.execute("PRAGMA table_info(tasks)").fetchall()
    columns = {str(r[1]) for r in col_rows}
    if not {"id", "record"}.issubset(columns):
        return {
            "mode": "schema_unknown",
            "schema_version": schema_version,
            "adapter": None,
            "tables": sorted(tables),
            "reason": f"Незнакомая структура таблицы tasks (колонки: {sorted(columns)})",
        }

    has_sessions = False
    if "sessions" in tables:
        sess_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(sessions)").fetchall()}
        has_sessions = {"session_id", "record"}.issubset(sess_cols) or {"id", "record"}.issubset(sess_cols)

    has_events = False
    if "events" in tables:
        ev_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(events)").fetchall()}
        has_events = (
            {"sequence", "kind"}.issubset(ev_cols)
            or {"id", "kind"}.issubset(ev_cols)
            or {"seq", "kind"}.issubset(ev_cols)
        )

    has_permissions = False
    if "permissions" in tables:
        perm_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(permissions)").fetchall()}
        has_permissions = {"permission_id", "status"}.issubset(perm_cols)

    if schema_version in {"3", "v3"}:
        mode = "core_v3"
        adapter = CORE_V3_ADAPTER_VERSION
    elif schema_version in {"2", "v2"} or has_sessions or has_events:
        mode = "core_v2"
        adapter = CORE_V2_ADAPTER_VERSION
    else:
        mode = "legacy_c68"
        adapter = LEGACY_ADAPTER_VERSION

    return {
        "mode": mode,
        "schema_version": schema_version,
        "adapter": adapter,
        "tables": sorted(tables),
        "has_sessions_table": has_sessions,
        "has_events_table": has_events,
        "has_permissions_table": has_permissions,
        "reason": None,
    }


def _compute_display_status(
    *,
    state: str,
    outcome: str | None,
    cancel_requested: bool,
    cleanup_state: str,
    stop_confirmed: bool,
) -> tuple[str, str, str]:
    """Return (display_severity, display_status_label, cleanup_label).

    Guarantees G03: error/input-required/UNKNOWN never map to 'success';
    completed + unknown cleanup is surfaced as 'warning' with both facts visible.
    """
    cleanup_norm = (cleanup_state or "unknown").lower()
    if cleanup_norm == "verified" and stop_confirmed:
        cleanup_label = "Очистка подтверждена (verified, stop_confirmed=true)"
    elif cleanup_norm == "not_started":
        cleanup_label = "Очистка не запускалась (not_started)"
    elif cleanup_norm == "in_progress":
        cleanup_label = "Очистка выполняется (in_progress)"
    elif cleanup_norm == "quarantined":
        cleanup_label = "Карантин процесса (quarantined, stop_confirmed=false)"
    else:
        cleanup_label = (
            f"Очистка НЕ подтверждена ({cleanup_norm}, stop_confirmed={str(bool(stop_confirmed)).lower()})"
        )

    st = (state or "unknown").lower()
    out = outcome.lower() if isinstance(outcome, str) else None

    if st == "input-required":
        return "attention", "Требуется действие / разрешение (input-required)", cleanup_label

    if st == "queued":
        if cancel_requested:
            return "warning", "В очереди (запрошена отмена)", cleanup_label
        return "info", "В очереди (queued)", cleanup_label

    if st in {"running", "working"}:
        if cancel_requested:
            return "warning", "Выполняется — запрошена отмена (остановка не подтверждена)", cleanup_label
        return "active", f"Выполняется ({st})", cleanup_label

    if st == "cancel_unconfirmed" or (cancel_requested and not stop_confirmed and out in {None, "canceled"}):
        return (
            "error" if cleanup_norm == "quarantined" else "warning",
            "Отмена запрошена, остановка НЕ подтверждена (UNKNOWN)",
            cleanup_label,
        )

    if cleanup_norm == "quarantined":
        return "error", f"Карантин / ошибка очистки (outcome={out or 'none'})", cleanup_label

    if st == "failed" or out in {"failed", "timed_out"}:
        label = "Таймаут выполнения (timed_out)" if out == "timed_out" else "Ошибка выполнения (failed)"
        return "error", label, cleanup_label

    if st == "canceled" or out == "canceled":
        if stop_confirmed and cleanup_norm == "verified":
            return "neutral", "Отменено (остановка подтверждена)", cleanup_label
        return "warning", "Отменено, но очистка НЕ подтверждена", cleanup_label

    if st == "completed" or out == "completed":
        if cleanup_norm == "verified" and stop_confirmed:
            return "success", "Выполнено (очистка подтверждена)", cleanup_label
        return (
            "warning",
            f"Выполнено (completed), но очистка {cleanup_norm.upper()}",
            cleanup_label,
        )

    return "error", f"Неизвестное состояние ({st})", cleanup_label


def _load_attempts_by_task_key(
    state_dir: Path,
    *,
    now_wall: float,
    extra_secrets: Sequence[str] = (),
) -> dict[str, list[dict[str, Any]]]:
    """Read `state_dir/attempts/<task_key>/<nonce>/{meta,result}.json` without touching OS handles."""
    attempts_root = state_dir / "attempts"
    by_key: dict[str, list[dict[str, Any]]] = {}
    if not attempts_root.exists() or not attempts_root.is_dir():
        return by_key

    try:
        task_dirs = sorted(p for p in attempts_root.iterdir() if p.is_dir())
    except OSError:
        return by_key

    for task_dir in task_dirs:
        entries: list[dict[str, Any]] = []
        try:
            nonce_dirs = sorted(p for p in task_dir.iterdir() if p.is_dir())
        except OSError:
            continue
        for nonce_dir in nonce_dirs:
            meta: dict[str, Any] = {}
            res: dict[str, Any] = {}
            meta_file = nonce_dir / "meta.json"
            res_file = nonce_dir / "result.json"
            if meta_file.is_file():
                try:
                    loaded = json.loads(meta_file.read_text(encoding="utf-8"))
                    if isinstance(loaded, dict):
                        meta = loaded
                except Exception:
                    meta = {"read_error": "invalid_meta_json"}
            if res_file.is_file():
                try:
                    loaded_res = json.loads(res_file.read_text(encoding="utf-8"))
                    if isinstance(loaded_res, dict):
                        res = loaded_res
                except Exception:
                    res = {"read_error": "invalid_result_json"}

            if not meta and not res:
                continue

            budget_s = meta.get("effective_budget_s")
            if budget_s is None:
                budget_s = meta.get("execution_budget_s")
            if budget_s is None:
                budget_s = meta.get("timeout_seconds")
            if budget_s is None:
                budget_s = meta.get("wall_clock_timeout_s")
            budget_source_label = meta.get("budget_source")

            monotonic_verified = bool(
                meta.get("monotonic_verified") is True or meta.get("guardian_monotonic_verified") is True
            )
            auth_rem = meta.get("guardian_remaining_s")
            if auth_rem is None and monotonic_verified:
                auth_rem = meta.get("remaining_s")
            if auth_rem is None and monotonic_verified:
                auth_rem = meta.get("remaining_seconds")

            if monotonic_verified and isinstance(auth_rem, (int, float)):
                budget_obj = {
                    "effective_budget_s": float(budget_s) if isinstance(budget_s, (int, float)) else None,
                    "remaining_s": round(max(0.0, float(auth_rem)), 1),
                    "estimated_remaining_s": None,
                    "source": str(budget_source_label or "guardian_monotonic"),
                    "monotonic_verified": True,
                    "status": "authoritative",
                }
            elif isinstance(budget_s, (int, float)) and isinstance(meta.get("started_at"), (int, float)):
                elapsed_wall = max(0.0, now_wall - float(meta["started_at"]))
                est_rem = round(max(0.0, float(budget_s) - elapsed_wall), 1)
                budget_obj = {
                    "effective_budget_s": float(budget_s),
                    "remaining_s": None,
                    "estimated_remaining_s": est_rem,
                    "source": "legacy_wall_clock_estimate",
                    "monotonic_verified": False,
                    "status": "estimated_unverified",
                }
            elif isinstance(budget_s, (int, float)):
                budget_obj = {
                    "effective_budget_s": float(budget_s),
                    "remaining_s": None,
                    "estimated_remaining_s": None,
                    "source": str(budget_source_label or "configured_budget_only"),
                    "monotonic_verified": False,
                    "status": "configured_only",
                }
            else:
                budget_obj = {
                    "effective_budget_s": None,
                    "remaining_s": None,
                    "estimated_remaining_s": None,
                    "source": "unavailable",
                    "monotonic_verified": False,
                    "status": "unavailable",
                }

            reason_txt, reason_trunc, _ = truncate_text(
                res.get("reason") if isinstance(res.get("reason"), str) else None,
                extra_secrets=extra_secrets,
            )
            raw_nonce = str(meta.get("nonce") or nonce_dir.name)
            attempt_ref = hashlib.sha256(f"attempt:{raw_nonce}".encode("utf-8")).hexdigest()[:12]
            entries.append(
                {
                    "nonce": attempt_ref,
                    "attempt_ref": attempt_ref,
                    "job_name": _scrub_string(str(meta.get("job_name") or ""), extra_secrets=extra_secrets)
                    or None,
                    "guardian_pid": meta.get("pid") if isinstance(meta.get("pid"), int) else None,
                    "create_time": meta.get("create_time")
                    if isinstance(meta.get("create_time"), int)
                    else None,
                    "started_at": meta.get("started_at")
                    if isinstance(meta.get("started_at"), (int, float))
                    else None,
                    "committed_outcome": res.get("outcome") if isinstance(res.get("outcome"), str) else None,
                    "cleanup_state": res.get("cleanup_state")
                    if isinstance(res.get("cleanup_state"), str)
                    else None,
                    "complete_tree": res.get("complete_tree")
                    if isinstance(res.get("complete_tree"), bool)
                    else None,
                    "cli_exit": res.get("cli_exit") if isinstance(res.get("cli_exit"), int) else None,
                    "reason": reason_txt,
                    "reason_truncated": reason_trunc,
                    "budget": budget_obj,
                }
            )
        if entries:
            by_key[task_dir.name] = entries
    return by_key


def _extract_artifact_refs(
    raw_artifacts: Any,
    *,
    extra_secrets: Sequence[str] = (),
) -> list[dict[str, Any]]:
    """Extract metadata-only artifact references without reading arbitrary files."""
    if not isinstance(raw_artifacts, list):
        return []
    refs: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_artifacts[:30]):
        if not isinstance(item, dict):
            continue
        name = _scrub_string(str(item.get("name") or f"artifact-{idx}"), extra_secrets=extra_secrets)
        parts = item.get("parts")
        part_kinds: list[str] = []
        execution_summary: dict[str, Any] | None = None
        if isinstance(parts, list):
            for part in parts[:10]:
                if isinstance(part, dict):
                    kind = str(part.get("kind") or "unknown")
                    part_kinds.append(kind)
                    pdata = part.get("data")
                    if isinstance(pdata, dict) and isinstance(pdata.get("execution"), dict):
                        exec_raw = pdata["execution"]
                        execution_summary = {
                            "outcome": exec_raw.get("outcome"),
                            "cleanup_state": exec_raw.get("cleanup_state"),
                            "complete_tree": exec_raw.get("complete_tree"),
                            "guardian_exited": exec_raw.get("guardian_exited"),
                            "cli_exit": exec_raw.get("cli_exit"),
                        }
        ref_entry: dict[str, Any] = {
            "name": name,
            "part_kinds": part_kinds,
            "file_browser_available": False,
        }
        if isinstance(item.get("sha256"), str):
            ref_entry["sha256"] = item["sha256"][:64]
        if isinstance(item.get("uri"), str):
            # Expose only basename/label, never open or proxy arbitrary paths.
            uri_clean = _scrub_string(item["uri"], extra_secrets=extra_secrets)
            ref_entry["reference_label"] = (
                Path(uri_clean).name if ("/" in uri_clean or "\\" in uri_clean) else uri_clean
            )
        if execution_summary is not None:
            ref_entry["execution_evidence"] = sanitize_for_observer(
                execution_summary, extra_secrets=extra_secrets
            )
        refs.append(ref_entry)
    return refs


def _normalize_task_record(
    raw: dict[str, Any],
    *,
    attempts_by_key: dict[str, list[dict[str, Any]]],
    now_wall: float,
    extra_secrets: Sequence[str] = (),
) -> dict[str, Any]:
    task_id = str(raw.get("id") or raw.get("task_id") or "")
    status_obj = raw.get("status")
    if isinstance(status_obj, dict):
        state = str(status_obj.get("state") or "unknown")
    elif isinstance(status_obj, str):
        state = status_obj
    else:
        state = "unknown"

    outcome_raw = raw.get("outcome")
    outcome = str(outcome_raw) if isinstance(outcome_raw, str) and outcome_raw else None
    cancel_requested = bool(raw.get("cancel_requested", False))
    cleanup_state = str(raw.get("cleanup_state") or "unknown")
    stop_confirmed = bool(raw.get("stop_confirmed", False))
    execution_started = bool(raw.get("execution_started", False))

    severity, status_label, cleanup_label = _compute_display_status(
        state=state,
        outcome=outcome,
        cancel_requested=cancel_requested,
        cleanup_state=cleanup_state,
        stop_confirmed=stop_confirmed,
    )

    err_txt, err_trunc, err_len = truncate_text(
        raw.get("error_cause") if isinstance(raw.get("error_cause"), str) else None,
        extra_secrets=extra_secrets,
    )

    task_key = hashlib.sha256(task_id.encode("utf-8")).hexdigest() if task_id else ""
    attempts = list(attempts_by_key.get(task_key, []))

    raw_attempt = raw.get("attempt")
    if isinstance(raw_attempt, dict) and not attempts:
        nonce = str(raw_attempt.get("nonce") or "")
        attempts.append(
            {
                "nonce": nonce or "recorded-attempt",
                "job_name": _scrub_string(str(raw_attempt.get("job_name") or ""), extra_secrets=extra_secrets)
                or None,
                "guardian_pid": raw.get("pid") if isinstance(raw.get("pid"), int) else None,
                "create_time": raw.get("create_time") if isinstance(raw.get("create_time"), int) else None,
                "started_at": None,
                "committed_outcome": outcome,
                "cleanup_state": cleanup_state,
                "complete_tree": None,
                "cli_exit": raw.get("cli_exit") if isinstance(raw.get("cli_exit"), int) else None,
                "reason": None,
                "reason_truncated": False,
                "budget": {
                    "effective_budget_s": None,
                    "remaining_s": None,
                    "estimated_remaining_s": None,
                    "source": "unavailable",
                    "monotonic_verified": False,
                    "status": "unavailable",
                },
            }
        )

    # Derive task-level effective budget from authoritative task record or latest attempt.
    task_budget_s = raw.get("effective_budget_s")
    if task_budget_s is None:
        task_budget_s = raw.get("execution_budget_s")
    if task_budget_s is None:
        task_budget_s = raw.get("turn_budget_s")

    if attempts:
        latest_budget = dict(attempts[-1]["budget"])
        if latest_budget.get("effective_budget_s") is None and isinstance(task_budget_s, (int, float)):
            latest_budget["effective_budget_s"] = float(task_budget_s)
            latest_budget["source"] = str(raw.get("budget_source") or "task_record")
            latest_budget["status"] = "configured_only"
        budget_info = latest_budget
    elif isinstance(task_budget_s, (int, float)):
        monotonic_ok = bool(raw.get("monotonic_verified") is True)
        rem_raw = raw.get("guardian_remaining_s")
        budget_info = {
            "effective_budget_s": float(task_budget_s),
            "remaining_s": round(max(0.0, float(rem_raw)), 1)
            if monotonic_ok and isinstance(rem_raw, (int, float))
            else None,
            "estimated_remaining_s": None,
            "source": str(
                raw.get("budget_source") or ("guardian_monotonic" if monotonic_ok else "task_record")
            ),
            "monotonic_verified": monotonic_ok,
            "status": "authoritative"
            if monotonic_ok and isinstance(rem_raw, (int, float))
            else "configured_only",
        }
    else:
        budget_info = {
            "effective_budget_s": None,
            "remaining_s": None,
            "estimated_remaining_s": None,
            "source": "unavailable",
            "monotonic_verified": False,
            "status": "unavailable",
        }

    agent_id = _scrub_string(
        str(raw.get("agent") or raw.get("agent_id") or "unspecified"), extra_secrets=extra_secrets
    )
    context_id = _scrub_string(
        str(raw.get("context_id") or raw.get("session_id") or "default"),
        extra_secrets=extra_secrets,
    )

    created_at = raw.get("created_at") if isinstance(raw.get("created_at"), (int, float)) else None
    updated_at = raw.get("updated_at") if isinstance(raw.get("updated_at"), (int, float)) else None
    if created_at is None and attempts and isinstance(attempts[0].get("started_at"), (int, float)):
        created_at = attempts[0]["started_at"]

    return {
        "task_id": task_id,
        "state": state,
        "outcome": outcome,
        "cancel_requested": cancel_requested,
        "cleanup_state": cleanup_state,
        "stop_confirmed": stop_confirmed,
        "execution_started": execution_started,
        "display_severity": severity,
        "display_status_label": status_label,
        "cleanup_label": cleanup_label,
        "transport_status": _scrub_string(
            str(raw.get("transport_status") or "unknown"), extra_secrets=extra_secrets
        ),
        "cli_exit": raw.get("cli_exit") if isinstance(raw.get("cli_exit"), int) else None,
        "envelope_valid": raw.get("envelope_valid") if isinstance(raw.get("envelope_valid"), bool) else None,
        "acceptance": _scrub_string(
            str(raw.get("acceptance") or "not_evaluated"), extra_secrets=extra_secrets
        ),
        "error_cause": err_txt,
        "error_cause_truncated": err_trunc,
        "error_cause_original_length": err_len,
        "owner_fingerprint": _owner_fingerprint(raw.get("owner_key")),
        "agent_id": agent_id,
        "context_id": context_id,
        "created_at": created_at,
        "updated_at": updated_at,
        "budget": budget_info,
        "attempts": attempts,
        "artifact_refs": _extract_artifact_refs(raw.get("artifacts"), extra_secrets=extra_secrets),
    }


def _read_supervisor_state(state_dir: Path, *, extra_secrets: Sequence[str] = ()) -> dict[str, Any]:
    sup_file = state_dir / "qwen_supervisor.json"
    if not sup_file.exists():
        return {"present": False, "status": "not_configured", "details": None}
    try:
        raw = json.loads(sup_file.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return {"present": True, "status": "invalid_format", "details": None}
        return {
            "present": True,
            "status": str(raw.get("status") or "observed"),
            "details": sanitize_for_observer(raw, extra_secrets=extra_secrets),
        }
    except Exception:
        return {"present": True, "status": "read_error", "details": None}


def _read_sanitized_profiles(
    workspace: Path | None,
    *,
    extra_secrets: Sequence[str] = (),
) -> list[dict[str, Any]]:
    """Load configured profiles safely without exposing env/tokens/raw secret argv."""
    config_candidate: Path | None = None
    if workspace is not None:
        for rel in ("configs/agent_mesh_agents.json", "configs/agents.json", "configs/agents.example.json"):
            cand = workspace / rel
            if cand.is_file():
                config_candidate = cand
                break
    try:
        raw_profiles = load_agent_profiles(config_candidate)
    except Exception:
        return []

    items: list[dict[str, Any]] = []
    if not isinstance(raw_profiles, dict):
        return items

    for agent_id, cfg in sorted(raw_profiles.items()):
        if not isinstance(cfg, dict):
            continue
        argv_raw = cfg.get("argv")
        executable = (
            str(argv_raw[0])
            if isinstance(argv_raw, list) and argv_raw
            else str(cfg.get("executable") or agent_id)
        )
        supports_acp = cfg.get("supports_acp")
        acp_verified = bool(cfg.get("acp_verified") is True)
        status_str = str(
            cfg.get("capability_status")
            or (
                "verified"
                if acp_verified
                else ("declared_unverified" if supports_acp else "headless_or_unsupported")
            )
        )
        items.append(
            {
                "agent_id": _scrub_string(str(agent_id), extra_secrets=extra_secrets),
                "executable": Path(_scrub_string(executable, extra_secrets=extra_secrets)).name
                or str(agent_id),
                "transport": _scrub_string(
                    str(cfg.get("transport") or ("acp_stdio" if supports_acp else "headless_cli")),
                    extra_secrets=extra_secrets,
                ),
                "supports_acp": bool(supports_acp) if isinstance(supports_acp, bool) else False,
                "acp_verified": acp_verified,
                "capability_status": status_str,
                "default_budget_s": float(cfg["turn_budget_s"])
                if isinstance(cfg.get("turn_budget_s"), (int, float))
                else None,
            }
        )
    return items


def _read_sessions_from_db(
    conn: sqlite3.Connection,
    *,
    extra_secrets: Sequence[str] = (),
) -> list[dict[str, Any]]:
    col_rows = conn.execute("PRAGMA table_info(sessions)").fetchall()
    cols = {str(r[1]) for r in col_rows}
    id_col = "session_id" if "session_id" in cols else "id"
    rows = conn.execute(f"SELECT {id_col}, record FROM sessions ORDER BY {id_col} ASC LIMIT 200").fetchall()
    items: list[dict[str, Any]] = []
    for sid, rec_txt in rows:
        try:
            rec = json.loads(rec_txt) if isinstance(rec_txt, str) else {}
        except Exception:
            rec = {}
        if not isinstance(rec, dict):
            rec = {}
        # Never infer health from mere presence of a session row (§4.3).
        health_verified = bool(rec.get("health_verified") is True)
        items.append(
            {
                "session_id": _scrub_string(str(sid), extra_secrets=extra_secrets),
                "agent_id": _scrub_string(str(rec.get("agent_id") or "unknown"), extra_secrets=extra_secrets),
                "state": _scrub_string(
                    str(rec.get("state") or "recorded_unverified"), extra_secrets=extra_secrets
                ),
                "health_status": "verified_alive" if health_verified else "unverified_record_only",
                "current_task_id": _scrub_string(
                    str(rec.get("current_task_id") or ""), extra_secrets=extra_secrets
                )
                or None,
                "turn_id": _scrub_string(str(rec.get("turn_id") or ""), extra_secrets=extra_secrets) or None,
                "updated_at": rec.get("updated_at")
                if isinstance(rec.get("updated_at"), (int, float))
                else None,
            }
        )
    return items
