"""Real-time and snapshot dashboard for Router Agent Mesh (`agent-mesh top`).

Inspects active kernel Job containment, monotonic budgets, TaskBook SQLite state,
and supervisor health with zero secret leakage (MK7).
"""

from __future__ import annotations

from contextlib import closing
import json
from pathlib import Path
import secrets
import sqlite3
import time
from typing import Any

from agent_mesh.process_control import ProcessIdentity, observe_process
from agent_mesh.unified_telemetry import collect_unified_telemetry


def capture_dashboard_snapshot(
    state_dir: Path,
    workspace: Path | None = None,
) -> dict[str, Any]:
    """Capture a point-in-time snapshot of the Agent Mesh runtime state."""
    state_dir = Path(state_dir).resolve()
    db_path = state_dir / "tasks.sqlite3"

    # 1. TaskBook state counts
    task_counts: dict[str, int] = {
        "total": 0,
        "running": 0,
        "completed": 0,
        "failed": 0,
        "canceled": 0,
        "cancel_unconfirmed": 0,
        "quarantined": 0,
    }
    active_tasks: list[dict[str, Any]] = []

    if db_path.exists():
        try:
            uri = f"{db_path.resolve().as_uri()}?mode=ro"
            with closing(sqlite3.connect(uri, uri=True, timeout=0.25)) as db:
                rows = db.execute("""
                    SELECT json_extract(safe_record, '$.id'),
                           json_extract(safe_record, '$.owner_key'),
                           json_extract(safe_record, '$.status.state'),
                           json_extract(safe_record, '$.outcome'),
                           json_extract(safe_record, '$.cancel_requested'),
                           json_extract(safe_record, '$.stop_confirmed'),
                           json_extract(safe_record, '$.cleanup_state')
                    FROM (
                        SELECT id, CASE WHEN json_valid(record) THEN record END AS safe_record
                        FROM tasks
                    )
                    WHERE safe_record IS NOT NULL
                    ORDER BY id
                """).fetchall()
            task_counts["total"] = len(rows)
            for task_id, owner, st, out, cancel_requested, stop_confirmed, cleanup in rows:
                st = st if st is not None else "unknown"
                cleanup = cleanup if cleanup is not None else "unknown"

                if st == "running":
                    task_counts["running"] += 1
                elif out == "completed":
                    task_counts["completed"] += 1
                elif out == "canceled":
                    task_counts["canceled"] += 1
                elif out == "failed":
                    task_counts["failed"] += 1

                if cleanup == "unknown" and cancel_requested:
                    task_counts["cancel_unconfirmed"] += 1
                if cleanup == "quarantined":
                    task_counts["quarantined"] += 1

                if st == "running" or cleanup in ("unknown", "quarantined"):
                    active_tasks.append({
                        "task_id": task_id,
                        "owner": owner if owner is not None else "unknown",
                        "state": st,
                        "outcome": out,
                        "stop_confirmed": bool(stop_confirmed),
                        "cleanup_state": cleanup,
                    })
        except Exception as exc:
            task_counts["error"] = str(exc)

    # 2. Attempts inspection (monotonic budget and kernel job presence)
    attempts_root = state_dir / "attempts"
    active_attempts: list[dict[str, Any]] = []

    if attempts_root.exists() and attempts_root.is_dir():
        try:
            for task_dir in attempts_root.iterdir():
                if not task_dir.is_dir():
                    continue
                for nonce_dir in task_dir.iterdir():
                    if not nonce_dir.is_dir():
                        continue
                    meta_file = nonce_dir / "meta.json"
                    if not meta_file.exists():
                        continue
                    try:
                        meta = json.loads(meta_file.read_text(encoding="utf-8"))
                    except Exception:
                        continue

                    pid = meta.get("pid")
                    ctime = meta.get("create_time")
                    proc_state = "UNKNOWN"
                    if pid and ctime:
                        try:
                            ident = ProcessIdentity(int(pid), int(ctime))
                            obs = observe_process(ident)
                            proc_state = obs.state.value
                        except Exception:
                            proc_state = "UNKNOWN"

                    # Compute remaining monotonic budget if alive
                    budget_s = meta.get("execution_budget_s")
                    started_at = meta.get("started_at", 0.0)
                    elapsed_s = time.time() - started_at if started_at else 0.0
                    remaining_s = max(0.0, float(budget_s) - elapsed_s) if budget_s else None

                    active_attempts.append({
                        "nonce": meta.get("nonce"),
                        "job_name": meta.get("job_name"),
                        "guardian_pid": pid,
                        "guardian_state": proc_state,
                        "execution_budget_s": budget_s,
                        "elapsed_s": round(elapsed_s, 1),
                        "remaining_s": round(remaining_s, 1) if remaining_s is not None else None,
                    })
        except Exception as exc:
            active_attempts.append({"error": str(exc)})

    # 3. Supervisor health (token redacted MK7)
    supervisor_info: dict[str, Any] | None = None
    sup_file = state_dir / "qwen_supervisor.json"
    if sup_file.exists():
        try:
            raw_sup = json.loads(sup_file.read_text(encoding="utf-8"))
            # Enforce MK7 secret redaction
            if isinstance(raw_sup, dict):
                redacted_sup = dict(raw_sup)
                for k in list(redacted_sup.keys()):
                    if "token" in k.lower() or "secret" in k.lower() or "key" in k.lower():
                        redacted_sup[k] = "<redacted>"
                supervisor_info = redacted_sup
        except Exception:
            supervisor_info = {"status": "error_reading_supervisor_state"}

    snapshot = {
        "timestamp": time.time(),
        "workspace": str(workspace.resolve()) if workspace else None,
        "state_dir": str(state_dir.resolve()),
        "task_counts": task_counts,
        "active_tasks": active_tasks,
        "active_attempts": active_attempts,
        "supervisor": supervisor_info,
    }
    try:
        telemetry = collect_unified_telemetry(state_dir, workspace=workspace)
        snapshot["telemetry_summary"] = {
            "router_mcp_calls": telemetry["router_mcp"]["total_calls"],
            "gateway_tasks_total": telemetry["gateway_ledger"]["total"],
            "hook_events": telemetry["antigravity_hooks"]["events"],
            "egress_artifact_count": telemetry["bridges_and_egress"]["egress_artifact_count"],
            "staging_records": telemetry["bridges_and_egress"]["staging_records"],
        }
    except Exception:
        pass
    return snapshot


def capture_observer_snapshot(
    state_dir: str | Path,
    workspace: str | Path | None = None,
    *,
    status_filter: str | None = None,
    limit: int = 100,
    offset: int = 0,
    after_event_id: int = 0,
) -> dict[str, Any]:
    """Point-in-time observer view across tasks, permissions, and events in read-only mode."""
    state_dir = Path(state_dir).resolve()
    db_path = state_dir / "tasks.sqlite3"
    observed_at = time.time()
    snapshot_id = f"obs_{secrets.token_hex(8)}"

    task_counts: dict[str, int] = {
        "total": 0,
        "running": 0,
        "input_required": 0,
        "completed": 0,
        "failed": 0,
        "canceled": 0,
        "cancel_unconfirmed": 0,
        "quarantined": 0,
    }
    all_extracted_tasks: list[dict[str, Any]] = []
    pending_permissions: list[dict[str, Any]] = []
    events: list[dict[str, Any]] = []
    next_cursor = after_event_id

    if db_path.exists():
        try:
            uri = f"{db_path.as_uri()}?mode=ro"
            with closing(sqlite3.connect(uri, uri=True, timeout=5)) as db:
                db.execute("PRAGMA query_only=ON")
                db.execute("PRAGMA busy_timeout=5000")

                rows = db.execute("SELECT id, record FROM tasks ORDER BY id ASC").fetchall()
                task_counts["total"] = len(rows)
                for r in rows:
                    try:
                        t = json.loads(r[1])
                    except Exception:
                        continue
                    st = t.get("status", {}).get("state", "unknown")
                    out = t.get("outcome")
                    cleanup = t.get("cleanup_state", "unknown")

                    if st == "running":
                        task_counts["running"] += 1
                    elif st == "input-required":
                        task_counts["input_required"] += 1
                    elif out == "completed":
                        task_counts["completed"] += 1
                    elif out == "canceled":
                        task_counts["canceled"] += 1
                    elif out == "failed":
                        task_counts["failed"] += 1

                    if cleanup == "unknown" and t.get("cancel_requested"):
                        task_counts["cancel_unconfirmed"] += 1
                    if cleanup == "quarantined":
                        task_counts["quarantined"] += 1

                    task_entry = {
                        "task_id": t.get("id"),
                        "owner": t.get("owner_key", "unknown"),
                        "state": st,
                        "outcome": out,
                        "cancel_requested": bool(t.get("cancel_requested")),
                        "stop_confirmed": bool(t.get("stop_confirmed")),
                        "cleanup_state": cleanup,
                        "effective_budget_s": (t.get("attempt") or {}).get("execution_budget_s"),
                        "budget_source": (t.get("attempt") or {}).get("budget_source", "default"),
                    }
                    if status_filter:
                        if st == status_filter or out == status_filter:
                            all_extracted_tasks.append(task_entry)
                    else:
                        all_extracted_tasks.append(task_entry)

                perm_rows = db.execute(
                    """
                    SELECT permission_id, owner_key, session_id, turn_id, task_id, request_id,
                           operation, options_json, status, expires_at, created_at
                    FROM permissions
                    WHERE status = 'pending' AND expires_at > ?
                    ORDER BY created_at ASC
                    """,
                    (observed_at,),
                ).fetchall()
                for pr in perm_rows:
                    pending_permissions.append({
                        "permission_id": pr[0],
                        "owner_key": pr[1],
                        "session_id": pr[2],
                        "turn_id": pr[3],
                        "task_id": pr[4],
                        "request_id": pr[5],
                        "operation": pr[6],
                        "options": json.loads(pr[7]) if pr[7] else [],
                        "status": pr[8],
                        "expires_at": pr[9],
                        "created_at": pr[10],
                    })

                evt_rows = db.execute(
                    """
                    SELECT id, schema_version, event_id, seq, task_id, session_id, turn_id,
                           kind, producer, provenance, payload_json, artifact_ref, created_at
                    FROM events
                    WHERE id > ?
                    ORDER BY id ASC LIMIT 100
                    """,
                    (after_event_id,),
                ).fetchall()
                for er in evt_rows:
                    events.append({
                        "id": er[0],
                        "schema_version": er[1],
                        "event_id": er[2],
                        "seq": er[3],
                        "task_id": er[4],
                        "session_id": er[5],
                        "turn_id": er[6],
                        "kind": er[7],
                        "producer": er[8],
                        "provenance": er[9],
                        "payload": json.loads(er[10]) if er[10] else {},
                        "artifact_ref": er[11],
                        "created_at": er[12],
                    })
                if events:
                    next_cursor = events[-1]["id"]
        except Exception as exc:
            task_counts["error"] = str(exc)

    paginated_tasks = all_extracted_tasks[offset : offset + limit]

    mb_stats: dict[str, Any] = {"pending_inbox": 0}
    mb_db = state_dir / "message_board.sqlite3"
    if mb_db.exists():
        try:
            with closing(sqlite3.connect(f"{mb_db.as_uri()}?mode=ro", uri=True, timeout=5)) as mdb:
                mdb.execute("PRAGMA query_only=ON")
                r = mdb.execute("SELECT count(*) FROM inbox_messages WHERE status = 'pending'").fetchone()
                if r:
                    mb_stats["pending_inbox"] = r[0]
        except Exception:
            pass

    mem_stats: dict[str, Any] = {"total_facts": 0, "verified_facts": 0}
    mem_db = state_dir / "memory_store.sqlite3"
    if mem_db.exists():
        try:
            with closing(sqlite3.connect(f"{mem_db.as_uri()}?mode=ro", uri=True, timeout=5)) as memdb:
                memdb.execute("PRAGMA query_only=ON")
                r_tot = memdb.execute("SELECT count(*) FROM facts").fetchone()
                r_ver = memdb.execute("SELECT count(*) FROM facts WHERE verification_status = 'verified'").fetchone()
                if r_tot:
                    mem_stats["total_facts"] = r_tot[0]
                if r_ver:
                    mem_stats["verified_facts"] = r_ver[0]
        except Exception:
            pass

    return {
        "schema_version": 2,
        "snapshot_id": snapshot_id,
        "observed_at": observed_at,
        "task_counts": task_counts,
        "tasks": paginated_tasks,
        "pagination": {
            "limit": limit,
            "offset": offset,
            "total": len(all_extracted_tasks),
        },
        "pending_permissions": pending_permissions,
        "events": events,
        "next_cursor": next_cursor,
        "capabilities": {
            "acp_v1": True,
            "task_service_v2": True,
            "event_journal": True,
            "session_pool": True,
            "provenance_memory": True,
            "fenced_leases": True,
            "sqlite_inbox": True,
        },
        "capability_diagnostics": {
            "acp_v1": {"supported": True, "availability": "available"},
            "task_service_v2": {"supported": True, "availability": "available" if db_path.exists() else "unavailable"},
            "event_journal": {"supported": True, "availability": "available" if db_path.exists() else "unavailable"},
            "session_pool": {"supported": True, "availability": "available" if (state_dir / "observer" / "pools").exists() else "empty"},
            "provenance_memory": {"supported": True, "availability": "available" if mem_db.exists() else "unavailable"},
            "fenced_leases": {"supported": True, "availability": "available" if (state_dir / "file_leases.sqlite3").exists() else "unavailable"},
            "sqlite_inbox": {"supported": True, "availability": "available" if mb_db.exists() else "unavailable"},
        },
        "message_board_stats": mb_stats,
        "memory_store_stats": mem_stats,
    }


def render_dashboard(snapshot: dict[str, Any]) -> str:
    """Render snapshot into human-readable text dashboard."""
    lines: list[str] = []
    lines.append("Router Agent Mesh - Real-Time Dashboard (agent-mesh top)")
    lines.append("=" * 70)
    lines.append(f"State dir: {snapshot.get('state_dir')}")
    if snapshot.get("workspace"):
        lines.append(f"Workspace: {snapshot.get('workspace')}")

    # TaskBook summary
    tc = snapshot.get("task_counts", {})
    lines.append("\nTask Summary:")
    lines.append(
        f"  Total: {tc.get('total', 0)} | Running: {tc.get('running', 0)} | "
        f"Completed: {tc.get('completed', 0)} | Failed: {tc.get('failed', 0)} | "
        f"Canceled: {tc.get('canceled', 0)}"
    )
    if tc.get("cancel_unconfirmed", 0) > 0 or tc.get("quarantined", 0) > 0:
        lines.append(
            f"  [WARN] Cancel Unconfirmed: {tc.get('cancel_unconfirmed', 0)} | "
            f"Quarantined: {tc.get('quarantined', 0)}"
        )

    # Active attempts
    attempts = snapshot.get("active_attempts", [])
    lines.append(f"\nActive Attempts & Kernel Jobs ({len(attempts)}):")
    if not attempts:
        lines.append("  (no active attempts)")
    else:
        lines.append(f"  {'NONCE':<18} {'GUARDIAN PID':<14} {'STATE':<14} {'BUDGET':<10} {'REMAINING'}")
        lines.append("  " + "-" * 66)
        for att in attempts:
            nonce = str(att.get("nonce", ""))[:16]
            gpid = str(att.get("guardian_pid", "-"))
            st = str(att.get("guardian_state", "-"))
            bgt = f"{att.get('execution_budget_s', '-')}s"
            rem = f"{att.get('remaining_s', '-')}s"
            lines.append(f"  {nonce:<18} {gpid:<14} {st:<14} {bgt:<10} {rem}")

    # Active tasks
    active_t = snapshot.get("active_tasks", [])
    if active_t:
        lines.append(f"\nActive Tasks ({len(active_t)}):")
        lines.append(f"  {'TASK ID':<36} {'STATE':<16} {'CLEANUP'}")
        lines.append("  " + "-" * 62)
        for t in active_t:
            tid = str(t.get("task_id", ""))[:34]
            st = str(t.get("state", "-"))
            cl = str(t.get("cleanup_state", "-"))
            lines.append(f"  {tid:<36} {st:<16} {cl}")

    # Supervisor
    sup = snapshot.get("supervisor")
    if sup:
        lines.append("\nSupervisor:")
        for k, v in sup.items():
            lines.append(f"  {k}: {v}")

    return "\n".join(lines)


def run_top_loop(
    state_dir: Path,
    workspace: Path | None = None,
    interval_s: float = 2.0,
    once: bool = False,
    as_json: bool = False,
) -> int:
    """Run interactive top loop or emit one-shot report."""
    try:
        while True:
            snap = capture_dashboard_snapshot(state_dir, workspace)
            if as_json:
                print(json.dumps(snap, ensure_ascii=False, indent=2))
            else:
                if not once:
                    # Clear screen on ANSI terminals
                    print("\033[2J\033[H", end="")
                print(render_dashboard(snap))

            if once:
                break
            time.sleep(interval_s)
        return 0
    except KeyboardInterrupt:
        return 0
