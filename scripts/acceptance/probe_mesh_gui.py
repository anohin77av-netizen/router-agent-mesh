"""Live HTTP/SQLite acceptance probe for Agent Mesh Inspector (GUI-01).

Contract verification:
- Supports CLI invocation: `python scripts/acceptance/probe_mesh_gui.py --out <out>` and `--help`.
- Creates isolated runtime: `<out>/runtime/workspace`, `<out>/runtime/state` (outside workspace!),
  `<out>/runtime/foreign_cwd`, and `<out>/runtime/observer.token`.
- Populates `tasks.sqlite3` with full matrix of states (queued, running, input-required,
  completed+verified, completed+unknown, cancel_unconfirmed, quarantined, and canary secrets).
- Captures pre-run database snapshot (tables, row count, logical dump SHA-256, absence of schema_version).
- Tests negative CLI launches (rejects external bind 0.0.0.0, rejects missing --token-file).
- Launches real child process `sys.executable -m agent_mesh.cli gui ...` with cwd=foreign_cwd.
- Performs full matrix of live HTTP checks (G02, G03, G04, G08, G09).
- Shuts down only its own child process, verifies database logical dump SHA-256 is 100% bitwise
  identical, saves detailed JSON report to `<out>/probe_report.json`, and exits 0 on 100% PASS.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import subprocess
import sys
import time
from typing import Any

try:
    import psutil
except ImportError:
    psutil = None  # type: ignore[assignment]


def _init_rich_fixture_db(state_dir: Path, canary_token: str) -> None:
    """Populate tasks.sqlite3 with the complete test matrix of task states and attempts."""
    db_path = state_dir / "tasks.sqlite3"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        db_path.unlink()

    tasks: list[dict[str, Any]] = [
        {
            "id": "task-01-queued",
            "status": {"state": "queued"},
            "agent": "worker-alpha",
            "context_id": "ctx-main",
            "outcome": None,
            "cancel_requested": False,
            "cleanup_state": "not_started",
            "stop_confirmed": False,
        },
        {
            "id": "task-02-running",
            "status": {"state": "running"},
            "agent": "worker-beta",
            "context_id": "ctx-main",
            "outcome": None,
            "cancel_requested": False,
            "cleanup_state": "in_progress",
            "stop_confirmed": False,
            "execution_started": True,
        },
        {
            "id": "task-03-input-req",
            "status": {"state": "input-required"},
            "agent": "worker-gamma",
            "context_id": "ctx-approval",
            "outcome": None,
            "cancel_requested": False,
            "cleanup_state": "not_started",
            "stop_confirmed": False,
        },
        {
            "id": "task-04-comp-verified",
            "status": {"state": "completed"},
            "agent": "worker-alpha",
            "context_id": "ctx-main",
            "outcome": "completed",
            "cancel_requested": False,
            "cleanup_state": "verified",
            "stop_confirmed": True,
            "execution_started": True,
        },
        {
            "id": "task-05-comp-unknown-cleanup",
            "status": {"state": "completed"},
            "agent": "worker-beta",
            "context_id": "ctx-main",
            "outcome": "completed",
            "cancel_requested": False,
            "cleanup_state": "unknown",
            "stop_confirmed": False,
            "execution_started": True,
        },
        {
            "id": "task-06-cancel-unconf",
            "status": {"state": "cancel_unconfirmed"},
            "agent": "worker-gamma",
            "context_id": "ctx-main",
            "outcome": None,
            "cancel_requested": True,
            "cleanup_state": "unknown",
            "stop_confirmed": False,
            "execution_started": True,
        },
        {
            "id": "task-07-quarantined",
            "status": {"state": "failed"},
            "agent": "worker-alpha",
            "context_id": "ctx-main",
            "outcome": "failed",
            "cancel_requested": False,
            "cleanup_state": "quarantined",
            "stop_confirmed": False,
            "execution_started": True,
        },
        {
            "id": "task-08-canary",
            "status": {"state": "completed"},
            "agent": "worker-canary",
            "context_id": "ctx-canary",
            "outcome": "completed",
            "cancel_requested": False,
            "cleanup_state": "verified",
            "stop_confirmed": True,
            "owner_key": "CANARY_SECRET_OWNER_KEY_XYZ_7777",
            "error_cause": (
                "Probe canary test: Authorization: Bearer CANARY_PROBE_SECRET_98765 and "
                "sk-canary-secret-123456789 and "
                "payload <img src=x onerror=alert(1)>"
            ),
            "artifacts": [
                {
                    "name": "canary_artifact_<img src=x onerror=alert(1)>",
                    "uri": f"C:/safe/logs/{canary_token}.txt",
                }
            ],
        },
    ]

    with sqlite3.connect(db_path) as conn:
        conn.execute("CREATE TABLE tasks (id TEXT PRIMARY KEY, record TEXT)")
        for t in tasks:
            conn.execute(
                "INSERT INTO tasks (id, record) VALUES (?, ?)",
                (t["id"], json.dumps(t)),
            )

    # Populate attempt directory for running task to test legacy budget estimation
    t2_key = hashlib.sha256("task-02-running".encode("utf-8")).hexdigest()
    attempt_dir = state_dir / "attempts" / t2_key / "nonce-run-001"
    attempt_dir.mkdir(parents=True, exist_ok=True)
    meta = {
        "nonce": "nonce-run-001",
        "job_name": "Job_Run_001",
        "pid": 12345,
        "create_time": 1000000000,
        "started_at": time.time() - 15.0,
        "execution_budget_s": 120.0,
    }
    (attempt_dir / "meta.json").write_text(json.dumps(meta), encoding="utf-8")


def _capture_db_fingerprint(db_path: Path) -> dict[str, Any]:
    """Capture precise structural and logical fingerprint of tasks.sqlite3."""
    if not db_path.exists():
        return {
            "exists": False,
            "tables": [],
            "row_count": 0,
            "dump_sha256": None,
            "has_schema_version": False,
        }

    with sqlite3.connect(db_path) as conn:
        tables = sorted(r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall())
        rows = conn.execute("SELECT id, record FROM tasks ORDER BY id ASC").fetchall() if "tasks" in tables else []
        dump_str = json.dumps(rows, sort_keys=True)
        digest = hashlib.sha256(dump_str.encode("utf-8")).hexdigest()
        has_schema = "schema_version" in tables or "schema_meta" in tables

    return {
        "exists": True,
        "tables": tables,
        "row_count": len(rows),
        "dump_sha256": digest,
        "has_schema_version": has_schema,
    }


def _raw_http(
    host: str,
    port: int,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | str | None = None,
    timeout: float = 5.0,
) -> tuple[int, dict[str, str], bytes]:
    """Perform raw HTTP request using http.client to test loopback server."""
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        hdrs = dict(headers or {})
        hdrs.setdefault("Host", f"{host}:{port}")
        body_bytes = body.encode("utf-8") if isinstance(body, str) else body
        conn.request(method, path, body=body_bytes, headers=hdrs)
        resp = conn.getresponse()
        resp_headers = {k: v for k, v in resp.getheaders()}
        resp_body = resp.read()
        return resp.status, resp_headers, resp_body
    finally:
        conn.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Live acceptance probe for Agent Mesh Inspector (GUI-01)")
    parser.add_argument(
        "--out",
        default="artifacts/mesh_gui/live",
        help="Output directory for runtime and probe_report.json (default: artifacts/mesh_gui/live)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="Overall probe timeout in seconds (default: 30.0)",
    )
    args = parser.parse_args()

    out_dir = Path(args.out).resolve()
    runtime_dir = out_dir / "runtime"
    workspace = runtime_dir / "workspace"
    state_dir = runtime_dir / "state"
    foreign_cwd = runtime_dir / "foreign_cwd"
    token_file = runtime_dir / "observer.token"
    report_file = out_dir / "probe_report.json"

    # 1. Prepare isolated directories
    workspace.mkdir(parents=True, exist_ok=True)
    state_dir.mkdir(parents=True, exist_ok=True)
    foreign_cwd.mkdir(parents=True, exist_ok=True)

    # 2. Generate random high-entropy observer token
    observer_token = f"probe_observer_token_{secrets.token_urlsafe(32)}"
    token_file.write_text(observer_token, encoding="utf-8")

    # 3. Populate rich fixture database
    _init_rich_fixture_db(state_dir, canary_token=observer_token)

    # 4. Capture database fingerprint BEFORE launching GUI
    db_path = state_dir / "tasks.sqlite3"
    pre_fp = _capture_db_fingerprint(db_path)

    checks: list[dict[str, Any]] = []

    def record_check(cid: str, passed: bool, summary: str, details: Any = None) -> None:
        status_str = "PASS" if passed else "FAIL"
        print(f"[{status_str}] {cid}: {summary}")
        checks.append({
            "id": cid,
            "status": status_str,
            "summary": summary,
            "details": details,
        })

    # 5. Check pre-run invariants
    record_check(
        "G04_pre_snapshot_integrity",
        pre_fp["exists"] and pre_fp["row_count"] == 8 and not pre_fp["has_schema_version"],
        "Pre-run tasks.sqlite3 contains 8 records and no schema_version table",
        pre_fp,
    )

    # Configure child process environment with project root on PYTHONPATH
    project_root = Path(__file__).resolve().parent.parent.parent
    child_env = dict(os.environ)
    existing_pp = child_env.get("PYTHONPATH", "")
    child_env["PYTHONPATH"] = (
        f"{project_root}{os.pathsep}{existing_pp}" if existing_pp else str(project_root)
    )

    # 6. Negative CLI checks
    # 6a. External bind 0.0.0.0 must be rejected
    neg_cmd_1 = [
        sys.executable,
        "-m",
        "agent_mesh.cli",
        "gui",
        "--state-dir",
        str(state_dir),
        "--workspace",
        str(workspace),
        "--token-file",
        str(token_file),
        "--host",
        "0.0.0.0",
        "--port",
        "0",
    ]
    res_1 = subprocess.run(
        neg_cmd_1,
        cwd=str(foreign_cwd),
        env=child_env,
        capture_output=True,
        text=True,
        check=False,
    )
    record_check(
        "G08_reject_external_bind",
        res_1.returncode != 0,
        "CLI rejects external bind --host 0.0.0.0",
        {"exit_code": res_1.returncode, "stderr": res_1.stderr.strip()[:200]},
    )

    # 6b. Missing --token-file must exit with code 2
    neg_cmd_2 = [
        sys.executable,
        "-m",
        "agent_mesh.cli",
        "gui",
        "--state-dir",
        str(state_dir),
        "--workspace",
        str(workspace),
    ]
    res_2 = subprocess.run(
        neg_cmd_2,
        cwd=str(foreign_cwd),
        env=child_env,
        capture_output=True,
        text=True,
        check=False,
    )
    record_check(
        "G08_reject_missing_token_file",
        res_2.returncode == 2,
        "CLI rejects launch without mandatory --token-file (exit code 2)",
        {"exit_code": res_2.returncode, "stderr": res_2.stderr.strip()[:200]},
    )

    # 7. Launch actual GUI child process
    gui_cmd = [
        sys.executable,
        "-m",
        "agent_mesh.cli",
        "gui",
        "--state-dir",
        str(state_dir),
        "--workspace",
        str(workspace),
        "--token-file",
        str(token_file),
        "--host",
        "127.0.0.1",
        "--port",
        "0",
    ]

    proc = subprocess.Popen(
        gui_cmd,
        cwd=str(foreign_cwd),
        env=child_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )

    proc_pid = proc.pid
    proc_create_time = (
        psutil.Process(proc_pid).create_time() if psutil is not None else time.time()
    )

    base_url: str | None = None
    server_port: int | None = None
    stdout_lines: list[str] = []

    # Read listening URL from stdout
    url_re = re.compile(r"listening on (http://127\.0\.0\.1:(\d+)/)")
    start_wait = time.monotonic()
    while time.monotonic() - start_wait < 15.0:
        if proc.poll() is not None:
            break
        line = proc.stdout.readline() if proc.stdout else ""
        if line:
            stdout_lines.append(line.strip())
            m = url_re.search(line)
            if m:
                base_url = m.group(1)
                server_port = int(m.group(2))
                break
        else:
            time.sleep(0.05)

    record_check(
        "G02_cli_start_and_bind",
        base_url is not None and server_port is not None and server_port > 0,
        f"Server child process {proc_pid} started and bound to ephemeral port {server_port}",
        {"base_url": base_url, "port": server_port, "stdout": stdout_lines},
    )

    # Verify observer token is NEVER printed to stdout
    joined_stdout = "\n".join(stdout_lines)
    record_check(
        "G08_no_token_in_stdout",
        observer_token not in joined_stdout,
        "Observer credential never leaks to process stdout",
    )

    if server_port is None:
        err_msg = proc.stderr.read() if proc.stderr else ""
        print(f"ERROR: GUI server failed to start (exit code {proc.poll()}).")
        print(f"STDERR: {err_msg}")
        print(f"STDOUT: {stdout_lines}")
        if proc.poll() is None:
            proc.terminate()
        return 1

    origin_header = f"http://127.0.0.1:{server_port}"

    try:
        # 8. Live HTTP Checks
        # 8a. GET /gui/health is public and clean
        status, hdrs, body = _raw_http("127.0.0.1", server_port, "GET", "/gui/health")
        health_data = json.loads(body.decode("utf-8")) if status == 200 else {}
        record_check(
            "G02_health_endpoint",
            status == 200 and health_data.get("status") == "ok" and health_data.get("auth_required") is True,
            "GET /gui/health responds 200 with service metadata and leaks no tasks",
            health_data,
        )

        # 8b. GET /gui/api/snapshot without cookie returns 401
        status, _, body = _raw_http("127.0.0.1", server_port, "GET", "/gui/api/snapshot")
        record_check(
            "G08_unauth_snapshot_401",
            status == 401 and b"UNAUTHORIZED" in body,
            "GET /gui/api/snapshot without session cookie is rejected with 401 Unauthorized",
        )

        # 8c. POST /gui/session with foreign Origin returns 403
        login_payload = json.dumps({"token": observer_token})
        status, _, body = _raw_http(
            "127.0.0.1",
            server_port,
            "POST",
            "/gui/session",
            headers={
                "Origin": "http://evil.cross-origin.local:8080",
                "Content-Type": "application/json",
                "Content-Length": str(len(login_payload)),
            },
            body=login_payload,
        )
        record_check(
            "G08_foreign_origin_rejected",
            status == 403 and b"FORBIDDEN_ORIGIN" in body,
            "POST /gui/session with foreign Origin is rejected with 403 Forbidden",
        )

        # 8d. POST /gui/session with wrong token returns 401
        bad_token_payload = json.dumps({"token": "wrong_observer_token_12345"})
        status, _, body = _raw_http(
            "127.0.0.1",
            server_port,
            "POST",
            "/gui/session",
            headers={
                "Origin": origin_header,
                "Content-Type": "application/json",
                "Content-Length": str(len(bad_token_payload)),
            },
            body=bad_token_payload,
        )
        record_check(
            "G08_wrong_token_rejected",
            status == 401 and b"UNAUTHORIZED" in body,
            "POST /gui/session with invalid token is rejected with 401 Unauthorized",
        )

        # 8e. POST /gui/session with valid token returns 200 and HttpOnly cookie
        status, hdrs, body = _raw_http(
            "127.0.0.1",
            server_port,
            "POST",
            "/gui/session",
            headers={
                "Origin": origin_header,
                "Content-Type": "application/json",
                "Content-Length": str(len(login_payload)),
            },
            body=login_payload,
        )
        set_cookie = hdrs.get("Set-Cookie", "")
        login_ok = (
            status == 200
            and "mesh_observer_sid=" in set_cookie
            and "HttpOnly" in set_cookie
            and "SameSite=Strict" in set_cookie
        )
        record_check(
            "G08_login_success",
            login_ok,
            "POST /gui/session authenticates observer token and issues HttpOnly SameSite=Strict cookie",
            {"status": status, "set_cookie": set_cookie},
        )
        sid = set_cookie.split(";")[0].split("=")[1] if "mesh_observer_sid=" in set_cookie else ""
        auth_cookie_hdr = {"Cookie": f"mesh_observer_sid={sid}"}

        # 8f. GET /gui/api/snapshot with cookie: verify full state matrix (G03)
        status, hdrs, body = _raw_http(
            "127.0.0.1",
            server_port,
            "GET",
            "/gui/api/snapshot",
            headers=auth_cookie_hdr,
        )
        snap = json.loads(body.decode("utf-8")) if status == 200 else {}
        tasks_by_id = {t["task_id"]: t for t in snap.get("tasks", [])}

        t_comp_unknown = tasks_by_id.get("task-05-comp-unknown-cleanup", {})
        g03_comp_unknown_ok = (
            t_comp_unknown.get("display_severity") == "warning"
            and t_comp_unknown.get("outcome") == "completed"
            and t_comp_unknown.get("cleanup_state") == "unknown"
            and "completed" in t_comp_unknown.get("display_status_label", "").lower()
            and "UNKNOWN" in t_comp_unknown.get("display_status_label", "")
            and "stop_confirmed=false" in t_comp_unknown.get("cleanup_label", "").lower()
        )
        record_check(
            "G03_completed_unknown_cleanup_warning",
            g03_comp_unknown_ok,
            "G03: completed + unknown cleanup maps to warning and surfaces both outcome and unconfirmed cleanup",
            t_comp_unknown,
        )

        t_quar = tasks_by_id.get("task-07-quarantined", {})
        record_check(
            "G03_quarantined_severity_error",
            t_quar.get("display_severity") == "error" and t_quar.get("cleanup_state") == "quarantined",
            "G03: quarantined task maps to error severity (never success)",
            t_quar,
        )

        t_inpreq = tasks_by_id.get("task-03-input-req", {})
        record_check(
            "G03_input_required_severity_attention",
            t_inpreq.get("display_severity") == "attention",
            "G03: input-required task maps to attention severity (never success)",
            t_inpreq,
        )

        t_cancel_unconf = tasks_by_id.get("task-06-cancel-unconf", {})
        record_check(
            "G03_cancel_unconfirmed_severity_warning",
            t_cancel_unconf.get("display_severity") == "warning",
            "G03: cancel_unconfirmed task maps to warning severity (never success)",
            t_cancel_unconf,
        )

        t_comp_ver = tasks_by_id.get("task-04-comp-verified", {})
        record_check(
            "G03_completed_verified_severity_success",
            t_comp_ver.get("display_severity") == "success",
            "G03: completed + verified cleanup maps to success severity",
            t_comp_ver,
        )

        # 8g. G08 secret redaction live check
        raw_snap_text = body.decode("utf-8")
        canary_probed = (
            "CANARY_PROBE_SECRET_98765" not in raw_snap_text
            and "sk-canary-secret-123456789" not in raw_snap_text
            and "CANARY_SECRET_OWNER_KEY_XYZ_7777" not in raw_snap_text
            and observer_token not in raw_snap_text
        )
        t_canary = tasks_by_id.get("task-08-canary", {})
        fingerprint_ok = t_canary.get("owner_fingerprint", "").startswith("sha256:")
        redacted_ok = "<redacted>" in t_canary.get("error_cause", "")
        record_check(
            "G08_canary_secrets_redacted",
            canary_probed and fingerprint_ok and redacted_ok,
            "G08: All nested canary tokens, owner_key, bearer secrets, and observer credentials scrubbed",
            {"fingerprint": t_canary.get("owner_fingerprint"), "error_cause": t_canary.get("error_cause")},
        )

        # 8h. G09 budget on legacy c68
        t_run = tasks_by_id.get("task-02-running", {})
        b = t_run.get("budget", {})
        budget_ok = (
            b.get("source") == "legacy_wall_clock_estimate"
            and b.get("monotonic_verified") is False
            and b.get("remaining_s") is None
            and isinstance(b.get("estimated_remaining_s"), (int, float))
        )
        record_check(
            "G09_budget_legacy_wall_clock_estimate",
            budget_ok,
            "G09: legacy c68 budget marked legacy_wall_clock_estimate with monotonic_verified False",
            b,
        )

        # 8i. G04 capabilities read-only
        caps = snap.get("capabilities", {})
        op_actions_disabled = caps.get("operator_actions_gui02", {}).get("supported") is False
        events_degraded = caps.get("canonical_event_journal", {}).get("source") == "degraded_snapshot_only"
        record_check(
            "G04_capabilities_read_only",
            op_actions_disabled and events_degraded,
            "G04: Operator mutating actions disabled in GUI-01; legacy c68 marked degraded_snapshot_only",
            caps,
        )

        # 8j. Path traversal rejection
        status, _, body = _raw_http(
            "127.0.0.1",
            server_port,
            "GET",
            "/assets/../../pyproject.toml",
            headers=auth_cookie_hdr,
        )
        record_check(
            "G08_path_traversal_denied",
            status == 403 and b"PATH_TRAVERSAL_DENIED" in body,
            "Path traversal request /assets/../../pyproject.toml rejected with 403 Forbidden",
        )

        # 8k. Mutating method rejection
        status, hdrs, body = _raw_http(
            "127.0.0.1",
            server_port,
            "PUT",
            "/gui/api/snapshot",
            headers=auth_cookie_hdr,
        )
        record_check(
            "G08_mutating_method_rejected",
            status == 405 and b"METHOD_NOT_ALLOWED" in body and hdrs.get("Allow") == "GET, POST",
            "PUT /gui/api/snapshot rejected with 405 Method Not Allowed",
        )

        # 8l. Security headers verification
        sec_hdrs_ok = (
            "default-src 'self'" in hdrs.get("Content-Security-Policy", "")
            and "Access-Control-Allow-Origin" not in hdrs
        )
        record_check(
            "G08_security_headers_present",
            sec_hdrs_ok,
            "Responses contain strict Content-Security-Policy and no wildcard CORS header",
        )

        # 8m. Logout and session invalidation
        status, hdrs, body = _raw_http(
            "127.0.0.1",
            server_port,
            "POST",
            "/gui/logout",
            headers={
                "Origin": origin_header,
                "Content-Type": "application/json",
                "Content-Length": "2",
                **auth_cookie_hdr,
            },
            body=b"{}",
        )
        logout_ok = status == 200 and "Max-Age=0" in hdrs.get("Set-Cookie", "")
        # Re-query with old cookie
        status_after, _, _ = _raw_http(
            "127.0.0.1",
            server_port,
            "GET",
            "/gui/api/snapshot",
            headers=auth_cookie_hdr,
        )
        record_check(
            "G08_logout_and_session_invalidation",
            logout_ok and status_after == 401,
            "POST /gui/logout invalidates session; subsequent GET with old cookie returns 401",
        )

    finally:
        # 9. Clean shutdown of child process
        print(f"Terminating server child process {proc_pid}...")
        proc.terminate()
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3.0)

    # Verify no credentials leaked to stderr
    stderr_content = proc.stderr.read() if proc.stderr else ""
    record_check(
        "G08_no_token_in_stderr",
        observer_token not in stderr_content,
        "Observer credential never leaks to process stderr",
    )

    # 10. Post-run database integrity check (G04)
    post_fp = _capture_db_fingerprint(db_path)
    db_unmodified = (
        pre_fp["tables"] == post_fp["tables"]
        and pre_fp["row_count"] == post_fp["row_count"]
        and pre_fp["dump_sha256"] == post_fp["dump_sha256"]
        and not post_fp["has_schema_version"]
    )
    record_check(
        "G04_post_db_unmodified",
        db_unmodified,
        "G04: tasks.sqlite3 logical rows and tables remain 100% bitwise unchanged after all server queries",
        {"pre": pre_fp, "post": post_fp},
    )

    # Production v3 is an additional gate, never a relabel of the legacy checks.
    v3_run = subprocess.run(
        [sys.executable, str(Path(__file__).with_name("probe_gui_core_v3.py")), "--out", str(out_dir / "core_v3")],
        capture_output=True, text=True, timeout=90, check=False,
    )
    (out_dir / "core_v3.stdout.txt").write_text(v3_run.stdout, encoding="utf-8")
    (out_dir / "core_v3.stderr.txt").write_text(v3_run.stderr, encoding="utf-8")
    record_check("G06_G07_G09_production_core_v3_HTTP", v3_run.returncode == 0,
                 "Production-owned schema3 sources, wide event pagination and unchanged static DB hashes",
                 {"exit_code": v3_run.returncode, "report": str(out_dir / "core_v3/core_v3_report.json")})

    # 11. Final evaluation & report generation
    all_passed = all(c["status"] == "PASS" for c in checks)
    passed_count = sum(1 for c in checks if c["status"] == "PASS")
    total_count = len(checks)

    report = {
        "probe": "probe_mesh_gui",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "all_passed": all_passed,
        "summary": f"{passed_count}/{total_count} checks passed",
        "server_process": {
            "pid": proc_pid,
            "create_time": proc_create_time,
            "exit_code": proc.returncode,
        },
        "database_integrity": {
            "pre_dump_sha256": pre_fp["dump_sha256"],
            "post_dump_sha256": post_fp["dump_sha256"],
            "unmodified": db_unmodified,
            "schema_version_created": post_fp["has_schema_version"],
        },
        "checks": checks,
    }

    report_file.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\nProbe completed: {report['summary']}. Report written to {report_file}")

    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
