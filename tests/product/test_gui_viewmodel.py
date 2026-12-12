"""Tests for agent_mesh/gui_viewmodel.py: ViewModel projection adapter.

Verifies:
- All source states: state_dir_missing, empty_uninitialized, legacy_c68, core_v2,
  schema_unknown, and read_error.
- G03 state truthfulness: error/input-required/quarantined/unknown never map to success;
  completed + unknown cleanup maps to warning with both facts exposed.
- G04 read-only invariant: queries never create tables, columns, or files, and leave DB unchanged.
- Pagination bounds (limit in 1..500, offset >= 0) and filter queries.
- G08 MK7 secret redaction: owner_key, tokens, headers, env, bearer secrets, and long strings.
- G09 budgets, sessions, and canonical event journal with sequence cursors and provenance.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sqlite3
import time

import pytest

from agent_mesh.gui_viewmodel import (
    CORE_V2_ADAPTER_VERSION,
    CORE_V3_ADAPTER_VERSION,
    DEFAULT_PAGE_LIMIT,
    LEGACY_ADAPTER_VERSION,
    MAX_PAGE_LIMIT,
    MAX_TEXT_FIELD_CHARS,
    MeshGuiObserverReader,
    PaginationError,
    _compute_display_status,
    sanitize_for_observer,
    truncate_text,
)


def _create_legacy_c68_db(db_path: Path, tasks: list[dict] | None = None) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.execute("CREATE TABLE tasks (id TEXT PRIMARY KEY, record TEXT)")
        if tasks:
            for t in tasks:
                conn.execute(
                    "INSERT INTO tasks (id, record) VALUES (?, ?)",
                    (t["id"], json.dumps(t)),
                )


def _create_core_v2_db(
    db_path: Path,
    tasks: list[dict] | None = None,
    sessions: list[dict] | None = None,
    events: list[dict] | None = None,
) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.execute("CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT)")
        conn.execute("INSERT INTO schema_meta (key, value) VALUES ('schema_version', '2')")
        conn.execute("CREATE TABLE tasks (id TEXT PRIMARY KEY, record TEXT)")
        conn.execute("CREATE TABLE sessions (session_id TEXT PRIMARY KEY, record TEXT)")
        conn.execute(
            "CREATE TABLE events ("
            "sequence INTEGER PRIMARY KEY, "
            "event_id TEXT, "
            "task_id TEXT, "
            "session_id TEXT, "
            "kind TEXT, "
            "provenance TEXT, "
            "created_at REAL, "
            "payload TEXT)"
        )
        if tasks:
            for t in tasks:
                conn.execute(
                    "INSERT INTO tasks (id, record) VALUES (?, ?)",
                    (t["id"], json.dumps(t)),
                )
        if sessions:
            for s in sessions:
                sid = s.get("session_id") or s.get("id")
                conn.execute(
                    "INSERT INTO sessions (session_id, record) VALUES (?, ?)",
                    (sid, json.dumps(s)),
                )
        if events:
            for ev in events:
                payload_str = (
                    json.dumps(ev["payload"]) if isinstance(ev.get("payload"), dict) else ev.get("payload")
                )
                conn.execute(
                    "INSERT INTO events (sequence, event_id, task_id, session_id, kind, "
                    "provenance, created_at, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        ev["sequence"],
                        ev.get("event_id"),
                        ev.get("task_id"),
                        ev.get("session_id"),
                        ev.get("kind"),
                        ev.get("provenance"),
                        ev.get("created_at"),
                        payload_str,
                    ),
                )


# ---------------------------------------------------------------------------
# Source States
# ---------------------------------------------------------------------------


def test_source_state_dir_missing(tmp_path: Path):
    """Missing state_dir -> state_dir_missing status with empty tasks and read_only True."""
    missing_dir = tmp_path / "nonexistent_state"
    reader = MeshGuiObserverReader(state_dir=missing_dir, workspace=tmp_path)

    snap = reader.build_snapshot()
    assert snap["source"]["status"] == "state_dir_missing"
    assert snap["source"]["mode"] == "state_dir_missing"
    assert snap["source"]["read_only"] is True
    assert snap["source"]["db_exists"] is False
    assert snap["tasks"] == []
    assert len(snap["warnings"]) >= 1
    assert "отсутствует на диске" in snap["warnings"][0]

    detail, meta = reader.get_task_detail("task-1")
    assert detail is None
    assert meta["source"]["status"] == "state_dir_missing"

    events = reader.read_events_page()
    assert events["supported"] is False
    assert events["mode"] == "degraded_snapshot_only"
    assert events["events"] == []


def test_source_empty_uninitialized(tmp_path: Path):
    """Empty state_dir without tasks.sqlite3 -> empty_uninitialized."""
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    reader = MeshGuiObserverReader(state_dir=state_dir, workspace=tmp_path)

    snap = reader.build_snapshot()
    assert snap["source"]["status"] == "empty_uninitialized"
    assert snap["source"]["mode"] == "empty_uninitialized"
    assert snap["source"]["adapter"] == LEGACY_ADAPTER_VERSION
    assert snap["source"]["db_exists"] is False
    assert snap["tasks"] == []

    detail, meta = reader.get_task_detail("task-1")
    assert detail is None
    assert meta["source"]["status"] == "empty_uninitialized"

    events = reader.read_events_page()
    assert events["supported"] is False
    assert events["mode"] == "degraded_snapshot_only"


def test_source_legacy_c68(tmp_path: Path):
    """Valid legacy c68 DB without schema_version -> legacy_c68 with degraded events/sessions."""
    state_dir = tmp_path / "state"
    db_path = state_dir / "tasks.sqlite3"
    _create_legacy_c68_db(db_path, tasks=[{"id": "task-c68-1", "status": {"state": "queued"}}])

    reader = MeshGuiObserverReader(state_dir=state_dir, workspace=tmp_path)
    snap = reader.build_snapshot()

    assert snap["source"]["status"] == "ok"
    assert snap["source"]["mode"] == "legacy_c68"
    assert snap["source"]["schema_version"] is None
    assert snap["source"]["adapter"] == LEGACY_ADAPTER_VERSION
    assert snap["source"]["read_only"] is True
    assert snap["capabilities"]["sessions_list"]["supported"] is False
    assert snap["capabilities"]["canonical_event_journal"]["supported"] is False
    assert snap["capabilities"]["canonical_event_journal"]["source"] == "degraded_snapshot_only"
    assert len(snap["tasks"]) == 1
    assert snap["tasks"][0]["task_id"] == "task-c68-1"

    # Legacy warnings must alert observer about degraded capabilities
    assert any("legacy-c68" in w for w in snap["warnings"])

    events = reader.read_events_page()
    assert events["supported"] is False
    assert events["mode"] == "degraded_snapshot_only"


def test_source_core_v2(tmp_path: Path):
    """Core v2 DB with schema_version='2', sessions, and events -> core_v2 adapter."""
    state_dir = tmp_path / "state"
    db_path = state_dir / "tasks.sqlite3"
    _create_core_v2_db(
        db_path,
        tasks=[{"id": "task-v2-1", "status": {"state": "queued"}}],
        sessions=[{"session_id": "sess-1", "state": "active", "health_verified": True}],
        events=[
            {
                "sequence": 1,
                "event_id": "ev-1",
                "kind": "task.created",
                "provenance": "agent_reported",
                "payload": {"msg": "hello"},
            }
        ],
    )

    reader = MeshGuiObserverReader(state_dir=state_dir, workspace=tmp_path)
    snap = reader.build_snapshot()

    assert snap["source"]["status"] == "ok"
    assert snap["source"]["mode"] == "core_v2"
    assert snap["source"]["schema_version"] == "2"
    assert snap["source"]["adapter"] == CORE_V2_ADAPTER_VERSION
    assert snap["capabilities"]["sessions_list"]["supported"] is True
    assert snap["capabilities"]["canonical_event_journal"]["supported"] is True
    assert snap["sessions"]["supported"] is True
    assert len(snap["sessions"]["items"]) == 1
    assert snap["sessions"]["items"][0]["health_status"] == "verified_alive"


def test_source_schema_unknown_missing_tasks_table(tmp_path: Path):
    """DB without tasks table -> schema_unknown and error_code SCHEMA_UNKNOWN, not empty success."""
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    db_path = state_dir / "tasks.sqlite3"
    with sqlite3.connect(db_path) as conn:
        conn.execute("CREATE TABLE wrong_table (id TEXT PRIMARY KEY)")

    reader = MeshGuiObserverReader(state_dir=state_dir, workspace=tmp_path)
    snap = reader.build_snapshot()

    assert snap["source"]["status"] == "schema_unknown"
    assert snap["source"]["mode"] == "schema_unknown"
    assert snap["source"]["error_code"] == "SCHEMA_UNKNOWN"
    assert snap["tasks"] == []
    assert len(snap["warnings"]) >= 1

    detail, meta = reader.get_task_detail("task-1")
    assert detail is None
    assert meta["source"]["status"] == "schema_unknown"
    assert meta["source"]["error_code"] == "SCHEMA_UNKNOWN"

    events = reader.read_events_page()
    assert events["supported"] is False
    assert events["mode"] == "schema_unknown"
    assert events["error_code"] == "SCHEMA_UNKNOWN"


def test_source_schema_unknown_missing_record_column(tmp_path: Path):
    """tasks table missing 'record' column -> schema_unknown."""
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    db_path = state_dir / "tasks.sqlite3"
    with sqlite3.connect(db_path) as conn:
        conn.execute("CREATE TABLE tasks (id TEXT PRIMARY KEY, not_record TEXT)")

    reader = MeshGuiObserverReader(state_dir=state_dir, workspace=tmp_path)
    snap = reader.build_snapshot()

    assert snap["source"]["status"] == "schema_unknown"
    assert snap["source"]["error_code"] == "SCHEMA_UNKNOWN"


def test_source_schema_unknown_unsupported_version(tmp_path: Path):
    """Unrecognized schema_version (e.g., '999') -> schema_unknown."""
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    db_path = state_dir / "tasks.sqlite3"
    with sqlite3.connect(db_path) as conn:
        conn.execute("CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT)")
        conn.execute("INSERT INTO schema_meta (key, value) VALUES ('schema_version', '999')")
        conn.execute("CREATE TABLE tasks (id TEXT PRIMARY KEY, record TEXT)")

    reader = MeshGuiObserverReader(state_dir=state_dir, workspace=tmp_path)
    snap = reader.build_snapshot()

    assert snap["source"]["status"] == "schema_unknown"
    assert snap["source"]["error_code"] == "SCHEMA_UNKNOWN"


def test_source_corrupt_database_read_error(tmp_path: Path):
    """Garbage file as tasks.sqlite3 -> read_error and SQLITE_READ_ERROR."""
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    db_path = state_dir / "tasks.sqlite3"
    db_path.write_bytes(b"NOT_A_SQLITE_DATABASE_GARBAGE_CONTENT_1234567890")

    reader = MeshGuiObserverReader(state_dir=state_dir, workspace=tmp_path)
    snap = reader.build_snapshot()

    assert snap["source"]["status"] == "read_error"
    assert snap["source"]["error_code"] == "SQLITE_READ_ERROR"

    detail, meta = reader.get_task_detail("task-1")
    assert detail is None
    assert meta["source"]["status"] == "read_error"


# ---------------------------------------------------------------------------
# G03 Truthfulness of Display States
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("state", "outcome", "cancel_req", "cleanup", "stop_conf", "expected_sev"),
    [
        ("failed", None, False, "unknown", False, "error"),
        ("failed", "failed", False, "verified", True, "error"),
        ("completed", "timed_out", False, "verified", True, "error"),
        ("input-required", None, False, "not_started", False, "attention"),
        ("cancel_unconfirmed", None, True, "unknown", False, "warning"),
        ("cancel_unconfirmed", None, True, "quarantined", False, "error"),
        ("quarantined", None, False, "quarantined", False, "error"),
        ("unknown_custom_state", None, False, "unknown", False, "error"),
        ("queued", None, False, "not_started", False, "info"),
        ("queued", None, True, "not_started", False, "warning"),
        ("running", None, False, "in_progress", False, "active"),
        ("running", None, True, "in_progress", False, "warning"),
        ("canceled", "canceled", True, "verified", True, "neutral"),
        ("canceled", "canceled", True, "unknown", False, "warning"),
        ("completed", "completed", False, "verified", True, "success"),
        ("completed", "completed", False, "unknown", False, "warning"),
        ("completed", "completed", False, "unknown", True, "warning"),
    ],
)
def test_g03_display_severity_truthfulness(
    state: str,
    outcome: str | None,
    cancel_req: bool,
    cleanup: str,
    stop_conf: bool,
    expected_sev: str,
):
    """G03 Invariant: error/input-required/quarantined/unknown NEVER get 'success'."""
    sev, label, cleanup_label = _compute_display_status(
        state=state,
        outcome=outcome,
        cancel_requested=cancel_req,
        cleanup_state=cleanup,
        stop_confirmed=stop_conf,
    )
    assert sev == expected_sev
    if state in {"failed", "input-required", "cancel_unconfirmed"} or cleanup == "quarantined":
        assert sev != "success"


def test_g03_completed_with_unknown_cleanup_surfaces_warning():
    """G03 requirement: outcome=completed + cleanup=unknown MUST map to warning with both facts."""
    sev, label, cleanup_lbl = _compute_display_status(
        state="completed",
        outcome="completed",
        cancel_requested=False,
        cleanup_state="unknown",
        stop_confirmed=False,
    )
    assert sev == "warning"
    assert "completed" in label.lower()
    assert "UNKNOWN" in label
    assert "stop_confirmed=false" in cleanup_lbl.lower()


def test_g03_session_presence_does_not_infer_health(tmp_path: Path):
    """Presence of session row alone does NOT imply verified_alive (§4.3)."""
    state_dir = tmp_path / "state"
    db_path = state_dir / "tasks.sqlite3"
    _create_core_v2_db(
        db_path,
        sessions=[
            {"session_id": "sess-alive", "health_verified": True},
            {"session_id": "sess-unverified", "health_verified": False},
            {"session_id": "sess-no-field"},
        ],
    )

    reader = MeshGuiObserverReader(state_dir=state_dir, workspace=tmp_path)
    snap = reader.build_snapshot()

    items = {s["session_id"]: s for s in snap["sessions"]["items"]}
    assert items["sess-alive"]["health_status"] == "verified_alive"
    assert items["sess-unverified"]["health_status"] == "unverified_record_only"
    assert items["sess-no-field"]["health_status"] == "unverified_record_only"


# ---------------------------------------------------------------------------
# G04 Read-Only Invariant
# ---------------------------------------------------------------------------


def test_g04_readonly_does_not_create_file_if_absent(tmp_path: Path):
    """G04: Calling build_snapshot(), get_task_detail(), read_events_page() does not create DB."""
    state_dir = tmp_path / "empty_dir"
    state_dir.mkdir()
    db_path = state_dir / "tasks.sqlite3"
    assert not db_path.exists()

    reader = MeshGuiObserverReader(state_dir=state_dir, workspace=tmp_path)
    reader.build_snapshot()
    reader.get_task_detail("task-x")
    reader.read_events_page()

    assert not db_path.exists()


def test_g04_readonly_does_not_mutate_existing_database(tmp_path: Path):
    """G04: Reading legacy c68 DB does not create schema_version, add tables, or change bytes."""
    state_dir = tmp_path / "state"
    db_path = state_dir / "tasks.sqlite3"
    _create_legacy_c68_db(
        db_path,
        tasks=[
            {"id": "t1", "status": {"state": "queued"}},
            {"id": "t2", "status": {"state": "completed"}, "outcome": "completed", "cleanup_state": "verified", "stop_confirmed": True},
        ],
    )

    def _get_db_fingerprint() -> tuple[list[str], int, str]:
        with sqlite3.connect(db_path) as conn:
            tables = sorted(r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall())
            rows = conn.execute("SELECT id, record FROM tasks ORDER BY id ASC").fetchall()
            digest = hashlib.sha256(json.dumps(rows).encode("utf-8")).hexdigest()
            return tables, len(rows), digest

    tables_before, count_before, digest_before = _get_db_fingerprint()
    assert "schema_version" not in tables_before
    assert "schema_meta" not in tables_before

    reader = MeshGuiObserverReader(state_dir=state_dir, workspace=tmp_path)
    for _ in range(3):
        reader.build_snapshot()
        reader.get_task_detail("t1")
        reader.get_task_detail("t2")
        reader.read_events_page()

    tables_after, count_after, digest_after = _get_db_fingerprint()
    assert tables_before == tables_after
    assert count_before == count_after
    assert digest_before == digest_after
    assert "schema_version" not in tables_after


# ---------------------------------------------------------------------------
# Pagination and Filtering
# ---------------------------------------------------------------------------


def test_pagination_defaults_and_limits(tmp_path: Path):
    """Pagination behaves correctly on default (100) and explicit limit/offset."""
    state_dir = tmp_path / "state"
    db_path = state_dir / "tasks.sqlite3"
    tasks = [{"id": f"task-{i:03d}", "status": {"state": "queued"}} for i in range(25)]
    _create_legacy_c68_db(db_path, tasks=tasks)

    reader = MeshGuiObserverReader(state_dir=state_dir, workspace=tmp_path)

    # Default pagination
    snap = reader.build_snapshot()
    assert snap["pagination"]["limit"] == DEFAULT_PAGE_LIMIT
    assert snap["pagination"]["offset"] == 0
    assert snap["pagination"]["returned"] == 25
    assert snap["pagination"]["total_filtered"] == 25
    assert snap["pagination"]["total_all"] == 25
    assert snap["pagination"]["has_more"] is False

    # Page 1: limit 10, offset 0
    snap_p1 = reader.build_snapshot(limit=10, offset=0)
    assert snap_p1["pagination"]["returned"] == 10
    assert snap_p1["pagination"]["has_more"] is True

    # Page 3: limit 10, offset 20
    snap_p3 = reader.build_snapshot(limit=10, offset=20)
    assert snap_p3["pagination"]["returned"] == 5
    assert snap_p3["pagination"]["has_more"] is False

    # Boundary max: 500
    snap_max = reader.build_snapshot(limit=MAX_PAGE_LIMIT, offset=0)
    assert snap_max["pagination"]["limit"] == 500


@pytest.mark.parametrize(
    ("bad_limit", "bad_offset"),
    [
        (0, 0),
        (-1, 0),
        (501, 0),
        (10, -1),
        ("not_a_number", 0),
        (10, "not_a_number"),
    ],
)
def test_pagination_errors(tmp_path: Path, bad_limit, bad_offset):
    """PaginationError raised on bounds violation (limit < 1 or > 500, offset < 0, non-int)."""
    state_dir = tmp_path / "state"
    db_path = state_dir / "tasks.sqlite3"
    _create_legacy_c68_db(db_path, tasks=[{"id": "t1"}])

    reader = MeshGuiObserverReader(state_dir=state_dir, workspace=tmp_path)
    with pytest.raises(PaginationError):
        reader.build_snapshot(limit=bad_limit, offset=bad_offset)


def test_filters_and_terminal_task_inclusion(tmp_path: Path):
    """Terminal outcomes (completed, failed, canceled) are included; filters narrow results."""
    state_dir = tmp_path / "state"
    db_path = state_dir / "tasks.sqlite3"
    tasks = [
        {"id": "t_queued", "status": {"state": "queued"}, "agent": "alpha", "context_id": "c1"},
        {"id": "t_running", "status": {"state": "running"}, "agent": "beta", "context_id": "c1"},
        {"id": "t_comp", "status": {"state": "completed"}, "outcome": "completed", "cleanup_state": "verified", "agent": "alpha", "context_id": "c2"},
        {"id": "t_fail", "status": {"state": "failed"}, "outcome": "failed", "cleanup_state": "unknown", "agent": "gamma", "context_id": "c2"},
        {"id": "t_canc", "status": {"state": "canceled"}, "outcome": "canceled", "cleanup_state": "verified", "agent": "alpha", "context_id": "c3"},
    ]
    _create_legacy_c68_db(db_path, tasks=tasks)

    reader = MeshGuiObserverReader(state_dir=state_dir, workspace=tmp_path)

    # Terminal tasks MUST be present in unfiltered snapshot (§4.5)
    all_snap = reader.build_snapshot()
    assert all_snap["pagination"]["total_all"] == 5
    ids = {t["task_id"] for t in all_snap["tasks"]}
    assert {"t_queued", "t_running", "t_comp", "t_fail", "t_canc"} == ids

    # Filter by status
    snap_q = reader.build_snapshot(status_filter="queued")
    assert len(snap_q["tasks"]) == 1 and snap_q["tasks"][0]["task_id"] == "t_queued"

    # Filter by outcome
    snap_out = reader.build_snapshot(outcome_filter="completed")
    assert len(snap_out["tasks"]) == 1 and snap_out["tasks"][0]["task_id"] == "t_comp"

    # Filter by agent
    snap_ag = reader.build_snapshot(agent_filter="alpha")
    assert len(snap_ag["tasks"]) == 3

    # Filter by context
    snap_ctx = reader.build_snapshot(context_filter="c2")
    assert len(snap_ctx["tasks"]) == 2

    # Query search q
    snap_query = reader.build_snapshot(task_query="fail")
    assert len(snap_query["tasks"]) == 1 and snap_query["tasks"][0]["task_id"] == "t_fail"


def test_summary_counts(tmp_path: Path):
    """Summary counts accurately classify all state categories."""
    state_dir = tmp_path / "state"
    db_path = state_dir / "tasks.sqlite3"
    tasks = [
        {"id": "q1", "status": {"state": "queued"}},
        {"id": "r1", "status": {"state": "running"}},
        {"id": "inp1", "status": {"state": "input-required"}},
        {"id": "c1", "status": {"state": "completed"}, "outcome": "completed", "cleanup_state": "verified", "stop_confirmed": True},
        {"id": "c2", "status": {"state": "completed"}, "outcome": "completed", "cleanup_state": "unknown", "execution_started": True},
        {"id": "f1", "status": {"state": "failed"}, "outcome": "failed", "cleanup_state": "unknown", "execution_started": True},
        {"id": "f2", "status": {"state": "failed"}, "outcome": "failed", "cleanup_state": "quarantined"},
        {"id": "canc1", "status": {"state": "cancel_unconfirmed"}, "cancel_requested": True, "cleanup_state": "unknown"},
    ]
    _create_legacy_c68_db(db_path, tasks=tasks)

    reader = MeshGuiObserverReader(state_dir=state_dir, workspace=tmp_path)
    snap = reader.build_snapshot()
    counts = snap["summary_counts"]

    assert counts["total"] == 8
    assert counts["queued"] == 1
    assert counts["running"] == 1
    assert counts["input_required"] == 1
    assert counts["completed"] == 2
    assert counts["failed"] == 2
    assert counts["quarantined"] == 1
    assert counts["cancel_unconfirmed"] == 1
    assert counts["cleanup_unknown"] >= 2


# ---------------------------------------------------------------------------
# G08 MK7 Secret Redaction
# ---------------------------------------------------------------------------


def test_g08_secret_redaction_and_canary_scrubbing(tmp_path: Path):
    """MK7: owner_key, tokens, headers, env, bearer secrets, and observer canary are redacted."""
    state_dir = tmp_path / "state"
    db_path = state_dir / "tasks.sqlite3"
    canary_token = "CANARY_SECRET_OBSERVER_TOKEN_XYZ987"
    canary_bearer = "Bearer SECRET_CANARY_123456789"
    canary_owner = "secret_owner_signing_key_999"

    raw_task = {
        "id": "task-secrets-1",
        "status": {"state": "failed"},
        "outcome": "failed",
        "owner_key": canary_owner,
        "error_cause": f"Call failed with {canary_bearer} and env SECRET_KEY=123",
        "artifacts": [
            {
                "name": "art1",
                "uri": f"C:/safe/output/{canary_token}.txt",
                "parts": [
                    {
                        "kind": "log",
                        "data": {
                            "headers": {"Authorization": canary_bearer},
                            "execution": {"outcome": "failed", "cleanup_state": "quarantined"},
                        },
                    }
                ],
            }
        ],
    }
    _create_legacy_c68_db(db_path, tasks=[raw_task])

    reader = MeshGuiObserverReader(
        state_dir=state_dir,
        workspace=tmp_path,
        extra_secrets=(canary_token, canary_bearer, canary_owner),
    )
    snap = reader.build_snapshot()

    raw_dump = json.dumps(snap)
    assert canary_token not in raw_dump
    assert canary_bearer not in raw_dump
    assert canary_owner not in raw_dump

    t = snap["tasks"][0]
    # owner_fingerprint must be a sha256 hash prefix, not raw key
    assert t["owner_fingerprint"].startswith("sha256:")
    assert canary_owner not in t["owner_fingerprint"]
    assert "<redacted>" in t["error_cause"]


def test_g08_string_truncation():
    """Strings exceeding 4096 characters are truncated with explicit metadata."""
    long_txt = "A" * 5000
    res, truncated, orig_len = truncate_text(long_txt, max_chars=MAX_TEXT_FIELD_CHARS)
    assert truncated is True
    assert orig_len == 5000
    assert len(res) == MAX_TEXT_FIELD_CHARS + len("… [усечено]")
    assert res.endswith("… [усечено]")

    short_txt = "Hello world"
    res2, trunc2, len2 = truncate_text(short_txt)
    assert trunc2 is False
    assert len2 == 11
    assert res2 == "Hello world"


def test_g08_sanitize_for_observer_nested_structures():
    """sanitize_for_observer cleans dictionaries, lists, and sensitive keys recursively."""
    payload = {
        "env": {"API_KEY": "sk-1234567890abcdef", "PORT": 8080},
        "headers": {"Authorization": "Bearer sk-1234567890abcdef"},
        "token": "super_secret_token",
        "safe_key": "safe_value",
        "nested": [{"password": "secret_pwd", "public": 42}],
    }
    sanitized = sanitize_for_observer(payload)

    assert sanitized["env"] == "<redacted>"
    assert sanitized["headers"] == "<redacted>"
    assert sanitized["token"] == "<redacted>"
    assert sanitized["safe_key"] == "safe_value"
    assert sanitized["nested"][0]["password"] == "<redacted>"
    assert sanitized["nested"][0]["public"] == 42


# ---------------------------------------------------------------------------
# G09 Budgets, Sessions, and Event Journal
# ---------------------------------------------------------------------------


def test_g09_budget_legacy_c68_wall_clock_estimate(tmp_path: Path):
    """Legacy c68 attempts produce legacy_wall_clock_estimate with monotonic_verified False."""
    state_dir = tmp_path / "state"
    db_path = state_dir / "tasks.sqlite3"
    task_id = "task-budget-1"
    _create_legacy_c68_db(db_path, tasks=[{"id": task_id, "status": {"state": "running"}}])

    task_key = hashlib.sha256(task_id.encode("utf-8")).hexdigest()
    attempt_dir = state_dir / "attempts" / task_key / "nonce-001"
    attempt_dir.mkdir(parents=True)
    meta = {
        "nonce": "nonce-001",
        "started_at": time.time() - 10.0,
        "execution_budget_s": 60.0,
        # monotonic_verified is absent on legacy c68
    }
    (attempt_dir / "meta.json").write_text(json.dumps(meta), encoding="utf-8")

    reader = MeshGuiObserverReader(state_dir=state_dir, workspace=tmp_path)
    snap = reader.build_snapshot()

    b = snap["tasks"][0]["budget"]
    assert b["source"] == "legacy_wall_clock_estimate"
    assert b["monotonic_verified"] is False
    assert b["remaining_s"] is None
    assert b["estimated_remaining_s"] is not None
    assert 40.0 <= b["estimated_remaining_s"] <= 55.0
    assert b["status"] == "estimated_unverified"


def test_g09_budget_guardian_monotonic_verified(tmp_path: Path):
    """Core attempts with monotonic_verified=True produce authoritative guardian_monotonic."""
    state_dir = tmp_path / "state"
    db_path = state_dir / "tasks.sqlite3"
    task_id = "task-budget-2"
    _create_legacy_c68_db(db_path, tasks=[{"id": task_id, "status": {"state": "running"}}])

    task_key = hashlib.sha256(task_id.encode("utf-8")).hexdigest()
    attempt_dir = state_dir / "attempts" / task_key / "nonce-002"
    attempt_dir.mkdir(parents=True)
    meta = {
        "nonce": "nonce-002",
        "started_at": time.time() - 10.0,
        "effective_budget_s": 120.0,
        "monotonic_verified": True,
        "guardian_remaining_s": 108.5,
        "budget_source": "guardian_monotonic",
    }
    (attempt_dir / "meta.json").write_text(json.dumps(meta), encoding="utf-8")

    reader = MeshGuiObserverReader(state_dir=state_dir, workspace=tmp_path)
    snap = reader.build_snapshot()

    b = snap["tasks"][0]["budget"]
    assert b["source"] == "guardian_monotonic"
    assert b["monotonic_verified"] is True
    assert b["remaining_s"] == 108.5
    assert b["estimated_remaining_s"] is None
    assert b["status"] == "authoritative"


def test_g09_event_journal_sequence_cursor_and_provenance(tmp_path: Path):
    """Event journal respects sequence ordering, after_seq cursor, provenance allowlist, and dedup."""
    state_dir = tmp_path / "state"
    db_path = state_dir / "tasks.sqlite3"
    events = [
        {"sequence": 1, "event_id": "ev-1", "task_id": "t1", "session_id": "s1", "kind": "init", "provenance": "agent_reported", "created_at": 100.0, "payload": {"foo": "bar"}},
        {"sequence": 2, "event_id": "ev-2", "task_id": "t1", "session_id": "s1", "kind": "step", "provenance": "guardian", "created_at": 101.0, "payload": {"step": 1}},
        {"sequence": 3, "event_id": "ev-3", "task_id": "t2", "session_id": "s2", "kind": "step", "provenance": "untrusted_foreign_provenance", "created_at": 102.0, "payload": {"step": 2}},
        {"sequence": 4, "event_id": "ev-4", "task_id": "t2", "session_id": "s2", "kind": "finish", "provenance": "stdout", "created_at": 103.0, "payload": {"done": True}},
    ]
    _create_core_v2_db(db_path, events=events)

    reader = MeshGuiObserverReader(state_dir=state_dir, workspace=tmp_path)

    # First page: limit 2
    p1 = reader.read_events_page(after_seq=0, limit=2)
    assert p1["supported"] is True
    assert len(p1["events"]) == 2
    assert p1["events"][0]["sequence"] == 1
    assert p1["events"][1]["sequence"] == 2
    assert p1["has_more"] is True
    assert p1["next_cursor"] == 2

    # Second page: after_seq=2
    p2 = reader.read_events_page(after_seq=2, limit=2)
    assert len(p2["events"]) == 2
    assert p2["events"][0]["sequence"] == 3
    # Untrusted provenance must be sanitized to 'unknown'
    assert p2["events"][0]["provenance"] == "unknown"
    assert p2["events"][1]["sequence"] == 4
    assert p2["events"][1]["provenance"] == "stdout"
    assert p2["has_more"] is False

    # Filter by task_id
    filtered = reader.read_events_page(task_id="t1")
    assert len(filtered["events"]) == 2
    assert all(ev["task_id"] == "t1" for ev in filtered["events"])

    # Negative cursor raises PaginationError
    with pytest.raises(PaginationError):
        reader.read_events_page(after_seq=-1)


def _create_core_v3_db(
    db_path: Path,
    tasks: list[dict] | None = None,
    sessions: list[dict] | None = None,
    events: list[dict] | None = None,
    permissions: list[dict] | None = None,
) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.execute("CREATE TABLE schema_meta (version INTEGER)")
        conn.execute("INSERT INTO schema_meta (version) VALUES (3)")
        conn.execute("CREATE TABLE tasks (id TEXT PRIMARY KEY, record TEXT)")
        conn.execute("CREATE TABLE attempts (nonce TEXT PRIMARY KEY, task_id TEXT, record TEXT, created_at REAL)")
        conn.execute("CREATE TABLE sessions (session_id TEXT PRIMARY KEY, record TEXT, updated_at REAL)")
        conn.execute("CREATE TABLE turns (turn_id TEXT PRIMARY KEY, session_id TEXT, task_id TEXT, record TEXT)")
        conn.execute(
            "CREATE TABLE events ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "schema_version INTEGER, "
            "event_id TEXT, "
            "seq INTEGER, "
            "task_id TEXT, "
            "session_id TEXT, "
            "turn_id TEXT, "
            "attempt_nonce TEXT, "
            "kind TEXT, "
            "producer TEXT, "
            "provenance TEXT, "
            "payload_json TEXT, "
            "artifact_ref TEXT, "
            "created_at REAL)"
        )
        conn.execute(
            "CREATE TABLE permissions ("
            "permission_id TEXT PRIMARY KEY, "
            "owner_key TEXT, "
            "session_id TEXT, "
            "turn_id TEXT, "
            "task_id TEXT, "
            "request_id TEXT, "
            "operation TEXT, "
            "operation_digest TEXT, "
            "options_json TEXT, "
            "status TEXT, "
            "selected_option_id TEXT, "
            "expires_at REAL, "
            "created_at REAL, "
            "resolved_at REAL)"
        )
        if tasks:
            for t in tasks:
                conn.execute("INSERT INTO tasks (id, record) VALUES (?, ?)", (t["id"], json.dumps(t)))
        if sessions:
            for s in sessions:
                sid = s.get("session_id") or s.get("id")
                conn.execute("INSERT INTO sessions (session_id, record, updated_at) VALUES (?, ?, ?)", (sid, json.dumps(s), time.time()))
        if events:
            for ev in events:
                payload_str = json.dumps(ev["payload_json"]) if isinstance(ev.get("payload_json"), dict) else ev.get("payload_json")
                conn.execute(
                    "INSERT INTO events (schema_version, event_id, seq, task_id, session_id, turn_id, attempt_nonce, kind, producer, provenance, payload_json, artifact_ref, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        3,
                        ev.get("event_id"),
                        ev.get("seq", 1),
                        ev.get("task_id"),
                        ev.get("session_id"),
                        ev.get("turn_id"),
                        ev.get("attempt_nonce"),
                        ev.get("kind"),
                        ev.get("producer", "agent"),
                        ev.get("provenance", "agent_reported"),
                        payload_str,
                        ev.get("artifact_ref"),
                        ev.get("created_at", time.time()),
                    ),
                )
        if permissions:
            for p in permissions:
                opts_str = json.dumps(p["options"]) if isinstance(p.get("options"), list) else p.get("options_json")
                conn.execute(
                    "INSERT INTO permissions (permission_id, owner_key, session_id, turn_id, task_id, request_id, operation, operation_digest, options_json, status, selected_option_id, expires_at, created_at, resolved_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        p["permission_id"],
                        p.get("owner_key", "secret-key"),
                        p.get("session_id"),
                        p.get("turn_id"),
                        p.get("task_id"),
                        p.get("request_id", "req-1"),
                        p.get("operation", "fs/read_text_file"),
                        p.get("operation_digest", "dig-1"),
                        opts_str,
                        p.get("status", "pending"),
                        p.get("selected_option_id"),
                        p.get("expires_at"),
                        p.get("created_at", time.time()),
                        p.get("resolved_at"),
                    ),
                )


def test_source_core_v3(tmp_path: Path):
    """Core v3 DB with schema_meta(version=3), sessions, events, permissions -> core_v3 adapter."""
    state_dir = tmp_path / "state"
    db_path = state_dir / "tasks.sqlite3"
    _create_core_v3_db(
        db_path,
        tasks=[{"id": "task-v3-1", "status": {"state": "queued"}}],
        sessions=[{"session_id": "sess-v3-1", "state": "active", "health_verified": True}],
    )

    reader = MeshGuiObserverReader(state_dir=state_dir, workspace=tmp_path)
    snap = reader.build_snapshot()

    assert snap["source"]["status"] == "ok"
    assert snap["source"]["mode"] == "core_v3"
    assert snap["source"]["schema_version"] == "3"
    assert snap["source"]["adapter"] == CORE_V3_ADAPTER_VERSION
    assert snap["capabilities"]["permissions"]["supported"] is True
    assert snap["capabilities"]["permissions"]["availability"] == "available"


def test_source_core_v3_events_cursor_and_attempt_ref_masking(tmp_path: Path):
    """Core v3 events table with ID cursor, per-task seq, and masked attempt_ref."""
    state_dir = tmp_path / "state"
    db_path = state_dir / "tasks.sqlite3"
    _create_core_v3_db(
        db_path,
        events=[
            {
                "event_id": "ev-v3-1",
                "seq": 10,
                "task_id": "task-v3-1",
                "attempt_nonce": "raw-secret-nonce-12345",
                "kind": "tool_call",
                "provenance": "client_executed",
                "payload_json": {"action": "read"},
            },
            {
                "event_id": "ev-v3-2",
                "seq": 11,
                "task_id": "task-v3-1",
                "attempt_nonce": "raw-secret-nonce-12345",
                "kind": "tool_result",
                "provenance": "agent_reported",
                "payload_json": {"status": "ok"},
            },
        ],
    )

    reader = MeshGuiObserverReader(state_dir=state_dir, workspace=tmp_path)
    page = reader.read_events_page(after_seq=0)
    assert page["supported"] is True
    assert len(page["events"]) == 2
    ev1 = page["events"][0]
    # V3 identifiers use decimal strings so the same API preserves values >2**53.
    assert ev1["seq"] == "10"
    assert ev1["provenance"] == "client_executed"
    # Verify raw attempt nonce is masked into attempt_ref
    assert ev1["attempt_ref"] is not None
    assert "raw-secret-nonce" not in ev1["attempt_ref"]
    assert len(ev1["attempt_ref"]) == 12


def test_source_core_v3_permissions_and_staleness(tmp_path: Path):
    """Core v3 permissions reading, anonymized owner, observed expiration calculation."""
    state_dir = tmp_path / "state"
    db_path = state_dir / "tasks.sqlite3"
    now = time.time()
    _create_core_v3_db(
        db_path,
        permissions=[
            {
                "permission_id": "perm-active",
                "owner_key": "owner-secret-alpha",
                "status": "pending",
                "expires_at": now + 60.0,
                "options": [{"optionId": "allow", "kind": "allow_once"}],
            },
            {
                "permission_id": "perm-expired",
                "owner_key": "owner-secret-beta",
                "status": "pending",
                "expires_at": now - 10.0,
                "options": [{"optionId": "reject", "kind": "reject_once"}],
            },
        ],
    )

    reader = MeshGuiObserverReader(state_dir=state_dir, workspace=tmp_path)
    page = reader.read_permissions_page()
    assert page["supported"] is True
    assert page["total"] == 2
    items = {p["permission_id"]: p for p in page["items"]}

    p_active = items["perm-active"]
    assert p_active["observed_expired"] is False
    assert "owner-secret" not in p_active["owner_label"]

    p_expired = items["perm-expired"]
    assert p_expired["observed_expired"] is True


def test_file_leases_reading_and_missing_state(tmp_path: Path):
    """file_leases.sqlite3 read-only access, resource_leases table, missing state."""
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    reader = MeshGuiObserverReader(state_dir=state_dir, workspace=tmp_path)

    # 1. Missing file -> unavailable
    missing_res = reader.read_leases_page()
    assert missing_res["supported"] is False
    assert missing_res["availability"] == "unavailable"

    # 2. Present file with resource_leases
    leases_db = state_dir / "file_leases.sqlite3"
    now = time.time()
    with sqlite3.connect(leases_db) as conn:
        conn.execute("""
            CREATE TABLE resource_leases (
                resource_key TEXT PRIMARY KEY,
                raw_path TEXT,
                owner TEXT,
                fencing_token INTEGER,
                acquired_at REAL,
                lease_until REAL
            )
        """)
        conn.execute("""
            INSERT INTO resource_leases (resource_key, raw_path, owner, fencing_token, acquired_at, lease_until)
            VALUES (?, ?, ?, ?, ?, ?)
        """, ("res:file.txt", "C:/file.txt", "owner-token-secret", 42, now - 5.0, now + 50.0))

    valid_res = reader.read_leases_page()
    assert valid_res["supported"] is True
    assert valid_res["availability"] == "available"
    assert valid_res["total"] == 1
    item = valid_res["items"][0]
    assert item["resource_key"] == "res:file.txt"
    assert item["fencing_token"] == 42
    assert item["is_expired"] is False
    assert "owner-token" not in item["owner_label"]


def test_memory_store_reading_and_per_fact_revision(tmp_path: Path):
    """memory_store.sqlite3 read-only access, per-fact revision, verified counts."""
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    reader = MeshGuiObserverReader(state_dir=state_dir, workspace=tmp_path)

    # 1. Missing file -> unavailable
    missing_res = reader.read_memory_summary()
    assert missing_res["supported"] is False
    assert missing_res["availability"] == "unavailable"
    assert missing_res["global_revision"] is None

    # 2. Present file with facts
    mem_db = state_dir / "memory_store.sqlite3"
    now = time.time()
    with sqlite3.connect(mem_db) as conn:
        conn.execute("""
            CREATE TABLE facts (
                fact_id TEXT PRIMARY KEY,
                scope TEXT,
                key TEXT,
                content TEXT,
                author TEXT,
                provenance TEXT,
                verification_status TEXT,
                revision INTEGER,
                created_at REAL,
                updated_at REAL,
                expires_at REAL
            )
        """)
        conn.execute("""
            INSERT INTO facts (fact_id, scope, key, content, author, provenance, verification_status, revision, created_at, updated_at, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, ("f-1", "global", "arch", "antigravity mesh v2", "orchestrator", "independently_verified", "verified", 3, now - 10.0, now - 2.0, None))
        conn.execute("""
            INSERT INTO facts (fact_id, scope, key, content, author, provenance, verification_status, revision, created_at, updated_at, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, ("f-2", "project", "temp", "old data", "agent", "agent_reported", "unverified", 1, now - 20.0, now - 15.0, now - 5.0))

    valid_res = reader.read_memory_summary()
    assert valid_res["supported"] is True
    assert valid_res["availability"] == "available"
    assert valid_res["total_rows"] == 2
    assert valid_res["verified_count"] == 1
    assert valid_res["expired_count"] == 1
    assert valid_res["active_count"] == 1
    assert valid_res["global_revision"] is None
    assert valid_res["items"][0]["revision"] == 3


def test_message_board_inbox_reading(tmp_path: Path):
    """message_board.sqlite3 read-only inbox_messages summary."""
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    reader = MeshGuiObserverReader(state_dir=state_dir, workspace=tmp_path)

    # 1. Missing file -> unavailable
    missing_res = reader.read_inbox_summary()
    assert missing_res["supported"] is False
    assert missing_res["availability"] == "unavailable"

    # 2. Present file
    mb_db = state_dir / "message_board.sqlite3"
    with sqlite3.connect(mb_db) as conn:
        conn.execute("""
            CREATE TABLE inbox_messages (
                msg_id TEXT PRIMARY KEY,
                seq INTEGER,
                channel TEXT,
                sender_owner TEXT,
                recipient TEXT,
                task_id TEXT,
                summary TEXT,
                status TEXT,
                created_at REAL
            )
        """)
        conn.execute("""
            INSERT INTO inbox_messages (msg_id, seq, channel, sender_owner, recipient, task_id, summary, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, ("m-1", 1, "coord", "owner-key-xyz", "worker_1", "task-1", "Start task", "pending", time.time()))

    valid_res = reader.read_inbox_summary()
    assert valid_res["supported"] is True
    assert valid_res["availability"] == "available"
    assert valid_res["status_counts"]["pending"] == 1
    assert len(valid_res["items"]) == 1
    assert "owner-key" not in valid_res["items"][0]["sender_owner"]
