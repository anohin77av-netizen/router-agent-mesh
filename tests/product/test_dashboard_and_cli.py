"""Tests for agent_mesh/dashboard.py, agent-mesh top, and platform containment capabilities."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import time

from agent_mesh.dashboard import capture_dashboard_snapshot, render_dashboard
from agent_mesh.process_control import containment_capabilities
from agent_mesh.task_store import TaskBook


def test_containment_capabilities_windows():
    caps = containment_capabilities()
    assert isinstance(caps, dict)
    if os.name == "nt":
        assert caps["platform"] == "win32"
        assert caps["backend"] == "windows_job_atomic_v1"
        assert caps["atomic_spawn"] is True
        assert caps["kill_on_close"] is True
        assert caps["supported"] is True
    else:
        assert caps["supported"] is False


def test_containment_capabilities_non_windows_mock(monkeypatch):
    import agent_mesh.process_control as pc
    monkeypatch.setattr(pc.os, "name", "posix")
    caps = pc.containment_capabilities()
    assert caps["supported"] is False
    assert caps["atomic_spawn"] is False
    assert "unsupported" in caps["backend"]


def test_dashboard_snapshot_empty_state(tmp_path: Path):
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    snap = capture_dashboard_snapshot(state_dir, workspace=tmp_path)

    assert snap["task_counts"]["total"] == 0
    assert snap["task_counts"]["running"] == 0
    assert snap["active_tasks"] == []
    assert snap["active_attempts"] == []
    assert snap["supervisor"] is None

    rendered = render_dashboard(snap)
    assert "Real-Time Dashboard" in rendered
    assert "Total: 0" in rendered


def test_dashboard_snapshot_with_tasks_and_attempts(tmp_path: Path):
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    db_path = state_dir / "tasks.sqlite3"

    # 1. Create a task in TaskBook
    book = TaskBook(db_path)
    task_id = "task-dash-01"
    book.register_queued(task_id, owner="owner-123")
    book.claim_execution(task_id)
    book.request_cancel(task_id)

    # 2. Create attempt directory with meta.json
    attempt_dir = state_dir / "attempts" / "task_key_123" / "nonce-123"
    attempt_dir.mkdir(parents=True)
    meta = {
        "version": 1,
        "nonce": "nonce-123",
        "job_name": "Local\\TestJob_123",
        "pid": os.getpid(),
        "create_time": 1000000000,
        "started_at": time.time() - 10.0,
        "monotonic_started": time.monotonic() - 10.0,
        "execution_budget_s": 120.0,
    }
    (attempt_dir / "meta.json").write_text(json.dumps(meta), encoding="utf-8")

    snap = capture_dashboard_snapshot(state_dir, workspace=tmp_path)
    assert snap["task_counts"]["total"] == 1
    assert len(snap["active_attempts"]) == 1
    att = snap["active_attempts"][0]
    assert att["nonce"] == "nonce-123"
    assert att["execution_budget_s"] == 120.0
    assert att["remaining_s"] is not None
    assert att["remaining_s"] <= 111.0

    rendered = render_dashboard(snap)
    assert "nonce-123" in rendered
    assert "task-dash-01" in rendered


def test_dashboard_supervisor_redaction_mk7(tmp_path: Path):
    """MK7: Secret tokens in supervisor state must be masked as <redacted>."""
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    sup_file = state_dir / "qwen_supervisor.json"
    sup_data = {
        "status": "READY",
        "session_count": 3,
        "bearer_token": "super-secret-bearer-token-12345",
        "gateway_token": "another-secret-67890",
    }
    sup_file.write_text(json.dumps(sup_data), encoding="utf-8")

    snap = capture_dashboard_snapshot(state_dir, workspace=tmp_path)
    sup = snap["supervisor"]
    assert sup is not None
    assert sup["bearer_token"] == "<redacted>"
    assert sup["gateway_token"] == "<redacted>"
    assert "super-secret" not in json.dumps(snap)


def test_cli_top_once_json_roundtrip(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    cmd = [
        sys.executable,
        "-m",
        "agent_mesh.cli",
        "top",
        "--workspace",
        str(ws),
        "--state-dir",
        str(tmp_path / "state"),
        "--once",
        "--json",
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
    assert res.returncode == 0
    parsed = json.loads(res.stdout)
    assert parsed["task_counts"]["total"] == 0


def test_observer_snapshot_read_only_and_pagination(tmp_path: Path):
    from agent_mesh.dashboard import capture_observer_snapshot
    from agent_mesh.task_service import TaskService

    state_dir = tmp_path / "state"
    state_dir.mkdir()
    db_path = state_dir / "tasks.sqlite3"
    service = TaskService(db_path=db_path)

    # Populate 5 tasks
    for i in range(1, 6):
        t_id = f"task_{i}"
        service._book.register_queued(t_id, "test_owner")
        if i % 2 == 0:
            service._book.claim_execution(t_id)

    # Populate an event
    service.record_mesh_event(task_id="task_1", kind="test_event", payload={"sample": "data"})

    # Capture observer snapshot with pagination
    snap = capture_observer_snapshot(state_dir, limit=3, offset=0)
    assert snap["schema_version"] == 2
    assert snap["task_counts"]["total"] == 5
    assert len(snap["tasks"]) == 3
    assert snap["pagination"]["total"] == 5
    assert len(snap["events"]) == 1
    assert snap["capabilities"]["acp_v1"] is True

    # Check next page
    snap_p2 = capture_observer_snapshot(state_dir, limit=3, offset=3)
    assert len(snap_p2["tasks"]) == 2
