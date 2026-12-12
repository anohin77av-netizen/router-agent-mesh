"""Tests for TaskService: single ownership, durable state, and positive stop evidence.

Verifies:
- Descendant snapshot error never confirms stop (fixes Defect Class #3 false-PASS).
- Unknown root identity never confirms stop.
- Late cancel never overwrites terminal completed/failed outcome.
- Duplicate task registration with different owner is rejected.
- Restart / duplicate dispatch reconciles existing attempt without second launch.
- Shared SQLite state between Gateway and CLI with 64-bit integer creation_time.
"""

from __future__ import annotations

from pathlib import Path
import pytest

from agent_mesh.process_control import ProcessIdentity, ProcessObservation, ProcessState
from agent_mesh.task_service import TaskService
from agent_mesh.task_store import TaskBook


def test_descendant_snapshot_unavailable_never_confirms_stop(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    service = TaskService(state_dir=state_dir, workspace=workspace)

    task_id = "test-fault-snap"
    owner = "owner-1"
    service.register_task(task_id, owner)
    attempt = service.prepare_attempt(task_id)
    service.note_execution_started(task_id, attempt, pid=12345, create_time=133456789012345678)

    # Simulate descendant snapshot failure (e.g. PermissionError or OS failure)
    # The cleanup evidence is unconfirmed/unknown
    evidence = {
        "complete_tree": False,
        "cleanup_state": "unknown",
        "reason": "descendant snapshot query failed (PermissionError)",
    }
    rec = service.cancel_task(task_id, caller=owner, evidence=evidence)

    assert rec["stop_confirmed"] is False
    assert rec["cleanup_state"] in {"unknown", "quarantined"}
    assert rec["status"]["state"] == "cancel_unconfirmed"
    assert rec["cancel_requested"] is True


def test_unknown_root_identity_never_confirms_stop(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    service = TaskService(state_dir=state_dir, workspace=workspace)

    task_id = "test-unknown-root"
    owner = "owner-1"
    service.register_task(task_id, owner)
    attempt = service.prepare_attempt(task_id)
    service.note_execution_started(task_id, attempt, pid=99999, create_time=133456789012345678)

    # When root identity observation yields UNKNOWN (e.g. Win32 Access Denied)
    obs = ProcessObservation(
        identity=ProcessIdentity(99999, 133456789012345678),
        state=ProcessState.UNKNOWN,
        reason="OpenProcess failed (Win32 5 Access Denied)",
    )
    rec = service.apply_observation(task_id, obs)
    assert rec["stop_confirmed"] is False
    assert rec["cleanup_state"] == "unknown"


def test_late_cancel_preserves_terminal_outcome(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    service = TaskService(state_dir=state_dir, workspace=workspace)

    task_id = "test-late-cancel"
    owner = "owner-1"
    service.register_task(task_id, owner)
    attempt = service.prepare_attempt(task_id)
    service.note_execution_started(task_id, attempt, pid=1234, create_time=133456789012345678)

    # Complete the task first
    service.finish_task(
        task_id,
        state="completed",
        artifact={"result": "success"},
        cli_exit=0,
        cleanup_verified=True,
    )
    task_before = service.get_task(task_id)
    assert task_before["outcome"] == "completed"
    assert task_before["status"]["state"] == "completed"

    # Late cancel leaves the settled record intact.
    assert service.cancel_task(task_id, caller=owner) == task_before


def test_duplicate_task_id_different_owner_rejected(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    service = TaskService(state_dir=state_dir, workspace=workspace)

    task_id = "test-conflict-id"
    service.register_task(task_id, "owner-A")

    with pytest.raises(PermissionError, match="task id already registered"):
        service.register_task(task_id, "owner-B")


def test_restart_and_duplicate_dispatch_reconciles_without_relaunch(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    # Instance 1 registers and claims attempt
    service1 = TaskService(state_dir=state_dir, workspace=workspace)
    task_id = "test-reconcile-claim"
    owner = "owner-1"
    service1.register_task(task_id, owner)
    attempt = service1.prepare_attempt(task_id)
    service1.note_execution_started(task_id, attempt, pid=4321, create_time=133456789012345678)

    # Instance 2 starts after simulated restart
    service2 = TaskService(state_dir=state_dir, workspace=workspace)
    # Attempting to dispatch again returns existing without second launch
    existing = service2.get_task(task_id)
    assert existing is not None
    assert existing["attempt"]["nonce"] == attempt["nonce"]
    assert existing["pid"] == 4321
    assert existing["create_time"] == 133456789012345678

    # Reconciling task uses the existing attempt
    reconciled = service2.reconcile_task(task_id)
    assert reconciled["id"] == task_id
    assert reconciled["attempt"]["nonce"] == attempt["nonce"]


def test_http_gateway_and_cli_share_durable_sqlite_state(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    service = TaskService(state_dir=state_dir, workspace=workspace)
    task_id = "shared-task-42"
    owner = "gateway-caller"
    service.register_task(task_id, owner)
    attempt = service.prepare_attempt(task_id)
    service.note_execution_started(task_id, attempt, pid=5678, create_time=133456789012345678)

    # Check that SQLite file exists
    db_file = state_dir / "tasks.sqlite3"
    assert db_file.exists()

    # Open via direct TaskBook pointing to that sqlite file (as CLI does)
    cli_book = TaskBook(db_file)
    cli_task = cli_book.get(task_id)
    assert cli_task is not None
    assert cli_task["owner_key"] == owner
    assert cli_task["pid"] == 5678
    assert cli_task["create_time"] == 133456789012345678
    assert type(cli_task["create_time"]) is int
