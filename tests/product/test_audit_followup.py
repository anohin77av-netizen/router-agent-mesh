"""Acceptance checks for the gap between a committed receipt and final SQLite update."""

import sys
from pathlib import Path

import pytest

from agent_mesh import guardian
from agent_mesh.task_service import TaskService


@pytest.mark.parametrize("exit_code,expected", [(0, "completed"), (7, "failed")])
def test_cancel_after_durable_result_before_sqlite(tmp_path, exit_code, expected):
    def service():
        return TaskService(state_dir=tmp_path / "state", workspace=tmp_path)

    s = service()
    s.register_task("test", "owner")
    assert s._book.claim_execution("test")
    attempt = s.prepare_attempt("test")
    result = s.execution_manager.execute(
        [sys.executable, "-c", f"raise SystemExit({exit_code})"],
        cwd=tmp_path,
        deadline_s=8,
        attempt=attempt,
        on_started=lambda pid, created: s.note_execution_started("test", attempt, pid, created),
    )
    assert result.execution["outcome"] == expected
    assert s.get_task("test")["outcome"] is None
    canceled = s.cancel_task("test", caller="owner")
    restarted = service().reconcile_task("test")
    received = s.execution_manager.collect(attempt).execution["outcome"]
    assert (received, canceled["outcome"], restarted["outcome"]) == (expected,) * 3
    assert not restarted["cancel_requested"]
    assert not (Path(attempt["run_dir"]) / "cancel.req").exists()
    assert not service()._book.claim_execution("test")


def test_conflicting_no_launch_is_not_success(tmp_path):
    s = TaskService(state_dir=tmp_path / "state", workspace=tmp_path)
    attempt = s.execution_manager.prepare("test")
    guardian.atomic_json(
        Path(attempt["run_dir"]) / "result.json",
        dict(
            attempt,
            version=1,
            no_launch=True,
            outcome="completed",
            cli_exit=0,
            cleanup_state="verified",
            complete_tree=True,
        ),
    )
    result = s.execution_manager.collect(attempt)
    assert result.exit_code != 0 and result.execution["outcome"] != "completed"


def test_cancel_after_sqlite_commit_preserves_result(tmp_path):
    s = TaskService(state_dir=tmp_path / "state", workspace=tmp_path)
    s.register_task("test", "owner")
    assert s._book.claim_execution("test")
    attempt = s.prepare_attempt("test")
    result = s.execution_manager.execute(
        [sys.executable, "-c", "pass"],
        cwd=tmp_path,
        deadline_s=8,
        attempt=attempt,
    )
    assert result.execution["outcome"] == "completed"
    assert s.reconcile_task("test")["outcome"] == "completed"
    assert s.cancel_task("test", caller="owner")["outcome"] == "completed"


def _start(tmp_path):
    s = TaskService(state_dir=tmp_path / "state", workspace=tmp_path)
    s.register_task("test", "owner")
    assert s._book.claim_execution("test")
    return s, s.prepare_attempt("test")


def _publish(attempt, **values):
    receipt = dict(
        attempt, version=1, outcome="completed", cli_exit=0, cleanup_state="verified", complete_tree=True
    )
    receipt.update(values)
    guardian.atomic_json(Path(attempt["run_dir"]) / "result.json", receipt)
    return receipt


@pytest.mark.parametrize(
    "outcome,raw,public",
    [
        ("completed", 0, 0),
        ("failed", 7, 7),
        ("timed_out", 0, 124),
        ("canceled", 0, 130),
    ],
)
def test_result_published_during_cancel(tmp_path, monkeypatch, outcome, raw, public):
    s, attempt = _start(tmp_path)
    send = s.execution_manager.request_cancel

    def publish_on_cancel(target):
        send(target)
        _publish(target, outcome=outcome, cli_exit=raw)

    monkeypatch.setattr(s.execution_manager, "request_cancel", publish_on_cancel)
    rec = s.cancel_task("test", caller="owner")
    assert rec["cancel_requested"]
    assert (rec["outcome"], rec["cli_exit"]) == (outcome, public)
    restarted = TaskService(state_dir=tmp_path / "state", workspace=tmp_path)
    assert restarted.reconcile_task("test")["outcome"] == outcome
    assert s.execution_manager.collect(attempt).exit_code == public


def test_timeout_before_cancel_and_owner_check(tmp_path):
    s, attempt = _start(tmp_path)
    _publish(attempt, outcome="timed_out", reason="budget")
    with pytest.raises(PermissionError):
        s.cancel_task("test", caller="other")
    assert s.get_task("test")["outcome"] is None
    rec = s.cancel_task("test", caller="owner")
    assert (rec["outcome"], rec["cli_exit"], rec["cancel_requested"]) == ("timed_out", 124, False)
    assert not s._book.request_cancel("test")
    assert s.get_task("test")["cancel_requested"]
    assert s.get_task("test")["outcome"] == "timed_out"


@pytest.mark.parametrize("verified,expected", [(True, "canceled"), (False, None)])
def test_separate_verification_stop_evidence(tmp_path, verified, expected):
    s, attempt = _start(tmp_path)
    _publish(attempt)
    proof = dict(outcome="completed", cleanup_state="verified", complete_tree=verified)
    rec = s.cancel_task("test", caller="owner", evidence=proof)
    assert rec["outcome"] == expected
    assert rec["stop_confirmed"] is verified


@pytest.mark.parametrize("flag", [True, 1, 0, None, "false"])
def test_no_launch_requires_explicit_boolean_if_present(tmp_path, flag):
    s, attempt = _start(tmp_path)
    receipt = _publish(attempt, no_launch=flag)
    assert guardian.public_exit_code(receipt) != 0
    assert s.cancel_task("test", caller="owner")["outcome"] == "failed"
    assert guardian.read_json(Path(attempt["run_dir"]) / "result.json") == receipt
