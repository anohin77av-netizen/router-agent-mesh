import json
import signal
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from agent_mesh import guardian, posix_containment, qwen_detach_spawn
from agent_mesh.execution import ExecutionManager
from agent_mesh.task_service import TaskService


@pytest.fixture
def manager(tmp_path):
    return ExecutionManager(tmp_path / "state", workspace=tmp_path)


@pytest.mark.parametrize("code", [0, 7, 124, 130])
def test_natural_exit_and_late_cancel(manager, code):
    attempt = manager.prepare("natural")
    result = manager.execute([sys.executable, "-c", f"raise SystemExit({code})"],
                             cwd=manager.workspace, deadline_s=8, attempt=attempt)
    manager.request_cancel(attempt)
    for record in (result, manager.collect(attempt)):
        assert record.exit_code == code
        assert record.execution["outcome"] == ("failed" if code else "completed")
        assert record.execution["complete_tree"] is True


@pytest.mark.skipif(sys.platform != "linux", reason="POSIX signal handlers with /proc")
@pytest.mark.parametrize("cause,expected,public", [("budget", "timed_out", 124), ("cancel", "canceled", 130)])
@pytest.mark.parametrize("status", [0, 9, None])
def test_stop_after_handler_ready(manager, cause, expected, public, status):
    attempt = manager.prepare("stop")
    root = Path(attempt["run_dir"])
    handler = "signal.SIG_IGN" if status is None else f"lambda *_: sys.exit({status})"
    script = f"""
import signal, sys, time
from pathlib import Path
signal.signal(signal.SIGTERM, {handler})
print('ready', flush=True)
if sys.argv[1] == 'cancel':
    Path(sys.argv[2]).touch()
time.sleep(15)
"""
    result = manager.execute([sys.executable, "-c", script, cause, str(root / "cancel.req")],
                             attempt=attempt, cwd=manager.workspace, deadline_s=2 if cause == "budget" else 8)
    assert result.stdout.strip() == "ready"
    receipt = json.loads((root / "result.json").read_text())
    assert receipt["reason"] == cause
    assert receipt["cli_exit"] == (status if status is not None else -signal.SIGKILL)
    assert receipt["outcome"] == expected
    assert int((root / "exit_code.txt").read_text()) == public
    for report in (result, manager.collect(attempt)):
        assert report.exit_code == public
        assert report.execution["outcome"] == expected
        assert report.execution["cleanup_state"] == "verified"
        assert report.execution["complete_tree"] is True


def test_pre_dispatch_cancel_survives_restart(tmp_path):
    def service():
        return TaskService(state_dir=tmp_path / "state", workspace=tmp_path)

    first = service()
    first.register_task("early", "owner")
    attempt = first.prepare_attempt("early")
    event = threading.Event()
    event.set()
    argv = [sys.executable, "-c", "raise SystemExit(99)"]
    manager = first.execution_manager
    result = manager.execute(argv, attempt=attempt, cwd=tmp_path, deadline_s=5, cancel_event=event)
    assert result.exit_code == 130 and result.execution["no_launch"]
    recovered = service().reconcile_task("early")
    assert recovered["outcome"] == "canceled" and recovered["stop_confirmed"]
    assert not (Path(attempt["run_dir"]) / "guardian.claim").exists()
    with pytest.raises(RuntimeError, match="already dispatched"):
        manager.execute(argv, attempt=attempt, cwd=tmp_path, deadline_s=5)


def test_one_dispatch_owns_stdin(manager, monkeypatch):
    attempt = manager.prepare("dispatch")
    root = Path(attempt["run_dir"])
    entered, release = threading.Event(), threading.Event()
    original = Path.write_bytes

    def write(path, data):
        count = original(path, data)
        if path == root / "child_stdin.bin" and data == b"first":
            entered.set()
            assert release.wait(15)
        return count

    def run(data):
        return manager.execute([sys.executable, "-c", "print(input())"], attempt=attempt,
                               cwd=manager.workspace, deadline_s=5, stdin_bytes=data)

    monkeypatch.setattr(Path, "write_bytes", write)
    with ThreadPoolExecutor(max_workers=1) as pool:
        first = pool.submit(run, b"first")
        try:
            assert entered.wait(5)
            with pytest.raises(RuntimeError, match="already dispatched"):
                run(b"second")
        finally:
            release.set()
        result = first.result(timeout=20)
    assert result.exit_code == 0 and result.stdout.strip() == "first"
    assert (root / "child_stdin.bin").read_bytes() == b"first"


@pytest.mark.parametrize("reason,expected,code", [("budget", "timed_out", 124), ("cancel", "canceled", 130)])
def test_reconcile_legacy_receipt(manager, reason, expected, code):
    attempt = manager.prepare("legacy")
    path = Path(attempt["run_dir"]) / "result.json"
    old = dict(attempt, version=1, reason=reason, outcome="completed", cli_exit=0,
               complete_tree=True, cleanup_state="verified")
    guardian.atomic_json(path, old)
    result = manager.collect(attempt)
    assert (result.execution["outcome"], result.exit_code) == (expected, code)
    assert json.loads(path.read_text()) == old


@pytest.mark.parametrize("outcome,code", [("failed", 0), ("completed", False), ("completed", 5),
                                           ("completed", None), ("unknown", 0)])
def test_contradictory_receipt_never_success(manager, outcome, code):
    attempt = manager.prepare("invalid")
    guardian.atomic_json(Path(attempt["run_dir"]) / "result.json",
                         dict(attempt, version=1, outcome=outcome, cli_exit=code,
                              complete_tree=True, cleanup_state="verified"))
    result = manager.collect(attempt)
    assert result.exit_code != 0
    assert result.execution["outcome"] != "completed"


def test_close_denied_is_observable(monkeypatch):
    job = posix_containment.PosixContainmentJob()
    terminate = Mock(side_effect=[PermissionError("denied"), None])
    monkeypatch.setattr(job, "terminate", terminate)
    job.close()
    job.close()
    assert job.closed and terminate.call_count == 1
    assert "PermissionError" in job.close_errors[0]


def test_close_still_active(monkeypatch):
    job = posix_containment.PosixContainmentJob()
    monkeypatch.setattr(job, "terminate", Mock())
    monkeypatch.setattr(job, "active_count", lambda: 1)
    job.close()
    assert job.closed and job.close_errors


def test_guardian_records_close_failure(tmp_path, monkeypatch):
    job = Mock()
    job.active_count.return_value = 0
    job.spawn.return_value.poll.return_value = 0
    job.spawn.return_value.identity = SimpleNamespace(pid=1234, creation_time=1)
    job.close.side_effect = PermissionError("close denied")
    monkeypatch.setattr(guardian, "_create_containment_job", lambda name: job)
    monkeypatch.setattr(guardian, "register_active_launch", lambda *a, **k: None)
    guardian.atomic_json(tmp_path / "spawn_argv.json", dict(nonce="test_close", argv=["test"], execution_budget_s=5))
    assert guardian.run_guardian(tmp_path) != 0
    receipt = guardian.read_json(tmp_path / "result.json")
    assert receipt["cleanup_state"] == "unknown" and not receipt["complete_tree"]
    assert receipt["outcome"] == "failed" and "PermissionError" in receipt["reason"]


@pytest.mark.parametrize("managed", [True, False])
def test_qwen_launcher_preserves_guardian_meta(tmp_path, monkeypatch, managed):
    cfg = dict(nonce="test_meta", argv=["test"])
    if managed:
        cfg["guardian_script"] = guardian.__file__
    guardian.atomic_json(tmp_path / "spawn_argv.json", cfg)
    meta = tmp_path / "meta.json"

    def launch(root, cfg):
        if managed:
            guardian.atomic_json(meta, {"phase": "running", "child_pid": 789})
        return SimpleNamespace(pid=123)

    monkeypatch.setattr(sys, "argv", ["launcher", str(tmp_path)])
    monkeypatch.setattr(qwen_detach_spawn, "_launch_guardian_or_waiter", launch)
    monkeypatch.setattr(qwen_detach_spawn, "_create_time", lambda pid: 456)
    monkeypatch.setattr(qwen_detach_spawn, "_emit", Mock())
    assert qwen_detach_spawn.main() == 0
    if managed:
        assert guardian.read_json(meta) == {"phase": "running", "child_pid": 789}
    assert guardian.read_json(tmp_path / "bootstrap.json" if managed else meta)["pid"] == 123


def test_missing_guardian_never_falls_back_to_waiter(tmp_path, monkeypatch):
    spawn = Mock()
    monkeypatch.setattr(qwen_detach_spawn.subprocess, "Popen", spawn)
    with pytest.raises(FileNotFoundError):
        qwen_detach_spawn._launch_guardian_or_waiter(tmp_path, {"guardian_script": str(tmp_path / "missing")})
    spawn.assert_not_called()


@pytest.mark.parametrize("cause", ["budget", "cancel"])
def test_stop_wins_zero_exit_on_all_platforms(tmp_path, monkeypatch, cause):
    job = Mock()
    job.spawn.return_value.identity = SimpleNamespace(pid=1234, creation_time=1)
    job.spawn.return_value.poll.side_effect = [None, 0]
    job.active_count.side_effect = [1, 0, 0]
    monkeypatch.setattr(guardian, "_create_containment_job", lambda name: job)
    monkeypatch.setattr(guardian, "register_active_launch", lambda *a, **k: None)
    if cause == "cancel":
        job.spawn.side_effect = lambda *a, **k: (tmp_path / "cancel.req").touch() or job.spawn.return_value
    else:
        monkeypatch.setattr(guardian, "time", SimpleNamespace(
            monotonic=Mock(side_effect=[0, 0, 6, 6, 6, 6]), time=lambda: 0, monotonic_ns=lambda: 0))
    guardian.atomic_json(tmp_path / "spawn_argv.json", dict(nonce="test_stop", argv=["test"], execution_budget_s=5))
    assert guardian.run_guardian(tmp_path) == (124 if cause == "budget" else 130)
    receipt = guardian.read_json(tmp_path / "result.json")
    assert receipt["outcome"] == ("timed_out" if cause == "budget" else "canceled")
    assert receipt["cli_exit"] == 0


def test_lock_survives_interrupted_dispatch(manager, monkeypatch):
    attempt = manager.prepare("interrupted")
    argv = [sys.executable, "-c", "pass"]
    with monkeypatch.context() as patch:
        patch.setattr(Path, "write_bytes", Mock(side_effect=OSError("disk full")))
        with pytest.raises(OSError, match="disk full"):
            manager.execute(argv, attempt=attempt, cwd=manager.workspace, deadline_s=5, stdin_bytes=b"data")
    with pytest.raises(RuntimeError, match="already dispatched"):
        manager.execute(argv, attempt=attempt, cwd=manager.workspace, deadline_s=5)
    assert manager.collect(attempt).execution["outcome"] == "unknown"
    assert not (Path(attempt["run_dir"]) / "guardian.claim").exists()


def test_control_server_quarantines_close_errors(tmp_path, monkeypatch):
    from agent_mesh.guardian_control import GuardianControlServer

    server = GuardianControlServer("close", tmp_path, ["test"])
    server.job = posix_containment.PosixContainmentJob()
    monkeypatch.setattr(server.job, "terminate", Mock(side_effect=[None, PermissionError("denied")]))
    result = server.close()
    assert result["cleanup_state"] == "unknown"
    assert result["session_state"] == "quarantined"
    assert any("PermissionError" in message for message in result["errors"])


def test_cancel_during_stdin_write_never_launches(manager, monkeypatch):
    event = threading.Event()
    attempt = manager.prepare("cancel-race")
    original = Path.write_bytes

    def write(path, data):
        event.set()
        return original(path, data)

    monkeypatch.setattr(Path, "write_bytes", write)
    launch = Mock()
    monkeypatch.setattr(qwen_detach_spawn, "_launch_guardian_or_waiter", launch)
    result = manager.execute(["test"], cwd=manager.workspace, attempt=attempt, deadline_s=5,
                             cancel_event=event, stdin_bytes=b"test")
    launch.assert_not_called()
    assert result.execution["no_launch"]
    assert manager.collect(attempt).exit_code == 130


def test_preexisting_cancel_marker(manager):
    attempt = manager.prepare("pre-cancel")
    manager.request_cancel(attempt)
    result = manager.execute(["test"], cwd=manager.workspace, deadline_s=5, attempt=attempt)
    assert result.exit_code == 130 and result.execution["no_launch"]
    assert not (Path(attempt["run_dir"]) / "guardian.claim").exists()


def test_stale_receipt_rejected(manager):
    attempt = manager.prepare("stale")
    guardian.atomic_json(Path(attempt["run_dir"]) / "result.json",
                         dict(attempt, nonce="unrelated", version=1, outcome="completed", cli_exit=0,
                              complete_tree=True, cleanup_state="verified"))
    with pytest.raises(RuntimeError, match="stale"):
        manager.collect(attempt)


def test_close_diagnostics_exclude_argv(monkeypatch, caplog):
    import subprocess

    job = posix_containment.PosixContainmentJob()
    child = Mock()
    child.wait.side_effect = subprocess.TimeoutExpired(["tool", "private-argument"], 2)
    job._groups[123] = child
    monkeypatch.setattr(job, "terminate", Mock())
    job.close()
    assert "private-argument" not in caplog.text
    assert "private-argument" not in str(job.close_errors)
    assert "TimeoutExpired" in job.close_errors[0]


def test_atomic_json_short_temp_and_preserved_receipt(tmp_path, monkeypatch):
    target = tmp_path / "result.json"
    real_replace = guardian.os.replace
    names = []

    def replace(src, dst):
        names.append(Path(src))
        assert Path(src).parent == target.parent
        assert len(Path(src).name) <= 12
        if len(names) == 1:
            raise PermissionError("transient file lock")
        real_replace(src, dst)

    monkeypatch.setattr(guardian.os, "replace", replace)
    guardian.atomic_json(target, {"ok": True})
    assert len(names) == 2 and names[0] == names[1]
    with pytest.raises(ValueError):
        guardian.atomic_json(target, {"invalid": float("nan")})
    assert guardian.read_json(target) == {"ok": True}
    assert list(tmp_path.iterdir()) == [target]


@pytest.mark.parametrize("managed", [True, False])
def test_detach_short_temp_metadata(tmp_path, monkeypatch, managed):
    cfg = {"nonce": "fixture", "argv": ["fixture"], "guardian_script": managed}
    (tmp_path / "spawn_argv.json").write_text(json.dumps(cfg))
    monkeypatch.setattr(sys, "argv", ["spawn.py", str(tmp_path)])
    monkeypatch.setattr(qwen_detach_spawn, "_launch_guardian_or_waiter", lambda *_: SimpleNamespace(pid=42))
    monkeypatch.setattr(qwen_detach_spawn, "_create_time", lambda _: 123)
    real_replace = qwen_detach_spawn.os.replace

    def replace(src, dst):
        assert Path(src).parent == tmp_path.resolve()
        assert len(Path(src).name) <= 12
        real_replace(src, dst)

    monkeypatch.setattr(qwen_detach_spawn.os, "replace", replace)
    assert qwen_detach_spawn.main() == 0
    receipt = guardian.read_json(tmp_path / ("bootstrap.json" if managed else "meta.json"))
    assert receipt["pid"] == 42 and not list(tmp_path.glob("*.tmp"))
