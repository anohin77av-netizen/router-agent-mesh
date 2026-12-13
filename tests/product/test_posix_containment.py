import errno
import os
import signal
import sys
import time
from unittest.mock import Mock, call

import pytest

from agent_mesh import posix_containment as pc
from agent_mesh.execution import ExecutionManager
from agent_mesh.guardian_control import GuardianControlServer
from agent_mesh.process_control import ProcessState, containment_capabilities


@pytest.mark.parametrize("state", ["S", "Z"])
def test_stat(state):
    text = f"42 (weird ) (comm)) {state} 1 77 " + "0 " * 16 + "1234 999"
    assert pc.parse_proc_stat(text) == (state, 1234, 77)
    with pytest.raises(ValueError):
        pc.parse_proc_stat("broken")


def test_observation(monkeypatch):
    monkeypatch.setattr(pc, "_has_proc", lambda: True)
    stat = Mock(return_value=("S", 123, 42))
    monkeypatch.setattr(pc, "_stat", stat)
    live = pc.observe_posix_process(42)
    assert live.state == ProcessState.RUNNING
    assert live.identity.creation_time == live.observed_creation_time == 123
    assert pc.observe_posix_process(42, 124).state == ProcessState.IDENTITY_MISMATCH
    stat.return_value = ("Z", 123, 42)
    assert pc.observe_posix_process(42, 123).verified_exited
    stat.side_effect = OSError(errno.EPERM, "denied")
    assert pc.observe_posix_process(42).state == ProcessState.ACCESS_DENIED
    stat.side_effect = FileNotFoundError()
    assert pc.observe_posix_process(42).verified_exited


def test_no_proc(monkeypatch):
    monkeypatch.setattr(pc, "_has_proc", lambda: False)
    probe = Mock()
    monkeypatch.setattr(pc, "_probe", probe)
    assert pc.observe_posix_process(42).state == ProcessState.RUNNING
    assert pc.observe_posix_process(42, 123).state == ProcessState.UNKNOWN
    probe.side_effect = OSError(errno.ESRCH, "gone")
    assert pc.observe_posix_process(42).verified_exited


@pytest.mark.parametrize("gone", [False, True])
def test_group_escalation(monkeypatch, gone):
    job = pc.PosixContainmentJob("test")
    job._groups[42] = Mock()
    send = Mock(side_effect=ProcessLookupError() if gone else None)
    monkeypatch.setattr(pc, "_signal_group", send)
    monkeypatch.setattr(job, "active_count", Mock(side_effect=[1, int(not gone)]))
    job.terminate(grace_s=0)
    expected = [call(42, signal.SIGTERM)]
    if not gone:
        expected.append(call(42, getattr(signal, "SIGKILL", 9)))
    assert send.call_args_list == expected


def test_capabilities(monkeypatch):
    monkeypatch.setattr(pc, "is_cgroup_v2_writable", lambda: True)
    caps = pc.posix_containment_capabilities()
    assert caps["cgroup_v2_writable"] and not caps["kill_on_close"]
    assert caps["containment_mode"] == pc.PosixContainmentJob.containment_mode == "posix_pgid"
    assert containment_capabilities()["containment_mode"] == (
        "windows_job_atomic_v1" if os.name == "nt" else "posix_pgid"
    )
    assert not pc.inspect_posix_job("missing", guardian_exited=True).confirmed_empty


def test_group_inspection(tmp_path, monkeypatch):
    monkeypatch.setattr(pc, "_PROC", tmp_path)
    monkeypatch.setattr(pc, "_has_proc", lambda: True)
    for pid, state, group in [(41, "Z", 41), (42, "S", 41), (43, "R", 43)]:
        path = tmp_path / str(pid)
        path.mkdir()
        (path / "stat").write_text(f"{pid} (child) {state} 1 {group} " + "0 " * 16 + "123")
    assert pc.inspect_posix_job("tree", guardian_exited=True, pgid=41).active_count == 1
    assert pc.inspect_posix_job("tree", guardian_exited=True, pgid=44).confirmed_empty
    assert not pc.inspect_posix_job("tree", pgid=44).confirmed_empty
    monkeypatch.setattr(pc, "_has_proc", lambda: False)
    probe = Mock(side_effect=[None, PermissionError(), ProcessLookupError()])
    monkeypatch.setattr(pc, "_signal_group", probe)
    assert pc._count(41) == 1
    assert not pc.inspect_posix_job("tree", guardian_exited=True, pgid=41).confirmed_empty
    assert pc._count(41) == 0
    probe.assert_called_with(41, 0)


@pytest.mark.skipif(os.name == "nt", reason="POSIX live process test")
def test_live_tree(tmp_path):
    script = """
import subprocess, sys, time
subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
time.sleep(30)
"""
    with pc.PosixContainmentJob("tree") as job:
        with job.spawn([sys.executable, "-c", script], cwd=tmp_path) as child:
            with pytest.raises(TimeoutError):
                child.wait(timeout_s=0)
            end = time.monotonic() + 5
            while job.active_count() < 2 and time.monotonic() < end:
                time.sleep(0.02)
            assert job.active_count() == 2
            job.terminate(grace_s=0.2)
            assert child.wait(timeout_s=3) < 0
            assert job.active_count() == 0
            assert pc.inspect_posix_job("tree", guardian_exited=True, pgid=child.pid).confirmed_empty


@pytest.mark.skipif(os.name == "nt", reason="POSIX live process test")
def test_live_guardian(tmp_path):
    server = GuardianControlServer("test", tmp_path, [sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        server.start()
        assert server._handle_inspect()["containment_mode"] == "posix_pgid"
    finally:
        receipt = server.close()
    assert receipt["complete_tree"] and receipt["resources_closed"]


@pytest.mark.skipif(os.name == "nt", reason="POSIX live process test")
def test_live_execution(tmp_path):
    manager = ExecutionManager(tmp_path / "state", workspace=tmp_path)
    result = manager.execute([sys.executable, "-c", "print(input())"], cwd=tmp_path,
                             deadline_s=10, stdin_bytes=b"ping\n")
    assert result.exit_code == 0 and result.stdout.strip() == "ping"
    assert result.execution["complete_tree"]
    assert result.execution["containment_mode"] == manager.health_snapshot()["containment_mode"] == "posix_pgid"
