import errno
import os
import signal
import subprocess
import sys
import time
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest

from agent_mesh import execution as execution_mod
from agent_mesh import guardian_control as gc
from agent_mesh import posix_containment as pc
from agent_mesh.execution import ExecutionManager
from agent_mesh.guardian_control import GuardianControlServer
from agent_mesh.process_control import (
    IdentityMismatchError, ProcessIdentity, ProcessState, UnsupportedPlatformError, containment_capabilities,
)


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


@pytest.mark.parametrize("fail_mode", ["pipe_second", "pipe_third", "spawn"])
def test_guardian_start_failure_closes_parent_fds_without_close(tmp_path, monkeypatch, fail_mode):
    descriptors = []
    real_pipe = os.pipe
    pipe_calls = 0

    def tracked_pipe():
        nonlocal pipe_calls
        pipe_calls += 1
        if (fail_mode == "pipe_second" and pipe_calls == 2) or (
            fail_mode == "pipe_third" and pipe_calls == 3
        ):
            raise OSError("injected pipe failure")
        pair = real_pipe()
        descriptors.extend(pair)
        return pair

    class FakeJob:
        def __init__(self, _name):
            pass

        def spawn(self, *args, **kwargs):
            raise OSError("injected spawn failure")

        def terminate(self, _code):
            pass

        def active_count(self):
            return 0

        def close(self):
            pass

    monkeypatch.setattr(gc.os, "pipe", tracked_pipe)
    monkeypatch.setattr(gc, "_create_containment_job", FakeJob)
    server = GuardianControlServer("pipe-fail", tmp_path / "run", [sys.executable])
    try:
        with pytest.raises(OSError, match="injected"):
            server.start()
        assert server.stdin_w is None
        assert server.stdout_r is None
        assert server.stderr_r is None
        assert server._startup_pipe_ends == []
        leaked = []
        for fd in descriptors:
            try:
                os.fstat(fd)
            except OSError:
                continue
            leaked.append(fd)
        assert leaked == []
        assert server.close()["resources_closed"] is True
    finally:
        for fd in descriptors:
            try:
                os.close(fd)
            except OSError:
                pass


def test_guardian_start_success_keeps_parent_fds_open_until_close(tmp_path, monkeypatch):
    descriptors = []
    real_pipe = os.pipe

    def tracked_pipe():
        pair = real_pipe()
        descriptors.extend(pair)
        return pair

    class FakeProc:
        identity = ProcessIdentity(4242, 99999)

        def poll(self):
            return 0

        def close(self):
            pass

    class FakeJob:
        def __init__(self, _name):
            pass

        def spawn(self, *args, **kwargs):
            return FakeProc()

        def terminate(self, _code):
            pass

        def active_count(self):
            return 0

        def close(self):
            pass

    monkeypatch.setattr(gc.os, "pipe", tracked_pipe)
    monkeypatch.setattr(gc, "_create_containment_job", FakeJob)
    server = GuardianControlServer("start-ok", tmp_path / "run", [sys.executable], cancel_grace_s=0)
    try:
        server.start()
        parent_fds = (server.stdin_w, server.stdout_r, server.stderr_r)
        assert all(isinstance(fd, int) for fd in parent_fds)
        for fd in parent_fds:
            os.fstat(fd)
        assert server._startup_pipe_ends == []
        receipt = server.close()
        assert receipt["resources_closed"] is True
        assert server.stdin_w is None and server.stdout_r is None and server.stderr_r is None
        for fd in descriptors:
            with pytest.raises(OSError):
                os.fstat(fd)
    finally:
        server.close()
        for fd in descriptors:
            try:
                os.close(fd)
            except OSError:
                pass


def test_posix_owned_process_closes_pidfd_on_identity_mismatch(monkeypatch):
    closed = []
    monkeypatch.setattr(pc, "os", SimpleNamespace(name="posix", close=closed.append, kill=Mock()))
    monkeypatch.setattr(pc, "_pidfd", lambda _pid: 99)
    monkeypatch.setattr(pc, "_has_proc", lambda: True)
    monkeypatch.setattr(pc, "_stat", lambda pid: ("S", 200, pid))

    proc = pc.PosixOwnedProcess(ProcessIdentity(42, 100), can_terminate=True)
    assert closed == [99]
    assert proc._fd is None
    assert proc.observe().state == ProcessState.IDENTITY_MISMATCH
    assert proc.poll() == -1
    proc.close()
    assert closed == [99]

    closed.clear()
    with pytest.raises(IdentityMismatchError):
        pc.PosixOwnedProcess.open(ProcessIdentity(42, 100), can_terminate=True)
    assert closed == [99]

    closed.clear()
    proc_with_child = pc.PosixOwnedProcess(ProcessIdentity(42, 100), can_terminate=True, child=Mock())
    assert closed == []
    assert proc_with_child._fd == 99

    monkeypatch.setattr(pc, "_stat", lambda pid: ("S", 100, pid))
    matched = pc.PosixOwnedProcess(ProcessIdentity(42, 100), can_terminate=True)
    assert closed == []
    assert matched._fd == 99
    matched.close()
    assert closed == [99]


@pytest.mark.parametrize(
    "terminate_exc",
    [
        IdentityMismatchError("leader reused"),
        OSError(errno.EPERM, "denied"),
        subprocess.TimeoutExpired(["cmd"], 1),
    ],
)
def test_posix_job_close_waits_all_children_and_marks_closed(terminate_exc):
    job = pc.PosixContainmentJob("test-close")
    child1 = Mock()
    child1.wait.side_effect = subprocess.TimeoutExpired(["c1"], 2)
    child2 = Mock()
    child2.wait.side_effect = OSError(errno.ECHILD, "gone")
    child3 = Mock()
    child3.wait.side_effect = IdentityMismatchError("reused")
    child4 = Mock()
    child4.wait.return_value = 0
    job._groups = {101: child1, 102: child2, 103: child3, 104: child4}
    job.terminate = Mock(side_effect=terminate_exc)

    job.close()

    assert job.closed is True
    for child in (child1, child2, child3, child4):
        child.wait.assert_called_once_with(timeout=2)


def test_posix_job_close_survives_real_terminate_identity_mismatch(monkeypatch):
    monkeypatch.setattr(pc, "_has_proc", lambda: True)
    monkeypatch.setattr(pc, "_stat", lambda pid: ("S", 200, pid))
    job = pc.PosixContainmentJob("test-real-terminate")
    child1 = Mock()
    child1.poll.return_value = 0
    child1.wait.return_value = 0
    child2 = Mock()
    child2.poll.return_value = None
    child2.wait.side_effect = subprocess.TimeoutExpired(["c2"], 2)
    job._groups = {101: child1, 102: child2}
    job._leaders = {101: 100}

    job.close()

    assert job.closed is True
    child1.wait.assert_called_once_with(timeout=2)
    child2.wait.assert_called_once_with(timeout=2)


def test_posix_job_close_with_unexpected_error_still_sets_closed():
    job = pc.PosixContainmentJob("test-close-unexpected")
    job.terminate = Mock(side_effect=RuntimeError("unexpected"))
    with pytest.raises(RuntimeError, match="unexpected"):
        job.close()
    assert job.closed is True


def test_execution_manager_fails_fast_on_posix_without_proc(tmp_path, monkeypatch):
    class PosixOsProxy:
        name = "posix"

        def __getattr__(self, item):
            return getattr(os, item)

    monkeypatch.setattr(execution_mod, "os", PosixOsProxy())
    monkeypatch.setattr(pc, "_has_proc", lambda: False)

    state_dir = tmp_path / "state"
    manager = ExecutionManager(state_dir, workspace=tmp_path)
    monkeypatch.setattr(manager, "collect", Mock(side_effect=AssertionError("must not enter collect")))
    monkeypatch.setattr(manager, "prepare", Mock(side_effect=AssertionError("must not prepare")))

    with pytest.raises(UnsupportedPlatformError) as exc_info:
        manager.execute([sys.executable, "-c", "print(1)"], cwd=tmp_path, deadline_s=5)
    assert isinstance(exc_info.value, RuntimeError)
    assert not (state_dir / "attempts").exists()

    monkeypatch.setattr(pc, "_has_proc", lambda: True)
    with pytest.raises(ValueError, match="argv must be a nonempty string list"):
        manager.execute([], cwd=tmp_path, deadline_s=5)
