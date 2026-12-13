"""Positive lifecycle close proof across guardian, ACP client and pool."""
import sys

import pytest
from agent_mesh.acp_client import AcpClient
from agent_mesh.agent_profiles import AgentProfile
from agent_mesh.guardian_control import GuardianControlServer
from agent_mesh.session_pool import AcpSessionPool, SessionPoolKey
from agent_mesh.windows_job import WindowsJob


class FailingJob:
    def __init__(self):
        self.fail = True
        self.active = 1
        self.close_calls = 0

    def terminate(self, code):
        if self.fail:
            raise OSError("injected terminate failure")
        self.active = 0

    def active_count(self):
        return self.active

    def close(self):
        self.close_calls += 1
        if self.fail:
            raise OSError("injected close failure")


def test_actual_client_pool_keeps_unknown_job_owner_until_successful_retry(tmp_path):
    job = FailingJob()
    server = GuardianControlServer("session", tmp_path / "guardian", [sys.executable, "-c", "pass"], cancel_grace_s=0)
    server.job = job
    server.launch_count = 1

    class IPC:
        def inspect(self):
            return {"child_pid": 123, "child_create_time": 456, "launch_count": 1}
        def close_session(self):
            return server._handle_close_session({})
        def disconnect(self):
            pass

    profile = AgentProfile(id="test", transport="acp_stdio", executable=sys.executable,
                           argv=[sys.executable, "-c", "pass"])
    client = AcpClient(profile, tmp_path / "client", workspace=tmp_path)
    client.server = server
    client.guardian_client = IPC()
    client.start = lambda: None
    pool = AcpSessionPool(tmp_path / "pool", client_factory=lambda _: client)
    key = SessionPoolKey("owner", "operator", "test", "1", str(tmp_path), "model", "policy")
    with pool.acquire(key):
        pass
    first = pool.shutdown()
    assert first["cleanup_state"] == "unknown"
    assert first["unclosed_sessions_count"] == 1
    assert server.job is job
    assert client.server is server
    assert client.guardian_client is not None
    job.fail = False
    second = pool.shutdown()
    assert second["cleanup_state"] == "verified"
    assert second["unclosed_sessions_count"] == 0
    assert server.job is None
    assert client.server is None
    assert client.guardian_client is None


def test_pool_rejects_explicit_unknown_receipt_without_exception(tmp_path):
    class Client:
        def start(self):
            pass
        def close(self):
            return {"cleanup_state": "unknown", "complete_tree": False}
    pool = AcpSessionPool(tmp_path, client_factory=lambda _: Client())
    key = SessionPoolKey("owner", "operator", "test", "1", str(tmp_path), "model", "policy")
    with pool.acquire(key):
        pass
    assert pool.shutdown()["cleanup_state"] == "unknown"
    assert pool.shutdown()["unclosed_sessions_count"] == 1


def test_pool_requires_positive_close_receipt_even_from_custom_factory(tmp_path):
    class Client:
        def start(self):
            pass
        def close(self):
            return None
    pool = AcpSessionPool(tmp_path, client_factory=lambda _: Client())
    key = SessionPoolKey("owner", "operator", "test", "1", str(tmp_path), "model", "policy")
    with pool.acquire(key):
        pass
    assert pool.shutdown()["cleanup_state"] == "unknown"
    assert pool.shutdown()["unclosed_sessions_count"] == 1


def test_pool_retains_nonempty_client_owner_when_close_method_is_missing(tmp_path):
    class Client:
        def start(self):
            pass
    client = Client()
    pool = AcpSessionPool(tmp_path, client_factory=lambda _: client)
    key = SessionPoolKey("owner", "operator", "test", "1", str(tmp_path), "model", "policy")
    with pool.acquire(key) as acquired:
        assert acquired is client
    first = pool.shutdown()
    assert first["cleanup_state"] == "unknown"
    assert first["unclosed_sessions_count"] == 1
    assert len(pool._owned_clients) == 1
    assert next(iter(pool._owned_clients.values())).client is client
    second = pool.shutdown()
    assert second["cleanup_state"] == "unknown"
    assert second["unclosed_sessions_count"] == 1


def test_windows_job_close_failure_preserves_handle_for_retry():
    class API:
        def __init__(self):
            self.calls = []
        def close_handle(self, handle):
            self.calls.append(handle)
            if len(self.calls) == 1:
                raise OSError("injected CloseHandle failure")
    job = object.__new__(WindowsJob)
    job._handle = 123
    job._api = API()
    import pytest
    with pytest.raises(OSError):
        job.close()
    assert job.handle == 123
    assert not job.closed
    job.close()
    assert job.closed
    assert job._api.calls == [123, 123]


@pytest.mark.windows_only
def test_live_guardian_close_has_positive_tree_evidence(tmp_path):
    server = GuardianControlServer("live", tmp_path, [sys.executable, "-c", "import time; time.sleep(30)"],
                                   cancel_grace_s=2)
    server.start()
    try:
        receipt = server.close()
        assert receipt["cleanup_state"] == "verified"
        assert receipt["complete_tree"] is True
        assert receipt["stop_confirmed"] is True
        assert receipt["active_processes"] == 0
        assert server.job is None
        assert server.close()["cleanup_state"] == "verified"
    finally:
        server.close()


def test_failed_job_observation_and_missing_job_after_launch_are_unknown(tmp_path):
    server = GuardianControlServer("unknown", tmp_path, [sys.executable, "-c", "pass"])
    server.launch_count = 1
    class Unobservable:
        def active_count(self):
            raise OSError("observation denied")
    server.job = Unobservable()
    assert server._handle_inspect()["active_processes"] is None
    server.job = None
    assert server._force_cancel_locked("lost owner")["cleanup_state"] == "unknown"
    assert server._force_cancel_locked("lost owner")["stop_confirmed"] is False


def test_owned_process_handle_close_failure_retained_and_retried(tmp_path):
    class Process:
        def __init__(self):
            self.calls = 0
        def close(self):
            self.calls += 1
            if self.calls == 1:
                raise OSError("injected owned process handle close failure")
    server = GuardianControlServer("owned", tmp_path, [sys.executable, "-c", "pass"], cancel_grace_s=0)
    job = FailingJob()
    job.fail = False
    job.active = 0
    server.job = job
    server.launch_count = 1
    process = Process()
    server.proc = process
    first = server.close()
    assert first["cleanup_state"] == "unknown"
    assert server.proc is process
    assert server.job is None
    second = server.close()
    assert second["cleanup_state"] == "verified"
    assert server.proc is None
    assert process.calls == 2


@pytest.mark.windows_only
def test_repeated_live_close_releases_owned_handles_and_read_descriptors(tmp_path):
    for i in range(3):
        server = GuardianControlServer(f"handles-{i}", tmp_path / str(i),
                                       [sys.executable, "-c", "import time;time.sleep(30)"], cancel_grace_s=2)
        server.start()
        try:
            receipt = server.close()
            assert receipt["cleanup_state"] == "verified"
            assert server.proc is None
            assert server.stdin_w is None
            assert server.stdout_r is None
            assert server.stderr_r is None
            assert not server._stdout_thread.is_alive()
            assert not server._stderr_thread.is_alive()
            assert server.close()["cleanup_state"] == "verified"
        finally:
            server.close()
