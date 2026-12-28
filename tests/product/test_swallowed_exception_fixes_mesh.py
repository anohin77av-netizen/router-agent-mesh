"""Unit tests for the 5 SWALLOWED_EXCEPTION_WITHOUT_CLEANUP fixes in router-agent-mesh.

Targets:
1. agent_mesh/acp_a2a_bridge.py:258  (main legacy bridge token reading)
2. agent_mesh/acp_agent.py:159       (AcpAgentServer.handle_notification session/cancel)
3. agent_mesh/acp_client_tools.py:846 (AcpClientTools.terminal_output)
4. agent_mesh/acp_client_tools.py:869 (AcpClientTools.terminal_kill)
5. agent_mesh/acp_client_tools.py:880 (AcpClientTools.terminal_release)

All tests use pure mocks (no live subprocesses, sockets, or real tokens).
"""

from __future__ import annotations

import io
import logging
import subprocess
import threading
import types
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

from agent_mesh import acp_a2a_bridge, acp_agent, acp_client_tools


# ---------------------------------------------------------------------------
# 1. acp_a2a_bridge.py:258 — legacy bridge read_token() handling
# ---------------------------------------------------------------------------


def test_bridge_main_missing_token_logs_debug_and_continues_without_auth(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    captured: dict[str, Any] = {}

    class DummyConfig:
        gateway_url = "http://127.0.0.1:4940"
        hop_token = None

        def read_token(self) -> str:
            raise FileNotFoundError("no token file")

    class DummyBridge:
        def __init__(self, a2a_url: str, *, authorization: str | None = None, hop_token: str | None = None) -> None:
            captured["a2a_url"] = a2a_url
            captured["authorization"] = authorization
            captured["hop_token"] = hop_token

        def serve_stdio(self) -> None:
            captured["served"] = True

    monkeypatch.setattr(acp_a2a_bridge, "AcpToA2ABridge", DummyBridge)
    import agent_mesh.runtime_config as rc_mod

    monkeypatch.setattr(rc_mod, "add_runtime_arguments", lambda parser: None)
    monkeypatch.setattr(rc_mod, "config_from_namespace", lambda args: DummyConfig())

    with caplog.at_level(logging.DEBUG, logger=acp_a2a_bridge.__name__):
        acp_a2a_bridge.main(["--legacy-bridge"])

    assert captured["served"] is True
    assert captured["authorization"] is None
    assert any("token file not found" in rec.getMessage() for rec in caplog.records)


def test_bridge_main_token_read_error_logs_warning_without_leaking_secret(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    secret_marker = "SUPER_SECRET_TOKEN_XYZ_987"
    captured: dict[str, Any] = {}

    class DummyConfig:
        gateway_url = "http://127.0.0.1:4940"
        hop_token = None

        def read_token(self) -> str:
            raise PermissionError(f"cannot read {secret_marker}")

    class DummyBridge:
        def __init__(self, a2a_url: str, *, authorization: str | None = None, hop_token: str | None = None) -> None:
            captured["authorization"] = authorization

        def serve_stdio(self) -> None:
            captured["served"] = True

    monkeypatch.setattr(acp_a2a_bridge, "AcpToA2ABridge", DummyBridge)
    import agent_mesh.runtime_config as rc_mod

    monkeypatch.setattr(rc_mod, "add_runtime_arguments", lambda parser: None)
    monkeypatch.setattr(rc_mod, "config_from_namespace", lambda args: DummyConfig())

    with caplog.at_level(logging.WARNING, logger=acp_a2a_bridge.__name__):
        acp_a2a_bridge.main(["--legacy-bridge"])

    assert captured["served"] is True
    assert captured["authorization"] is None
    warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert warnings, "Expected warning when read_token fails with PermissionError"
    assert any("PermissionError" in msg for msg in warnings)
    assert all(secret_marker not in msg for msg in warnings)


def test_bridge_main_unexpected_programming_error_not_swallowed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class BrokenConfig:
        gateway_url = "http://127.0.0.1:4940"
        hop_token = None

        def read_token(self) -> str:
            raise TypeError("unexpected internal bug")

    import agent_mesh.runtime_config as rc_mod

    monkeypatch.setattr(rc_mod, "add_runtime_arguments", lambda parser: None)
    monkeypatch.setattr(rc_mod, "config_from_namespace", lambda args: BrokenConfig())

    with pytest.raises(TypeError):
        acp_a2a_bridge.main(["--legacy-bridge"])


# ---------------------------------------------------------------------------
# 2. acp_agent.py:159 — session/cancel isolation & guaranteed cleanup
# ---------------------------------------------------------------------------


def _make_agent_server_stub(task_service: Any) -> acp_agent.AcpAgentServer:
    server = acp_agent.AcpAgentServer.__new__(acp_agent.AcpAgentServer)
    server.task_service = task_service
    server._lock = threading.RLock()
    server._active_turns = {"sess-1": "task-123"}
    server._cancel_events = {"sess-1": threading.Event()}
    return server


def test_session_cancel_still_cancels_permissions_when_request_cancel_fails(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    secret_detail = "Bearer secret_token_do_not_leak"
    perm_cancelled: list[str] = []

    book = types.SimpleNamespace(
        request_cancel=mock.Mock(side_effect=RuntimeError(f"db locked: {secret_detail}"))
    )
    task_service = types.SimpleNamespace(
        _book=book,
        cancel_permissions_for_task=mock.Mock(side_effect=lambda tid: perm_cancelled.append(tid)),
    )
    server = _make_agent_server_stub(task_service)
    stderr_buf = io.StringIO()
    monkeypatch.setattr(acp_agent.sys, "stderr", stderr_buf)

    with caplog.at_level(logging.WARNING, logger=acp_agent.__name__):
        server.handle_notification({"method": "session/cancel", "params": {"sessionId": "sess-1"}})

    # Cancel event MUST be set and permission cleanup MUST still execute (no 120s hang!)
    assert server._cancel_events["sess-1"].is_set()
    assert perm_cancelled == ["task-123"]
    assert "RuntimeError" in stderr_buf.getvalue()
    assert secret_detail not in stderr_buf.getvalue()
    assert any("request_cancel failed" in rec.getMessage() for rec in caplog.records)


def test_session_cancel_survives_permission_cancel_failure_and_sets_event(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    book = types.SimpleNamespace(request_cancel=mock.Mock())
    task_service = types.SimpleNamespace(
        _book=book,
        cancel_permissions_for_task=mock.Mock(side_effect=OSError("sqlite busy")),
    )
    server = _make_agent_server_stub(task_service)
    stderr_buf = io.StringIO()
    monkeypatch.setattr(acp_agent.sys, "stderr", stderr_buf)

    with caplog.at_level(logging.WARNING, logger=acp_agent.__name__):
        server.handle_notification({"method": "session/cancel", "params": {"sessionId": "sess-1"}})

    assert server._cancel_events["sess-1"].is_set()
    book.request_cancel.assert_called_once_with("task-123")
    assert "OSError" in stderr_buf.getvalue()
    assert any("cancel_permissions failed" in rec.getMessage() for rec in caplog.records)


# ---------------------------------------------------------------------------
# 3-5. acp_client_tools.py:846, 869, 880 — terminal_output / kill / release
# ---------------------------------------------------------------------------


class _FakePipe:
    def __init__(self, *, close_exc: Exception | None = None) -> None:
        self.closed = False
        self._close_exc = close_exc

    def close(self) -> None:
        self.closed = True
        if self._close_exc is not None:
            raise self._close_exc


class _FakePopen:
    def __init__(
        self,
        *,
        poll_value: int | None = 0,
        communicate_result: tuple[bytes, bytes] = (b"hello\n", b""),
        communicate_exc: Exception | None = None,
        kill_exc: Exception | None = None,
        wait_exc: Exception | None = None,
        on_kill: Any = None,
        on_wait: Any = None,
    ) -> None:
        self._poll_value = poll_value
        self._communicate_result = communicate_result
        self._communicate_exc = communicate_exc
        self._kill_exc = kill_exc
        self._wait_exc = wait_exc
        self._on_kill = on_kill
        self._on_wait = on_wait
        self.killed = False
        self.waited = False
        self.stdin = _FakePipe()
        self.stdout = _FakePipe()
        self.stderr = _FakePipe()

    def poll(self) -> int | None:
        return self._poll_value

    def communicate(self, timeout: float | None = None) -> tuple[bytes, bytes]:
        if self._communicate_exc is not None:
            raise self._communicate_exc
        return self._communicate_result

    def kill(self) -> None:
        self.killed = True
        if self._on_kill is not None:
            self._on_kill()
        if self._kill_exc is not None:
            raise self._kill_exc

    def wait(self, timeout: float | None = None) -> int:
        self.waited = True
        if self._on_wait is not None:
            self._on_wait()
        if self._wait_exc is not None:
            raise self._wait_exc
        self._poll_value = 0
        return 0


def test_terminal_output_logs_timeout_debug_and_oserror_warning(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    tools = acp_client_tools.AcpClientTools(tmp_path)
    tools.terminals["t_to"] = _FakePopen(
        poll_value=0,
        communicate_exc=subprocess.TimeoutExpired(cmd="echo", timeout=0.1),
    )
    tools.terminals["t_os"] = _FakePopen(
        poll_value=0,
        communicate_exc=OSError("broken pipe"),
    )

    with caplog.at_level(logging.DEBUG, logger=acp_client_tools.__name__):
        res_to = tools.terminal_output({"terminalId": "t_to"})
        res_os = tools.terminal_output({"terminalId": "t_os"})

    assert res_to == {"output": ""}
    assert res_os == {"output": ""}
    assert any(r.levelno == logging.DEBUG and "TimeoutExpired" in r.getMessage() for r in caplog.records)
    assert any(r.levelno == logging.WARNING and "OSError" in r.getMessage() for r in caplog.records)


def test_terminal_kill_backward_compat_and_honest_timeout_without_holding_lock(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    tools = acp_client_tools.AcpClientTools(tmp_path)

    # Idempotent when unknown
    assert tools.terminal_kill({"terminalId": "missing"}) == {"killed": True}

    # Normal kill + verify lock is NOT held during wait()
    lock_free_during_wait: list[bool] = []

    def check_lock_from_other_thread() -> None:
        acquired = tools._lock.acquire(blocking=False)
        lock_free_during_wait.append(acquired)
        if acquired:
            tools._lock.release()

    def on_wait() -> None:
        t = threading.Thread(target=check_lock_from_other_thread)
        t.start()
        t.join(timeout=2.0)

    proc_ok = _FakePopen(poll_value=None, on_wait=on_wait)
    tools.terminals["t_ok"] = proc_ok
    res_ok = tools.terminal_kill({"terminalId": "t_ok"})
    assert res_ok == {"killed": True}
    assert proc_ok.killed is True
    assert proc_ok.waited is True
    assert lock_free_during_wait == [True]
    # Pipes remain open after kill so terminal_output can still drain buffered output
    assert proc_ok.stdout.closed is False

    # Already-exited process (ProcessLookupError) stays idempotent {"killed": True}
    tools.terminals["t_gone"] = _FakePopen(poll_value=0, kill_exc=ProcessLookupError())
    assert tools.terminal_kill({"terminalId": "t_gone"}) == {"killed": True}

    # Unresponsive process (TimeoutExpired) reports {"killed": False, "error": "TimeoutExpired"}
    tools.terminals["t_hung"] = _FakePopen(
        poll_value=None,
        wait_exc=subprocess.TimeoutExpired(cmd="stuck", timeout=2.0),
    )
    with caplog.at_level(logging.WARNING, logger=acp_client_tools.__name__):
        res_hung = tools.terminal_kill({"terminalId": "t_hung"})
    assert res_hung["killed"] is False
    assert res_hung["error"] == "TimeoutExpired"
    assert any("did not exit" in r.getMessage() for r in caplog.records)


def test_terminal_release_reaps_closes_pipes_and_retains_owner_on_failure(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    tools = acp_client_tools.AcpClientTools(tmp_path)

    # Idempotent when unknown
    assert tools.terminal_release({"terminalId": "missing"}) == {"released": True}

    # Happy path: kills, reaps (wait), closes all 3 pipes, removes from registry
    proc_ok = _FakePopen(poll_value=None)
    tools.terminals["t_rel"] = proc_ok
    res_rel = tools.terminal_release({"terminalId": "t_rel"})
    assert res_rel == {"released": True}
    assert proc_ok.killed is True
    assert proc_ok.waited is True
    assert proc_ok.stdin.closed is True
    assert proc_ok.stdout.closed is True
    assert proc_ok.stderr.closed is True
    assert "t_rel" not in tools.terminals

    # Failure path (alive process, PermissionError on kill): closes pipes, retains owner, returns released=False
    proc_stuck = _FakePopen(poll_value=None, kill_exc=PermissionError("access denied"))
    tools.terminals["t_stuck"] = proc_stuck
    with caplog.at_level(logging.WARNING, logger=acp_client_tools.__name__):
        res_stuck = tools.terminal_release({"terminalId": "t_stuck"})
    assert res_stuck["released"] is False
    assert res_stuck["error"] == "PermissionError"
    assert "t_stuck" in tools.terminals
    assert proc_stuck.stdin.closed is True
    assert proc_stuck.stdout.closed is True
    assert proc_stuck.stderr.closed is True
    assert any("kill failed" in r.getMessage() for r in caplog.records)
