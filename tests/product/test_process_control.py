"""Tests for process identity evidence and owned process handles."""

from __future__ import annotations

import os

import pytest

from agent_mesh.process_control import (
    IdentityMismatchError,
    OwnedProcess,
    ProcessIdentity,
    ProcessState,
    Win32CallError,
    current_process_identity,
    observe_process,
)


def test_process_identity_validation():
    # Valid identities
    p1 = ProcessIdentity(1234, 1000000)
    assert p1.valid is True
    assert p1.pid == 1234
    assert p1.creation_time == 1000000

    # Invalid: zero or negative
    assert ProcessIdentity(0, 1000000).valid is False
    assert ProcessIdentity(1234, 0).valid is False
    assert ProcessIdentity(-1, 1000000).valid is False
    assert ProcessIdentity(1234, -1).valid is False

    # Invalid: non-integer
    assert ProcessIdentity(12.34, 1000000).valid is False  # type: ignore[arg-type]
    assert ProcessIdentity(1234, 10000.5).valid is False  # type: ignore[arg-type]
    assert ProcessIdentity("1234", 1000000).valid is False  # type: ignore[arg-type]


def test_observe_process_zero_or_invalid_returns_unknown():
    # K01: Invalid / zero identity must yield UNKNOWN, never VERIFIED_EXITED
    obs1 = observe_process(ProcessIdentity(0, 0))
    assert obs1.state is ProcessState.UNKNOWN
    assert obs1.verified_exited is False
    assert "invalid" in obs1.reason.lower()

    obs2 = observe_process(ProcessIdentity(1234, 0))
    assert obs2.state is ProcessState.UNKNOWN
    assert obs2.verified_exited is False

    obs3 = observe_process(None)  # type: ignore[arg-type]
    assert obs3.state is ProcessState.UNKNOWN
    assert obs3.verified_exited is False


def test_observe_process_failed_query_returns_unknown():
    # K01 / K02: Non-existent PID must yield UNKNOWN, never VERIFIED_EXITED
    # Win32 OpenProcess will fail with ERROR_INVALID_PARAMETER (87)
    obs = observe_process(ProcessIdentity(99999999, 133000000000000000))
    assert obs.state is ProcessState.UNKNOWN
    assert obs.verified_exited is False
    assert obs.observed_creation_time is None
    assert obs.exit_code is None


class MockProcessApi:
    """Injectable API to verify state transitions and fault paths."""

    def __init__(
        self,
        *,
        creation_time_val: int = 100,
        wait_val: int = 258,  # WAIT_TIMEOUT
        exit_code_val: int = 0,
        open_error: int | None = None,
        creation_error: int | None = None,
    ):
        self._creation_time_val = creation_time_val
        self._wait_val = wait_val
        self._exit_code_val = exit_code_val
        self._open_error = open_error
        self._creation_error = creation_error
        self.closed_handles: list[int] = []

    def open_process(self, pid: int, *, terminate: bool = False) -> int:
        if self._open_error is not None:
            raise Win32CallError("OpenProcess", self._open_error)
        return 42

    def creation_time(self, handle: int) -> int:
        if self._creation_error is not None:
            raise Win32CallError("GetProcessTimes", self._creation_error)
        return self._creation_time_val

    def wait(self, handle: int, timeout_ms: int) -> int:
        return self._wait_val

    def exit_code(self, handle: int) -> int:
        return self._exit_code_val

    def close(self, handle: int) -> None:
        self.closed_handles.append(handle)


def test_observe_process_transitions_mocked():
    identity = ProcessIdentity(500, 100)

    # 1. Successful query: live process
    api_live = MockProcessApi(creation_time_val=100, wait_val=258)  # WAIT_TIMEOUT
    obs_live = observe_process(identity, _api=api_live)
    assert obs_live.state is ProcessState.OWNED_LIVE
    assert obs_live.verified_exited is False
    assert obs_live.observed_creation_time == 100
    assert api_live.closed_handles == [42]

    # 2. Successful query: exited process with exit code
    api_exited = MockProcessApi(creation_time_val=100, wait_val=0, exit_code_val=7)  # WAIT_OBJECT_0
    obs_exited = observe_process(identity, _api=api_exited)
    assert obs_exited.state is ProcessState.VERIFIED_EXITED
    assert obs_exited.verified_exited is True
    assert obs_exited.exit_code == 7
    assert api_exited.closed_handles == [42]

    # 3. PID reused: creation_time does not match
    api_mismatch = MockProcessApi(creation_time_val=200)
    obs_mismatch = observe_process(identity, _api=api_mismatch)
    assert obs_mismatch.state is ProcessState.IDENTITY_MISMATCH
    assert obs_mismatch.verified_exited is False
    assert obs_mismatch.observed_creation_time == 200
    assert api_mismatch.closed_handles == [42]

    # 4. OpenProcess error (e.g. access denied 5)
    api_err = MockProcessApi(open_error=5)
    obs_err = observe_process(identity, _api=api_err)
    assert obs_err.state is ProcessState.UNKNOWN
    assert obs_err.verified_exited is False

    # 5. Invalid queried creation time (<= 0)
    api_zero_creat = MockProcessApi(creation_time_val=0)
    obs_zero = observe_process(identity, _api=api_zero_creat)
    assert obs_zero.state is ProcessState.UNKNOWN
    assert obs_zero.verified_exited is False


@pytest.mark.windows_only
def test_current_process_identity():
    ident = current_process_identity()
    assert ident.valid is True
    assert ident.pid == os.getpid()
    assert ident.creation_time > 0


@pytest.mark.windows_only
def test_owned_process_open_and_observe_current():
    ident = current_process_identity()
    with OwnedProcess.open(ident, can_terminate=False) as owned:
        assert owned.pid == ident.pid
        assert owned.closed is False
        obs = owned.observe()
        assert obs.state is ProcessState.OWNED_LIVE
        assert obs.verified_exited is False
        # cannot terminate when can_terminate=False
        with pytest.raises(PermissionError):
            owned.terminate(1)
    assert owned.closed is True
    with pytest.raises(RuntimeError, match="closed"):
        owned.poll()


def test_owned_process_identity_mismatch_raises():
    ident = ProcessIdentity(500, 100)
    api_mismatch = MockProcessApi(creation_time_val=200)
    with pytest.raises(IdentityMismatchError):
        OwnedProcess.open(ident, _api=api_mismatch)
    # Ensure handle was closed on mismatch
    assert api_mismatch.closed_handles == [42]
