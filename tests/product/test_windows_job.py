"""Tests for Win32 atomic Job containment and observation."""

from __future__ import annotations

import ctypes
import os
import sys
import uuid
from pathlib import Path
from typing import Any

import pytest

from agent_mesh.process_control import OwnedProcess, Win32CallError
from agent_mesh.windows_job import (
    CREATE_UNICODE_ENVIRONMENT,
    ERROR_ALREADY_EXISTS,
    EXTENDED_STARTUPINFO_PRESENT,
    IO_COUNTERS,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
    JOBOBJECT_BASIC_LIMIT_INFORMATION,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    PROC_THREAD_ATTRIBUTE_JOB_LIST,
    PROCESS_INFORMATION,
    STARTUPINFOEXW,
    STARTUPINFOW,
    WindowsJob,
    WindowsJobApi,
    inspect_named_job,
)


def _unique_job_name(prefix: str = "TestMeshJob_") -> str:
    return f"Local\\{prefix}{uuid.uuid4().hex}"


def test_job_abi_structures_and_alignment():
    # K04: Verify exact Win32 ABI sizes on 64-bit Windows
    assert ctypes.sizeof(IO_COUNTERS) == 48
    assert ctypes.sizeof(JOBOBJECT_BASIC_ACCOUNTING_INFORMATION) == 48
    assert ctypes.sizeof(JOBOBJECT_BASIC_LIMIT_INFORMATION) == 64
    assert ctypes.sizeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION) == 144
    assert ctypes.sizeof(STARTUPINFOW) == 104
    assert ctypes.sizeof(STARTUPINFOEXW) == 112
    assert ctypes.sizeof(PROCESS_INFORMATION) == 24

    # Verify ABI constants
    assert PROC_THREAD_ATTRIBUTE_JOB_LIST == 0x0002000D
    assert EXTENDED_STARTUPINFO_PRESENT == 0x00080000
    assert CREATE_UNICODE_ENVIRONMENT == 0x00000400
    assert JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE == 0x2000


@pytest.mark.windows_only
def test_windows_job_lifecycle():
    with WindowsJob(_unique_job_name()) as job:
        assert job.closed is False
        assert job.active_count() == 0

        child = job.spawn([
            sys.executable,
            "-c",
            "import time, sys; time.sleep(0.2); sys.exit(0)",
        ])
        assert isinstance(child, OwnedProcess)
        assert child.identity.valid is True
        assert child.pid > 0
        assert child.identity.creation_time > 0

        # Process is enrolled in job from creation
        active = job.active_count()
        assert active >= 1

        # Wait for natural exit
        exit_code = child.wait(timeout=5.0)
        assert exit_code == 0
        assert child.poll() == 0
        assert job.active_count() == 0
        child.close()
    assert job.closed is True


@pytest.mark.windows_only
def test_windows_job_termination():
    with WindowsJob(_unique_job_name()) as job:
        child = job.spawn([
            sys.executable,
            "-c",
            "import time; time.sleep(60)",
        ])
        assert job.active_count() >= 1

        # Terminate job with specific exit code
        job.terminate(exit_code=42)

        exit_code = child.wait(timeout=5.0)
        assert exit_code == 42
        assert job.active_count() == 0
        child.close()


@pytest.mark.windows_only
def test_windows_job_kill_on_job_close():
    job = WindowsJob(_unique_job_name())
    child = job.spawn([
        sys.executable,
        "-c",
        "import time; time.sleep(60)",
    ])
    assert job.active_count() >= 1

    # Closing job handle triggers KILL_ON_JOB_CLOSE
    job.close()
    assert job.closed is True

    # Child should be terminated by kernel
    exit_code = child.wait(timeout=5.0)
    assert exit_code is not None
    child.close()


@pytest.mark.windows_only
def test_windows_job_duplicate_name_rejected():
    name = _unique_job_name()
    job1 = WindowsJob(name)
    try:
        with pytest.raises(Win32CallError) as exc_info:
            WindowsJob(name)
        assert exc_info.value.winerror == ERROR_ALREADY_EXISTS
    finally:
        job1.close()


@pytest.mark.windows_only
def test_windows_job_spawn_redirection(tmp_path: Path):
    stdout_file = tmp_path / "stdout.log"
    stderr_file = tmp_path / "stderr.log"

    with WindowsJob() as job:
        child = job.spawn(
            [
                sys.executable,
                "-c",
                "import sys; sys.stdout.write('OUT_MSG'); sys.stderr.write('ERR_MSG')",
            ],
            stdout_path=stdout_file,
            stderr_path=stderr_file,
        )
        assert child.wait(timeout=5.0) == 0
        child.close()

    assert stdout_file.read_text(encoding="ascii") == "OUT_MSG"
    assert stderr_file.read_text(encoding="ascii") == "ERR_MSG"


@pytest.mark.windows_only
def test_windows_job_spawn_same_file_redirection(tmp_path: Path):
    both_file = tmp_path / "combined.log"

    with WindowsJob() as job:
        child = job.spawn(
            [
                sys.executable,
                "-c",
                "import sys; sys.stdout.write('MSG1 '); sys.stderr.write('MSG2')",
            ],
            stdout_path=both_file,
            stderr_path=both_file,
        )
        assert child.wait(timeout=5.0) == 0
        child.close()

    content = both_file.read_text(encoding="ascii")
    assert "MSG1" in content
    assert "MSG2" in content


@pytest.mark.windows_only
def test_windows_job_spawn_custom_env_and_cwd(tmp_path: Path):
    out_file = tmp_path / "env_cwd.log"
    custom_cwd = tmp_path / "subdir"
    custom_cwd.mkdir()

    env = {"TEST_MESH_VAR": "MESH_TOKEN_VALUE", "SystemRoot": os.environ.get("SystemRoot", r"C:\Windows")}

    with WindowsJob() as job:
        child = job.spawn(
            [
                sys.executable,
                "-c",
                "import os; print(os.environ.get('TEST_MESH_VAR')); print(os.getcwd())",
            ],
            cwd=custom_cwd,
            env=env,
            stdout_path=out_file,
        )
        assert child.wait(timeout=5.0) == 0
        child.close()

    lines = [line.strip() for line in out_file.read_text(encoding="ascii").splitlines() if line.strip()]
    assert lines[0] == "MESH_TOKEN_VALUE"
    assert Path(lines[1]).resolve() == custom_cwd.resolve()


@pytest.mark.windows_only
def test_windows_job_invalid_argv_rejected():
    with WindowsJob() as job:
        with pytest.raises(ValueError, match="argv must be a non-empty list"):
            job.spawn([])
        with pytest.raises(ValueError, match="argv must be a non-empty list"):
            job.spawn(["python", "arg\0with_nul"])
        with pytest.raises(ValueError, match="argv must be a non-empty list"):
            job.spawn([123])  # type: ignore[list-item]


@pytest.mark.windows_only
def test_windows_job_failure_injection_cleanup(tmp_path: Path):
    # K03: Failure injection closes owned handles and never leaks
    api = WindowsJobApi()
    closed_handles: list[int] = []
    deleted_attributes: list[Any] = []

    orig_close = api.close_handle
    orig_del_attr = api.delete_proc_thread_attribute_list

    def mock_close(h: int) -> None:
        closed_handles.append(h)
        orig_close(h)

    def mock_del_attr(buf: Any) -> None:
        deleted_attributes.append(buf)
        orig_del_attr(buf)

    api.close_handle = mock_close  # type: ignore[method-assign]
    api.delete_proc_thread_attribute_list = mock_del_attr  # type: ignore[method-assign]

    # Force CreateProcessW to fail
    def failing_create_process(*_args, **_kwargs) -> bool:
        api._set_error(5)  # ERROR_ACCESS_DENIED
        return False

    api.create_process = failing_create_process  # type: ignore[method-assign]

    stdout_path = tmp_path / "fail_stdout.log"
    with WindowsJob(_api=api) as job:
        with pytest.raises(Win32CallError) as exc_info:
            job.spawn([sys.executable, "-c", "print(1)"], stdout_path=stdout_path)
        assert exc_info.value.winerror == 5

    # Verify stdout handle was closed and attribute list was deleted
    assert len(deleted_attributes) == 1
    assert len(closed_handles) >= 1


def test_inspect_named_job_guardian_not_exited():
    obs = inspect_named_job("Local\\SomeJobName", guardian_exited=False)
    assert obs.confirmed_empty is False
    assert obs.active_count is None
    assert "guardian not confirmed dead" in obs.reason


@pytest.mark.windows_only
def test_inspect_named_job_nonexistent():
    name = f"Local\\NonExistentJob_{uuid.uuid4().hex}"
    obs = inspect_named_job(name, guardian_exited=True)
    assert obs.confirmed_empty is True
    assert obs.active_count == 0
    assert "no longer exists" in obs.reason


@pytest.mark.windows_only
def test_inspect_named_job_active_and_empty():
    name = _unique_job_name("InspectActive_")
    with WindowsJob(name) as job:
        child = job.spawn([sys.executable, "-c", "import time; time.sleep(1.0)"])
        try:
            # Active job inspected post-guardian
            obs_active = inspect_named_job(name, guardian_exited=True)
            assert obs_active.confirmed_empty is False
            assert obs_active.active_count >= 1
        finally:
            child.terminate()
            child.wait(timeout=5.0)
            child.close()

        # Job is now empty but handle still held by `job`
        obs_empty = inspect_named_job(name, guardian_exited=True)
        assert obs_empty.confirmed_empty is True
        assert obs_empty.active_count == 0
