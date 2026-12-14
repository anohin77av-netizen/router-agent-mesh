"""Process identity evidence and owned Windows handles.

An unsuccessful PID query is UNKNOWN, not evidence of termination.  FILETIME
values remain integers; a legacy float cannot recover the lost identity bits.
Win32 declarations follow the installed Windows SDK processthreadsapi.h and
https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes
"""

from __future__ import annotations

import ctypes
import math
import os
from dataclasses import dataclass
from enum import Enum
from typing import Any

DWORD = ctypes.c_uint32
BOOL = ctypes.c_int32
HANDLE = ctypes.c_void_p
WAIT_OBJECT_0 = 0
WAIT_TIMEOUT = 258
WAIT_FAILED = 0xFFFFFFFF
INFINITE = 0xFFFFFFFF
PROCESS_TERMINATE = 0x0001
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
SYNCHRONIZE = 0x00100000


class FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", DWORD), ("dwHighDateTime", DWORD)]


class UnsupportedPlatformError(RuntimeError):
    """The requested owned-process mechanism is unavailable on this platform."""


class Win32CallError(OSError):
    def __init__(self, operation: str, code: int):
        super().__init__(code, f"{operation} failed (Win32 {code})")
        self.operation = operation
        self.winerror = int(code)


class IdentityMismatchError(RuntimeError):
    """A newly opened PID handle refers to a different process instance."""


class ProcessState(str, Enum):
    OWNED_LIVE = "OWNED_LIVE"
    VERIFIED_EXITED = "VERIFIED_EXITED"
    RUNNING = OWNED_LIVE
    EXITED = VERIFIED_EXITED
    ACCESS_DENIED = "ACCESS_DENIED"
    IDENTITY_MISMATCH = "IDENTITY_MISMATCH"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class ProcessIdentity:
    pid: int
    creation_time: int

    @property
    def valid(self) -> bool:
        return (type(self.pid) is int and 0 < self.pid <= 0xFFFFFFFF
                and type(self.creation_time) is int and 0 < self.creation_time <= 0xFFFFFFFFFFFFFFFF)


@dataclass(frozen=True)
class ProcessObservation:
    identity: ProcessIdentity
    state: ProcessState
    reason: str
    observed_creation_time: int | None = None
    exit_code: int | None = None

    @property
    def verified_exited(self) -> bool:
        """Evidence about this process instance only, never its descendants."""
        return self.state is ProcessState.VERIFIED_EXITED


class WindowsProcessApi:
    """Small typed Win32 binding; injectable API seams are for fault tests."""

    def __init__(self, *, _kernel: Any = None, _get_error=None, _set_error=None):
        if _kernel is None:
            if os.name != "nt":
                raise UnsupportedPlatformError("Windows process handles require Windows")
            _kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        self.kernel = _kernel
        self._get_error = _get_error or getattr(ctypes, "get_last_error", lambda: 0)
        self._set_error = _set_error or getattr(ctypes, "set_last_error", lambda _code: None)
        self._bind("OpenProcess", HANDLE, [DWORD, BOOL, DWORD])
        self._bind("GetProcessTimes", BOOL, [HANDLE, *([ctypes.POINTER(FILETIME)] * 4)])
        self._bind("GetExitCodeProcess", BOOL, [HANDLE, ctypes.POINTER(DWORD)])
        self._bind("GetProcessId", DWORD, [HANDLE])
        self._bind("WaitForSingleObject", DWORD, [HANDLE, DWORD])
        self._bind("TerminateProcess", BOOL, [HANDLE, DWORD])
        self._bind("CloseHandle", BOOL, [HANDLE])

    def _bind(self, name, restype, argtypes):
        function = getattr(self.kernel, name)
        function.restype = restype
        function.argtypes = argtypes
        return function

    def _raise(self, operation):
        raise Win32CallError(operation, self._get_error())

    def open_process(self, pid: int, *, terminate: bool = False) -> int:
        rights = PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE
        if terminate:
            rights |= PROCESS_TERMINATE
        handle = self.kernel.OpenProcess(rights, False, pid)
        if not handle:
            self._raise("OpenProcess")
        return int(handle)

    def creation_time(self, handle: int) -> int:
        created, exited, kernel_time, user_time = (FILETIME() for _ in range(4))
        if not self.kernel.GetProcessTimes(handle, ctypes.byref(created), ctypes.byref(exited),
                                           ctypes.byref(kernel_time), ctypes.byref(user_time)):
            self._raise("GetProcessTimes")
        return (int(created.dwHighDateTime) << 32) | int(created.dwLowDateTime)

    def process_id(self, handle: int) -> int:
        pid = int(self.kernel.GetProcessId(handle))
        if not pid:
            self._raise("GetProcessId")
        return pid

    def wait(self, handle: int, timeout_ms: int) -> int:
        result = int(self.kernel.WaitForSingleObject(handle, timeout_ms))
        if result == WAIT_FAILED:
            self._raise("WaitForSingleObject")
        if result not in {WAIT_OBJECT_0, WAIT_TIMEOUT}:
            raise Win32CallError("WaitForSingleObject unexpected status", result)
        return result

    def exit_code(self, handle: int) -> int:
        code = DWORD()
        if not self.kernel.GetExitCodeProcess(handle, ctypes.byref(code)):
            self._raise("GetExitCodeProcess")
        return int(code.value)

    def terminate(self, handle: int, exit_code: int) -> None:
        if not self.kernel.TerminateProcess(handle, exit_code):
            self._raise("TerminateProcess")

    def close(self, handle: int) -> None:
        if not self.kernel.CloseHandle(handle):
            self._raise("CloseHandle")


def _observe_handle(api, handle: int, identity: ProcessIdentity) -> ProcessObservation:
    actual = api.creation_time(handle)
    if type(actual) is not int or actual <= 0:
        return ProcessObservation(identity, ProcessState.UNKNOWN, "invalid queried creation identity")
    if actual != identity.creation_time:
        return ProcessObservation(identity, ProcessState.IDENTITY_MISMATCH, "PID refers to another instance", actual)
    if api.wait(handle, 0) == WAIT_TIMEOUT:
        return ProcessObservation(identity, ProcessState.OWNED_LIVE, "verified instance is not signaled", actual)
    return ProcessObservation(identity, ProcessState.VERIFIED_EXITED, "verified process handle is signaled",
                              actual, api.exit_code(handle))


def query_process_create_time_raw(pid: int) -> int:
    """Cross-platform integer process creation timestamp (FILETIME 100ns on Windows, /proc ticks on Linux).

    Returns 0 when the process is absent, inaccessible, or pid is invalid.
    """
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return 0
    if os.name == "nt":
        try:
            api = WindowsProcessApi()
            handle = api.open_process(pid, terminate=False)
            try:
                return int(api.creation_time(handle))
            finally:
                api.kernel.CloseHandle(handle)
        except Exception:
            return 0
    try:
        from .posix_containment import observe_posix_process

        obs = observe_posix_process(pid)
        return int(obs.identity.creation_time) if obs.state is ProcessState.RUNNING else 0
    except Exception:
        return 0


def filetime_to_unix_seconds(filetime_100ns: int) -> float | None:
    """Convert Windows 100ns FILETIME integer to Unix epoch seconds."""
    if filetime_100ns <= 0:
        return None
    return (float(filetime_100ns) / 10_000_000.0) - 11644473600.0


def observe_process(identity: ProcessIdentity, *, _api=None) -> ProcessObservation:
    """Query a PID without ever converting failed queries into death evidence."""
    if not isinstance(identity, ProcessIdentity) or not identity.valid:
        return ProcessObservation(identity, ProcessState.UNKNOWN, "invalid or imprecise recorded identity")
    if os.name == "posix" and _api is None:
        from .posix_containment import observe_posix_process
        return observe_posix_process(identity.pid, identity.creation_time)
    handle = None
    try:
        api = _api or WindowsProcessApi()
        handle = api.open_process(identity.pid)
        result = _observe_handle(api, handle, identity)
        api.close(handle)
        handle = None
        return result
    except (OSError, UnsupportedPlatformError) as error:
        return ProcessObservation(identity, ProcessState.UNKNOWN, str(error))
    finally:
        if handle is not None:
            # A failed close is not silently retried: the handle's ownership is
            # retained by the failing API and the observation already is UNKNOWN.
            try:
                api.close(handle)
            except OSError:
                pass


def current_process_identity(*, _api=None) -> ProcessIdentity:
    """Capture this process's exact identity or raise; never fabricate zero."""
    if os.name == "posix" and _api is None:
        from .posix_containment import observe_posix_process
        obs = observe_posix_process(os.getpid())
        if not obs.identity.valid or obs.state != ProcessState.RUNNING:
            raise UnsupportedPlatformError("exact current process identity unavailable")
        return obs.identity
    api = _api or WindowsProcessApi()
    handle = api.open_process(os.getpid())
    try:
        identity = ProcessIdentity(os.getpid(), api.creation_time(handle))
        if not identity.valid:
            raise RuntimeError("could not establish current process identity")
        return identity
    finally:
        api.close(handle)


class OwnedProcess:
    """One owned HANDLE. Termination never reopens or addresses a PID."""

    def __init__(self, handle: int, identity: ProcessIdentity, *, _api=None, can_terminate: bool = True):
        raw_handle = handle.value if hasattr(handle, "value") else handle
        if not raw_handle or not identity.valid:
            raise ValueError("an owned handle requires a valid exact process identity")
        self.identity = identity
        self._handle: int | None = int(raw_handle)
        self._api = _api or WindowsProcessApi()
        self._can_terminate = can_terminate
        self._exit_code: int | None = None

    @classmethod
    def open(cls, identity: ProcessIdentity, *, can_terminate: bool = False, _api=None):
        """Open, verify and hold an instance; raise instead of adopting a reused PID."""
        if not identity.valid:
            raise ValueError("invalid or imprecise process identity")
        if os.name == "posix" and _api is None:
            from .posix_containment import PosixOwnedProcess
            return PosixOwnedProcess.open(identity, can_terminate=can_terminate)
        api = _api or WindowsProcessApi()
        handle = api.open_process(identity.pid, terminate=can_terminate)
        try:
            if api.creation_time(handle) != identity.creation_time:
                raise IdentityMismatchError("PID refers to another process instance")
            return cls(handle, identity, _api=api, can_terminate=can_terminate)
        except BaseException:
            api.close(handle)
            raise

    @property
    def pid(self) -> int:
        return self.identity.pid

    @property
    def closed(self) -> bool:
        return self._handle is None

    def _require_handle(self) -> int:
        if self._handle is None:
            raise RuntimeError("owned process handle is closed")
        return self._handle

    def poll(self) -> int | None:
        if self._exit_code is not None:
            return self._exit_code
        handle = self._require_handle()
        if self._api.wait(handle, 0) == WAIT_TIMEOUT:
            return None
        self._exit_code = self._api.exit_code(handle)
        return self._exit_code

    def wait(self, timeout: float | None = None) -> int:
        if timeout is not None and (not math.isfinite(timeout) or timeout < 0):
            raise ValueError("timeout must be finite and non-negative")
        if self._exit_code is not None:
            return self._exit_code
        milliseconds = INFINITE if timeout is None else min(INFINITE - 1, math.ceil(timeout * 1000))
        if self._api.wait(self._require_handle(), milliseconds) == WAIT_TIMEOUT:
            raise TimeoutError("owned process wait timed out")
        self._exit_code = self._api.exit_code(self._require_handle())
        return self._exit_code

    def observe(self) -> ProcessObservation:
        if self._exit_code is not None:
            return ProcessObservation(self.identity, ProcessState.VERIFIED_EXITED, "previously signaled owned handle",
                                      self.identity.creation_time, self._exit_code)
        try:
            return _observe_handle(self._api, self._require_handle(), self.identity)
        except (OSError, RuntimeError) as error:
            return ProcessObservation(self.identity, ProcessState.UNKNOWN, str(error))

    def terminate(self, exit_code: int = 1) -> None:
        if not self._can_terminate:
            raise PermissionError("this process handle was opened for observation only")
        if type(exit_code) is not int or not 0 <= exit_code <= 0xFFFFFFFF:
            raise ValueError("exit code must be a DWORD")
        self._api.terminate(self._require_handle(), exit_code)

    def close(self) -> None:
        if self._handle is not None:
            self._api.close(self._handle)
            self._handle = None

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()


def containment_capabilities() -> dict[str, Any]:
    """Inspect and report platform containment backend and features."""
    if os.name == "nt":
        return {
            "platform": "win32",
            "containment_mode": "windows_job_atomic_v1",
            "backend": "windows_job_atomic_v1",
            "atomic_spawn": True,
            "kill_on_close": True,
            "job_object_supported": True,
            "supported": True,
        }
    from .posix_containment import posix_containment_capabilities
    return posix_containment_capabilities()
