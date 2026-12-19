"""Level 1 POSIX containment. Descendants that change groups can escape."""
from __future__ import annotations

import logging
import math
import os
import select
import signal
import subprocess
import sys
import time
from contextlib import ExitStack, suppress
from pathlib import Path

from .process_control import (
    IdentityMismatchError, ProcessIdentity, ProcessObservation, ProcessState, UnsupportedPlatformError,
)
from .windows_job import JobObservation

_PROC = Path("/proc")
_KILL = getattr(signal, "SIGKILL", 9)


def parse_proc_stat(stat_text: str) -> tuple[str, int, int]:
    left, right = stat_text.find("("), stat_text.rfind(")")
    fields = stat_text[right + 1:].split()
    if left < 1 or right <= left or len(fields) < 20 or len(fields[0]) != 1:
        raise ValueError("invalid proc stat")
    return fields[0], int(fields[19]), int(fields[2])


def _has_proc():
    return (_PROC / "self/stat").is_file()


def _stat(pid):
    return parse_proc_stat((_PROC / str(pid) / "stat").read_text(encoding="ascii", errors="replace"))


def _probe(pid):
    if os.name != "posix":
        raise UnsupportedPlatformError("POSIX process probe unavailable")
    os.kill(pid, 0)


def observe_posix_process(pid: int, expected_starttime: int | None = None) -> ProcessObservation:
    identity = ProcessIdentity(pid, expected_starttime or 0)
    if type(pid) is not int or not 0 < pid <= 0x7fffffff:
        return ProcessObservation(identity, ProcessState.UNKNOWN, "invalid PID")
    try:
        if not _has_proc():
            _probe(pid)
            state = ProcessState.RUNNING if expected_starttime is None else ProcessState.UNKNOWN
            return ProcessObservation(identity, state, "PID present, no start time available")
        state, ticks, _ = _stat(pid)
    except (FileNotFoundError, ProcessLookupError):
        return ProcessObservation(identity, ProcessState.EXITED, "process absent")
    except PermissionError as exc:
        return ProcessObservation(identity, ProcessState.ACCESS_DENIED, str(exc))
    except (ValueError, OSError, UnsupportedPlatformError) as exc:
        return ProcessObservation(identity, ProcessState.UNKNOWN, str(exc))
    if expected_starttime is not None and ticks != expected_starttime:
        return ProcessObservation(identity, ProcessState.IDENTITY_MISMATCH, "PID reused", ticks)
    status = ProcessState.EXITED if state in "ZXx" else ProcessState.RUNNING
    return ProcessObservation(ProcessIdentity(pid, ticks), status, state, ticks)


def _pidfd(pid):
    if hasattr(os, "pidfd_open") and hasattr(select, "poll"):
        with suppress(OSError):
            return os.pidfd_open(pid)
    return None


class PosixOwnedProcess:
    """Use Popen for child exit status and pidfds for external observations."""

    def __init__(self, identity, can_terminate, child=None):
        self.identity = identity
        self.pid = identity.pid
        self.closed = False
        self._child = child
        self._can_terminate = can_terminate
        self._fd = _pidfd(self.pid) if os.name == "posix" else None
        if self._fd is not None and self._child is None and self.identity.creation_time:
            obs = observe_posix_process(self.pid, self.identity.creation_time)
            if obs.state == ProcessState.IDENTITY_MISMATCH:
                with suppress(OSError):
                    os.close(self._fd)
                self._fd = None

    @classmethod
    def open(cls, identity: ProcessIdentity, *, can_terminate=False):
        if os.name != "posix":
            raise UnsupportedPlatformError("POSIX ownership unavailable")
        if not identity.valid or identity.pid > 0x7fffffff:
            raise ValueError("invalid process identity")
        proc = cls(identity, can_terminate)
        try:
            obs = proc.observe()
            if obs.state == ProcessState.IDENTITY_MISMATCH:
                raise IdentityMismatchError(obs.reason)
            if obs.verified_exited:
                raise ProcessLookupError(obs.reason)
            if obs.state != ProcessState.RUNNING:
                raise PermissionError(obs.reason)
            return proc
        except BaseException:
            proc.close()
            raise

    def _ready(self, seconds):
        poller = select.poll()
        poller.register(self._fd, select.POLLIN)
        events = poller.poll(None if seconds is None else min(2147483647, math.ceil(seconds * 1000)))
        if events and events[0][1] & (select.POLLNVAL | select.POLLERR):
            raise OSError("pidfd poll failed")
        return bool(events)

    def observe(self):
        if self.closed:
            raise RuntimeError("owned process handle is closed")
        if self._child is not None and self._child.poll() is not None:
            return ProcessObservation(self.identity, ProcessState.EXITED, "child exited",
                                      self.identity.creation_time, self._child.returncode)
        if self._fd is not None and self._ready(0):
            return ProcessObservation(self.identity, ProcessState.EXITED, "pidfd signaled",
                                      self.identity.creation_time)
        return observe_posix_process(self.pid, self.identity.creation_time or None)

    def poll(self):
        if self.closed:
            raise RuntimeError("owned process handle is closed")
        if self._child is not None:
            return self._child.poll()
        obs = self.observe()
        # External processes have no waitpid status. Use a non-success sentinel.
        return -1 if obs.verified_exited or obs.state == ProcessState.IDENTITY_MISMATCH else None

    def wait(self, timeout=None, *, timeout_s=None):
        if timeout_s is not None:
            timeout = timeout_s
        if timeout is not None and (not math.isfinite(timeout) or timeout < 0):
            raise ValueError("timeout must be finite and non-negative")
        end = None if timeout is None else time.monotonic() + timeout
        while (code := self.poll()) is None:
            remaining = None if end is None else end - time.monotonic()
            if remaining is not None and remaining <= 0:
                raise TimeoutError("owned process wait timed out")
            if self._fd is not None:
                self._ready(remaining)
            else:
                time.sleep(0.02 if remaining is None else min(remaining, 0.02))
        return code

    def terminate(self, exit_code=1, grace_s=1.0):
        if os.name != "posix":
            raise UnsupportedPlatformError("POSIX signaling unavailable")
        if not self._can_terminate:
            raise PermissionError("observation only")
        for sig in (signal.SIGTERM, _KILL):
            obs = self.observe()
            if obs.verified_exited:
                return
            if obs.state != ProcessState.RUNNING:
                raise IdentityMismatchError(obs.reason)
            try:
                if self._fd is not None and hasattr(signal, "pidfd_send_signal"):
                    signal.pidfd_send_signal(self._fd, sig)
                elif self._child is not None:
                    self._child.send_signal(sig)
                else:
                    os.kill(self.pid, sig)
            except ProcessLookupError:
                return
            if sig == signal.SIGTERM:
                with suppress(TimeoutError):
                    self.wait(timeout=grace_s)
                    return

    def close(self):
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None
        self.closed = True

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def is_cgroup_v2_writable() -> bool:
    root = Path("/sys/fs/cgroup")
    try:
        for line in (_PROC / "self/cgroup").read_text().splitlines():
            if line.startswith("0::/"):
                group = (root / line[4:]).resolve()
                return (group.is_relative_to(root) and (group / "cgroup.controllers").is_file()
                        and os.access(group, os.W_OK | os.X_OK)
                        and os.access(group / "cgroup.procs", os.W_OK))
    except OSError:
        pass
    return False


def posix_containment_capabilities() -> dict:
    fd = _pidfd(os.getpid())
    if fd is not None:
        os.close(fd)
    return {
        "platform": sys.platform, "backend": "posix_pgid", "containment_mode": "posix_pgid",
        "pidfd_supported": fd is not None, "proc_supported": _has_proc(),
        "cgroup_v2_writable": is_cgroup_v2_writable(), "supported": os.name == "posix" and _has_proc(),
        "atomic_spawn": False, "kill_on_close": False, "job_object_supported": False,
    }


def _signal_group(pgid, sig):
    if pgid <= 1 or pgid == os.getpgrp():
        raise ValueError("unsafe process group")
    os.killpg(pgid, sig)


def _count(pgid):
    if _has_proc():
        count = 0
        for entry in _PROC.iterdir():
            if not entry.name.isdecimal():
                continue
            try:
                state, _, group = _stat(int(entry.name))
            except (FileNotFoundError, ProcessLookupError):
                continue
            if group == pgid and state not in "ZXx":
                count += 1
        return count
    try:
        _signal_group(pgid, 0)
    except ProcessLookupError:
        return 0
    return 1  # nonempty lower bound


def inspect_posix_job(name, *, guardian_exited=False, pgid=None) -> JobObservation:
    if not guardian_exited or type(pgid) is not int or pgid <= 1:
        return JobObservation(name, None, False, "missing guardian exit or process group evidence")
    try:
        count = _count(pgid)
        return JobObservation(name, count, count == 0)
    except (OSError, ValueError) as exc:
        return JobObservation(name, None, False, str(exc))


class PosixContainmentJob:
    containment_mode = "posix_pgid"

    def __init__(self, job_name=None):
        self.job_name = job_name
        self.closed = False
        self.close_errors: tuple[str, ...] = ()
        self._groups = {}
        self._leaders = {}

    def spawn(self, argv, *, cwd=None, env=None, stdout_path=None, stderr_path=None, stdin_path=None,
              stdin_handle=None, stdout_handle=None, stderr_handle=None):
        if self.closed or os.name != "posix":
            raise RuntimeError("POSIX job unavailable or closed")
        with ExitStack() as stack:
            def stream(handle, path, mode):
                if handle is not None:
                    return handle
                if path is None:
                    return subprocess.DEVNULL
                return stack.enter_context(Path(path).open(mode))

            stdout = stream(stdout_handle, stdout_path, "wb")
            shared = stderr_path is not None and stderr_path == stdout_path and stdout_handle is None
            child = subprocess.Popen(
                argv, cwd=cwd, env=env, start_new_session=True, close_fds=True,
                stdin=stream(stdin_handle, stdin_path, "rb"), stdout=stdout,
                stderr=stdout if shared and stderr_handle is None else stream(stderr_handle, stderr_path, "wb"),
            )
            self._groups[child.pid] = child
        identity = observe_posix_process(child.pid).identity
        self._leaders[child.pid] = identity.creation_time
        return PosixOwnedProcess(identity, True, child)

    def active_count(self):
        total = 0
        for pgid, child in list(self._groups.items()):
            if child.poll() is not None and self._leaders.get(pgid):
                leader = observe_posix_process(pgid, self._leaders[pgid])
                if leader.state == ProcessState.IDENTITY_MISMATCH:
                    raise IdentityMismatchError("process group leader PID reused")
            count = _count(pgid)
            if not count and child.poll() is not None:
                del self._groups[pgid]
                self._leaders.pop(pgid, None)
            total += max(count, int(child.returncode is None))
        return total

    def terminate(self, exit_code=1, grace_s=1.0):
        for sig in (signal.SIGTERM, _KILL):
            if not self.active_count():
                return
            for pgid in list(self._groups):
                with suppress(ProcessLookupError):
                    _signal_group(pgid, sig)
            if sig == signal.SIGTERM:
                end = time.monotonic() + grace_s
                while time.monotonic() < end and self.active_count():
                    time.sleep(0.02)

    def close(self):
        if self.closed:
            return
        errors = []
        expected = (subprocess.TimeoutExpired, IdentityMismatchError, OSError)
        try:
            try:
                self.terminate()
            except expected as exc:
                errors.append(f"terminate: {type(exc).__name__}")
            for child in list(self._groups.values()):
                try:
                    child.wait(timeout=2)
                except expected as exc:
                    errors.append(f"wait: {type(exc).__name__}")
            if not errors:
                try:
                    if self.active_count():
                        errors.append("POSIX job is not confirmed empty")
                except expected as exc:
                    errors.append(f"observe: {type(exc).__name__}")
        finally:
            self.closed = True
            self.close_errors = tuple(errors)
            if errors:
                logging.getLogger(__name__).warning("POSIX job close: %s", "; ".join(errors))

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
