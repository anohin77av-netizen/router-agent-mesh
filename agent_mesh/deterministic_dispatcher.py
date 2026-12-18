from __future__ import annotations

import ctypes
import json
import math
import os
import pathlib
import shutil
import signal
import stat
import subprocess
import tempfile
import threading
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from functools import lru_cache
from typing import Any, Callable, Dict, List, Optional, Sequence

from .demux_hook_transport import DemuxResult, unwrap_demux_output, wrap_demux_command
from .process_control import BOOL, DWORD, FILETIME, HANDLE
from .worktree_isolation import GitWorktreeManager


class FailureCategory(str, Enum):
    NONE = "none"
    STALL = "stall"
    NON_ZERO = "non_zero"
    VERIFY_FAILED = "verify_failed"
    INFRA = "infra"
    CANCELED = "canceled"


_SYNCHRONIZE = 0x00100000
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_ERROR_INVALID_PARAMETER = 87
_WAIT_OBJECT_0 = 0


@lru_cache(maxsize=1)
def _get_kernel32() -> Any:
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.argtypes = [DWORD, BOOL, DWORD]
    kernel.OpenProcess.restype = HANDLE
    kernel.GetProcessTimes.argtypes = [HANDLE, *([ctypes.POINTER(FILETIME)] * 4)]
    kernel.GetProcessTimes.restype = BOOL
    kernel.WaitForSingleObject.argtypes = [HANDLE, DWORD]
    kernel.WaitForSingleObject.restype = DWORD
    kernel.CloseHandle.argtypes = [HANDLE]
    kernel.CloseHandle.restype = BOOL
    return kernel


def _valid_pid(pid: int) -> bool:
    return (
        isinstance(pid, int)
        and not isinstance(pid, bool)
        and pid >= 1
        and (os.name != "nt" or pid <= 0xFFFFFFFF)
    )


def _creation_time_from_handle(kernel: Any, handle: int) -> float:
    created, exited, kernel_time, user_time = (FILETIME() for _ in range(4))
    if not kernel.GetProcessTimes(
        handle, ctypes.byref(created), ctypes.byref(exited),
        ctypes.byref(kernel_time), ctypes.byref(user_time),
    ):
        return 0.0
    return float((created.dwHighDateTime << 32) | created.dwLowDateTime)


def _proc_stat_fields(pid: int) -> list[bytes]:
    content = pathlib.Path(f"/proc/{pid}/stat").read_bytes()
    return content[content.rindex(b")") + 2 :].split()


def get_process_create_time(pid: int) -> float:
    """Return OS process creation timestamp (100ns ticks on Windows, clock ticks on Linux) or 0.0."""
    if not _valid_pid(pid):
        return 0.0
    try:
        if os.name == "nt":
            kernel = _get_kernel32()
            handle = kernel.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            if not handle:
                return 0.0
            try:
                return _creation_time_from_handle(kernel, handle)
            finally:
                kernel.CloseHandle(handle)
        return float(_proc_stat_fields(pid)[19])
    except Exception:
        return 0.0


def _process_has_exited(pid: int) -> bool:
    """Return True only when the OS reports that the process exited or is absent."""
    if not _valid_pid(pid):
        return False
    try:
        if os.name == "nt":
            kernel = _get_kernel32()
            handle = kernel.OpenProcess(_SYNCHRONIZE, False, pid)
            if not handle:
                return ctypes.get_last_error() == _ERROR_INVALID_PARAMETER
            try:
                return kernel.WaitForSingleObject(handle, 0) == _WAIT_OBJECT_0
            finally:
                kernel.CloseHandle(handle)
        return _proc_stat_fields(pid)[0] in {b"Z", b"X"}
    except FileNotFoundError:
        return os.name != "nt"
    except Exception:
        return False


def is_same_live_process(pid: int, expected_create_time: float, tolerance: float = 2.0) -> bool:
    """Verify that `pid` is alive AND its creation time matches `expected_create_time` (prevents PID reuse kill)."""
    if not _valid_pid(pid) or not expected_create_time > 0.0:
        return False
    actual = get_process_create_time(pid)
    if actual <= 0.0:
        return False
    if _process_has_exited(pid):
        return False
    return abs(actual - expected_create_time) <= tolerance


def kill_verified_process_tree(pid: int, expected_create_time: float) -> bool:
    """Kill process tree only if PID creation timestamp matches expected_create_time."""
    if not _valid_pid(pid) or not expected_create_time > 0.0:
        return False
    try:
        if os.name == "nt":
            kernel = _get_kernel32()
            handle = kernel.OpenProcess(_SYNCHRONIZE | _PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            if not handle:
                return ctypes.get_last_error() == _ERROR_INVALID_PARAMETER
            try:
                actual = _creation_time_from_handle(kernel, handle)
                if actual <= 0.0 or abs(actual - expected_create_time) > 2.0:
                    return False
                if kernel.WaitForSingleObject(handle, 0) == _WAIT_OBJECT_0:
                    return True
                completed = subprocess.run(
                    ["taskkill", "/T", "/F", "/PID", str(pid)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                    check=False,
                )
                return (
                    completed.returncode == 0
                    or kernel.WaitForSingleObject(handle, 2000) == _WAIT_OBJECT_0
                )
            finally:
                kernel.CloseHandle(handle)

        actual = get_process_create_time(pid)
        if actual <= 0.0:
            # A missing /proc record alone does not prove the PID is absent on all POSIX hosts.
            os.getpgid(pid)
            return False
        if abs(actual - expected_create_time) > 2.0:
            return False
        pgid = os.getpgid(pid)
        sig = getattr(signal, "SIGKILL", signal.SIGTERM)
        if pgid == pid and pgid != os.getpgrp():
            os.killpg(pgid, sig)
        else:
            os.kill(pid, sig)
        return True
    except ProcessLookupError:
        return os.name != "nt"
    except Exception:
        return False


def snapshot_process_tree(pid: int) -> list[tuple[int, float]]:
    """Return live ``(pid, create_time)`` pairs for ``pid`` and its descendants."""
    if pid <= 0:
        return []
    found: list[tuple[int, float]] = []
    root_ctime = get_process_create_time(pid)
    if root_ctime > 0.0:
        found.append((int(pid), float(root_ctime)))
    for child_pid in _descendant_pids(pid):
        child_ctime = get_process_create_time(child_pid)
        if child_ctime > 0.0:
            found.append((int(child_pid), float(child_ctime)))
    return found


def _descendant_pids(pid: int) -> list[int]:
    if os.name != "nt" or pid <= 0:
        return []

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", ctypes.c_ulong),
            ("cntUsage", ctypes.c_ulong),
            ("th32ProcessID", ctypes.c_ulong),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", ctypes.c_ulong),
            ("cntThreads", ctypes.c_ulong),
            ("th32ParentProcessID", ctypes.c_ulong),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", ctypes.c_ulong),
            ("szExeFile", ctypes.c_wchar * 260),
        ]

    kernel = _get_kernel32()
    kernel.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
    kernel.CreateToolhelp32Snapshot.argtypes = [ctypes.c_ulong, ctypes.c_ulong]
    kernel.Process32FirstW.argtypes = [ctypes.c_void_p, ctypes.POINTER(PROCESSENTRY32W)]
    kernel.Process32FirstW.restype = ctypes.c_int
    kernel.Process32NextW.argtypes = [ctypes.c_void_p, ctypes.POINTER(PROCESSENTRY32W)]
    kernel.Process32NextW.restype = ctypes.c_int
    snapshot = kernel.CreateToolhelp32Snapshot(0x00000002, 0)
    invalid = ctypes.c_void_p(-1).value
    if not snapshot or snapshot == invalid:
        return []
    edges: dict[int, list[int]] = {}
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        ok = kernel.Process32FirstW(snapshot, ctypes.byref(entry))
        while ok:
            edges.setdefault(int(entry.th32ParentProcessID), []).append(int(entry.th32ProcessID))
            ok = kernel.Process32NextW(snapshot, ctypes.byref(entry))
    finally:
        kernel.CloseHandle(snapshot)
    descendants: list[int] = []
    stack = list(edges.get(int(pid), []))
    seen: set[int] = set()
    while stack:
        child = stack.pop()
        if child in seen or child == pid:
            continue
        seen.add(child)
        descendants.append(child)
        stack.extend(edges.get(child, []))
    return descendants


def _worktree_latest_mtime(worktree: pathlib.Path, stop: threading.Event) -> float:
    """Scan worktree files without following symlinks."""
    latest = 0.0
    pending = [worktree]
    excluded = {".git", ".mk4_run", "__pycache__", ".pytest_cache"}
    while pending and not stop.is_set():
        try:
            with os.scandir(pending.pop()) as entries:
                for entry in entries:
                    if stop.is_set():
                        return latest
                    try:
                        info = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if stat.S_ISDIR(info.st_mode):
                        if entry.name not in excluded and not (
                            getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
                        ):
                            pending.append(entry.path)
                    elif stat.S_ISREG(info.st_mode):
                        latest = max(latest, info.st_mtime)
        except OSError:
            continue
    return latest


def _log_size(path: pathlib.Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return 0


class ExecutionBackend(ABC):
    """Pluggable command execution backend (MK4 Qwen Serve Bridge or Direct Subprocess)."""

    @abstractmethod
    def run_monitored(
        self,
        argv: Sequence[str],
        *,
        cwd: pathlib.Path,
        run_dir: pathlib.Path,
        timeout_s: float,
        stall_timeout_s: float,
        poll_interval_s: float = 0.2,
        cancel_event: Optional[threading.Event] = None,
        env: Optional[Dict[str, str]] = None,
        on_heartbeat: Optional[Callable[[int, int], None]] = None,
    ) -> tuple[DemuxResult, FailureCategory]:
        raise NotImplementedError


class _ProgressMonitor:
    """Monitors log growth and worktree file mtimes; kills on stall or cancel."""

    def __init__(
        self,
        worktree: pathlib.Path,
        run_dir: pathlib.Path,
        stall_timeout_s: float,
        poll_interval_s: float,
        cancel_event: Optional[threading.Event],
        on_heartbeat: Optional[Callable[[int, int], None]] = None,
    ) -> None:
        self.worktree = worktree
        self.run_dir = run_dir
        self.stall_timeout_s = stall_timeout_s
        self.poll_interval_s = poll_interval_s
        self.cancel_event = cancel_event
        self.on_heartbeat = on_heartbeat
        self.stalled = False
        self.canceled = False
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2.0)

    def _read_meta(self) -> Optional[Dict[str, Any]]:
        meta_path = self.run_dir / "meta.json"
        if not meta_path.exists():
            return None
        try:
            return json.loads(meta_path.read_text(encoding="utf-8"))
        except Exception:
            return None

    def _kill_active(self) -> None:
        meta = self._read_meta()
        if meta and "pid" in meta:
            kill_verified_process_tree(int(meta["pid"]), float(meta.get("create_time", 0.0)))

    def _loop(self) -> None:
        last_activity = time.monotonic()
        last_out_size = -1
        last_err_size = -1
        last_wt_mtime = time.time()
        last_walk = last_activity
        walk_interval = min(2.0, max(self.poll_interval_s, self.stall_timeout_s / 3.0))

        while not self._stop.wait(self.poll_interval_s):
            if self.cancel_event is not None and self.cancel_event.is_set():
                self.canceled = True
                self._kill_active()
                return

            out_sz = _log_size(self.run_dir / "stdout.log")
            err_sz = _log_size(self.run_dir / "stderr.log")
            log_changed = out_sz != last_out_size or err_sz != last_err_size
            worktree_changed = False
            now = time.monotonic()
            if self.stall_timeout_s > 0 and not log_changed and (
                now - last_walk >= walk_interval or now - last_activity >= self.stall_timeout_s
            ):
                wt_mtime = _worktree_latest_mtime(self.worktree, self._stop)
                if self._stop.is_set():
                    return
                last_walk = time.monotonic()
                worktree_changed = wt_mtime > last_wt_mtime
                last_wt_mtime = max(last_wt_mtime, wt_mtime)

            if log_changed or worktree_changed:
                last_out_size = out_sz
                last_err_size = err_sz
                last_activity = time.monotonic()
                if self.on_heartbeat:
                    try:
                        self.on_heartbeat(out_sz, err_sz)
                    except Exception:
                        pass

            if self.stall_timeout_s > 0 and (now - last_activity) >= self.stall_timeout_s:
                self.stalled = True
                self._kill_active()
                return


class MK4QwenBridgeExecutor(ExecutionBackend):
    """Executes commands through QwenServeSupervisor (strict MK4 shell bridge) with progress monitoring."""

    def __init__(self, supervisor: Any) -> None:
        self.supervisor = supervisor

    def run_monitored(
        self,
        argv: Sequence[str],
        *,
        cwd: pathlib.Path,
        run_dir: pathlib.Path,
        timeout_s: float,
        stall_timeout_s: float,
        poll_interval_s: float = 0.2,
        cancel_event: Optional[threading.Event] = None,
        env: Optional[Dict[str, str]] = None,
        on_heartbeat: Optional[Callable[[int, int], None]] = None,
    ) -> tuple[DemuxResult, FailureCategory]:
        run_dir.mkdir(parents=True, exist_ok=True)
        monitor = _ProgressMonitor(
            worktree=cwd,
            run_dir=run_dir,
            stall_timeout_s=stall_timeout_s,
            poll_interval_s=poll_interval_s,
            cancel_event=cancel_event,
            on_heartbeat=on_heartbeat,
        )
        monitor.start()
        try:
            res = self.supervisor.execute(
                list(argv),
                cwd=cwd,
                timeout_s=timeout_s,
                run_dir=run_dir,
                env=env,
            )
        except Exception as exc:
            monitor.stop()
            dummy = DemuxResult(
                nonce="infra_err",
                exit_code=127,
                stdout="",
                stderr=f"MK4 bridge infrastructure error: {exc}",
                stdout_bytes=b"",
                stderr_bytes=str(exc).encode("utf-8"),
                duration_ms=0,
            )
            return dummy, FailureCategory.INFRA
        finally:
            monitor.stop()

        if monitor.canceled or (cancel_event and cancel_event.is_set()):
            return res, FailureCategory.CANCELED
        if monitor.stalled or res.timed_out:
            return res, FailureCategory.STALL
        if res.exit_code != 0:
            return res, FailureCategory.NON_ZERO
        return res, FailureCategory.NONE


class DirectSubprocessExecutor(ExecutionBackend):
    """Direct local subprocess executor (no 8000-char limit, no qwen serve daemon needed)."""

    def run_monitored(
        self,
        argv: Sequence[str],
        *,
        cwd: pathlib.Path,
        run_dir: pathlib.Path,
        timeout_s: float,
        stall_timeout_s: float,
        poll_interval_s: float = 0.2,
        cancel_event: Optional[threading.Event] = None,
        env: Optional[Dict[str, str]] = None,
        on_heartbeat: Optional[Callable[[int, int], None]] = None,
    ) -> tuple[DemuxResult, FailureCategory]:
        run_dir.mkdir(parents=True, exist_ok=True)
        cmd_str, nonce = wrap_demux_command(
            list(argv),
            cwd=cwd,
            timeout_s=timeout_s,
            run_dir=run_dir,
            env=env,
        )
        monitor = _ProgressMonitor(
            worktree=cwd,
            run_dir=run_dir,
            stall_timeout_s=stall_timeout_s,
            poll_interval_s=poll_interval_s,
            cancel_event=cancel_event,
            on_heartbeat=on_heartbeat,
        )
        monitor.start()
        try:
            completed = subprocess.run(
                cmd_str,
                shell=True,
                cwd=str(cwd),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_s + 10.0,
            )
            res = unwrap_demux_output(completed.stdout, nonce)
        except Exception as exc:
            monitor.stop()
            dummy = DemuxResult(
                nonce=nonce,
                exit_code=127,
                stdout="",
                stderr=f"Direct executor error: {exc}",
                stdout_bytes=b"",
                stderr_bytes=str(exc).encode("utf-8"),
                duration_ms=0,
            )
            return dummy, FailureCategory.INFRA
        finally:
            monitor.stop()

        if monitor.canceled or (cancel_event and cancel_event.is_set()):
            return res, FailureCategory.CANCELED
        if monitor.stalled or res.timed_out:
            return res, FailureCategory.STALL
        if res.exit_code != 0:
            return res, FailureCategory.NON_ZERO
        return res, FailureCategory.NONE


@dataclass
class AgentCircuitState:
    consecutive_failures: int = 0
    opened_until_monotonic: float = 0.0

    def observe(self, success: bool, stamp: float, threshold: int, cooldown: float) -> None:
        if success:
            self.consecutive_failures = 0
            self.opened_until_monotonic = 0.0
        else:
            self.consecutive_failures += 1
            if self.consecutive_failures >= threshold:
                self.opened_until_monotonic = stamp + cooldown

    def is_open(self) -> bool:
        return time.monotonic() < self.opened_until_monotonic


@dataclass
class AttemptRecord:
    attempt: int
    agent: str
    worktree_path: str
    branch: str
    failure_category: str
    exit_code: int
    duration_ms: int
    stdout_tail: str
    stderr_tail: str
    verify_exit_code: Optional[int] = None


@dataclass
class DispatchOutcome:
    succeeded: bool
    selected_agent: str
    final_category: FailureCategory
    worktree_path: str
    branch: str
    git_diff: str
    git_status: str
    attempts: List[AttemptRecord] = field(default_factory=list)


class DeterministicDispatcher:
    """Deterministic multi-agent dispatcher with stall detection, circuit breaker, and worktree failover."""

    def __init__(
        self,
        repo_root: pathlib.Path,
        executor: ExecutionBackend,
        agent_profiles: Dict[str, Dict[str, Any]],
        *,
        fallback_chain: Optional[Sequence[str]] = None,
        max_task_attempts: int = 3,
        failure_threshold: int = 3,
        cooldown_s: float = 300.0,
        default_stall_timeout_s: float = 120.0,
        poll_interval_s: float = 0.2,
    ) -> None:
        self.repo_root = repo_root.resolve()
        self.executor = executor
        self.agent_profiles = agent_profiles
        self.fallback_chain = list(fallback_chain or list(agent_profiles.keys()))
        self.max_task_attempts = max(1, int(max_task_attempts))
        self.failure_threshold = max(1, int(failure_threshold))
        self.cooldown_s = float(cooldown_s)
        self.default_stall_timeout_s = float(default_stall_timeout_s)
        self.poll_interval_s = float(poll_interval_s)
        self._circuits: Dict[str, AgentCircuitState] = {}
        self._lock = threading.Lock()
        self.worktree_mgr = GitWorktreeManager(self.repo_root)

    def _record_agent_result(self, agent: str, success: bool) -> None:
        with self._lock:
            st = self._circuits.setdefault(agent, AgentCircuitState())
            st.observe(success, time.monotonic(), self.failure_threshold, self.cooldown_s)

    def is_agent_available(self, agent: str) -> bool:
        with self._lock:
            st = self._circuits.get(agent)
            if st is None:
                return True
            return not st.is_open()

    def build_candidate_order(self, preferred_agent: str) -> List[str]:
        raw_order = [preferred_agent] + [a for a in self.fallback_chain if a != preferred_agent]
        available = [a for a in raw_order if a in self.agent_profiles and self.is_agent_available(a)]
        return available[: self.max_task_attempts]

    def _format_agent_argv(
        self, agent: str, prompt_file: pathlib.Path, worktree: pathlib.Path, task_id: str
    ) -> tuple[List[str], Dict[str, str]]:
        profile = self.agent_profiles[agent]
        template = profile.get("argv", [agent, str(prompt_file)])
        mapping = {
            "prompt_file": str(prompt_file),
            "worktree": str(worktree),
            "task_id": task_id,
        }
        argv = [str(part).format(**mapping) for part in template]
        env = dict(profile.get("env") or {})
        env["ROUTER_V6_DELEGATION_DEPTH"] = "1"
        return argv, env

    def dispatch_worktree_task(
        self,
        *,
        task_id: str,
        preferred_agent: str,
        prompt: str,
        base_ref: str = "HEAD",
        verify_argv: Optional[Sequence[str]] = None,
        timeout_s: float = 300.0,
        stall_timeout_s: Optional[float] = None,
        cancel_event: Optional[threading.Event] = None,
        cleanup_on_success: bool = False,
    ) -> DispatchOutcome:
        if not math.isfinite(timeout_s):
            raise ValueError("timeout_s must be finite")
        deadline = time.monotonic() + timeout_s
        candidates = self.build_candidate_order(preferred_agent)
        if not candidates:
            raise RuntimeError("No available agents (all candidates are in OPEN circuit-breaker state or unknown)")

        eff_stall = stall_timeout_s if stall_timeout_s is not None else self.default_stall_timeout_s
        attempts: List[AttemptRecord] = []
        last_wt_path = ""
        last_branch = ""

        def failed(agent: str, category: FailureCategory) -> DispatchOutcome:
            return DispatchOutcome(
                succeeded=False,
                selected_agent=agent,
                final_category=category,
                worktree_path=last_wt_path,
                branch=last_branch,
                git_diff="",
                git_status="",
                attempts=attempts,
            )

        for idx, agent in enumerate(candidates, start=1):
            if cancel_event and cancel_event.is_set():
                return failed(agent, FailureCategory.CANCELED)
            if deadline - time.monotonic() <= 0:
                self._record_agent_result(agent, False)
                return failed(agent, FailureCategory.STALL)

            attempt_task_id = task_id if idx == 1 else f"{task_id}_try{idx}"
            run_root = None
            try:
                wt_info = self.worktree_mgr.create_worktree(
                    agent_id=agent,
                    task_id=attempt_task_id,
                    base_ref=base_ref,
                )
                wt_path = pathlib.Path(wt_info.worktree_path)
                last_wt_path = str(wt_path)
                last_branch = wt_info.branch

                if cancel_event and cancel_event.is_set():
                    return failed(agent, FailureCategory.CANCELED)
                if deadline - time.monotonic() <= 0:
                    self._record_agent_result(agent, False)
                    return failed(agent, FailureCategory.STALL)

                run_root = pathlib.Path(tempfile.mkdtemp(prefix="router-mk4-"))
                prompt_file = run_root / "prompt.md"
                prompt_file.write_text(prompt, encoding="utf-8")
                argv, extra_env = self._format_agent_argv(agent, prompt_file, wt_path, attempt_task_id)
                remaining = deadline - time.monotonic()
                if cancel_event and cancel_event.is_set():
                    return failed(agent, FailureCategory.CANCELED)
                if remaining <= 0:
                    self._record_agent_result(agent, False)
                    return failed(agent, FailureCategory.STALL)

                res, category = self.executor.run_monitored(
                    argv,
                    cwd=wt_path,
                    run_dir=run_root / f"agent_attempt_{idx}",
                    timeout_s=remaining,
                    stall_timeout_s=eff_stall,
                    poll_interval_s=self.poll_interval_s,
                    cancel_event=cancel_event,
                    env=extra_env,
                )

                verify_code: Optional[int] = None
                remaining = deadline - time.monotonic()
                if cancel_event and cancel_event.is_set():
                    category = FailureCategory.CANCELED
                elif category != FailureCategory.CANCELED and remaining <= 0:
                    category = FailureCategory.STALL
                elif category == FailureCategory.NONE and verify_argv:
                    v_res, v_cat = self.executor.run_monitored(
                        verify_argv,
                        cwd=wt_path,
                        run_dir=run_root / f"verify_attempt_{idx}",
                        timeout_s=remaining,
                        stall_timeout_s=eff_stall,
                        poll_interval_s=self.poll_interval_s,
                        cancel_event=cancel_event,
                    )
                    verify_code = v_res.exit_code
                    if v_cat == FailureCategory.CANCELED or (cancel_event and cancel_event.is_set()):
                        category = FailureCategory.CANCELED
                    elif deadline - time.monotonic() <= 0:
                        category = FailureCategory.STALL
                    elif v_cat != FailureCategory.NONE or v_res.exit_code != 0:
                        category = FailureCategory.VERIFY_FAILED
            except Exception:
                if not (cancel_event and cancel_event.is_set()):
                    self._record_agent_result(agent, False)
                raise
            finally:
                if run_root is not None:
                    shutil.rmtree(run_root, ignore_errors=True)

            attempts.append(
                AttemptRecord(
                    attempt=idx,
                    agent=agent,
                    worktree_path=str(wt_path),
                    branch=wt_info.branch,
                    failure_category=category.value,
                    exit_code=res.exit_code,
                    duration_ms=res.duration_ms,
                    stdout_tail=res.stdout[-1000:],
                    stderr_tail=res.stderr[-1000:],
                    verify_exit_code=verify_code,
                )
            )

            if category == FailureCategory.NONE:
                try:
                    diff_text, status_text = self.worktree_mgr.capture_patch_and_status(wt_path)
                    if cleanup_on_success:
                        self.worktree_mgr.cleanup_worktree(wt_path)
                except Exception:
                    if not (cancel_event and cancel_event.is_set()):
                        self._record_agent_result(agent, False)
                    raise
                self._record_agent_result(agent, True)
                return DispatchOutcome(
                    succeeded=True,
                    selected_agent=agent,
                    final_category=FailureCategory.NONE,
                    worktree_path=str(wt_path),
                    branch=wt_info.branch,
                    git_diff=diff_text,
                    git_status=status_text,
                    attempts=attempts,
                )

            if category == FailureCategory.CANCELED:
                return failed(agent, category)

            # Preserve failed worktrees for forensics.
            self._record_agent_result(agent, False)
            if deadline - time.monotonic() <= 0:
                return failed(agent, FailureCategory.STALL)

        return failed(attempts[-1].agent, FailureCategory(attempts[-1].failure_category))
