"""Long-lived ``qwen serve`` supervisor and per-cwd session pool.

The process is a local HTTP shell bridge only. Commands cross the bridge as
argv lists wrapped by :func:`agent_mesh.qwen_shell_transport.wrap_demux_command`
(``shell=False`` inside the demux). This module never selects a CLI and never
prints the daemon token (MK7).
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from http.client import HTTPConnection, HTTPException
from typing import Any

from agent_mesh.bus_clocks import SHELL_RPC_CEILING_S, ExecutionClocks, execution_clocks
from agent_mesh.deterministic_dispatcher import (
    get_process_create_time,
    is_same_live_process,
    kill_verified_process_tree,
    snapshot_process_tree,
)
from agent_mesh.qwen_shell_transport import (
    MAX_COMMAND_LENGTH,
    QwenTransportError,
    QwenTransportIntegrityError,
    QwenTransportResult,
    unwrap_demux_response,
    wrap_demux_command,
)

_DETACH_SCRIPT = Path(__file__).with_name("qwen_detach_spawn.py").read_text(encoding="utf-8")
_DROP_ENV = ("ROUTER_V6_GATEWAY_TOKEN", "ROUTER_V6_DELEGATION_DEPTH")
_STILL_ACTIVE = 259


def _read_exit_file(run_dir: Path) -> int | None:
    path = run_dir / "exit_code.txt"
    for _ in range(20):
        try:
            text = path.read_text(encoding="ascii").strip()
        except OSError:
            time.sleep(0.05)
            continue
        if text.lstrip("-").isdigit():
            return int(text)
        return None
    return None


def _read_bytes(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except OSError:
        return b""


def _exit_code_if_dead(pid: int) -> int | None:
    if os.name != "nt" or pid <= 0:
        return None
    kernel = ctypes.windll.kernel32
    handle = kernel.OpenProcess(0x1000, False, int(pid))
    if not handle:
        return None
    try:
        code = ctypes.c_ulong()
        if not kernel.GetExitCodeProcess(handle, ctypes.byref(code)):
            return None
        if int(code.value) == _STILL_ACTIVE:
            return None
        return int(code.value)
    finally:
        kernel.CloseHandle(handle)

_DEFAULT_CONCURRENCY = 8
_DEFAULT_QUEUE_LIMIT = 32
_DEFAULT_QUEUE_WAIT_S = 30.0
_DEFAULT_BACKOFF_BASE_S = 1.0
_DEFAULT_BACKOFF_CAP_S = 30.0
_DEFAULT_RESTART_WINDOW_S = 3600.0
_DEFAULT_MAX_RESTARTS = 5
_DEFAULT_HEALTH_INTERVAL_S = 1.0
_DEFAULT_SOCKET_SLACK_S = 5.0
_DEFAULT_STARTUP_TIMEOUT_S = 30.0
_REDACTED_TOKEN = "token: <redacted>"


class SupervisorState(Enum):
    """Lifecycle of the supervised ``qwen serve`` process."""

    STOPPED = "STOPPED"
    STARTING = "STARTING"
    READY = "READY"
    DEGRADED = "DEGRADED"


class QwenServerUnavailable(QwenTransportError):
    """Connection to ``qwen serve`` failed. The supervisor restarts the process."""


class QwenTransportTimeout(QwenTransportError):
    """The shell HTTP call missed its deadline and the socket was closed.

    Distinct from a demux result whose ``exit_code`` is 124: that code is the
    wrapper's own child timeout and is a successful transport delivery.
    """


@dataclass
class Session:
    """One server session bound to a normalized working directory."""

    cwd: str
    session_id: str
    client_id: str


class SessionPool:
    """cwd → session map. Quarantine drops a session and refuses its id.

    The map is LRU-capped. ``get`` refreshes recency. Overflow drops the
    oldest cwd. ``evict`` removes one cwd explicitly.
    """

    def __init__(self, max_sessions: int = 32) -> None:
        if isinstance(max_sessions, bool) or int(max_sessions) < 1:
            raise ValueError("max_sessions must be >= 1")
        self._max_sessions = int(max_sessions)
        self._lock = threading.Lock()
        self._by_cwd: dict[str, Session] = {}
        self._order: list[str] = []
        self._quarantined_ids: set[str] = set()

    def _touch_locked(self, cwd: str) -> None:
        try:
            self._order.remove(cwd)
        except ValueError:
            pass
        self._order.append(cwd)

    def _drop_order_locked(self, cwd: str) -> None:
        self._order = [item for item in self._order if item != cwd]

    def _evict_overflow_locked(self) -> None:
        while len(self._by_cwd) > self._max_sessions and self._order:
            oldest = self._order.pop(0)
            self._by_cwd.pop(oldest, None)

    def get(self, cwd: str) -> Session | None:
        with self._lock:
            session = self._by_cwd.get(cwd)
            if session is not None:
                self._touch_locked(cwd)
            return session

    def put(self, session: Session) -> None:
        with self._lock:
            if session.session_id in self._quarantined_ids:
                return
            self._by_cwd[session.cwd] = session
            self._touch_locked(session.cwd)
            self._evict_overflow_locked()

    def evict(self, cwd: str) -> Session | None:
        """Remove *cwd* from the pool and return the session, if any."""
        with self._lock:
            self._drop_order_locked(cwd)
            return self._by_cwd.pop(cwd, None)

    def invalidate(self, cwd: str) -> None:
        """Drop the session so the next call creates a fresh one (HTTP 404)."""
        with self._lock:
            self._drop_order_locked(cwd)
            self._by_cwd.pop(cwd, None)

    def quarantine(self, cwd: str) -> None:
        """Drop the session and remember its id so it cannot return to the pool."""
        with self._lock:
            self._drop_order_locked(cwd)
            session = self._by_cwd.pop(cwd, None)
            if session is not None:
                self._quarantined_ids.add(session.session_id)

    def clear(self) -> None:
        with self._lock:
            self._by_cwd.clear()
            self._order.clear()

    def stats(self) -> dict[str, int]:
        """Return safe pool counters for A2A/ACP telemetry."""
        with self._lock:
            return {
                "active_sessions": len(self._by_cwd),
                "quarantined_sessions": len(self._quarantined_ids),
            }


class _ConnectionPool:
    """Small LIFO pool of ``HTTPConnection`` objects (HTTP/1.1 keep-alive)."""

    def __init__(self, host: str, port: int, size: int) -> None:
        self._host = host
        self._port = port
        self._idle: list[HTTPConnection] = []
        self._size = max(1, size)
        self._lock = threading.Lock()
        self._generation = 0
        self._closed = False
        self._conn_generation: dict[int, int] = {}

    def acquire(self, timeout: float) -> HTTPConnection:
        with self._lock:
            generation = self._generation
            if self._idle:
                conn = self._idle.pop()
            else:
                conn = HTTPConnection(self._host, self._port, timeout=timeout)
            self._conn_generation[id(conn)] = generation
        conn.timeout = timeout
        sock = getattr(conn, "sock", None)
        if sock is not None:
            try:
                sock.settimeout(timeout)
            except OSError:
                pass
        return conn

    def release(self, conn: HTTPConnection, generation: int | None = None) -> None:
        """Return *conn* to the idle list, or close it when the pool moved on.

        *generation* is the value observed by :meth:`acquire`. A missing
        argument uses the generation stored for this connection. The socket
        is closed instead of reused when the pool has been closed or the
        generation no longer matches.
        """
        remembered = self._conn_generation.get(id(conn))
        observed = remembered if generation is None else generation
        with self._lock:
            stale = self._closed or observed != self._generation
            if not stale and len(self._idle) < self._size:
                self._idle.append(conn)
                return
            self._conn_generation.pop(id(conn), None)
        try:
            conn.close()
        except OSError:
            pass

    def discard(self, conn: HTTPConnection) -> None:
        with self._lock:
            self._conn_generation.pop(id(conn), None)
        try:
            conn.close()
        except OSError:
            pass

    def close_all(self) -> None:
        with self._lock:
            self._generation += 1
            self._closed = True
            idle = list(self._idle)
            self._idle.clear()
        for conn in idle:
            try:
                conn.close()
            except OSError:
                pass


class _ExternalProcess:
    """Pid observed via ``pid_alive`` when this supervisor did not spawn it."""

    def __init__(self, pid: int, alive_fn: Callable[[int], bool], create_time: float = 0.0) -> None:
        self.pid = pid
        self.create_time = create_time
        self.returncode: int | None = None
        self._alive_fn = alive_fn

    def poll(self) -> int | None:
        if self.returncode is not None:
            return self.returncode
        if self._alive_fn(self.pid) and (
            not self.create_time or get_process_create_time(self.pid) == self.create_time
        ):
            return None
        self.returncode = 1
        return self.returncode

    def wait(self, timeout: float | None = None) -> int | None:
        deadline = time.monotonic() + (2.0 if timeout is None else timeout)
        while self.poll() is None:
            if time.monotonic() >= deadline:
                raise subprocess.TimeoutExpired("external daemon", timeout)
            time.sleep(0.05)
        return self.returncode


def default_state_path() -> Path:
    """Per-user state path: ``<user_state_base>/router_v6/qwen_daemon.json``."""
    from .platform_paths import user_state_base

    return user_state_base() / "router_v6" / "qwen_daemon.json"


class _ReleaseOnceTicket:
    """Idempotent semaphore release guard separating launch ownership from detached collection."""

    def __init__(self, semaphore: threading.Semaphore) -> None:
        self._semaphore = semaphore
        self._lock = threading.Lock()
        self._released = False

    def release_once(self) -> None:
        with self._lock:
            if self._released:
                return
            self._released = True
        self._semaphore.release()


class _CallbackTicket:
    """Idempotent single-shot cleanup ticket (e.g. for _leave_inflight)."""

    def __init__(self, callback: Callable[[], None]) -> None:
        self._callback = callback
        self._lock = threading.Lock()
        self._released = False

    def release_once(self) -> None:
        with self._lock:
            if self._released:
                return
            self._released = True
        self._callback()


def backoff_delay(attempt: int, *, base_s: float = _DEFAULT_BACKOFF_BASE_S, cap_s: float = _DEFAULT_BACKOFF_CAP_S) -> float:
    """Exponential delay for restart *attempt* (0-based), capped at ``cap_s``."""
    if attempt < 0:
        raise ValueError("attempt must be >= 0")
    return min(cap_s, base_s * (2**attempt))


def _default_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if sys.platform == "win32":
        process_query = 0x1000
        handle = ctypes.windll.kernel32.OpenProcess(process_query, False, pid)
        if not handle:
            return False
        ctypes.windll.kernel32.CloseHandle(handle)
        return True
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def _default_taskkill(pid: int) -> None:
    subprocess.run(
        ["taskkill", "/PID", str(int(pid)), "/T", "/F"],
        capture_output=True,
        timeout=10,
        check=False,
        shell=False,
    )


def _default_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _abort_connection(conn: HTTPConnection) -> None:
    """Close the socket so ``qwen serve`` aborts the shell command (F4)."""
    sock = getattr(conn, "sock", None)
    if sock is not None:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            sock.close()
        except OSError:
            pass
    try:
        conn.close()
    except OSError:
        pass


def _coerce_transport_error(exc: BaseException) -> QwenTransportError:
    """Map socket failures onto the supervisor exception hierarchy."""
    if isinstance(exc, QwenTransportError):
        return exc
    if isinstance(exc, urllib.error.HTTPError):
        return QwenTransportError(f"HTTP {exc.code}")
    if isinstance(exc, urllib.error.URLError):
        reason = exc.reason
        if isinstance(reason, (TimeoutError, socket.timeout)):
            return QwenTransportTimeout("deadline exceeded")
        return QwenServerUnavailable("connection failed")
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return QwenTransportTimeout("deadline exceeded")
    if isinstance(exc, (ConnectionRefusedError, ConnectionResetError, BrokenPipeError)):
        return QwenServerUnavailable("connection failed")
    if isinstance(exc, OSError):
        winerror = getattr(exc, "winerror", None)
        errno = getattr(exc, "errno", None)
        if winerror == 10060 or errno in (socket.timeout, 60, 110):
            return QwenTransportTimeout("deadline exceeded")
        if winerror in (10061, 10054) or errno in (111, 104, 54, 61):
            return QwenServerUnavailable("connection failed")
    return QwenTransportError("transport failed")


class QwenServeSupervisor:
    """Own one ``qwen serve`` process and a pool of shell sessions.

    Concurrency (D1): at most 8 shell calls run at once, at most 32 wait.
    A waiter that does not obtain a slot within 30 seconds raises
    ``QwenTransportError("Queue timeout: concurrency limit reached")``.
    """

    def __init__(
        self,
        *,
        state_path: str | Path | None = None,
        workspace: str | Path | None = None,
        popen: Callable[..., Any] | None = None,
        executable: str | None = None,
        health_interval_s: float = _DEFAULT_HEALTH_INTERVAL_S,
        startup_timeout_s: float = _DEFAULT_STARTUP_TIMEOUT_S,
        backoff_base_s: float = _DEFAULT_BACKOFF_BASE_S,
        backoff_cap_s: float = _DEFAULT_BACKOFF_CAP_S,
        restart_window_s: float = _DEFAULT_RESTART_WINDOW_S,
        max_restarts: int = _DEFAULT_MAX_RESTARTS,
        concurrency: int = _DEFAULT_CONCURRENCY,
        queue_limit: int = _DEFAULT_QUEUE_LIMIT,
        queue_wait_s: float = _DEFAULT_QUEUE_WAIT_S,
        max_detached_jobs: int | None = None,
        socket_slack_s: float = _DEFAULT_SOCKET_SLACK_S,
        shell_rpc_safe_s: float = 90.0,
        token_factory: Callable[[], str] | None = None,
        port_factory: Callable[[], int] | None = None,
        taskkill: Callable[[int], None] | None = None,
        pid_alive: Callable[[int], bool] | None = None,
        monotonic: Callable[[], float] | None = None,
        idle_ttl_s: float | None = 600.0,
    ) -> None:
        if max_detached_jobs is not None and (isinstance(max_detached_jobs, bool) or int(max_detached_jobs) < 1):
            raise ValueError("max_detached_jobs must be >= 1")
        self._state_path = Path(state_path) if state_path is not None else default_state_path()
        self._workspace = Path(workspace).resolve() if workspace is not None else None
        self._popen = popen or subprocess.Popen
        self._executable = executable
        self._health_interval_s = health_interval_s
        self._startup_timeout_s = startup_timeout_s
        self._backoff_base_s = backoff_base_s
        self._backoff_cap_s = backoff_cap_s
        self._restart_window_s = restart_window_s
        self._max_restarts = max_restarts
        self._concurrency = concurrency
        self._queue_limit = queue_limit
        self._queue_wait_s = queue_wait_s
        self._socket_slack_s = socket_slack_s
        self._shell_rpc_safe_s = float(shell_rpc_safe_s)
        self.last_run_report: dict[str, Any] = {}
        self._token_factory = token_factory or (lambda: secrets.token_urlsafe(32))
        self._port_factory = port_factory or _default_port
        self._taskkill_fn = taskkill or _default_taskkill
        self._pid_alive = pid_alive or _default_pid_alive
        self._monotonic = monotonic or time.monotonic
        self._idle_ttl_s = None if idle_ttl_s is None or idle_ttl_s < 0 else float(idle_ttl_s)
        self._idle_since: float | None = None
        self._activated = False

        self._state = SupervisorState.STOPPED
        self._proc: Any | None = None
        self._pid: int | None = None
        self._port: int | None = None
        self._token: str | None = None
        self._started_at: str | None = None
        self._pool = _ConnectionPool("127.0.0.1", 9, size=concurrency)
        self._sessions = SessionPool()
        self._lifecycle = threading.Lock()
        self._session_create = threading.Lock()
        self._inflight_cv = threading.Condition()
        self._inflight = 0
        self._shutting_down = False
        self._start_in_progress = False
        self._restarting = False
        self._stop_event = threading.Event()
        self._watchdog: threading.Thread | None = None
        self._slots = threading.Semaphore(concurrency)
        self._detached_limit = int(max_detached_jobs) if max_detached_jobs is not None else max(16, concurrency * 4)
        self._detached_slots = threading.BoundedSemaphore(self._detached_limit)
        self._detached_lock = threading.Lock()
        self._active_detached_jobs: dict[tuple[int, float], dict[str, Any]] = {}
        self._queue_lock = threading.Lock()
        self._waiting = 0
        self._restart_marks: list[float] = []
        self._backoff_delays: list[float] = []

    @property
    def state(self) -> SupervisorState:
        return self._state

    @property
    def pid(self) -> int | None:
        return self._pid

    @property
    def sessions(self) -> SessionPool:
        return self._sessions

    @property
    def backoff_delays(self) -> list[float]:
        return list(self._backoff_delays)

    def start(self) -> int:
        """Start ``qwen serve`` or return the pid of the live READY daemon."""
        self._activated = True
        with self._lifecycle:
            if self._shutting_down:
                raise QwenTransportError("supervisor is not accepting calls")
            if (
                self._state is SupervisorState.READY
                and self._proc is not None
                and self._proc.poll() is None
            ):
                return int(self._proc.pid)
            if self._start_in_progress:
                raise QwenTransportError("supervisor is starting")
            if self._watchdog is None or not self._watchdog.is_alive():
                self._stop_event.clear()
            self._start_in_progress = True
            self._state = SupervisorState.STARTING
            try:
                adopted = self._prepare_adopt_locked()
                if adopted is None:
                    self._spawn_locked()
                proc = self._proc
            except Exception:
                self._start_in_progress = False
                self._state = SupervisorState.STOPPED
                if self._proc is not None and self._proc.poll() is None:
                    self._taskkill_fn(int(self._proc.pid))
                self._proc = None
                self._delete_state()
                raise
        assert proc is not None
        try:
            self._wait_healthy(proc)
        except Exception:
            with self._lifecycle:
                self._start_in_progress = False
                if self._state is SupervisorState.STARTING:
                    self._state = SupervisorState.STOPPED
            if adopted is None and proc.poll() is None:
                try:
                    self._taskkill_fn(int(proc.pid))
                except Exception:
                    pass
            raise
        with self._lifecycle:
            self._start_in_progress = False
            if self._shutting_down or self._stop_event.is_set():
                self._state = SupervisorState.STOPPED
                raise QwenTransportError("supervisor is not accepting calls")
            if proc.poll() is not None:
                self._state = SupervisorState.STOPPED
                raise QwenTransportError("qwen serve exited during startup")
            self._state = SupervisorState.READY
            self._note_idle_since()
            self._ensure_watchdog_locked()
            return int(proc.pid)

    def stop(self, grace_s: float = 5.0) -> None:
        """Stop accepting calls, drain in-flight work, then kill the process tree.

        Idempotent. Deletes the state file. Does not print the token.
        """
        with self._lifecycle:
            if self._proc is None:
                self._prepare_adopt_locked()
        with self._inflight_cv:
            with self._detached_lock:
                has_detached = bool(self._active_detached_jobs)
            idle = (
                self._state is SupervisorState.STOPPED
                and self._proc is None
                and self._inflight == 0
                and not has_detached
                and not self._restarting
            )
            if idle:
                self._delete_state()
                return
            self._shutting_down = True
        deadline = self._monotonic() + max(0.0, grace_s)
        with self._inflight_cv:
            while self._inflight > 0:
                remaining = deadline - self._monotonic()
                if remaining <= 0:
                    break
                self._inflight_cv.wait(remaining)
        self._stop_event.set()
        with self._detached_lock:
            detached_jobs = list(self._active_detached_jobs.keys())
        for job_pid, job_ctime in detached_jobs:
            try:
                kill_verified_process_tree(job_pid, job_ctime)
            except Exception:
                pass
        pid = self._pid
        proc = self._proc
        if isinstance(proc, _ExternalProcess) and not proc.create_time and not self._health_ok():
            # Legacy state has no timestamp to bind the PID to the daemon.
            proc = None
        if pid is not None and proc is not None and proc.poll() is None:
            try:
                self._taskkill_fn(int(pid))
            except Exception:
                pass
        if proc is not None:
            try:
                proc.wait(timeout=max(2.0, grace_s))
            except Exception:
                pass
        if isinstance(proc, _ExternalProcess) and proc.poll() is None:
            time.sleep(0.5)
        if proc is not None and proc.poll() is None:
            with self._inflight_cv:
                self._shutting_down = False
                if self._state is SupervisorState.STOPPED:
                    self._state = SupervisorState.DEGRADED
            raise QwenTransportError("daemon did not stop; state file retained")
        watchdog = self._watchdog
        if (
            watchdog is not None
            and watchdog.is_alive()
            and watchdog is not threading.current_thread()
        ):
            watchdog.join(timeout=5.0)
        with self._lifecycle:
            self._proc = None
            self._pid = None
            self._port = None
            self._token = None
            self._started_at = None
            self._state = SupervisorState.STOPPED
            self._start_in_progress = False
            self._restarting = False
        self._sessions.clear()
        self._pool.close_all()
        self._delete_state()
        with self._inflight_cv:
            self._shutting_down = False
            self._inflight_cv.notify_all()

    def status(self) -> str:
        """Human-readable status. The token is always ``<redacted>`` (MK7)."""
        with self._lifecycle:
            if self._proc is None:
                adopted = self._prepare_adopt_locked()
                if adopted is not None:
                    self._state = SupervisorState.READY if self._health_ok() else SupervisorState.DEGRADED
            elif self._proc.poll() is not None:
                self._state = SupervisorState.STOPPED
            elif isinstance(self._proc, _ExternalProcess):
                self._state = SupervisorState.READY if self._health_ok() else SupervisorState.DEGRADED
            state = self._state.value
            pid = self._pid
            port = self._port
            started = self._started_at
        lines = [
            f"state: {state}",
            f"pid: {pid if pid is not None else 'none'}",
            f"port: {port if port is not None else 'none'}",
            _REDACTED_TOKEN,
            f"started_at: {started or 'none'}",
        ]
        return "\n".join(lines) + "\n"

    def execute(
        self,
        argv: list[str],
        *,
        cwd: str | Path,
        deadline_s: float = 60.0,
        cancel_event: threading.Event | None = None,
        on_started: Callable[[int, float], None] | None = None,
        extra_env: dict[str, str] | None = None,
        drop_env: list[str] | None = None,
        clean_env: bool = False,
    ) -> QwenTransportResult:
        """Run *argv* in *cwd*.

        ``deadline_s`` is the child execution budget. The shell RPC that carries
        the command stays under the Qwen 120s ceiling. Delivery slack is not
        added to either budget. Queue wait happens before this budget starts.
        """
        self._activated = True
        if isinstance(argv, str) or not isinstance(argv, list):
            raise QwenTransportError("argv must be a non-empty list of str")
        if not argv or not all(isinstance(part, str) and part != "" for part in argv):
            raise QwenTransportError("argv must be a non-empty list of str")
        if deadline_s <= 0:
            raise QwenTransportError("deadline_s must be positive")
        clocks = execution_clocks(
            deadline_s,
            delivery_slack_s=self._socket_slack_s,
            shell_rpc_safe_s=self._shell_rpc_safe_s,
        )
        cwd_key = str(Path(cwd).resolve())
        if not clean_env and not clocks.detach and all(
            option is None for option in (drop_env, extra_env, cancel_event, on_started)
        ):
            wrapped_len = len(wrap_demux_command(argv, nonce="0" * 32, timeout_s=clocks.shell_rpc_s))
            if wrapped_len > MAX_COMMAND_LENGTH:
                raise QwenTransportError(
                    f"Demux command length ({wrapped_len}) exceeds maximum allowed "
                    f"({MAX_COMMAND_LENGTH} chars) to avoid Windows cmd.exe overflow"
                )
        self._acquire_slot()
        slot_ticket = _ReleaseOnceTicket(self._slots)
        try:
            self._enter_inflight()
            inflight_ticket = _CallbackTicket(self._leave_inflight)
            try:
                return self._execute_acquired(
                    argv,
                    cwd_key,
                    clocks,
                    cancel_event=cancel_event,
                    on_started=on_started,
                    extra_env=extra_env,
                    drop_env=drop_env, clean_env=clean_env,
                    slot_ticket=slot_ticket,
                    inflight_ticket=inflight_ticket,
                )
            finally:
                inflight_ticket.release_once()
        finally:
            slot_ticket.release_once()

    def _execute_acquired(
        self,
        argv: list[str],
        cwd_key: str,
        clocks: ExecutionClocks,
        *,
        cancel_event: threading.Event | None,
        on_started: Callable[[int, float], None] | None,
        extra_env: dict[str, str] | None,
        drop_env: list[str] | None,
        clean_env: bool = False,
        slot_ticket: _ReleaseOnceTicket | None = None,
        inflight_ticket: _CallbackTicket | None = None,
    ) -> QwenTransportResult:
        detach = clean_env or clocks.detach or any(
            option is not None for option in (drop_env, extra_env, cancel_event, on_started)
        )
        self.last_run_report = {
            "execution_budget_s": clocks.execution_budget_s,
            "shell_rpc_s": clocks.shell_rpc_s,
            "delivery_slack_s": clocks.delivery_slack_s,
            "socket_timeout_s": clocks.socket_timeout_s,
            "detach": detach,
            "transport_error": None,
        }
        if detach:
            return self._execute_detached(
                argv,
                cwd_key,
                clocks,
                cancel_event=cancel_event,
                on_started=on_started,
                extra_env=extra_env,
                drop_env=drop_env, clean_env=clean_env,
                slot_ticket=slot_ticket,
                inflight_ticket=inflight_ticket,
            )
        nonce = secrets.token_hex(16)
        wrapped = wrap_demux_command(argv, nonce=nonce, timeout_s=clocks.shell_rpc_s)
        if len(wrapped) > MAX_COMMAND_LENGTH:
            raise QwenTransportError(
                f"Demux command length ({len(wrapped)}) exceeds maximum allowed "
                f"({MAX_COMMAND_LENGTH} chars) to avoid Windows cmd.exe overflow"
            )
        last_404: QwenTransportError | None = None
        for attempt in (1, 2):
            try:
                session = self._ensure_session(cwd_key)
                status, raw = self._post_shell(session, wrapped, clocks.socket_timeout_s)
            except QwenTransportTimeout:
                self._quarantine_quietly(cwd_key)
                self.last_run_report["transport_error"] = "deadline exceeded"
                raise
            except QwenServerUnavailable:
                self._quarantine_quietly(cwd_key)
                self.last_run_report["transport_error"] = "connection failed"
                raise
            if status == 404:
                # The server rejected the session before accepting the command.
                self._sessions.invalidate(cwd_key)
                last_404 = QwenTransportError("HTTP 404 session_not_found")
                if attempt == 2:
                    raise last_404
                continue
            if status < 200 or status >= 300:
                raise QwenTransportError(f"HTTP {status} on shell")
            try:
                body = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._quarantine_quietly(cwd_key)
                self.last_run_report["transport_error"] = "response is not JSON"
                raise QwenTransportIntegrityError("response is not JSON") from exc
            try:
                return unwrap_demux_response(body, expected_nonce=nonce)
            except QwenTransportIntegrityError:
                self._quarantine_quietly(cwd_key)
                self.last_run_report["transport_error"] = "demux envelope missing"
                raise
        raise last_404 or QwenTransportError("execute failed")

    def _quarantine_quietly(self, cwd_key: str) -> None:
        """Drop the bad session without replacing the caller's error."""
        try:
            self._sessions.quarantine(cwd_key)
        except Exception:
            return

    def _execute_detached(
        self,
        argv: list[str],
        cwd_key: str,
        clocks: ExecutionClocks,
        *,
        cancel_event: threading.Event | None,
        on_started: Callable[[int, float], None] | None,
        extra_env: dict[str, str] | None,
        drop_env: list[str] | None,
        clean_env: bool = False,
        slot_ticket: _ReleaseOnceTicket | None = None,
        inflight_ticket: _CallbackTicket | None = None,
    ) -> QwenTransportResult:
        if self._shutting_down or self._stop_event.is_set():
            raise QwenTransportError("supervisor is not accepting calls")
        if not self._detached_slots.acquire(blocking=False):
            raise QwenTransportError("Detached job limit reached")
        detached_ticket = _ReleaseOnceTicket(self._detached_slots)
        job_key: tuple[int, float] | None = None
        callback_error: BaseException | None = None
        try:
            run_dir = Path(tempfile.mkdtemp(prefix="qwen_detach_"))
            nonce = secrets.token_hex(16)
            (run_dir / "spawn.py").write_text(_DETACH_SCRIPT, encoding="utf-8")
            cfg = {
                "argv": list(argv),
                "cwd": cwd_key,
                "nonce": nonce,
                "drop_env": list(drop_env or _DROP_ENV),
                "clean_env": clean_env,
                "env": dict(extra_env or {}),
                "execution_budget_s": clocks.execution_budget_s,
            }
            (run_dir / "spawn_argv.json").write_text(json.dumps(cfg), encoding="utf-8")
            command = f'"{sys.executable}" "{run_dir / "spawn.py"}"'
            original: QwenTransportError | None = None
            try:
                session = self._ensure_session(cwd_key)
                status, raw = self._post_shell(session, command, clocks.socket_timeout_s)
            except QwenTransportTimeout as exc:
                original = exc
                status, raw = 0, b""
            except QwenServerUnavailable as exc:
                original = exc
                status, raw = 0, b""
            else:
                if status == 404:
                    self._sessions.invalidate(cwd_key)
                    original = QwenTransportError("HTTP 404 session_not_found")
                elif status < 200 or status >= 300:
                    original = QwenTransportError(f"HTTP {status} on shell")
                else:
                    try:
                        body = json.loads(raw.decode("utf-8"))
                        unwrap_demux_response(body, expected_nonce=nonce)
                    except (UnicodeDecodeError, json.JSONDecodeError, QwenTransportIntegrityError) as exc:
                        original = exc if isinstance(exc, QwenTransportError) else QwenTransportIntegrityError(
                            "response is not JSON"
                        )
            meta = self._read_detach_meta(run_dir)
            if meta is None:
                self._quarantine_quietly(cwd_key)
                self.last_run_report["transport_error"] = str(original or "detach spawn did not publish a process")
                if original is not None:
                    raise original
                raise QwenTransportError("detach spawn did not publish a process")

            pid = int(meta["pid"])
            create_time = float(meta["create_time"])
            job_key = (pid, create_time)
            with self._detached_lock:
                shutting_down = self._shutting_down or self._stop_event.is_set()
                self._active_detached_jobs[job_key] = {
                    "pid": pid,
                    "create_time": create_time,
                    "run_dir": str(run_dir),
                }
            if on_started is not None:
                try:
                    on_started(pid, create_time)
                except Exception as exc:
                    callback_error = exc
            if original is not None:
                self._quarantine_quietly(cwd_key)
                self.last_run_report["transport_error"] = str(original)
            if slot_ticket is not None:
                slot_ticket.release_once()
            if inflight_ticket is not None:
                inflight_ticket.release_once()
            result = self._collect_detached(
                run_dir,
                meta,
                clocks,
                cancel_event,
                force_cancel=shutting_down,
            )
            if callback_error is not None:
                raise callback_error
            return result
        finally:
            if job_key is not None:
                with self._detached_lock:
                    self._active_detached_jobs.pop(job_key, None)
            detached_ticket.release_once()

    def _read_detach_meta(self, run_dir: Path) -> dict[str, Any] | None:
        path = run_dir / "meta.json"
        if not path.is_file():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        if not isinstance(data, dict) or type(data.get("pid")) is not int:
            return None
        if not isinstance(data.get("create_time"), (int, float)):
            return None
        return data

    def _collect_detached(
        self,
        run_dir: Path,
        meta: dict[str, Any],
        clocks: ExecutionClocks,
        cancel_event: threading.Event | None,
        *,
        force_cancel: bool = False,
    ) -> QwenTransportResult:
        pid = int(meta["pid"])
        create_time = float(meta["create_time"])
        started_at = float(meta.get("started_at") or time.time())
        remaining = clocks.execution_budget_s - max(0.0, time.time() - started_at)
        identities = [(pid, create_time)]
        try:
            for extra_pid, extra_ctime in snapshot_process_tree(pid):
                if extra_pid != pid:
                    identities.append((int(extra_pid), float(extra_ctime)))
        except Exception:
            identities = [(pid, create_time)]
        killed_for_budget = False
        canceled = False
        cancel_now = force_cancel or self._stop_event.is_set() or (cancel_event is not None and cancel_event.is_set())
        if remaining <= 0 or cancel_now:
            canceled = cancel_now and remaining > 0
            killed_for_budget = not canceled
            kill_verified_process_tree(pid, create_time)
        else:
            deadline = time.monotonic() + remaining
            while time.monotonic() < deadline:
                if self._stop_event.is_set() or (cancel_event is not None and cancel_event.is_set()):
                    canceled = True
                    kill_verified_process_tree(pid, create_time)
                    break
                if not is_same_live_process(pid, create_time):
                    break
                time.sleep(0.05)
            else:
                killed_for_budget = True
                kill_verified_process_tree(pid, create_time)
        confirm = time.monotonic() + 5.0
        while any(is_same_live_process(item[0], item[1]) for item in identities) and time.monotonic() < confirm:
            time.sleep(0.05)
        code = _read_exit_file(run_dir)
        if code is None:
            code = _exit_code_if_dead(pid)
        stdout = _read_bytes(run_dir / "child_stdout.bin")
        stderr = _read_bytes(run_dir / "child_stderr.bin")
        survivors = [item for item in identities if is_same_live_process(item[0], item[1])]
        self.last_run_report["survivor_count"] = len(survivors)
        if survivors:
            stderr += b"\n[bus] stop unconfirmed; survivor remains\n"
            code = 1
        elif killed_for_budget:
            code = 124
            stderr += b"\n[bus] execution budget exhausted\n"
        elif canceled:
            code = 130
            stderr += b"\n[bus] canceled\n"
        elif code is None:
            code = 1
        self.last_run_report["execution_elapsed_s"] = max(0.0, time.time() - started_at)
        if len(survivors) == 0:
            shutil.rmtree(run_dir, ignore_errors=True)
        return QwenTransportResult(int(code), stdout, stderr)

    def _replace_session(self, cwd_key: str) -> None:
        """Quarantine the current session and open a replacement immediately."""
        self._sessions.quarantine(cwd_key)
        try:
            self._ensure_session(cwd_key)
        except QwenTransportError:
            return

    def _enter_inflight(self) -> None:
        with self._inflight_cv:
            if self._shutting_down:
                raise QwenTransportError("supervisor is not accepting calls")
            if self._state is SupervisorState.DEGRADED:
                raise QwenServerUnavailable("supervisor is degraded")
            if self._state is not SupervisorState.READY:
                raise QwenTransportError("supervisor is not accepting calls")
            self._inflight += 1
            self._idle_since = None

    def _leave_inflight(self) -> None:
        with self._inflight_cv:
            self._inflight -= 1
            if self._inflight < 0:
                self._inflight = 0
            if self._inflight == 0:
                self._idle_since = self._monotonic()
            self._inflight_cv.notify_all()

    def _note_idle_since(self) -> None:
        if self._inflight == 0:
            self._idle_since = self._monotonic()

    def _acquire_slot(self) -> None:
        with self._queue_lock:
            if self._shutting_down:
                raise QwenTransportError("supervisor is not accepting calls")
            if self._waiting >= self._queue_limit:
                raise QwenTransportError("Queue full: concurrency limit reached")
            self._waiting += 1
        acquired = False
        try:
            acquired = self._slots.acquire(timeout=self._queue_wait_s)
        finally:
            with self._queue_lock:
                self._waiting -= 1
        if not acquired:
            raise QwenTransportError("Queue timeout: concurrency limit reached")
        if self._shutting_down:
            self._slots.release()
            raise QwenTransportError("supervisor is not accepting calls")

    def _ensure_session(self, cwd_key: str) -> Session:
        current = self._sessions.get(cwd_key)
        if current is not None:
            return current
        with self._session_create:
            current = self._sessions.get(cwd_key)
            if current is not None:
                return current
            status, raw = self._http(
                "POST",
                "/session",
                {"cwd": cwd_key},
                self._auth_headers(),
                timeout=min(30.0, max(1.0, self._startup_timeout_s)),
            )
            if status < 200 or status >= 300:
                raise QwenTransportError(f"HTTP {status} creating session")
            try:
                payload = json.loads(raw.decode("utf-8"))
            except json.JSONDecodeError as exc:
                raise QwenTransportError("invalid session response") from exc
            if not isinstance(payload, Mapping):
                raise QwenTransportError("invalid session response")
            session_id = str(payload.get("sessionId") or payload.get("id") or "")
            # F1: the server assigns clientId. A caller-supplied id is not registered.
            client_id = str(payload.get("clientId") or "")
            if not session_id or not client_id or _unsafe_id(session_id) or _unsafe_id(client_id):
                raise QwenTransportError("invalid session response")
            session = Session(cwd=cwd_key, session_id=session_id, client_id=client_id)
            self._sessions.put(session)
            stored = self._sessions.get(cwd_key)
            if stored is None:
                raise QwenTransportError("session was quarantined")
            return stored

    def _post_shell(self, session: Session, command: str, socket_timeout_s: float) -> tuple[int, bytes]:
        # socket_timeout_s already includes delivery slack. It must not reach
        # the Qwen server ceiling, and it is not the child execution budget.
        if socket_timeout_s >= SHELL_RPC_CEILING_S:
            raise QwenTransportError("shell RPC timeout must stay under the Qwen 120s ceiling")
        timeout = socket_timeout_s
        quoted = urllib.parse.quote(session.session_id, safe="")
        headers = self._auth_headers()
        headers["X-Qwen-Client-Id"] = session.client_id
        return self._http(
            "POST",
            f"/session/{quoted}/shell",
            {"command": command},
            headers,
            timeout=timeout,
        )

    def _http(
        self,
        method: str,
        path: str,
        body: Mapping[str, Any] | None,
        headers: Mapping[str, str],
        timeout: float,
    ) -> tuple[int, bytes]:
        payload = None if body is None else json.dumps(body).encode("utf-8")
        hdrs = {"Connection": "keep-alive", "Accept": "application/json"}
        if payload is not None:
            hdrs["Content-Type"] = "application/json"
            hdrs["Content-Length"] = str(len(payload))
        hdrs.update(headers)
        conn = self._pool.acquire(timeout)
        # The first side to take the lock owns the socket: the deadline timer
        # closes it (F4), or the caller returns the connection to the pool.
        finished = threading.Lock()

        def _abort() -> None:
            if not finished.acquire(blocking=False):
                return
            _abort_connection(conn)

        timer = threading.Timer(timeout, _abort)
        timer.daemon = True
        try:
            conn.timeout = timeout
            sock = getattr(conn, "sock", None)
            if sock is not None:
                try:
                    sock.settimeout(timeout)
                except OSError:
                    pass
            timer.start()
            conn.request(method, path, body=payload, headers=hdrs)
            response = conn.getresponse()
            raw = response.read()
            status = response.status
            close = (response.getheader("Connection") or "").lower() == "close"
        except Exception as exc:
            timer.cancel()
            caller_owns_socket = finished.acquire(blocking=False)
            self._pool.discard(conn)
            if not caller_owns_socket or isinstance(exc, (TimeoutError, socket.timeout)):
                raise QwenTransportTimeout("deadline exceeded") from exc
            raise _coerce_transport_error(exc) from exc
        timer.cancel()
        if not finished.acquire(blocking=False):
            self._pool.discard(conn)
            raise QwenTransportTimeout("deadline exceeded")
        if close or status >= 400:
            self._pool.discard(conn)
        else:
            self._pool.release(conn)
        return status, raw

    def _auth_headers(self) -> dict[str, str]:
        token = self._token
        if not token:
            raise QwenTransportError("supervisor has no token")
        return {"Authorization": f"Bearer {token}"}

    def _wait_healthy(self, proc: Any) -> None:
        deadline = self._monotonic() + self._startup_timeout_s
        while self._monotonic() < deadline:
            if self._stop_event.is_set() or self._shutting_down:
                raise QwenTransportError("supervisor is stopping")
            if proc.poll() is not None:
                raise QwenTransportError("qwen serve exited during startup")
            remaining = deadline - self._monotonic()
            try:
                status, _raw = self._http(
                    "GET",
                    "/health",
                    None,
                    self._auth_headers() if self._token else {},
                    timeout=min(2.0, max(0.5, remaining)),
                )
                if status == 200:
                    return
            except QwenTransportTimeout:
                pass
            except QwenServerUnavailable:
                pass
            except QwenTransportError:
                pass
            if self._stop_event.wait(min(0.05, self._health_interval_s)):
                raise QwenTransportError("supervisor is stopping")
        raise QwenTransportError("timed out waiting for qwen serve health")

    def _ensure_watchdog_locked(self) -> None:
        if self._watchdog is not None and self._watchdog.is_alive():
            return
        thread = threading.Thread(
            target=self._watchdog_loop,
            name="qwen-serve-watchdog",
            daemon=True,
        )
        self._watchdog = thread
        thread.start()

    def _watchdog_loop(self) -> None:
        while not self._stop_event.is_set():
            if self._stop_event.wait(self._health_interval_s):
                return
            try:
                self._watchdog_tick()
            except Exception:
                continue

    def _health_ok(self) -> bool:
        try:
            status, _ = self._http("GET", "/health", None, self._auth_headers(), timeout=1.0)
            return status == 200
        except Exception:
            return False

    def _idle_ttl_expired(self) -> bool:
        """True when READY, nothing is in flight, and the idle budget is spent."""
        ttl = self._idle_ttl_s
        if ttl is None or self._inflight != 0:
            return False
        if self._state is not SupervisorState.READY or self._pid is None:
            return False
        since = self._idle_since
        if since is None:
            return False
        return (self._monotonic() - since) >= ttl

    def _watchdog_tick(self) -> None:
        if self._shutting_down or self._restarting or self._start_in_progress:
            return
        if self._idle_ttl_expired():
            self.stop(grace_s=1.0)
            return
        if self._state not in (SupervisorState.READY, SupervisorState.STARTING):
            return
        proc, pid = self._proc, self._pid
        if pid is None:
            return
        if self._state is SupervisorState.STARTING or proc is None or proc.poll() is not None:
            self._restart_after_death(pid)
        elif not self._health_ok():
            # A long detached child is not a reason to restart the daemon.
            if self._inflight > 0:
                return
            self._initiate_restart(pid)

    def _initiate_restart(self, pid: int | None) -> None:
        if pid is None or self._shutting_down:
            return
        if self._state is SupervisorState.DEGRADED:
            return

        def _background() -> None:
            proc = self._proc
            if proc is not None and proc.pid == pid and proc.poll() is None:
                try:
                    self._taskkill_fn(int(pid))
                except Exception:
                    pass
            self._restart_after_death(pid)

        threading.Thread(target=_background, name="qwen-serve-restart", daemon=True).start()

    def _restart_after_death(self, expected_pid: int) -> None:
        with self._lifecycle:
            if self._shutting_down or self._stop_event.is_set():
                return
            if self._restarting or self._pid != expected_pid:
                return
            if self._state in (SupervisorState.STOPPED, SupervisorState.DEGRADED):
                return
            if not self._consume_restart_budget_locked():
                self._state = SupervisorState.DEGRADED
                return
            self._restarting = True
            self._state = SupervisorState.STARTING
            attempt = len(self._restart_marks) - 1
            delay = backoff_delay(
                attempt,
                base_s=self._backoff_base_s,
                cap_s=self._backoff_cap_s,
            )
            self._backoff_delays.append(delay)
        try:
            if self._stop_event.wait(delay):
                return
            with self._lifecycle:
                if self._shutting_down or self._stop_event.is_set():
                    return
                if self._pid != expected_pid and self._proc is not None and self._proc.poll() is None:
                    return
                self._sessions.clear()
                self._spawn_locked()
                proc = self._proc
            assert proc is not None
            self._wait_healthy(proc)
            with self._lifecycle:
                if self._shutting_down or self._stop_event.is_set():
                    return
                if proc is self._proc and proc.poll() is None:
                    self._state = SupervisorState.READY
                    self._note_idle_since()
        except Exception:
            proc = self._proc
            if proc is not None and proc.poll() is None:
                try:
                    self._taskkill_fn(int(proc.pid))
                except Exception:
                    pass
            with self._lifecycle:
                if not self._shutting_down:
                    self._state = (SupervisorState.DEGRADED
                                   if len(self._restart_marks) >= self._max_restarts
                                   else SupervisorState.STARTING)
        finally:
            with self._lifecycle:
                self._restarting = False

    def _consume_restart_budget_locked(self) -> bool:
        now = self._monotonic()
        window = self._restart_window_s
        self._restart_marks = [mark for mark in self._restart_marks if now - mark < window]
        if len(self._restart_marks) >= self._max_restarts:
            return False
        self._restart_marks.append(now)
        return True

    def _prepare_adopt_locked(self) -> Any | None:
        data = self._read_state()
        if data is None:
            return None
        pid = data.get("pid")
        port = data.get("port")
        token = data.get("token")
        started_at = data.get("started_at")
        if (
            type(pid) is not int or pid <= 0
            or type(port) is not int or not 0 < port <= 65535
            or not isinstance(token, str) or not token
        ):
            self._delete_state()
            return None
        create_time = data.get("create_time", 0.0)
        if "create_time" in data and (
            type(create_time) not in (int, float) or not create_time > 0
        ):
            self._delete_state()
            return None
        proc = _ExternalProcess(pid, self._pid_alive, create_time)
        if proc.poll() is not None or (not create_time and not self._probe_state_health(port, token)):
            self._delete_state()
            return None
        self._pid = pid
        self._port = port
        self._token = token
        self._started_at = started_at if isinstance(started_at, str) else None
        self._pool.close_all()
        self._pool = _ConnectionPool("127.0.0.1", port, size=self._concurrency)
        self._proc = proc
        return proc

    @staticmethod
    def _probe_state_health(port: int, token: str) -> bool:
        conn = HTTPConnection("127.0.0.1", port, timeout=1.0)
        try:
            conn.request("GET", "/health", headers={"Authorization": f"Bearer {token}"})
            return conn.getresponse().status == 200
        except (OSError, HTTPException, ValueError):
            return False
        finally:
            conn.close()

    def _spawn_locked(self) -> None:
        port = int(self._port_factory())
        token = self._token_factory()
        if not isinstance(token, str) or not token:
            raise QwenTransportError("failed to start qwen serve")
        started_at = datetime.now(timezone.utc).isoformat()
        argv = [
            self._resolve_executable(),
            "serve",
            "--hostname",
            "127.0.0.1",
            "--port",
            str(port),
            "--token",
            token,
            "--enable-session-shell",
            "--no-web",
        ]
        if self._workspace is not None:
            argv.extend(["--workspace", str(self._workspace)])
        try:
            kwargs: dict[str, Any] = {
                "stdin": subprocess.DEVNULL,
                "stdout": subprocess.DEVNULL,
                "stderr": subprocess.DEVNULL,
                "shell": False,
            }
            if self._workspace is not None:
                kwargs["cwd"] = str(self._workspace)
            if sys.platform == "win32" and self._popen is subprocess.Popen:
                kwargs["creationflags"] = (
                    subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
                )
            proc = self._popen(
                argv,
                **kwargs,
            )
        except OSError as exc:
            raise QwenTransportError("failed to start qwen serve") from exc
        self._proc = proc
        self._pid = int(proc.pid)
        self._port = port
        self._token = token
        self._started_at = started_at
        self._pool.close_all()
        self._pool = _ConnectionPool("127.0.0.1", port, size=max(1, self._concurrency))
        self._write_state()

    def _resolve_executable(self) -> str:
        if self._executable:
            return self._executable
        found = shutil.which("qwen") or shutil.which("qwen.cmd")
        return found or "qwen"

    def _write_state(self) -> None:
        payload = {
            "pid": self._pid,
            "port": self._port,
            "token": self._token,
            "started_at": self._started_at,
        }
        if self._pid is not None:
            create_time = get_process_create_time(self._pid)
            if create_time > 0:
                payload["create_time"] = create_time
        path = self._state_path
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".qwen_daemon_", suffix=".tmp", dir=str(path.parent))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, separators=(",", ":"))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, path)
        except Exception as exc:
            try:
                tmp_path.unlink()
            except OSError:
                pass
            raise QwenTransportError("failed to write daemon state") from exc

    def _read_state(self) -> dict[str, Any] | None:
        try:
            text = self._state_path.read_text(encoding="utf-8")
            data = json.loads(text)
        except (OSError, json.JSONDecodeError):
            return None
        if not isinstance(data, dict):
            return None
        return data

    def _delete_state(self) -> None:
        try:
            self._state_path.unlink()
        except FileNotFoundError:
            return
        except OSError as exc:
            raise QwenTransportError("failed to delete daemon state") from exc

    def health_snapshot(self) -> dict[str, Any]:
        """Structured supervisor telemetry for A2A/ACP bus inspection (MK7 safe).

        Before ``start`` / ``execute`` this does not adopt a state file and
        does not spawn ``qwen serve``. A never-activated supervisor with a
        state file reports ``stopped_lazy`` and ``pid is None``.
        """
        with self._lifecycle:
            lazy_stopped = (
                not self._activated
                and self._pid is None
                and self._proc is None
                and self._state is SupervisorState.STOPPED
            )
            state_file = False
            if lazy_stopped:
                try:
                    state_file = self._state_path.exists()
                except OSError:
                    state_file = False
            if lazy_stopped and state_file:
                state_val = "stopped_lazy"
            else:
                state_val = self._state.value
            pid_val = None if not self._activated else self._pid
            port_val = self._port
            started_val = self._started_at
            restarts_val = len(self._restart_marks)

        pool_stats = self._sessions.stats()
        with self._detached_lock:
            active_detached = len(self._active_detached_jobs)
        return {
            "state": state_val,
            "pid": pid_val,
            "port": port_val,
            "token": "<redacted>",
            "started_at": started_val,
            "inflight": self._inflight,
            "waiting_queue": self._waiting,
            "concurrency_limit": self._concurrency,
            "queue_limit": self._queue_limit,
            "active_detached_jobs": active_detached,
            "detached_limit": self._detached_limit,
            "restarts_in_window": restarts_val,
            **pool_stats,
        }

    def execute_with_payload(
        self,
        argv_template: list[str],
        payload_text: str,
        *,
        cwd: str | Path,
        placeholder: str = "{payload_file}",
        suffix: str = ".prompt.md",
        deadline_s: float = 180.0,
    ) -> QwenTransportResult:
        """Spill *payload_text* to a temporary file inside *cwd* and execute *argv_template*."""
        work_dir = Path(cwd).resolve()
        work_dir.mkdir(parents=True, exist_ok=True)
        temp_file = work_dir / f".mk4_sup_payload_{secrets.token_hex(8)}{suffix}"
        try:
            temp_file.write_text(payload_text, encoding="utf-8")
            argv = [
                part.replace(placeholder, str(temp_file)) for part in argv_template
            ]
            return self.execute(argv, cwd=work_dir, deadline_s=deadline_s)
        finally:
            try:
                temp_file.unlink(missing_ok=True)
            except OSError:
                pass



def _unsafe_id(value: str) -> bool:
    if not value or len(value) > 256:
        return True
    return any(char in value for char in "\r\n\x00 ")


def main(argv: list[str] | None = None, *, supervisor: QwenServeSupervisor | None = None) -> int:
    """CLI: ``start``, ``stop``, ``status``. Token is printed as ``<redacted>``."""
    parser = argparse.ArgumentParser(prog="qwen-serve-supervisor")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("start")
    stop = sub.add_parser("stop")
    stop.add_argument("--grace", type=float, default=5.0)
    sub.add_parser("status")
    args = parser.parse_args(argv)
    owns_supervisor = supervisor is None
    sup = supervisor or QwenServeSupervisor()
    try:
        if args.command == "start":
            pid = sup.start()
            sys.stdout.write(f"pid: {pid}\nstate: {sup.state.value}\n{_REDACTED_TOKEN}\n")
            return 0
        if args.command == "stop":
            sup.stop(grace_s=args.grace)
            sys.stdout.write(f"state: {sup.state.value}\n{_REDACTED_TOKEN}\n")
            return 0
        if args.command == "status":
            sys.stdout.write(sup.status())
            return 0
    except QwenTransportError as exc:
        sys.stderr.write("error: supervisor command failed\n")
        del exc
        return 1
    finally:
        if owns_supervisor and args.command != "start":
            pass
    parser.error(f"unknown command {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
