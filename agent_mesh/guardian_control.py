"""Interactive Session & Turn Guardian with Authenticated Local IPC.

Provides model-free containment (WindowsJob), monotonic budgets, and authenticated
IPC for interactive ACP CLI sessions across multiple turns:
- Single process per interactive session held alive between turns (idle state).
- Monotonic budget enforcement (session lifetime, turn deadline) immune to reconnect/lease extension.
- Authenticated local loopback IPC with length-prefixed binary frames (no pickle).
- Idempotent submit_frame with operation_id deduplication.
- Append-only stdout/stderr spools with sequence index and 64 MiB quota limit.
- Epoch-based writer fencing (claim_controller rejects stale controller epochs).
- Cooperative and force cancellation tearing down WindowsJob and quarantining session.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path
import queue
import secrets
import socket
import struct
import threading
import time
from typing import Any

from .events import BEARER_REGEX
from .process_control import OwnedProcess
from .guardian import _create_containment_job, containment_mode, worker_env
from .posix_containment import PosixContainmentJob
from .windows_job import WindowsJob


def _pack_frame(msg: dict[str, Any]) -> bytes:
    payload = json.dumps(msg, ensure_ascii=False).encode("utf-8")
    return struct.pack(">I", len(payload)) + payload


def _recv_exact(sock: socket.socket, length: int) -> bytes | None:
    chunks = []
    received = 0
    while received < length:
        try:
            chunk = sock.recv(length - received)
        except OSError:
            return None
        if not chunk:
            return None
        chunks.append(chunk)
        received += len(chunk)
    return b"".join(chunks)


def _unpack_frame(sock: socket.socket) -> dict[str, Any] | None:
    header = _recv_exact(sock, 4)
    if not header:
        return None
    (length,) = struct.unpack(">I", header)
    if length > 32 * 1024 * 1024:  # 32 MiB max frame protection
        raise ValueError(f"IPC frame size too large: {length}")
    payload = _recv_exact(sock, length)
    if not payload:
        return None
    try:
        return json.loads(payload.decode("utf-8"))
    except Exception as exc:
        raise ValueError(f"Invalid JSON payload: {exc}") from exc


class GuardianControlServer:
    """Server managing a WindowsJob-wrapped interactive CLI process and authenticated IPC."""

    def __init__(
        self,
        session_id: str,
        run_dir: Path,
        argv: list[str],
        *,
        cwd: Path | str | None = None,
        env: dict[str, str] | None = None,
        session_budget_s: float = 3600.0,
        turn_budget_s: float = 120.0,
        reconnect_grace_s: float = 15.0,
        cancel_grace_s: float = 5.0,
        max_spool_bytes: int = 64 * 1024 * 1024,
        nonce: str | None = None,
        profile_id: str = "",
        appcontainer: Any = None,
    ) -> None:
        self.session_id = session_id
        self.run_dir = Path(run_dir).resolve()
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.argv = list(argv)
        self.cwd = Path(cwd).resolve() if cwd else self.run_dir
        self._appcontainer = appcontainer
        self.env = worker_env(dict(env if env is not None else os.environ),
                              profile_id=profile_id, ambient=env is None)

        self.session_budget_s = float(session_budget_s)
        self.turn_budget_s = float(turn_budget_s)
        self.reconnect_grace_s = float(reconnect_grace_s)
        self.cancel_grace_s = float(cancel_grace_s)
        self.max_spool_bytes = int(max_spool_bytes)

        self.nonce = nonce or secrets.token_hex(16)
        self.job_name = f"Local\\RouterAgentMesh_{self.nonce}"
        self.ipc_token = secrets.token_hex(24)

        self.current_epoch = 1
        self.launch_count = 0
        self.session_state = "ready"  # ready, idle, active, canceling, closed, quarantined
        self.active_turn_id: str | None = None
        self.cancel_requested = False
        self.quarantined = False

        self._start_monotonic = time.monotonic()
        self._close_started = False
        self.session_deadline_monotonic = self._start_monotonic + self.session_budget_s
        self.turn_deadline_monotonic: float | None = None
        self._active_turn_budget_s: float | None = None

        self._submitted_ops: dict[str, dict[str, Any]] = {}
        self.spool_stdout_path = self.run_dir / "stdout_frames.spool"
        self.spool_stderr_path = self.run_dir / "stderr.spool"
        self.stdout_frames: list[dict[str, Any]] = []
        self.stderr_lines: list[dict[str, Any]] = []
        self.spool_total_bytes = 0
        self.spool_quota_exceeded = False

        self.job: WindowsJob | PosixContainmentJob | None = None
        self.proc: OwnedProcess | None = None
        self.child_pid: int | None = None
        self.child_create_time: int | None = None

        self.stdin_w: int | None = None
        self.stdout_r: int | None = None
        self.stderr_r: int | None = None
        self._startup_pipe_ends: list[int] = []

        self._server_sock: socket.socket | None = None
        self.ipc_port: int | None = None
        self._running = False
        self._child_exited = False
        self._exit_code: int | None = None
        self._lock = threading.RLock()

        self._stdout_thread: threading.Thread | None = None
        self._stderr_thread: threading.Thread | None = None
        self._stdin_thread: threading.Thread | None = None
        self._ipc_thread: threading.Thread | None = None
        self._monitor_thread: threading.Thread | None = None
        self._stdin_queue: queue.Queue[bytes | None] = queue.Queue(maxsize=256)
        self._stdin_error: str | None = None

    def start(self) -> None:
        with self._lock:
            if self._close_started:
                raise RuntimeError("Guardian is closing or closed; create a new session to restart")
            if self._running:
                return

            self.job = _create_containment_job(self.job_name)

            try:
                stdin_r, self.stdin_w = os.pipe()
                self._startup_pipe_ends.append(stdin_r)
                self.stdout_r, stdout_w = os.pipe()
                self._startup_pipe_ends.append(stdout_w)
                self.stderr_r, stderr_w = os.pipe()
                self._startup_pipe_ends.append(stderr_w)

                if os.name == "nt":
                    import msvcrt

                    os.set_inheritable(stdin_r, True)
                    os.set_inheritable(self.stdin_w, False)
                    os.set_inheritable(stdout_w, True)
                    os.set_inheritable(self.stdout_r, False)
                    os.set_inheritable(stderr_w, True)
                    os.set_inheritable(self.stderr_r, False)
                    handles = tuple(msvcrt.get_osfhandle(fd) for fd in (stdin_r, stdout_w, stderr_w))
                else:
                    handles = stdin_r, stdout_w, stderr_w

                self.proc = self.job.spawn(
                    self.argv,
                    cwd=self.cwd,
                    env=self.env,
                    stdin_handle=handles[0],
                    stdout_handle=handles[1],
                    stderr_handle=handles[2],
                    **({"appcontainer": self._appcontainer} if self._appcontainer is not None else {}),
                )
            except BaseException:
                for attr in ("stdin_w", "stdout_r", "stderr_r"):
                    fd = getattr(self, attr, None)
                    if fd is not None:
                        try:
                            os.close(fd)
                        except OSError:
                            pass
                        setattr(self, attr, None)
                raise
            finally:
                for fd in list(self._startup_pipe_ends):
                    try:
                        os.close(fd)
                    except OSError:
                        # Keep ownership so close() can retry a failed release.
                        continue
                    self._startup_pipe_ends.remove(fd)

            self.child_pid = self.proc.identity.pid
            self.child_create_time = int(self.proc.identity.creation_time)
            self.launch_count = 1
            self.session_state = "idle"

            # Setup loopback server
            self._server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._server_sock.bind(("127.0.0.1", 0))
            self._server_sock.listen(5)
            self.ipc_port = self._server_sock.getsockname()[1]

            ipc_info = {
                "port": self.ipc_port,
                "token": self.ipc_token,
                "nonce": self.nonce,
                "job_name": self.job_name,
                "containment_mode": containment_mode(),
                "guardian_pid": os.getpid(),
                "child_pid": self.child_pid,
                "child_create_time": self.child_create_time,
                "session_id": self.session_id,
            }
            ipc_file = self.run_dir / "guardian_ipc.json"
            ipc_tmp = self.run_dir / f"guardian_ipc.json.{os.getpid()}_{time.monotonic_ns()}.tmp"
            ipc_tmp.write_text(json.dumps(ipc_info, indent=2), encoding="utf-8")
            os.replace(ipc_tmp, ipc_file)

            self._running = True

            self._stdout_thread = threading.Thread(target=self._read_stdout_loop, daemon=True, name="guardian_stdout")
            self._stderr_thread = threading.Thread(target=self._read_stderr_loop, daemon=True, name="guardian_stderr")
            self._stdin_thread = threading.Thread(target=self._write_stdin_loop, daemon=True, name="guardian_stdin")
            self._ipc_thread = threading.Thread(target=self._ipc_accept_loop, daemon=True, name="guardian_ipc")
            self._monitor_thread = threading.Thread(target=self._monitor_loop, daemon=True, name="guardian_monitor")

            self._stdout_thread.start()
            self._stderr_thread.start()
            self._stdin_thread.start()
            self._ipc_thread.start()
            self._monitor_thread.start()

    def _write_stdin_loop(self) -> None:
        """Drain queued stdin frames outside _lock so a wedged child never deadlocks IPC/watchdog."""
        while True:
            chunk = self._stdin_queue.get()
            if chunk is None:
                return
            fd = self.stdin_w
            if fd is None or not self._running:
                return
            view = memoryview(chunk)
            while view:
                try:
                    written = os.write(fd, view)
                except OSError as exc:
                    with self._lock:
                        self._stdin_error = str(exc)
                    return
                if written <= 0:
                    with self._lock:
                        self._stdin_error = "short write on child stdin"
                    return
                view = view[written:]

    def _read_stdout_loop(self) -> None:
        assert self.stdout_r is not None
        buf = bytearray()
        seq = 0
        with open(self.spool_stdout_path, "ab", buffering=0) as spool:
            while self._running:
                try:
                    data = os.read(self.stdout_r, 4096)
                except OSError:
                    break
                if not data:
                    break

                with self._lock:
                    if self.spool_total_bytes + len(data) > self.max_spool_bytes:
                        self.spool_quota_exceeded = True
                        break

                buf.extend(data)
                while b"\n" in buf:
                    idx = buf.index(b"\n")
                    raw_line = bytes(buf[: idx + 1])
                    del buf[: idx + 1]

                    line_str = raw_line.decode("utf-8", errors="replace").strip()
                    if not line_str:
                        continue
                    if BEARER_REGEX.search(line_str):
                        line_str = BEARER_REGEX.sub("<redacted>", line_str)
                        raw_line = (line_str + "\n").encode("utf-8")

                    offset = spool.tell()
                    spool.write(raw_line)
                    h = hashlib.sha256(raw_line).hexdigest()

                    with self._lock:
                        self.spool_total_bytes += len(raw_line)
                        parsed = None
                        try:
                            parsed = json.loads(line_str)
                        except Exception:
                            parsed = line_str

                        rec = {
                            "seq": seq,
                            "offset": offset,
                            "length": len(raw_line),
                            "sha256": h,
                            "frame": parsed,
                            "timestamp": time.time(),
                        }
                        self.stdout_frames.append(rec)
                        seq += 1

        self._child_exited = True

    def _read_stderr_loop(self) -> None:
        assert self.stderr_r is not None
        buf = bytearray()
        with open(self.spool_stderr_path, "ab", buffering=0) as spool:
            while self._running:
                try:
                    data = os.read(self.stderr_r, 4096)
                except OSError:
                    break
                if not data:
                    break

                with self._lock:
                    if self.spool_total_bytes + len(data) > self.max_spool_bytes:
                        self.spool_quota_exceeded = True
                        break
                    self.spool_total_bytes += len(data)

                buf.extend(data)
                while b"\n" in buf:
                    idx = buf.index(b"\n")
                    line_bytes = bytes(buf[: idx + 1])
                    del buf[: idx + 1]
                    line_str = line_bytes.decode("utf-8", errors="replace").rstrip("\r\n")
                    if BEARER_REGEX.search(line_str):
                        line_str = BEARER_REGEX.sub("<redacted>", line_str)
                        line_bytes = (line_str + "\n").encode("utf-8")
                    spool.write(line_bytes)
                    with self._lock:
                        self.stderr_lines.append({
                            "seq": len(self.stderr_lines),
                            "text": line_str,
                            "timestamp": time.time(),
                        })

    def _monitor_loop(self) -> None:
        while self._running:
            now = time.monotonic()
            with self._lock:
                if self.session_state not in ("closed", "quarantined"):
                    # Check overall session deadline
                    if now >= self.session_deadline_monotonic:
                        self._force_cancel_locked("session_lifetime_exceeded")
                        break

                    # Check turn deadline
                    if self.turn_deadline_monotonic and now >= self.turn_deadline_monotonic:
                        self._force_cancel_locked("turn_timed_out")
                        break

                # Check process exit
                if self.proc:
                    code = self.proc.poll()
                    if code is not None:
                        self._exit_code = code
                        if self.session_state not in ("quarantined", "closed"):
                            self.session_state = "idle"
            time.sleep(0.05)

    def _ipc_accept_loop(self) -> None:
        assert self._server_sock is not None
        while self._running:
            try:
                conn, _ = self._server_sock.accept()
            except OSError:
                break
            threading.Thread(target=self._handle_client, args=(conn,), daemon=True).start()

    def _handle_client(self, conn: socket.socket) -> None:
        try:
            while self._running:
                msg = _unpack_frame(conn)
                if msg is None:
                    break
                resp = self._dispatch_ipc_message(msg)
                conn.sendall(_pack_frame(resp))
        except Exception:
            pass
        finally:
            conn.close()

    def _dispatch_ipc_message(self, msg: dict[str, Any]) -> dict[str, Any]:
        method = msg.get("method")
        params = msg.get("params") or {}
        token = params.get("token")

        if token != self.ipc_token:
            return {"status": "error", "error": "Unauthorized"}

        epoch = params.get("epoch")
        if method == "claim_controller":
            with self._lock:
                req_epoch = int(epoch or 1)
                if req_epoch < self.current_epoch:
                    return {
                        "status": "error",
                        "error": "Stale controller epoch",
                        "current_epoch": self.current_epoch,
                    }
                self.current_epoch = req_epoch
                return {"status": "ok", "epoch": self.current_epoch}

        if method == "submit_frame":
            return self._handle_submit_frame(params)

        if method == "read_frames":
            return self._handle_read_frames(params)

        if method == "cancel_turn":
            return self._handle_cancel_turn(params)

        if method == "complete_turn":
            return self._handle_complete_turn(params)

        if method == "inspect":
            return self._handle_inspect()

        if method == "close_session":
            return self._handle_close_session(params)

        return {"status": "error", "error": f"Unknown method: {method}"}

    def _handle_submit_frame(self, params: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            epoch = int(params.get("epoch") or 1)
            if epoch < self.current_epoch:
                return {
                    "status": "error",
                    "error": "Stale controller epoch",
                    "current_epoch": self.current_epoch,
                }

            if self.quarantined or self.session_state in ("closed", "quarantined"):
                return {"status": "error", "error": "Session is closed or quarantined"}

            if self.spool_quota_exceeded:
                return {"status": "error", "error": "spool_quota_exceeded"}

            op_id = str(params.get("operation_id") or "")
            if not op_id:
                return {"status": "error", "error": "operation_id required"}

            if op_id in self._submitted_ops:
                return {"status": "ok", "deduplicated": True}

            turn_id = str(params.get("turn_id") or "")
            frame = params.get("frame")
            if frame is None:
                return {"status": "error", "error": "frame payload required"}

            if isinstance(frame, dict):
                data = json.dumps(frame).encode("utf-8") + b"\n"
            elif isinstance(frame, str):
                data = frame.encode("utf-8")
                if not data.endswith(b"\n"):
                    data += b"\n"
            else:
                data = bytes(frame)

            if self.stdin_w is None or self._child_exited:
                return {"status": "error", "error": "Write failed: child stdin unavailable"}
            assert self.stdin_w is not None
            if self._stdin_error is not None:
                return {"status": "error", "error": f"Write failed: {self._stdin_error}"}
            if self._stdin_thread is not None and self._stdin_thread.is_alive():
                try:
                    self._stdin_queue.put_nowait(data)
                except queue.Full:
                    return {"status": "error", "error": "Write queue full"}
            else:
                try:
                    os.write(self.stdin_w, data)
                except OSError as exc:
                    return {"status": "error", "error": f"Write failed: {exc}"}

            raw_budget = params.get("turn_budget_s")
            has_explicit_budget = (
                not isinstance(raw_budget, bool)
                and isinstance(raw_budget, (int, float))
                and math.isfinite(float(raw_budget))
                and float(raw_budget) > 0.0
            )
            if has_explicit_budget:
                eff_budget = min(float(raw_budget), self.session_budget_s)
                self._active_turn_budget_s = eff_budget
            else:
                eff_budget = self._active_turn_budget_s or self.turn_budget_s

            same_active_turn = self.active_turn_id == turn_id and self.turn_deadline_monotonic is not None
            self._submitted_ops[op_id] = {"turn_id": turn_id, "timestamp": time.time()}
            self.active_turn_id = turn_id
            self.session_state = "active"
            if has_explicit_budget or not same_active_turn:
                self.turn_deadline_monotonic = time.monotonic() + eff_budget
            return {"status": "ok", "deduplicated": False}

    def _handle_read_frames(self, params: dict[str, Any]) -> dict[str, Any]:
        stream = str(params.get("stream") or "stdout")
        from_seq = int(params.get("from_seq") or 0)
        max_frames = int(params.get("max_frames") or 100)

        with self._lock:
            if stream == "stdout":
                selected = [f for f in self.stdout_frames if f["seq"] >= from_seq][:max_frames]
                next_seq = (selected[-1]["seq"] + 1) if selected else from_seq
                return {
                    "status": "ok",
                    "stream": "stdout",
                    "frames": selected,
                    "next_seq": next_seq,
                    "eof": self._child_exited,
                }
            elif stream == "stderr":
                selected = [line for line in self.stderr_lines if line["seq"] >= from_seq][:max_frames]
                next_seq = (selected[-1]["seq"] + 1) if selected else from_seq
                return {
                    "status": "ok",
                    "stream": "stderr",
                    "frames": selected,
                    "next_seq": next_seq,
                    "eof": self._child_exited,
                }
            else:
                return {"status": "error", "error": f"Unsupported stream: {stream}"}

    def _handle_cancel_turn(self, params: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            epoch = int(params.get("epoch") or 1)
            if epoch < self.current_epoch:
                return {"status": "error", "error": "Stale controller epoch"}

            mode = str(params.get("mode") or "cooperative")
            grace_s = float(params.get("grace_s") or self.cancel_grace_s)

            if mode == "cooperative":
                self.cancel_requested = True
                self.session_state = "canceling"
                return {"status": "ok", "mode": "cooperative", "cancel_requested": True}

            # Force cancel
            return self._force_cancel_locked("manual_force_cancel", grace_s=grace_s)

    def _handle_complete_turn(self, params: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            epoch = int(params.get("epoch") or 1)
            if epoch < self.current_epoch:
                return {
                    "status": "error",
                    "error": "Stale controller epoch",
                    "current_epoch": self.current_epoch,
                }

            if self.quarantined or self.session_state in ("closed", "quarantined"):
                return {"status": "error", "error": "Session is closed or quarantined"}

            req_turn_id = str(params.get("turn_id") or "")
            if not self.cancel_requested:
                if self.active_turn_id is None or req_turn_id == self.active_turn_id:
                    self.turn_deadline_monotonic = None
                    self._active_turn_budget_s = None
                    self.active_turn_id = None
                    self.session_state = "idle"
                else:
                    return {
                        "status": "ok",
                        "ignored": True,
                        "session_state": self.session_state,
                    }

            return {"status": "ok", "session_state": self.session_state}

    def _force_cancel_locked(self, reason: str, grace_s: float = 5.0) -> dict[str, Any]:
        self.quarantined = True
        self.session_state = "quarantined"
        self.cancel_requested = True

        if self.job:
            try:
                self.job.terminate(130)
            except Exception:
                pass

            deadline = time.monotonic() + grace_s
            while time.monotonic() < deadline:
                try:
                    if self.job.active_count() == 0:
                        break
                except Exception:
                    break
                time.sleep(0.02)

            empty = False
            try:
                empty = (self.job.active_count() == 0)
            except Exception:
                empty = False

            return {
                "status": "ok",
                "mode": "force", "containment_mode": containment_mode(),
                "reason": reason,
                "stop_confirmed": empty,
                "cleanup_state": "verified" if empty else "unknown",
                "quarantined": True,
            }
        previous = getattr(self, "_close_receipt", {})
        empty = self.launch_count == 0 or (
            previous.get("cleanup_state") == "verified" and previous.get("complete_tree") is True
        )
        return {"status": "ok", "mode": "force", "containment_mode": containment_mode(), "stop_confirmed": empty,
                "complete_tree": empty, "cleanup_state": "verified" if empty else "unknown"}

    def _handle_inspect(self) -> dict[str, Any]:
        with self._lock:
            previous = getattr(self, "_close_receipt", {})
            active_procs = 0 if (self.launch_count == 0 or previous.get("complete_tree") is True) else None
            if self.job:
                try:
                    active_procs = self.job.active_count()
                except Exception:
                    active_procs = None

            return {
                "status": "ok",
                "session_id": self.session_id,
                "child_pid": self.child_pid,
                "child_create_time": self.child_create_time,
                "job_name": self.job_name,
                "containment_mode": containment_mode(),
                "active_processes": active_procs,
                "session_state": self.session_state,
                "active_turn_id": self.active_turn_id,
                "current_epoch": self.current_epoch,
                "launch_count": self.launch_count,
                "stdout_frames_count": len(self.stdout_frames),
                "stderr_lines_count": len(self.stderr_lines),
                "spool_bytes": self.spool_total_bytes,
                "spool_quota_exceeded": self.spool_quota_exceeded,
                "quarantined": self.quarantined,
                "session_remaining_s": max(0.0, self.session_deadline_monotonic - time.monotonic()),
            }

    def _handle_close_session(self, params: dict[str, Any]) -> dict[str, Any]:
        return self.close()

    def close(self) -> dict[str, Any]:
        """Retain every owned resource until tree stop and handle cleanup are proven."""
        with self._lock:
            self._close_started = True
            self._running = False
            previous = getattr(self, "_close_receipt", None)
            if previous and previous.get("cleanup_state") == "verified":
                return dict(previous)
            errors = []
            empty = self.job is None and (getattr(self, "launch_count", 0) == 0
                                         or getattr(self, "_tree_empty_confirmed", False))
            active = 0 if empty else None
            if self.job:
                try:
                    self.job.terminate(0)
                except Exception as exc:
                    errors.append(f"terminate: {type(exc).__name__}: {exc}")
                deadline = time.monotonic() + max(0.0, getattr(self, "cancel_grace_s", 0.0))
                while True:
                    try:
                        active = self.job.active_count()
                        empty = active == 0
                    except Exception as exc:
                        errors.append(f"observe: {type(exc).__name__}: {exc}")
                        empty = False
                        break
                    if empty or time.monotonic() >= deadline:
                        break
                    time.sleep(0.02)
                if empty:
                    self._tree_empty_confirmed = True
                    try:
                        self.job.close()
                        if isinstance(self.job, PosixContainmentJob) and self.job.close_errors:
                            raise RuntimeError("; ".join(self.job.close_errors))
                        self.job = None
                    except Exception as exc:
                        errors.append(f"close job: {type(exc).__name__}: {exc}")
            tree_stopped = empty and self.job is None

        # Readers need self._lock to finish buffered frame processing. Joining them
        # while holding that lock creates a deadlock; EOF follows positive Job stop.
        if tree_stopped:
            while True:
                try:
                    self._stdin_queue.put_nowait(None)
                    break
                except queue.Full:
                    try:
                        self._stdin_queue.get_nowait()
                    except queue.Empty:
                        break
            for attr in ("_stdin_thread", "_stdout_thread", "_stderr_thread"):
                reader = getattr(self, attr, None)
                if reader is not None and reader is not threading.current_thread() and reader.is_alive():
                    reader.join(timeout=1.0)

        with self._lock:
            resources_closed = tree_stopped
            if tree_stopped:
                for fd in list(self._startup_pipe_ends):
                    try:
                        os.close(fd)
                        self._startup_pipe_ends.remove(fd)
                    except OSError as exc:
                        errors.append(f"startup pipe: {type(exc).__name__}: {exc}")
                        resources_closed = False
                for attr, reader_attr in (("stdin_w", "_stdin_thread"), ("stdout_r", "_stdout_thread"),
                                          ("stderr_r", "_stderr_thread")):
                    fd = getattr(self, attr, None)
                    if fd is None:
                        continue
                    reader = getattr(self, reader_attr, None) if reader_attr else None
                    if reader is not None and reader.is_alive():
                        errors.append(f"{attr}: reader is still active")
                        resources_closed = False
                        continue
                    try:
                        os.close(fd)
                        setattr(self, attr, None)
                    except OSError as exc:
                        errors.append(f"{attr}: {type(exc).__name__}: {exc}")
                        resources_closed = False
                proc = getattr(self, "proc", None)
                if proc is not None:
                    try:
                        proc.close()
                        self.proc = None
                    except Exception as exc:
                        errors.append(f"process handle: {type(exc).__name__}: {exc}")
                        resources_closed = False
            if self._server_sock:
                try:
                    self._server_sock.close()
                    self._server_sock = None
                except OSError as exc:
                    errors.append(f"IPC listener: {type(exc).__name__}: {exc}")
                    resources_closed = False
            verified = tree_stopped and resources_closed
            self.session_state = "closed" if verified else "quarantined"
            self.quarantined = not verified
            receipt = {"containment_mode": containment_mode(),
                       "status": "ok" if verified else "error", "session_state": self.session_state,
                       "cleanup_state": "verified" if verified else "unknown", "complete_tree": tree_stopped,
                       "resources_closed": resources_closed, "stop_confirmed": tree_stopped,
                       "active_processes": active, "errors": errors}
            self._close_receipt = receipt
            return dict(receipt)


class GuardianControlClient:
    """Client communicating with GuardianControlServer over authenticated loopback IPC."""

    def __init__(self, port: int, token: str, host: str = "127.0.0.1", epoch: int = 1) -> None:
        self.port = port
        self.token = token
        self.host = host
        self.epoch = epoch
        self._sock: socket.socket | None = None
        self._lock = threading.Lock()
        self._connect()

    def _connect(self, *, timeout_s: float | None = None) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            if timeout_s is not None:
                sock.settimeout(max(0.05, float(timeout_s)))
            sock.connect((self.host, self.port))
            if timeout_s is not None:
                sock.settimeout(None)
        except Exception:
            sock.close()
            raise
        self._sock = sock

    def _send_rpc(
        self,
        method: str,
        params: dict[str, Any],
        *,
        timeout_s: float | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            p = dict(params)
            p.setdefault("token", self.token)
            p.setdefault("epoch", self.epoch)
            msg = {"method": method, "params": p}
            if self._sock is None:
                self._connect(timeout_s=timeout_s)
            assert self._sock is not None
            sock = self._sock
            prev_timeout = sock.gettimeout()
            try:
                if timeout_s is not None:
                    sock.settimeout(max(0.05, float(timeout_s)))
                sock.sendall(_pack_frame(msg))
                resp = _unpack_frame(sock)
                if resp is None:
                    raise ConnectionError("Connection closed by Guardian server")
                return resp
            except Exception:
                # Close poisoned/timed-out socket so buffered partial frames never corrupt later RPCs.
                self._sock = None
                try:
                    sock.close()
                except OSError:
                    pass
                raise
            finally:
                if self._sock is sock and timeout_s is not None:
                    try:
                        sock.settimeout(prev_timeout)
                    except OSError:
                        pass

    def claim_controller(self, epoch: int) -> dict[str, Any]:
        self.epoch = epoch
        return self._send_rpc("claim_controller", {"epoch": epoch})

    def submit_frame(
        self,
        operation_id: str,
        turn_id: str,
        frame: str | dict[str, Any],
        *,
        turn_budget_s: float | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "operation_id": operation_id,
            "turn_id": turn_id,
            "frame": frame,
        }
        if (
            not isinstance(turn_budget_s, bool)
            and isinstance(turn_budget_s, (int, float))
            and math.isfinite(float(turn_budget_s))
            and float(turn_budget_s) > 0.0
        ):
            payload["turn_budget_s"] = float(turn_budget_s)
        return self._send_rpc("submit_frame", payload)

    def read_frames(self, stream: str = "stdout", from_seq: int = 0, max_frames: int = 100) -> dict[str, Any]:
        return self._send_rpc("read_frames", {
            "stream": stream,
            "from_seq": from_seq,
            "max_frames": max_frames,
        })

    def cancel_turn(self, turn_id: str, mode: str = "cooperative", grace_s: float = 5.0) -> dict[str, Any]:
        return self._send_rpc("cancel_turn", {
            "turn_id": turn_id,
            "mode": mode,
            "grace_s": grace_s,
        })

    def complete_turn(self, turn_id: str = "") -> dict[str, Any]:
        return self._send_rpc("complete_turn", {"turn_id": turn_id})

    def inspect(self, *, timeout_s: float | None = None) -> dict[str, Any]:
        return self._send_rpc("inspect", {}, timeout_s=timeout_s)

    def close_session(self, reason: str = "normal") -> dict[str, Any]:
        return self._send_rpc("close_session", {"reason": reason})

    def disconnect(self) -> None:
        with self._lock:
            if self._sock:
                try:
                    self._sock.close()
                except OSError:
                    pass
                self._sock = None
