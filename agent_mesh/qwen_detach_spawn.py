"""Spawn a detached child and return without waiting.

Qwen shell aborts the command that is still running at 120 seconds. This
script is that command: it starts the real child outside the shell process
tree, writes ``meta.json``, prints a demux envelope, and exits.
"""

from __future__ import annotations

import base64
import ctypes
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path


ENVELOPE_MARKER = "__QWEN_DEMUX_ENVELOPE_V1__:"
_DETACHED_PROCESS = 0x00000008
_CREATE_NEW_PROCESS_GROUP = 0x00000200
_CREATE_BREAKAWAY_FROM_JOB = 0x01000000


def _create_time(pid: int) -> int:
    if os.name == "posix" and pid > 0:
        if not __package__:
            sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
        from agent_mesh.posix_containment import observe_posix_process
        return observe_posix_process(pid).identity.creation_time
    if os.name != "nt" or pid <= 0:
        return 0
    kernel = ctypes.windll.kernel32
    handle = kernel.OpenProcess(0x1000, False, int(pid))
    if not handle:
        return 0
    try:
        created = ctypes.c_ulonglong()
        exited = ctypes.c_ulonglong()
        kernel_time = ctypes.c_ulonglong()
        user_time = ctypes.c_ulonglong()
        ok = kernel.GetProcessTimes(
            handle,
            ctypes.byref(created),
            ctypes.byref(exited),
            ctypes.byref(kernel_time),
            ctypes.byref(user_time),
        )
        return int(created.value) if ok else 0
    finally:
        kernel.CloseHandle(handle)


def _popen(argv: list[str], cwd: str | None, env: dict[str, str], stdout: Path, stderr: Path) -> subprocess.Popen[bytes]:
    out_handle = stdout.open("wb")
    err_handle = stderr.open("wb")
    try:
        kwargs: dict[str, object] = {
            "args": argv,
            "cwd": cwd,
            "env": env,
            "stdin": subprocess.DEVNULL,
            "stdout": out_handle,
            "stderr": err_handle,
        }
        if os.name == "nt":
            flags = _DETACHED_PROCESS | _CREATE_NEW_PROCESS_GROUP
            return subprocess.Popen(creationflags=flags, **kwargs)  # type: ignore[arg-type]
        return subprocess.Popen(start_new_session=True, **kwargs)  # type: ignore[arg-type]
    finally:
        out_handle.close()
        err_handle.close()


def _emit(nonce: str, exit_code: int, stdout: bytes, stderr: bytes) -> None:
    envelope = {
        "stdout_b64": base64.b64encode(stdout).decode("ascii"),
        "stderr_b64": base64.b64encode(stderr).decode("ascii"),
        "exitCode": int(exit_code),
        "nonce": nonce,
        "sha256_stdout": hashlib.sha256(stdout).hexdigest(),
        "sha256_stderr": hashlib.sha256(stderr).hexdigest(),
    }
    sys.stdout.write(ENVELOPE_MARKER + json.dumps(envelope) + "\n")
    sys.stdout.flush()


def _wait(root: Path) -> int:
    """Detached waiter. It is not the Qwen shell RPC, so it may outlive 120s."""
    cfg = json.loads((root / "spawn_argv.json").read_text(encoding="utf-8"))
    argv = [str(part) for part in cfg.get("argv") or []]
    env = os.environ.copy()
    for key in cfg.get("drop_env") or []:
        env.pop(str(key), None)
    for key, value in (cfg.get("env") or {}).items():
        env[str(key)] = str(value)
    stdout_path = root / "child_stdout.bin"
    stderr_path = root / "child_stderr.bin"
    raw_stdin = cfg.get("stdin_file")
    stdin_ctx = None
    if isinstance(raw_stdin, str) and raw_stdin.strip():
        cand = Path(raw_stdin).resolve()
        if cand.is_relative_to(root.resolve()) and cand.is_file():
            stdin_ctx = cand.open("rb")
    try:
        with stdout_path.open("wb") as stdout, stderr_path.open("wb") as stderr:
            proc = subprocess.Popen(
                argv,
                cwd=cfg.get("cwd") or None,
                env=env,
                stdin=stdin_ctx if stdin_ctx is not None else subprocess.DEVNULL,
                stdout=stdout,
                stderr=stderr,
            )
    finally:
        if stdin_ctx is not None:
            stdin_ctx.close()
    budget_s = 0.0
    raw_budget = cfg.get("execution_budget_s")
    if raw_budget is not None:
        try:
            budget_s = float(raw_budget)
        except (TypeError, ValueError):
            budget_s = 0.0
    timed_out = False
    try:
        if budget_s > 0:
            code = proc.wait(timeout=budget_s)
        else:
            code = proc.wait()
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            proc.terminate()
            code = proc.wait(timeout=5)
        except (subprocess.TimeoutExpired, OSError):
            try:
                proc.kill()
                code = proc.wait(timeout=2)
            except (subprocess.TimeoutExpired, OSError):
                code = 1
    if timed_out and proc.poll() is None:
        (root / "survivor.txt").write_text(str(proc.pid), encoding="ascii")
        code = 1
    elif timed_out:
        code = 124
    (root / "exit_code.txt").write_text(str(int(code)), encoding="ascii")
    return int(code)


def _safe_spawn_cwd(root: Path) -> str:
    """CreateProcess rejects a cwd longer than MAX_PATH (WinError 267); long file I/O is fine."""
    text = str(root)
    if os.name != "nt" or len(text) < 240:
        return text
    return str(Path(root.anchor or os.environ.get("SystemRoot", "C:\\")))


def _launch_guardian_or_waiter(root: Path, cfg: dict) -> subprocess.Popen[bytes]:
    guardian_script = cfg.get("guardian_script")
    if guardian_script and Path(str(guardian_script)).is_file():
        # The guardian is owned, stdlib-only infrastructure and inserts its exact
        # package path itself. Skip unrelated site/user startup hooks here only;
        # the actual target's argv and Python startup behavior stay unchanged.
        argv = [sys.executable, "-S", str(guardian_script), str(root)]
    else:
        argv = [sys.executable, str(Path(__file__).resolve()), "wait", str(root)]
    kwargs: dict[str, object] = {
        "args": argv,
        "cwd": _safe_spawn_cwd(root),
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
    }
    if os.name == "nt":
        flags = _DETACHED_PROCESS | _CREATE_NEW_PROCESS_GROUP
        return subprocess.Popen(creationflags=flags, **kwargs)  # type: ignore[arg-type]
    return subprocess.Popen(start_new_session=True, **kwargs)  # type: ignore[arg-type]


def main() -> int:
    if len(sys.argv) > 1 and sys.argv[1] == "wait":
        root = Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else Path(__file__).resolve().parent
        return _wait(root)
    root = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parent
    spawn_cfg = root / "spawn_argv.json"
    if not spawn_cfg.is_file():
        _emit("0", 127, b"", b"missing spawn_argv.json\n")
        return 127
    cfg = json.loads(spawn_cfg.read_text(encoding="utf-8"))
    argv = [str(part) for part in cfg.get("argv") or []]
    nonce = str(cfg.get("nonce") or "")
    if not argv or not nonce:
        _emit(nonce or "0", 127, b"", b"detach spawn missing argv or nonce\n")
        return 127
    try:
        proc = _launch_guardian_or_waiter(root, cfg)
    except OSError as exc:
        _emit(nonce, 127, b"", f"detach spawn failed: {exc}\n".encode("utf-8", "replace"))
        return 127
    meta = {
        "version": 1,
        "nonce": nonce,
        "job_name": cfg.get("job_name", r"Local\RouterAgentMesh_" + nonce),
        "pid": int(proc.pid),
        "create_time": int(_create_time(int(proc.pid))),
        "started_at": time.time(),
    }
    temporary = root / f"meta.json.{os.getpid()}_{time.monotonic_ns()}.tmp"
    temporary.write_text(json.dumps(meta), encoding="utf-8")
    os.replace(temporary, root / "meta.json")
    _emit(nonce, 0, b"", b"")
    return 0


if __name__ == "__main__":
    sys.exit(main())
