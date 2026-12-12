from __future__ import annotations

import base64
import hashlib
import json
import os
import pathlib
import secrets
import sys
from dataclasses import dataclass
from typing import Any, Dict, Optional, Sequence

MAX_COMMAND_CHARS = 8000
DEFAULT_MAX_OUTPUT_BYTES = 1024 * 1024  # 1 MiB

# Raw wrapper script executed via `python -c <WRAPPER> <b64_payload>`.
# Uses only single-line literals and raw escapes; compiled at import time as a guard.
_DEMUX_WRAPPER_SCRIPT = r"""
import base64, ctypes, hashlib, json, os, pathlib, subprocess, sys, time

def _proc_create_time(pid):
    if os.name == "nt":
        try:
            k32 = ctypes.windll.kernel32
            h = k32.OpenProcess(0x1000, False, int(pid))
            if not h:
                return 0.0
            try:
                c, e, k, u = ctypes.c_ulonglong(), ctypes.c_ulonglong(), ctypes.c_ulonglong(), ctypes.c_ulonglong()
                if k32.GetProcessTimes(h, ctypes.byref(c), ctypes.byref(e), ctypes.byref(k), ctypes.byref(u)):
                    return float(c.value)
            finally:
                k32.CloseHandle(h)
        except Exception:
            return 0.0
    else:
        try:
            stat = pathlib.Path(f"/proc/{int(pid)}/stat").read_text()
            rparen = stat.rfind(")")
            fields = stat[rparen + 2:].split()
            return float(fields[19])
        except Exception:
            return 0.0
    return 0.0

cfg = json.loads(base64.urlsafe_b64decode(sys.argv[1].encode("ascii")).decode("utf-8"))
nonce = cfg["nonce"]
argv = cfg["argv"]
shell = bool(cfg.get("shell", False))
cwd = cfg.get("cwd") or None
timeout_s = float(cfg.get("timeout_s", 300.0))
max_bytes = int(cfg.get("max_output_bytes", 1048576))
run_dir = cfg.get("run_dir")
extra_env = cfg.get("env") or {}

env = os.environ.copy()
for k, v in extra_env.items():
    env[str(k)] = str(v)

t0 = time.monotonic()
timed_out = False
exit_code = -1
out_bytes = b""
err_bytes = b""
out_total = 0
err_total = 0

if run_dir:
    rpath = pathlib.Path(run_dir)
    rpath.mkdir(parents=True, exist_ok=True)
    stdout_path = rpath / "stdout.log"
    stderr_path = rpath / "stderr.log"
    meta_path = rpath / "meta.json"
else:
    rpath = None

try:
    if rpath:
        with open(stdout_path, "wb") as fout, open(stderr_path, "wb") as ferr:
            proc = subprocess.Popen(
                argv if not shell else argv[0],
                shell=shell,
                cwd=cwd,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=fout,
                stderr=ferr,
                start_new_session=(os.name != "nt"),
            )
            meta = {
                "pid": proc.pid,
                "create_time": _proc_create_time(proc.pid),
                "nonce": nonce,
                "started_at": time.time(),
                "argv": argv,
            }
            meta_path.write_text(json.dumps(meta), encoding="utf-8")
            try:
                exit_code = proc.wait(timeout=timeout_s)
            except subprocess.TimeoutExpired:
                timed_out = True
                exit_code = 124
                try:
                    if os.name == "nt":
                        subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
                    else:
                        import signal
                        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except Exception:
                    proc.kill()
                try:
                    proc.wait(timeout=3)
                except Exception:
                    pass
        raw_out = stdout_path.read_bytes() if stdout_path.exists() else b""
        raw_err = stderr_path.read_bytes() if stderr_path.exists() else b""
    else:
        proc = subprocess.Popen(
            argv if not shell else argv[0],
            shell=shell,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            raw_out, raw_err = proc.communicate(timeout=timeout_s)
            exit_code = proc.returncode
        except subprocess.TimeoutExpired:
            timed_out = True
            exit_code = 124
            proc.kill()
            try:
                raw_out, raw_err = proc.communicate(timeout=3)
            except Exception:
                raw_out, raw_err = b"", b""
            if not raw_err:
                raw_err = b"Command timed out\n"
except Exception as exc:
    raw_out = b""
    raw_err = f"Wrapper spawn error: {exc}\n".encode("utf-8", errors="replace")
    exit_code = 127

out_total = len(raw_out)
err_total = len(raw_err)
out_trunc = out_total > max_bytes
err_trunc = err_total > max_bytes
out_bytes = raw_out[:max_bytes]
err_bytes = raw_err[:max_bytes]

env_obj = {
    "nonce": nonce,
    "exitCode": int(exit_code),
    "timedOut": bool(timed_out),
    "durationMs": int((time.monotonic() - t0) * 1000),
    "stdoutB64": base64.b64encode(out_bytes).decode("ascii"),
    "stderrB64": base64.b64encode(err_bytes).decode("ascii"),
    "stdoutSha256": hashlib.sha256(out_bytes).hexdigest(),
    "stderrSha256": hashlib.sha256(err_bytes).hexdigest(),
    "stdoutTotalBytes": out_total,
    "stderrTotalBytes": err_total,
    "stdoutTruncated": out_trunc,
    "stderrTruncated": err_trunc,
}
sys.stdout.write(f"\n__MK4_BEGIN_{nonce}__\n" + json.dumps(env_obj) + f"\n__MK4_END_{nonce}__\n")
sys.stdout.flush()
""".strip()

# Guard: verify wrapper compiles at module import time so escaping bugs can never slip in.
compile(_DEMUX_WRAPPER_SCRIPT, "<_DEMUX_WRAPPER_SCRIPT>", "exec")


@dataclass(frozen=True)
class DemuxResult:
    nonce: str
    exit_code: int
    stdout: str
    stderr: str
    stdout_bytes: bytes
    stderr_bytes: bytes
    duration_ms: int
    timed_out: bool = False
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    stdout_total_bytes: int = 0
    stderr_total_bytes: int = 0


class DemuxIntegrityError(RuntimeError):
    """Raised when the MK4 envelope is missing, forged, or corrupted."""


def wrap_demux_command(
    command: Sequence[str] | str,
    nonce: Optional[str] = None,
    *,
    shell: bool = False,
    cwd: Optional[str | pathlib.Path] = None,
    timeout_s: float = 300.0,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
    run_dir: Optional[str | pathlib.Path] = None,
    env: Optional[Dict[str, str]] = None,
    python_executable: Optional[str] = None,
) -> tuple[str, str]:
    """Build a command string (<8000 chars) that invokes the compiled MK4 demux wrapper."""
    if isinstance(command, str):
        if not shell:
            raise TypeError("String command requires shell=True; pass an argv sequence otherwise.")
        argv_list = [command]
    else:
        if not command:
            raise ValueError("argv sequence must not be empty")
        argv_list = [str(x) for x in command]

    real_nonce = nonce or secrets.token_hex(12)
    payload_dict: Dict[str, Any] = {
        "nonce": real_nonce,
        "argv": argv_list,
        "shell": bool(shell),
        "cwd": str(cwd) if cwd is not None else None,
        "timeout_s": float(timeout_s),
        "max_output_bytes": int(max_output_bytes),
        "run_dir": str(run_dir) if run_dir is not None else None,
        "env": dict(env) if env else None,
    }
    b64_cfg = base64.urlsafe_b64encode(
        json.dumps(payload_dict, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")

    py_exe = python_executable or sys.executable or "python"
    script_b64 = base64.b64encode(_DEMUX_WRAPPER_SCRIPT.encode("utf-8")).decode("ascii")
    bootstrap = f"import base64;exec(base64.b64decode('{script_b64}').decode('utf-8'))"

    if os.name == "nt":
        cmd_str = f'"{py_exe}" -c "{bootstrap}" {b64_cfg}'
    else:
        import shlex
        cmd_str = f"{shlex.quote(py_exe)} -c {shlex.quote(bootstrap)} {shlex.quote(b64_cfg)}"

    if len(cmd_str) > MAX_COMMAND_CHARS:
        raise ValueError(
            f"Wrapped command length ({len(cmd_str)}) exceeds Qwen shell limit ({MAX_COMMAND_CHARS})"
        )
    return cmd_str, real_nonce


def unwrap_demux_output(raw_combined_output: str, expected_nonce: str) -> DemuxResult:
    """Extract and cryptographically verify the MK4 JSON envelope from merged output."""
    if not expected_nonce:
        raise ValueError("expected_nonce is required")
    begin_marker = f"__MK4_BEGIN_{expected_nonce}__"
    end_marker = f"__MK4_END_{expected_nonce}__"

    b_idx = raw_combined_output.find(begin_marker)
    if b_idx == -1:
        preview = raw_combined_output[:300].replace("\n", "\\n")
        raise DemuxIntegrityError(
            f"MK4 begin marker not found for nonce={expected_nonce}. Raw preview: {preview}"
        )
    e_idx = raw_combined_output.find(end_marker, b_idx + len(begin_marker))
    if e_idx == -1:
        raise DemuxIntegrityError(f"MK4 end marker not found for nonce={expected_nonce}")

    json_body = raw_combined_output[b_idx + len(begin_marker) : e_idx].strip()
    try:
        data = json.loads(json_body)
    except json.JSONDecodeError as exc:
        raise DemuxIntegrityError(f"Corrupted MK4 envelope JSON: {exc}") from exc

    if data.get("nonce") != expected_nonce:
        raise DemuxIntegrityError("Envelope nonce mismatch")

    stdout_bytes = base64.b64decode(data["stdoutB64"].encode("ascii"))
    stderr_bytes = base64.b64decode(data["stderrB64"].encode("ascii"))

    if hashlib.sha256(stdout_bytes).hexdigest() != data.get("stdoutSha256"):
        raise DemuxIntegrityError("stdout SHA-256 integrity check failed")
    if hashlib.sha256(stderr_bytes).hexdigest() != data.get("stderrSha256"):
        raise DemuxIntegrityError("stderr SHA-256 integrity check failed")

    return DemuxResult(
        nonce=expected_nonce,
        exit_code=int(data["exitCode"]),
        stdout=stdout_bytes.decode("utf-8", errors="replace"),
        stderr=stderr_bytes.decode("utf-8", errors="replace"),
        stdout_bytes=stdout_bytes,
        stderr_bytes=stderr_bytes,
        duration_ms=int(data.get("durationMs", 0)),
        timed_out=bool(data.get("timedOut", False)),
        stdout_truncated=bool(data.get("stdoutTruncated", False)),
        stderr_truncated=bool(data.get("stderrTruncated", False)),
        stdout_total_bytes=int(data.get("stdoutTotalBytes", len(stdout_bytes))),
        stderr_total_bytes=int(data.get("stderrTotalBytes", len(stderr_bytes))),
    )