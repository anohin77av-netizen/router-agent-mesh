"""Stateless demultiplexed shell transport over local ``qwen serve``.

Implements the MK4 transport exception from ``.agents/CORE.md``:
1. ``qwen serve`` is used strictly as a local HTTP shell bridge
   (``POST /session/:id/shell`` with ``--enable-session-shell``); no model prompt
   routes are ever called.
2. Target command ``stdout``, ``stderr``, and ``exitCode`` are preserved
   for valid UTF-8 text (invalid bytes are decoded with replacement) via a Base64
   JSON demultiplexing wrapper before ``qwen serve`` combines output streams.
SHA-256 provides channel data integrity, not cryptographic source authenticity.
3. Integrity is verified by comparing the HTTP ``exitCode`` reported by
   ``qwen serve`` against the inner envelope ``exitCode``.
"""

from __future__ import annotations

import argparse
import atexit
import base64
import hashlib
import json
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from typing import Any, Mapping, TYPE_CHECKING
import urllib.error
import urllib.parse
import urllib.request

from .http_loopback import open_loopback_safe
from .transport_result import QwenTransportResult

if TYPE_CHECKING:
    from agent_mesh.qwen_serve_supervisor import QwenServeSupervisor

ENVELOPE_MARKER = "__QWEN_DEMUX_ENVELOPE_V1__:"
MAX_COMMAND_LENGTH = 8000
SAFE_PAYLOAD_THRESHOLD = 3400
ID_PATTERN = re.compile(r"\A[A-Za-z0-9_.-]{1,128}\Z")


class QwenTransportError(RuntimeError):
    """Raised when the Qwen shell transport fails or violates MK4 invariants."""


class QwenTransportIntegrityError(QwenTransportError):
    """Raised when demultiplexed stdout/stderr/exitCode integrity check fails."""



def wrap_demux_command(
    command: str | list[str],
    python_executable: str = sys.executable,
    *,
    nonce: str,
    timeout_s: float | None = None,
    cwd: str | Path | None = None,
) -> str:
    """Wrap *command* in a single-line Python demultiplexer for ``qwen serve``.

    SHA-256 provides channel data integrity, not cryptographic source authenticity.

    ``qwen serve`` merges child stdout and stderr in ``executeShellCommand``.
    This wrapper captures ``stdout`` and ``stderr`` into separate pipes before
    ``qwen serve`` sees them, emits a marked Base64 JSON envelope with SHA-256
    digests and a nonce on stdout, and exits with the child's exact return code.
    If *command* is a list of strings, it executes via ``shell=False`` to prevent
    shell metacharacter injection.
    """
    if isinstance(command, list):
        if not command:
            raise ValueError("command argv list must not be empty")
        payload = json.dumps(command)
        payload_b64 = base64.b64encode(payload.encode("utf-8")).decode("ascii")
        is_list = True
    elif isinstance(command, str):
        if not command.strip():
            raise ValueError("command must be a non-empty string")
        payload_b64 = base64.b64encode(command.encode("utf-8")).decode("ascii")
        is_list = False
    else:
        raise TypeError("command must be a str or list of str")

    nonce_val = nonce or ""
    script = (
        "import base64,hashlib,json,shutil,subprocess,sys\n"
        f"raw=base64.b64decode({payload_b64!r}).decode('utf-8')\n"
        f"is_list={is_list!r}\n"
        "if is_list:\n"
        " cmd=json.loads(raw)\n"
        " if cmd:\n"
        "  _res=shutil.which(cmd[0])\n"
        "  if _res: cmd[0]=_res\n"
        " use_shell=False\n"
        "else:\n"
        " cmd=raw\n"
        " use_shell=True\n"
        f"timeout_val={timeout_s!r}\n"
        f"target_cwd={str(cwd) if cwd is not None else None!r}\n"
        "try:\n"
        " p=subprocess.Popen(cmd,cwd=target_cwd,shell=use_shell,stdout=subprocess.PIPE,stderr=subprocess.PIPE)\n"
        "except Exception as _e:\n"
        " out,err,rc=b'',str(_e).encode('utf-8','replace'),1\n"
        "else:\n"
        " try:\n"
        "  out,err=p.communicate(timeout=timeout_val)\n"
        "  rc=p.returncode\n"
        " except subprocess.TimeoutExpired:\n"
        "  import subprocess as _sp\n"
        "  try:\n"
        "   _sp.run(['taskkill','/PID',str(p.pid),'/T','/F'],capture_output=True,timeout=5)\n"
        "  except (OSError,_sp.TimeoutExpired):\n"
        "   pass\n"
        "  if p.poll() is None: p.kill()\n"
        "  try:\n"
        "   out,err=p.communicate(timeout=2.0)\n"
        "  except subprocess.TimeoutExpired:\n"
        "   out,err=b'',b''\n"
        "  import threading\n"
        "  def _release_pipes():\n"
        "   for _pipe in (p.stdout,p.stderr):\n"
        "    try:\n"
        "     if _pipe is not None and not _pipe.closed: _pipe.close()\n"
        "    except Exception:\n"
        "     pass\n"
        "  threading.Thread(target=_release_pipes,daemon=True).start()\n"
        "  err=(err or b'') + b'\\n[qwen_shell_transport] Command timed out\\n'\n"
        "  rc=124\n"
        "out_b64=base64.b64encode(out).decode('ascii')\n"
        "err_b64=base64.b64encode(err).decode('ascii')\n"
        "h_out=hashlib.sha256(out).hexdigest()\n"
        "h_err=hashlib.sha256(err).hexdigest()\n"
        "envelope={\n"
        " 'stdout_b64':out_b64,\n"
        " 'stderr_b64':err_b64,\n"
        " 'exitCode':rc,\n"
        f" 'nonce':{nonce_val!r},\n"
        " 'sha256_stdout':h_out,\n"
        " 'sha256_stderr':h_err,\n"
        "}\n"
        f"sys.stdout.write({ENVELOPE_MARKER!r}+json.dumps(envelope)+'\\n')\n"
        "sys.stdout.flush()\n"
        "sys.exit(rc)\n"
    )
    script_b64 = base64.b64encode(script.encode("utf-8")).decode("ascii")
    return (
        f'"{python_executable}" -c "import base64;exec(base64.b64decode(\'{script_b64}\').decode(\'utf-8\'))"'
    )


def estimate_wrapped_length(
    command: str | list[str],
    python_executable: str = sys.executable,
    *,
    timeout_s: float | None = 60.0,
) -> int:
    """Return exact character length of the wrapped demux command string."""
    return len(
        wrap_demux_command(
            command,
            python_executable=python_executable,
            nonce="0" * 32,
            timeout_s=timeout_s,
        )
    )

def unwrap_demux_response(
    body: Mapping[str, Any],
    *,
    expected_nonce: str,
) -> QwenTransportResult:
    """Decode a response; SHA-256 provides channel data integrity,
    not cryptographic source authenticity.
    """
    if not isinstance(expected_nonce, str) or not expected_nonce:
        raise ValueError("expected_nonce must be a non-empty string")
    if not isinstance(body, Mapping):
        raise QwenTransportIntegrityError("Response body must be a JSON object")
    aborted = bool(body.get("aborted", False))
    outer_exit = body.get("exitCode")
    if outer_exit is None or type(outer_exit) is not int:
        raise QwenTransportIntegrityError(
            f"Response body missing strict integer 'exitCode': got {outer_exit!r}"
        )
    raw_output = body.get("output")
    if not isinstance(raw_output, str):
        if aborted:
            raise QwenTransportIntegrityError(
                f"Command was aborted by qwen serve (exitCode={outer_exit})"
            )
        raise QwenTransportIntegrityError("Response body is missing string 'output'")

    if aborted:
        raise QwenTransportIntegrityError(
            f"Command was aborted by qwen serve: exitCode={outer_exit}, output={raw_output.strip()!r}"
        )

    envelope_line: str | None = None
    for line in reversed(raw_output.splitlines()):
        stripped = line.strip()
        if stripped.startswith(ENVELOPE_MARKER):
            envelope_line = stripped[len(ENVELOPE_MARKER) :]
            break

    if envelope_line is None:
        raise QwenTransportIntegrityError(
            "Demux envelope marker not found in qwen serve output"
        )

    try:
        envelope = json.loads(envelope_line)
        inner_exit = envelope.get("exitCode")
        if inner_exit is None or type(inner_exit) is not int:
            raise ValueError(f"envelope exitCode must be int, got {inner_exit!r}")
        stdout_bytes = base64.b64decode(envelope["stdout_b64"], validate=True)
        stderr_bytes = base64.b64decode(envelope["stderr_b64"], validate=True)
    except Exception as exc:
        raise QwenTransportIntegrityError(f"Corrupted demux envelope: {exc}") from exc

    sha_out = envelope.get("sha256_stdout")
    sha_err = envelope.get("sha256_stderr")
    if not isinstance(sha_out, str) or len(sha_out) != 64:
        raise QwenTransportIntegrityError("envelope missing valid sha256_stdout")
    if not isinstance(sha_err, str) or len(sha_err) != 64:
        raise QwenTransportIntegrityError("envelope missing valid sha256_stderr")

    if hashlib.sha256(stdout_bytes).hexdigest() != sha_out:
        raise QwenTransportIntegrityError("SHA-256 mismatch on demuxed stdout")

    if hashlib.sha256(stderr_bytes).hexdigest() != sha_err:
        raise QwenTransportIntegrityError("SHA-256 mismatch on demuxed stderr")

    if expected_nonce is not None:
        actual_nonce = envelope.get("nonce", "")
        if actual_nonce != expected_nonce:
            raise QwenTransportIntegrityError(
                f"Nonce mismatch in demux envelope: expected {expected_nonce!r} vs got {actual_nonce!r}"
            )

    if outer_exit != inner_exit:
        raise QwenTransportIntegrityError(
            f"Exit code mismatch: outer={outer_exit} vs inner={inner_exit}"
        )

    return QwenTransportResult(
        exit_code=inner_exit,
        stdout_bytes=stdout_bytes,
        stderr_bytes=stderr_bytes,
    )


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class _EphemeralTransport:
    """Context manager managing a local ``qwen serve`` shell-bridge session."""

    def __init__(
        self,
        workspace: Path | str,
        *,
        port: int | None = None,
        startup_timeout_s: float = 30.0,
        request_timeout_s: float = 300.0,
        python_executable: str = sys.executable,
    ) -> None:
        self.python_executable = python_executable
        self.workspace = Path(workspace).resolve()
        self.port = port or _pick_free_port()
        self.startup_timeout_s = startup_timeout_s
        self.request_timeout_s = request_timeout_s
        self.base_url = f"http://127.0.0.1:{self.port}"
        # Per-instance bearer token: loopback is not an authorization boundary,
        # so every spawned ``qwen serve`` is locked behind its own token (MK7:
        # the value is never printed or logged).
        self._token = secrets.token_hex(24)
        self._proc: subprocess.Popen[bytes] | None = None
        self._atexit_registered = False
        self.log_path: Path = (
            Path(tempfile.gettempdir())
            / "router_qwen_transport"
            / f"qwen-serve-{self.port}-{secrets.token_hex(8)}.log"
        )
        self.session_id: str | None = None
        self.client_id: str | None = None

    def _http_json(
        self,
        method: str,
        path: str,
        body: Mapping[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> tuple[int, Any]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(self.base_url + path, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        request_headers: dict[str, str] = {
            "Authorization": f"Bearer {self._token}"
        }
        request_headers.update(headers or {})
        for key, value in request_headers.items():
            req.add_header(key, value)
        try:
            with open_loopback_safe(req, timeout=self.request_timeout_s) as resp:
                raw = resp.read()
                return resp.status, json.loads(raw.decode("utf-8") if raw else "null")
        except urllib.error.HTTPError as err:
            raw_err = err.read().decode("utf-8", "replace")
            raise QwenTransportError(
                f"HTTP {err.code} on {method} {path}: {raw_err}"
            ) from err

    def start(self) -> QwenShellTransport:
        """Start ``qwen serve`` on loopback and open a shell-capable session."""
        qwen_bin = shutil.which("qwen") or shutil.which("qwen.cmd") or "qwen"
        cmd_args = [
            qwen_bin,
            "serve",
            "--hostname",
            "127.0.0.1",
            "--port",
            str(self.port),
            "--token",
            self._token,
            "--no-web",
            "--enable-session-shell",
            "--workspace",
            str(self.workspace),
        ]
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        with self.log_path.open("ab") as log_file:
            self._proc = subprocess.Popen(
                cmd_args,
                stdout=log_file,
                stderr=log_file,
                cwd=str(self.workspace),
            )
        if not self._atexit_registered:
            atexit.register(self.close)
            self._atexit_registered = True

        try:
            deadline = time.monotonic() + self.startup_timeout_s
            healthy = False
            while time.monotonic() < deadline:
                if self._proc.poll() is not None:
                    raise QwenTransportError(
                        f"qwen serve exited prematurely with code {self._proc.returncode}"
                    )
                try:
                    health_request = urllib.request.Request(
                        f"{self.base_url}/health"
                    )
                    health_request.add_header(
                        "Authorization", f"Bearer {self._token}"
                    )
                    with open_loopback_safe(health_request, timeout=2.0):
                        healthy = True
                        break
                except Exception:
                    time.sleep(0.5)

            if not healthy:
                raise QwenTransportError(
                    f"Timed out waiting for qwen serve on {self.base_url}/health"
                )

            _, sess = self._http_json("POST", "/session", {"cwd": str(self.workspace)})
            if not isinstance(sess, Mapping):
                raise QwenTransportError(f"Invalid session response: {sess!r}")
            raw_sid = str(sess.get("sessionId") or sess.get("id") or "")
            raw_cid = str(sess.get("clientId") or "router-qwen-transport")
            if not ID_PATTERN.fullmatch(raw_sid):
                raise QwenTransportError(
                    f"Invalid sessionId format from qwen serve: {raw_sid!r}"
                )
            if not ID_PATTERN.fullmatch(raw_cid):
                raise QwenTransportError(
                    f"Invalid clientId format from qwen serve: {raw_cid!r}"
                )
            self.session_id = raw_sid
            self.client_id = raw_cid
            return self
        except Exception:
            self.close()
            raise

    def execute(
        self,
        command: str | list[str],
        *,
        timeout_s: float | None = None,
        cwd: str | Path | None = None,
    ) -> QwenTransportResult:
        """Execute *command* via ``POST /session/:id/shell`` with demultiplexing."""
        if not self.session_id or not self.client_id:
            raise QwenTransportError("Transport session is not started")
        nonce = secrets.token_hex(16)
        wrapped = wrap_demux_command(command, self.python_executable, nonce=nonce, timeout_s=timeout_s, cwd=cwd)
        if len(wrapped) > MAX_COMMAND_LENGTH:
            raise QwenTransportError(
                f"Command line exceeds Windows shell limit ({len(wrapped)} > {MAX_COMMAND_LENGTH} chars)"
            )
        quoted_sid = urllib.parse.quote(self.session_id)
        _, body = self._http_json(
            "POST",
            f"/session/{quoted_sid}/shell",
            {"command": wrapped},
            {"X-Qwen-Client-Id": self.client_id},
        )
        return unwrap_demux_response(body, expected_nonce=nonce)

    def execute_with_payload_file(
        self,
        argv_template: list[str],
        payload_text: str,
        *,
        placeholder: str = "{payload_file}",
        suffix: str = ".prompt.md",
        timeout_s: float | None = None,
        cwd: str | Path | None = None,
    ) -> QwenTransportResult:
        """Write *payload_text* into an isolated temp file inside *cwd* and run *argv_template*."""
        target_cwd = Path(cwd).resolve() if cwd is not None else self.workspace
        target_cwd.mkdir(parents=True, exist_ok=True)
        temp_name = f".mk4_payload_{secrets.token_hex(8)}{suffix}"
        temp_path = target_cwd / temp_name
        try:
            temp_path.write_text(payload_text, encoding="utf-8")
            argv = [
                part.replace(placeholder, str(temp_path)) for part in argv_template
            ]
            return self.execute(argv, timeout_s=timeout_s, cwd=target_cwd)
        finally:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass

    def close(self) -> None:
        """Terminate the local ``qwen serve`` process tree."""
        if self._proc is not None:
            pid = self._proc.pid
            try:
                subprocess.run(
                    ["taskkill", "/PID", str(pid), "/T", "/F"],
                    capture_output=True,
                    timeout=5.0,
                    check=False,
                )
            except Exception:
                pass
            try:
                self._proc.wait(timeout=5.0)
            except Exception:
                try:
                    self._proc.kill()
                    self._proc.wait(timeout=2.0)
                except Exception:
                    pass
            if self._proc.poll() is not None:
                self._proc = None

        if self._proc is None and self._atexit_registered:
            try:
                atexit.unregister(self.close)
            except Exception:
                pass
            self._atexit_registered = False

        self.session_id = None
        self.client_id = None
        try:
            self.log_path.unlink(missing_ok=True)
        except OSError:
            pass

    def __enter__(self) -> QwenShellTransport:
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class QwenShellTransport(_EphemeralTransport):
    """Unified daemon/ephemeral shell bridge; auto is restricted to this repo."""

    def __init__(self, workspace: str | Path, *, mode: str = "auto",
                 python_executable: str = sys.executable,
                 supervisor: QwenServeSupervisor | None = None,
                 timeout_s: float | None = None,
                 port: int | None = None, startup_timeout_s: float = 30.0,
                 request_timeout_s: float = 300.0) -> None:
        if mode not in ("auto", "daemon", "ephemeral"):
            raise ValueError("mode must be auto, daemon or ephemeral")
        super().__init__(workspace, port=port, startup_timeout_s=startup_timeout_s,
                         request_timeout_s=request_timeout_s,
                         python_executable=python_executable)
        self.mode = mode
        self.timeout_s = timeout_s
        self.supervisor = supervisor
        self._using_daemon = False
        self._started = False
        self._allow_daemon = self.workspace.is_relative_to(PROJECT_ROOT.resolve())

    def _daemon(self):
        if self.supervisor is None:
            from agent_mesh.qwen_serve_supervisor import QwenServeSupervisor
            self.supervisor = QwenServeSupervisor()
            self.supervisor.status()  # Attach an existing daemon, never spawn here.
        return self.supervisor

    def _fallback(self) -> None:
        print("qwen daemon unavailable; falling back to ephemeral", file=sys.stderr)
        self._using_daemon = False
        super().start()
        self._started = True

    def start(self) -> QwenShellTransport:
        if self._started:
            return self
        if self.mode == "daemon" or (self.mode == "auto" and self._allow_daemon):
            from agent_mesh.qwen_serve_supervisor import SupervisorState
            try:
                sup = self._daemon()
                if sup.state is not SupervisorState.READY:
                    raise QwenTransportError("supervisor is not READY")
                self._using_daemon = True
                self._started = True
                return self
            except Exception:
                if self.mode == "daemon":
                    raise QwenTransportError("daemon unavailable") from None
                self._fallback()
                return self
        super().start()
        self._started = True
        return self

    def execute(
        self,
        command: str | list[str],
        *,
        timeout_s: float | None = None,
        cwd: str | Path | None = None,
    ) -> QwenTransportResult:
        deadline = self.timeout_s if timeout_s is None else timeout_s
        target_cwd = Path(cwd).resolve() if cwd is not None else self.workspace
        if self._using_daemon:
            if not isinstance(command, list):
                raise QwenTransportError("daemon commands must be argv lists")
            from agent_mesh.qwen_serve_supervisor import SupervisorState, QwenServerUnavailable
            sup = self._daemon()
            if sup.state is not SupervisorState.READY:
                # Pre-dispatch unavailability: the command was never handed to
                # the daemon, so re-executing it on an ephemeral server cannot
                # duplicate a side effect.
                if self.mode != "auto":
                    raise QwenServerUnavailable("daemon unavailable")
                self._fallback()
                return super().execute(command, timeout_s=deadline, cwd=target_cwd)
            # Past this point ``sup.execute`` may already have dispatched the
            # command before the socket died. A QwenServerUnavailable raised
            # from here must propagate: replaying it on an ephemeral server
            # would run the command twice.
            return sup.execute(command, cwd=target_cwd,
                               deadline_s=deadline if deadline is not None else self.request_timeout_s)
        return super().execute(command, timeout_s=deadline, cwd=target_cwd)

    def execute_with_payload_file(
        self,
        argv_template: list[str],
        payload_text: str,
        *,
        placeholder: str = "{payload_file}",
        suffix: str = ".prompt.md",
        timeout_s: float | None = None,
        cwd: str | Path | None = None,
    ) -> QwenTransportResult:
        """Write *payload_text* into an isolated temp file inside *cwd* and run *argv_template*."""
        target_cwd = Path(cwd).resolve() if cwd is not None else self.workspace
        target_cwd.mkdir(parents=True, exist_ok=True)
        temp_name = f".mk4_payload_{secrets.token_hex(8)}{suffix}"
        temp_path = target_cwd / temp_name
        try:
            temp_path.write_text(payload_text, encoding="utf-8")
            argv = [
                part.replace(placeholder, str(temp_path)) for part in argv_template
            ]
            return self.execute(argv, timeout_s=timeout_s, cwd=target_cwd)
        finally:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass

    def close(self) -> None:
        if not self._using_daemon:
            super().close()
        self._started = False
        self._using_daemon = False


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "supervisor":
        from agent_mesh.qwen_serve_supervisor import main as supervisor_main
        return supervisor_main(argv[1:])
    parser = argparse.ArgumentParser(
        description="Execute a leaf CLI command through qwen serve shell transport."
    )
    parser.add_argument("--mode", choices=("auto", "daemon", "ephemeral"), default="auto")
    parser.add_argument(
        "--workspace",
        default=".",
        help="Workspace directory registered with qwen serve.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit JSON {exitCode, stdout, stderr, stdout_b64, stderr_b64} on stdout.",
    )
    parser.add_argument("--exit-with-code", action="store_true", help="Return the command exit code instead of transport success (0).")
    parser.add_argument("--shell", action="store_true", help="Execute command text through the shell.")
    parser.add_argument(
        "command",
        nargs=argparse.REMAINDER,
        help="Command to execute (after '--').",
    )
    args = parser.parse_args(argv)
    cmd_parts = list(args.command)
    if cmd_parts and cmd_parts[0] == "--":
        cmd_parts = cmd_parts[1:]
    if not cmd_parts:
        parser.error("A command is required after '--'")
    command_target: str | list[str] = " ".join(cmd_parts) if args.shell else cmd_parts
    if args.shell and not command_target.strip():
        parser.error("A command is required after '--'")

    try:
        with QwenShellTransport(args.workspace, mode=args.mode) as transport:
            res = transport.execute(command_target)
    except Exception as exc:
        print(f"qwen shell transport failed: {exc}", file=sys.stderr)
        return 70

    if args.json:
        payload = (
            json.dumps(
                {
                    "exitCode": res.exit_code,
                    "stdout": res.stdout,
                    "stderr": res.stderr,
                    "stdout_b64": res.stdout_b64,
                    "stderr_b64": res.stderr_b64,
                },
                ensure_ascii=False,
            )
            + "\n"
        ).encode("utf-8")
        sys.stdout.buffer.write(payload)
        sys.stdout.buffer.flush()
        return res.exit_code if args.exit_with_code else 0

    if res.stdout_bytes:
        sys.stdout.buffer.write(res.stdout_bytes)
        sys.stdout.buffer.flush()
    if res.stderr_bytes:
        sys.stderr.buffer.write(res.stderr_bytes)
        sys.stderr.buffer.flush()
    return res.exit_code if args.exit_with_code else 0


if __name__ == "__main__":
    raise SystemExit(main())
