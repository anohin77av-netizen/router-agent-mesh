"""Managed attempts with durable identity, no replay, and positive stop evidence."""

from __future__ import annotations

import hashlib
import os
import re
import secrets
import sys
import threading
import time
from pathlib import Path
from subprocess import TimeoutExpired
from typing import TYPE_CHECKING, Any, Callable, Mapping, Sequence

if TYPE_CHECKING:
    from .windows_sandbox_boundary import WindowsSandboxPolicy

from .guardian import (
    atomic_json, containment_mode, finish_active_launch, public_exit_code, read_json, register_active_launch,
)
from .process_control import (
    OwnedProcess, ProcessIdentity, ProcessState, UnsupportedPlatformError, observe_process,
)
from .transport_result import QwenTransportResult
from .windows_job import inspect_named_job

_NONCE = re.compile(r"\A[a-zA-Z0-9_-]{8,128}\Z")


def _read_boundary_output(path: Path, limit: int = 1024 * 1024) -> tuple[bytes, bool]:
    try:
        with path.open("rb") as stream:
            data = stream.read(limit + 1)
    except FileNotFoundError:
        return b"", False
    return data[:limit], len(data) > limit


def _read_bytes(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except OSError:
        return b""


class ExecutionManager:
    """One explicit provider. Provider failure never retries a different launch."""

    def __init__(self, state_dir: Path, *, workspace: Path, provider: str = "direct", supervisor: Any = None) -> None:
        if provider not in {"direct", "qwen"}:
            raise ValueError("provider must be direct or qwen")
        if provider == "qwen" and supervisor is None:
            raise ValueError("qwen provider requires an explicit supervisor")
        self.state_dir = Path(state_dir).resolve()
        self.workspace = Path(workspace).resolve()
        self.provider = provider
        self.supervisor = supervisor
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.last_run_report: dict[str, Any] = {}

    def start(self) -> None:
        if self.supervisor is not None:
            self.supervisor.start()

    def stop(self, grace_s: float = 1.0) -> None:
        if self.supervisor is not None:
            self.supervisor.stop(grace_s=grace_s)

    def health_snapshot(self) -> dict[str, Any]:
        return {"state": "READY", "provider": self.provider, "workspace": str(self.workspace),
                "containment_mode": containment_mode(), "qwen_model_used": False}

    def prepare(self, task_id: str, *, nonce: str | None = None) -> dict[str, str]:
        nonce = nonce or secrets.token_hex(16)
        task_key = hashlib.sha256(task_id.encode("utf-8")).hexdigest()
        root = self.state_dir / "attempts" / task_key / nonce
        root.mkdir(parents=True, exist_ok=False)
        return {"run_dir": str(root), "nonce": nonce, "job_name": "Local\\RouterAgentMesh_" + nonce,
                "task_id": task_id, "containment_mode": containment_mode()}

    def _validate_attempt(self, attempt: dict[str, Any]) -> Path:
        nonce = attempt.get("nonce", "")
        if not isinstance(nonce, str) or not _NONCE.fullmatch(nonce):
            raise ValueError("invalid attempt nonce")
        root = Path(attempt["run_dir"]).resolve()
        attempts_root = (self.state_dir / "attempts").resolve()
        if not root.is_relative_to(attempts_root):
            raise ValueError("attempt directory escapes runtime state")
        current = root
        while current != attempts_root and current != current.parent:
            if current.is_symlink():
                target = current.resolve()
                if not target.is_relative_to(attempts_root):
                    raise ValueError("attempt directory symlink escape detected")
            current = current.parent
        if root.name != nonce or attempt.get("job_name") != "Local\\RouterAgentMesh_" + nonce:
            raise ValueError("attempt identity mismatch")
        return root

    def execute(self, argv: list[str], *, cwd: str | Path, deadline_s: float, cancel_event: threading.Event | None = None,
                on_started: Callable[..., None] | None = None,
                extra_env: Mapping[str, str] | None = None, drop_env: Sequence[str] | None = None,
                attempt: dict[str, Any] | None = None, stdin_bytes: bytes | None = None,
                sandbox_policy: WindowsSandboxPolicy | None = None, isolated: bool = False,
                clean_env: bool = False, profile_id: str | None = None) -> QwenTransportResult:
        from .launch_policy import check_launch, isolate
        check_launch(isolated=isolated)
        if os.name == "posix":
            from . import posix_containment

            has_proc: Callable[[], bool] = posix_containment._has_proc
            if not has_proc():
                raise UnsupportedPlatformError("POSIX managed execution requires /proc")
        if not isinstance(argv, list) or not argv or not all(isinstance(x, str) and "\0" not in x for x in argv):
            raise ValueError("argv must be a nonempty string list")
        if stdin_bytes is not None and not isinstance(stdin_bytes, bytes):
            raise ValueError("stdin_bytes must be bytes or None")
        from .bus_clocks import validate_budget
        eff = validate_budget(deadline_s, default_s=120.0, policy_max_s=3600.0, source="execution")
        deadline_s = eff.budget_s
        spec = None
        if sandbox_policy is not None:
            from dataclasses import replace
            from .windows_sandbox_boundary import prepare_windows_launch

            if os.name != "nt":
                raise UnsupportedPlatformError("Windows sandbox policy requires Windows")
            if Path(sandbox_policy.workspace).resolve() != self.workspace:
                raise ValueError("Sandbox workspace differs from execution workspace")
            if sandbox_policy.state_dir is not None and Path(sandbox_policy.state_dir).resolve() != self.state_dir:
                raise ValueError("Sandbox state_dir differs from execution state_dir")
            policy = replace(sandbox_policy, state_dir=self.state_dir)
            spec = prepare_windows_launch(argv, cwd, policy, extra_env=extra_env, drop_env=drop_env)
            argv, cwd = list(spec.argv), spec.cwd
            extra_env, drop_env = spec.extra_env, spec.drop_env
            deadline_s = min(deadline_s, spec.deadline_s)
        cwd = Path(cwd).resolve()
        from .allowed_roots import resolve_extra_allowed_roots
        allowed_roots = (self.workspace, *resolve_extra_allowed_roots(self.workspace, explicit_env_only=True))
        if not cwd.is_dir() or not any(cwd.is_relative_to(root) for root in allowed_roots):
            raise ValueError("execution cwd must be inside the configured workspace")
        if os.name == "nt" and len(str(cwd)) >= 248:
            # CreateProcess cannot use a cwd this long (WinError 267); fail up front with the reason.
            raise ValueError(f"execution cwd is {len(str(cwd))} chars; Windows CreateProcess limit is 247")
        if isolated:
            argv = isolate(argv, self.provider)
            extra_env = {}
        attempt = attempt or self.prepare("standalone-" + secrets.token_hex(8))
        root = self._validate_attempt(attempt)
        if any((root / name).exists() for name in ("spawn_argv.json", "guardian.claim", "result.json")):
            raise RuntimeError("attempt was already dispatched; reconcile instead of relaunching")
        try:
            (root / "dispatch.claim").touch(exist_ok=False)
        except FileExistsError as exc:
            raise RuntimeError("attempt was already dispatched; reconcile instead of relaunching") from exc

        stdin_file: str | None = None
        if stdin_bytes is not None:
            stdin_path = root / "child_stdin.bin"
            stdin_path.write_bytes(stdin_bytes)
            stdin_file = str(stdin_path)
        cfg = {"version": 1, **attempt, "argv": list(argv), "cwd": str(cwd),
               "execution_budget_s": float(deadline_s), "drop_env": list(drop_env or []),
               "env": dict(extra_env or {}), "guardian_script": str(Path(__file__).with_name("guardian.py")),
               **({"stdin_file": stdin_file} if stdin_file is not None else {})}
        if isolated or clean_env:
            cfg["clean_env"] = True
        if profile_id and not isolated:
            cfg["profile_id"] = str(profile_id)
        if spec is not None:
            from dataclasses import asdict
            cfg["job_limits"] = asdict(spec.job_limits)
            cfg["boundary_policy_digest"] = spec.policy_digest
        atomic_json(root / "spawn_argv.json", cfg)
        if (cancel_event is not None and cancel_event.is_set()) or (root / "cancel.req").exists():
            self.request_cancel(attempt)
            result = {"version": 1, "nonce": attempt["nonce"], "job_name": attempt["job_name"],
                      "outcome": "canceled", "cleanup_state": "verified", "complete_tree": True,
                      "cli_exit": None, "no_launch": True, "reason": "cancel before dispatch"}
            atomic_json(root / "result.json", result)
            report = {**attempt, **result}
            self.last_run_report = dict(report)
            return QwenTransportResult(130, b"", b"canceled before dispatch", report)
        launcher = [sys.executable, str(Path(__file__).with_name("qwen_detach_spawn.py")), str(root)]
        proc = None
        transport_error = None
        try:
            if self.provider == "direct":
                from .qwen_detach_spawn import _create_time, _launch_guardian_or_waiter
                proc = _launch_guardian_or_waiter(root, cfg)
                bootstrap = {
                    "version": 1,
                    "nonce": attempt["nonce"],
                    "job_name": attempt["job_name"],
                    "pid": int(proc.pid),
                    "create_time": int(_create_time(int(proc.pid))),
                    "started_at": time.time(),
                    "phase": "spawned",
                }
                atomic_json(root / "bootstrap.json", bootstrap)
            else:
                launched = self.supervisor.execute(launcher, cwd=cwd, deadline_s=30,
                                                   extra_env=dict(extra_env or {}), drop_env=list(drop_env or []))
                if launched.exit_code != 0:
                    transport_error = f"qwen launcher exited {launched.exit_code}"
        except Exception as exc:
            transport_error = f"{type(exc).__name__}: {exc}"
        self.last_run_report = {"execution_budget_s": deadline_s, "shell_rpc_s": 30 if self.provider == "qwen" else None,
                                "provider": self.provider, "transport_error": transport_error,
                                "run_dir": str(root), "nonce": attempt["nonce"]}
        try:
            return self.collect(attempt, cancel_event=cancel_event, on_started=on_started,
                                wait_s=float(deadline_s) + 10, transport_error=transport_error,
                                cancel_on_timeout=True)
        finally:
            if proc is not None and os.name == "posix":
                try:
                    proc.wait(timeout=0.5)
                except TimeoutExpired:
                    threading.Thread(target=proc.wait, daemon=True).start()

    def _bound_record(self, root: Path, name: str, attempt: dict[str, Any]) -> dict[str, Any] | None:
        record = read_json(root / name)
        if record is None:
            return None
        if record.get("nonce") != attempt["nonce"] or record.get("job_name") != attempt["job_name"] or record.get("version") != 1:
            raise RuntimeError("stale or invalid guardian record")
        return record

    def collect(self, attempt: dict[str, Any], *, cancel_event: threading.Event | None = None,
                on_started: Callable[..., None] | None = None, wait_s: float = 0,
                transport_error: str | None = None,
                cancel_on_timeout: bool = False) -> QwenTransportResult:
        root = self._validate_attempt(attempt)
        start_mono = time.monotonic()
        end = start_mono + max(0.0, wait_s)
        published = False
        cancel_sent = False
        handle = None
        meta = None
        result = None
        guardian_dead = False
        iters = 0
        registry_job_id: str | None = None
        try:
            while True:
                if cancel_event is not None and cancel_event.is_set() and not cancel_sent:
                    self.request_cancel(attempt)
                    cancel_sent = True
                meta = self._bound_record(root, "meta.json", attempt)
                bootstrap = None
                if meta is None:
                    bootstrap = self._bound_record(root, "bootstrap.json", attempt)
                observed_record = meta or bootstrap
                if registry_job_id is None and observed_record is not None:
                    pid = observed_record.get("pid")
                    create_time = observed_record.get("create_time")
                    job_name = observed_record.get("job_name") or attempt.get("job_name")
                    if type(pid) is int and type(create_time) is int and isinstance(job_name, str) and job_name:
                        registry_job_id = register_active_launch(
                            pid, create_time, job_name, label="mesh-execution",
                        )
                if observed_record is not None and not published:
                    identity = ProcessIdentity(observed_record["pid"], observed_record["create_time"])
                    if on_started is not None:
                        try:
                            on_started(identity.pid, identity.creation_time)
                        except Exception as exc:
                            # Never run an attempt the store could not record: cancel it and say why.
                            transport_error = f"on_started failed: {type(exc).__name__}: {exc}"
                            if not cancel_sent:
                                self.request_cancel(attempt)
                                cancel_sent = True
                    published = True
                    try:
                        handle = OwnedProcess.open(identity, can_terminate=False)
                    except Exception:
                        handle = None
                if handle is not None:
                    guardian_dead = handle.poll() is not None
                elif observed_record is not None:
                    observation = observe_process(ProcessIdentity(observed_record["pid"], observed_record["create_time"]))
                    guardian_dead = observation.state in {ProcessState.VERIFIED_EXITED, ProcessState.IDENTITY_MISMATCH}
                result = self._bound_record(root, "result.json", attempt)
                if result is not None and guardian_dead:
                    break
                if result is not None and result.get("cleanup_state") == "verified" and result.get("complete_tree") is True:
                    # Result already committed with verified tree; allow brief poll for guardian handle exit
                    if iters >= 5 or time.monotonic() >= end:
                        break
                if guardian_dead:
                    # No Job observer handle exists before verified guardian death.
                    if os.name == "nt":
                        job = inspect_named_job(attempt["job_name"], guardian_exited=True)
                    else:
                        from .posix_containment import inspect_posix_job
                        job = inspect_posix_job(attempt["job_name"], guardian_exited=True,
                                                pgid=(meta or {}).get("child_pid"))
                    empty = bool(getattr(job, "confirmed_empty", False))
                    if empty:
                        result = {"outcome": "failed", "cleanup_state": "verified", "complete_tree": True,
                                  "cli_exit": None, "reason": "guardian exited without a committed outcome"}
                        break
                if transport_error is not None and meta is None and bootstrap is None and (time.monotonic() - start_mono) >= 1.0:
                    break
                if time.monotonic() >= end:
                    break
                iters += 1
                remaining = end - time.monotonic()
                if remaining <= 0:
                    break
                if handle is not None and not guardian_dead:
                    # Interruptible kernel wait. The slice rechecks cancel_event.
                    step = min(0.05, remaining)
                    try:
                        handle.wait(timeout=step)
                    except TimeoutError:
                        pass
                    except Exception:
                        time.sleep(min(0.005, remaining))
                else:
                    step = 0.005 if iters <= 20 else (0.02 if iters <= 50 else 0.05)
                    time.sleep(min(step, remaining))
        finally:
            if handle is not None:
                handle.close()
            if sys.exc_info()[0] is not None:
                exit_code = result.get("cli_exit") if isinstance(result, dict) else None
                finish_active_launch(
                    registry_job_id,
                    outcome="failed",
                    exit_code=exit_code if type(exit_code) is int else None,
                )
        verified_result = (
            result is not None
            and result.get("cleanup_state") == "verified"
            and result.get("complete_tree") is True
        )
        if result is None or (not guardian_dead and not verified_result):
            if cancel_on_timeout:
                self.request_cancel(attempt)
                result = {"outcome": "failed", "cleanup_state": "unknown", "complete_tree": False,
                          "cli_exit": None, "reason": "reconciliation deadline reached; attempt quarantined"}
            else:
                is_running = (meta is not None or bootstrap is not None) and not guardian_dead
                result = {"outcome": "running" if is_running else "unknown",
                          "cleanup_state": "in_progress" if is_running else "unknown",
                          "complete_tree": False,
                          "cli_exit": None,
                          "reason": "in progress" if is_running else "observation pending"}
        if result.get("outcome") == "completed":
            if public_exit_code(result) != 0:
                result = {**result, "outcome": "failed", "reason": "inconsistent completion evidence"}
            elif result.get("reason") in ("cancel", "budget"):
                result = {**result, "outcome": "canceled" if result["reason"] == "cancel" else "timed_out"}
        execution = {**attempt, **result, "containment_mode": containment_mode(),
                     "guardian_exited": guardian_dead, "transport_error": transport_error}
        code = public_exit_code(result)
        self.last_run_report.update(execution)
        outcome = result.get("outcome") if isinstance(result, dict) else None
        exit_code = result.get("cli_exit") if isinstance(result, dict) else None
        finish_active_launch(
            registry_job_id,
            outcome=str(outcome) if outcome is not None else None,
            exit_code=exit_code if type(exit_code) is int else None,
            still_running=outcome == "running",
        )
        if "boundary_policy_digest" in result or (read_json(root / "spawn_argv.json") or {}).get("boundary_policy_digest"):
            out, out_cut = _read_boundary_output(root / "child_stdout.bin")
            err, err_cut = _read_boundary_output(root / "child_stderr.bin")
            execution.update(stdout_truncated=out_cut, stderr_truncated=err_cut)
            self.last_run_report.update(execution)
            return QwenTransportResult(code, out, err, execution)
        return QwenTransportResult(code, _read_bytes(root / "child_stdout.bin"),
                                   _read_bytes(root / "child_stderr.bin"), execution)

    def has_result(self, attempt: dict[str, Any]) -> bool:
        """Presence hint only. collect() validates identity and cleanup proof."""
        return (self._validate_attempt(attempt) / "result.json").is_file()

    def request_cancel(self, attempt: dict[str, Any]) -> None:
        root = self._validate_attempt(attempt)
        atomic_json(root / "cancel.req", {"version": 1, "nonce": attempt["nonce"], "requested_at": time.time()})
