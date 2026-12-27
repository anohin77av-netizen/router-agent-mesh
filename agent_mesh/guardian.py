"""One attempt's model-free guardian: atomic containment and local deadline.

Targets start in a Windows Job or a dedicated POSIX process group.
Only this guardian owns that Job while it is alive. Supervisors communicate
through versioned atomic records and a persistent cancellation marker.
"""

from __future__ import annotations

import argparse
import importlib
import json
import os
import re
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agent_mesh.process_control import current_process_identity  # noqa: E402
from agent_mesh.windows_job import WindowsJob  # noqa: E402

_NONCE = re.compile(r"\A[a-zA-Z0-9_-]{8,128}\Z")


_SYSTEM_ENV = frozenset("""
    PATH PATHEXT SYSTEMROOT WINDIR SYSTEMDRIVE COMSPEC PROGRAMFILES PROGRAMFILES(X86)
    PROGRAMW6432 PROGRAMDATA COMMONPROGRAMFILES COMMONPROGRAMW6432 USERPROFILE HOME HOMEDRIVE HOMEPATH
    LOCALAPPDATA APPDATA USERNAME USER USERDOMAIN OS COMPUTERNAME ALLUSERSPROFILE PUBLIC
    LANG LANGUAGE LC_ALL LC_CTYPE TERM
    TMP TEMP TMPDIR TZ NO_COLOR FORCE_COLOR SHELL XDG_CONFIG_HOME XDG_CACHE_HOME XDG_DATA_HOME
    PROCESSOR_ARCHITECTURE NUMBER_OF_PROCESSORS VIRTUAL_ENV PYTHONPATH PYTHONUTF8
    PYTHONIOENCODING PYTHONDONTWRITEBYTECODE PYTHONUNBUFFERED PIP_NO_INDEX
    SSL_CERT_FILE REQUESTS_CA_BUNDLE NODE_EXTRA_CA_CERTS NODE_OPTIONS NO_PROXY GIT_TERMINAL_PROMPT
    GCM_INTERACTIVE CUDA_PATH CUDA_HOME CUDA_VISIBLE_DEVICES PSMODULEPATH
    POWERSHELL_TELEMETRY_OPTOUT MESH_LEAF MESH_ROLE
""".split())
_CODEX_ENV = frozenset({"OPENAI_API_KEY", "CODEX_API_KEY", "CODEX_HOME", "CODEX_CONFIG", "OPENAI_BASE_URL"})
_CLAUDE_ENV = frozenset({
    "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL",
    "CLAUDE_CONFIG_DIR", "CLAUDE_CODE_SAFE_MODE", "CLAUDE_PROJECT_DIR",
    "CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CODE_GIT_BASH_PATH",
})
_QWEN_ENV = frozenset({"DASHSCOPE_API_KEY", "QWEN_API_KEY", "QWEN_HOME"})
_GROK_ENV = frozenset({"XAI_API_KEY", "GROK_API_KEY"})
_AGY_ENV = frozenset({"GEMINI_API_KEY", "GOOGLE_API_KEY"})
_CURSOR_ENV = frozenset({"CURSOR_API_KEY", "CURSOR_CONFIG_DIR"})
_DSH_ENV = frozenset({"DEEPSEEK_API_KEY", "DEEPSEEK_BASE_URL"})
_PROFILE_ENV: dict[str, frozenset[str]] = {
    "codex_acp": _CODEX_ENV, "codex": _CODEX_ENV, "codex_worker": _CODEX_ENV,
    "claude_acp": _CLAUDE_ENV, "claude": _CLAUDE_ENV, "claude_worker": _CLAUDE_ENV,
    "qwen_acp": _QWEN_ENV, "qwen": _QWEN_ENV, "qwen_worker": _QWEN_ENV,
    "grok_acp": _GROK_ENV, "grok": _GROK_ENV, "grok_worker": _GROK_ENV,
    "agy_acp": _AGY_ENV, "agy": _AGY_ENV, "agy_worker": _AGY_ENV,
    "cursor": _CURSOR_ENV, "cursor_worker": _CURSOR_ENV,
    "dsh": _DSH_ENV, "dsh_worker": _DSH_ENV,
}
_ALL_PROFILE_ENV = frozenset().union(*_PROFILE_ENV.values())
_SENSITIVE_ENV = re.compile(
    r"(?:^|_)(?:TOKEN|KEY|SECRET|PASSWORD|PASSWD|CREDENTIALS?|AUTH|COOKIE|PROXY)(?:_|$)"
    r"|^(?:SSH_|GIT_ASKPASS|GIT_CONFIG_|GH_|AWS_|AZURE_|MESH_ACP_|GPG_|GNUPGHOME)"
)


def worker_env(
    source: dict[str, str], *, profile_id: str = "", ambient: bool = True,
) -> dict[str, str]:
    """Never pass service credentials or their paths through the worker boundary."""
    allowed_router_keys = {"ROUTER_V6_DELEGATION_DEPTH", "ROUTER_BUS_HOP",
                           "ROUTER_COMPLIANCE_MODE", "ROUTER_EXECUTION_CONTRACT",
                           "ROUTER_COMPLIANCE_CANARY_AGENTS", "ROUTER_AGY_MODEL",
                           "ROUTER_WORKTREE_PATH", "ROUTER_WORKTREE_ROOT", "ROUTER_BUS_ROLE",
                           "ROUTER_HOOK_STATE_DIR", "ROUTER_BUS_AVAILABLE", "ROUTER_DELEGATION_ADVISORY",
                           "ROUTER_ACP_CLEAN_READONLY"}
    allowed = _SYSTEM_ENV | allowed_router_keys | _PROFILE_ENV.get(profile_id, frozenset())
    result = {}
    for key, value in source.items():
        name = key.upper()
        if name in allowed or (not ambient and (
            (name == "GIT_CONFIG_GLOBAL" and value == os.devnull)
            or (name == "GIT_CONFIG_NOSYSTEM" and value == "1")
        )):
            result[key] = value
        elif (not ambient and name not in _ALL_PROFILE_ENV and not _SENSITIVE_ENV.search(name)
              and not name.startswith(("ROUTER_", "MESH_STATE", "MESH_STAGE_", "SMART_ROUTER_"))):
            # Preserve explicit non-secret launcher options, never arbitrary host variables.
            result[key] = value
    return result


def _create_containment_job(job_name: str, raw_limits: dict[str, Any] | None = None) -> Any:
    if raw_limits is not None:
        from agent_mesh.windows_sandbox_boundary import WindowsJobResourceLimits

        if os.name != "nt" or not isinstance(raw_limits, dict):
            raise ValueError("Invalid Windows job configuration")
        limits = WindowsJobResourceLimits(**raw_limits)
        return WindowsJob(job_name, limits=limits)
    if os.name == "nt":
        return WindowsJob(job_name)
    from agent_mesh.posix_containment import PosixContainmentJob
    factory: Any = PosixContainmentJob
    return factory(job_name)


def containment_mode() -> str:
    return "windows_job_atomic_v1" if os.name == "nt" else "posix_pgid"


def atomic_json(path: Path, value: dict[str, Any]) -> None:
    # Keep the temporary name short even for deeply nested Windows attempt paths.
    fd, filename = tempfile.mkstemp(dir=path.parent, prefix="", suffix=".tmp")
    temporary = Path(filename)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, ensure_ascii=False, allow_nan=False)
            stream.flush()
            os.fsync(stream.fileno())
        for attempt_idx in range(6):
            try:
                os.replace(temporary, path)
                break
            except PermissionError:
                if attempt_idx == 5:
                    raise
                time.sleep(0.005 * (attempt_idx + 1))
    finally:
        if temporary.exists():
            try:
                temporary.unlink()
            except OSError:
                pass


def read_json(path: Path) -> dict[str, Any] | None:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return value if isinstance(value, dict) else None


def register_active_launch(pid: int, create_time: int, job_name: str, *, label: str) -> str | None:
    """Record a live launch in scripts.job_registry. Any failure is non-fatal."""
    try:
        pid_i = int(pid)
        create_i = int(create_time)
        name = str(job_name)
        if type(pid) is bool or type(create_time) is bool or pid_i <= 0 or create_i <= 0 or not name:
            return None
        job_registry = importlib.import_module("scripts.job_registry")

        job_id = job_registry.register(
            pid_i,
            owner="agent_mesh",
            label=label,
            creation_time_ft=create_i,
            job_name=name,
        )
        return str(job_id)
    except Exception:
        return None


def finish_active_launch(
    job_id: str | None,
    *,
    outcome: str | None,
    exit_code: int | None,
    still_running: bool = False,
) -> None:
    """Update a registry row when the launch ends. A missing module is non-fatal."""
    if not job_id or still_running:
        return
    if outcome == "completed":
        status = "completed"
    elif outcome in {"canceled", "timed_out"}:
        status = "killed"
    else:
        status = "failed"
    try:
        job_registry = importlib.import_module("scripts.job_registry")

        job_registry.mark_terminal(
            str(job_id),
            status,
            exit_code=exit_code if type(exit_code) is int else None,
        )
    except Exception:
        return


def validate_config(cfg: dict[str, Any]) -> tuple[list[str], float, str, str]:
    argv = cfg.get("argv")
    if not isinstance(argv, list) or not argv or not all(isinstance(x, str) and "\0" not in x for x in argv):
        raise ValueError("argv must be a nonempty list of strings without NUL")
    budget = cfg.get("execution_budget_s")
    from agent_mesh.bus_clocks import validate_budget
    eff = validate_budget(budget, default_s=120.0, policy_max_s=3600.0, source="guardian")
    budget = eff.budget_s
    nonce = cfg.get("nonce")
    if not isinstance(nonce, str) or not _NONCE.fullmatch(nonce):
        raise ValueError("invalid attempt nonce")
    job_name = cfg.get("job_name", "Local\\RouterAgentMesh_" + nonce)
    if not isinstance(job_name, str) or job_name != "Local\\RouterAgentMesh_" + nonce:
        raise ValueError("invalid owned job name")
    return argv, float(budget), nonce, job_name


def public_exit_code(result: dict[str, Any]) -> int:
    if result.get("cleanup_state") != "verified" or result.get("complete_tree") is not True:
        return 1
    outcome = result.get("outcome")
    if outcome == "canceled":
        return 130
    if outcome == "timed_out":
        return 124
    code = result.get("cli_exit")
    if type(code) is int:
        if outcome == "completed" and code == 0 and result.get("no_launch", False) is False:
            return 0
        if outcome == "failed" and code != 0:
            return code
    return 1


def run_guardian(root: Path) -> int:
    cfg = read_json(root / "spawn_argv.json")
    if cfg is None:
        raise ValueError("missing or invalid attempt configuration")
    argv, budget, nonce, job_name = validate_config(cfg)
    claim_path = root / "guardian.claim"
    try:
        descriptor = os.open(claim_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        # An ambiguous or expired attempt is never launched a second time.
        return 73
    with os.fdopen(descriptor, "w", encoding="ascii") as claim:
        claim.write(nonce)
        claim.flush()
        os.fsync(claim.fileno())
    identity = current_process_identity()
    result: dict[str, Any] = {"version": 1, "containment_mode": containment_mode(), "nonce": nonce, "job_name": job_name, "outcome": "failed",
              "cleanup_state": "unknown", "complete_tree": False, "cli_exit": None,
              "reason": None, "pid": identity.pid, "create_time": identity.creation_time}
    job = None
    child = None
    registry_job_id: str | None = None
    started = time.monotonic()
    try:
        if "boundary_policy_digest" in cfg:
            if not cfg.get("job_limits"):
                raise ValueError("Missing Windows job limits")
            job = _create_containment_job(job_name, cfg["job_limits"])
            result["boundary_policy_digest"] = cfg["boundary_policy_digest"]
        else:
            job = _create_containment_job(job_name)
        meta = {"version": 1, "nonce": nonce, "job_name": job_name, "pid": identity.pid,
                "create_time": identity.creation_time, "child_pid": None, "child_create_time": None,
                "phase": "ready", "containment": containment_mode(),
                "containment_mode": containment_mode(), "started_at": time.time(),
                "monotonic_started": None, "execution_budget_s": budget}
        atomic_json(root / "meta.json", meta)
        if (root / "cancel.req").exists():
            result.update(outcome="canceled", cleanup_state="verified", complete_tree=True,
                          cli_exit=130, reason="canceled before target creation", no_launch=True)
        else:
            profile_id = str(cfg.get("profile_id") or "")
            env = {} if cfg.get("clean_env") is True else worker_env(dict(os.environ), profile_id=profile_id)
            for key in cfg.get("drop_env") or []:
                env.pop(str(key), None)
            env.update({str(key): str(value) for key, value in (cfg.get("env") or {}).items()})
            if cfg.get("clean_env") is not True and (
                cfg.get("read_only") is True or env.get("ROUTER_ACP_CLEAN_READONLY") == "1"
            ):
                for existing_key in [k for k in env if k.upper() == "PYTHONDONTWRITEBYTECODE"]:
                    env.pop(existing_key, None)
                env["PYTHONDONTWRITEBYTECODE"] = "1"
            env = worker_env(env, profile_id=profile_id, ambient=False)
            stdin_path: Path | None = None
            raw_stdin = cfg.get("stdin_file")
            if isinstance(raw_stdin, str) and raw_stdin.strip():
                candidate_stdin = Path(raw_stdin).resolve()
                if not candidate_stdin.is_relative_to(root.resolve()) or not candidate_stdin.is_file():
                    raise ValueError("stdin_file must exist inside attempt run_dir")
                stdin_path = candidate_stdin
            started = time.monotonic()
            if stdin_path is not None:
                child = job.spawn(
                    argv,
                    cwd=cfg.get("cwd") or None,
                    env=env,
                    stdout_path=root / "child_stdout.bin",
                    stderr_path=root / "child_stderr.bin",
                    stdin_path=stdin_path,
                )
            else:
                child = job.spawn(
                    argv,
                    cwd=cfg.get("cwd") or None,
                    env=env,
                    stdout_path=root / "child_stdout.bin",
                    stderr_path=root / "child_stderr.bin",
                )
            meta.update(child_pid=child.identity.pid, child_create_time=child.identity.creation_time,
                        phase="running", monotonic_started=started)
            atomic_json(root / "meta.json", meta)
            registry_job_id = register_active_launch(
                int(child.identity.pid),
                int(child.identity.creation_time),
                job_name,
                label="mesh-guardian-child",
            )
            deadline = started + budget
            cause = None
            natural_code = None
            poll_idx = 0
            while True:
                natural_code = child.poll()
                if natural_code is not None:
                    break
                if (root / "cancel.req").exists():
                    cause = "cancel"
                    break
                if time.monotonic() >= deadline:
                    cause = "budget"
                    break
                poll_idx += 1
                step = 0.005 if poll_idx <= 20 else (0.02 if poll_idx <= 50 else 0.05)
                time.sleep(min(step, max(0.001, deadline - time.monotonic())))
            result["stop_requested_elapsed_s"] = time.monotonic() - started
            # Even a naturally exited CLI may have left a background child.
            if job.active_count() > 0:
                job.terminate(130 if cause == "cancel" else 124 if cause == "budget" else 1)
            confirm_until = time.monotonic() + 5.0
            while job.active_count() > 0 and time.monotonic() < confirm_until:
                time.sleep(0.02)
            empty = job.active_count() == 0
            code = child.poll()
            result.update(cli_exit=code, cleanup_state="verified" if empty else "unknown", complete_tree=empty,
                          reason=cause, execution_elapsed_s=time.monotonic() - started)
            if cause == "cancel":
                result["outcome"] = "canceled"
            elif cause == "budget":
                result["outcome"] = "timed_out"
            elif empty and natural_code == 0:
                result["outcome"] = "completed"
            if not empty:
                result["reason"] = "owned job is not confirmed empty; cleanup quarantined"
    except Exception as exc:
        result["reason"] = f"guardian {type(exc).__name__}: {exc}"
        if job is not None:
            try:
                job.terminate(1)
                confirm_until = time.monotonic() + 5.0
                while job.active_count() > 0 and time.monotonic() < confirm_until:
                    time.sleep(0.02)
                empty = job.active_count() == 0
                result.update(cleanup_state="verified" if empty else "unknown", complete_tree=empty)
            except Exception:
                pass
        elif child is None:
            # Job creation failed before the only child-creation operation.
            result.update(cleanup_state="verified", complete_tree=True, no_launch=True)
    finally:
        for resource in (child, job):
            if resource is not None:
                try:
                    resource.close()
                    errors = getattr(resource, "close_errors", ())
                    if not isinstance(errors, tuple) or not errors:
                        continue
                    detail = "; ".join(errors)
                except Exception as exc:
                    detail = type(exc).__name__
                prior = result.get("reason")
                failure = f"close {type(resource).__name__}: {detail}"
                result.update(outcome="failed", cleanup_state="unknown", complete_tree=False,
                              reason=f"{prior}; {failure}" if prior else failure)
        finish_active_launch(
            registry_job_id,
            outcome=str(result.get("outcome") or "") or None,
            exit_code=result.get("cli_exit") if type(result.get("cli_exit")) is int else None,
        )
    result["guardian_finished_at"] = time.time()
    atomic_json(root / "result.json", result)
    public_exit = public_exit_code(result)
    exit_tmp = root / "exit_code.txt.tmp"
    exit_tmp.write_text(str(public_exit), encoding="ascii")
    os.replace(exit_tmp, root / "exit_code.txt")
    return public_exit


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_dir", type=Path)
    args = parser.parse_args(argv)
    return run_guardian(args.run_dir.resolve())


if __name__ == "__main__":
    raise SystemExit(main())
