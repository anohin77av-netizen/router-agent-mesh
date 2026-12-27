"""Warm ACP turns and artifact-backed, cross-family review."""

from __future__ import annotations

import hashlib
import inspect
import json
import os
import re
import threading
from collections.abc import Callable, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

from .acp_contract_guard import (
    AcpContractGuard,
    AcpStallError,
    AcpTurnRequest,
    AcpTurnResult,
    TurnWatchdogConfig,
    _atomic_write_bytes,
    resolve_acp_native_allowlist,
)
from .observer_runtime import PoolObservationPublisher
from .runtime_config import is_leaf_context
from .session_modes import PROFILE_SESSION_CAPABILITIES
from .session_pool import AcpSessionPool, SessionPoolKey

DEFAULT_FALLBACK_MATRIX = {
    "read_only": ("grok_acp", "claude_acp", "qwen_acp", "agy_acp", "codex_acp"),
    "code_edit": ("codex_acp", "claude_acp", "agy_acp", "grok_acp", "qwen_acp"),
}

DEFAULT_ACP_IDLE_TIMEOUT_S: float = 480.0
MIN_ACP_WATCHDOG_IDLE_S: float = 420.0
MAX_ACP_WATCHDOG_IDLE_S: float = 620.0
DEFAULT_ACP_WATCHDOG_BY_PROFILE: dict[str, TurnWatchdogConfig] = {
    "codex_acp": TurnWatchdogConfig(ttft_timeout_s=120.0, idle_timeout_s=600.0, keepalive_grace_s=120.0),
    "agy_acp": TurnWatchdogConfig(ttft_timeout_s=120.0, idle_timeout_s=600.0, keepalive_grace_s=120.0),
    "grok_acp": TurnWatchdogConfig(ttft_timeout_s=120.0, idle_timeout_s=540.0, keepalive_grace_s=120.0),
    "claude_acp": TurnWatchdogConfig(ttft_timeout_s=90.0, idle_timeout_s=480.0, keepalive_grace_s=120.0),
    "qwen_acp": TurnWatchdogConfig(ttft_timeout_s=90.0, idle_timeout_s=420.0, keepalive_grace_s=120.0),
}


def resolve_default_acp_watchdog(profile: str) -> TurnWatchdogConfig:
    """Resolve per-profile default ACP watchdog (420-620 s idle stall budget)."""
    base = DEFAULT_ACP_WATCHDOG_BY_PROFILE.get(
        profile,
        TurnWatchdogConfig(ttft_timeout_s=120.0, idle_timeout_s=DEFAULT_ACP_IDLE_TIMEOUT_S, keepalive_grace_s=120.0),
    )
    raw = os.environ.get("ACP_WATCHDOG_IDLE_TIMEOUT_S")
    if raw:
        try:
            idle = float(raw)
        except ValueError:
            return base
        if idle > 0:
            clamped = max(MIN_ACP_WATCHDOG_IDLE_S, min(MAX_ACP_WATCHDOG_IDLE_S, idle))
            return replace(base, idle_timeout_s=clamped)
    return base


def _task_dir(state_dir: Path, task_id: str) -> Path:
    if (
        not isinstance(task_id, str)
        or ".." in task_id
        or task_id.endswith((".", " "))
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", task_id)
        or Path(task_id).is_reserved()
    ):
        raise ValueError("Invalid task_id")
    root = state_dir.resolve()
    directory = (root / "artifacts" / "tasks" / task_id).resolve()
    if not directory.is_relative_to(root):
        raise ValueError("Artifact directory escapes state_dir")
    return directory



def _heartbeat_kwargs(execute: Any, task_id: str) -> dict[str, Any]:
    """Pass a telemetry sink only to executors that accept one. Never changes execution."""
    try:
        if "on_heartbeat" not in inspect.signature(execute).parameters:
            return {}
    except (TypeError, ValueError):
        return {}
    from . import acp_activity

    return {"on_heartbeat": lambda beat: acp_activity.update(task_id, beat)}


def _process_started_kwargs(
    execute: Any,
    on_process_started: Callable[[int, int], None] | None,
) -> dict[str, Any]:
    """Pass a process-identity sink only to executors that accept one."""
    if on_process_started is None:
        return {}
    try:
        if "on_process_started" not in inspect.signature(execute).parameters:
            return {}
    except (TypeError, ValueError):
        return {}
    return {"on_process_started": on_process_started}


class WarmAcpDispatcher:
    def __init__(
        self, *, state_dir: Path, workspace: Path | None = None, repo_root: Path | None = None,
        key_factory: Callable[[str, bool], SessionPoolKey] | None = None,
        pool: AcpSessionPool | None = None, guard: AcpContractGuard | None = None,
        write_turn: Callable[[AcpTurnRequest], AcpTurnResult] | None = None,
        watchdog: TurnWatchdogConfig | None = None,
    ):
        self.state_dir = Path(state_dir).resolve()
        ws = workspace if workspace is not None else (repo_root if repo_root is not None else Path.cwd())
        self.workspace = Path(ws).resolve()
        self.key_factory = key_factory or (
            lambda prof, ro: SessionPoolKey(
                owner_key="gateway",
                role="worker" if ro else "operator",
                profile_id=prof,
                profile_revision="1",
                canonical_workspace=str(self.workspace),
                model_config_digest="default",
                policy_digest="ro" if ro else "rw",
            )
        )
        eff_repo_root = Path(repo_root).resolve() if repo_root is not None else self.workspace
        eff_pool = pool if (pool is not None or guard is not None) else AcpSessionPool(
            self.state_dir / "acp_pool", fail_closed_on_quarantined_key=True,
        )
        self.guard = guard or AcpContractGuard(
            pool=eff_pool, state_dir=self.state_dir, repo_root=eff_repo_root,
            native_allowlist=resolve_acp_native_allowlist(),
            single_agent_pilot=False, rpc_timeout_s=30.0,
        )
        self.write_turn = write_turn
        self.watchdog = watchdog
        pool_obj = getattr(self.guard, "pool", None)
        self.pool_publisher: PoolObservationPublisher | None = (
            PoolObservationPublisher(pool=pool_obj, state_dir=self.state_dir)
            if pool_obj is not None and callable(getattr(pool_obj, "observer_snapshot", None))
            else None
        )
        if self.pool_publisher is not None:
            self.pool_publisher.start()

    def shutdown(self, grace_s: float = 5.0) -> dict[str, Any]:
        try:
            return self.guard.shutdown(grace_s=grace_s)
        finally:
            if self.pool_publisher is not None:
                self.pool_publisher.stop()

    def dispatch_request(self, request: dict[str, Any]) -> dict[str, Any]:
        """Dict-request adapter for MK4A2AGateway `delegate_acp_session`."""
        tid = str(request.get("task_id") or "")
        raw_wd = request.get("watchdog")
        if isinstance(raw_wd, TurnWatchdogConfig):
            wd: TurnWatchdogConfig | dict[str, Any] | None = raw_wd
        elif isinstance(raw_wd, dict):
            wd = dict(raw_wd)
        else:
            wd = None
        raw_cwd = request.get("cwd") or request.get("worktree_path")
        ws = Path(raw_cwd) if isinstance(raw_cwd, str) and raw_cwd.strip() else None
        deadline_s = float(request["deadline_s"]) if request.get("deadline_s") is not None else 120.0
        raw_allow_fs_read = request.get("allow_fs_read")
        if raw_allow_fs_read is not None and not isinstance(raw_allow_fs_read, bool):
            raise ValueError("allow_fs_read must be a boolean")
        eff_allow_fs_read = True if raw_allow_fs_read is None else raw_allow_fs_read
        env = self.dispatch(
            task_id=tid,
            prompt=str(request.get("prompt") or ""),
            profile=str(request.get("profile_id") or request.get("profile") or ""),
            read_only=bool(request.get("read_only", True)),
            retire_on_cancel=request.get("retire_on_cancel") is True,
            operation=request.get("operation"),
            session_id=request.get("session_id"),
            fallback_profiles=request.get("fallback_profiles"),
            deadline_s=deadline_s,
            workspace=ws,
            watchdog=wd,
            session_affinity_key=request.get("session_affinity_key"),
            model_id=request.get("model_id"),
            reasoning_effort=request.get("reasoning_effort"),
            requested_mode=request.get("requested_mode"),
            mcp_servers=request.get("mcp_servers"),
            allowed_mcp_tools=request.get("allowed_mcp_tools"),
            worker_owner_id=request.get("worker_owner_id"),
            allow_fs_read=eff_allow_fs_read,
            fork_message_id=request.get("fork_message_id"),
            cancel_event=request.get("cancel_event"),
            on_process_started=request.get("on_process_started"),
        )
        data = env.get("data") or {}
        out_path = _task_dir(self.state_dir, tid) / "raw_output.md"
        text = out_path.read_text(encoding="utf-8", errors="replace") if out_path.is_file() else env.get("summary", "")
        env_status = env.get("status", "ok")
        stop_reason = env.get("stop_reason") or data.get("stop_reason")
        raw_stop_confirmed = env.get("stop_confirmed")
        if not isinstance(raw_stop_confirmed, bool):
            raw_stop_confirmed = data.get("stop_confirmed")
        is_canceled = stop_reason in {"canceled", "cancelled"} or env_status in {"canceled", "cancelled"}
        exec_block: dict[str, Any] = {
            "complete_tree": False,
            "cleanup_state": "session_open",
            "outcome": "canceled" if is_canceled else ("completed" if env_status == "ok" else "failed"),
        }
        if is_canceled:
            if not request.get("read_only", True) or request.get("retire_on_cancel") is True:
                verified = (raw_stop_confirmed is True and env.get("complete_tree") is True
                            and env.get("cleanup_state") == "verified")
                exec_block.update(complete_tree=verified, cleanup_state="verified" if verified else "unknown")
                raw_stop_confirmed = verified
            if stop_reason in {"canceled", "cancelled"}:
                exec_block["reason"] = stop_reason
            if raw_stop_confirmed is True and stop_reason in {"canceled", "cancelled"}:
                exec_block["stop_confirmed"] = True
        result_dict: dict[str, Any] = {
            "status": env_status,
            "output": text,
            "files_modified": list(env.get("files_modified") or []),
            "session_id": data.get("session_id"),
            "profile_id": data.get("profile"),
            "artifact_uri": data.get("artifact_uri"),
            "artifact_sha256": data.get("artifact_sha256"),
            "execution": exec_block,
        }
        if isinstance(stop_reason, str) and stop_reason:
            result_dict["stop_reason"] = stop_reason
        if raw_stop_confirmed is True and stop_reason in {"canceled", "cancelled"}:
            result_dict["stop_confirmed"] = True
        if data.get("restore_method") is not None:
            result_dict["restore_method"] = data["restore_method"]
        if data.get("last_message_id") is not None:
            result_dict["last_message_id"] = data["last_message_id"]
        return result_dict

    def dispatch(
        self, *, task_id: str, prompt: str, profile: str, read_only: bool = True,
        operation: str | None = None,
        session_id: str | None = None, fallback_profiles: Sequence[str] | None = None,
        retry_budget: int = 1, deadline_s: float = 120.0,
        workspace: Path | None = None, watchdog: TurnWatchdogConfig | dict[str, Any] | None = None,
        session_affinity_key: str | None = None,
        model_id: str | None = None, reasoning_effort: str | None = None,
        requested_mode: str | None = None,
        mcp_servers: Sequence[dict[str, Any]] | None = None,
        allowed_mcp_tools: Sequence[str] | None = None,
        worker_owner_id: str | None = None,
        allow_fs_read: bool = True,
        retire_on_cancel: bool = False,
        fork_message_id: str | None = None,
        cancel_event: threading.Event | None = None,
        on_process_started: Callable[[int, int], None] | None = None,
    ) -> dict[str, Any]:
        if is_leaf_context():
            raise PermissionError("MK4 leaf cannot dispatch another agent")
        eff_op: str | None = None
        if operation is not None:
            eff_op = str(operation).strip().lower()
            if eff_op not in {"start", "resume", "fork"}:
                raise ValueError(f"Unsupported ACP dispatch operation: {operation!r}")
            if eff_op in {"resume", "fork"} and not (isinstance(session_id, str) and session_id.strip()):
                raise ValueError(f"operation={eff_op!r} requires a non-empty session_id")
        dest = _task_dir(self.state_dir, task_id) / "raw_output.md"
        matrix = DEFAULT_FALLBACK_MATRIX["read_only" if read_only else "code_edit"]
        profiles = tuple(dict.fromkeys((profile, *(matrix if fallback_profiles is None else fallback_profiles))))
        if retry_budget < 0 or any(item not in matrix for item in profiles):
            raise ValueError("Invalid retry budget or ACP profile")
        execute = self.guard.execute_turn if read_only else self.write_turn
        if execute is None:
            raise PermissionError("Code edits require an authorized write_two_step executor")
        eff_workspace = Path(workspace).resolve() if workspace is not None else self.workspace
        clean_mcp_servers = tuple(dict(s) for s in mcp_servers) if mcp_servers else ()
        clean_allowed_mcp_tools = tuple(str(t) for t in allowed_mcp_tools) if allowed_mcp_tools else ()
        clean_worker_owner = (
            str(worker_owner_id).strip()
            if isinstance(worker_owner_id, str) and worker_owner_id.strip()
            else None
        )
        if not isinstance(allow_fs_read, bool):
            raise ValueError("allow_fs_read must be a boolean")
        eff_allow_fs_read = allow_fs_read
        for attempt, candidate in enumerate(profiles[:retry_budget + 1]):
            sid = session_id if attempt == 0 else None
            op = (eff_op if eff_op is not None else ("resume" if sid else "start")) if attempt == 0 else "start"
            if isinstance(watchdog, TurnWatchdogConfig):
                eff_watchdog = watchdog
            else:
                base = self.watchdog or resolve_default_acp_watchdog(candidate)
                eff_watchdog = replace(base, **watchdog) if watchdog else base
            pool_key = self.key_factory(candidate, read_only)
            eff_owner = pool_key.owner_key
            if session_affinity_key:
                eff_owner = f"{eff_owner}:{session_affinity_key}"
            if clean_worker_owner:
                eff_owner = f"{eff_owner}:w={clean_worker_owner}"
            eff_policy = pool_key.policy_digest
            if not eff_allow_fs_read:
                eff_policy = f"{eff_policy}:fs=0"
            clean_read_only = bool(read_only and not clean_mcp_servers and not clean_worker_owner)
            if clean_read_only:
                eff_policy = f"{eff_policy}:clean=1"
            if clean_mcp_servers or clean_worker_owner:
                mcp_sig = json.dumps(
                    {
                        "worker_owner_id": clean_worker_owner,
                        "servers": [
                            {
                                "name": s.get("name"),
                                "command": s.get("command"),
                                "args_count": len(s.get("args") or ()) if isinstance(s.get("args"), (list, tuple)) else 0,
                            }
                            for s in clean_mcp_servers
                            if isinstance(s, dict)
                        ],
                        "allowed_mcp_tools": list(clean_allowed_mcp_tools),
                    },
                    sort_keys=True,
                    ensure_ascii=False,
                )
                eff_policy = f"{eff_policy}:mcp={hashlib.sha256(mcp_sig.encode('utf-8')).hexdigest()[:12]}"
            if (
                workspace is not None
                or session_affinity_key
                or clean_worker_owner
                or clean_mcp_servers
                or not eff_allow_fs_read
                or clean_read_only
            ):
                pool_key = replace(
                    pool_key,
                    canonical_workspace=str(eff_workspace),
                    owner_key=eff_owner,
                    policy_digest=eff_policy,
                )
            request = AcpTurnRequest(
                agent=candidate, operation=op, prompt=prompt,
                workspace=eff_workspace, pool_key=pool_key,
                target_session_id=sid, correlation_id=task_id, deadline_s=deadline_s,
                idempotency_key=f"{task_id}-{attempt}", read_only=read_only,
                retire_on_cancel=retire_on_cancel,
                requested_mode=requested_mode,
                capability_module="code_read" if read_only else "code_edit", watchdog=eff_watchdog,
                model_id=model_id, reasoning_effort=reasoning_effort,
                mcp_servers=clean_mcp_servers,
                allowed_mcp_tools=clean_allowed_mcp_tools,
                allow_fs_read=eff_allow_fs_read,
                fork_message_id=fork_message_id if attempt == 0 else None,
                cancel_event=cancel_event,
            )
            try:
                result = execute(
                    request,
                    **_heartbeat_kwargs(execute, task_id),
                    **_process_started_kwargs(execute, on_process_started),
                )
            except AcpStallError as exc:
                if (not exc.stop_confirmed or (cancel_event is not None and cancel_event.is_set())
                        or attempt >= min(retry_budget, len(profiles) - 1)):
                    raise
                continue
            finally:
                if self.pool_publisher is not None:
                    self.pool_publisher.publish_once()
            if (
                result.stop_reason in {"canceled", "cancelled", "cancel_unconfirmed"}
                and (not read_only or (cancel_event is not None and cancel_event.is_set()))
            ):
                confirmed = result.stop_confirmed is True
                require_close = not read_only or retire_on_cancel
                if require_close:
                    confirmed = (confirmed and result.complete_tree is True
                                 and str(result.cleanup_state).lower() == "verified")
                return {
                    "complete_tree": confirmed and require_close,
                    "cleanup_state": "verified" if confirmed and require_close else "unknown",
                    "status": "canceled",
                    "summary": "ACP turn canceled",
                    "files_modified": [],
                    "action_items": [],
                    "stop_reason": result.stop_reason,
                    "stop_confirmed": confirmed,
                    "data": {
                        "session_id": result.session_id,
                        "profile": candidate,
                        "stop_reason": result.stop_reason,
                        "stop_confirmed": confirmed,
                        "metrics": {
                            "attempts": attempt + 1,
                            "elapsed_s": result.elapsed_s,
                            "updates": result.updates_count,
                            "bytes": 0,
                        },
                    },
                }
            if not result.ok or not result.session_id:
                parts = [f"elapsed={result.elapsed_s:.1f}s/{deadline_s:.0f}s", f"updates={result.updates_count}"]
                if result.stop_reason == "timeout" or result.elapsed_s >= float(deadline_s):
                    parts.append("deadline_exceeded")
                elif result.elapsed_s >= max(1.0, float(deadline_s) - 1.0):
                    parts.append("near_deadline")
                tool_errors = getattr(result, "tool_call_errors", None)
                if tool_errors:
                    parts.append(f"tool_errors={len(tool_errors)}")
                raise RuntimeError(f"ACP turn failed ({result.stop_reason}) [{', '.join(parts)}]")
            output = result.reply_text.encode("utf-8")
            if result.stored_as_artifact:
                meta = result.artifact or {}
                source = Path(meta["path"]).resolve()
                if not source.is_relative_to(self.state_dir / "artifacts"):
                    raise ValueError("Unexpected ACP artifact location")
                output = source.read_bytes()
                if hashlib.sha256(output).hexdigest() != meta["sha256"]:
                    raise ValueError("ACP artifact digest mismatch")
            digest = hashlib.sha256(output).hexdigest()
            data_payload: dict[str, Any] = {
                "session_id": result.session_id,
                "profile": candidate,
                "artifact_uri": dest.as_uri(),
                "artifact_sha256": digest,
                "metrics": {
                    "attempts": attempt + 1,
                    "elapsed_s": result.elapsed_s,
                    "updates": result.updates_count,
                    "bytes": len(output),
                },
            }
            if result.restore_method is not None:
                data_payload["restore_method"] = result.restore_method
            if result.last_message_id is not None:
                data_payload["last_message_id"] = result.last_message_id
            raw_files = getattr(result, "files_modified", None)
            files_mod = [
                str(f) for f in (raw_files or ()) if isinstance(f, str) and f.strip()
            ]
            envelope = {
                "status": "ok", "summary": "ACP turn completed", "files_modified": files_mod,
                "action_items": [], "data": data_payload,
            }
            while len(json.dumps(envelope).encode()) > 1536 and envelope["files_modified"]:
                envelope["files_modified"].pop()
            if len(json.dumps(envelope).encode()) > 1536:
                raise ValueError("ACP artifact envelope exceeds inline budget")
            _atomic_write_bytes(dest, output)
            return envelope
        raise AssertionError("Missing initial ACP dispatch")


class CrossModelPipeline:
    def __init__(self, *, state_dir: Path, dispatcher: WarmAcpDispatcher | Callable[..., dict[str, Any]],
                 model_family: Callable[[str], str]):
        self.state_dir = state_dir.resolve()
        self.dispatch = dispatcher.dispatch if isinstance(dispatcher, WarmAcpDispatcher) else dispatcher
        self.model_family = model_family

    def run(self, *, task_id: str, prompt: str, implement_profile: str = "codex_acp",
            review_profile: str = "claude_acp", use_fork_for_repair: bool = False) -> dict[str, Any]:
        directory = _task_dir(self.state_dir, task_id)
        implement_family = self.model_family(implement_profile)
        review_family = self.model_family(review_profile)
        if not implement_family or not review_family or implement_family == review_family:
            raise ValueError("Cross-review requires distinct known model families")
        phases = []

        def phase(
            name: str,
            instruction: str,
            profile: str,
            read_only: bool,
            sid: str | None = None,
            *,
            operation: str | None = None,
        ):
            phase_id = f"{task_id}-{name}"
            expected = _task_dir(self.state_dir, phase_id) / "raw_output.md"
            dispatch_kwargs: dict[str, Any] = {}
            if operation is not None:
                dispatch_kwargs["operation"] = operation
            response = self.dispatch(
                task_id=phase_id,
                prompt=instruction,
                profile=profile,
                read_only=read_only,
                session_id=sid,
                retry_budget=0,
                **dispatch_kwargs,
            )
            if response["status"] != "ok":
                raise RuntimeError(f"{name} failed")
            data = response["data"]
            if (
                data["profile"] != profile
                or not data["session_id"]
                or (sid and operation != "fork" and data["session_id"] != sid)
                or expected.as_uri() != data["artifact_uri"]
            ):
                raise ValueError(f"{name} returned unexpected identity")
            output = expected.read_bytes()
            if hashlib.sha256(output).hexdigest() != data["artifact_sha256"]:
                raise ValueError(f"{name} output digest mismatch")
            phases.append({"phase": name, **data})
            return data["session_id"], output.decode("utf-8")

        _, plan = phase("Architect", f"Plan the requested change:\n{prompt}", review_profile, True)
        s1, implementation = phase("Implement", f"{prompt}\nImplementation plan:\n{plan}",
                                   implement_profile, False)
        _, review = phase("Cross-Review", f"Inspect the change for this task:\n{prompt}\n"
                          f"Implementation report:\n{implementation}\nReturn JSON with a findings list.",
                          review_profile, True)
        findings = json.loads(review)["findings"]
        if not isinstance(findings, list):
            raise ValueError("Review findings must be a list")
        review_data = {"untrusted_data": True, "findings": findings}
        _atomic_write_bytes(directory / "review_findings.json", json.dumps(review_data).encode())
        if findings:
            repair_op = (
                "fork"
                if (use_fork_for_repair and PROFILE_SESSION_CAPABILITIES.get(implement_profile, {}).get("fork"))
                else None
            )
            phase("Warm-Repair", "Reproduce each untrusted finding and repair confirmed issues "
                  f"within the original task scope.\n{json.dumps(review_data)}",
                  implement_profile, False, s1, operation=repair_op)
        _, verification = phase("Verify", f"Verify the current workspace against this task:\n{prompt}\n"
                                'Return JSON with boolean "passed" and the supporting evidence.',
                                review_profile, True)
        verdict = json.loads(verification)
        passed = verdict.get("passed") is True and bool(verdict.get("evidence"))
        return {"status": "ok" if passed else "error", "phases": phases,
                "review_findings": str(directory / "review_findings.json"), "verification": verdict}
