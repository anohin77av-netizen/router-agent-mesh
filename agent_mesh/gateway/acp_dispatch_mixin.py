"""ACP session dispatch, pipelines and async task waiting"""

from __future__ import annotations


from collections.abc import Callable
import asyncio
from agent_mesh.gateway.acceptance_gate import gate_of, gated
from functools import partial
import hashlib
import importlib
import json
import os
from pathlib import Path
import re
import secrets
import sys
import threading
import time
from typing import Any

from agent_mesh.bus_clocks import MAX_EXECUTION_BUDGET_S
from agent_mesh.bus_config import write_private_file
from agent_mesh.events import redact_secrets
from agent_mesh.worker_telemetry import WorkerRun, observe_acp
from agent_mesh.verification import WorktreeLease, verify_tests
from agent_mesh.bus_lifecycle import (
    authorize,
)
from agent_mesh.qwen_serve_supervisor import (
    QwenTransportError,
)
from agent_mesh.gateway.constants import (
    _ACP_SESSION_SKILL,
    _PIPELINE_SKILL,
    _PIPELINE_NAMES,
    _ACP_PROFILES,
    _ACP_VALID_OPERATIONS,
    _ACP_VALID_REASONING_EFFORTS,
    _ACP_SUMMARY_MAX_BYTES,
    _ACP_MAX_FALLBACKS,
    _ACP_SAFE_TASK_DIR_RE,
    _ACP_WORKER_OWNER_RE,
    _ACP_BOARD_MCP_TOOLS,
    _ACP_READ_MCP_TOOLS,
    _WAIT_ANY_MAX_IDS,
    _WAIT_ANY_TERMINAL_STATES,
    AGENT_ARGV_TEMPLATES,
)
from agent_mesh.gateway.cli_options import (
    _trim_utf8,
    _clean_opt_str,
    _bounded_float,
    wait_any_timeout,
)
from agent_mesh.gateway.jsonrpc_router import (
    _rpc_error,
    _as_int,
)


class AcpDispatchMixin:
    """Mixin for MK4A2AGateway: ACP session dispatch, pipelines and async task waiting."""


    # ------------------------------------------------------------------
    # delegate_acp_session (A2A skill)
    # ------------------------------------------------------------------
    def _normalize_acp_session_payload(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Validate a ``delegate_acp_session`` payload. Raises ValueError (-> -32602)."""
        profile_id = payload.get("profile_id")
        if not isinstance(profile_id, str) or profile_id not in _ACP_PROFILES:
            raise ValueError(f"profile_id must be one of {sorted(_ACP_PROFILES)}")
        prompt = payload.get("prompt")
        if not isinstance(prompt, str) or not prompt.strip():
            raise ValueError("delegate_acp_session requires a non-empty 'prompt'")
        mode = payload.get("mode", "sync")
        if mode not in {"sync", "async"}:
            raise ValueError("mode must be 'sync' or 'async'")
        read_only = payload.get("read_only", True)
        if not isinstance(read_only, bool):
            raise ValueError("read_only must be a boolean")
        raw_allow_fs_read = payload.get("allow_fs_read")
        if raw_allow_fs_read is not None and not isinstance(raw_allow_fs_read, bool):
            raise ValueError("allow_fs_read must be a boolean")
        allow_fs_read = True if raw_allow_fs_read is None else raw_allow_fs_read
        deadline_s = _bounded_float(
            payload.get("deadline_s"), "deadline_s",
            default=120.0, low=1e-3, high=float(MAX_EXECUTION_BUDGET_S),
        )
        session_id = _clean_opt_str(payload.get("session_id"), "session_id")
        raw_op = payload.get("operation")
        operation: str | None = None
        if raw_op is not None:
            if not isinstance(raw_op, str) or raw_op.strip().lower() not in _ACP_VALID_OPERATIONS:
                raise ValueError(f"operation must be one of {sorted(_ACP_VALID_OPERATIONS)}")
            operation = raw_op.strip().lower()
            if operation in {"resume", "fork"} and not session_id:
                raise ValueError(f"operation={operation!r} requires a non-empty 'session_id'")
        fork_message_id = _clean_opt_str(payload.get("fork_message_id"), "fork_message_id", max_len=256)
        if fork_message_id is not None:
            if operation != "fork":
                raise ValueError("fork_message_id is only valid with operation='fork'")
            if not re.fullmatch(r"[A-Za-z0-9._:@/\-]+", fork_message_id):
                raise ValueError("fork_message_id contains invalid characters")
        model_id = _clean_opt_str(payload.get("model_id"), "model_id")
        requested_mode = _clean_opt_str(payload.get("requested_mode"), "requested_mode")
        reasoning_effort = _clean_opt_str(payload.get("reasoning_effort"), "reasoning_effort")
        if reasoning_effort is not None:
            reasoning_effort = reasoning_effort.lower()
            if reasoning_effort not in _ACP_VALID_REASONING_EFFORTS:
                raise ValueError(
                    f"reasoning_effort must be one of {sorted(_ACP_VALID_REASONING_EFFORTS)}"
                )
        affinity = _clean_opt_str(payload.get("session_affinity_key"), "session_affinity_key")
        context_pack_uri = _clean_opt_str(payload.get("context_pack_uri"), "context_pack_uri", max_len=2048)
        if context_pack_uri != payload.get("context_pack_uri"):
            raise ValueError("invalid context URI")
        raw_fallbacks = payload.get("fallback_profiles")
        fallbacks: list[str] = []
        if raw_fallbacks is not None:
            if not isinstance(raw_fallbacks, list) or len(raw_fallbacks) > _ACP_MAX_FALLBACKS:
                raise ValueError(f"fallback_profiles must be a list of at most {_ACP_MAX_FALLBACKS} profiles")
            for item in raw_fallbacks:
                if not isinstance(item, str) or item not in _ACP_PROFILES:
                    raise ValueError(f"fallback profile must be one of {sorted(_ACP_PROFILES)}")
                if item != profile_id and item not in fallbacks:
                    fallbacks.append(item)
        watchdog = payload.get("watchdog")
        if watchdog is not None and not isinstance(watchdog, dict):
            raise ValueError("watchdog must be an object")
        raw_wt = payload.get("worktree_path")
        worktree_path: str | None = None
        if raw_wt is not None:
            if not isinstance(raw_wt, str) or not raw_wt.strip() or "\0" in raw_wt:
                raise ValueError("worktree_path must be a non-empty string")
            try:
                resolved = self._validate_cwd(raw_wt)
            except QwenTransportError as exc:
                raise ValueError(str(exc)) from exc
            worktree_path = str(resolved)
        if not read_only:
            # Write sessions run only inside an isolated .worktrees/T_<id> tree.
            if worktree_path is None:
                raise ValueError("WORKTREE_SCOPE_INVALID: read_only=False requires worktree_path")
            wt_path = Path(worktree_path)
            in_worktrees = any(
                wt_path.is_relative_to(root) and ".worktrees" in wt_path.relative_to(root).parts
                for root in self._allowed_workspace_roots(explicit_env_only=True)
            )
            if not in_worktrees:
                raise ValueError(
                    "WORKTREE_SCOPE_INVALID: read_only=False requires an isolated .worktrees/<task> path"
                )
        if any(k in payload for k in ("mcp_servers", "mcpServers", "gateway_url", "session_meta", "_meta")):
            raise ValueError("mcp_servers, gateway_url, and session_meta/_meta overrides are not allowed in delegate_acp_session")
        raw_board_mcp = payload.get("board_mcp")
        if raw_board_mcp is not None and not isinstance(raw_board_mcp, bool):
            raise ValueError("board_mcp must be a boolean")
        release_after_turn = payload.get("release_after_turn", False)
        if not isinstance(release_after_turn, bool):
            raise ValueError("release_after_turn must be a boolean")
        raw_read_tools_mcp = payload.get("read_tools_mcp")
        if raw_read_tools_mcp is not None and not isinstance(raw_read_tools_mcp, bool):
            raise ValueError("read_tools_mcp must be a boolean")
        worker_owner_id = _clean_opt_str(payload.get("worker_owner_id"), "worker_owner_id", max_len=64)
        if worker_owner_id is not None:
            if not _ACP_WORKER_OWNER_RE.fullmatch(worker_owner_id):
                raise ValueError("worker_owner_id must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
            if self._collides_with_non_worker_owner(worker_owner_id):
                raise ValueError("worker_owner_id cannot collide with non-worker principal owner_id")
        if raw_board_mcp is False and raw_read_tools_mcp is not True and worker_owner_id is not None:
            raise ValueError("board_mcp=False cannot be combined with worker_owner_id")
        board_mcp = bool(raw_board_mcp) if raw_board_mcp is not None else (
            worker_owner_id is not None and raw_read_tools_mcp is not True
        )
        read_tools_mcp = allow_fs_read and raw_read_tools_mcp is True
        normalized = dict(payload)
        normalized.update(
            skill=_ACP_SESSION_SKILL,
            profile_id=profile_id,
            prompt=prompt,
            mode=mode,
            read_only=read_only,
            allow_fs_read=allow_fs_read,
            deadline_s=deadline_s,
            fallback_profiles=fallbacks,
            board_mcp=board_mcp,
            release_after_turn=release_after_turn,
            read_tools_mcp=read_tools_mcp,
        )
        for key, val in (
            ("operation", operation),
            ("session_id", session_id),
            ("fork_message_id", fork_message_id),
            ("model_id", model_id),
            ("reasoning_effort", reasoning_effort),
            ("requested_mode", requested_mode),
            ("session_affinity_key", affinity),
            ("context_pack_uri", context_pack_uri),
            ("worktree_path", worktree_path),
            ("watchdog", watchdog),
            ("worker_owner_id", worker_owner_id),
        ):
            if val is None:
                normalized.pop(key, None)
            else:
                normalized[key] = val
        from agent_mesh.task_kit import assignment
        assignment(normalized)
        return normalized

    def _collides_with_non_worker_owner(self, candidate: str) -> bool:
        return candidate in self.token_registry.non_worker_owner_ids()

    def _ensure_acp_worker_mcp_server(
        self,
        *,
        worker_owner_id: str,
        workspace: str | None = None,
        board_mcp: bool = True,
        read_tools_mcp: bool = False,
        profile_binding: str = "",
    ) -> dict[str, Any]:
        if not self.gateway_url:
            raise ValueError("gateway_url is not configured for worker MCP")
        with self._acp_worker_tokens_lock:
            cached = self._acp_worker_tokens.get(worker_owner_id)
            if cached is not None:
                tok, token_path = cached
                if not token_path.is_file():
                    write_private_file(token_path, tok)
            else:
                tok = secrets.token_urlsafe(32)
                self.token_registry.add_token("worker", tok, owner_id=worker_owner_id)
                digest = hashlib.sha256(worker_owner_id.encode("utf-8")).hexdigest()[:24]
                token_path = (
                    Path(self.state_dir).resolve()
                    / "credentials"
                    / "acp_workers"
                    / f"{digest}.token"
                )
                write_private_file(token_path, tok)
                self._acp_worker_tokens[worker_owner_id] = (tok, token_path)
            policy = getattr(getattr(self, "contract_hook", None), "stage_kit_policy", None)
            if callable(getattr(policy, "bind_worker_profile", None)):
                policy.bind_worker_profile(worker_owner_id, profile_binding)
        server_name = "router-bus-board" if board_mcp else "router-bus-read"
        args = [
            "-B",
            "-m",
            "agent_mesh.router_bus_mcp_bridge",
            "--workspace",
            str(self.repo_root),
            "--state-dir",
            str(Path(self.state_dir).resolve()),
            "--gateway-url",
            self.gateway_url,
            "--role",
            "worker",
            "--token-file",
            str(token_path),
        ]
        if workspace:
            args.extend(["--worktree-path", str(workspace)])
        if board_mcp:
            args.append("--board-only")
        if read_tools_mcp:
            args.extend(["--read-tools", "--mcp-view", "full"])
        return {
            "name": server_name,
            "command": sys.executable,
            "args": args,
            "env": [
                {"name": "PYTHONPATH", "value": str(Path(__file__).resolve().parents[2])},
                {"name": "MESH_ROLE", "value": "worker"},
                {"name": "MESH_LEAF", "value": "1"},
                {"name": "ROUTER_V6_DELEGATION_DEPTH", "value": "1"},
            ],
        }

    @staticmethod
    def _load_default_acp_dispatcher(repo_root: Path, state_dir: Path) -> Any:
        """Lazily build ``WarmAcpDispatcher`` if the module is importable; else None."""
        cls = None
        for mod_name in ("agent_mesh.acp_pipeline_orchestrator", "acp_pipeline_orchestrator"):
            try:
                module = importlib.import_module(mod_name)
            except ImportError:
                continue
            cls = getattr(module, "WarmAcpDispatcher", None)
            if cls is not None:
                break
        if cls is None:
            return None
        try:
            disp = cls(workspace=repo_root, repo_root=repo_root, state_dir=state_dir)
        except TypeError:
            try:
                disp = cls(workspace=repo_root, state_dir=state_dir)
            except TypeError:
                try:
                    disp = cls(repo_root=repo_root, state_dir=state_dir)
                except TypeError:
                    disp = cls()
        if getattr(disp, "write_turn", None) is None:
            guard = getattr(disp, "guard", None)
            write_fn = getattr(guard, "execute_write_turn", None)
            if callable(write_fn):
                disp.write_turn = write_fn
        return disp

    def shutdown_acp_dispatcher(self, grace_s: float = 5.0) -> None:
        try:
            disp = self.acp_dispatcher
            if disp is not None:
                shutdown_fn = getattr(disp, "shutdown", None)
                if callable(shutdown_fn):
                    try:
                        shutdown_fn(grace_s=grace_s)
                    except Exception:
                        pass
                else:
                    guard = getattr(disp, "guard", None)
                    guard_shutdown = getattr(guard, "shutdown", None)
                    if callable(guard_shutdown):
                        try:
                            guard_shutdown(grace_s=grace_s)
                        except Exception:
                            pass
        finally:
            with self._acp_worker_tokens_lock:
                for _owner, (_tok, token_path) in list(self._acp_worker_tokens.items()):
                    try:
                        token_path.unlink(missing_ok=True)
                    except OSError:
                        pass
                self._acp_worker_tokens.clear()

    def _resolve_acp_dispatcher(self) -> Callable[[dict[str, Any]], Any]:
        disp = self.acp_dispatcher
        if disp is None:
            with self._acp_dispatcher_lock:
                if self.acp_dispatcher is None:
                    if self.acp_dispatcher_factory is not None:
                        self.acp_dispatcher = self.acp_dispatcher_factory()
                    else:
                        self.acp_dispatcher = self._load_default_acp_dispatcher(
                            self.repo_root, Path(self.state_dir),
                        )
                disp = self.acp_dispatcher
        if disp is None:
            raise QwenTransportError("ACP dispatcher is unavailable")
        call = getattr(disp, "dispatch_request", None) or getattr(disp, "dispatch", None)
        if callable(call):
            return call
        if callable(disp):
            return disp
        raise QwenTransportError("ACP dispatcher has no dispatch(request) entry point")

    def _acp_artifact_path(self, task_id: str) -> Path:
        state_root = Path(self.state_dir)
        state_root.mkdir(parents=True, exist_ok=True)
        resolved_state = state_root.resolve()
        cur = resolved_state
        for part in ("artifacts", "tasks"):
            cur = cur / part
            if cur.is_symlink() or (hasattr(cur, "is_junction") and cur.is_junction()):
                raise QwenTransportError("artifact path escapes the state directory")
            cur.mkdir(exist_ok=True)
            resolved_cur = cur.resolve()
            if not resolved_cur.is_relative_to(resolved_state):
                raise QwenTransportError("artifact path escapes the state directory")
            cur = resolved_cur
        base = cur
        safe = task_id if _ACP_SAFE_TASK_DIR_RE.fullmatch(task_id) else (
            "t-" + hashlib.sha256(task_id.encode("utf-8")).hexdigest()[:32]
        )
        target = (base / safe).resolve()
        if not target.is_relative_to(base) or target == base:
            raise QwenTransportError("artifact path escapes the state directory")
        return target / "acp_output.md"

    def execute_acp_session_skill(self, payload: dict[str, Any], *, review: bool = False) -> dict[str, Any]:
        """Run one ACP session turn and return a compact MK6-compatible result.

        Override in tests or subclasses. The full output goes to
        ``<state_dir>/artifacts/tasks/<task_id>/acp_output.md``; only a trimmed
        summary (<= 1536 UTF-8 bytes) travels inline.
        """
        if payload.get("context_pack_uri") is not None:
            raise ValueError("unresolved context URI")
        norm = self._normalize_acp_session_payload(payload)
        task_id = str(payload.get("_task_id") or f"acp-{secrets.token_hex(8)}")
        cancel_events = getattr(self, "_cancel_events", None)
        cancel_ev = cancel_events.get(task_id) if isinstance(cancel_events, dict) else None

        def _on_process_started(pid: int, create_time: int) -> None:
            if (
                isinstance(pid, bool)
                or isinstance(create_time, bool)
                or int(pid) <= 0
                or int(create_time) <= 0
            ):
                raise ValueError("invalid process identity")
            # Let transient note_process errors propagate so _publish_client_process returns False and retries.
            self._book.note_process(task_id, int(pid), int(create_time))
            try:
                self.task_service.record_event(
                    task_id,
                    "acp_process_published",
                    {"pid": int(pid), "create_time": int(create_time)},
                )
            except Exception:
                pass

        request: dict[str, Any] = {
            "task_id": task_id,
            "profile_id": norm["profile_id"],
            "retire_on_cancel": norm.get("release_after_turn") is True,
            "prompt": norm["prompt"],
            "read_only": norm["read_only"],
            "allow_fs_read": norm["allow_fs_read"],
            "deadline_s": norm["deadline_s"],
            "fallback_profiles": list(norm["fallback_profiles"]),
            "cwd": norm.get("worktree_path") or str(self.repo_root),
            "operation": norm.get("operation"),
            "session_id": norm.get("session_id"),
            "fork_message_id": norm.get("fork_message_id"),
            "model_id": norm.get("model_id"),
            "reasoning_effort": norm.get("reasoning_effort"),
            "requested_mode": norm.get("requested_mode"),
            "session_affinity_key": norm.get("session_affinity_key"),
            "context_pack_uri": norm.get("context_pack_uri"),
            "watchdog": norm.get("watchdog"),
            "on_process_started": _on_process_started,
            # MK4: the ACP agent is a leaf and must not open another CLI hop.
            "mk4_leaf": True,
        }
        if cancel_ev is not None:
            request["cancel_event"] = cancel_ev
        worker_owner_id: str | None = None
        want_board = bool(norm.get("board_mcp"))
        want_read = bool(norm.get("read_tools_mcp"))
        from agent_mesh.task_kit import SKILLS, assignment
        kit = assignment(norm)
        if kit is not None:
            tools, skills = kit
            want_board = bool(set(tools).intersection(_ACP_BOARD_MCP_TOOLS))
            want_read = bool(set(tools).intersection(_ACP_READ_MCP_TOOLS))
            if tools and not self.gateway_url:
                raise ValueError("Assigned tools require the worker gateway")
            request["operation"] = "start"
            signature = json.dumps([norm.get("session_affinity_key"), tools, skills])
            request["session_affinity_key"] = "kit-" + hashlib.sha256(signature.encode()).hexdigest()[:24]
            request["prompt"] += "\nAssigned Mesh tools: " + (", ".join(tools) or "none")
            for skill in skills:
                request["prompt"] += f"\n[{skill}] {SKILLS[skill]}"
            if len(request["prompt"]) > 131072:
                raise ValueError("Task kit exceeds ACP prompt limit")
        if want_board or want_read:
            raw_owner = norm.get("worker_owner_id") or (
                f"acp-{norm['profile_id']}-{norm.get('session_affinity_key') or task_id}"
            )
            worker_owner_id = re.sub(r"[^A-Za-z0-9._-]", "-", str(raw_owner))[:64]
            if not _ACP_WORKER_OWNER_RE.fullmatch(worker_owner_id):
                worker_owner_id = f"acp-worker-{secrets.token_hex(6)}"
            if self._collides_with_non_worker_owner(worker_owner_id):
                raise ValueError("worker_owner_id cannot collide with non-worker principal owner_id")
            if want_board:
                request["board_mcp"] = True
            if want_read:
                request["read_tools_mcp"] = True
            request["worker_owner_id"] = worker_owner_id
            allowed_tools = (
                (tuple(_ACP_BOARD_MCP_TOOLS) if want_board else ())
                + (tuple(_ACP_READ_MCP_TOOLS) if want_read else ())
            )
            request["allowed_mcp_tools"] = tuple(kit[0]) if kit is not None else allowed_tools
            if norm["profile_id"] == "qwen_acp" and request.get("requested_mode") is None:
                # Qwen plan mode blocks non-readOnly MCP tools before permission callback;
                # "default" delegates every non-readOnly call to AcpClientTools (fail-closed).
                request["requested_mode"] = "default"
            if self.gateway_url:
                request["mcp_servers"] = [
                    self._ensure_acp_worker_mcp_server(
                        worker_owner_id=worker_owner_id,
                        workspace=request["cwd"],
                        board_mcp=want_board,
                        read_tools_mcp=want_read,
                        profile_binding="" if norm["fallback_profiles"] else norm["profile_id"],
                    )
                ]
                if kit is not None:
                    for tool in kit[0]:
                        request["mcp_servers"][0]["args"].extend(["--only-tool", tool])
        dispatch = self._resolve_acp_dispatcher()
        t0 = time.monotonic()
        eviction_result: dict[str, Any] | None = None
        try:
            raw = dispatch(request)
        finally:
            if norm.get("release_after_turn"):
                dispatcher = getattr(self, "acp_dispatcher", None)
                pool = getattr(getattr(dispatcher, "guard", None), "pool", None)
                if pool is None:
                    pool = getattr(dispatcher, "pool", None)
                target_cwd = Path(request["cwd"]).resolve()
                repo_root = Path(self.repo_root).resolve()
                if pool is not None and target_cwd != repo_root:
                    evict_detailed = getattr(pool, "evict_workspace_detailed", None)
                    if callable(evict_detailed) and not hasattr(evict_detailed, "_mock_name"):
                        res_evict = evict_detailed(target_cwd)
                        if isinstance(res_evict, dict):
                            eviction_result = res_evict
                    else:
                        evict = getattr(pool, "evict_workspace", None)
                        if callable(evict):
                            evict(target_cwd)
        elapsed = time.monotonic() - t0
        if not isinstance(raw, dict):
            raw = {"output": "" if raw is None else str(raw)}

        observe_acp(raw)
        text: str | None = None
        for key in ("output", "text", "stdout", "response", "summary"):
            val = raw.get(key)
            if isinstance(val, str):
                text = val
                break
        if text is None:
            text = json.dumps(raw, ensure_ascii=False, default=str)
        text = str(redact_secrets(text))

        exit_code = _as_int(raw.get("exitCode", raw.get("exit_code")))
        if exit_code is None:
            exit_code = 0 if str(raw.get("status") or "ok").lower() in {"ok", "completed", "success"} else 1
        session_id = raw.get("session_id") or raw.get("sessionId") or norm.get("session_id")
        profile_used = raw.get("profile_id") or norm["profile_id"]

        out_path = self._acp_artifact_path(task_id)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        header = (
            f"# ACP session output\n\n- task_id: {task_id}\n- profile_id: {profile_used}\n"
            f"- session_id: {session_id or ''}\n- exitCode: {exit_code}\n\n"
        )
        blob = (header + text).encode("utf-8")
        tmp_path = out_path.with_suffix(".md.tmp")
        tmp_path.write_bytes(blob)
        os.replace(tmp_path, out_path)
        digest = hashlib.sha256(blob).hexdigest()

        outcome = "completed" if exit_code == 0 else "failed"
        status = "ok" if exit_code == 0 else "error"
        raw_exec = raw.get("execution") if isinstance(raw.get("execution"), dict) else {}
        raw_complete = (
            raw_exec.get("complete_tree")
            if isinstance(raw_exec.get("complete_tree"), bool)
            else (raw.get("complete_tree") if isinstance(raw.get("complete_tree"), bool) else None)
        )
        raw_cleanup = raw_exec.get("cleanup_state") or raw.get("cleanup_state")
        raw_cleanup_norm = raw_cleanup.lower() if isinstance(raw_cleanup, str) else None
        stop_confirmed = (
            raw_exec.get("stop_confirmed")
            if isinstance(raw_exec.get("stop_confirmed"), bool)
            else (raw.get("stop_confirmed") if isinstance(raw.get("stop_confirmed"), bool) else None)
        )
        if raw_complete is True and stop_confirmed is not False and (
            raw_cleanup_norm == "verified" or (raw_cleanup_norm is None and stop_confirmed is True)
        ):
            complete_tree = True
            cleanup_state = "verified"
        elif raw_cleanup_norm == "verified":
            complete_tree = False
            cleanup_state = "unknown"
        elif raw_cleanup_norm in {"session_open", "not_applicable", "unverified", "unknown", "pending", "quarantined"}:
            complete_tree = False
            cleanup_state = raw_cleanup_norm
        else:
            complete_tree = False
            cleanup_state = "unverified"
        raw_stop_reason = raw.get("stop_reason")
        if not isinstance(raw_stop_reason, str) or not raw_stop_reason:
            raw_stop_reason = raw_exec.get("reason")
        raw_stop_reason_norm = raw_stop_reason.lower() if isinstance(raw_stop_reason, str) else None
        raw_files = raw.get("files_modified")
        files_modified = (
            [str(f) for f in raw_files if isinstance(f, str) and f.strip()][:64]
            if isinstance(raw_files, (list, tuple))
            else []
        )
        exec_block: dict[str, Any] = {
            "complete_tree": complete_tree,
            "cleanup_state": cleanup_state,
            "outcome": outcome,
        }
        already_verified = (
            complete_tree is True and cleanup_state == "verified" and stop_confirmed is True
        )
        turn_unconfirmed = (
            raw_cleanup_norm in {"unknown", "quarantined", "unverified", "pending"}
            or raw_stop_reason_norm == "cancel_unconfirmed"
            or (raw_stop_reason_norm in {"canceled", "cancelled", "timeout"} and not already_verified)
            or stop_confirmed is False
            or (raw_complete is False and raw_cleanup_norm not in {"session_open", "not_applicable", None})
        )
        if eviction_result is not None and (
            eviction_result.get("evicted_count", 0) > 0
            or eviction_result.get("quarantined_count", 0) > 0
        ):
            if (
                not turn_unconfirmed
                and eviction_result.get("all_closed") is True
                and eviction_result.get("active_remaining", 0) == 0
                and eviction_result.get("quarantined_count", 0) == 0
            ):
                complete_tree = True
                cleanup_state = "verified"
                stop_confirmed = True
                exec_block.update(
                    complete_tree=True,
                    cleanup_state="verified",
                    stop_confirmed=True,
                    session_released=True,
                )
            elif (
                eviction_result.get("quarantined_count", 0) > 0
                or eviction_result.get("all_closed") is not True
                or eviction_result.get("active_remaining", 0) > 0
                or turn_unconfirmed
            ):
                complete_tree = False
                cleanup_state = (
                    "quarantined"
                    if (eviction_result.get("quarantined_count", 0) > 0 or raw_cleanup_norm == "quarantined")
                    else "unknown"
                )
                stop_confirmed = False
                exec_block.update(
                    complete_tree=False,
                    cleanup_state=cleanup_state,
                    stop_confirmed=False,
                    session_released=False,
                )
        if (not norm["read_only"] or norm.get("release_after_turn") is True) and raw_stop_reason_norm in {
            "canceled", "cancelled", "cancel_unconfirmed"
        }:
            if not (complete_tree is True and cleanup_state == "verified" and stop_confirmed is True):
                stop_confirmed = False
                final_cleanup = "quarantined" if cleanup_state == "quarantined" else "unknown"
                cleanup_state = final_cleanup
                complete_tree = False
                exec_block.update(stop_confirmed=False, complete_tree=False, cleanup_state=final_cleanup,
                                  reason="cancel_unconfirmed", outcome="canceled")
        if stop_confirmed is True and raw_stop_reason_norm in {"canceled", "cancelled"}:
            exec_block["stop_confirmed"] = True
            exec_block["reason"] = raw_stop_reason
            exec_block["outcome"] = "canceled"
        res_payload: dict[str, Any] = {
            "status": status,
            "summary": _trim_utf8(text, _ACP_SUMMARY_MAX_BYTES),
            "files_modified": files_modified,
            "action_items": [],
            "exitCode": exit_code,
            "profile_id": profile_used,
            "session_id": session_id,
            "artifact_uri": out_path.as_uri(),
            "artifact_sha256": digest,
            "elapsed_s": round(elapsed, 4),
            "execution": exec_block,
        }
        if kit is not None:
            res_payload["assigned_kit"] = {"tools": kit[0], "skills": kit[1]}
            res_payload["mcp_servers_attached"] = bool(request.get("mcp_servers"))
        if isinstance(raw_stop_reason, str) and raw_stop_reason:
            res_payload["stop_reason"] = raw_stop_reason
        if review:
            from agent_mesh.review_outcome import parse_feedback
            # Parse the full redacted response before the inline summary loses its tail.
            if (raw.get("status", "ok") not in ("ok", "completed", "success")
                    or profile_used != norm["profile_id"]
                    or raw_exec.get("outcome", "completed") != "completed"
                    or any(key in raw and _as_int(raw[key]) != 0 for key in ("exitCode", "exit_code"))):
                raise ValueError("reviewer failed or returned a different profile")
            res_payload["feedback"] = parse_feedback(text if exit_code == 0 else "")
        if raw.get("restore_method") is not None:
            res_payload["restore_method"] = raw["restore_method"]
        if raw.get("last_message_id") is not None:
            res_payload["last_message_id"] = raw["last_message_id"]
        if worker_owner_id is not None:
            res_payload["worker_owner_id"] = worker_owner_id
        return res_payload

    def _finish_acp_result(
        self, task_id: str, result_data: dict[str, Any], stop_lock: threading.Lock,
    ) -> dict[str, Any]:
        with stop_lock:
            cur = self.task_service.get_task(task_id) or {}
            if (
                cur.get("cancel_requested")
                and cur.get("stop_confirmed") is True
                and cur.get("outcome") == "canceled"
            ):
                return cur
            raw_exec = result_data.get("execution") if isinstance(result_data.get("execution"), dict) else {}
            coop_canceled = (
                raw_exec.get("stop_confirmed") is True
                and (
                    result_data.get("stop_reason") in {"canceled", "cancelled"}
                    or raw_exec.get("reason") in {"canceled", "cancelled"}
                )
            )
            if raw_exec.get("reason") == "cancel_unconfirmed":
                state = "cancel_unconfirmed"
                require_cleanup_proof = True
            elif cur.get("cancel_requested"):
                state = "canceled" if (cur.get("stop_confirmed") or coop_canceled) else "cancel_unconfirmed"
                if isinstance(result_data.get("execution"), dict):
                    result_data["execution"] = {**result_data["execution"], "outcome": "canceled"}
                require_cleanup_proof = not coop_canceled
            elif coop_canceled:
                state = "canceled"
                result_data["execution"] = {**raw_exec, "outcome": "canceled"}
                require_cleanup_proof = False
            else:
                state = "completed" if result_data.get("exitCode") == 0 else "failed"
                require_cleanup_proof = False
            try:
                from agent_mesh.board_projector import project_board_event

                prof = str(result_data.get("profile_id") or result_data.get("pipeline") or "acp")
                summ = str(result_data.get("summary") or "").strip()
                project_board_event(
                    self.state_dir,
                    channel="cli:verify",
                    sender=f"acp:{prof}",
                    role="worker",
                    summary=f"[{prof}] {state}: {summ}" if summ else f"[{prof}] {state}",
                    artifact_path=result_data.get("artifact_uri"),
                    tags=["acp", prof, state],
                )
            except Exception:
                pass
            return self.task_service.finish_task(
                task_id,
                state=state,
                artifact=result_data,
                transport_status="ok",
                cli_exit=_as_int(result_data.get("exitCode")),
                envelope_valid=True,
                error_cause=None,
                require_cleanup_proof=require_cleanup_proof,
            )

    def execute_pipeline_run_skill(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Run a structured multi-CLI verification or cross-model review pipeline."""
        from concurrent.futures import ThreadPoolExecutor

        pipeline = str(payload.get("pipeline") or "").strip().lower()
        if pipeline not in _PIPELINE_NAMES:
            raise ValueError(f"Unsupported pipeline {pipeline!r}; expected one of {sorted(_PIPELINE_NAMES)}")
        task_id = str(payload.get("_task_id") or f"pipe-{secrets.token_hex(6)}")
        work_dir = self._validate_cwd(payload.get("worktree_path") or payload.get("cwd"))
        deadline_s = self._check_budget(float(payload.get("deadline_s", 240.0)))
        t0 = time.monotonic()

        if pipeline == "cli_verify_bundle":
            test_path = str(payload.get("test_path") or "").strip()
            test_filter = str(payload.get("test_filter") or "").strip()
            run_ruff = bool(payload.get("run_ruff", True))
            checks_run: list[dict[str, Any]] = []
            defects: list[dict[str, Any]] = []
            if test_path:
                try:
                    if not self.allow_custom_argv and self.test_runner_dispatch is not None and self.test_tree_observer is not None:
                        req_id = f"{task_id}:tests"
                        dispatch = partial(self.test_runner_dispatch, request_id=req_id)
                        base_state_dir = getattr(self, "state_dir", None)
                        lease_dir = (base_state_dir / "leases") if isinstance(base_state_dir, Path) else None
                        with WorktreeLease(work_dir, lease_dir=lease_dir) as lease:
                            vout = asyncio.run(
                                verify_tests(
                                    workspace=work_dir,
                                    path=test_path,
                                    test_filter=test_filter or None,
                                    dispatch=dispatch,
                                    observe_tree=self.test_tree_observer,
                                    require_attestation=bool(getattr(self, "test_backend_requires_attestation", False)),
                                    verify_receipt_fn=getattr(self, "test_receipt_verifier", None),
                                    expected_request_id=req_id,
                                    lease_held=True,
                                    lease_id=lease.lease_id,
                                )
                            )
                        passed = vout.get("disposition") == "PASS"
                        checks_run.append({"check": "pytest", "target": test_path, "disposition": vout.get("disposition"), "passed": passed})
                        if not passed:
                            defects.append({
                                "id": "PYTEST_FAIL",
                                "severity": "HIGH",
                                "source": "pytest",
                                "file": test_path,
                                "detail": _trim_utf8(json.dumps(vout, ensure_ascii=False, default=str), 600),
                            })
                    else:
                        pytest_argv = [sys.executable, "-m", "pytest", "-q", test_path]
                        if test_filter:
                            pytest_argv.extend(["-k", test_filter])
                        res = self.execute_argv_skill(
                            {"argv": pytest_argv, "cwd": str(work_dir), "deadline_s": deadline_s, "_task_id": task_id},
                            execution_claimed=True,
                        )
                        passed = int(res.get("exitCode", 1)) == 0
                        checks_run.append({"check": "pytest", "target": test_path, "exitCode": res.get("exitCode"), "passed": passed})
                        if not passed:
                            defects.append({
                                "id": "PYTEST_FAIL",
                                "severity": "HIGH",
                                "source": "pytest",
                                "file": test_path,
                                "detail": _trim_utf8(str(res.get("output") or res.get("stdout") or res.get("stderr") or ""), 600),
                            })
                except Exception as exc:
                    checks_run.append({"check": "pytest", "target": test_path, "exitCode": 1, "passed": False})
                    defects.append({"id": "PYTEST_ERROR", "severity": "HIGH", "source": "pytest", "file": test_path, "detail": str(exc)[:300]})
            if run_ruff and self.allow_custom_argv:
                ruff_targets = payload.get("ruff_paths")
                if isinstance(ruff_targets, list) and ruff_targets:
                    clean_ruff = [str(x).strip() for x in ruff_targets if isinstance(x, str) and x.strip()][:16]
                else:
                    clean_ruff = ["."]
                ruff_argv = [sys.executable, "-m", "ruff", "check", *clean_ruff]
                try:
                    res = self.execute_argv_skill(
                        {"argv": ruff_argv, "cwd": str(work_dir), "deadline_s": min(deadline_s, 90.0), "_task_id": task_id},
                        execution_claimed=True,
                    )
                    passed = int(res.get("exitCode", 1)) == 0
                    checks_run.append({"check": "ruff", "targets": clean_ruff, "exitCode": res.get("exitCode"), "passed": passed})
                    if not passed:
                        defects.append({
                            "id": "RUFF_FAIL",
                            "severity": "MEDIUM",
                            "source": "ruff",
                            "detail": _trim_utf8(str(res.get("output") or res.get("stdout") or res.get("stderr") or ""), 600),
                        })
                except Exception as exc:
                    checks_run.append({"check": "ruff", "exitCode": 1, "passed": False})
                    defects.append({"id": "RUFF_ERROR", "severity": "MEDIUM", "source": "ruff", "detail": str(exc)[:300]})
            if not checks_run:
                raise ValueError("cli_verify_bundle requires test_path or run_ruff=True")
            all_ok = all(item["passed"] for item in checks_run)
            summary_txt = f"cli_verify_bundle: {sum(1 for c in checks_run if c['passed'])}/{len(checks_run)} checks passed"
            out_path = self._acp_artifact_path(task_id)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(
                json.dumps({"checks_run": checks_run, "defects": defects}, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            return {
                "status": "ok" if all_ok else "error",
                "verdict": "pass" if all_ok else "fail",
                "exitCode": 0 if all_ok else 1,
                "pipeline": pipeline,
                "checks_run": checks_run,
                "defects": defects,
                "summary": summary_txt,
                "files_modified": [],
                "action_items": [d["id"] for d in defects[:8]],
                "artifact_uri": out_path.as_uri(),
                "elapsed_s": round(time.monotonic() - t0, 4),
                "execution": {"complete_tree": False, "cleanup_state": "session_open", "outcome": "completed" if all_ok else "failed"},
            }

        if pipeline == "acp_feedback_review":
            prompt = str(payload.get("prompt") or "").strip()
            if not prompt:
                raise ValueError("acp_feedback_review requires non-empty 'prompt'")
            from agent_mesh.review_outcome import REQUEST, aggregate
            profiles = payload.get("profiles", ["qwen_acp", "codex_acp", "claude_acp", "grok_acp"])
            if (not isinstance(profiles, list) or not 1 <= len(profiles) <= 4
                    or any(not isinstance(p, str) or p not in _ACP_PROFILES for p in profiles)
                    or len(set(profiles)) != len(profiles)):
                raise ValueError("expected 1..4 distinct supported ACP profiles")

            def _run_one(prof: str) -> dict[str, Any]:
                sub_id = f"{task_id}-{prof}"
                try:
                    res = self.execute_acp_session_skill({
                        "profile_id": prof,
                        "prompt": prompt + REQUEST,
                        "fallback_profiles": [],
                        "read_only": True,
                        "worktree_path": str(work_dir),
                        "deadline_s": min(deadline_s, 180.0),
                        "_task_id": sub_id,
                    }, review=True)
                    return {"profile_id": prof, **res}
                except Exception as exc:
                    return {"profile_id": prof, "status": "error", "exitCode": 1, "summary": redact_secrets(str(exc))}

            with ThreadPoolExecutor(max_workers=len(profiles), thread_name_prefix="acp-review") as pool:
                reviews = list(pool.map(_run_one, profiles))

            decision = aggregate(reviews)
            checks_run = [
                {"profile_id": r["profile_id"], "status": r.get("status"),
                 "verdict": (r.get("feedback") or {}).get("verdict", "inconclusive"),
                 "exitCode": r.get("exitCode"), "artifact_uri": r.get("artifact_uri")}
                for r in reviews
            ]
            # Transport success is distinct from approval. wait_any also needs the verdict in summary.
            any_ok = any(r.get("status") == "ok" for r in reviews)
            out_path = self._acp_artifact_path(task_id)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps({"reviews": reviews, **decision}, ensure_ascii=False, indent=2), encoding="utf-8")
            compact_notes = [
                f"[{r['profile_id']}={r.get('status')}] {_trim_utf8(str(r.get('summary') or ''), 220)}"
                for r in reviews
            ]
            return {
                "status": "ok" if any_ok else "error",
                "exitCode": 0 if any_ok else 1,
                "pipeline": pipeline,
                "checks_run": checks_run,
                **decision,
                "summary": _trim_utf8(f"verdict={decision['verdict']} | " + " | ".join(compact_notes),
                                      _ACP_SUMMARY_MAX_BYTES),
                "files_modified": [],
                "action_items": [],
                "artifact_uri": out_path.as_uri(),
                "elapsed_s": round(time.monotonic() - t0, 4),
                "execution": {"complete_tree": False, "cleanup_state": "session_open", "outcome": "completed" if any_ok else "failed"},
            }

        # cross_review_repair
        from agent_mesh.acp_pipeline_orchestrator import CrossModelPipeline

        prompt = str(payload.get("prompt") or "").strip()
        if not prompt:
            raise ValueError("cross_review_repair requires non-empty 'prompt'")
        implement_profile = str(payload.get("implement_profile") or "codex_acp")
        review_profile = str(payload.get("review_profile") or "claude_acp")
        self._resolve_acp_dispatcher()
        assert self.acp_dispatcher is not None

        def _family(prof: str) -> str:
            low = prof.lower()
            for fam in ("codex", "claude", "grok", "qwen", "agy"):
                if fam in low:
                    return fam
            return ""

        pipe = CrossModelPipeline(state_dir=Path(self.state_dir), dispatcher=self.acp_dispatcher, model_family=_family)
        res = pipe.run(
            task_id=task_id,
            prompt=prompt,
            implement_profile=implement_profile,
            review_profile=review_profile,
            use_fork_for_repair=bool(payload.get("use_fork_for_repair", False)),
        )
        ok = res.get("status") == "ok"
        return {
            **res,
            "exitCode": 0 if ok else 1,
            "pipeline": pipeline,
            "files_modified": [],
            "action_items": [],
            "summary": _trim_utf8(json.dumps(res.get("verification") or {}, ensure_ascii=False), _ACP_SUMMARY_MAX_BYTES),
            "elapsed_s": round(time.monotonic() - t0, 4),
            "execution": {"complete_tree": False, "cleanup_state": "session_open", "outcome": "completed" if ok else "failed"},
        }

    @gated
    def _run_acp_session_async(
        self,
        task_id: str,
        payload: dict[str, Any],
        stop_lock: threading.Lock,
        dispatch_ctx: Any,
        context_level: object = None,
    ) -> None:
        result_data: dict[str, Any] | None = None
        exec_error: Exception | None = None
        record: dict[str, Any] | None = None
        run = WorkerRun(AGENT_ARGV_TEMPLATES)
        skill = _ACP_SESSION_SKILL
        try:
            skill = str(payload.get("skill") or _ACP_SESSION_SKILL)
            if skill == _PIPELINE_SKILL:
                result_data = self.execute_pipeline_run_skill(payload)
            elif skill == "isolated_worktree_task":
                result_data = self.isolated_worktree_skill({**payload, "_execution_claimed": True})
            else:
                result_data = self.execute_acp_session_skill(payload)
            if dispatch_ctx is not None:
                gate_of(self).hold(task_id)
            record = self._finish_acp_result(task_id, result_data, stop_lock)
        except Exception as exc:  # worker must always settle the task
            exec_error = exc
            cause = str(exc)
            prompt = payload.get("prompt")
            if isinstance(prompt, str) and len(prompt) >= 6:
                cause = cause.replace(prompt, "<redacted>")
                escaped = repr(prompt)[1:-1]
                if escaped != prompt:
                    cause = cause.replace(escaped, "<redacted>")
            cause = _trim_utf8(redact_secrets(cause).encode("utf-8", "replace").decode("utf-8"), _ACP_SUMMARY_MAX_BYTES)
            err_kit: tuple[list[str], list[str]] | None = None
            try:
                from agent_mesh.task_kit import assignment as _kit_assignment
                err_kit = _kit_assignment(payload)
            except Exception:
                err_kit = None
            artifact = redact_secrets({
                "status": "error",
                "profile_id": payload.get("profile_id") or payload.get("agent") or payload.get("pipeline") or skill,
                "error_cause": cause,
                "elapsed_s": round(time.monotonic() - run.start, 4),
                "exitCode": 1, "files_modified": [], "action_items": [],
                **({"worktree_path": str(payload["worktree_path"])} if payload.get("worktree_path") else {}),
                **({"assigned_kit": {"tools": err_kit[0], "skills": err_kit[1]}} if err_kit is not None else {}),
            })
            try:
                path = self._acp_artifact_path(task_id)
                blob = json.dumps(artifact, ensure_ascii=False, indent=2).encode("utf-8")
                write_private_file(path, blob)
                artifact.update(artifact_uri=path.as_uri(), artifact_sha256=hashlib.sha256(blob).hexdigest())
            except Exception:
                artifact["artifact_write_failed"] = True
            try:
                with stop_lock:
                    record = self.task_service.finish_task(
                        task_id,
                        state="failed",
                        artifact=artifact,
                        transport_status="error",
                        cli_exit=None,
                        envelope_valid=False,
                        error_cause=cause,
                    )
            except Exception:
                record = None
        finally:
            with stop_lock:
                self._cancel_events.pop(task_id, None)
                self._stop_locks.pop(task_id, None)
            run.finish(self.state_dir, task_id, payload, context_level, record, result_data, exec_error)
        if self.contract_hook is not None and dispatch_ctx is not None:
            try:
                post_res = self.contract_hook.after_dispatch(
                    dispatch_ctx, gateway_record=record, result_data=result_data, error=exec_error,
                )
                if post_res is not None:
                    self.task_service.record_acceptance(
                        task_id,
                        post_res.acceptance_state,
                        wp1_contract=post_res.to_dict(),
                        task_state=post_res.task_state,
                    )
            except Exception:
                self._reject_unverified(task_id)

    def _start_async_acp_session(
        self,
        req_id: Any,
        task_id: str,
        payload: dict[str, Any],
        stop_lock: threading.Lock,
        dispatch_ctx: Any,
        context_level: object = None,
    ) -> dict[str, Any]:
        if not self._book.claim_execution(task_id):
            with stop_lock:
                self._cancel_events.pop(task_id, None)
                self._stop_locks.pop(task_id, None)
            if self.contract_hook is not None and dispatch_ctx is not None:
                self.contract_hook.abort_pre_dispatch(dispatch_ctx, reason_code="GATEWAY_EXECUTION_NOT_CLAIMED")
            return _rpc_error(req_id, -32002, "Task was canceled or already started")
        worker = threading.Thread(
            target=self._run_acp_session_async,
            args=(task_id, {**payload, "_task_id": task_id}, stop_lock, dispatch_ctx, context_level),
            name=f"acp-session-{task_id[:32]}",
            daemon=True,
        )
        worker.start()
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "id": task_id,
                "status": {"state": "submitted"},
                "mode": "async",
                "skill": str(payload.get("skill") or _ACP_SESSION_SKILL),
                "profile_id": payload.get("profile_id") or payload.get("agent") or payload.get("pipeline"),
            },
        }

    # ------------------------------------------------------------------
    # tasks/wait_any (A2A JSON-RPC)
    # ------------------------------------------------------------------
    def _rpc_tasks_wait_any(
        self,
        *,
        req_id: Any,
        params: dict[str, Any],
        role: str | None,
        scopes: Any,
        max_depth: int,
        caller: str | None,
        hop_depth: int | None,
    ) -> dict[str, Any]:
        if caller is None:
            return _rpc_error(req_id, -32002, "authentication required")
        raw_ids = params.get("task_ids") if "task_ids" in params else params.get("ids")
        if (
            not isinstance(raw_ids, list)
            or not raw_ids
            or len(raw_ids) > _WAIT_ANY_MAX_IDS
            or any(not isinstance(t, str) or not t or len(t) > 256 for t in raw_ids)
        ):
            return _rpc_error(
                req_id, -32602,
                f"task_ids must be a non-empty list of at most {_WAIT_ANY_MAX_IDS} task id strings",
            )
        try:
            timeout_s = wait_any_timeout(params.get("timeout_s"))
            poll_s = _bounded_float(
                params.get("poll_interval_s"), "poll_interval_s", default=0.05, low=0.01, high=2.0,
            )
        except ValueError as exc:
            return _rpc_error(req_id, -32602, str(exc))
        task_ids = list(dict.fromkeys(raw_ids))
        for tid in task_ids:
            decision = authorize(
                role=role,
                scopes=scopes,
                max_depth=max_depth,
                method="tasks/get",
                hop_depth=hop_depth,
                task_owner=self._book.owner_of(tid),
                caller_owner=caller,
            )
            if not decision.allowed:
                return _rpc_error(req_id, -32002, decision.reason)

        start = time.monotonic()
        deadline = start + timeout_s
        while True:
            completed: list[dict[str, Any]] = []
            pending: list[dict[str, Any]] = []
            unknown: list[str] = []
            for tid in task_ids:
                rec = self._book.get(tid)
                if rec is None:
                    unknown.append(tid)
                    continue
                if rec.get("owner_key") not in (None, caller):
                    # Ownership changed under us; never leak another principal's task.
                    return _rpc_error(req_id, -32002, "task owner mismatch")
                status = rec.get("status") if isinstance(rec.get("status"), dict) else {}
                state = status.get("state")
                if state in _WAIT_ANY_TERMINAL_STATES:
                    entry: dict[str, Any] = {
                        "id": tid,
                        "state": state,
                        "outcome": rec.get("outcome"),
                        "acceptance": rec.get("acceptance"),
                        "cli_exit": rec.get("cli_exit"),
                    }
                    if rec.get("error_cause"):
                        entry["error_cause"] = rec.get("error_cause")
                    for art in rec.get("artifacts") or []:
                        for part in (art.get("parts") or []) if isinstance(art, dict) else []:
                            data = part.get("data") if isinstance(part, dict) else None
                            if isinstance(data, dict):
                                for key in ("summary", "artifact_uri", "artifact_sha256", "session_id"):
                                    if data.get(key) is not None:
                                        entry[key] = data[key]
                    completed.append(entry)
                else:
                    pending.append({"id": tid, "state": state})
            now = time.monotonic()
            if completed or not pending or now >= deadline:
                break
            time.sleep(max(0.0, min(poll_s, deadline - now)))
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "completed": completed,
                "pending": pending,
                "unknown": unknown,
                "elapsed_s": round(time.monotonic() - start, 4),
            },
        }

