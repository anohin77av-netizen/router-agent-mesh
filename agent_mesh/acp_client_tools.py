"""ACP Client Tools and Callback Enforcer (Package P5).

Implements client-side callbacks invoked by external ACP agents:
- session/request_permission (fail-closed deny on absent policy, cancel handling).
- fs/read_text_file & fs/write_text_file with:
    * Strict workspace boundary enforcement (symlink and junction traversal prevention).
    * Internal MK5 Read-Before-Edit gate via SHA-256 snapshot verification.
- terminal/* (create, output, wait_for_exit, kill, release) with:
    * Server-side MK4 recursion guard blocking nested AI CLI spawns (cursor, codex, grok, agy, qwen, dsh).
    * Idempotent kill and release.
- Redaction of authorization tokens and secret credentials (MK7).
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
import hashlib
import json
import logging
import math
import os
from pathlib import Path
import re
import subprocess
import threading
import time
from typing import Any


from agent_mesh.governance_constants import BLOCKED_NESTED_CLIS
from .permission_buffer import (
    PermissionEscalationBuffer,
    _permission_metrics as _permission_metrics,
    classify_reason_code,
    compute_effect_digest,
)

log = logging.getLogger(__name__)


def _close_proc_pipes(proc: Any, term_id: str) -> None:
    """Best-effort close of child stdio pipes without hiding unexpected pipe errors."""
    for attr in ("stdin", "stdout", "stderr"):
        stream = getattr(proc, attr, None)
        if stream is None:
            continue
        close_fn = getattr(stream, "close", None)
        if not callable(close_fn):
            continue
        try:
            close_fn()
        except (OSError, ValueError) as exc:
            log.debug("terminal %s %s pipe close ignored: %s", term_id, attr, type(exc).__name__)


def _terminate_terminal_process(
    proc: Any,
    term_id: str,
    *,
    wait_timeout_s: float = 2.0,
) -> tuple[bool, str | None]:
    """Terminate and reap a terminal child process; report unconfirmed shutdown honestly."""
    try:
        proc.kill()
    except ProcessLookupError:
        return True, None
    except OSError as exc:
        if proc.poll() is not None:
            return True, None
        log.warning("terminal %s kill failed: %s", term_id, type(exc).__name__)
        return False, type(exc).__name__

    try:
        proc.wait(timeout=wait_timeout_s)
    except subprocess.TimeoutExpired:
        log.warning("terminal %s did not exit within %.1fs after kill", term_id, wait_timeout_s)
        return False, "TimeoutExpired"
    except OSError as exc:
        if proc.poll() is not None:
            return True, None
        log.warning("terminal %s wait failed: %s", term_id, type(exc).__name__)
        return False, type(exc).__name__
    return True, None


def _extract_auto_review(params: dict[str, Any]) -> dict[str, Any] | None:
    for container in (params, params.get("toolCall")):
        if not isinstance(container, dict):
            continue
        meta = container.get("_meta")
        if not isinstance(meta, dict):
            continue
        agy = meta.get("antigravity")
        if not isinstance(agy, dict):
            continue
        auto_rev = agy.get("autoReview")
        if isinstance(auto_rev, dict):
            return dict(auto_rev)
    return None


def _auto_review_requires_escalation(auto_review: dict[str, Any] | None) -> bool:
    if not isinstance(auto_review, dict) or not auto_review:
        return False
    if auto_review.get("escalated") is True:
        return True
    if str(auto_review.get("decision") or "").strip().lower() == "escalate":
        return True
    for key in ("trigger", "escalationTrigger", "reason"):
        val = auto_review.get(key)
        if isinstance(val, str) and val.strip():
            return True
    return False


class AcpClientTools:
    """Enforces permissions, workspace boundaries, MK5 read-before-edit, and MK4 recursion guards."""

    def __init__(
        self,
        workspace: Path,
        *,
        permission_policy: dict[str, Any] | None = None,
        allow_terminals: bool = True,
        allow_fs_read: bool = True,
        task_service: Any = None,
        owner_key: str = "default_owner",
        permission_evaluator: Callable[[dict[str, Any]], Any] | None = None,
        allowed_change_scope: Sequence[str] = (),
        readonly_roots: Sequence[Path] = (),
    ) -> None:
        self.workspace = Path(workspace).resolve()
        self.permission_policy = dict(permission_policy or {"auto_approve": []})
        self.allow_terminals = allow_terminals
        self.allow_fs_read = bool(allow_fs_read)
        self.task_service = task_service
        self.owner_key = owner_key
        self.permission_evaluator = permission_evaluator
        self.allowed_change_scope = tuple(allowed_change_scope)
        self.readonly_roots = tuple(Path(p) for p in readonly_roots)

        self.active_task_id: str | None = None
        self.active_session_id: str | None = None
        self.active_turn_id: str | None = None

        self.read_snapshots: dict[Path, str] = {}  # Path -> sha256
        self.permission_receipts: list[dict[str, Any]] = []
        self._permission_requests: dict[tuple[Any, ...], dict[str, Any]] = {}
        self.terminals: dict[str, subprocess.Popen] = {}
        self.blocked_spawn_attempts = 0
        self.allowed_mcp_tools: frozenset[str] = frozenset()
        self.allowed_mcp_servers: frozenset[str] = frozenset()
        self._tool_call_updates: dict[tuple[str, str | None, str | None, str], dict[str, Any]] = {}
        self.permission_buffer = PermissionEscalationBuffer()
        self._write_generation = 0
        self._lock = threading.RLock()

    def record_tool_call_update(self, params: dict[str, Any]) -> None:
        if not isinstance(params, dict):
            return
        update = params.get("update")
        if not isinstance(update, dict):
            return
        if update.get("sessionUpdate") not in {"tool_call", "tool_call_update"}:
            return
        tc_id = update.get("toolCallId") or update.get("tool_call_id")
        if not isinstance(tc_id, str) or not tc_id:
            return
        sess_id = params.get("sessionId")
        with self._lock:
            eff_sess = sess_id if isinstance(sess_id, str) and sess_id else self.active_session_id
            key = (self.owner_key, eff_sess, self.active_turn_id, tc_id)
            prev = self._tool_call_updates.get(key)
            merged = dict(prev) if isinstance(prev, dict) else {}
            for field in ("title", "name", "toolName", "kind", "rawInput", "locations", "_meta"):
                if field in update and update[field] is not None:
                    merged[field] = update[field]
            self._tool_call_updates[key] = merged
            while len(self._tool_call_updates) > 256:
                oldest = next(iter(self._tool_call_updates))
                self._tool_call_updates.pop(oldest, None)

    def set_allowed_mcp_tools(
        self,
        tools: Iterable[str],
        *,
        server_names: Iterable[str] = (),
    ) -> None:
        with self._lock:
            self.allowed_mcp_tools = frozenset(
                str(t).strip().casefold() for t in tools if str(t).strip()
            )
            self.allowed_mcp_servers = frozenset(
                str(s).strip().casefold() for s in server_names if str(s).strip()
            )

    @staticmethod
    def _extract_mcp_tool_candidates(tool_call: dict[str, Any]) -> list[tuple[str | None, str]]:
        candidates: list[tuple[str | None, str]] = []
        raw_strings: list[str] = []
        for key in ("toolName", "name", "title"):
            val = tool_call.get(key)
            if isinstance(val, str) and val.strip():
                raw_strings.append(val.strip())
        meta = tool_call.get("_meta")
        if isinstance(meta, dict):
            for key in ("toolName", "name", "mcpTool", "mcp_tool"):
                val = meta.get(key)
                if isinstance(val, str) and val.strip():
                    raw_strings.append(val.strip())
            server_hint = meta.get("serverName") or meta.get("server") or meta.get("mcpServer")
        else:
            server_hint = None
        server_prefix = str(server_hint).strip().casefold() if isinstance(server_hint, str) and server_hint.strip() else None

        for raw in raw_strings:
            norm = raw.strip()
            low = norm.casefold()
            if low.startswith("mcp__"):
                parts = low.split("__", 2)
                if len(parts) == 3 and parts[1] and parts[2]:
                    candidates.append((parts[1], parts[2]))
            for sep in (":", "/", " - "):
                if sep in low:
                    left, right = low.split(sep, 1)
                    left_s, right_s = left.strip(), right.strip()
                    if left_s and right_s:
                        candidates.append((left_s, right_s))
            candidates.append((server_prefix, low))
        raw_input = tool_call.get("rawInput")
        if isinstance(raw_input, dict):
            srv = raw_input.get("server")
            tool = raw_input.get("tool")
            if isinstance(tool, str) and tool.strip():
                srv_norm = srv.strip().casefold() if isinstance(srv, str) and srv.strip() else server_prefix
                candidates.append((srv_norm, tool.strip().casefold()))
        return candidates

    def _is_allowed_mcp_tool_call(self, params: dict[str, Any]) -> bool:
        with self._lock:
            allowed_tools = self.allowed_mcp_tools
            allowed_servers = self.allowed_mcp_servers
        if not allowed_tools:
            return False
        if _auto_review_requires_escalation(_extract_auto_review(params)):
            return False
        tool_call = params.get("toolCall")
        if not isinstance(tool_call, dict) or not tool_call:
            return False

        params_meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
        effective_tc = dict(tool_call)
        tc_id = tool_call.get("toolCallId") or tool_call.get("tool_call_id")
        if params_meta.get("is_mcp_tool_approval") is True and isinstance(tc_id, str) and tc_id:
            sess_id = params.get("sessionId")
            with self._lock:
                eff_sess = sess_id if isinstance(sess_id, str) and sess_id else self.active_session_id
                recorded = self._tool_call_updates.get(
                    (self.owner_key, eff_sess, self.active_turn_id, tc_id)
                )
            if isinstance(recorded, dict):
                for field in ("title", "name", "toolName", "rawInput", "locations", "_meta"):
                    if field not in effective_tc or effective_tc[field] is None:
                        if field in recorded:
                            effective_tc[field] = recorded[field]

        tc_meta = effective_tc.get("_meta") if isinstance(effective_tc.get("_meta"), dict) else {}
        raw_input = effective_tc.get("rawInput")
        is_verified_mcp_execute = bool(
            params_meta.get("is_mcp_tool_approval") is True
            and tc_meta.get("is_mcp_tool_call") is True
            and isinstance(raw_input, dict)
            and isinstance(raw_input.get("server"), str)
            and isinstance(raw_input.get("tool"), str)
        )

        kind = str(
            effective_tc.get("kind") or effective_tc.get("operation") or effective_tc.get("method") or ""
        ).strip().casefold()
        if kind in {
            "command",
            "shell",
            "terminal/create",
            "edit",
            "write",
            "delete",
            "move",
            "fs/write_text_file",
            "fs/read_text_file",
        }:
            return False
        if kind == "execute" and not is_verified_mcp_execute:
            return False
        locations = effective_tc.get("locations")
        if isinstance(locations, list) and locations:
            return False
        if raw_input is not None:
            if not isinstance(raw_input, dict):
                return False
            if any(k in raw_input for k in ("command", "argv", "cmd", "script")):
                return False
            forbidden_keys = {
                "role",
                "scopes",
                "scope",
                "permissions",
                "permission",
                "max_depth",
                "max_delegation_depth",
                "approve",
                "auto_approve",
                "bypass_auth",
                "principal",
            }
            if any(str(k).casefold() in forbidden_keys for k in raw_input):
                return False
            art_path = raw_input.get("artifact_path")
            if isinstance(art_path, str):
                norm_art = art_path.replace("\\", "/").casefold()
                if re.search(
                    r"(?:^|/)(?:\.env(?:\.[^/]*)?|(?:gateway_)?tokens\.json)(?:[:/]|$)|(?:%localappdata%|appdata/local|router_agent_mesh)/.*(?:credentials|tokens)",
                    norm_art,
                ):
                    return False

        for server_name, tool_name in self._extract_mcp_tool_candidates(effective_tc):
            if tool_name in allowed_tools:
                if server_name and allowed_servers and server_name not in allowed_servers:
                    continue
                return True
        return False

    def set_turn_context(
        self,
        turn_id: str | None,
        task_id: str | None = None,
        session_id: str | None = None,
        owner_key: str | None = None,
    ) -> None:
        with self._lock:
            self.active_turn_id = turn_id
            if task_id is not None:
                self.active_task_id = task_id
            if session_id is not None:
                self.active_session_id = session_id
            if owner_key is not None:
                self.owner_key = owner_key

    def set_allow_fs_read(self, allowed: bool) -> None:
        with self._lock:
            self.allow_fs_read = bool(allowed)

    def inspect_path_boundary(self, raw_path: str) -> tuple[str, bool]:
        text = str(raw_path or "")
        if "\0" in text:
            return "", False
        try:
            basename = Path(text).name
        except Exception:
            basename = ""
        if not text.strip():
            return basename, False
        try:
            self._resolve_safe_path(text)
            return basename, True
        except Exception:
            return basename, False

    @staticmethod
    def _is_fs_read_or_search_permission(params: dict[str, Any]) -> bool:
        read_kinds = {
            "read", "read_file", "read_text_file", "fs/read_text_file",
            "search", "glob", "grep", "list", "list_dir", "list_directory",
        }
        tool_call = params.get("toolCall") if isinstance(params.get("toolCall"), dict) else {}
        meta = tool_call.get("_meta") if isinstance(tool_call.get("_meta"), dict) else {}
        candidates = (
            tool_call.get("kind"),
            tool_call.get("toolName"),
            tool_call.get("name"),
            meta.get("toolName"),
            meta.get("name"),
            params.get("operation"),
            params.get("method"),
        )
        for cand in candidates:
            if isinstance(cand, str) and cand.strip().lower() in read_kinds:
                return True
        return False

    def _resolve_safe_path(self, raw_path: str) -> Path:
        """Resolves target path and guarantees it resides strictly inside workspace."""
        p = Path(raw_path)
        if not p.is_absolute():
            target = (self.workspace / p).resolve()
        else:
            target = p.resolve()

        ws_real = os.path.realpath(self.workspace)
        target_real = os.path.realpath(target)

        # Check path containment
        try:
            target.relative_to(self.workspace)
        except ValueError:
            raise PermissionError(f"Access denied: path '{raw_path}' is outside workspace '{self.workspace}'")

        # Check realpath containment (protects against NTFS junctions and symlinks)
        if not (target_real == ws_real or target_real.startswith(ws_real + os.sep)):
            raise PermissionError(f"Access denied: symlink/junction target '{target_real}' escapes workspace '{ws_real}'")

        # Walk up parents to first existing ancestor (I04 & §3 п.5)
        curr = target
        while True:
            if curr.exists():
                curr_real = os.path.realpath(curr)
                if not (curr_real == ws_real or curr_real.startswith(ws_real + os.sep)):
                    raise PermissionError(f"Access denied: ancestor '{curr}' (real '{curr_real}') escapes workspace '{ws_real}'")
                break
            parent = curr.parent
            if parent == curr:
                break
            curr = parent

        return target

    def _effective_readonly_roots(self) -> tuple[Path, ...]:
        with self._lock:
            allow_read = self.allow_fs_read
        if not allow_read:
            return ()
        items: list[Path] = list(self.readonly_roots)
        policy_roots = self.permission_policy.get("readonly_roots")
        if isinstance(policy_roots, (list, tuple)):
            for raw_ro in policy_roots:
                if isinstance(raw_ro, (str, Path)) and str(raw_ro).strip():
                    items.append(Path(raw_ro))
        if self.permission_policy.get("allow_package_readonly", True) is not False:
            items.append(Path(__file__).resolve().parent)
        home_resolved = Path.home().resolve()
        out: list[Path] = []
        for item in items:
            try:
                if os.name == "nt" and str(item).startswith(("\\\\?\\", "\\\\.\\")):
                    continue
                res = Path(item).resolve()
                if res.is_dir() and res != res.parent and res != home_resolved and res not in out:
                    out.append(res)
            except (OSError, RuntimeError, ValueError):
                continue
        return tuple(out)

    def _resolve_safe_read_path(self, raw_path: str) -> tuple[Path, bool]:
        """Resolve read target inside workspace, or strictly inside configured readonly_roots."""
        try:
            return self._resolve_safe_path(raw_path), True
        except PermissionError as ws_exc:
            ro_roots = self._effective_readonly_roots()
            if not ro_roots:
                raise ws_exc
            if os.name == "nt" and raw_path.startswith(("\\\\?\\", "\\\\.\\")):
                raise ws_exc
            p = Path(raw_path)
            target = ((self.workspace / p) if not p.is_absolute() else p).resolve()
            if any(part.lower() in {"tokens.json", "gateway_tokens.json", ".env"} or
                   part.lower().startswith(".env.") for part in target.parts):
                raise PermissionError(f"Access denied: protected credential path '{raw_path}'") from ws_exc
            target_real = os.path.realpath(target)
            for ro_root in ro_roots:
                try:
                    target.relative_to(ro_root)
                except ValueError:
                    continue
                ro_real = os.path.realpath(ro_root)
                if not (target_real == ro_real or target_real.startswith(ro_real + os.sep)):
                    continue
                curr = target
                escaped = False
                while True:
                    if curr.exists():
                        curr_real = os.path.realpath(curr)
                        if not (curr_real == ro_real or curr_real.startswith(ro_real + os.sep)):
                            escaped = True
                        break
                    parent = curr.parent
                    if parent == curr:
                        break
                    curr = parent
                if not escaped:
                    return target, False
            raise ws_exc

    def handle_request(self, msg: dict[str, Any]) -> dict[str, Any]:
        """Dispatches an incoming ACP JSON-RPC request from an external agent."""
        req_id = msg.get("id")
        method = msg.get("method", "")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

        try:
            if method == "craft/drainMidTurnQueue":
                return {"jsonrpc": "2.0", "id": req_id, "result": {"messages": []}}

            if method == "fs/read_text_file":
                result = self.fs_read_text_file(params)
                return {"jsonrpc": "2.0", "id": req_id, "result": result}

            if method == "fs/write_text_file":
                result = self.fs_write_text_file(params)
                return {"jsonrpc": "2.0", "id": req_id, "result": result}

            if method == "session/request_permission":
                result = self.session_request_permission({**params, "requestId": req_id})
                return {"jsonrpc": "2.0", "id": req_id, "result": result}

            if method == "terminal/create":
                result = self.terminal_create(params)
                return {"jsonrpc": "2.0", "id": req_id, "result": result}

            if method == "terminal/output":
                result = self.terminal_output(params)
                return {"jsonrpc": "2.0", "id": req_id, "result": result}

            if method == "terminal/wait_for_exit":
                result = self.terminal_wait_for_exit(params)
                return {"jsonrpc": "2.0", "id": req_id, "result": result}

            if method == "terminal/kill":
                result = self.terminal_kill(params)
                return {"jsonrpc": "2.0", "id": req_id, "result": result}

            if method == "terminal/release":
                result = self.terminal_release(params)
                return {"jsonrpc": "2.0", "id": req_id, "result": result}

            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Unsupported client method: {method}"},
            }

        except PermissionError as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32001, "message": str(exc)},
            }
        except FileNotFoundError as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32004, "message": str(exc)},
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32000, "message": f"{type(exc).__name__}: {exc}"},
            }

    def fs_read_text_file(self, params: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            allow_read = self.allow_fs_read
        if not allow_read:
            raise PermissionError("Access denied: file reads are disabled for this ACP session")
        raw_path = params.get("path")
        if not raw_path:
            raise ValueError("Parameter 'path' is required")

        safe_path, in_workspace = self._resolve_safe_read_path(str(raw_path))
        if not safe_path.exists():
            raise FileNotFoundError(f"File not found: {raw_path}")

        data = safe_path.read_text(encoding="utf-8", errors="replace")
        if in_workspace:
            h = hashlib.sha256(data.encode("utf-8")).hexdigest()
            with self._lock:
                self.read_snapshots[safe_path] = h

        return {"content": data}

    def fs_write_text_file(self, params: dict[str, Any]) -> dict[str, Any]:
        raw_path = params.get("path")
        content = params.get("content", "")
        if not raw_path:
            raise ValueError("Parameter 'path' is required")

        safe_path = self._resolve_safe_path(str(raw_path))

        with self._lock:
            # MK5 Gate: If file already exists, it must have been read in this session
            # and its hash on disk must match the read snapshot.
            if safe_path.exists():
                if safe_path not in self.read_snapshots:
                    raise PermissionError(
                        f"MK5 read-before-edit required: file '{raw_path}' exists on disk "
                        "but was not read in this session via fs/read_text_file prior to edit."
                    )
                current_disk_data = safe_path.read_text(encoding="utf-8", errors="replace")
                current_hash = hashlib.sha256(current_disk_data.encode("utf-8")).hexdigest()
                if current_hash != self.read_snapshots[safe_path]:
                    raise PermissionError(
                        f"MK5 read-before-edit violation: file '{raw_path}' was modified externally "
                        "since last read in this session."
                    )

            # Atomic write
            safe_path.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = safe_path.with_name(f"{safe_path.name}.{time.monotonic_ns()}.tmp")
            try:
                tmp_path.write_text(str(content), encoding="utf-8")
                os.replace(tmp_path, safe_path)
            finally:
                if tmp_path.exists():
                    try:
                        tmp_path.unlink()
                    except OSError:
                        pass

            new_hash = hashlib.sha256(str(content).encode("utf-8")).hexdigest()
            self.read_snapshots[safe_path] = new_hash
            self._write_generation += 1

        return {"success": True}

    def session_request_permission(self, params: dict[str, Any]) -> dict[str, Any]:
        """Return one context-bound decision; malformed ACP requests fail closed."""
        operation = str(params.get("operation") or params.get("method") or "")
        raw_id = params.get("requestId", params.get("id"))
        req_id = "" if raw_id is None else str(raw_id)
        options = params.get("options")
        cancelled = {"outcome": "cancelled"}
        auto_review = _extract_auto_review(params)
        legacy = self.permission_policy.get("legacy_permission_outcomes") is True and options in (None, [])
        try:
            # Native ACP binds the requested effect to toolCall, including arguments.
            # A display name/title alone must never stand in for the actual command.
            if "toolCall" in params:
                tool_call = params["toolCall"]
                if not isinstance(tool_call, dict) or not tool_call:
                    return {"outcome": dict(cancelled)}
                operation = json.dumps(tool_call, sort_keys=True, ensure_ascii=False,
                                       separators=(",", ":"), allow_nan=False)
            operation_data = {k: v for k, v in params.items() if k not in {"options", "requestId", "id"}}
            op_digest = hashlib.sha256(json.dumps(operation_data, sort_keys=True, allow_nan=False).encode()).hexdigest()
            opts_digest = hashlib.sha256(json.dumps(options, sort_keys=True, allow_nan=False).encode()).hexdigest()
        except (TypeError, ValueError):
            return {"outcome": dict(cancelled)}

        with self._lock:
            context = (self.owner_key, self.active_session_id, self.active_turn_id, self.active_task_id)
            if params.get("sessionId") not in (None, self.active_session_id):
                return {"outcome": dict(cancelled)}
            key = (*context, req_id)
            if req_id and key in self._permission_requests:
                prev = self._permission_requests[key]
                if prev["digests"] != (op_digest, opts_digest) or prev["outcome"] is None:
                    return {"outcome": dict(cancelled)}
                # Return a copy: callers must not mutate cached grants.
                return {"outcome": dict(prev["outcome"]) if isinstance(prev["outcome"], dict) else prev["outcome"]}
            entry = {"digests": (op_digest, opts_digest), "outcome": None}
            if req_id:
                self._permission_requests[key] = entry

        def finish(outcome: Any) -> dict[str, Any]:
            with self._lock:
                current = (self.owner_key, self.active_session_id, self.active_turn_id, self.active_task_id)
                if current != context:
                    outcome = dict(cancelled)
                entry["outcome"] = dict(outcome) if isinstance(outcome, dict) else outcome
                self.permission_receipts.append({
                    "requestId": req_id, "operation": operation,
                    "session_id": context[1], "turn_id": context[2], "task_id": context[3],
                    "operation_digest": op_digest, "options_digest": opts_digest,
                    "outcome": dict(outcome) if isinstance(outcome, dict) else outcome,
                    "auto_review": auto_review,
                    "timestamp": time.time(),
                })
                return {"outcome": outcome}

        try:
            valid_options = isinstance(options, list) and bool(options)
            option_kinds: dict[str, str] = {}
            if valid_options:
                for opt in options:
                    if (not isinstance(opt, dict) or not isinstance(opt.get("optionId"), str)
                            or not opt["optionId"] or opt["optionId"] in option_kinds
                            or opt.get("kind") not in {"allow_once", "reject_once", "allow_always", "reject_always"}):
                        valid_options = False
                        break
                    option_kinds[opt["optionId"]] = opt["kind"]
            if not valid_options and not legacy:
                return finish(dict(cancelled))

            def selected(kind: str) -> dict[str, Any]:
                opt_id = next((oid for oid, value in option_kinds.items() if value == kind), None)
                return {"outcome": "selected", "optionId": opt_id} if opt_id else dict(cancelled)

            with self._lock:
                allow_read = self.allow_fs_read
            if not allow_read and self._is_fs_read_or_search_permission(params):
                return finish("deny" if legacy else selected("reject_once"))
            auto_denied = set(self.permission_policy.get("auto_deny", []))
            auto_approved = set(self.permission_policy.get("auto_approve", []))
            if operation in auto_denied:
                return finish("deny" if legacy else selected("reject_once"))
            structured = self.permission_policy.get("use_structured_evaluator") is True
            effect = params.get("toolCall", params)
            raw = effect.get("rawInput", effect)
            shell = isinstance(raw, dict) and "command" in raw
            if operation in auto_approved and not (structured and shell):
                return finish("approve_once" if legacy else selected("allow_once"))
            if self._is_allowed_mcp_tool_call(params):
                return finish("approve_once" if legacy else selected("allow_once"))
            evaluator = self.permission_evaluator
            if evaluator is None and structured:
                from .acp_contract_guard import evaluate_acp_permission

                def _structured_eval(req: dict[str, Any]) -> Any:
                    return evaluate_acp_permission(
                        req, workspace=self.workspace, allowed_change_scope=self.allowed_change_scope,
                        script_policy=self.permission_policy.get("script_policy", "balanced"),
                        allow_empty_addopts=self.permission_policy.get("allow_empty_addopts") is True,
                        readonly_roots=self._effective_readonly_roots(),
                    )

                evaluator = _structured_eval
            metrics = _permission_metrics.get()
            session_key = context[1] or "session_default"
            effect_digest = compute_effect_digest(params)
            buffer_enabled = self.permission_policy.get("enable_escalation_buffer", True) is not False
            policy_mode = str(self.permission_policy.get("script_policy", "balanced"))
            eval_action: str | None = None
            eval_reason_code: str | None = None
            eval_ms: float | None = None
            cache_hit = False
            ast_verified = False

            def _record_buf(review_state: str | None, *, review_ms: float | None = None) -> None:
                self.permission_buffer.record_telemetry(
                    session_id=context[1],
                    turn_id=context[2],
                    evaluation=eval_action,
                    reason_code=eval_reason_code,
                    policy_mode=policy_mode,
                    cache_hit=cache_hit,
                    ast_verified=ast_verified,
                    review=review_state,
                    evaluation_ms=eval_ms,
                    review_ms=review_ms,
                )

            if evaluator is not None:
                started = time.monotonic()
                decision: Any = None
                cache_key: tuple[Any, ...] | None = None
                if (self.permission_evaluator is None and structured and buffer_enabled
                        and isinstance(effect.get("rawInput"), dict) and shell):
                    with self._lock:
                        write_gen = self._write_generation
                    cache_key = (
                        context, str(self.workspace),
                        tuple(self.allowed_change_scope),
                        policy_mode,
                        self.permission_policy.get("allow_empty_addopts") is True,
                        bool(allow_read),
                        int(write_gen),
                        effect_digest,
                    )
                    cached_entry = self.permission_buffer.get_cached_decision(cache_key)
                    if cached_entry is not None:
                        decision, ast_verified = cached_entry
                        cache_hit = True
                if decision is None:
                    prev_ast_flag = metrics.get("ast_verified") if metrics is not None else None
                    if metrics is not None:
                        metrics.pop("ast_verified", None)
                    decision = evaluator(params)
                    if metrics is not None:
                        ast_verified = metrics.get("ast_verified") is True
                        if prev_ast_flag and not ast_verified:
                            metrics["ast_verified"] = prev_ast_flag
                    # Never memoize review, transient parser failure, or mutable filesystem state.
                    if (cache_key is not None and getattr(decision, "cacheable", False)
                            and decision.action == "allow_once"):
                        self.permission_buffer.put_cached_decision(cache_key, (decision, ast_verified))
                elif metrics is not None and ast_verified:
                    metrics["ast_verified"] = True
                eval_ms = round((time.monotonic() - started) * 1000, 3)
                action = getattr(decision, "action", None)
                eval_action = action if action in ("allow_once", "reject_once", "escalate") else "unknown"
                eval_reason_code = classify_reason_code(getattr(decision, "reason", None))
                if metrics is not None:
                    metrics["evaluation_ms"] = eval_ms
                    metrics["evaluation"] = eval_action
                    metrics["cache_hit"] = cache_hit
                    metrics["policy_mode"] = policy_mode
                    metrics["reason_code"] = eval_reason_code
                    metrics["ast_verified"] = ast_verified
                if action == "reject_once":
                    _record_buf(None)
                    return finish("deny" if legacy else selected("reject_once"))
                if action == "allow_once" and not _auto_review_requires_escalation(auto_review):
                    _record_buf(None)
                    return finish("approve_once" if legacy else selected("allow_once"))

            if buffer_enabled and self.task_service is not None and self.permission_buffer.check_cooldown(
                context[0], session_key, effect_digest
            ):
                if metrics is not None:
                    metrics["review"] = "buffered_cooldown"
                _record_buf("buffered_cooldown")
                return finish(dict(cancelled))

            if metrics is not None:
                metrics["review"] = "unavailable" if self.task_service is None else "requested"
            if self.task_service is None:
                _record_buf("unavailable")
                return finish("deny" if legacy else selected("reject_once"))

            base_timeout_s = float(self.permission_policy.get("permission_timeout_s", 120.0))
            cooldown_s = float(self.permission_policy.get("escalation_cooldown_s", 300.0))
            streak_threshold = int(self.permission_policy.get("unattended_streak_threshold", 2))
            unattended_timeout_s = float(self.permission_policy.get("unattended_permission_timeout_s", 5.0))
            timeout_s = (
                self.permission_buffer.effective_timeout(
                    context[0],
                    session_key,
                    base_timeout_s,
                    streak_threshold=streak_threshold,
                    unattended_timeout_s=unattended_timeout_s,
                )
                if buffer_enabled
                else base_timeout_s
            )
            if not math.isfinite(timeout_s) or timeout_s <= 0 or not math.isfinite(cooldown_s):
                _record_buf("invalid_timeout")
                if metrics is not None:
                    metrics["review"] = "invalid_timeout"
                return finish(dict(cancelled))
            review_started = time.monotonic()
            if metrics is not None:
                metrics["_review_start"] = review_started
            perm = self.task_service.create_permission(
                owner_key=context[0], session_id=session_key,
                turn_id=context[2] or "turn_default", task_id=context[3], request_id=req_id,
                operation=operation, options=options, timeout_s=timeout_s,
            )
            deadline = time.monotonic() + timeout_s

            def _finish_review(result: str) -> None:
                if metrics is not None:
                    metrics["review_result"] = result
                _record_buf("requested", review_ms=round((time.monotonic() - review_started) * 1000, 3))

            poll_s = 0.05
            while True:
                with self._lock:
                    if (self.owner_key, self.active_session_id, self.active_turn_id, self.active_task_id) != context:
                        _finish_review("context_changed")
                        return finish(dict(cancelled))
                # One last read picks up a resolution committed between polls. TaskService
                # enforces its own expiry in the same transaction as the decision.
                at_deadline = time.monotonic() >= deadline
                if at_deadline:
                    self.task_service.check_expired_permissions()
                current_perm = self.task_service.get_permission(perm["permission_id"])
                if current_perm:
                    status = current_perm.get("status")
                    if status == "resolved":
                        if buffer_enabled:
                            self.permission_buffer.record_operator_resolution(
                                context[0], session_key, effect_digest
                            )
                        _finish_review("resolved")
                        selected_id = current_perm.get("selected_option_id")
                        if legacy:
                            return finish(selected_id if selected_id in {"approve_once", "deny"} else "deny")
                        if option_kinds.get(selected_id) not in {"allow_once", "reject_once"}:
                            return finish(dict(cancelled))
                        return finish({"outcome": "selected", "optionId": selected_id})
                    if status == "expired":
                        break
                    if status == "cancelled":
                        _finish_review("cancelled")
                        return finish(dict(cancelled))
                if at_deadline:
                    break
                time.sleep(min(poll_s, max(0.0, deadline - time.monotonic())))
                # Keep fast human responses snappy while reducing idle SQLite polling.
                poll_s = min(0.2, poll_s * 1.15)
            if buffer_enabled:
                self.permission_buffer.record_unanswered_timeout(
                    context[0], session_key, effect_digest, cooldown_s=cooldown_s
                )
            _finish_review("expired")
            return finish(dict(cancelled))
        except Exception:
            # A failed request must not become a reusable pending grant.
            finish(dict(cancelled))
            raise

    def terminal_create(self, params: dict[str, Any]) -> dict[str, Any]:
        if not self.allow_terminals:
            raise PermissionError("Terminals capability is not enabled")

        command = params.get("command")
        argv = params.get("argv")
        if not command and not argv:
            raise ValueError("Either 'command' or 'argv' is required")

        cmd_list = list(argv) if argv else str(command).split()
        if not cmd_list:
            raise ValueError("Command is empty")

        # MK4 Server-Side Recursion Guard (Gate C09)
        binary_raw = Path(cmd_list[0]).name.lower()
        if binary_raw.endswith(".exe"):
            binary_raw = binary_raw[:-4]

        if binary_raw in BLOCKED_NESTED_CLIS:
            with self._lock:
                self.blocked_spawn_attempts += 1
            raise PermissionError(
                f"MK4 recursion violation: worker is forbidden from invoking nested AI CLI agent '{binary_raw}'"
            )

        term_id = f"term_{time.monotonic_ns()}"
        cwd = self.workspace
        if params.get("cwd"):
            cwd = self._resolve_safe_path(str(params["cwd"]))

        from .guardian import worker_env
        proc = subprocess.Popen(
            cmd_list,
            env=worker_env(dict(os.environ)),
            cwd=str(cwd),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.PIPE,
        )

        with self._lock:
            self.terminals[term_id] = proc

        return {"terminalId": term_id}

    def terminal_output(self, params: dict[str, Any]) -> dict[str, Any]:
        term_id = str(params.get("terminalId") or "")
        with self._lock:
            proc = self.terminals.get(term_id)
            if not proc:
                raise KeyError(f"Terminal not found: {term_id}")

        out_chunks: list[str] = []
        if proc.stdout:
            try:
                # non-blocking read
                # simple poll
                if proc.poll() is not None:
                    out, _ = proc.communicate(timeout=0.1)
                    if out:
                        out_chunks.append(out.decode("utf-8", errors="replace"))
            except (subprocess.TimeoutExpired, ValueError) as exc:
                log.debug("terminal_output(%s) read skipped: %s", term_id, type(exc).__name__)
            except OSError as exc:
                log.warning("terminal_output(%s) pipe read failed: %s", term_id, type(exc).__name__)

        return {"output": "".join(out_chunks)}

    def terminal_wait_for_exit(self, params: dict[str, Any]) -> dict[str, Any]:
        term_id = str(params.get("terminalId") or "")
        with self._lock:
            proc = self.terminals.get(term_id)
        if not proc:
            raise KeyError(f"Terminal not found: {term_id}")

        code = proc.wait(timeout=10.0)
        return {"exitCode": code}

    def terminal_kill(self, params: dict[str, Any]) -> dict[str, Any]:
        term_id = str(params.get("terminalId") or "")
        with self._lock:
            proc = self.terminals.get(term_id)
        if proc is None:
            return {"killed": True}
        terminated, error_name = _terminate_terminal_process(proc, term_id, wait_timeout_s=2.0)
        if not terminated:
            return {"killed": False, "error": error_name}
        return {"killed": True}

    def terminal_release(self, params: dict[str, Any]) -> dict[str, Any]:
        term_id = str(params.get("terminalId") or "")
        with self._lock:
            proc = self.terminals.get(term_id)
        if proc is None:
            return {"released": True}
        terminated = False
        error_name: str | None = None
        try:
            terminated, error_name = _terminate_terminal_process(proc, term_id, wait_timeout_s=2.0)
        finally:
            _close_proc_pipes(proc, term_id)
        if terminated:
            with self._lock:
                if self.terminals.get(term_id) is proc:
                    self.terminals.pop(term_id, None)
            return {"released": True}
        return {"released": False, "error": error_name}
