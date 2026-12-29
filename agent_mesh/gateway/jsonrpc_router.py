"""JSON-RPC 2.0 routing, mesh meta methods, cancel and policy reload"""

from __future__ import annotations

import logging


from contextlib import nullcontext
import hashlib
import inspect
import json
from pathlib import Path
import re
import secrets
import sys
import threading
import time
from typing import Any

from agent_mesh.gateway.acceptance_gate import gate_of, gated
from agent_mesh.bus_clocks import MAX_EXECUTION_BUDGET_S, validate_budget
from agent_mesh.bus_config import _has_scope
from agent_mesh.events import redact_secrets
from agent_mesh.worker_telemetry import WorkerRun
from agent_mesh.bus_lifecycle import (
    authorize,
    owner_key_for_token,
    verify_hop,
)
from agent_mesh.qwen_serve_supervisor import (
    QwenTransportError,
)
from agent_mesh.gateway.constants import (
    _MODULAR_CALL_METHODS,
    _STAGE_CONTROL_METHODS,
    _INVOCATION_METADATA_KEYS,
    _ACP_SESSION_SKILL,
    _PIPELINE_SKILL,
    _ASYNC_CAPABLE_SKILLS,
    AGENT_ARGV_TEMPLATES,
)


def _pc(name: str) -> Any:
    """Resolve process-control helpers at call time (monkeypatch-safe via facade)."""
    mod = sys.modules.get("agent_mesh.a2a_mk4_gateway")
    fn = getattr(mod, name, None) if mod is not None else None
    if fn is None:
        from agent_mesh import deterministic_dispatcher
        fn = getattr(deterministic_dispatcher, name)
    return fn


def _bearer(header: str | None) -> str:
    if not header:
        return ""
    text = header.strip()
    if text.lower().startswith("bearer "):
        return text[7:].strip()
    return ""


def _rpc_error(
    req_id: Any,
    code: int,
    message: str,
    *,
    reason: str | None = None,
    data: Any = None,
) -> dict[str, Any]:
    error: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        safe_data = redact_secrets(data)
        if isinstance(safe_data, dict):
            merged = dict(safe_data)
            if reason and "code" not in merged:
                merged["code"] = reason
            error["data"] = merged
        elif reason:
            error["data"] = {"code": reason, "detail": safe_data}
        else:
            error["data"] = safe_data
    elif reason:
        error["data"] = {"code": reason}
    return {"jsonrpc": "2.0", "id": req_id, "error": error}


def _rpc_error_from_exception(
    req_id: Any,
    exc: Exception,
    *,
    include_reason: bool = True,
) -> dict[str, Any] | None:
    rpc_code = getattr(exc, "rpc_code", None)
    if not isinstance(rpc_code, int):
        return None
    raw_msg = getattr(exc, "message", None)
    message = redact_secrets(str(raw_msg if raw_msg is not None else exc))
    raw_reason = getattr(exc, "code", None) if include_reason else None
    reason = raw_reason if isinstance(raw_reason, str) and raw_reason else None
    data = getattr(exc, "data", None)
    return _rpc_error(req_id, rpc_code, message, reason=reason, data=data)


def _as_int(value: Any) -> int | None:
    return value if type(value) is int else None


def _check_json_depth(value: Any, depth: int = 0) -> None:
    if isinstance(value, (dict, list)):
        if depth >= 128:
            raise QwenTransportError("message nested too deeply")
        for item in (value.values() if isinstance(value, dict) else value):
            _check_json_depth(item, depth + 1)


class JsonRpcRouterMixin:
    """Mixin for MK4A2AGateway: JSON-RPC 2.0 routing, mesh meta methods, cancel and policy reload."""


    @staticmethod
    def _extract_payload(params: dict[str, Any]) -> dict[str, Any]:
        _check_json_depth(params)
        message = params.get("message", {})
        if not isinstance(message, dict):
            raise QwenTransportError("message must be an object")
        parts = message.get("parts", [])
        if not isinstance(parts, list) or not all(isinstance(part, dict) for part in parts):
            raise QwenTransportError("parts must be a list of objects")
        for part in parts:
            if part.get("kind") == "data" and isinstance(part.get("data"), dict):
                return part["data"]
            if "text" in part and isinstance(part["text"], str):
                text = part["text"].strip()
                try:
                    parsed = json.loads(text)
                    _check_json_depth(parsed)
                    if isinstance(parsed, dict):
                        return parsed
                except RecursionError as exc:
                    raise QwenTransportError("message nested too deeply") from exc
                except ValueError:
                    pass
                return {"skill": "delegate_cli_agent", "agent": "qwen", "prompt": text}
        if isinstance(params.get("data"), dict):
            return params["data"]
        raise QwenTransportError("No valid A2A message part found")

    def _reject_unverified(self, task_id: str) -> None:
        """Verification or storing its verdict failed: the task must not stay 'completed'."""
        log = logging.getLogger(__name__)
        log.error("acceptance could not be recorded for %s", task_id, exc_info=True)
        try:
            self.task_service.record_acceptance(task_id, "EVIDENCE_INCOMPLETE", task_state="QUARANTINED")
        except Exception:
            gate_of(self).keep(task_id)
            log.error("task %s is held: rejection could not be stored", task_id, exc_info=True)

    @gated
    def handle_jsonrpc(
        self,
        rpc: dict[str, Any],
        *,
        authorization: str | None = None,
        hop_token: str | None = None,
        root_conversation_id: str | None = None,
        tool_call_id: str | None = None,
        strict_cancel: bool = False,
    ) -> dict[str, Any]:
        if not isinstance(rpc, dict):
            return _rpc_error(None, -32600, "request must be an object")
        req_id = rpc.get("id")
        method = str(rpc.get("method") or "")
        params = rpc.get("params", {})
        if not isinstance(params, dict):
            return _rpc_error(req_id, -32602, "params must be an object")
        principal = self.token_registry.authenticate(_bearer(authorization))
        if hop_token:
            hop_depth = verify_hop(self._hop_secret, hop_token)
            if hop_depth is None:
                return _rpc_error(req_id, -32002, "authentication required")
        else:
            hop_depth = None
        role = None if principal is None else principal.role
        scopes = None if principal is None else principal.scopes
        max_depth = 0 if principal is None else principal.max_depth
        caller = None if principal is None else owner_key_for_token(principal.token)
        stage_actor = None
        if principal is not None:
            raw_owner = (getattr(principal, "owner_id", "") or "").strip()
            default_owner_hash = hashlib.sha256(principal.token.encode("utf-8")).hexdigest()[:32]
            stage_actor = raw_owner if (raw_owner and raw_owner != default_owner_hash) else caller
        task_id = str(params.get("id") or "")
        task_owner = self._book.owner_of(task_id) if task_id else None
        decision = authorize(
            role=role,
            scopes=scopes,
            max_depth=max_depth,
            method=method,
            hop_depth=hop_depth,
            task_owner=task_owner,
            caller_owner=caller,
        )
        if method in {"tasks/get", "tasks/cancel"} and not decision.allowed:
            return _rpc_error(req_id, -32002, decision.reason)
        if (
            method in {"message/send", "tasks/send"}
            and not decision.allowed
            and (self.contract_hook is None or caller is None)
        ):
            return _rpc_error(req_id, -32002, decision.reason)

        if method == "tasks/wait_any":
            return self._rpc_tasks_wait_any(
                req_id=req_id,
                params=params,
                role=role,
                scopes=scopes,
                max_depth=max_depth,
                caller=caller,
                hop_depth=hop_depth,
            )

        if method == "tasks/get":
            task = self._book.get(task_id)
            if task is None:
                return _rpc_error(req_id, -32001, f"Task not found: {task_id}")
            from agent_mesh import acp_activity

            task = gate_of(self).mask(task, task_id)
            if "failure_offset" in params:
                from agent_mesh.failure_index import page

                try:
                    result = page(task_id, task, params["failure_offset"])
                except ValueError as exc:
                    return _rpc_error(req_id, -32602, str(exc))
                return {"jsonrpc": "2.0", "id": req_id, "result": result}
            activity = acp_activity.get(task_id)
            if activity is not None:
                task = {**task, "activity": activity}
            return {"jsonrpc": "2.0", "id": req_id, "result": task}

        if method == "tasks/cancel":
            return self._rpc_tasks_cancel(
                req_id=req_id,
                task_id=task_id,
                params=params,
                role=role,
                scopes=scopes,
                caller=caller,
                hop_depth=hop_depth,
                root_conversation_id=root_conversation_id,
                tool_call_id=tool_call_id,
                strict_cancel=strict_cancel,
            )

        if method in _STAGE_CONTROL_METHODS:
            if caller is None or role is None:
                return _rpc_error(req_id, -32002, "authentication required")
            name = _STAGE_CONTROL_METHODS[method]
            handler = getattr(self.contract_hook, name, None)
            if not callable(handler):
                return _rpc_error(req_id, -32601, f"Method not found: {method}")
            depth = int(hop_depth or 0)
            if name == "advise_stage_budget" and (role not in {"operator", "orchestrator"} or depth):
                return _rpc_error(req_id, -32002, "STAGE_KIT_OPERATOR_ONLY")
            kwargs = {**params, "principal_role": role, "hop_depth": depth}
            if name == "request_stage_capability":
                if not stage_actor or set(params) - {"task_id", "session_id", "capability", "reason", "ttl_s"}:
                    return _rpc_error(req_id, -32602, "Invalid grant request")
                if root_conversation_id and root_conversation_id != params.get("session_id"):
                    return _rpc_error(req_id, -32002, "Session mismatch")
                kwargs["agent_id"] = stage_actor
            if name == "assign_stage_kit":
                if role not in {"operator", "orchestrator"} or depth:
                    return _rpc_error(req_id, -32002, "STAGE_KIT_OPERATOR_ONLY")
                if params.get("expected_rev") is None:
                    return _rpc_error(req_id, -32602, "expected_rev required")
                kwargs["actor"] = stage_actor or caller
            try:
                result = handler(**kwargs)
            except (ValueError, TypeError) as exc:
                return _rpc_error(req_id, -32602, str(exc))
            except Exception as exc:
                rpc_err = _rpc_error_from_exception(req_id, exc)
                if rpc_err is None:
                    raise
                return rpc_err
            return {"jsonrpc": "2.0", "id": req_id, "result": result}

        if method in {"mesh.catalog_index", "mesh/catalog_index"}:
            return self._rpc_catalog_index(
                req_id=req_id,
                params=params,
                role=role,
                scopes=scopes,
                caller=stage_actor,
                hop_depth=hop_depth,
                root_conversation_id=root_conversation_id,
            )

        if method in {"mesh.capability_schema", "mesh/capability_schema"}:
            return self._rpc_capability_schema(
                req_id=req_id,
                params=params,
                role=role,
                scopes=scopes,
                caller=stage_actor,
                hop_depth=hop_depth,
                root_conversation_id=root_conversation_id,
            )

        if method in {"mesh.exposed_tools", "mesh/exposed_tools"}:
            return self._rpc_exposed_tools(
                req_id=req_id,
                params=params,
                role=role,
                scopes=scopes,
                caller=stage_actor,
                hop_depth=hop_depth,
                root_conversation_id=root_conversation_id,
            )

        modular_call = method in _MODULAR_CALL_METHODS
        if modular_call or method in ("message/send", "tasks/send"):
            hook_snap = (
                self.contract_hook.policy_snapshot()
                if self.contract_hook is not None and hasattr(self.contract_hook, "policy_snapshot")
                else None
            )
            modular_enabled = (
                getattr(hook_snap, "modular_adapters_enabled", None)
                if hook_snap is not None
                else None
            )
            if modular_enabled is None:
                modular_enabled = getattr(self.contract_hook, "modular_adapters_enabled", False)
            context_level: object = None
            if modular_call and not modular_enabled:
                return _rpc_error(req_id, -32601, f"Method not found: {method}")
            if caller is None:
                return _rpc_error(req_id, -32002, "authentication required")
            metadata = params.get("metadata") if isinstance(params.get("metadata"), dict) else {}
            if modular_call:
                if "metadata" in params and not isinstance(params["metadata"], dict):
                    return _rpc_error(req_id, -32602, "metadata must be an object")
                metadata = {key: value for key, value in metadata.items() if key in _INVOCATION_METADATA_KEYS}
            raw_task_id = params.get("id") or (metadata.get("task_id") if modular_call else None)
            if modular_call and raw_task_id is not None and (
                not isinstance(raw_task_id, str) or not 4 <= len(raw_task_id) <= 128
                or raw_task_id != raw_task_id.strip()
            ):
                return _rpc_error(req_id, -32602, "task_id must be a trimmed string of 4 to 128 characters")
            task_id = str(raw_task_id or f"task-{secrets.token_hex(8)}")
            try:
                if modular_call:
                    is_mesh_invoke = method in {"mesh.invoke", "mesh/invoke"}
                    capability_name = params.get("canonical_id") if is_mesh_invoke else params.get("name")
                    if not isinstance(capability_name, str) or not isinstance(params.get("arguments"), dict):
                        return _rpc_error(
                            req_id,
                            -32602,
                            "canonical_id and arguments object are required"
                            if is_mesh_invoke
                            else "name and arguments object are required",
                        )
                    try:
                        active_catalog = hook_snap.catalog if hook_snap is not None else self.contract_hook.catalog
                        capability = active_catalog.resolve(capability_name)
                    except KeyError:
                        return _rpc_error(req_id, -32602, "Unknown capability")
                    if (
                        is_mesh_invoke
                        and capability.exposure not in {"eager", "on_demand"}
                        and self.contract_hook is None
                    ):
                        return _rpc_error(req_id, -32002, "Capability is unavailable through mesh.invoke")
                    if capability.name_mapping.canonical_id == "mesh.tasks.cancel":
                        self.contract_hook.validate_modular_arguments(capability, params["arguments"])
                        return self.handle_jsonrpc(
                            {**rpc, "method": "tasks/cancel", "params": {
                                "id": params["arguments"]["task_id"], "metadata": metadata,
                            }},
                            authorization=authorization, hop_token=hop_token,
                            root_conversation_id=root_conversation_id, tool_call_id=tool_call_id,
                            strict_cancel=True,
                        )
                    payload = {
                        "capability": capability.name_mapping.canonical_id,
                        "arguments": params["arguments"],
                        **{key: metadata[key] for key in (
                            "worktree_path", "staging_id", "preview_token", "approval_token",
                            "explicit_user_opt_in",
                        ) if key in metadata},
                    }
                else:
                    payload = dict(self._extract_payload(params))
                    # Policy lookup and dispatch must refer to the same operation.
                    raw_skill = payload.get("skill", "exec_argv")
                    if not isinstance(raw_skill, str) or not raw_skill.strip():
                        return _rpc_error(req_id, -32602, "Invalid skill")
                    skill = raw_skill.strip()
                    if "skill" in payload:
                        payload["skill"] = skill
                    declared = payload.get("capability")
                    if declared is None:
                        declared = metadata.get("capability")
                    if declared is not None and skill in {
                        "exec_argv", "delegate_cli_agent", "isolated_worktree_task", _ACP_SESSION_SKILL,
                    }:
                        catalog = getattr(hook_snap, "catalog", None)
                        try:
                            same = (isinstance(declared, str) and bool(declared.strip()) and
                                    catalog.resolve(declared.strip()).name_mapping.canonical_id
                                    == catalog.resolve(skill).name_mapping.canonical_id)
                        except (AttributeError, KeyError, ValueError):
                            same = False
                        if not same:
                            return _rpc_error(req_id, -32602, "CAPABILITY_SKILL_MISMATCH")
                    for field in ("context_pack_uri", "context_tokens"):
                        if payload.get(field) is None:
                            payload.pop(field, None)
                context_level = payload.get("context_level", "L1" if payload.get("context_pack_uri") else None)
                payload.pop("_task_id", None)
                payload.pop("current_depth", None)
                if not modular_call and payload.get("skill") == _ACP_SESSION_SKILL:
                    payload = self._normalize_acp_session_payload(payload)
                canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False)
                if not modular_call and payload.get("skill") in (
                    "delegate_cli_agent", "isolated_worktree_task", _ACP_SESSION_SKILL,
                ) and any(k in payload for k in ("context_level", "context_tokens", "context_pack_uri")):
                    from agent_mesh.delegation_context import pack_delegation

                    if not decision.allowed:
                        return _rpc_error(req_id, -32002, decision.reason)
                    if payload.get("skill") != _ACP_SESSION_SKILL and str(payload.get("agent")).lower() == "cursor":
                        raise ValueError("context options unsupported for this profile")
                    payload = pack_delegation(
                        payload, owner=caller, can_read=_has_scope(scopes, "task:get"),
                        lookup=self.task_service.get_task,
                    )
            except (QwenTransportError, ValueError, TypeError) as exc:
                err_msg = str(exc)
                if err_msg.startswith("WORKTREE_SCOPE_INVALID"):
                    return _rpc_error(req_id, -32002, err_msg)
                return _rpc_error(req_id, -32602, "invalid task payload")
            except Exception as exc:
                if modular_call:
                    rpc_err = _rpc_error_from_exception(req_id, exc)
                    if rpc_err is not None:
                        return rpc_err
                raise
            request_sha256 = hashlib.sha256(canonical.encode()).hexdigest()
            is_acp_session = not modular_call and payload.get("skill") in {_ACP_SESSION_SKILL, _PIPELINE_SKILL}
            if is_acp_session and not decision.allowed:
                # MK4: an ACP session is a CLI hop; leaf/depth-exhausted callers
                # cannot open one even when a contract hook is installed.
                return _rpc_error(req_id, -32002, decision.reason)
            effective_root_convo = (
                root_conversation_id
                or metadata.get("rootConversationId")
                or metadata.get("root_conversation_id")
                or metadata.get("antigravity.google/root_conversation_id")
                or ""
            )
            effective_tc_id = (
                tool_call_id
                or metadata.get("toolCallId")
                or metadata.get("tool_call_id")
                or ""
            )
            if modular_call and any(
                not isinstance(value, str) or len(value) > 256 or "\r" in value or "\n" in value
                for value in (effective_root_convo, effective_tc_id)
            ):
                return _rpc_error(req_id, -32602, "Invalid conversation or tool-call identifier")
            dispatch_ctx = None
            if self.contract_hook is not None:
                try:
                    before_kwargs: dict[str, Any] = {}
                    if modular_call:
                        before_kwargs["modular_call"] = True
                        before_kwargs["root_conversation_id"] = str(effective_root_convo)
                    before_params = inspect.signature(self.contract_hook.before_dispatch).parameters
                    if hook_snap is not None and "_snapshot" in before_params:
                        before_kwargs["_snapshot"] = hook_snap
                    if stage_actor is not None and "stage_agent_id" in before_params:
                        before_kwargs["stage_agent_id"] = stage_actor
                    dispatch_ctx = self.contract_hook.before_dispatch(
                        task_id=task_id,
                        payload=payload,
                        metadata=metadata,
                        request_sha256=request_sha256,
                        canonical_payload_bytes=len(canonical.encode("utf-8")),
                        role=role,
                        scopes=scopes,
                        caller=caller,
                        hop_depth=0 if (hop_depth is None and not hop_token) else hop_depth,
                        hop_token=hop_token,
                        correlation_id=effective_tc_id or effective_root_convo or None,
                        **before_kwargs,
                    )
                    if dispatch_ctx is not None:
                        gate_of(self).hold(task_id)
                except Exception as exc:
                    rpc_err = _rpc_error_from_exception(req_id, exc, include_reason=modular_call)
                    if rpc_err is not None:
                        return rpc_err
                    raise
                if not decision.allowed and not dispatch_ctx.catalog_matched:
                    self.contract_hook.abort_pre_dispatch(
                        dispatch_ctx, reason_code="LEGACY_DELEGATION_DENIED"
                    )
                    return _rpc_error(req_id, -32002, decision.reason)
                if dispatch_ctx.replayed_task:
                    deadline = time.monotonic() + min(10.0, MAX_EXECUTION_BUDGET_S)
                    while time.monotonic() < deadline:
                        if self._book.get(dispatch_ctx.ledger_task_id) is not None:
                            break
                        if self.contract_hook.ledger.get_evidence_receipt(task_id=dispatch_ctx.ledger_task_id) is not None:
                            break
                        time.sleep(0.005)
                    self._book.wait_settled(dispatch_ctx.ledger_task_id, MAX_EXECUTION_BUDGET_S)
                    receipt_deadline = time.monotonic() + min(5.0, MAX_EXECUTION_BUDGET_S)
                    while time.monotonic() < receipt_deadline:
                        if self.contract_hook.ledger.get_evidence_receipt(task_id=dispatch_ctx.ledger_task_id) is not None:
                            break
                        cur_att = self.contract_hook.ledger.get_attempt(dispatch_ctx.attempt_id)
                        if cur_att is not None and cur_att.get("attempt_state") not in {
                            "CREATED", "AUTHORIZED", "DISPATCHING", "RUNNING", "COMPLETED_RAW",
                        }:
                            break
                        time.sleep(0.005)
                    if modular_call and self._book.owner_of(dispatch_ctx.ledger_task_id) != caller:
                        return _rpc_error(req_id, -32002, "Idempotency key belongs to a different caller")
                    existing_rec = self.task_service.get_task(dispatch_ctx.ledger_task_id)
                    replay_rec = self.contract_hook.build_replay_result(
                        dispatch_ctx,
                        gateway_record=existing_rec,
                    )
                    if modular_call and existing_rec:
                        for item in existing_rec.get("artifacts", []):
                            for part in item.get("parts", []):
                                if isinstance(part.get("data"), dict):
                                    replay_rec["tool_result"] = part["data"].get("tool_result", part["data"])
                                    break
                    return {"jsonrpc": "2.0", "id": req_id, "result": replay_rec}
            try:
                outcome, record = self._book.register_queued(
                    task_id,
                    caller,
                    root_conversation_id=effective_root_convo,
                    tool_call_id=effective_tc_id,
                    metadata=redact_secrets(metadata) if modular_call else metadata,
                    request_sha256=request_sha256,
                )
                if outcome == "exists":
                    if self.contract_hook is not None and dispatch_ctx is not None:
                        self.contract_hook.abort_pre_dispatch(
                            dispatch_ctx, reason_code="GATEWAY_TASK_EXISTS"
                        )
                    self._book.wait_settled(task_id, MAX_EXECUTION_BUDGET_S)
                    current = self.task_service.get_task(task_id) or record
                    return {"jsonrpc": "2.0", "id": req_id, "result": current}
                if outcome == "conflict":
                    if self.contract_hook is not None and dispatch_ctx is not None:
                        self.contract_hook.abort_pre_dispatch(
                            dispatch_ctx, reason_code="GATEWAY_TASK_ID_CONFLICT"
                        )
                    return _rpc_error(req_id, -32002, "task id already registered")
                if outcome == "request_conflict":
                    if self.contract_hook is not None and dispatch_ctx is not None:
                        self.contract_hook.abort_pre_dispatch(
                            dispatch_ctx, reason_code="GATEWAY_REQUEST_CONFLICT"
                        )
                    self.task_service.record_event(task_id, "task_request_conflict", {"request_sha256": request_sha256})
                    return _rpc_error(req_id, -32010, "task request conflicts with the registered request")
                event_payload: dict[str, Any] = {"owner": caller, "outcome": outcome}
                if effective_root_convo:
                    event_payload["root_conversation_id"] = effective_root_convo
                if effective_tc_id:
                    event_payload["tool_call_id"] = effective_tc_id
                self.task_service.record_event(task_id, "task_registered", event_payload)
            except PermissionError:
                if self.contract_hook is not None and dispatch_ctx is not None:
                    self.contract_hook.abort_pre_dispatch(
                        dispatch_ctx, reason_code="GATEWAY_PERMISSION_CONFLICT"
                    )
                return _rpc_error(req_id, -32002, "task id already registered")
            except (ValueError, TypeError):
                if self.contract_hook is not None and dispatch_ctx is not None:
                    self.contract_hook.abort_pre_dispatch(dispatch_ctx, reason_code="GATEWAY_INVALID_TASK_METADATA")
                return _rpc_error(req_id, -32602, "Invalid task metadata")
            self._cancel_events.setdefault(task_id, threading.Event())
            stop_lock = self._stop_locks.setdefault(task_id, threading.Lock())
            is_async_skill = (
                not modular_call
                and payload.get("skill") in _ASYNC_CAPABLE_SKILLS
                and payload.get("mode") == "async"
            )
            if is_async_skill:
                return self._start_async_acp_session(req_id, task_id, payload, stop_lock, dispatch_ctx, context_level)
            run = WorkerRun(AGENT_ARGV_TEMPLATES)
            result_data: dict[str, Any] | None = None
            exec_error: Exception | None = None
            try:
                payload["_task_id"] = task_id
                skill = payload.get("skill", "exec_argv")
                if modular_call:
                    if not self._book.claim_execution(task_id):
                        self.contract_hook.abort_pre_dispatch(dispatch_ctx, reason_code="GATEWAY_EXECUTION_NOT_CLAIMED")
                        return _rpc_error(req_id, -32002, "Task was canceled or already started")
                    dispatch_kwargs: dict[str, Any] = (
                        {"_snapshot": hook_snap}
                        if hook_snap is not None and "_snapshot" in inspect.signature(self.contract_hook.dispatch_capability).parameters
                        else {}
                    )
                    result_data = self.contract_hook.dispatch_capability(
                        dispatch_ctx, {**payload, "metadata": metadata}, **dispatch_kwargs,
                    )
                elif skill == "exec_argv":
                    result_data = self.execute_argv_skill(payload)
                elif skill == "delegate_cli_agent":
                    result_data = self.delegate_cli_skill(payload)
                elif skill == "isolated_worktree_task":
                    result_data = self.isolated_worktree_skill(payload)
                elif skill == _PIPELINE_SKILL:
                    if not self._book.claim_execution(task_id):
                        raise QwenTransportError("Task was canceled or already started")
                    result_data = self.execute_pipeline_run_skill(payload)
                elif skill == _ACP_SESSION_SKILL:
                    if not self._book.claim_execution(task_id):
                        raise QwenTransportError("Task was canceled or already started")
                    result_data = self.execute_acp_session_skill(payload)
                elif (
                    self.contract_hook is not None
                    and dispatch_ctx is not None
                    and (
                        dispatch_ctx.canonical_id in hook_snap.handlers
                        if hook_snap is not None
                        else self.contract_hook.has_handler(dispatch_ctx.canonical_id)
                    )
                ):
                    dispatch_kwargs = (
                        {"_snapshot": hook_snap}
                        if hook_snap is not None and "_snapshot" in inspect.signature(self.contract_hook.dispatch_capability).parameters
                        else {}
                    )
                    direct_payload = payload
                    if (
                        dispatch_ctx.modular_adapters_enabled
                        and dispatch_ctx.capability is not None
                        and dispatch_ctx.capability.exposure == "eager"
                        and not isinstance(payload.get("arguments"), dict)
                    ):
                        _direct_meta_keys = {
                            "capability", "skill", "deadline_s", "worktree_path",
                            "workspace_id", "permit_id", "_task_id",
                        }
                        direct_payload = {
                            "capability": dispatch_ctx.canonical_id,
                            "arguments": {k: v for k, v in payload.items() if k not in _direct_meta_keys},
                            "metadata": metadata,
                        }
                    result_data = self.contract_hook.dispatch_capability(
                        dispatch_ctx, direct_payload, **dispatch_kwargs,
                    )
                else:
                    raise QwenTransportError(f"Unknown skill: {skill!r}")
                busy = modular_call and result_data.get("status") == "busy" and result_data.get("error_code") == "KOMPAS_WORKER_BUSY"
                if not busy and not result_data.get("execution"):
                    result_data["execution"] = {
                        "complete_tree": False,
                        "cleanup_state": "unknown",
                        "outcome": "failed",
                        "reason": "provider did not supply process-tree cleanup evidence",
                    }
                task_artifact = result_data
                if modular_call and result_data.get("execution", {}).get("cleanup_state") == "not_applicable":
                    # The legacy task book interprets every execution block as a process-tree claim.
                    task_artifact = {"tool_result": result_data}
                with stop_lock:
                    cur = self.task_service.get_task(task_id) or {}
                    if cur.get("cancel_requested"):
                        state = "canceled" if cur.get("stop_confirmed") else "cancel_unconfirmed"
                        if (
                            skill in {"isolated_worktree_task", _ACP_SESSION_SKILL}
                            and (result_data.get("execution") or {}).get("outcome") in {"completed", "failed"}
                        ):
                            result_data["execution"]["outcome"] = "canceled"
                    elif busy:
                        state = "waiting_for_session"
                    else:
                        state = "completed" if result_data.get("exitCode") == 0 else "failed"
                    record = self.task_service.finish_task(
                        task_id,
                        state=state,
                        artifact=task_artifact,
                        transport_status="ok",
                        cli_exit=_as_int(result_data.get("exitCode")),
                        envelope_valid=True,
                        error_cause=None,
                        require_cleanup_proof=(
                            skill not in {_ACP_SESSION_SKILL, _PIPELINE_SKILL}
                            and payload.get("execution_mode") != "acp"
                            or bool(cur.get("cancel_requested"))
                        ),
                    )
                    if not modular_call and skill in {"isolated_worktree_task", _ACP_SESSION_SKILL, _PIPELINE_SKILL}:
                        try:
                            from agent_mesh.board_projector import project_board_event

                            actor = str(
                                payload.get("profile_id") or payload.get("agent") or payload.get("pipeline") or skill
                            )
                            chan = "worktree:wave" if skill == "isolated_worktree_task" else "cli:verify"
                            summ = str(result_data.get("summary") or "").strip()
                            project_board_event(
                                self.state_dir,
                                channel=chan,
                                sender=f"mesh:{actor}",
                                role="worker",
                                summary=f"[{actor}] {state}: {summ}" if summ else f"[{actor}] {state} (task={task_id})",
                                artifact_path=result_data.get("artifact_uri"),
                                tags=[skill, actor, state],
                            )
                        except Exception:
                            pass
            except Exception as exc:
                exec_error = exc
                with stop_lock:
                    artifact = None
                    if task_id in self._verification_attempts:
                        artifact = {
                            "verification_result": {},
                            "execution": {"complete_tree": False, "cleanup_state": "unknown"},
                        }
                    record = self.task_service.finish_task(
                        task_id,
                        state="failed",
                        artifact=artifact,
                        transport_status="error",
                        cli_exit=None,
                        envelope_valid=False,
                        error_cause=redact_secrets(str(exc)),
                    )
            finally:
                with stop_lock:
                    self._verification_attempts.pop(task_id, None)
                    self._cancel_events.pop(task_id, None)
                    self._stop_locks.pop(task_id, None)
                run.finish(self.state_dir, task_id, payload, context_level, record, result_data, exec_error,
                           modular=modular_call)
            if self.contract_hook is not None and dispatch_ctx is not None:
                try:
                    post_res = self.contract_hook.after_dispatch(
                        dispatch_ctx,
                        gateway_record=record,
                        result_data=result_data,
                        error=exec_error,
                    )
                    if post_res is not None and isinstance(record, dict):
                        wp1_dict = post_res.to_dict()
                        updated = self.task_service.record_acceptance(
                            task_id,
                            post_res.acceptance_state,
                            wp1_contract=wp1_dict,
                            task_state=post_res.task_state,
                        )
                        if isinstance(updated, dict):
                            record = {**updated, "wp1_contract": wp1_dict}
                        else:
                            record = {**record, "acceptance": post_res.acceptance_state, "wp1_contract": wp1_dict}
                        if post_res.apply_outcome is not None:
                            record["apply_outcome"] = post_res.apply_outcome
                            if isinstance(result_data, dict):
                                result_data = {**result_data, "apply_outcome": post_res.apply_outcome}
                except Exception:
                    self._reject_unverified(task_id)
                    raise
            if modular_call and exec_error is not None:
                rpc_err = _rpc_error_from_exception(req_id, exec_error)
                if rpc_err is not None:
                    return rpc_err
            if modular_call and result_data is not None:
                record = {**record, "tool_result": result_data}
            return {"jsonrpc": "2.0", "id": req_id, "result": record}

        return _rpc_error(req_id, -32601, f"Method not found: {method}")

    def _rpc_tasks_cancel(
        self,
        *,
        req_id: Any,
        task_id: str,
        params: dict[str, Any],
        role: str | None,
        scopes: Any,
        caller: str | None,
        hop_depth: int | None,
        root_conversation_id: str | None,
        tool_call_id: str | None,
        strict_cancel: bool,
    ) -> dict[str, Any]:
        current = self._book.get(task_id)
        if current is None:
            return _rpc_error(req_id, -32001, f"Task not found: {task_id}")

        cancel_auth: Any = None
        if self.contract_hook is not None and hasattr(self.contract_hook, "authorize_cancel"):
            raw_meta = params.get("metadata")
            meta: dict[str, Any] = dict(raw_meta) if isinstance(raw_meta, dict) else {}
            if "authority_epoch" not in meta and "authority_epoch" in params:
                meta["authority_epoch"] = params["authority_epoch"]
            if "workspace_id" not in meta and "workspace_id" in params:
                meta["workspace_id"] = params["workspace_id"]
            if "permit_id" not in meta and "permit_id" in params:
                meta["permit_id"] = params["permit_id"]
            corr = (
                tool_call_id
                or root_conversation_id
                or meta.get("correlation_id")
                or None
            )
            try:
                cancel_kwargs: dict[str, Any] = {}
                cancel_snap = (
                    self.contract_hook.policy_snapshot()
                    if hasattr(self.contract_hook, "policy_snapshot")
                    else None
                )
                if cancel_snap is not None and "_snapshot" in inspect.signature(self.contract_hook.authorize_cancel).parameters:
                    cancel_kwargs["_snapshot"] = cancel_snap
                cancel_auth = self.contract_hook.authorize_cancel(
                    task_id=task_id,
                    role=role,
                    scopes=scopes,
                    caller=caller,
                    hop_depth=hop_depth,
                    metadata=meta,
                    correlation_id=corr,
                    **cancel_kwargs,
                )
            except Exception as exc:
                rpc_err = _rpc_error_from_exception(req_id, exc)
                if rpc_err is not None:
                    return rpc_err
                raise

        cancel_epoch = getattr(cancel_auth, "authority_epoch", None)
        if strict_cancel and current.get("cleanup_state") == "unknown" and current.get("outcome") is None:
            if not current.get("execution_started"):
                return {"jsonrpc": "2.0", "id": req_id, "result": current}
            res = self._cancel(task_id, caller=caller, authority_epoch=cancel_epoch)
            return {"jsonrpc": "2.0", "id": req_id, "result": self._attach_cancel_auth(res, cancel_auth)}
        if strict_cancel and current.get("outcome") in {"completed", "failed", "canceled", "timed_out", "rejected"}:
            return _rpc_error(req_id, -32002, "TaskNotCancelableError")
        if strict_cancel and current.get("status", {}).get("state") in {"completed", "failed", "canceled", "rejected"}:
            return _rpc_error(req_id, -32002, "TaskNotCancelableError")
        if current.get("outcome") in {"completed", "failed"} or current.get("status", {}).get("state") in {"completed", "failed"}:
            return {"jsonrpc": "2.0", "id": req_id, "result": current}
        res = self._cancel(task_id, caller=caller, authority_epoch=cancel_epoch)
        return {"jsonrpc": "2.0", "id": req_id, "result": self._attach_cancel_auth(res, cancel_auth)}

    @staticmethod
    def _attach_cancel_auth(res: dict[str, Any], cancel_auth: Any) -> dict[str, Any]:
        if cancel_auth is not None and hasattr(cancel_auth, "to_dict") and isinstance(res, dict):
            return {**res, "cancel_authority": cancel_auth.to_dict()}
        return res

    def _stage_discovery_context(
        self, caller: str, params: dict[str, Any], meta: dict[str, Any], root_conversation_id: str | None,
    ) -> dict[str, Any]:
        if getattr(self.contract_hook, "stage_kit_policy", None) is None:
            return {}
        task = meta.get("stage_task_id") or meta.get("board_task_id") or params.get("stage_task_id")
        session = str(root_conversation_id or "").strip() or str(
            params.get("session_id") or meta.get("session_id") or ""
        ).strip()
        return {
            "agent_id": caller,
            "task_id": (task.strip() or None) if isinstance(task, str) else None,
            "session_id": session or None,
        }

    def _rpc_catalog_index(
        self,
        *,
        req_id: Any,
        params: dict[str, Any],
        role: str | None,
        scopes: Any,
        caller: str | None,
        hop_depth: int | None,
        root_conversation_id: str | None = None,
    ) -> dict[str, Any]:
        if caller is None or role is None:
            return _rpc_error(req_id, -32002, "authentication required")
        if self.contract_hook is None or not hasattr(self.contract_hook, "catalog_index"):
            return _rpc_error(req_id, -32601, "Method not found: mesh.catalog_index")
        meta = params.get("metadata") if isinstance(params.get("metadata"), dict) else {}
        allowed_modules = params.get("allowed_modules", meta.get("allowed_modules"))
        try:
            include_health = params.get("include_health", False)
            if not isinstance(include_health, bool):
                return _rpc_error(req_id, -32602, "include_health must be a boolean")
            result = self.contract_hook.catalog_index(
                allowed_modules=allowed_modules,
                principal_role=role,
                principal_scopes=scopes,
                hop_depth=int(hop_depth or 0),
                **self._stage_discovery_context(caller, params, meta, root_conversation_id),
                module=params.get("module"),
                query=params.get("query"),
                **({"task_kind": params["task_kind"]} if "task_kind" in params else {}),
                effect=params.get("effect"),
                include_schemas=params.get("include_schemas", False),
            )
            if include_health:
                from .capability_health import annotate

                annotate(result)
        except Exception as exc:
            rpc_err = _rpc_error_from_exception(req_id, exc)
            if rpc_err is not None:
                return rpc_err
            raise
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    def _rpc_capability_schema(
        self,
        *,
        req_id: Any,
        params: dict[str, Any],
        role: str | None,
        scopes: Any,
        caller: str | None,
        hop_depth: int | None,
        root_conversation_id: str | None = None,
    ) -> dict[str, Any]:
        if caller is None or role is None:
            return _rpc_error(req_id, -32002, "authentication required")
        if self.contract_hook is None or not hasattr(self.contract_hook, "capability_schema"):
            return _rpc_error(req_id, -32601, "Method not found: mesh.capability_schema")
        meta = params.get("metadata") if isinstance(params.get("metadata"), dict) else {}
        allowed_modules = params.get("allowed_modules", meta.get("allowed_modules"))
        try:
            result = self.contract_hook.capability_schema(
                params.get("canonical_id", ""),
                allowed_modules=allowed_modules,
                principal_role=role,
                principal_scopes=scopes,
                hop_depth=int(hop_depth or 0),
                **self._stage_discovery_context(caller, params, meta, root_conversation_id),
            )
        except Exception as exc:
            rpc_err = _rpc_error_from_exception(req_id, exc)
            if rpc_err is not None:
                return rpc_err
            raise
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    def _rpc_exposed_tools(
        self,
        *,
        req_id: Any,
        params: dict[str, Any],
        role: str | None,
        scopes: Any,
        caller: str | None,
        hop_depth: int | None,
        root_conversation_id: str | None = None,
    ) -> dict[str, Any]:
        if caller is None or role is None:
            return _rpc_error(req_id, -32002, "authentication required")
        if self.contract_hook is None or not hasattr(self.contract_hook, "get_exposed_tools_for_context"):
            return _rpc_error(req_id, -32601, "Method not found: mesh.exposed_tools")
        meta = params.get("metadata") if isinstance(params.get("metadata"), dict) else {}
        allowed_modules = params.get("allowed_modules", meta.get("allowed_modules"))
        raw_promote = params.get("promote_on_demand", meta.get("promote_on_demand"))
        promoted: list[str] | None = None
        if isinstance(raw_promote, (list, tuple)):
            promoted = [
                item for item in raw_promote[:12]
                if isinstance(item, str) and re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,95}", item)
            ]
        try:
            tools = self.contract_hook.get_exposed_tools_for_context(
                allowed_modules,
                role,
                principal_scopes=scopes,
                hop_depth=int(hop_depth or 0),
                **self._stage_discovery_context(caller, params, meta, root_conversation_id),
                include_meta_tools=bool(params.get("include_meta_tools", True)),
                promote_on_demand=promoted,
            )
        except Exception as exc:
            rpc_err = _rpc_error_from_exception(req_id, exc)
            if rpc_err is not None:
                return rpc_err
            raise
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools, "count": len(tools)}}

    def _check_budget(self, deadline_s: float) -> float:
        eff = validate_budget(
            deadline_s,
            default_s=120.0,
            policy_max_s=MAX_EXECUTION_BUDGET_S,
            source="gateway",
        )
        return eff.budget_s

    def _execution_canceled(self, task_id: str) -> bool:
        event = self._cancel_events.get(task_id)
        current = self.task_service.get_task(task_id) or {}
        return bool((event is not None and event.is_set()) or current.get("cancel_requested"))

    def _invoke(
        self,
        task_id: str,
        argv: list[str],
        cwd: Path,
        deadline_s: float,
        *,
        stdin_bytes: bytes | None = None,
        execution_claimed: bool = False,
        profile_id: str | None = None,
    ) -> Any:
        lock = self._stop_locks.get(task_id) or threading.Lock()
        event = None
        attempt = None
        if task_id:
            with lock:
                if (
                    (not execution_claimed and not self._book.claim_execution(task_id))
                    or self._execution_canceled(task_id)
                ):
                    raise QwenTransportError("task canceled before start")
                event = self._cancel_events.get(task_id)
                if execution_claimed:
                    # The provider dispatches each attempt only once. Keep the
                    # verification run separate from the durable parent attempt.
                    attempt = self.task_service.execution_manager.prepare(task_id)
                    self._book.note_process(task_id, 0, 0)
                    self._verification_attempts[task_id] = attempt
                else:
                    attempt = self.task_service.prepare_attempt(task_id, requested_budget_s=deadline_s)

        def _started(pid: int, create_time: int) -> None:
            with lock:
                if task_id and attempt and not execution_claimed:
                    rec = self.task_service.note_execution_started(
                        task_id, attempt, int(pid), int(create_time)
                    )
                    needs_stop = bool(rec.get("cancel_requested"))
                else:
                    needs_stop = bool(task_id) and self._book.note_process(
                        task_id, int(pid), int(create_time)
                    )
            if needs_stop:
                self._cancel(task_id)

        kwargs: dict[str, Any] = {"cwd": cwd, "deadline_s": deadline_s}
        parameters = inspect.signature(self.supervisor.execute).parameters
        has_var_kw = any(
            param.kind == inspect.Parameter.VAR_KEYWORD for param in parameters.values()
        )
        if attempt is not None and (has_var_kw or "attempt" in parameters):
            kwargs["attempt"] = attempt
        if event is not None and (has_var_kw or "cancel_event" in parameters):
            kwargs["cancel_event"] = event
        if has_var_kw or "on_started" in parameters:
            kwargs["on_started"] = _started
        if has_var_kw or "drop_env" in parameters:
            kwargs["drop_env"] = [
                "ROUTER_V6_GATEWAY_TOKEN",
                "ROUTER_V6_DELEGATION_DEPTH",
                "ROUTER_BUS_HOP",
                "MESH_TOKEN_FILE",
                "ROUTER_V6_GATEWAY_TOKEN_FILE",
                "ROUTER_V6_SHARED_MCP_TOKEN",
            ]
        if has_var_kw or "extra_env" in parameters:
            extra_env = {"ROUTER_V6_DELEGATION_DEPTH": "1", "MESH_LEAF": "1"}
            if task_id:
                extra_env["ROUTER_BUS_HOP"] = self.issue_hop(1)
            kwargs["extra_env"] = extra_env
        if stdin_bytes is not None:
            if "stdin_bytes" in parameters or has_var_kw:
                kwargs["stdin_bytes"] = stdin_bytes
            elif len(stdin_bytes) > 0:
                raise QwenTransportError("supervisor.execute does not support required stdin_bytes")
        if profile_id and (has_var_kw or "profile_id" in parameters):
            kwargs["profile_id"] = profile_id
        return self.supervisor.execute(list(argv), **kwargs)

    def _stop_verification(
        self, attempt: dict[str, Any], task: dict[str, Any],
    ) -> dict[str, Any]:
        manager = self.task_service.execution_manager
        manager.request_cancel(attempt)
        evidence = manager.collect(attempt, wait_s=0.5).execution or {}
        if (
            evidence.get("complete_tree") is True
            and evidence.get("cleanup_state") == "verified"
        ) or evidence.get("outcome") == "running":
            return evidence

        pid, create_time = task.get("pid"), task.get("create_time")
        if not pid or not create_time:
            return evidence
        try:
            identities = _pc("snapshot_process_tree")(pid)
        except Exception:
            return {"reason": "verification descendant snapshot unavailable"}
        if any(p <= 0 or c <= 0 for p, c in identities):
            return {"reason": "unknown verification descendant identity"}
        if not _pc("kill_verified_process_tree")(pid, create_time):
            return {"reason": "verification process kill unconfirmed"}
        identities.append((pid, create_time))
        deadline = time.monotonic() + 5.0
        while any(_pc("is_same_live_process")(p, c) for p, c in identities):
            if time.monotonic() >= deadline:
                return {"reason": "verification processes still running"}
            time.sleep(0.05)
        return {"complete_tree": True, "cleanup_state": "verified"}

    def _cancel(
        self,
        task_id: str,
        *,
        caller: str | None = None,
        authority_epoch: int | None = None,
    ) -> dict[str, Any]:
        pre_task = self.task_service.get_task(task_id) or {}
        if caller is not None and pre_task.get("owner_key") and pre_task["owner_key"] != caller:
            raise PermissionError(f"caller {caller} does not own task {task_id}")
        note_cancel = getattr(self._book, "note_cancel_requested", None)
        if callable(note_cancel) and pre_task:
            try:
                note_cancel(task_id)
            except KeyError:
                pass
        event = self._cancel_events.get(task_id)
        if event is not None:
            event.set()
        verification_attempt = self._verification_attempts.get(task_id)
        res: dict[str, Any] | None = None
        if event is not None and pre_task.get("outcome") is None and verification_attempt is None:
            grace_s = max(0.0, float(getattr(self, "_acp_cancel_grace_s", 1.5)))
            deadline = time.monotonic() + grace_s
            while time.monotonic() < deadline:
                cur = self.task_service.get_task(task_id) or {}
                if (
                    cur.get("outcome") == "canceled"
                    and cur.get("stop_confirmed") is True
                    and (caller is None or not cur.get("owner_key") or cur.get("owner_key") == caller)
                ):
                    res = cur
                    break
                if cur.get("outcome") is not None:
                    break
                remaining = deadline - time.monotonic()
                if remaining > 0:
                    time.sleep(min(0.05, remaining))
        if res is None:
            lock = self._stop_locks.get(task_id)
            with lock if lock is not None else nullcontext():
                verification_attempt = self._verification_attempts.get(task_id)
                evidence = None
                task = self.task_service.get_task(task_id) or {}
                if (
                    task.get("outcome") == "canceled"
                    and task.get("stop_confirmed") is True
                    and (caller is None or not task.get("owner_key") or task.get("owner_key") == caller)
                ):
                    res = task
                else:
                    for artifact in task.get("artifacts", []):
                        for part in artifact.get("parts", []):
                            data = part.get("data")
                            if isinstance(data, dict) and "verification_result" in data:
                                evidence = data.get("execution") or {}
                    if evidence is None and verification_attempt is not None and task.get("outcome") is None:
                        evidence = self._stop_verification(verification_attempt, task)
                    res = self.task_service.cancel_task(task_id, caller=caller, evidence=evidence)
        if self.contract_hook is not None:
            try:
                self.contract_hook.on_cancel_observed(
                    task_id=task_id,
                    cancel_record=res,
                    caller=caller,
                    authority_epoch=authority_epoch,
                )
            except TypeError:
                self.contract_hook.on_cancel_observed(
                    task_id=task_id,
                    cancel_record=res,
                    caller=caller,
                )
        return res

    def handle_reload_policy_http(
        self,
        method: str,
        path: str,
        headers: dict[str, Any],
        body: bytes = b"",
    ) -> tuple[int, dict[str, str], bytes]:
        """Operator-only HTTP endpoint for atomic runtime policy hot-reload."""
        def _json_resp(status: int, data: dict[str, Any]) -> tuple[int, dict[str, str], bytes]:
            safe = redact_secrets(data)
            return status, {"Content-Type": "application/json"}, json.dumps(safe).encode("utf-8")

        if method.upper() != "POST":
            return _json_resp(405, {"error": "method_not_allowed"})

        hdrs = {str(k).lower(): str(v) for k, v in headers.items()}
        principal = self.token_registry.authenticate(_bearer(hdrs.get("authorization")))
        if principal is None:
            return _json_resp(401, {"error": "authentication_required"})
        if principal.role != "operator":
            return _json_resp(403, {"error": "operator_role_required"})
        if getattr(principal, "max_depth", 1) < 1 or not (
            principal.has_scope("governance:reload") or principal.has_scope("task:send")
        ):
            return _json_resp(403, {"error": "insufficient_operator_scope"})

        if len(body) > 4096:
            return _json_resp(413, {"error": "request_body_too_large"})

        hop_token = hdrs.get("x-router-bus-hop")
        if hop_token:
            hop_depth = verify_hop(self._hop_secret, hop_token)
            if hop_depth is None or hop_depth > 0:
                return _json_resp(403, {"error": "operator_root_context_required"})

        try:
            raw_text = body.decode("utf-8", errors="strict") if body else ""
        except UnicodeDecodeError:
            return _json_resp(400, {"error": "invalid_utf8"})

        if not raw_text.strip():
            payload: dict[str, Any] = {}
        else:
            try:
                parsed = json.loads(raw_text)
            except ValueError:
                return _json_resp(400, {"error": "invalid_json"})
            if not isinstance(parsed, dict):
                return _json_resp(400, {"error": "request_body_must_be_object"})
            payload = parsed

        allowed_keys = {"authority_mode", "enforce_all_catalog", "catalog_path", "reload_drivers"}
        unknown = sorted(set(payload.keys()) - allowed_keys)
        if unknown:
            return _json_resp(400, {"error": f"unsupported_fields: {', '.join(unknown)}"})

        if "reload_drivers" in payload and not isinstance(payload["reload_drivers"], bool):
            return _json_resp(400, {"error": "reload_drivers_must_be_bool"})

        reload_drivers_requested = payload.get("reload_drivers") is True
        only_reload_drivers = reload_drivers_requested and set(payload.keys()) == {"reload_drivers"}
        has_contract_reload = self.contract_hook is not None and hasattr(
            self.contract_hook, "reload_policy"
        )
        if not has_contract_reload and not only_reload_drivers:
            return _json_resp(503, {"error": "governance_reload_unavailable"})

        raw_mode = payload.get("authority_mode")
        if isinstance(raw_mode, str) and raw_mode.strip().lower() == "off":
            return _json_resp(400, {"error": "authority_mode_off_disallowed_over_http"})

        drivers_snap: dict[str, Any] | None = None
        if reload_drivers_requested:
            try:
                try:
                    from agent_mesh.drivers import DriverManifestRegistry
                except ImportError:
                    from agent_mesh.drivers.registry import DriverManifestRegistry

                drivers_snap = DriverManifestRegistry(state_dir=self.state_dir).status_snapshot()
            except ImportError:
                return _json_resp(503, {"error": "drivers_registry_unavailable"})
            except (ValueError, TypeError, RuntimeError, OSError) as exc:
                return _json_resp(400, {"error": str(exc)})

        if not has_contract_reload:
            return _json_resp(
                200,
                {
                    "drivers_reloaded": True,
                    "drivers": drivers_snap,
                },
            )

        try:
            result = self.contract_hook.reload_policy(
                authority_mode=raw_mode,
                enforce_all_catalog=payload.get("enforce_all_catalog"),
                catalog_path=payload.get("catalog_path"),
            )
        except (ValueError, TypeError, RuntimeError) as exc:
            return _json_resp(400, {"error": str(exc)})

        resp_payload: dict[str, Any] = {
            "previous_authority_mode": result["previous_authority_mode"],
            "authority_mode": result["authority_mode"],
            "enforce_count": result["enforce_count"],
            "catalog_digest": result["catalog_digest"],
        }
        if reload_drivers_requested:
            resp_payload["drivers_reloaded"] = True
            resp_payload["drivers"] = drivers_snap
        return _json_resp(200, resp_payload)

    def handle_commit_checks_http(
        self,
        method: str,
        path: str,
        headers: dict[str, Any],
        body: bytes = b"",
    ) -> tuple[int, dict[str, str], bytes]:
        """Operator-only HTTP endpoint to assign or clear post-write check plans for dynamic worktrees."""
        def _json_resp(status: int, data: dict[str, Any]) -> tuple[int, dict[str, str], bytes]:
            safe = redact_secrets(data)
            return status, {"Content-Type": "application/json"}, json.dumps(safe).encode("utf-8")

        if method.upper() != "POST":
            return _json_resp(405, {"error": "method_not_allowed"})

        hdrs = {str(k).lower(): str(v) for k, v in headers.items()}
        principal = self.token_registry.authenticate(_bearer(hdrs.get("authorization")))
        if principal is None:
            return _json_resp(401, {"error": "authentication_required"})
        if principal.role != "operator":
            return _json_resp(403, {"error": "operator_role_required"})
        if getattr(principal, "max_depth", 1) < 1 or not (
            principal.has_scope("governance:reload") or principal.has_scope("task:send")
        ):
            return _json_resp(403, {"error": "insufficient_operator_scope"})
        if len(body) > 32768:
            return _json_resp(413, {"error": "request_body_too_large"})

        hop_token = hdrs.get("x-router-bus-hop")
        if hop_token:
            hop_depth = verify_hop(self._hop_secret, hop_token)
            if hop_depth is None or hop_depth > 0:
                return _json_resp(403, {"error": "operator_root_context_required"})

        plans_reg = getattr(self.contract_hook, "commit_check_plans", None)
        if plans_reg is None:
            return _json_resp(503, {"error": "commit_check_plans_unavailable"})

        try:
            payload = json.loads(body.decode("utf-8", errors="strict")) if body else {}
        except (UnicodeDecodeError, ValueError):
            return _json_resp(400, {"error": "invalid_json"})
        if not isinstance(payload, dict):
            return _json_resp(400, {"error": "request_body_must_be_object"})

        allowed_keys = {"worktree_path", "checks", "list"}
        unknown = sorted(set(payload.keys()) - allowed_keys)
        if unknown:
            return _json_resp(400, {"error": f"unsupported_fields: {', '.join(unknown)}"})

        if payload.get("list") is True and "worktree_path" not in payload and "checks" not in payload:
            return _json_resp(200, {"plans": plans_reg.snapshot()})

        raw_wt = payload.get("worktree_path")
        if not isinstance(raw_wt, str) or not raw_wt.strip():
            return _json_resp(400, {"error": "worktree_path_required"})
        try:
            wt_resolved = self._validate_cwd(raw_wt)
        except Exception as exc:
            return _json_resp(403, {"error": f"worktree_scope_invalid: {exc}"})

        if "checks" not in payload:
            return _json_resp(400, {"error": "checks_field_required"})
        checks = payload.get("checks")
        if checks is None:
            root, cleared = plans_reg.clear_plan(str(wt_resolved))
            return _json_resp(200, {"worktree_path": root, "cleared": cleared, "checks": None})

        try:
            root, selectors = plans_reg.set_plan(str(wt_resolved), checks)
        except (ValueError, OSError, RuntimeError, TypeError) as exc:
            return _json_resp(400, {"error": f"invalid_check_plan: {exc}"})
        return _json_resp(
            200,
            {
                "worktree_path": root,
                "checks": [
                    {"path": p, **({"filter": f} if f is not None else {})}
                    for p, f in selectors
                ],
                "count": len(selectors),
            },
        )

