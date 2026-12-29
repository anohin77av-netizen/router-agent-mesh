"""Bounded stateless calls to the shared Router MCP broker."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
import re
import stat
import threading
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Any, Protocol

from agent_mesh.gateway_contract_hook import ContractHookRejection
from agent_mesh.rejection import with_rejection_preview

if TYPE_CHECKING:
    from agent_mesh.contracts.capability_catalog import CapabilityRecord
    from agent_mesh.gateway_contract_hook import ContractDispatchContext


_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_WIN_DRIVE_REL_RE = re.compile(r"^[A-Za-z]:(?![\\/])")
_PATH_SPLIT_RE = re.compile(r"[\\/]")


def _is_drive_or_root_relative(raw: str, *, allow_win_extended_prefix: bool = False) -> bool:
    if _WIN_DRIVE_REL_RE.match(raw):
        return True
    if raw.startswith("\\") and not (allow_win_extended_prefix and raw.startswith("\\\\?\\")):
        return True
    if os.name != "nt" and _WIN_DRIVE_RE.match(raw):
        return True
    p = Path(raw)
    return bool(p.anchor and not p.is_absolute())


def _is_entry_reparse_or_symlink(p: Path) -> bool:
    try:
        st = p.lstat()
    except FileNotFoundError:
        return False
    except OSError:
        return True
    try:
        if p.is_symlink():
            return True
        is_junction_fn = getattr(p, "is_junction", None)
        if callable(is_junction_fn) and bool(is_junction_fn()):
            return True
    except OSError:
        return True
    if stat.S_ISLNK(st.st_mode):
        return True
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    if reparse_flag and (getattr(st, "st_file_attributes", 0) & reparse_flag):
        return True
    return False


def _has_reparse_or_symlink(path: Path, stop_at: Path) -> bool:
    if path == stop_at or path.is_relative_to(stop_at):
        if _is_entry_reparse_or_symlink(stop_at):
            return True
        cur = stop_at
        for part in path.relative_to(stop_at).parts:
            cur = cur / part
            if _is_entry_reparse_or_symlink(cur):
                return True
        return False
    cur = path
    while True:
        if _is_entry_reparse_or_symlink(cur):
            return True
        if cur == stop_at or cur == cur.parent:
            break
        cur = cur.parent
    return _is_entry_reparse_or_symlink(stop_at)


def _normalize_win_path(value: str | Path) -> Path:
    raw = str(value).strip()
    if raw[:8].upper() == "\\\\?\\UNC\\":
        raw = "\\\\" + raw[8:]
    elif raw.startswith("\\\\?\\"):
        raw = raw[4:]
    return Path(raw).expanduser().resolve()


def _verify_worktree_root(value: str | Path) -> Path:
    """Validate and resolve assigned worktree root checking original components before resolve."""
    raw = str(value).strip()
    if not raw or "\x00" in raw or _is_drive_or_root_relative(raw, allow_win_extended_prefix=True):
        raise ContractHookRejection(
            -32002,
            "WORKTREE_SCOPE_VIOLATION",
            "assigned worktree_path must be a valid non-relative path",
        )
    stripped = raw
    if stripped[:8].upper() == "\\\\?\\UNC\\":
        stripped = "\\\\" + stripped[8:]
    elif stripped.startswith("\\\\?\\"):
        stripped = stripped[4:]
    raw_path = Path(os.path.abspath(Path(stripped).expanduser()))
    cur = raw_path
    while True:
        if (os.name == "nt" or str(cur) not in {"/tmp", "/var", "/etc"}) and _is_entry_reparse_or_symlink(cur):
            raise ContractHookRejection(
                -32002,
                "WORKTREE_SCOPE_VIOLATION",
                "assigned worktree_path contains a symlink or reparse point",
            )
        if cur == cur.parent:
            break
        cur = cur.parent
    return _normalize_win_path(raw)


def _assert_path_within_worktree(
    expected_wt: Path,
    raw_path: Any,
    *,
    field_name: str,
) -> str:
    if not isinstance(raw_path, str) or not raw_path.strip() or "\x00" in raw_path:
        raise ContractHookRejection(
            -32002,
            "WORKTREE_SCOPE_VIOLATION",
            f"{field_name} must be a non-empty path inside assigned worktree_path",
        )
    cleaned = raw_path.strip()
    if _is_drive_or_root_relative(cleaned) or ".." in _PATH_SPLIT_RE.split(cleaned):
        raise ContractHookRejection(
            -32002,
            "WORKTREE_SCOPE_VIOLATION",
            f"{field_name} traversal escapes assigned worktree_path",
        )
    candidate = Path(cleaned).expanduser()
    if ".." in candidate.parts or (candidate.anchor and not candidate.is_absolute()):
        raise ContractHookRejection(
            -32002,
            "WORKTREE_SCOPE_VIOLATION",
            f"{field_name} traversal escapes assigned worktree_path",
        )
    joined = candidate if candidate.is_absolute() else (expected_wt / candidate)
    if os.path.lexists(joined):
        try:
            resolved = joined.resolve(strict=True)
        except OSError as exc:
            raise ContractHookRejection(
                -32002,
                "WORKTREE_SCOPE_VIOLATION",
                f"{field_name} cannot be resolved inside assigned worktree_path",
            ) from exc
    else:
        resolved = _normalize_win_path(joined)
    if not resolved.is_relative_to(expected_wt):
        raise ContractHookRejection(
            -32002,
            "WORKTREE_SCOPE_VIOLATION",
            f"{field_name} escapes assigned worktree_path",
        )
    if _has_reparse_or_symlink(joined, expected_wt):
        raise ContractHookRejection(
            -32002,
            "WORKTREE_SCOPE_VIOLATION",
            f"{field_name} symlink or junction escapes assigned worktree_path",
        )
    return str(resolved)


def _bind_workspace_fact_probe_args(
    plan: ContractDispatchContext,
    arguments: Mapping[str, Any],
) -> dict[str, Any]:
    """Fail-closed binding of plan.worktree_path into workspace_fact_probe arguments."""
    out = dict(arguments)
    if not plan.worktree_path:
        if arguments.get("target") == "topology":
            raise ContractHookRejection(-32002, "WORKTREE_REQUIRED",
                                        "topology requires absolute metadata.worktree_path in allowed_roots.json")
        return out
    expected_wt = _verify_worktree_root(plan.worktree_path)
    target = str(out.get("target") or "").strip()
    raw_params = out.get("params")
    params = dict(raw_params) if isinstance(raw_params, Mapping) else {}

    if target == "topology" and raw_params is not None and not isinstance(raw_params, Mapping):
        raise ContractHookRejection(-32602, "INVALID_ARGUMENTS", "topology params must be an object")
    if target in {"git", "tests", "snapshot"}:
        req_ws = out.get("workspace")
        if req_ws is not None:
            if not isinstance(req_ws, str) or _normalize_win_path(req_ws) != expected_wt:
                raise ContractHookRejection(
                    -32002,
                    "WORKTREE_SCOPE_VIOLATION",
                    "workspace_fact_probe workspace must match assigned worktree_path",
                )
        legacy_ws = params.get("workspace")
        if legacy_ws is not None:
            if not isinstance(legacy_ws, str) or _normalize_win_path(legacy_ws) != expected_wt:
                raise ContractHookRejection(
                    -32002,
                    "WORKTREE_SCOPE_VIOLATION",
                    "workspace_fact_probe params.workspace must match assigned worktree_path",
                )
            params["workspace"] = str(expected_wt)
            out["params"] = params
        out["workspace"] = str(expected_wt)
    elif target == "topology":
        for raw in (plan.worktree_path, out.get("workspace"), params.get("workspace"), params.get("workspace_root")):
            if raw is not None and (
                not isinstance(raw, (str, Path)) or not Path(raw).is_absolute()
                or ".." in _PATH_SPLIT_RE.split(str(raw)) or _verify_worktree_root(raw) != expected_wt
                or not expected_wt.is_dir()
            ):
                raise ContractHookRejection(
                    -32002, "WORKTREE_SCOPE_VIOLATION",
                    "topology workspace and params.workspace_root must match absolute metadata.worktree_path",
                )
        out["workspace"] = str(expected_wt)
        params.pop("workspace", None)
        params.pop("workspace_root", None)
        out["params"] = params
    return out


def _bind_worktree_read_args(
    name: str,
    plan: ContractDispatchContext,
    arguments: Mapping[str, Any],
) -> dict[str, Any]:
    """Fail-closed binding of plan.worktree_path for universal_code_search, code_slicer, and router_ast_search."""
    out = dict(arguments)
    if not plan.worktree_path:
        return out
    expected_wt = _verify_worktree_root(plan.worktree_path)
    if name in {"universal_code_search", "code_slicer"}:
        req_ws = out.get("workspace")
        if req_ws is not None:
            if not isinstance(req_ws, str) or "\x00" in req_ws or _normalize_win_path(req_ws) != expected_wt:
                raise ContractHookRejection(
                    -32002,
                    "WORKTREE_SCOPE_VIOLATION",
                    f"{name} workspace must match assigned worktree_path",
                )
        out["workspace"] = str(expected_wt)

    if "path" in out and out["path"] is not None:
        out["path"] = _assert_path_within_worktree(expected_wt, out["path"], field_name=f"{name}.path")

    if name == "universal_code_search" and out.get("queries") is not None:
        raw_queries = out["queries"]
        if not isinstance(raw_queries, Sequence) or isinstance(raw_queries, (str, bytes)):
            raise ContractHookRejection(
                -32602,
                "INVALID_ARGUMENTS",
                "universal_code_search queries must be a sequence",
            )
        bound_queries: list[Any] = []
        for idx, entry in enumerate(raw_queries):
            if not isinstance(entry, Mapping):
                raise ContractHookRejection(
                    -32602,
                    "INVALID_ARGUMENTS",
                    f"universal_code_search queries[{idx}] must be an object",
                )
            item = dict(entry)
            if item.get("path") is not None:
                item["path"] = _assert_path_within_worktree(
                    expected_wt,
                    item["path"],
                    field_name=f"universal_code_search.queries[{idx}].path",
                )
            bound_queries.append(item)
        out["queries"] = bound_queries

    if name == "code_slicer" and out.get("outline_paths") is not None:
        raw_outline = out["outline_paths"]
        if not isinstance(raw_outline, Sequence) or isinstance(raw_outline, (str, bytes)):
            raise ContractHookRejection(
                -32602,
                "INVALID_ARGUMENTS",
                "code_slicer outline_paths must be a sequence of paths",
            )
        out["outline_paths"] = [
            _assert_path_within_worktree(
                expected_wt,
                item,
                field_name=f"code_slicer.outline_paths[{idx}]",
            )
            for idx, item in enumerate(raw_outline)
        ]
    return out


def _verify_worktree_response(
    name: str,
    plan: ContractDispatchContext,
    payload: Mapping[str, Any],
) -> None:
    if not plan.worktree_path:
        return
    expected_wt = _verify_worktree_root(plan.worktree_path)
    inner_res = payload.get("result")
    containers: list[Mapping[str, Any]] = [payload]
    if isinstance(inner_res, Mapping):
        containers.append(inner_res)

    for box in containers:
        ws = box.get("workspace")
        if isinstance(ws, str) and ("\x00" in ws or _normalize_win_path(ws) != expected_wt):
            raise ContractHookRejection(
                -32002,
                "WORKTREE_SPOOF_DETECTED",
                "Backend returned facts for a workspace outside assigned worktree_path",
            )
        if name == "code_slicer":
            outline_meta = box.get("outline_meta")
            if isinstance(outline_meta, Mapping):
                meta_ws = outline_meta.get("workspace")
                if isinstance(meta_ws, str) and ("\x00" in meta_ws or _normalize_win_path(meta_ws) != expected_wt):
                    raise ContractHookRejection(
                        -32002,
                        "WORKTREE_SPOOF_DETECTED",
                        "code_slicer outline_meta workspace outside assigned worktree_path",
                    )
            src_path = box.get("source_path")
            if isinstance(src_path, str) and src_path.strip():
                src_raw = src_path.strip()
                if "\x00" in src_raw or _is_drive_or_root_relative(src_raw) or ".." in _PATH_SPLIT_RE.split(src_raw):
                    raise ContractHookRejection(
                        -32002,
                        "WORKTREE_SPOOF_DETECTED",
                        "code_slicer source_path escapes assigned worktree_path",
                    )
                p = Path(src_raw).expanduser()
                if ".." in p.parts or (p.anchor and not p.is_absolute()):
                    raise ContractHookRejection(
                        -32002,
                        "WORKTREE_SPOOF_DETECTED",
                        "code_slicer source_path escapes assigned worktree_path",
                    )
                joined_src = p if p.is_absolute() else (expected_wt / p)
                if _has_reparse_or_symlink(joined_src, expected_wt):
                    raise ContractHookRejection(
                        -32002,
                        "WORKTREE_SPOOF_DETECTED",
                        "code_slicer source_path crosses symlink or reparse point",
                    )
                resolved_src = _normalize_win_path(joined_src)
                if not resolved_src.is_relative_to(expected_wt):
                    raise ContractHookRejection(
                        -32002,
                        "WORKTREE_SPOOF_DETECTED",
                        "code_slicer source_path outside assigned worktree_path",
                    )


class BrokerClient(Protocol):
    def call_tool(
        self,
        name: str,
        arguments: Mapping[str, Any],
        *,
        metadata: Mapping[str, Any],
        max_inline_bytes: int | None = 8192,
    ) -> dict[str, Any]: ...

    def artifact_payload(self, result: dict[str, Any]) -> dict[str, Any]: ...

    def shape_result(
        self, result: dict[str, Any], max_inline_bytes: int
    ) -> dict[str, Any]: ...


_FAILURE_STATUSES = frozenset({
    "error", "failed", "failure", "timeout", "timed_out", "blocked",
    "denied", "unavailable", "degraded", "canceled", "cancelled", "busy",
})

_RECEIPT_FIELDS = (
    "execution", "exitCode", "verification_result", "fallback_used",
    "fallback_policy", "fallback_reason", "gpu_profile_proof", "error_code",
    "stdout_path",
)


def require_capability(plan: ContractDispatchContext) -> CapabilityRecord:
    if plan.capability is None:
        raise ContractHookRejection(-32002, "ADAPTER_CAPABILITY_REQUIRED", "Catalog capability required")
    return plan.capability


def broker_tool(capability: CapabilityRecord) -> str:
    _, separator, name = capability.backend.endpoint_ref.rpartition("#")
    if not separator or not name:
        raise ContractHookRejection(-32002, "BACKEND_ROUTE_UNAVAILABLE", "Broker tool route unavailable")
    return name


def dispatch_metadata(
    plan: ContractDispatchContext, metadata: Mapping[str, Any]
) -> dict[str, Any]:
    caller_id = (getattr(plan, "stage_agent_id", "") or "").strip() or (getattr(plan, "caller", "") or "").strip()
    clean_meta = {k: v for k, v in metadata.items() if k not in {"agent_id", "owner_id", "caller"}}
    return {
        **clean_meta,
        **({"agent_id": caller_id} if caller_id else {}),
        "antigravity.google/root_conversation_id": plan.root_conversation_id,
        "correlation_id": plan.correlation_id,
        "attempt_id": plan.attempt_id,
        "task_id": plan.gateway_task_id,
        "canonical_id": plan.canonical_id,
    }


def nonprocess_result(result: Mapping[str, Any], *, exit_code: int | None = None) -> dict[str, Any]:
    normalized = dict(result)
    if exit_code is None:
        raw_exit = result.get("exitCode", result.get("exit_code"))
        exit_code = raw_exit if type(raw_exit) is int else 0
        if str(result.get("status", "")).lower() in _FAILURE_STATUSES and exit_code == 0:
            exit_code = 1
    normalized["exitCode"] = exit_code
    normalized["execution"] = {
        "complete_tree": True,
        "cleanup_state": "not_applicable",
        "stop_confirmed": True,
        "outcome": "completed" if exit_code == 0 else "failed",
    }
    return normalized


def publish_result(
    client: BrokerClient,
    capability: CapabilityRecord,
    source: dict[str, Any],
    result: dict[str, Any],
) -> dict[str, Any]:
    shaped = source if source.get("status") == "stored_as_artifact" else client.shape_result(
        result, capability.max_inline_bytes
    )
    if shaped.get("status") == "stored_as_artifact":
        stub = {**shaped, **{field: result[field] for field in _RECEIPT_FIELDS if field in result}}
        return with_rejection_preview(stub, result, capability.max_inline_bytes)
    return shaped


class StatelessReadOnlyAdapter:
    """Give each read-only capability its own concurrency budget."""

    def __init__(self, client: BrokerClient, allowed_root: Path | None = None) -> None:
        self._root = allowed_root.resolve() if allowed_root else None
        self.client = client
        self._lock = threading.Lock()
        self._limits: dict[str, threading.BoundedSemaphore] = {}

    def _invoke(
        self,
        plan: ContractDispatchContext,
        arguments: Mapping[str, Any],
        metadata: Mapping[str, Any],
    ) -> dict[str, Any]:
        capability = require_capability(plan)
        name = broker_tool(capability)
        if name == "web_fetch":
            if plan.hop_depth != 0 or capability.principal_scope.leaf_allowed:
                raise ContractHookRejection(-32002, "MK4_LEAF_FORBIDDEN", "Web egress requires a non-leaf caller")
            if "network:egress" not in plan.principal_scopes:
                raise ContractHookRejection(-32002, "INSUFFICIENT_SCOPE", "Web egress requires network:egress scope")

        if name == "workspace_fact_probe":
            outgoing: Mapping[str, Any] = _bind_workspace_fact_probe_args(plan, arguments)
            if outgoing.get("target") == "topology" and self._root is not None:
                from agent_mesh.allowed_roots import resolve_extra_allowed_roots

                roots = (self._root, *resolve_extra_allowed_roots(self._root))
                if not any(Path(outgoing["workspace"]).is_relative_to(root) for root in roots):
                    raise ContractHookRejection(-32002, "WORKTREE_SCOPE_DENIED", "Check allowed_roots.json for topology")
        elif name in {"universal_code_search", "code_slicer", "router_ast_search"}:
            outgoing = _bind_worktree_read_args(name, plan, arguments)
        else:
            outgoing = arguments

        with self._lock:
            limit = self._limits.get(plan.canonical_id)
            if limit is None:
                limit = threading.BoundedSemaphore(capability.limits.max_concurrency)
                self._limits[plan.canonical_id] = limit
        with limit:
            source = self.client.call_tool(
                name, outgoing, metadata=dispatch_metadata(plan, metadata), max_inline_bytes=None
            )
        ref = source.get("artifact")
        if isinstance(ref, dict) and source.get("status") == "stored_as_artifact" and not (
            ref.get("path") or ref.get("how_to_fetch")
        ):
            payload = source
        else:
            payload = self.client.artifact_payload(source)
        if name in {"workspace_fact_probe", "universal_code_search", "code_slicer"}:
            _verify_worktree_response(name, plan, payload)
            if name == "workspace_fact_probe" and outgoing.get("target") == "topology" and payload.get("status") == "success":
                facts = payload.get("result")
                if not isinstance(facts, Mapping) or facts.get("workspace") != outgoing["workspace"]:
                    raise ContractHookRejection(-32002, "WORKTREE_SPOOF_DETECTED", "Missing or mismatched topology root")
        result = nonprocess_result(payload)
        if name == "workspace_fact_probe" and str(payload.get("status", "")).lower() == "unavailable":
            result["verification_result"] = {"disposition": "INCOMPLETE", "reason": "TESTS_CACHE_UNAVAILABLE"}
        return publish_result(self.client, capability, source, result)

    async def invoke(
        self,
        plan: ContractDispatchContext,
        arguments: Mapping[str, Any],
        metadata: Mapping[str, Any],
    ) -> dict[str, Any]:
        return await asyncio.to_thread(self._invoke, plan, arguments, metadata)
