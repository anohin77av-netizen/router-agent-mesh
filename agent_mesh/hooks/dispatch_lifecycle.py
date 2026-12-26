"""DispatchLifecycleMixin for the gateway contract hook."""

from __future__ import annotations

import inspect
import logging
import math
import os
import re
import secrets
import sqlite3
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any
from pydantic import ValidationError
from agent_mesh.hooks.contract_builders import (
    _as_optional_int as _as_optional_int,
    _extract_verifier_verdict as _extract_verifier_verdict,
    _normalize_allowed_modules as _normalize_allowed_modules,
    _normalize_ledger_task_id as _normalize_ledger_task_id,
    _parse_cleanup_state as _parse_cleanup_state,
    _safe_fs_segment as _safe_fs_segment,
    _sha256_text as _sha256_text,
)
from agent_mesh.hooks.contract_models import (
    BREAK_GLASS_CANCEL_REASON as BREAK_GLASS_CANCEL_REASON,
    CancelAuthorizationResult as CancelAuthorizationResult,
    ContractDispatchContext as ContractDispatchContext,
    ContractHookRejection as ContractHookRejection,
    ContractPostDispatchResult as ContractPostDispatchResult,
    _PolicyRuntimeSnapshot as _PolicyRuntimeSnapshot,
    _TERMINAL_ATTEMPT_STATES as _TERMINAL_ATTEMPT_STATES,
)
from .readonly_manifest import (
    Snapshot as _WorktreeSnapshot,
    snapshot as _snapshot_worktree_state,
    snapshot_trusted_git_fast,
)
from ..safe_git import linked_gitdir
from ..gui.git_trust import _is_link_or_reparse, _is_unsafe_git_pointer
from ..stage_kit_board import StageKitPolicy
from ..hooks.contract_discovery import (
    stage_allows,
    inject_workspace_argument as _inject_workspace_argument_impl,
)
from ..authority_bridge import (
    AuthorityBridgeError,
    AuthorityDecision,
    AuthorityRequest,
    AuthorityUnavailableError,
    MeshV7AuthorityBridge,
)
from ..contracts.capability_catalog import CapabilityRecord, EffectClass, SessionMode
from ..contracts.execution_contracts import (
    AuthorityMode,
    CleanupState,
    EvidenceReceipt,
    ExecutionAttemptEnvelope,
    PermitStatus,
    sha256_canonical,
    utc_now_iso,
)
from ..storage.ledger_init import LedgerBoundaryError, LedgerIdempotencyConflictError, LedgerTransitionError

logger = logging.getLogger("agent_mesh.gateway_contract_hook")

_HEAD_OID_RE = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
_BASE_GIT_HEAD_RE = re.compile(r"^[0-9a-f]{40}$")


def _is_safe_readonly_subdir(target: Path, root: Path, raw_paths: Sequence[str]) -> bool:
    """Allow a direct, non-link subdirectory of an allowed extra root for READ_ONLY checks."""
    if target == root or not target.is_relative_to(root):
        return False
    rel = target.relative_to(root)
    if not rel.parts or any(part.lower() in {".git", ".worktrees"} for part in rel.parts):
        return False
    if not all(Path(value).absolute() == target for value in raw_paths):
        return False
    cur = target
    while True:
        if _is_link_or_reparse(cur) or not cur.is_dir():
            return False
        if cur == root:
            return True
        cur = cur.parent


def _build_write_apply_outcome(
    *,
    result_data: dict[str, Any] | None,
    error: BaseException | None,
    acceptance_state: str,
    reason_code: str,
    wt_decision: Any,
) -> dict[str, Any]:
    """Build deterministic operator-facing apply_outcome for code.write.commit."""
    existing = result_data.get("apply_outcome") if isinstance(result_data, dict) else None
    existing_map = existing if isinstance(existing, dict) else {}
    status_str = str((result_data or {}).get("status") or "").strip().lower() if isinstance(result_data, dict) else ""
    committed_files = (result_data or {}).get("committed_files") if isinstance(result_data, dict) else None
    rejected_files = (result_data or {}).get("rejected_files") if isinstance(result_data, dict) else None
    files: list[dict[str, Any]] = []
    if isinstance(existing_map.get("files"), list):
        files = list(existing_map["files"])
    else:
        if isinstance(committed_files, list):
            for item in committed_files:
                if isinstance(item, dict):
                    files.append(
                        {
                            "path": item.get("rel_path") or item.get("path"),
                            "state": "applied",
                            "sha256": item.get("postimage_sha256") or item.get("sha256"),
                        }
                    )
        if isinstance(rejected_files, list):
            for item in rejected_files:
                if isinstance(item, dict):
                    files.append(
                        {
                            "path": item.get("rel_path") or item.get("path"),
                            "state": "not_applied",
                            "sha256": None,
                            "reason": item.get("reason"),
                        }
                    )

    actual_sha = (
        (wt_decision.observed_candidate_hash if wt_decision is not None and wt_decision.observed_candidate_hash else None)
        or existing_map.get("actual_sha256")
        or ((result_data or {}).get("bundle_sha256") if isinstance(result_data, dict) else None)
        or ((result_data or {}).get("post_state_sha256") if isinstance(result_data, dict) else None)
    )
    wt_reasons = list(getattr(wt_decision, "reasons", ()) or ()) if wt_decision is not None else []
    detail_reason = wt_reasons[0] if wt_reasons else (existing_map.get("reason_code") or reason_code)

    if error is not None and result_data is None:
        # Rejection before commit execution (e.g., STAGING_UNAVAILABLE, PERMIT_*, PRECONDITION_MISMATCH)
        # is provably not applied; transport/broker ambiguity is unknown.
        err_code = str(getattr(error, "code", "") or "")
        pre_commit_codes = {
            "STAGING_UNAVAILABLE",
            "STAGING_REQUIRED",
            "STAGING_TOKEN_REDACTED",
            "STAGING_MODE_MISMATCH",
            "PERMIT_REQUIRED",
            "PERMIT_BINDING_MISMATCH",
            "PERMIT_MODE_MISMATCH",
            "PRECONDITION_MISMATCH",
            "WORKTREE_SCOPE_INVALID",
            "WORKTREE_SCOPE_UNVERIFIED",
            "CHECK_PLAN_INVALID",
            "CHECK_PLAN_REQUIRED",
            "INVALID_ARGUMENT",
        }
        if err_code in pre_commit_codes:
            return {
                "apply_state": "not_applied",
                "actual_sha256": None,
                "files": [],
                "reason_code": err_code,
                "safe_next_step": "re_preview_and_commit",
            }
        return {
            "apply_state": "unknown",
            "actual_sha256": None,
            "files": [],
            "reason_code": err_code or "COMMIT_OUTCOME_UNKNOWN",
            "safe_next_step": "inspect_worktree_state_before_retry",
        }

    if existing_map.get("apply_state") == "partially_applied" or status_str == "partial":
        return {
            "apply_state": "partially_applied",
            "actual_sha256": actual_sha,
            "files": files,
            "reason_code": detail_reason,
            "safe_next_step": "inspect_worktree_state_before_retry",
        }

    if status_str in {"committed", "applied", "written", "ok", "success"}:
        if acceptance_state == "ACCEPTED":
            accepted_reason = (
                "VERIFIED_ACCEPTED"
                if detail_reason in {None, "", "COMMIT_WRITTEN_PENDING_VERIFICATION"}
                else detail_reason
            )
            return {
                "apply_state": "applied_accepted",
                "actual_sha256": actual_sha,
                "files": files,
                "reason_code": accepted_reason,
                "safe_next_step": "none",
            }
        return {
            "apply_state": "applied_unverified",
            "actual_sha256": actual_sha,
            "files": files,
            "reason_code": detail_reason,
            "safe_next_step": "run_verification_without_rewrite",
        }

    if isinstance(result_data, dict) and result_data.get("exitCode", 0) != 0 and not committed_files:
        return {
            "apply_state": "not_applied",
            "actual_sha256": None,
            "files": files,
            "reason_code": detail_reason,
            "safe_next_step": "re_preview_and_commit",
        }

    return {
        "apply_state": "unknown",
        "actual_sha256": actual_sha,
        "files": files,
        "reason_code": detail_reason,
        "safe_next_step": "inspect_worktree_state_before_retry",
    }


def _resolve_base_git_head(worktree_path: str | None) -> str | None:
    """Resolve current 40-hex git HEAD OID without spawning a subprocess."""
    if not worktree_path:
        return None
    try:
        wt = Path(worktree_path)
        marker = wt / ".git"
        if marker.is_file():
            content = marker.read_text(encoding="utf-8", errors="replace").strip()
            if not content.startswith("gitdir:"):
                return None
            raw_dir = content[7:].strip()
            git_dir = Path(raw_dir)
            if not git_dir.is_absolute():
                git_dir = (wt / git_dir).resolve()
            common_file = git_dir / "commondir"
            if common_file.is_file():
                rel_common = common_file.read_text(encoding="utf-8", errors="replace").strip()
                common_dir = (git_dir / rel_common).resolve()
            else:
                common_dir = git_dir
        elif marker.is_dir():
            git_dir = marker
            common_dir = marker
        else:
            return None
        head_file = git_dir / "HEAD"
        if not head_file.is_file():
            return None
        head_text = head_file.read_text(encoding="utf-8", errors="replace").strip()
        if _BASE_GIT_HEAD_RE.fullmatch(head_text):
            return head_text
        if not head_text.startswith("ref:"):
            return None
        ref_rel = head_text[4:].strip()
        if not ref_rel or ".." in ref_rel.split("/") or ref_rel.startswith("/"):
            return None
        for base in (git_dir, common_dir):
            ref_path = base / ref_rel
            if ref_path.is_file():
                oid = ref_path.read_text(encoding="utf-8", errors="replace").strip()
                return oid if _BASE_GIT_HEAD_RE.fullmatch(oid) else None
        packed = common_dir / "packed-refs"
        if packed.is_file():
            for line in packed.read_text(encoding="utf-8", errors="replace").splitlines():
                if not line or line.startswith(("#", "^")):
                    continue
                parts = line.split(" ", 1)
                if len(parts) == 2 and parts[1].strip() == ref_rel:
                    oid = parts[0].strip()
                    return oid if _BASE_GIT_HEAD_RE.fullmatch(oid) else None
        return None
    except (OSError, RuntimeError, ValueError):
        return None


def _parse_porcelain_v2_z(stdout: str) -> tuple[str | None, list[tuple[str, str]]]:
    """Parse `git status --porcelain=v2 --branch -z` into (head_oid, entries)."""
    head_oid: str | None = None
    entries: list[tuple[str, str]] = []
    tokens = stdout.split("\0")
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        i += 1
        if not tok:
            continue
        if tok.startswith("# "):
            if tok.startswith("# branch.oid "):
                oid = tok[13:].strip()
                if _HEAD_OID_RE.fullmatch(oid):
                    head_oid = oid
            continue
        if tok.startswith("1 "):
            parts = tok.split(" ", 8)
            if len(parts) == 9:
                entries.append((f"1:{parts[1]}:{parts[2]}", parts[8]))
        elif tok.startswith("2 "):
            parts = tok.split(" ", 9)
            if len(parts) == 10:
                entries.append((f"2:{parts[1]}:{parts[2]}", parts[9]))
            if i < len(tokens) and tokens[i]:
                entries.append(("<-", tokens[i]))
            i += 1
        elif tok.startswith("u "):
            parts = tok.split(" ", 10)
            if len(parts) == 11:
                entries.append((f"u:{parts[1]}:{parts[2]}", parts[10]))
        elif tok.startswith("? "):
            entries.append(("??", tok[2:]))
        elif tok.startswith("! "):
            continue
    return head_oid, entries


def _diff_worktree_snapshots(before: _WorktreeSnapshot, after: _WorktreeSnapshot) -> tuple[str, ...]:
    """Relative paths added/deleted/status-changed/content-modified between two snapshots."""
    if before[0] != after[0] or before[1] != after[1]:
        return ("<snapshot-mode-mismatch>",)
    left, right = dict(before[2]), dict(after[2])
    changed = {path for path in left.keys() | right.keys() if left.get(path) != right.get(path)}
    if before[3] != after[3]:
        changed.add("<HEAD>")
    return tuple(sorted(changed))


_TRUSTED_GIT_FAST_ALLOWLIST = frozenset({
    "code.universal.search",
    "code.ast.search",
    "code.source.slice",
    "code.lsp.navigate",
    "code.ai_sdk.search",
    "code.sdk.search",
    "code.sdk.reuse_check",
    "code.anomaly.check",
    "code.anomaly.gpu_check",
    "config.anomaly.check",
    "sql.anomaly.check",
    "workspace.fact.probe",
    "ops.vscode.bridge_diagnostics",
    "data.sql.query",
})


_ROOT_OPERATOR_LEGACY_SKILLS = frozenset(
    {
        "exec_argv",
        "delegate_cli_agent",
        "isolated_worktree_task",
        "delegate_acp_session",
    }
)


class DispatchLifecycleMixin:
    def before_dispatch(
        self,
        *,
        task_id: str,
        payload: dict[str, Any],
        metadata: dict[str, Any],
        request_sha256: str,
        canonical_payload_bytes: int,
        role: str | None,
        scopes: Any,
        caller: str,
        hop_depth: int | None,
        hop_token: str | None = None,
        correlation_id: str | None = None,
        allowed_modules: Iterable[str] | None = None,
        internal_pipeline: bool = False,
        modular_call: bool = False,
        root_conversation_id: str = "",
        stage_agent_id: str | None = None,
        _snapshot: _PolicyRuntimeSnapshot | None = None,
    ) -> ContractDispatchContext:
        """Resolve capability, enforce exposure/modules, pre-check idempotency, authorize, and reserve attempt."""
        from agent_mesh.launch_policy import check_launch
        check_launch()
        snap = _snapshot if _snapshot is not None else self._policy_snapshot
        explicit_cap = payload.get("capability")
        if explicit_cap is None:
            explicit_cap = metadata.get("capability")
        skill = str(payload.get("skill") or "exec_argv")

        cap: CapabilityRecord | None = None
        requested_name: str
        if explicit_cap is not None:
            if not isinstance(explicit_cap, str) or not explicit_cap.strip():
                raise ContractHookRejection(
                    -32602,
                    "INVALID_CAPABILITY_NAME",
                    "capability must be a non-empty string",
                )
            requested_name = explicit_cap.strip()
            try:
                cap = snap.catalog.resolve(requested_name)
            except KeyError as exc:
                raise ContractHookRejection(-32602, "CAPABILITY_NOT_FOUND", str(exc)) from exc
        else:
            requested_name = skill
            try:
                cap = snap.catalog.resolve(skill)
            except KeyError as exc:
                if self.strict_catalog:
                    raise ContractHookRejection(
                        -32602,
                        "CAPABILITY_NOT_FOUND",
                        str(exc),
                    ) from exc
                cap = None

        eff_role = str(role or "anonymous")
        eff_hop_depth = int(hop_depth or 0)
        stage_key = None
        eff_stage_caller = (
            stage_agent_id.strip()
            if isinstance(stage_agent_id, str) and stage_agent_id.strip()
            else caller
        )
        stage_policy = getattr(self, "stage_kit_policy", None)
        stage_exempt = False
        if stage_policy is not None:
            stage_key = self.stage_key_for_call(metadata, eff_stage_caller, root_conversation_id)
            stage_task = str(metadata.get("stage_task_id") or metadata.get("board_task_id") or "").strip() or None
            stage_exempt = (
                stage_policy.is_exempt(stage_key[0], role=eff_role, hop_depth=eff_hop_depth)
                if callable(getattr(stage_policy, "is_exempt", None))
                else stage_key[0] in (getattr(stage_policy, "exempt_agents", None) or ())
            )
            root_legacy = (eff_role in {"operator", "orchestrator"} and eff_hop_depth == 0
                           and requested_name in _ROOT_OPERATOR_LEGACY_SKILLS)
            if cap is None and not root_legacy and not stage_exempt:
                raise ContractHookRejection(-32002, "STAGE_KIT_DENIED", "Uncatalogued operation")
            if cap is not None and not stage_allows(
                stage_policy, cap, stage_key[0], stage_task, stage_key[1] or None,
                role=eff_role, hop_depth=eff_hop_depth,
            ):
                raise ContractHookRejection(-32002, "STAGE_KIT_DENIED", "Kit excludes this capability")

        eff_scopes = self._effective_scopes(eff_role, scopes, hop_depth=eff_hop_depth)

        raw_allowed_modules = (
            allowed_modules if allowed_modules is not None else metadata.get("allowed_modules")
        )
        eff_allowed_modules = _normalize_allowed_modules(
            raw_allowed_modules,
            policy_modules=self.default_allowed_modules,
        )

        workspace_id = str(
            metadata.get("workspace_id")
            or payload.get("workspace_id")
            or self.default_workspace_id
        )
        idempotency_key = str(metadata.get("idempotency_key") or task_id)
        ledger_task_id = _normalize_ledger_task_id(task_id)
        eff_corr = str(correlation_id or metadata.get("correlation_id") or f"corr_{ledger_task_id}")
        if len(eff_corr) < 4:
            eff_corr = f"corr_{eff_corr}"

        governed = (stage_key is not None and cap is not None and isinstance(stage_policy, StageKitPolicy)
                and not stage_exempt
                and stage_policy.is_governed(cap.name_mapping.v6_mcp_name or cap.name_mapping.canonical_id,
                                               module=cap.module, canonical_id=cap.name_mapping.canonical_id))
        if "authority_epoch" in metadata and metadata["authority_epoch"] is not None:
            raw_epoch = metadata["authority_epoch"]
            if isinstance(raw_epoch, bool) or not isinstance(raw_epoch, int) or raw_epoch < 1:
                raise ContractHookRejection(
                    -32602,
                    "INVALID_AUTHORITY_EPOCH",
                    "metadata.authority_epoch must be an integer >= 1",
                )
            expected_epoch = raw_epoch
        elif (
            cap is not None
            and (cap.effect == EffectClass.READ_ONLY or (governed and cap.effect == EffectClass.EXECUTE))
            and snap.v7_client is not None
            and hasattr(snap.v7_client, "get_current_epoch")
        ):
            try:
                expected_epoch = max(1, int(snap.v7_client.get_current_epoch(workspace_id, timeout_s=0.5)))
            except Exception as exc:
                if governed:
                    raise ContractHookRejection(-32002, "STAGE_EPOCH_MISMATCH", "Epoch lookup failed") from exc
                expected_epoch = 1
        else:
            expected_epoch = 1

        if governed:
            if workspace_id != self.default_workspace_id or expected_epoch != self.stage_authority_epoch():
                raise ContractHookRejection(-32002, "STAGE_EPOCH_MISMATCH", "Stage workspace or epoch changed")

        raw_deadline = payload.get("deadline_s")
        if raw_deadline is not None:
            try:
                if isinstance(raw_deadline, bool) or not isinstance(raw_deadline, (int, float)):
                    raise ValueError
                deadline_s = float(raw_deadline)
                if not math.isfinite(deadline_s) or deadline_s <= 0.0:
                    raise ValueError
            except (ValueError, OverflowError) as exc:
                raise ContractHookRejection(
                    -32602,
                    "INVALID_DEADLINE",
                    "deadline_s must be a positive finite number",
                ) from exc
        elif cap is not None:
            deadline_s = float(cap.limits.default_timeout_s)
        else:
            deadline_s = 120.0

        permit_id_raw = metadata.get("permit_id") or payload.get("permit_id")
        permit_id = str(permit_id_raw) if isinstance(permit_id_raw, str) and permit_id_raw else None

        if cap is not None:
            direct_eager_call = (
                snap.modular_adapters_enabled
                and not modular_call
                and cap.exposure == "eager"
            )
            if snap.modular_adapters_enabled and not modular_call and not direct_eager_call:
                raise ContractHookRejection(-32602, "USE_MESH_INVOKE", "Invoke WP3 capabilities through the modular tool surface")
            enforce_modular_surface = modular_call or direct_eager_call
            if canonical_payload_bytes > cap.limits.max_payload_bytes:
                raise ContractHookRejection(
                    -32602,
                    "PAYLOAD_LIMIT_EXCEEDED",
                    f"Payload size {canonical_payload_bytes} exceeds "
                    f"max_payload_bytes={cap.limits.max_payload_bytes} "
                    f"for {cap.name_mapping.canonical_id}",
                )
            if enforce_modular_surface:
                route = cap.backend.endpoint_ref.rpartition("#")[2]
                if (not cap.principal_scope.leaf_allowed and eff_hop_depth > 0) or (
                    route == "cli_agent_bridge" and eff_role not in cap.principal_scope.allowed_roles
                ):
                    raise ContractHookRejection(-32002, "MK4_LEAF_FORBIDDEN", "Capability unavailable to leaf callers")
                if route == "web_fetch" and "network:egress" not in eff_scopes:
                    raise ContractHookRejection(-32002, "INSUFFICIENT_SCOPE", "web_fetch requires network:egress")
                raw_arguments = payload.get("arguments")
                if isinstance(raw_arguments, dict):
                    arguments = raw_arguments
                elif direct_eager_call and raw_arguments is None:
                    _direct_meta_keys = {
                        "capability", "skill", "deadline_s", "worktree_path",
                        "workspace_id", "permit_id", "_task_id",
                    }
                    arguments = {k: v for k, v in payload.items() if k not in _direct_meta_keys}
                else:
                    raise ContractHookRejection(-32602, "INPUT_SCHEMA_INVALID", "arguments must be an object")
                self.validate_modular_arguments(cap, arguments)
            if deadline_s > cap.limits.max_timeout_s:
                raise ContractHookRejection(
                    -32602,
                    "DEADLINE_EXCEEDED",
                    f"deadline_s={deadline_s} exceeds max_timeout_s={cap.limits.max_timeout_s} "
                    f"for {cap.name_mapping.canonical_id}",
                )
            self._enforce_exposure_and_modules(
                cap,
                principal_role=eff_role,
                hop_depth=eff_hop_depth,
                allowed_modules=eff_allowed_modules,
                internal_pipeline=internal_pipeline,
            )

            canonical_id = cap.name_mapping.canonical_id
            assert cap.schema_digest is not None
            schema_digest = cap.schema_digest
            effect = cap.effect
            session_mode = cap.session_modes.default
            backend_plane = cap.backend.plane
            initial_cleanup = (
                "PENDING" if cap.evidence_profile.require_cleanup_proof else "NOT_APPLICABLE"
            )
        else:
            _native_map = {
                "delegate_acp_session": ("mesh.acp.session", "acp_gateway"),
                "mesh_pipeline_run": ("mesh.pipeline.run", "acp_gateway"),
            }
            if skill in _native_map:
                canonical_id, backend_plane = _native_map[skill]
                schema_digest = _sha256_text(f"{canonical_id}:1.0.0")
            else:
                canonical_id = f"legacy.gateway.{_safe_fs_segment(skill).lower()}"
                schema_digest = _sha256_text(f"legacy:{skill}:1.0.0")
                backend_plane = "legacy_gateway"
            if skill == "delegate_acp_session":
                is_acp_ro = bool(payload.get("read_only", True))
                effect = EffectClass.READ_ONLY if is_acp_ro else EffectClass.EXECUTE
            else:
                is_acp_ro = None
                effect = EffectClass.READ_ONLY
            session_mode = SessionMode.STATELESS_RPC
            initial_cleanup = "PENDING"

        source_surface = str(metadata.get("source_surface") or "a2a_gateway")[:64]
        if len(source_surface) < 2:
            source_surface = "a2a_gateway"
        arguments = payload.get("arguments")
        supplied = [metadata.get("worktree_path"), payload.get("worktree_path")]
        if cap is not None:
            supplied.extend([payload.get("workspace"), arguments.get("workspace") if isinstance(arguments, dict) else None])
        paths = [value for value in supplied if value is not None and value != ""]
        if any(not isinstance(value, str) or not value.strip() or _is_unsafe_git_pointer(value) for value in paths):
            raise ContractHookRejection(-32002, "WORKTREE_SCOPE_FORBIDDEN", "Invalid worktree path")
        worktree_path = paths[0] if paths else None
        if worktree_path and not any(supplied[:2]) and (
            eff_role != "operator" or eff_hop_depth != 0 or effect == EffectClass.WRITE_TWO_STEP
        ):
            raise ContractHookRejection(-32002, "WORKTREE_REQUIRED", "Assigned worktree required")
        enforce_worktree_surface = modular_call or (
            cap is not None and snap.modular_adapters_enabled and cap.exposure == "eager"
        )
        if enforce_worktree_surface and cap is not None and worktree_path is None and (
            cap.effect == EffectClass.WRITE_TWO_STEP
            or cap.backend.endpoint_ref.rpartition("#")[2] in {
                "code_test_runner", "code_sandbox_exec", "runtime_anomaly_check",
            }
        ):
            raise ContractHookRejection(
                -32002,
                "WORKTREE_REQUIRED",
                "Capability requires an assigned worktree (pass metadata.worktree_path, or arguments.workspace for operator read/verify tools)",
            )
        explicit_zero_hop = (type(hop_depth) is int and hop_depth == 0)
        is_registered_root_git = False
        if worktree_path is not None:
            from agent_mesh.allowed_roots import resolve_extra_allowed_roots

            primary_root = self.ledger.repo_root.resolve()
            is_write_two_step = bool(cap is not None and cap.effect == EffectClass.WRITE_TWO_STEP)
            extra_roots = resolve_extra_allowed_roots(
                primary_root, explicit_env_only=is_write_two_step, state_dir=self.ledger.state_dir,
            )
            try:
                requested_worktree = Path(worktree_path).resolve(strict=True)
                if any(Path(value).resolve(strict=True) != requested_worktree for value in paths):
                    raise ValueError("Conflicting worktree paths")
                inside = False
                if requested_worktree.is_dir():
                    for root in (primary_root, *extra_roots):
                        if requested_worktree == root and (root == primary_root or not is_write_two_step):
                            inside = True
                            if (
                                (requested_worktree / ".git").is_dir()
                                and not _is_link_or_reparse(requested_worktree)
                                and all(Path(value).absolute() == requested_worktree for value in paths)
                            ):
                                is_registered_root_git = True
                            break
                        if requested_worktree.parent == root / ".worktrees":
                            linked_gitdir(requested_worktree, root / ".git" / "worktrees")
                            inside = True
                            break
                        if (
                            root != primary_root
                            and effect == EffectClass.READ_ONLY
                            and not is_write_two_step
                            and _is_safe_readonly_subdir(requested_worktree, root, paths)
                        ):
                            inside = True
                            break
            except (OSError, RuntimeError, ValueError):
                inside = False
            if not inside:
                raise ContractHookRejection(-32002, "WORKTREE_SCOPE_FORBIDDEN", "Worktree must be a directory in the configured workspace")
            worktree_path = str(requested_worktree)
            if cap is not None and isinstance(payload.get("arguments"), dict):
                payload["arguments"] = _inject_workspace_argument_impl(
                    cap,
                    payload["arguments"],
                    worktree_path=worktree_path,
                )

        is_acp_session_call = (cap is None and skill == "delegate_acp_session")
        base_git_head = _resolve_base_git_head(worktree_path) if worktree_path is not None else None

        # READ_ONLY post-run guard (and ACP session diff scoping): snapshot OUTSIDE stripe_lock/self._lock.
        fast_guard_eligible = (
            os.environ.get("MESH_READONLY_GUARD_MODE", "").strip().lower() == "trusted_git_fast"
            and eff_role == "operator"
            and explicit_zero_hop
            and cap is not None
            and cap.effect == EffectClass.READ_ONLY
            and cap.name_mapping.canonical_id in _TRUSTED_GIT_FAST_ALLOWLIST
            and is_registered_root_git
        )
        pre_worktree_snapshot = None
        if (
            self.post_run_filter is not None
            and self.post_run_filter is self._default_stage3_post_run_filter
            and worktree_path is not None
            and (
                (cap is not None and cap.effect == EffectClass.READ_ONLY)
                or is_acp_session_call
            )
        ):
            if fast_guard_eligible:
                pre_worktree_snapshot = snapshot_trusted_git_fast(worktree_path)
                if pre_worktree_snapshot is None:
                    pre_worktree_snapshot = _snapshot_worktree_state(worktree_path)
            else:
                pre_worktree_snapshot = _snapshot_worktree_state(worktree_path)
            if pre_worktree_snapshot is None and cap is not None and cap.effect == EffectClass.READ_ONLY:
                raise ContractHookRejection(-32002, "WORKTREE_SNAPSHOT_UNAVAILABLE", "Cannot establish read-only baseline")

        assigned_checks: tuple[tuple[str, str | None], ...] = ()
        if cap is not None and cap.effect == EffectClass.WRITE_TWO_STEP and canonical_id == "code.write.commit":
            from .check_plan import bind_checks
            assigned_checks = bind_checks(
                worktree_path,
                self.worktree_verifier,
                dynamic_plans=getattr(self, "_commit_check_plans", None),
            )
            env_req = os.environ.get("MESH_REQUIRE_COMMIT_CHECK_PLAN", "").strip().lower() in {"1", "true", "yes"}
            explicit_req = getattr(self, "require_commit_check_plan", None)
            if self.worktree_verifier is not None and not assigned_checks and (explicit_req is True or (explicit_req is None and env_req)):
                raise ContractHookRejection(
                    -32002,
                    "CHECK_PLAN_REQUIRED",
                    "Operator check plan is required before commit when no dynamic or MESH_COMMIT_CHECKS plan is bound for worktree",
                )

        # Serialize same-(workspace_id, idempotency_key) calls so idempotent pre-check
        # executes strictly BEFORE permit redemption without cross-key contention.
        stripe_lock = self._idempotency_stripe_lock(workspace_id, idempotency_key)
        with stripe_lock:
            existing_task = self.ledger.find_task_by_idempotency(
                workspace_id=workspace_id,
                idempotency_key=idempotency_key,
            )
            if existing_task is not None:
                return self._handle_idempotent_replay(
                    existing_task=existing_task,
                    gateway_task_id=task_id,
                    workspace_id=workspace_id,
                    idempotency_key=idempotency_key,
                    correlation_id=eff_corr,
                    requested_name=requested_name,
                    canonical_id=canonical_id,
                    schema_digest=schema_digest,
                    request_sha256=request_sha256,
                    cap=cap,
                    eff_role=eff_role,
                    eff_scopes=eff_scopes,
                    eff_hop_depth=eff_hop_depth,
                    expected_epoch=expected_epoch,
                    permit_id=permit_id,
                    allowed_modules=eff_allowed_modules,
                    _snapshot=snap,
                )

            provisional_attempt_id = (
                f"att_{_safe_fs_segment(ledger_task_id)}_{secrets.token_hex(6)}"
            )
            auth_decision: AuthorityDecision | None = None
            if cap is not None:
                if (
                    self.auto_issue_two_step_permits
                    and modular_call
                    and cap.effect == EffectClass.WRITE_TWO_STEP
                    and cap.principal_scope.requires_permit
                    and permit_id is None
                    and snap.mode == AuthorityMode.ENFORCE
                    and snap.v7_client is not None
                    and hasattr(snap.v7_client, "issue_permit")
                    and worktree_path is not None
                ):
                    try:
                        allowed, v7_epoch, reason = snap.v7_client.evaluate_policy(
                            workspace_id=workspace_id,
                            principal_role=eff_role,
                            principal_scopes=eff_scopes,
                            canonical_id=canonical_id,
                            schema_digest=schema_digest,
                            input_digest=request_sha256,
                            expected_epoch=expected_epoch,
                            timeout_s=self.authority_bridge.enforce_timeout_s,
                        )
                        if not allowed:
                            if reason == "STALE_EPOCH":
                                raise ContractHookRejection(
                                    -32002, "STALE_EPOCH",
                                    f"v7 rejected stale epoch {expected_epoch} (current={v7_epoch})",
                                )
                            raise ContractHookRejection(-32002, "POLICY_DENIED", f"v7 denied policy: {reason}")
                        issue_permit = snap.v7_client.issue_permit
                        issue_parameters = inspect.signature(issue_permit).parameters
                        # Built-in stores read the current epoch inside their issuance lock.
                        epoch_kwarg = (
                            {"authority_epoch": v7_epoch}
                            if "authority_epoch" in issue_parameters or any(
                                param.kind == inspect.Parameter.VAR_KEYWORD
                                for param in issue_parameters.values()
                            )
                            else {}
                        )
                        issued = issue_permit(
                            task_id=ledger_task_id,
                            workspace_id=workspace_id,
                            canonical_id=canonical_id,
                            schema_digest=schema_digest,
                            input_digest=request_sha256,
                            authority_mode=AuthorityMode.ENFORCE,
                            ttl_s=60.0,
                            **epoch_kwarg,
                        )
                        if issued.authority_epoch != v7_epoch:
                            raise ContractHookRejection(
                                -32002, "STALE_EPOCH",
                                f"v7 authority epoch changed during issuance (current={issued.authority_epoch})",
                            )
                        permit_id = issued.permit_id
                        expected_epoch = v7_epoch
                    except ContractHookRejection:
                        raise
                    except AuthorityUnavailableError as exc:
                        raise ContractHookRejection(-32003, exc.code, str(exc)) from exc
                    except AuthorityBridgeError as exc:
                        raise ContractHookRejection(-32002, exc.code, str(exc)) from exc
                    except Exception as exc:
                        unavailable = AuthorityUnavailableError("v7 automatic permit issuance failed")
                        raise ContractHookRejection(-32003, unavailable.code, str(unavailable)) from exc
                auth_req = AuthorityRequest(
                    task_id=ledger_task_id,
                    attempt_id=provisional_attempt_id,
                    workspace_id=workspace_id,
                    principal_role=eff_role,
                    principal_scopes=eff_scopes,
                    capability=cap,
                    input_digest=request_sha256,
                    expected_epoch=expected_epoch,
                    idempotency_key=idempotency_key,
                    hop_depth=eff_hop_depth,
                    permit_id=permit_id,
                )
                try:
                    if isinstance(self.authority_bridge, MeshV7AuthorityBridge):
                        auth_decision = self.authority_bridge.authorize(
                            auth_req,
                            policy_snapshot=self._bridge_snapshot_from(snap),
                        )
                    else:
                        auth_decision = self.authority_bridge.authorize(auth_req)
                except AuthorityUnavailableError as exc:
                    raise ContractHookRejection(-32003, exc.code, str(exc)) from exc
                except AuthorityBridgeError as exc:
                    if modular_call and exc.code == "PERMIT_BINDING_MISMATCH" and permit_id:
                        get_permit = getattr(snap.v7_client, "get_permit", None)
                        existing_permit = get_permit(permit_id) if get_permit is not None else None
                        if (
                            existing_permit is not None and existing_permit.status == PermitStatus.REDEEMED
                            and existing_permit.workspace_id == workspace_id
                            and existing_permit.canonical_id == canonical_id
                            and existing_permit.schema_digest == schema_digest
                            and existing_permit.input_digest == request_sha256
                            and existing_permit.authority_epoch == expected_epoch
                        ):
                            raise ContractHookRejection(-32002, "PERMIT_REPLAYED", "Permit already redeemed") from exc
                    raise ContractHookRejection(-32002, exc.code, str(exc)) from exc
                if modular_call and cap.principal_scope.requires_permit and auth_decision.permit is None:
                    raise ContractHookRejection(-32002, "PERMIT_REQUIRED", "Capability requires a redeemed authority permit")
                self._record_shadow_metrics(auth_decision)

            eff_epoch = (
                auth_decision.authority_epoch if auth_decision is not None else expected_epoch
            )
            eff_mode = (
                auth_decision.authority_mode
                if auth_decision is not None
                else snap.mode
            )
            eff_permit_id = (
                auth_decision.permit.permit_id
                if auth_decision is not None and auth_decision.permit is not None
                else permit_id
            )

            with self._lock:
                # Assignment may have changed during authority evaluation.
                if stage_key is not None and cap is not None and not stage_allows(
                    self.stage_kit_policy, cap, stage_key[0], stage_task, stage_key[1] or None,
                    role=eff_role, hop_depth=eff_hop_depth,
                ):
                    raise ContractHookRejection(-32002, "STAGE_KIT_DENIED", "Kit excludes this capability")
                live_snap = self._policy_snapshot
                if (
                    live_snap.snapshot_epoch != snap.snapshot_epoch
                    and eff_mode != AuthorityMode.ENFORCE
                    and live_snap.mode == AuthorityMode.ENFORCE
                ):
                    raise ContractHookRejection(
                        -32002,
                        "POLICY_EPOCH_CHANGED",
                        "Policy transitioned to ENFORCE during dispatch; retry under ENFORCE",
                    )
                next_seq = 1
                attempt_id = provisional_attempt_id
                hop_sig = (
                    hop_token
                    if isinstance(hop_token, str) and 16 <= len(hop_token) <= 256
                    else _sha256_text(f"{ledger_task_id}:{attempt_id}:{caller}")
                )
                try:
                    envelope = ExecutionAttemptEnvelope(
                        task_id=ledger_task_id,
                        attempt_id=attempt_id,
                        attempt_seq=next_seq,
                        attempt_nonce=f"att_{secrets.token_hex(12)}",
                        idempotency_key=idempotency_key,
                        correlation_id=eff_corr,
                        hop_depth=eff_hop_depth,
                        hop_signature=hop_sig,
                        principal_role=eff_role,
                        principal_scopes=eff_scopes,
                        source_surface=source_surface,
                        workspace_id=workspace_id,
                        worktree_path=worktree_path,
                        requested_name=requested_name,
                        canonical_id=canonical_id,
                        schema_digest=schema_digest,
                        input_digest=request_sha256,
                        effect=effect,
                        session_mode=session_mode,
                        authority_epoch=eff_epoch,
                        permit_id=eff_permit_id,
                        deadline_s=min(deadline_s, 3600.0),
                    )
                except ValidationError as exc:
                    raise ContractHookRejection(-32602, "INVALID_ENVELOPE", str(exc)) from exc

                try:
                    task_row, created = self.ledger.create_or_get_task(
                        task_id=ledger_task_id,
                        workspace_id=workspace_id,
                        idempotency_key=idempotency_key,
                        canonical_id=canonical_id,
                        schema_digest=schema_digest,
                        input_digest=request_sha256,
                        effect=effect.value,
                        source_surface=source_surface,
                        principal_role=eff_role,
                        correlation_id=eff_corr,
                        authority_epoch=eff_epoch,
                        actor="a2a_gateway",
                        hop_depth=eff_hop_depth,
                        worktree_path=worktree_path,
                        base_git_head=base_git_head,
                    )
                except LedgerIdempotencyConflictError as exc:
                    raise ContractHookRejection(exc.rpc_code, exc.code, str(exc)) from exc
                except sqlite3.IntegrityError as exc:
                    raise ContractHookRejection(
                        -32002,
                        "TASK_ID_CONFLICT",
                        f"task_id {ledger_task_id!r} already exists in another workspace/binding",
                    ) from exc

                bound_task_id = str(task_row["task_id"])
                if not created:
                    return self._handle_idempotent_replay(
                        existing_task=task_row,
                        gateway_task_id=task_id,
                        workspace_id=workspace_id,
                        idempotency_key=idempotency_key,
                        correlation_id=eff_corr,
                        requested_name=requested_name,
                        canonical_id=canonical_id,
                        schema_digest=schema_digest,
                        request_sha256=request_sha256,
                        cap=cap,
                        eff_role=eff_role,
                        eff_scopes=eff_scopes,
                        eff_hop_depth=eff_hop_depth,
                        expected_epoch=expected_epoch,
                        permit_id=eff_permit_id,
                        allowed_modules=eff_allowed_modules,
                        _snapshot=snap,
                    )

                with self.ledger._write_tx() as conn:
                    conn.execute(
                        """
                        INSERT INTO task_authority_modes (task_id, authority_mode, updated_at_utc)
                        VALUES (?, ?, ?)
                        ON CONFLICT(task_id) DO NOTHING
                        """,
                        (bound_task_id, eff_mode.value, utc_now_iso()),
                    )

                if eff_permit_id is not None:
                    self._mirror_permit_to_ledger(
                        task_id=bound_task_id,
                        workspace_id=workspace_id,
                        canonical_id=canonical_id,
                        schema_digest=schema_digest,
                        input_digest=request_sha256,
                        authority_epoch=eff_epoch,
                        authority_mode=eff_mode,
                        permit_id=eff_permit_id,
                        redeemed_permit=(
                            auth_decision.permit if auth_decision is not None else None
                        ),
                    )

                run_dir = (
                    self.ledger.state_dir
                    / "attempts"
                    / _safe_fs_segment(bound_task_id)
                    / f"{next_seq}_{secrets.token_hex(4)}"
                )
                try:
                    self.ledger.create_attempt(
                        envelope,
                        run_dir=run_dir,
                        backend_plane=backend_plane,
                        initial_cleanup_state=initial_cleanup,
                        actor="a2a_gateway",
                    )
                    self.ledger.update_attempt_state(
                        attempt_id=attempt_id,
                        to_attempt_state="DISPATCHING",
                        to_delivery_state="DISPATCHED",
                        reason_code="GATEWAY_DISPATCH_START",
                        actor="a2a_gateway",
                        authority_epoch=eff_epoch,
                        correlation_id=eff_corr,
                    )
                except (LedgerBoundaryError, LedgerTransitionError) as exc:
                    raise ContractHookRejection(-32002, exc.code, str(exc)) from exc

                self._active_attempts[task_id] = (bound_task_id, attempt_id, eff_epoch, eff_corr)
                if stage_key is not None:
                    self._active_stage_calls[stage_key] = self._active_stage_calls.get(stage_key, 0) + 1
                    self._attempt_stage_keys[bound_task_id] = stage_key

                return ContractDispatchContext(
                    gateway_task_id=task_id,
                    ledger_task_id=bound_task_id,
                    attempt_id=attempt_id,
                    attempt_seq=next_seq,
                    workspace_id=workspace_id,
                    idempotency_key=idempotency_key,
                    correlation_id=eff_corr,
                    requested_name=requested_name,
                    canonical_id=canonical_id,
                    schema_digest=schema_digest,
                    input_digest=request_sha256,
                    catalog_matched=cap is not None,
                    capability=cap,
                    authority_decision=auth_decision,
                    authority_epoch=eff_epoch,
                    authority_mode=eff_mode,
                    replayed_task=False,
                    modular_adapters_enabled=snap.modular_adapters_enabled,
                    allowed_modules=eff_allowed_modules,
                    hop_depth=eff_hop_depth,
                    principal_role=eff_role,
                    principal_scopes=eff_scopes,
                    worktree_path=worktree_path,
                    root_conversation_id=root_conversation_id,
                    caller=caller,
                    stage_agent_id=eff_stage_caller,
                    assigned_checks=assigned_checks,
                    pre_worktree_snapshot=pre_worktree_snapshot,
                    base_git_head=base_git_head,
                    is_read_only_action=is_acp_ro if is_acp_session_call else None,
                )

    def authorize_cancel(
        self,
        *,
        task_id: str,
        role: str | None,
        scopes: Any,
        caller: str | None = None,
        hop_depth: int | None = None,
        metadata: Mapping[str, Any] | None = None,
        workspace_id: str | None = None,
        expected_epoch: int | None = None,
        correlation_id: str | None = None,
        allow_break_glass: bool | None = None,
        _snapshot: _PolicyRuntimeSnapshot | None = None,
    ) -> CancelAuthorizationResult:
        """Pre-cancel authority check for tasks/cancel (mesh.tasks.cancel) before task_service.cancel_task."""
        snap = _snapshot if _snapshot is not None else self._policy_snapshot
        meta: dict[str, Any] = dict(metadata) if isinstance(metadata, Mapping) else {}
        eff_role = str(role or "anonymous")
        eff_hop_depth = int(hop_depth or 0)
        eff_scopes = self._effective_scopes(eff_role, scopes, hop_depth=eff_hop_depth)

        with self._lock:
            active = self._active_attempts.get(task_id)

        ledger_task_id = active[0] if active is not None else _normalize_ledger_task_id(task_id)
        task_row = self.ledger.get_task(ledger_task_id)
        if task_row is None and ledger_task_id != task_id:
            task_row = self.ledger.get_task(task_id)
            if task_row is not None:
                ledger_task_id = str(task_row["task_id"])

        meta_workspace = meta.get("workspace_id")
        if task_row is not None:
            eff_workspace = str(task_row["workspace_id"])
            if any(requested and str(requested) != eff_workspace
                   for requested in (workspace_id, meta_workspace)):
                raise ContractHookRejection(
                    -32002, "WORKSPACE_MISMATCH", "Cancel workspace differs from the task workspace",
                )
        else:
            eff_workspace = str(workspace_id or meta_workspace or self.default_workspace_id)

        raw_epoch: Any = (
            expected_epoch if expected_epoch is not None else meta.get("authority_epoch")
        )
        if raw_epoch is not None:
            if isinstance(raw_epoch, bool) or not isinstance(raw_epoch, int) or raw_epoch < 1:
                raise ContractHookRejection(
                    -32602,
                    "INVALID_AUTHORITY_EPOCH",
                    "authority_epoch must be an integer >= 1",
                )
            eff_expected_epoch = raw_epoch
        elif active is not None:
            eff_expected_epoch = int(active[2])
        else:
            attempts = self.ledger.list_attempts_for_task(ledger_task_id)
            eff_expected_epoch = int(attempts[-1]["authority_epoch"]) if attempts else 1

        eff_corr = str(
            correlation_id
            or meta.get("correlation_id")
            or (active[3] if active is not None else "")
            or f"cancel_{ledger_task_id}"
        )
        if len(eff_corr) < 4:
            eff_corr = f"cancel_{eff_corr}"

        permit_id_raw = meta.get("permit_id")
        permit_id = str(permit_id_raw) if isinstance(permit_id_raw, str) and permit_id_raw else None

        cancel_cap = self._resolve_cancel_capability(catalog=snap.catalog)
        cancel_attempt_id = (
            active[1]
            if active is not None
            else f"cancel_{_safe_fs_segment(ledger_task_id)}_{secrets.token_hex(4)}"
        )
        input_digest = sha256_canonical(
            {
                "action": "tasks/cancel",
                "task_id": ledger_task_id,
                "workspace_id": eff_workspace,
            }
        )
        auth_req = AuthorityRequest(
            task_id=ledger_task_id,
            attempt_id=cancel_attempt_id,
            workspace_id=eff_workspace,
            principal_role=eff_role,
            principal_scopes=eff_scopes,
            capability=cancel_cap,
            input_digest=input_digest,
            expected_epoch=eff_expected_epoch,
            idempotency_key=f"cancel:{ledger_task_id}:{eff_expected_epoch}",
            hop_depth=eff_hop_depth,
            permit_id=permit_id,
        )

        effective_break_glass = (
            self.allow_break_glass_cancel
            if allow_break_glass is None
            else bool(allow_break_glass)
        )

        try:
            if isinstance(self.authority_bridge, MeshV7AuthorityBridge):
                decision = self.authority_bridge.authorize(
                    auth_req,
                    policy_snapshot=self._bridge_snapshot_from(snap),
                )
            else:
                decision = self.authority_bridge.authorize(auth_req)
        except AuthorityUnavailableError as exc:
            if effective_break_glass and eff_role == "operator" and eff_hop_depth == 0:
                from_state = str(task_row["task_state"]) if task_row is not None else None
                to_state = from_state or "CANCEL_REQUESTED"
                actor = f"break_glass:{eff_role}:{caller}" if caller else f"break_glass:{eff_role}"
                self._record_break_glass_audit(
                    task_id=ledger_task_id,
                    from_state=from_state,
                    to_state=to_state,
                    actor=actor,
                    authority_epoch=eff_expected_epoch,
                    correlation_id=eff_corr,
                )
                logger.warning(
                    "Break-glass local cancel authorized (%s) for task=%s workspace=%s epoch=%s: %s",
                    BREAK_GLASS_CANCEL_REASON,
                    ledger_task_id,
                    eff_workspace,
                    eff_expected_epoch,
                    exc,
                )
                bg_decision = AuthorityDecision(
                    allowed=True,
                    authority_epoch=eff_expected_epoch,
                    authority_mode=AuthorityMode.ENFORCE,
                    permit=None,
                    reason_code=BREAK_GLASS_CANCEL_REASON,
                    shadow_diff={
                        "status": "BREAK_GLASS_LOCAL_CANCEL",
                        "reason_code": BREAK_GLASS_CANCEL_REASON,
                        "error": f"{type(exc).__name__}: {exc}",
                    },
                )
                return CancelAuthorizationResult(
                    task_id=task_id,
                    ledger_task_id=ledger_task_id,
                    workspace_id=eff_workspace,
                    canonical_id=cancel_cap.name_mapping.canonical_id,
                    authority_mode=AuthorityMode.ENFORCE,
                    authority_epoch=eff_expected_epoch,
                    decision=bg_decision,
                    break_glass_used=True,
                    audit_reason_code=BREAK_GLASS_CANCEL_REASON,
                )
            raise ContractHookRejection(-32003, exc.code, str(exc)) from exc
        except AuthorityBridgeError as exc:
            raise ContractHookRejection(-32002, exc.code, str(exc)) from exc

        self._record_shadow_metrics(decision)
        return CancelAuthorizationResult(
            task_id=task_id,
            ledger_task_id=ledger_task_id,
            workspace_id=eff_workspace,
            canonical_id=cancel_cap.name_mapping.canonical_id,
            authority_mode=decision.authority_mode,
            authority_epoch=decision.authority_epoch,
            decision=decision,
            break_glass_used=False,
            audit_reason_code=None,
        )

    def abort_pre_dispatch(
        self,
        ctx: ContractDispatchContext,
        *,
        reason_code: str = "GATEWAY_PRE_DISPATCH_ABORTED",
    ) -> None:
        """Close a reserved attempt as FAILED_PRE_DISPATCH if gateway registration aborts."""
        if ctx.replayed_task or not ctx.attempt_id:
            return
        with self._lock:
            self._release_stage_call(ctx.ledger_task_id)
            self._active_attempts.pop(ctx.gateway_task_id, None)
            cur = self.ledger.get_attempt(ctx.attempt_id)
            if cur is None or cur["attempt_state"] in _TERMINAL_ATTEMPT_STATES:
                return
            self.ledger.update_attempt_state(
                attempt_id=ctx.attempt_id,
                to_attempt_state="FAILED_PRE_DISPATCH",
                to_delivery_state="DELIVERY_FAILED",
                failure_class=reason_code,
                reason_code=reason_code,
                actor="a2a_gateway",
                authority_epoch=ctx.authority_epoch,
                correlation_id=ctx.correlation_id,
            )

    def on_cancel_observed(
        self,
        *,
        task_id: str,
        cancel_record: dict[str, Any],
        caller: str | None = None,
        authority_epoch: int | None = None,
    ) -> dict[str, Any] | None:
        """Mirror gateway cancel observation into ledger without manufacturing stop proof."""
        with self._lock:
            active = self._active_attempts.get(task_id)
            if active is None:
                return None
            _ledger_tid, attempt_id, epoch, corr = active
            eff_epoch = int(authority_epoch) if authority_epoch is not None else epoch
            cur = self.ledger.get_attempt(attempt_id)
            if cur is None or cur["attempt_state"] in _TERMINAL_ATTEMPT_STATES:
                return cur

            stop_confirmed = cancel_record.get("stop_confirmed") is True
            complete_tree = cancel_record.get("complete_tree") is True
            cleanup_state = _parse_cleanup_state(cancel_record.get("cleanup_state"))
            execution_started = bool(cancel_record.get("execution_started"))
            actor = f"a2a_cancel:{caller}" if caller else "a2a_cancel"

            if stop_confirmed and complete_tree and cleanup_state == CleanupState.VERIFIED:
                return self.ledger.update_attempt_state(
                    attempt_id=attempt_id,
                    to_attempt_state="CANCELED_CONFIRMED",
                    to_cleanup_state="VERIFIED",
                    stop_confirmed=True,
                    complete_tree=True,
                    reason_code="GATEWAY_CANCEL_VERIFIED",
                    actor=actor,
                    authority_epoch=eff_epoch,
                    correlation_id=corr,
                )

            if execution_started or cleanup_state == CleanupState.UNKNOWN:
                return self.ledger.update_attempt_state(
                    attempt_id=attempt_id,
                    to_attempt_state="STOP_UNKNOWN",
                    to_cleanup_state=cleanup_state.value,
                    stop_confirmed=stop_confirmed,
                    complete_tree=complete_tree,
                    failure_class="CANCEL_STOP_UNVERIFIED",
                    reason_code="GATEWAY_CANCEL_UNVERIFIED",
                    actor=actor,
                    authority_epoch=eff_epoch,
                    correlation_id=corr,
                )

            return self.ledger.update_attempt_state(
                attempt_id=attempt_id,
                to_attempt_state="CANCEL_REQUESTED",
                to_cleanup_state=cleanup_state.value,
                stop_confirmed=stop_confirmed,
                complete_tree=complete_tree,
                reason_code="GATEWAY_CANCEL_REQUESTED",
                actor=actor,
                authority_epoch=eff_epoch,
                correlation_id=corr,
            )

    def after_dispatch(
        self,
        ctx: ContractDispatchContext,
        *,
        gateway_record: dict[str, Any],
        result_data: dict[str, Any] | None,
        error: BaseException | None = None,
    ) -> ContractPostDispatchResult | None:
        """Finalize attempt state and persist a sealed EvidenceReceipt in SQLite."""
        if ctx.replayed_task or not ctx.attempt_id:
            existing = self.ledger.get_evidence_receipt(task_id=ctx.ledger_task_id)
            task_row = self.ledger.get_task(ctx.ledger_task_id)
            if existing is None or task_row is None:
                return None
            return ContractPostDispatchResult(
                receipt_id=str(existing["receipt_id"]),
                receipt_sha256=str(existing["receipt_sha256"]),
                task_id=ctx.ledger_task_id,
                attempt_id=str(existing["attempt_id"]),
                canonical_id=str(existing["canonical_id"]),
                schema_digest=str(existing["schema_digest"]),
                authority_mode=ctx.authority_mode.value,
                authority_epoch=int(existing["authority_epoch"]),
                attempt_state="REPLAYED",
                task_state=str(task_row["task_state"]),
                acceptance_state=str(task_row["acceptance_state"]),
                shadow_diff=(
                    ctx.authority_decision.shadow_diff
                    if ctx.authority_decision is not None
                    else None
                ),
            )

        try:
            return self._finalize_dispatch(ctx, gateway_record, result_data, error)
        finally:
            self._release_stage_call(ctx.ledger_task_id)

    def _readonly_mutation_report(
        self,
        *,
        ctx: ContractDispatchContext,
        eff_wt: str,
        mutated: tuple[str, ...],
        raw_trace: str | None,
        trace_agent: str,
        is_ro: bool,
        inline_cap: int | None,
    ) -> Any:
        """Fail-closed EgressFilterReport for a READ_ONLY capability with concurrent worktree changes."""
        from ..pipeline_anomaly_filter import (
            EgressFilterReport,
            GateCheckDetail,
            map_gate_exit_code_to_observation,
        )

        msg = f"Worktree changed during READ_ONLY call {ctx.canonical_id} (author unknown): {', '.join(mutated)}"
        incomplete = mutated in {("<snapshot-unavailable>",), ("<unverified-worktree>",)}
        if incomplete:
            msg = f"Cannot verify worktree for {ctx.canonical_id} ({mutated[0]})"
        checks: list[Any] = [
            GateCheckDetail(
                gate="readonly_worktree_guard",
                target=eff_wt,
                raw_exit_code=3,
                effective_exit_code=3,
                verdict="FAIL",
                policy_denied=True,
                reasons=(msg,),
                complete=not incomplete,
            )
        ]
        reasons: list[str] = [msg]
        warnings: list[str] = []
        review_required = False
        r1_triggered = False
        if raw_trace:
            trace_report = self.post_run_filter.evaluate(
                worktree_path=None,
                trace_text=raw_trace,
                agent=trace_agent,
                read_only=is_ro,
                receipt_hint=ctx.attempt_id,
                max_inline_bytes=inline_cap,
            )
            checks.extend(trace_report.checks)
            reasons.extend(trace_report.reasons)
            warnings.extend(trace_report.warnings)
            review_required = bool(trace_report.review_required)
            r1_triggered = bool(trace_report.r1_triggered)
        _, failure_class, can_accept = map_gate_exit_code_to_observation(
            exit_code=3, policy_denied=True,
        )
        verifier_digest = sha256_canonical(
            {
                "verdict": "FAIL",
                "effective_exit_code": 3,
                "changed_files": list(mutated),
                "checks": [c.to_dict() for c in checks],
            }
        )
        return EgressFilterReport(
            mode=self.post_run_filter.mode,
            verdict="FAIL",
            effective_exit_code=3,
            failure_class=failure_class,
            can_accept=can_accept,
            policy_denied=True,
            review_required=review_required,
            allow_inline_suppress=False,
            changed_files=mutated,
            checks=tuple(checks),
            reasons=tuple(reasons),
            warnings=tuple(warnings),
            r1_triggered=r1_triggered,
            egress_summary=f"FAIL: {msg}"[:2000],
            artifact_ref=None,
            verifier_digest=verifier_digest,
        )

    def _finalize_dispatch(
        self, ctx: ContractDispatchContext, gateway_record: dict[str, Any],
        result_data: dict[str, Any] | None, error: BaseException | None,
    ) -> ContractPostDispatchResult | None:
        raw_exec = result_data.get("execution") if isinstance(result_data, dict) else None
        execution: dict[str, Any] = raw_exec if isinstance(raw_exec, dict) else {}
        # Keep cleanup and stop evidence together. Prefer a record with verified
        # tree cleanup, and then one that also confirms the stop.
        evidence = max(
            (execution, gateway_record),
            key=lambda record: (
                _parse_cleanup_state(record.get("cleanup_state")) == CleanupState.VERIFIED
                and record.get("complete_tree") is True,
                _parse_cleanup_state(record.get("cleanup_state")) == CleanupState.VERIFIED
                and record.get("complete_tree") is True
                and record.get("stop_confirmed") is True,
                bool(record.get("cleanup_state")),
            ),
        )
        raw_cleanup_str = str(evidence.get("cleanup_state") or "").strip().lower()
        cleanup_state = _parse_cleanup_state(evidence.get("cleanup_state"))
        stop_confirmed = evidence.get("stop_confirmed") is True
        complete_tree = evidence.get("complete_tree") is True
        cancel_requested = bool(gateway_record.get("cancel_requested"))
        timed_out = (
            str(execution.get("outcome") or "").lower() == "timed_out"
            or str(gateway_record.get("outcome") or "").lower() == "timed_out"
            or isinstance(error, TimeoutError)
        )
        raw_exit_code = _as_optional_int(
            result_data.get("exitCode") if isinstance(result_data, dict) else None
        )
        verifier_verdict = _extract_verifier_verdict(result_data)
        require_cleanup_proof = bool(
            ctx.capability is not None and ctx.capability.evidence_profile.require_cleanup_proof
        )
        if (
            raw_cleanup_str == "session_open"
            and ctx.canonical_id
            in frozenset({
                "mesh.acp.session",
                "mesh.pipeline.run",
                "legacy.gateway.delegate_acp_session",
                "legacy.gateway.mesh_pipeline_run",
            })
            and not require_cleanup_proof
            and not cancel_requested
            and not timed_out
            and error is None
            and raw_exit_code == 0
        ):
            cleanup_state = CleanupState.NOT_APPLICABLE
        require_independent_verifier = bool(
            ctx.modular_adapters_enabled and ctx.capability is not None
            and ctx.capability.evidence_profile.require_independent_verifier
        )
        kompas_busy = bool(
            ctx.modular_adapters_enabled
            and isinstance(result_data, dict)
            and result_data.get("status") == "busy"
            and result_data.get("error_code") == "KOMPAS_WORKER_BUSY"
        )

        # Verifiers MUST run strictly
        # OUTSIDE self._lock and OUTSIDE ExecutionLedgerStore SQLite transactions.
        wt_decision = None
        try:
            path_changed = bool(ctx.worktree_path and Path(ctx.worktree_path).resolve(strict=True) != Path(ctx.worktree_path))
        except (OSError, RuntimeError, ValueError):
            path_changed = True
        if (
            self.worktree_verifier is not None and error is None
            and not cancel_requested and not timed_out and not kompas_busy and raw_exit_code == 0
            and ctx.capability is not None and ctx.capability.effect == EffectClass.WRITE_TWO_STEP
            and ctx.worktree_path
        ):
            verification_meta = {
                "correlation_id": ctx.correlation_id,
                "task_id": ctx.ledger_task_id,
                "attempt_id": ctx.attempt_id,
                "root_conversation_id": ctx.root_conversation_id,
            }
            if path_changed:
                from ..adapters.worktree_verifier import _WorktreeObservation
                wt_decision = _WorktreeObservation().decide("INCOMPLETE", "WORKTREE_MISMATCH")
            elif ctx.assigned_checks:
                wt_decision = self.worktree_verifier.verify_plan(
                    ctx.worktree_path, ctx.assigned_checks, metadata=verification_meta,
                )
            else:
                wt_decision = self.worktree_verifier.verify(ctx.worktree_path, metadata=verification_meta)
        if ctx.assigned_checks and wt_decision is None and not (error or cancel_requested or timed_out or kompas_busy) and raw_exit_code == 0:
            from ..adapters.worktree_verifier import _WorktreeObservation
            wt_decision = _WorktreeObservation().decide("INCOMPLETE", "CHECK_VERIFIER_UNAVAILABLE")
        egress_report: Any = None
        if (
            self.post_run_filter is not None
            and error is None
            and not cancel_requested
            and not timed_out
            and not kompas_busy
        ):
            task_meta = self.ledger.get_task(ctx.ledger_task_id) or {}
            raw_wt = result_data.get("worktree") if isinstance(result_data, dict) else None
            wt_obj: dict[str, Any] = raw_wt if isinstance(raw_wt, dict) else {}
            eff_wt = (
                ctx.worktree_path
                or task_meta.get("worktree_path")
                or wt_obj.get("path")
                or wt_obj.get("worktree_path")
            )
            raw_trace = (
                result_data.get("trace_text")
                if isinstance(result_data, dict) and isinstance(result_data.get("trace_text"), str)
                else (
                    execution.get("trace_text")
                    if isinstance(execution.get("trace_text"), str)
                    else None
                )
            )
            trace_agent = (
                str(result_data.get("agent") or "auto")
                if isinstance(result_data, dict)
                else "auto"
            )
            is_ro = (
                ctx.capability.effect == EffectClass.READ_ONLY
                if ctx.capability is not None
                else (ctx.is_read_only_action if ctx.is_read_only_action is not None else True)
            )
            inline_cap = (
                ctx.capability.max_inline_bytes if ctx.capability is not None else None
            )
            default_filter = self.post_run_filter is self._default_stage3_post_run_filter
            # Never treat an uncatalogued non-ACP capability (ctx.capability is None) as READ_ONLY for skipping.
            is_catalog_ro = (
                ctx.capability is not None and ctx.capability.effect == EffectClass.READ_ONLY
            )
            is_acp_ro = (
                ctx.capability is None
                and ctx.canonical_id == "mesh.acp.session"
                and ctx.is_read_only_action is True
            )
            is_acp_rw = (
                ctx.capability is None
                and ctx.canonical_id == "mesh.acp.session"
                and ctx.is_read_only_action is False
            )
            full_evaluate = True
            changed_files_scope: tuple[str, ...] | None = None
            pre_snap = ctx.pre_worktree_snapshot
            if eff_wt and (path_changed or (default_filter and (not ctx.worktree_path or (is_catalog_ro and pre_snap is None)))):
                full_evaluate = False
                egress_report = self._readonly_mutation_report(
                    ctx=ctx, eff_wt="<unverified>", mutated=("<unverified-worktree>",),
                    raw_trace=raw_trace, trace_agent=trace_agent, is_ro=is_ro, inline_cap=inline_cap,
                )
            elif default_filter and eff_wt and (is_catalog_ro or is_acp_ro) and pre_snap is not None:
                try:
                    same_wt = Path(str(eff_wt)).expanduser().resolve() == Path(pre_snap[0])
                except (OSError, RuntimeError, ValueError):
                    same_wt = False
                post_snap = None
                if same_wt:
                    if pre_snap[1] == "git-fast-v1":
                        post_snap = snapshot_trusted_git_fast(str(eff_wt))
                    elif pre_snap[1] == "manifest-v1":
                        post_snap = _snapshot_worktree_state(str(eff_wt))
                if post_snap is not None and post_snap == pre_snap:
                    # No observed worktree delta during the call (clean or pre-existing dirty).
                    full_evaluate = False
                    if raw_trace or require_independent_verifier:
                        egress_report = self.post_run_filter.evaluate(
                            worktree_path=None,
                            trace_text=raw_trace or None,
                            agent=trace_agent,
                            read_only=is_ro,
                            receipt_hint=ctx.attempt_id,
                            max_inline_bytes=inline_cap,
                        )
                else:
                    full_evaluate = False
                    egress_report = self._readonly_mutation_report(
                        ctx=ctx,
                        eff_wt=str(eff_wt),
                        mutated=_diff_worktree_snapshots(pre_snap, post_snap) if post_snap else ("<snapshot-unavailable>",),
                        raw_trace=raw_trace,
                        trace_agent=trace_agent,
                        is_ro=is_ro,
                        inline_cap=inline_cap,
                    )
            elif default_filter and eff_wt and is_acp_rw and pre_snap is not None:
                try:
                    same_wt = Path(str(eff_wt)).expanduser().resolve() == Path(pre_snap[0])
                except (OSError, RuntimeError, ValueError):
                    same_wt = False
                post_snap = None
                if same_wt:
                    if pre_snap[1] == "git-fast-v1":
                        post_snap = snapshot_trusted_git_fast(str(eff_wt))
                    elif pre_snap[1] == "manifest-v1":
                        post_snap = _snapshot_worktree_state(str(eff_wt))
                if post_snap is not None:
                    changed_files_scope = tuple(
                        p for p in _diff_worktree_snapshots(pre_snap, post_snap) if p != "<HEAD>"
                    )
            if full_evaluate and (not default_filter or eff_wt or raw_trace):
                eval_kwargs: dict[str, Any] = {
                    "worktree_path": eff_wt,
                    "trace_text": raw_trace,
                    "agent": trace_agent,
                    "read_only": is_ro,
                    "receipt_hint": ctx.attempt_id,
                    "max_inline_bytes": inline_cap,
                }
                if changed_files_scope is not None:
                    eval_kwargs["changed_files_scope"] = changed_files_scope
                egress_report = self.post_run_filter.evaluate(**eval_kwargs)

        with self._lock:
            self._active_attempts.pop(ctx.gateway_task_id, None)
            cur_attempt = self.ledger.get_attempt(ctx.attempt_id)
            already_terminal = (
                cur_attempt is not None
                and cur_attempt["attempt_state"] in _TERMINAL_ATTEMPT_STATES
            )
            if already_terminal:
                wt_decision = None

            if already_terminal and cur_attempt is not None:
                final_attempt_state = str(cur_attempt["attempt_state"])
                if final_attempt_state == "CANCELED_CONFIRMED":
                    task_state, acceptance_state, reason_code = (
                        "CANCELED",
                        "PENDING",
                        "GATEWAY_CANCEL_VERIFIED",
                    )
                elif final_attempt_state == "STOP_UNKNOWN":
                    task_state, acceptance_state, reason_code = (
                        "STOP_UNKNOWN_HOLD",
                        "EVIDENCE_INCOMPLETE",
                        "GATEWAY_CANCEL_UNVERIFIED",
                    )
                else:
                    task_state, acceptance_state, reason_code = (
                        "FAILED",
                        "EVIDENCE_INCOMPLETE",
                        "GATEWAY_TERMINAL_FAILURE",
                    )
            else:
                tree_verified = (
                    stop_confirmed
                    and complete_tree
                    and cleanup_state == CleanupState.VERIFIED
                )
                if cancel_requested:
                    if tree_verified:
                        final_attempt_state = "CANCELED_CONFIRMED"
                        task_state = "CANCELED"
                        acceptance_state = "PENDING"
                        reason_code = "GATEWAY_CANCEL_VERIFIED"
                        failure_class = None
                    elif stop_confirmed and raw_cleanup_str == "session_open":
                        final_attempt_state = "STOP_UNKNOWN"
                        task_state = "STOP_UNKNOWN_HOLD"
                        acceptance_state = "EVIDENCE_INCOMPLETE"
                        reason_code = "GATEWAY_CANCEL_COOPERATIVE_SESSION_OPEN"
                        failure_class = "CANCEL_STOP_UNVERIFIED"
                    else:
                        final_attempt_state = "STOP_UNKNOWN"
                        task_state = "STOP_UNKNOWN_HOLD"
                        acceptance_state = "EVIDENCE_INCOMPLETE"
                        reason_code = "GATEWAY_CANCEL_UNVERIFIED"
                        failure_class = "CANCEL_STOP_UNVERIFIED"
                elif timed_out:
                    if tree_verified:
                        final_attempt_state = "TIMED_OUT_CONFIRMED"
                        task_state = "FAILED"
                        acceptance_state = "EVIDENCE_INCOMPLETE"
                        reason_code = "GATEWAY_TIMEOUT_VERIFIED"
                        failure_class = "DEADLINE_EXCEEDED"
                    else:
                        final_attempt_state = "STOP_UNKNOWN"
                        task_state = "STOP_UNKNOWN_HOLD"
                        acceptance_state = "EVIDENCE_INCOMPLETE"
                        reason_code = "GATEWAY_TIMEOUT_STOP_UNVERIFIED"
                        failure_class = "TIMEOUT_STOP_UNVERIFIED"
                elif error is not None:
                    final_attempt_state = (
                        "FAILED_PRE_DISPATCH" if raw_exit_code is None else "COMPLETED_RAW"
                    )
                    task_state = "FAILED"
                    acceptance_state = "EVIDENCE_INCOMPLETE"
                    reason_code = "GATEWAY_DISPATCH_ERROR"
                    failure_class = type(error).__name__
                elif kompas_busy:
                    final_attempt_state = "COMPLETED_RAW"
                    task_state = "QUARANTINED"
                    acceptance_state = "PENDING"
                    reason_code = "KOMPAS_WORKER_BUSY"
                    failure_class = None
                elif raw_exit_code != 0:
                    final_attempt_state = "COMPLETED_RAW"
                    task_state = "FAILED"
                    acceptance_state = (
                        "REJECTED_VERIFICATION"
                        if verifier_verdict == "FAIL"
                        else "EVIDENCE_INCOMPLETE"
                    )
                    reason_code = "GATEWAY_NONZERO_EXIT"
                    failure_class = "NONZERO_EXIT"
                else:
                    final_attempt_state = "COMPLETED_RAW"
                    failure_class = None
                    cleanup_ok = cleanup_state in {
                        CleanupState.VERIFIED,
                        CleanupState.NOT_APPLICABLE,
                    } and (
                        not require_cleanup_proof
                        or (cleanup_state == CleanupState.VERIFIED and complete_tree)
                    )
                    if (
                        egress_report is not None
                        and getattr(egress_report, "mode", None) == AuthorityMode.ENFORCE
                    ):
                        eg_verdict = str(getattr(egress_report, "verdict", "PASS"))
                        if eg_verdict == "PASS" and verifier_verdict is None:
                            verifier_verdict = "PASS"
                        elif eg_verdict == "FAIL":
                            verifier_verdict = "FAIL"
                        elif eg_verdict == "INCOMPLETE" and verifier_verdict in (None, "PASS"):
                            verifier_verdict = "INCOMPLETE"

                    wt_verdict = wt_decision.verifier_verdict if wt_decision is not None else None
                    if wt_verdict == "PASS" and verifier_verdict is None:
                        verifier_verdict = "PASS"
                    verdict_ok = verifier_verdict not in {"FAIL", "STALE", "INCOMPLETE"}
                    if require_independent_verifier and wt_verdict != "PASS" and not (
                        egress_report is not None
                        and getattr(egress_report, "mode", None) == AuthorityMode.ENFORCE
                        and getattr(egress_report, "verdict", None) == "PASS"
                        and getattr(egress_report, "verifier_digest", None)
                    ):
                        verifier_verdict = "INCOMPLETE"
                        verdict_ok = False
                    if wt_verdict in ("STALE", "INCOMPLETE"):
                        task_state = "QUARANTINED"
                        acceptance_state = "EVIDENCE_INCOMPLETE"
                        failure_class = "STALE_ARTIFACT" if wt_verdict == "STALE" else "EVIDENCE_INCOMPLETE"
                        reason_code = f"WORKTREE_VERIFIER_{wt_verdict}"
                    elif wt_verdict == "FAIL" and wt_decision is not None:
                        task_state = "FAILED"
                        acceptance_state = "REJECTED_VERIFICATION"
                        failure_class = wt_decision.failure_class.value
                        reason_code = "WORKTREE_VERIFIER_FAILED"
                    elif cleanup_ok and verdict_ok:
                        task_state = "ACCEPTED"
                        acceptance_state = "ACCEPTED"
                        reason_code = "GATEWAY_COMPLETED_VERIFIED"
                    elif (
                        egress_report is not None
                        and getattr(egress_report, "mode", None) == AuthorityMode.ENFORCE
                        and getattr(egress_report, "policy_denied", False)
                    ):
                        task_state = "FAILED"
                        acceptance_state = "REJECTED_VERIFICATION"
                        reason_code = "ANOMALY_FILTER_POLICY_DENIED"
                        failure_class = "POLICY_DENIED"
                    elif (
                        egress_report is not None
                        and getattr(egress_report, "mode", None) == AuthorityMode.ENFORCE
                        and str(getattr(egress_report, "verdict", "")) == "FAIL"
                    ):
                        task_state = "FAILED"
                        acceptance_state = "REJECTED_VERIFICATION"
                        reason_code = "ANOMALY_FILTER_FAILED"
                        failure_class = "VERIFICATION_FAILED"
                    else:
                        task_state = "QUARANTINED"
                        acceptance_state = "EVIDENCE_INCOMPLETE"
                        reason_code = "GATEWAY_EVIDENCE_INCOMPLETE"

                self.ledger.update_attempt_state(
                    attempt_id=ctx.attempt_id,
                    to_attempt_state=final_attempt_state,
                    to_delivery_state="ACKED" if error is None else "DELIVERY_FAILED",
                    to_cleanup_state=cleanup_state.value,
                    stop_confirmed=stop_confirmed,
                    complete_tree=complete_tree,
                    raw_exit_code=raw_exit_code,
                    failure_class=failure_class,
                    reason_code=reason_code,
                    actor="a2a_gateway",
                    authority_epoch=ctx.authority_epoch,
                    correlation_id=ctx.correlation_id,
                )

            shadow_diff = (
                ctx.authority_decision.shadow_diff
                if ctx.authority_decision is not None
                else {"status": "SKIPPED_LEGACY_UNCATALOGED", "canonical_id": ctx.canonical_id}
            )
            if egress_report is not None and hasattr(egress_report, "to_dict"):
                shadow_diff = {
                    **(shadow_diff or {}),
                    "anomaly_filter": egress_report.to_dict(),
                    "egress_summary": getattr(egress_report, "egress_summary", ""),
                }
            raw_art_ref = getattr(egress_report, "artifact_ref", None) if egress_report is not None else None
            art_ref = (
                raw_art_ref.get("artifact")
                if isinstance(raw_art_ref, dict) and isinstance(raw_art_ref.get("artifact"), dict)
                else raw_art_ref
            )
            art_digest = (
                str(art_ref["sha256"])
                if isinstance(art_ref, dict) and isinstance(art_ref.get("sha256"), str)
                else None
            )
            mod_active = ctx.modular_adapters_enabled
            if (
                art_digest is None
                and mod_active
                and ctx.canonical_id == "code.sandbox.exec"
                and isinstance(result_data, dict)
            ):
                saved_stdout_digest = result_data.get("saved_stdout_sha256")
                if isinstance(saved_stdout_digest, str) and re.fullmatch(r"[0-9a-f]{64}", saved_stdout_digest):
                    art_digest = saved_stdout_digest
            if (
                art_digest is None and mod_active
                and isinstance(result_data, dict) and result_data.get("status") == "stored_as_artifact"
            ):
                candidate_artifact = result_data.get("artifact")
                candidate_digest = candidate_artifact.get("sha256") if isinstance(candidate_artifact, dict) else None
                if isinstance(candidate_digest, str) and re.fullmatch(r"[0-9a-f]{64}", candidate_digest):
                    art_digest = candidate_digest
            ver_digest = (
                str(getattr(egress_report, "verifier_digest", "")) or None
                if egress_report is not None
                else None
            )
            output_material = (
                result_data
                if result_data is not None
                else {"error": type(error).__name__ if error is not None else "none"}
            )
            output_digest = sha256_canonical(output_material)
            receipt = EvidenceReceipt(
                receipt_id=f"rcpt_{secrets.token_hex(12)}",
                task_id=ctx.ledger_task_id,
                attempt_id=ctx.attempt_id,
                requested_name=ctx.requested_name,
                canonical_id=ctx.canonical_id,
                schema_digest=ctx.schema_digest,
                input_digest=ctx.input_digest,
                output_digest=output_digest,
                authority_epoch=ctx.authority_epoch,
                permit_id=(
                    ctx.authority_decision.permit.permit_id
                    if ctx.authority_decision is not None
                    and ctx.authority_decision.permit is not None
                    else None
                ),
                outcome=final_attempt_state,
                cleanup_state=cleanup_state,
                stop_confirmed=stop_confirmed,
                complete_tree=complete_tree,
                raw_exit_code=raw_exit_code,
                artifact_digest=art_digest,
                verifier_digest=ver_digest,
                verifier_verdict=verifier_verdict,  # type: ignore[arg-type]
                shadow_diff=shadow_diff,
            )
            if wt_decision is not None:
                from ..adapters.worktree_verifier import seal_receipt_with_worktree_verification

                receipt = seal_receipt_with_worktree_verification(receipt, wt_decision, artifact_digest=art_digest)
                if verifier_verdict in {"FAIL", "STALE", "INCOMPLETE"} and wt_decision.verifier_verdict == "PASS":
                    receipt = EvidenceReceipt.model_validate(
                        {**receipt.model_dump(exclude={"receipt_sha256"}), "verifier_verdict": verifier_verdict}
                    )
            assert receipt.receipt_sha256 is not None

            self.ledger.record_evidence_receipt(
                receipt,
                task_state=task_state,
                acceptance_state=acceptance_state,
                reason_code=reason_code,
                actor="a2a_gateway",
            )

            apply_outcome: dict[str, Any] | None = None
            if (
                ctx.capability is not None
                and ctx.capability.effect == EffectClass.WRITE_TWO_STEP
                and ctx.canonical_id == "code.write.commit"
            ):
                apply_outcome = _build_write_apply_outcome(
                    result_data=result_data,
                    error=error,
                    acceptance_state=acceptance_state,
                    reason_code=reason_code,
                    wt_decision=wt_decision,
                )
            final_shadow_diff = (
                {**(receipt.shadow_diff or {}), "apply_outcome": apply_outcome}
                if apply_outcome is not None
                else receipt.shadow_diff
            )

            return ContractPostDispatchResult(
                receipt_id=receipt.receipt_id,
                receipt_sha256=receipt.receipt_sha256,
                task_id=ctx.ledger_task_id,
                attempt_id=ctx.attempt_id,
                canonical_id=ctx.canonical_id,
                schema_digest=ctx.schema_digest,
                authority_mode=ctx.authority_mode.value,
                authority_epoch=ctx.authority_epoch,
                attempt_state=final_attempt_state,
                task_state=task_state,
                acceptance_state=acceptance_state,
                shadow_diff=final_shadow_diff,
                apply_outcome=apply_outcome,
            )

    def _record_shadow_metrics(self, decision: AuthorityDecision) -> None:
        if decision.authority_mode != AuthorityMode.SHADOW or decision.shadow_diff is None:
            return
        with self._lock:
            self._shadow_checks_total += 1
            status = decision.shadow_diff.get("status")
            if status in {"UNREACHABLE", "CIRCUIT_OPEN"}:
                self._shadow_unreachable_total += 1
            if decision.shadow_diff.get("match") is False:
                self._shadow_mismatches_total += 1

    def health_snapshot(self) -> dict[str, Any]:
        with self._lock:
            snap = self._policy_snapshot
            bg_total = self._break_glass_cancels_total
            sc_total = self._shadow_checks_total
            sm_total = self._shadow_mismatches_total
            su_total = self._shadow_unreachable_total
        enforce_caps = snap.enforce_capabilities
        return {
            "catalog_version": snap.catalog.catalog_version,
            "catalog_digest": snap.catalog_digest,
            "capabilities_count": len(snap.catalog.records),
            "authority_mode": snap.mode.value,
            "enforce_capabilities": (
                sorted(enforce_caps) if enforce_caps is not None else None
            ),
            "allow_break_glass_cancel": self.allow_break_glass_cancel,
            "break_glass_cancels_total": bg_total,
            "default_allowed_modules": (
                list(self.default_allowed_modules)
                if self.default_allowed_modules is not None
                else None
            ),
            "ledger_db_path": str(self.ledger.db_path),
            "startup_reconciled_count": len(self.startup_reconciled),
            "shadow_checks_total": sc_total,
            "shadow_mismatches_total": sm_total,
            "shadow_unreachable_total": su_total,
        }
