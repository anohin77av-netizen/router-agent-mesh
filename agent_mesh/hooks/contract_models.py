"""Pure models, constants, exceptions, and trusted path helpers for contract hooks."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, get_args

from ..authority_bridge import AuthorityDecision, V7AuthorityClient
from ..contracts.capability_catalog import (
    BackendKind,
    BackendSpec,
    CapabilityCatalog,
    CapabilityModule,
    CapabilityRecord,
    EffectClass,
    EvidenceProfile,
    FallbackPolicy,
    FallbackSpec,
    LimitSpec,
    NameMapping,
    ParityMode,
    ParitySpec,
    PrincipalScopeSpec,
    ResourceClass,
    SessionMode,
    SessionModeSpec,
)
from ..contracts.catalog_loader import (
    BUNDLED_SCHEMA_PATH,
    DEFAULT_REPO_ROOT,
    CatalogLoadError,
    _assert_inside_repo,
)
from ..contracts.execution_contracts import AuthorityMode

CANCEL_CANONICAL_ID: str = "mesh.tasks.cancel"
BREAK_GLASS_CANCEL_REASON: str = "FORCE_LOCAL_CANCEL_V7_DOWN"
VALID_CAPABILITY_MODULES: frozenset[str] = frozenset(get_args(CapabilityModule))
_IDEM_LOCK_STRIPES: int = 64

_SAFE_TOKEN_RE = re.compile(r"[^A-Za-z0-9_.-]+")
_TERMINAL_ATTEMPT_STATES = frozenset(
    {
        "TIMED_OUT_CONFIRMED",
        "CANCELED_CONFIRMED",
        "FAILED_PRE_DISPATCH",
        "REJECTED_POLICY",
        "STOP_UNKNOWN",
    }
)

_DEFAULT_CANCEL_CAPABILITY = CapabilityRecord(
    name_mapping=NameMapping(
        canonical_id=CANCEL_CANONICAL_ID,
        v6_mcp_name="cancel_task",
        v6_a2a_skill_id="tasks/cancel",
        v7_capability_name=CANCEL_CANONICAL_ID,
    ),
    schema_version="1.0.0",
    capability_owner="a2a_mk4_gateway",
    description="Cancel an in-flight A2A task with v6/v7 authority epoch verification.",
    module="ops_desktop",
    exposure="on_demand",
    backend=BackendSpec(
        kind=BackendKind.HTTP_MCP_STATELESS,
        endpoint_ref="http://127.0.0.1:4940/a2a/v1#tasks/cancel",
        plane="gateway_control",
        stateless=True,
    ),
    principal_scope=PrincipalScopeSpec(
        allowed_roles=("operator", "orchestrator", "worker"),
        required_scopes=(),
        leaf_allowed=False,
        requires_permit=False,
        two_step_required=False,
        workspace_scoped=True,
    ),
    effect=EffectClass.CONTROL_CANCEL,
    resource_class=ResourceClass.CPU_LIGHT,
    session_modes=SessionModeSpec(
        supported=(SessionMode.STATELESS_RPC,),
        default=SessionMode.STATELESS_RPC,
    ),
    limits=LimitSpec(
        default_timeout_s=10.0,
        max_timeout_s=30.0,
        max_payload_bytes=65536,
        max_concurrency=8,
    ),
    fallback=FallbackSpec(policy=FallbackPolicy.NONE_FAIL_CLOSED),
    evidence_profile=EvidenceProfile(
        profile_id="ev_control_cancel_v1",
        require_cleanup_proof=True,
    ),
    parity_v6_v7=ParitySpec(
        mode=ParityMode.NATIVE_PARITY,
        v7_route="v7://mesh/tasks/cancel",
    ),
    input_schema={
        "type": "object",
        "additionalProperties": False,
        "required": ["task_id"],
        "properties": {
            "task_id": {"type": "string", "minLength": 1, "maxLength": 128},
        },
    },
    output_schema={
        "type": "object",
        "additionalProperties": False,
        "required": ["task_id", "canceled"],
        "properties": {
            "task_id": {"type": "string"},
            "canceled": {"type": "boolean"},
        },
    },
)

CapabilityHandler = Callable[[dict[str, Any], "ContractDispatchContext"], dict[str, Any]]


@dataclass(frozen=True, slots=True)
class _PolicyRuntimeSnapshot:
    catalog: CapabilityCatalog
    catalog_digest: str
    mode: AuthorityMode
    enforce_capabilities: frozenset[str] | None
    v7_client: V7AuthorityClient | None
    handlers: Mapping[str, CapabilityHandler]
    modular_adapters_enabled: bool = False
    snapshot_epoch: int = 1


_UNTRUSTED_CATALOG_DIRS = frozenset({".worktrees", "scratch"})


def _resolve_trusted_file(
    target_path: Path,
    *,
    repo_root: Path,
    label: str,
) -> Path:
    try:
        resolved = target_path.expanduser().resolve(strict=True)
    except OSError as exc:
        raise CatalogLoadError(f"{label} file not found: {target_path}") from exc
    if label == "schema_path" and resolved == BUNDLED_SCHEMA_PATH:
        return BUNDLED_SCHEMA_PATH
    repo_res = repo_root.expanduser().resolve()
    default_res = DEFAULT_REPO_ROOT.expanduser().resolve()
    if resolved.is_relative_to(repo_res):
        return _assert_inside_repo(target_path, repo_res, label=label)
    if resolved.is_relative_to(default_res):
        return _assert_inside_repo(target_path, default_res, label=label)
    raise CatalogLoadError(f"{label} escapes trusted roots: {resolved}")


def _resolve_trusted_catalog_file(
    target_path: Path,
    *,
    repo_root: Path,
) -> Path:
    resolved = _resolve_trusted_file(target_path, repo_root=repo_root, label="catalog_path")
    if resolved.suffix.lower() != ".json":
        raise CatalogLoadError(f"catalog_path must be a .json file: {resolved}")
    repo_res = repo_root.expanduser().resolve()
    default_res = DEFAULT_REPO_ROOT.expanduser().resolve()
    repo_cfg = (repo_res / "config").resolve()
    default_cfg = (default_res / "config").resolve()
    if not (resolved.is_relative_to(repo_cfg) or resolved.is_relative_to(default_cfg)):
        raise CatalogLoadError(f"catalog_path must reside inside config/: {resolved}")
    if resolved.is_relative_to(repo_cfg):
        cfg_rel = resolved.relative_to(repo_cfg)
        repo_rel = resolved.relative_to(repo_res)
    else:
        cfg_rel = resolved.relative_to(default_cfg)
        repo_rel = resolved.relative_to(default_res)
    if any(part.lower() in _UNTRUSTED_CATALOG_DIRS for part in (*repo_rel.parts, *cfg_rel.parts)):
        raise CatalogLoadError(f"catalog_path cannot reside in untrusted directory: {resolved}")
    return resolved


class ContractHookRejection(RuntimeError):
    """Fail-closed contract/authority/ledger rejection mapped to a JSON-RPC error."""

    def __init__(self, rpc_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.rpc_code = int(rpc_code)
        self.code = str(code)
        self.message = str(message)


@dataclass(frozen=True, slots=True)
class ContractDispatchContext:
    gateway_task_id: str
    ledger_task_id: str
    attempt_id: str | None
    attempt_seq: int
    workspace_id: str
    idempotency_key: str
    correlation_id: str
    requested_name: str
    canonical_id: str
    schema_digest: str
    input_digest: str
    catalog_matched: bool
    capability: CapabilityRecord | None
    authority_decision: AuthorityDecision | None
    authority_epoch: int
    authority_mode: AuthorityMode
    replayed_task: bool
    allowed_modules: tuple[str, ...] | None = None
    hop_depth: int = 0
    principal_role: str = "anonymous"
    principal_scopes: tuple[str, ...] = ()
    worktree_path: str | None = None
    root_conversation_id: str = ""
    caller: str = ""
    stage_agent_id: str = ""
    modular_adapters_enabled: bool = False
    assigned_checks: tuple[tuple[str, str | None], ...] = ()
    pre_worktree_snapshot: tuple[str, str, tuple[tuple[str, str], ...], str] | None = None
    base_git_head: str | None = None
    is_read_only_action: bool | None = None


DispatchPlan = ContractDispatchContext


@dataclass(frozen=True, slots=True)
class CancelAuthorizationResult:
    task_id: str
    ledger_task_id: str
    workspace_id: str
    canonical_id: str
    authority_mode: AuthorityMode
    authority_epoch: int
    decision: AuthorityDecision
    break_glass_used: bool = False
    audit_reason_code: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "ledger_task_id": self.ledger_task_id,
            "workspace_id": self.workspace_id,
            "canonical_id": self.canonical_id,
            "authority_mode": self.authority_mode.value,
            "authority_epoch": self.authority_epoch,
            "reason_code": self.decision.reason_code,
            "break_glass_used": self.break_glass_used,
            "audit_reason_code": self.audit_reason_code,
            "shadow_diff": self.decision.shadow_diff,
        }


@dataclass(frozen=True, slots=True)
class ContractPostDispatchResult:
    receipt_id: str
    receipt_sha256: str
    task_id: str
    attempt_id: str
    canonical_id: str
    schema_digest: str
    authority_mode: str
    authority_epoch: int
    attempt_state: str
    task_state: str
    acceptance_state: str
    shadow_diff: dict[str, Any] | None
    apply_outcome: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "receipt_id": self.receipt_id,
            "receipt_sha256": self.receipt_sha256,
            "task_id": self.task_id,
            "attempt_id": self.attempt_id,
            "canonical_id": self.canonical_id,
            "schema_digest": self.schema_digest,
            "authority_mode": self.authority_mode,
            "authority_epoch": self.authority_epoch,
            "attempt_state": self.attempt_state,
            "task_state": self.task_state,
            "acceptance_state": self.acceptance_state,
            "shadow_diff": self.shadow_diff,
        }
        if self.apply_outcome is not None:
            out["apply_outcome"] = self.apply_outcome
        return out


__all__ = [
    "BREAK_GLASS_CANCEL_REASON",
    "CANCEL_CANONICAL_ID",
    "CancelAuthorizationResult",
    "CapabilityHandler",
    "ContractDispatchContext",
    "ContractHookRejection",
    "ContractPostDispatchResult",
    "DispatchPlan",
    "VALID_CAPABILITY_MODULES",
]
