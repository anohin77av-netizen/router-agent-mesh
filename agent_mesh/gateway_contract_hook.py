"""WP1/WP2 contract, selective authority enforcement, modular catalog, and ACID ledger hook.

Target repo path: agent_mesh/gateway_contract_hook.py

Connects:
- CapabilityCatalog (loaded fail-closed via load_capability_catalog)
- MeshV7AuthorityBridge (shadow / selective enforce for read_only + mesh.tasks.cancel)
- ExecutionLedgerStore (external state_dir, ACID WAL, -32010 replay conflict, startup reconcile)
- Level-1/Level-2 modular catalog exposure (allowed_modules, exposure, catalog_index, capability_schema)
"""

from __future__ import annotations

import hashlib
import logging
import inspect
import math
import os
import re
import secrets
import sqlite3
import threading
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, get_args

from pydantic import ValidationError

from .authority_bridge import (
    AuthorityBridgeError,
    AuthorityDecision,
    AuthorityRequest,
    AuthorityUnavailableError,
    MeshV7AuthorityBridge,
    V7AuthorityClient,
    _AuthorityBridgeSnapshot,
)
from .contracts.capability_catalog import (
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
from .contracts.catalog_loader import (
    BUNDLED_SCHEMA_PATH,
    DEFAULT_CATALOG_PATH,
    DEFAULT_REPO_ROOT,
    DEFAULT_SCHEMA_PATH,
    CatalogLoadError,
    _assert_inside_repo,
    compute_catalog_digest,
    load_capability_catalog,
)
from .contracts.execution_contracts import (
    AuthorityMode,
    AuthorityPermit,
    CleanupState,
    EvidenceReceipt,
    ExecutionAttemptEnvelope,
    PermitStatus,
    sha256_canonical,
    utc_now_iso,
)
from .storage.ledger_init import (
    ExecutionLedgerStore,
    LedgerBoundaryError,
    LedgerIdempotencyConflictError,
    LedgerTransitionError,
)

logger = logging.getLogger(__name__)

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
    modular_adapters_enabled: bool = False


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

    def to_dict(self) -> dict[str, Any]:
        return {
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


def build_wp2_enforce_capabilities(
    catalog: CapabilityCatalog,
    *,
    include_cancel: bool = True,
) -> frozenset[str]:
    """Collect canonical IDs for WP2 selective enforce: read_only capabilities + tasks/cancel."""
    ids = {
        rec.name_mapping.canonical_id
        for rec in catalog.records
        if rec.effect == EffectClass.READ_ONLY
    }
    if include_cancel:
        ids.add(CANCEL_CANONICAL_ID)
    return frozenset(ids)


def build_wp4_production_enforce_capabilities(catalog: CapabilityCatalog) -> frozenset[str]:
    """Collect all active capability IDs for full production enforcement."""
    return frozenset(
        record.name_mapping.canonical_id
        for record in catalog.records
        if record.effect != EffectClass.DISABLED
    )


def wp4_production_enforce_requested() -> bool:
    return os.getenv("ROUTER_ENFORCE_ALL_CATALOG", "").strip().lower() in {"1", "true", "yes"}


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _safe_fs_segment(value: str) -> str:
    cleaned = _SAFE_TOKEN_RE.sub("_", value).strip("._")
    return (cleaned or "task")[:64]


def _normalize_ledger_task_id(task_id: str) -> str:
    stripped = str(task_id or "").strip()
    if len(stripped) < 4:
        return f"tsk_{stripped or secrets.token_hex(4)}"
    return stripped[:128]


def _normalize_scopes(scopes: Any) -> tuple[str, ...]:
    if not scopes:
        return ()
    if isinstance(scopes, str):
        return (scopes,)
    return tuple(sorted({str(item) for item in scopes if isinstance(item, str) and item}))


def _normalize_allowed_modules(
    raw: Any,
    *,
    policy_modules: tuple[str, ...] | None = None,
) -> tuple[str, ...] | None:
    if raw is None:
        return policy_modules
    if isinstance(raw, (str, bytes)) or not isinstance(raw, Iterable):
        raise ContractHookRejection(
            -32602,
            "INVALID_ALLOWED_MODULES",
            "allowed_modules must be a list or tuple of valid module names",
        )
    parsed: list[str] = []
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            raise ContractHookRejection(
                -32602,
                "INVALID_ALLOWED_MODULES",
                "Each entry in allowed_modules must be a non-empty string",
            )
        mod = item.strip()
        if mod not in VALID_CAPABILITY_MODULES:
            raise ContractHookRejection(
                -32602,
                "INVALID_ALLOWED_MODULES",
                f"Unknown capability module {mod!r}; valid modules: "
                f"{sorted(VALID_CAPABILITY_MODULES)}",
            )
        parsed.append(mod)
    unique_sorted = tuple(sorted(set(parsed)))
    if policy_modules is not None:
        disallowed = sorted(set(unique_sorted) - set(policy_modules))
        if disallowed:
            raise ContractHookRejection(
                -32002,
                "MODULE_ESCALATION_FORBIDDEN",
                f"Requested allowed_modules {disallowed} exceed policy allowed_modules "
                f"{list(policy_modules)}",
            )
    return unique_sorted


def _compact_summary(description: str, *, max_words: int = 10, max_chars: int = 96) -> str:
    words = description.strip().split()
    summary = " ".join(words[:max_words])
    if len(words) > max_words:
        summary = summary.rstrip(".,;:") + "..."
    if len(summary) > max_chars:
        summary = summary[: max_chars - 3].rstrip(".,;: ") + "..."
    return summary


def _build_meta_tools(*, include_invoke: bool = False) -> list[dict[str, Any]]:
    valid_effects = [e.value for e in EffectClass if e != EffectClass.DISABLED]
    tools: list[dict[str, Any]] = [
        {
            "name": "mesh_catalog_index",
            "canonical_id": "mesh.catalog_index",
            "module": "code_read",
            "exposure": "eager",
            "effect": EffectClass.READ_ONLY.value,
            "description": (
                "Compact 1-line index of allowed capabilities (filter by module, query, effect) "
                "without loading full JSON schemas."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "module": {"type": "string", "enum": sorted(VALID_CAPABILITY_MODULES)},
                    "query": {"type": "string", "maxLength": 128},
                    "effect": {"type": "string", "enum": valid_effects},
                },
            },
        },
        {
            "name": "mesh_capability_schema",
            "canonical_id": "mesh.capability_schema",
            "module": "code_read",
            "exposure": "eager",
            "effect": EffectClass.READ_ONLY.value,
            "description": (
                "Load the full input/output JSON schema and limits for a single allowed capability."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["canonical_id"],
                "properties": {
                    "canonical_id": {"type": "string", "minLength": 3, "maxLength": 128},
                },
            },
        },
    ]
    if include_invoke:
        tools.append({
            "name": "mesh_invoke",
            "canonical_id": "mesh.invoke",
            "description": "Invoke an allowed capability discovered through mesh_catalog_index.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["canonical_id", "arguments"],
                "properties": {
                    "canonical_id": {"type": "string"},
                    "arguments": {"type": "object"},
                    "metadata": {"type": "object"},
                },
            },
        })
    return tools


def operator_default_scopes_for_catalog(catalog: CapabilityCatalog) -> tuple[str, ...]:
    """Return all required_scopes needed by root operator (hop_depth=0) across allowed capabilities."""
    scopes: set[str] = set()
    for rec in catalog.records:
        if rec.effect == EffectClass.DISABLED:
            continue
        if "operator" in rec.principal_scope.allowed_roles:
            scopes.update(rec.principal_scope.required_scopes)
    return tuple(sorted(scopes))


def _parse_cleanup_state(raw: Any) -> CleanupState:
    if isinstance(raw, CleanupState):
        return raw
    if not isinstance(raw, str) or not raw.strip():
        return CleanupState.UNKNOWN
    mapping = {
        "not_applicable": CleanupState.NOT_APPLICABLE,
        "pending": CleanupState.PENDING,
        "verified": CleanupState.VERIFIED,
        "quarantined": CleanupState.QUARANTINED,
        "unknown": CleanupState.UNKNOWN,
    }
    return mapping.get(raw.strip().lower(), CleanupState.UNKNOWN)


def _as_optional_int(value: Any) -> int | None:
    return value if type(value) is int else None


def _extract_verifier_verdict(result_data: dict[str, Any] | None) -> str | None:
    if not isinstance(result_data, dict):
        return None
    ver_res = result_data.get("verification_result")
    if not isinstance(ver_res, dict):
        return None
    disposition = str(ver_res.get("disposition") or "").upper()
    if disposition in {"PASS", "FAIL", "STALE", "INCOMPLETE"}:
        return disposition
    return None


class GatewayContractHook:
    """Attachable WP1/WP2 contract hook for MK4A2AGateway (non-breaking opt-in)."""

    def __init__(
        self,
        *,
        catalog: CapabilityCatalog,
        authority_bridge: MeshV7AuthorityBridge,
        ledger: ExecutionLedgerStore,
        default_workspace_id: str = "default",
        strict_catalog: bool = False,
        reconcile_on_startup: bool = True,
        capability_handlers: Mapping[str, CapabilityHandler] | None = None,
        role_default_scopes: Mapping[str, tuple[str, ...]] | None = None,
        default_allowed_modules: Iterable[str] | None = None,
        allow_break_glass_cancel: bool = False,
        post_run_filter: Any = None,
        auto_issue_two_step_permits: bool = False,
        async_r1_runner: Any = None,
        worktree_verifier: Any = None,
        _catalog_path: Path | None = None,
        _schema_path: Path | None = None,
        _repo_root: Path | None = None,
        _require_jsonschema: bool = True,
        _enforce_read_only_and_cancel: bool = False,
        _enforce_all_catalog: bool = False,
        _explicit_enforce_capabilities: frozenset[str] | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._reload_lock = threading.RLock()
        self._idem_stripes: tuple[threading.Lock, ...] = tuple(
            threading.Lock() for _ in range(_IDEM_LOCK_STRIPES)
        )
        self.authority_bridge = authority_bridge
        self.ledger = ledger
        self._repo_root: Path = (_repo_root if _repo_root is not None else ledger.repo_root).expanduser().resolve()
        self._allowed_extra_roots_enabled = True
        self._catalog_path: Path | None = _catalog_path
        self._schema_path: Path = _schema_path if _schema_path is not None else DEFAULT_SCHEMA_PATH
        self._require_jsonschema: bool = bool(_require_jsonschema)
        self._enforce_read_only_and_cancel: bool = bool(_enforce_read_only_and_cancel)
        self._enforce_all_catalog: bool = bool(_enforce_all_catalog)
        self._explicit_enforce_capabilities: frozenset[str] | None = _explicit_enforce_capabilities
        self._adapter_registry: Any | None = None

        bridge_snap = (
            authority_bridge.policy_snapshot()
            if hasattr(authority_bridge, "policy_snapshot")
            else _AuthorityBridgeSnapshot(
                mode=authority_bridge.mode,
                enforce_capabilities=authority_bridge.enforce_capabilities,
                v7_client=authority_bridge.v7_client,
            )
        )
        self._policy_snapshot = _PolicyRuntimeSnapshot(
            catalog=catalog,
            catalog_digest=compute_catalog_digest(catalog),
            mode=bridge_snap.mode,
            enforce_capabilities=bridge_snap.enforce_capabilities,
            v7_client=bridge_snap.v7_client,
            handlers=MappingProxyType(dict(capability_handlers or {})),
        )
        if hasattr(authority_bridge, "_on_snapshot_mutated"):
            authority_bridge._on_snapshot_mutated = self._sync_from_bridge

        self.default_workspace_id = str(default_workspace_id or "default")
        self.strict_catalog = bool(strict_catalog)
        self.default_allowed_modules: tuple[str, ...] | None = _normalize_allowed_modules(
            default_allowed_modules
        )
        self.allow_break_glass_cancel = bool(allow_break_glass_cancel)
        self.post_run_filter = post_run_filter
        self.auto_issue_two_step_permits = bool(auto_issue_two_step_permits)
        self._default_stage3_post_run_filter: Any = None
        self.async_r1_runner = async_r1_runner
        self.worktree_verifier = worktree_verifier
        self._role_default_scopes: dict[str, tuple[str, ...]] = {
            str(role): tuple(scopes)
            for role, scopes in (role_default_scopes or {}).items()
        }
        self._active_attempts: dict[str, tuple[str, str, int, str]] = {}

        self._shadow_checks_total = 0
        self._shadow_mismatches_total = 0
        self._shadow_unreachable_total = 0
        self._break_glass_cancels_total = 0

        with self.ledger._write_tx() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS task_authority_modes (
                    task_id         TEXT PRIMARY KEY,
                    authority_mode  TEXT NOT NULL CHECK (authority_mode IN ('off', 'shadow', 'enforce')),
                    updated_at_utc  TEXT NOT NULL
                )
                """
            )

        self.startup_reconciled: list[dict[str, Any]] = (
            self.ledger.reconcile_inflight_on_startup(actor="gateway_startup")
            if reconcile_on_startup
            else []
        )

    @property
    def modular_adapters_enabled(self) -> bool:
        return self._policy_snapshot.modular_adapters_enabled

    @modular_adapters_enabled.setter
    def modular_adapters_enabled(self, value: bool) -> None:
        flag = bool(value)
        with self._reload_lock:
            with self._lock:
                cur = self._policy_snapshot
                if cur.modular_adapters_enabled == flag:
                    return
                self._policy_snapshot = _PolicyRuntimeSnapshot(
                    catalog=cur.catalog,
                    catalog_digest=cur.catalog_digest,
                    mode=cur.mode,
                    enforce_capabilities=cur.enforce_capabilities,
                    v7_client=cur.v7_client,
                    handlers=cur.handlers,
                    modular_adapters_enabled=flag,
                    snapshot_epoch=cur.snapshot_epoch + 1,
                )

    @property
    def catalog(self) -> CapabilityCatalog:
        return self._policy_snapshot.catalog

    @catalog.setter
    def catalog(self, value: CapabilityCatalog) -> None:
        with self._reload_lock:
            with self._lock:
                cur = self._policy_snapshot
                self._catalog_path = None
                self._policy_snapshot = _PolicyRuntimeSnapshot(
                    catalog=value,
                    catalog_digest=compute_catalog_digest(value),
                    mode=cur.mode,
                    enforce_capabilities=cur.enforce_capabilities,
                    v7_client=cur.v7_client,
                    handlers=cur.handlers,
                    modular_adapters_enabled=cur.modular_adapters_enabled,
                    snapshot_epoch=cur.snapshot_epoch + 1,
                )

    @property
    def catalog_digest(self) -> str:
        return self._policy_snapshot.catalog_digest

    @property
    def _handlers(self) -> Mapping[str, CapabilityHandler]:
        return self._policy_snapshot.handlers

    def policy_snapshot(self) -> _PolicyRuntimeSnapshot:
        return self._policy_snapshot

    @staticmethod
    def _bridge_snapshot_from(snap: _PolicyRuntimeSnapshot) -> _AuthorityBridgeSnapshot:
        return _AuthorityBridgeSnapshot(
            mode=snap.mode,
            enforce_capabilities=snap.enforce_capabilities,
            v7_client=snap.v7_client,
        )

    def _sync_from_bridge(self, _bridge_snap: Any = None) -> None:
        with self._lock:
            with self.authority_bridge._lock:
                bridge_snap = self.authority_bridge.policy_snapshot()
                cur = self._policy_snapshot
                self._policy_snapshot = _PolicyRuntimeSnapshot(
                    catalog=cur.catalog,
                    catalog_digest=cur.catalog_digest,
                    mode=bridge_snap.mode,
                    enforce_capabilities=bridge_snap.enforce_capabilities,
                    v7_client=bridge_snap.v7_client,
                    handlers=cur.handlers,
                    modular_adapters_enabled=cur.modular_adapters_enabled,
                    snapshot_epoch=cur.snapshot_epoch + 1,
                )

    def bind_adapter_registry(
        self,
        adapter_registry: Any,
        *,
        adapters: dict[str, Any],
        handlers: Mapping[str, CapabilityHandler],
    ) -> None:
        with self._reload_lock:
            with self._lock:
                cur = self._policy_snapshot
                merged = dict(cur.handlers)
                merged.update(handlers)
                adapter_registry.commit_adapters(adapters, post_run_filter=self.post_run_filter)
                self._adapter_registry = adapter_registry
                self._policy_snapshot = _PolicyRuntimeSnapshot(
                    catalog=cur.catalog,
                    catalog_digest=cur.catalog_digest,
                    mode=cur.mode,
                    enforce_capabilities=cur.enforce_capabilities,
                    v7_client=cur.v7_client,
                    handlers=MappingProxyType(merged),
                    modular_adapters_enabled=True,
                    snapshot_epoch=cur.snapshot_epoch + 1,
                )

    def reload_policy(
        self,
        *,
        authority_mode: AuthorityMode | str | None = None,
        enforce_all_catalog: bool | None = None,
        catalog_path: str | Path | None = None,
        adapter_registry: Any | None = None,
    ) -> dict[str, Any]:
        """Atomically reload catalog, authority mode, enforce capabilities, and bound adapters."""
        with self._reload_lock:
            cur = self._policy_snapshot

            if authority_mode is None:
                next_mode = cur.mode
            elif isinstance(authority_mode, AuthorityMode):
                next_mode = authority_mode
            elif isinstance(authority_mode, str) and authority_mode.strip():
                next_mode = AuthorityMode(authority_mode.strip().lower())
            else:
                raise ValueError("authority_mode must be 'off', 'shadow', or 'enforce'")

            if enforce_all_catalog is not None and not isinstance(enforce_all_catalog, bool):
                raise ValueError("enforce_all_catalog must be a boolean")

            if catalog_path is not None:
                if not isinstance(catalog_path, (str, Path)):
                    raise ValueError("catalog_path must be a string or Path")
                if isinstance(catalog_path, str) and not catalog_path.strip():
                    raise ValueError("catalog_path must be a non-empty path")
                raw_cat = Path(catalog_path).expanduser()
                target_cat_path: Path | None = (
                    raw_cat if raw_cat.is_absolute() else (self._repo_root / raw_cat)
                )
            else:
                target_cat_path = self._catalog_path

            eff_sch_path = self._schema_path
            if target_cat_path is not None:
                cat_resolved = _resolve_trusted_catalog_file(
                    target_cat_path, repo_root=self._repo_root
                )
                if catalog_path is not None and cat_resolved.is_relative_to(self._repo_root):
                    candidate_schema = self._repo_root / "schemas" / DEFAULT_SCHEMA_PATH.name
                    eff_sch_path = candidate_schema if candidate_schema.is_file() else self._schema_path
                sch_resolved = _resolve_trusted_file(
                    eff_sch_path, repo_root=self._repo_root, label="schema_path"
                )
                next_catalog = load_capability_catalog(
                    cat_resolved,
                    schema_path=sch_resolved,
                    repo_root=None,
                    require_jsonschema=self._require_jsonschema,
                )
                next_digest = compute_catalog_digest(next_catalog)
            else:
                next_catalog = cur.catalog
                next_digest = cur.catalog_digest

            if enforce_all_catalog is True:
                next_enforce_all = True
                next_selective = False
                next_explicit_caps: frozenset[str] | None = None
            elif enforce_all_catalog is False:
                next_enforce_all = False
                next_selective = True
                next_explicit_caps = None
            else:
                next_enforce_all = self._enforce_all_catalog
                next_selective = self._enforce_read_only_and_cancel
                next_explicit_caps = self._explicit_enforce_capabilities

            env_enforce_all = wp4_production_enforce_requested()
            eff_all = next_enforce_all or (enforce_all_catalog is None and env_enforce_all)

            next_enforce_caps: frozenset[str] | None = next_explicit_caps
            if next_enforce_caps is None:
                if next_mode == AuthorityMode.ENFORCE and eff_all:
                    next_enforce_caps = build_wp4_production_enforce_capabilities(next_catalog)
                elif next_selective:
                    next_enforce_caps = build_wp2_enforce_capabilities(next_catalog, include_cancel=True)

            candidate_v7_client: V7AuthorityClient | None = cur.v7_client
            if next_mode == AuthorityMode.ENFORCE and candidate_v7_client is None:
                from .storage.authority_store import SQLiteV7AuthorityClient

                candidate_v7_client = SQLiteV7AuthorityClient(ledger=self.ledger)

            eff_registry = adapter_registry if adapter_registry is not None else self._adapter_registry
            prepared_adapters: dict[str, Any] | None = None
            prepared_handlers: Mapping[str, CapabilityHandler]
            if eff_registry is not None:
                prepared_adapters, prepared_handlers_dict = eff_registry.prepare_for_catalog(
                    next_catalog
                )
                prepared_handlers = MappingProxyType(prepared_handlers_dict)
            else:
                valid_cids = {rec.name_mapping.canonical_id for rec in next_catalog.records}
                prepared_handlers = MappingProxyType(
                    {cid: handler for cid, handler in cur.handlers.items() if cid in valid_cids}
                )

            with self._lock:
                with self.authority_bridge._lock:
                    prev_snap = self._policy_snapshot
                    prev_bridge_snap = self.authority_bridge.policy_snapshot()
                    committed_v7 = (
                        prev_bridge_snap.v7_client
                        if prev_bridge_snap.v7_client is not None
                        else candidate_v7_client
                    )
                    self.authority_bridge.swap_policy_snapshot(
                        mode=next_mode,
                        enforce_capabilities=next_enforce_caps,
                        v7_client=committed_v7,
                    )
                    next_modular = prev_snap.modular_adapters_enabled
                    if eff_registry is not None and prepared_adapters is not None:
                        eff_registry.commit_adapters(
                            prepared_adapters, post_run_filter=self.post_run_filter
                        )
                        self._adapter_registry = eff_registry
                        next_modular = True
                    self._catalog_path = target_cat_path
                    self._schema_path = eff_sch_path
                    self._enforce_all_catalog = next_enforce_all
                    self._enforce_read_only_and_cancel = next_selective
                    self._explicit_enforce_capabilities = next_explicit_caps
                    new_snap = _PolicyRuntimeSnapshot(
                        catalog=next_catalog,
                        catalog_digest=next_digest,
                        mode=next_mode,
                        enforce_capabilities=next_enforce_caps,
                        v7_client=committed_v7,
                        handlers=prepared_handlers,
                        modular_adapters_enabled=next_modular,
                        snapshot_epoch=prev_snap.snapshot_epoch + 1,
                    )
                    self._policy_snapshot = new_snap

            if next_mode == AuthorityMode.ENFORCE:
                enforce_count = (
                    len(next_enforce_caps)
                    if next_enforce_caps is not None
                    else len(next_catalog.records)
                )
            else:
                enforce_count = 0

            return {
                "previous_authority_mode": prev_snap.mode.value,
                "authority_mode": new_snap.mode.value,
                "enforce_count": enforce_count,
                "catalog_digest": new_snap.catalog_digest,
                "catalog_version": new_snap.catalog.catalog_version,
                "capabilities_count": len(new_snap.catalog.records),
                "enforce_capabilities": (
                    sorted(next_enforce_caps) if next_enforce_caps is not None else None
                ),
            }

    @classmethod
    def from_runtime(
        cls,
        *,
        repo_root: str | Path,
        state_dir: str | Path,
        catalog_path: str | Path | None = None,
        schema_path: str | Path | None = None,
        ddl_path: str | Path | None = None,
        authority_mode: AuthorityMode | str = AuthorityMode.SHADOW,
        v7_client: V7AuthorityClient | None = None,
        enforce_capabilities: frozenset[str] | None = None,
        enforce_read_only_and_cancel: bool = False,
        enforce_all_catalog: bool = False,
        shadow_timeout_s: float = 0.15,
        enforce_timeout_s: float = 2.0,
        circuit_breaker_threshold: int = 5,
        circuit_breaker_cooldown_s: float = 30.0,
        strict_catalog: bool = False,
        require_jsonschema: bool = True,
        reconcile_on_startup: bool = True,
        default_workspace_id: str = "default",
        capability_handlers: Mapping[str, CapabilityHandler] | None = None,
        role_default_scopes: Mapping[str, tuple[str, ...]] | None = None,
        grant_operator_catalog_scopes: bool = False,
        default_allowed_modules: Iterable[str] | None = None,
        allow_break_glass_cancel: bool = False,
        post_run_filter: Any = None,
        auto_issue_two_step_permits: bool = False,
        async_r1_runner: Any = None,
        worktree_verifier: Any = None,
    ) -> GatewayContractHook:
        """Build a fully validated gateway hook from disk artifacts."""
        repo_path = Path(repo_root).expanduser().resolve()
        selected_catalog = catalog_path if catalog_path is not None else os.getenv("CAPABILITY_CATALOG_PATH")
        eff_cat_path = repo_path / Path(selected_catalog).expanduser() if selected_catalog else DEFAULT_CATALOG_PATH
        if schema_path is not None:
            eff_sch_path = repo_path / Path(schema_path).expanduser()
        elif selected_catalog is not None and eff_cat_path.resolve().is_relative_to(repo_path):
            candidate_schema = repo_path / "schemas" / DEFAULT_SCHEMA_PATH.name
            eff_sch_path = candidate_schema if candidate_schema.is_file() else DEFAULT_SCHEMA_PATH
        else:
            eff_sch_path = DEFAULT_SCHEMA_PATH
        sch_resolved = eff_sch_path.resolve()
        sch_trusted_for_repo = (
            sch_resolved.is_relative_to(repo_path) or sch_resolved == BUNDLED_SCHEMA_PATH
        )
        boundary_root = (
            repo_path
            if eff_cat_path.resolve().is_relative_to(repo_path) and sch_trusted_for_repo
            else DEFAULT_REPO_ROOT
        )

        catalog = load_capability_catalog(
            eff_cat_path,
            schema_path=eff_sch_path,
            repo_root=boundary_root,
            require_jsonschema=require_jsonschema,
        )
        mode_enum = (
            authority_mode
            if isinstance(authority_mode, AuthorityMode)
            else AuthorityMode(str(authority_mode).lower())
        )
        eff_enforce_caps = enforce_capabilities
        if eff_enforce_caps is None:
            if mode_enum == AuthorityMode.ENFORCE and (enforce_all_catalog or wp4_production_enforce_requested()):
                eff_enforce_caps = build_wp4_production_enforce_capabilities(catalog)
            elif enforce_read_only_and_cancel:
                eff_enforce_caps = build_wp2_enforce_capabilities(catalog, include_cancel=True)

        bridge = MeshV7AuthorityBridge(
            mode=mode_enum,
            v7_client=v7_client,
            enforce_capabilities=eff_enforce_caps,
            shadow_timeout_s=shadow_timeout_s,
            enforce_timeout_s=enforce_timeout_s,
            circuit_breaker_threshold=circuit_breaker_threshold,
            circuit_breaker_cooldown_s=circuit_breaker_cooldown_s,
        )
        ledger = ExecutionLedgerStore(
            state_dir=state_dir,
            repo_root=repo_path,
            ddl_path=ddl_path,
            auto_init=True,
        )
        eff_role_default_scopes = role_default_scopes
        if eff_role_default_scopes is None and grant_operator_catalog_scopes:
            eff_role_default_scopes = {"operator": operator_default_scopes_for_catalog(catalog)}

        return cls(
            catalog=catalog,
            authority_bridge=bridge,
            ledger=ledger,
            default_workspace_id=default_workspace_id,
            strict_catalog=strict_catalog,
            reconcile_on_startup=reconcile_on_startup,
            capability_handlers=capability_handlers,
            role_default_scopes=eff_role_default_scopes,
            default_allowed_modules=default_allowed_modules,
            allow_break_glass_cancel=allow_break_glass_cancel,
            post_run_filter=post_run_filter,
            auto_issue_two_step_permits=auto_issue_two_step_permits,
            async_r1_runner=async_r1_runner,
            worktree_verifier=worktree_verifier,
            _catalog_path=eff_cat_path,
            _schema_path=eff_sch_path,
            _repo_root=repo_path,
            _require_jsonschema=require_jsonschema,
            _enforce_read_only_and_cancel=bool(enforce_read_only_and_cancel),
            _enforce_all_catalog=bool(enforce_all_catalog),
            _explicit_enforce_capabilities=enforce_capabilities,
        )

    def _idempotency_stripe_lock(self, workspace_id: str, idempotency_key: str) -> threading.Lock:
        digest = hashlib.blake2b(
            f"{workspace_id}\x00{idempotency_key}".encode("utf-8"),
            digest_size=2,
        ).digest()
        idx = int.from_bytes(digest, "big") % _IDEM_LOCK_STRIPES
        return self._idem_stripes[idx]

    def _effective_scopes(self, role: str, scopes: Any, *, hop_depth: int = 0) -> tuple[str, ...]:
        merged = set(_normalize_scopes(scopes))
        if int(hop_depth or 0) == 0:
            merged.update(self._role_default_scopes.get(role, ()))
        return tuple(sorted(merged))

    def _resolve_cancel_capability(self, *, catalog: CapabilityCatalog | None = None) -> CapabilityRecord:
        eff_catalog = catalog if catalog is not None else self._policy_snapshot.catalog
        try:
            return eff_catalog.resolve(CANCEL_CANONICAL_ID)
        except KeyError:
            return _DEFAULT_CANCEL_CAPABILITY

    def _enforce_exposure_and_modules(
        self,
        cap: CapabilityRecord,
        *,
        principal_role: str,
        hop_depth: int,
        allowed_modules: tuple[str, ...] | None,
        internal_pipeline: bool = False,
    ) -> None:
        cid = cap.name_mapping.canonical_id
        if (
            cap.exposure == "pipeline_only"
            and not internal_pipeline
            and not (principal_role == "operator" and hop_depth == 0)
        ):
            raise ContractHookRejection(
                -32002,
                "EXPOSURE_PIPELINE_ONLY",
                f"Capability {cid!r} has exposure='pipeline_only' and requires "
                f"internal_pipeline or role='operator' at hop_depth=0 "
                f"(got role={principal_role!r}, hop_depth={hop_depth})",
            )
        if cap.exposure == "operator_only" and not self._can_access_operator_tool(
            cap, principal_role, hop_depth
        ):
            raise ContractHookRejection(
                -32002,
                "EXPOSURE_OPERATOR_ONLY",
                f"Capability {cid!r} has exposure='operator_only' and requires "
                f"role='operator' at hop_depth=0 (got role={principal_role!r}, hop_depth={hop_depth})",
            )
        if (
            not internal_pipeline
            and allowed_modules is not None
            and cap.module not in allowed_modules
        ):
            raise ContractHookRejection(
                -32002,
                "MODULE_FORBIDDEN",
                f"Capability {cid!r} belongs to module {cap.module!r}, outside "
                f"allowed_modules={list(allowed_modules)}",
            )

    def _can_access_operator_tool(
        self,
        cap: CapabilityRecord,
        role: str,
        hop_depth: int,
        *,
        modular_adapters_enabled: bool | None = None,
    ) -> bool:
        mod_enabled = (
            self.modular_adapters_enabled
            if modular_adapters_enabled is None
            else modular_adapters_enabled
        )
        return hop_depth == 0 and (
            role == "operator"
            or (mod_enabled and role == "orchestrator"
                and role in cap.principal_scope.allowed_roles)
        )

    def _record_break_glass_audit(
        self,
        *,
        task_id: str,
        from_state: str | None,
        to_state: str,
        actor: str,
        authority_epoch: int,
        correlation_id: str,
    ) -> None:
        now = utc_now_iso()
        with self.ledger._write_tx() as conn:
            conn.execute(
                """
                INSERT INTO state_transitions (
                    entity_type, entity_id, from_state, to_state,
                    reason_code, actor, authority_epoch, correlation_id, created_at_utc
                ) VALUES ('task', ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    task_id,
                    from_state,
                    to_state,
                    BREAK_GLASS_CANCEL_REASON,
                    actor,
                    int(authority_epoch),
                    correlation_id,
                    now,
                ),
            )
        with self._lock:
            self._break_glass_cancels_total += 1

    def _mirror_permit_to_ledger(
        self,
        *,
        task_id: str,
        workspace_id: str,
        canonical_id: str,
        schema_digest: str,
        input_digest: str,
        authority_epoch: int,
        authority_mode: AuthorityMode,
        permit_id: str,
        redeemed_permit: AuthorityPermit | None,
    ) -> None:
        """Mirror permit into ledger authority_permits after tasks(task_id) exists (FK safety)."""
        now_iso = utc_now_iso()
        if redeemed_permit is not None:
            mode_val = (
                redeemed_permit.authority_mode.value
                if redeemed_permit.authority_mode in {AuthorityMode.SHADOW, AuthorityMode.ENFORCE}
                else AuthorityMode.ENFORCE.value
            )
            status_val = redeemed_permit.status.value
            issuer = redeemed_permit.issuer
            redeemed_att = redeemed_permit.redeemed_attempt_id
            issued_at = redeemed_permit.issued_at_utc
            expires_at = redeemed_permit.expires_at_utc
            redeemed_at = redeemed_permit.redeemed_at_utc
            p_epoch = int(redeemed_permit.authority_epoch)
        else:
            mode_val = "enforce" if authority_mode == AuthorityMode.ENFORCE else "shadow"
            status_val = "ISSUED"
            issuer = "gateway_shadow_unredeemed"
            redeemed_att = None
            issued_at = now_iso
            expires_at = now_iso
            redeemed_at = None
            p_epoch = int(authority_epoch)

        with self.ledger._write_tx() as conn:
            conn.execute(
                """
                INSERT INTO authority_permits (
                    permit_id, task_id, canonical_id, schema_digest, input_digest,
                    workspace_id, authority_epoch, authority_mode, issuer, status,
                    redeemed_attempt_id, issued_at_utc, expires_at_utc, redeemed_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(permit_id) DO UPDATE SET
                    status = excluded.status,
                    authority_mode = CASE
                        WHEN authority_permits.authority_mode = 'shadow' AND excluded.authority_mode = 'enforce'
                        THEN authority_permits.authority_mode
                        ELSE excluded.authority_mode
                    END,
                    redeemed_attempt_id = excluded.redeemed_attempt_id,
                    redeemed_at_utc = excluded.redeemed_at_utc
                """,
                (
                    permit_id,
                    task_id,
                    canonical_id,
                    schema_digest,
                    input_digest,
                    workspace_id,
                    p_epoch,
                    mode_val,
                    issuer,
                    status_val,
                    redeemed_att,
                    issued_at,
                    expires_at,
                    redeemed_at,
                ),
            )

    # ------------------------------------------------------------------
    # Level-1 / Level-2 modular catalog exposure & discovery
    # ------------------------------------------------------------------
    def get_exposed_tools_for_context(
        self,
        allowed_modules: Iterable[str] | None,
        principal_role: str,
        *,
        principal_scopes: Iterable[str] | None = None,
        hop_depth: int = 0,
        include_meta_tools: bool = True,
    ) -> list[dict[str, Any]]:
        """Build filtered tools/list for a session context (eager + operator_only + 2 meta-tools)."""
        snap = self._policy_snapshot
        eff_role = str(principal_role or "anonymous")
        eff_hop = int(hop_depth or 0)
        eff_modules = _normalize_allowed_modules(
            allowed_modules,
            policy_modules=self.default_allowed_modules,
        )
        eff_scopes: set[str] | None = (
            set(self._effective_scopes(eff_role, principal_scopes, hop_depth=eff_hop))
            if principal_scopes is not None
            else None
        )

        tools: list[dict[str, Any]] = []
        for rec in snap.catalog.records:
            if rec.effect == EffectClass.DISABLED:
                continue
            if rec.exposure in {"pipeline_only", "on_demand"}:
                continue
            if rec.exposure == "operator_only" and not self._can_access_operator_tool(
                rec, eff_role, eff_hop, modular_adapters_enabled=snap.modular_adapters_enabled
            ):
                continue
            if eff_modules is not None and rec.module not in eff_modules:
                continue
            if eff_role not in rec.principal_scope.allowed_roles:
                continue
            if eff_hop > 0 and not rec.principal_scope.leaf_allowed:
                continue
            if eff_scopes is not None and not set(rec.principal_scope.required_scopes).issubset(
                eff_scopes
            ):
                continue
            tools.append(
                {
                    "name": rec.name_mapping.v6_mcp_name or rec.name_mapping.canonical_id,
                    "canonical_id": rec.name_mapping.canonical_id,
                    "module": rec.module,
                    "exposure": rec.exposure,
                    "effect": rec.effect.value,
                    "description": rec.description,
                    "max_inline_bytes": rec.max_inline_bytes,
                    "schema_digest": rec.schema_digest,
                    "inputSchema": rec.input_schema,
                }
            )

        if include_meta_tools:
            tools.extend(_build_meta_tools(include_invoke=snap.modular_adapters_enabled))
        return tools

    def catalog_index(
        self,
        *,
        allowed_modules: Iterable[str] | None = None,
        principal_role: str = "anonymous",
        principal_scopes: Iterable[str] | None = None,
        hop_depth: int = 0,
        module: str | None = None,
        query: str | None = None,
        effect: str | None = None,
    ) -> dict[str, Any]:
        """Level-2 meta-method: 1-line index of allowed capabilities without full schemas."""
        snap = self._policy_snapshot
        eff_role = str(principal_role or "anonymous")
        eff_hop = int(hop_depth or 0)
        eff_modules = _normalize_allowed_modules(
            allowed_modules,
            policy_modules=self.default_allowed_modules,
        )
        eff_scopes: set[str] | None = (
            set(self._effective_scopes(eff_role, principal_scopes, hop_depth=eff_hop))
            if principal_scopes is not None
            else None
        )

        filter_module: str | None = None
        if module is not None:
            if not isinstance(module, str) or module.strip() not in VALID_CAPABILITY_MODULES:
                raise ContractHookRejection(
                    -32602,
                    "INVALID_MODULE",
                    f"Unknown module filter {module!r}; valid modules: "
                    f"{sorted(VALID_CAPABILITY_MODULES)}",
                )
            filter_module = module.strip()

        filter_effect: EffectClass | None = None
        if effect is not None:
            if not isinstance(effect, str):
                raise ContractHookRejection(-32602, "INVALID_EFFECT", "effect must be a string")
            try:
                filter_effect = EffectClass(effect.strip().lower())
            except ValueError as exc:
                raise ContractHookRejection(
                    -32602,
                    "INVALID_EFFECT",
                    f"Unknown effect filter {effect!r}",
                ) from exc

        query_norm: str | None = None
        if query is not None:
            if not isinstance(query, str):
                raise ContractHookRejection(-32602, "INVALID_QUERY", "query must be a string")
            q_clean = query.strip().lower()
            query_norm = q_clean if q_clean else None

        items: list[dict[str, Any]] = []
        for rec in snap.catalog.records:
            if rec.effect == EffectClass.DISABLED:
                continue
            if rec.exposure == "pipeline_only" and not (eff_role == "operator" and eff_hop == 0):
                continue
            if rec.exposure == "operator_only" and not self._can_access_operator_tool(
                rec, eff_role, eff_hop, modular_adapters_enabled=snap.modular_adapters_enabled
            ):
                continue
            if eff_modules is not None and rec.module not in eff_modules:
                continue
            if filter_module is not None and rec.module != filter_module:
                continue
            if filter_effect is not None and rec.effect != filter_effect:
                continue
            if eff_role not in rec.principal_scope.allowed_roles:
                continue
            if eff_hop > 0 and not rec.principal_scope.leaf_allowed:
                continue
            if eff_scopes is not None and not set(rec.principal_scope.required_scopes).issubset(
                eff_scopes
            ):
                continue
            if query_norm is not None:
                haystack = " ".join(
                    part
                    for part in (
                        rec.name_mapping.canonical_id,
                        rec.name_mapping.v6_mcp_name or "",
                        rec.name_mapping.v6_a2a_skill_id or "",
                        *rec.name_mapping.aliases,
                        rec.description,
                    )
                    if part
                ).lower()
                if query_norm not in haystack:
                    continue

            items.append(
                {
                    "canonical_id": rec.name_mapping.canonical_id,
                    "name": rec.name_mapping.v6_mcp_name or rec.name_mapping.canonical_id,
                    "module": rec.module,
                    "exposure": rec.exposure,
                    "effect": rec.effect.value,
                    "summary": _compact_summary(rec.description),
                }
            )

        return {
            "catalog_version": snap.catalog.catalog_version,
            "catalog_digest": snap.catalog_digest,
            "count": len(items),
            "items": items,
        }

    def capability_schema(
        self,
        canonical_id: str,
        *,
        allowed_modules: Iterable[str] | None = None,
        principal_role: str = "anonymous",
        principal_scopes: Iterable[str] | None = None,
        hop_depth: int = 0,
    ) -> dict[str, Any]:
        """Level-2 meta-method: load full schema for exactly one authorized capability."""
        snap = self._policy_snapshot
        if not isinstance(canonical_id, str) or not canonical_id.strip():
            raise ContractHookRejection(
                -32602,
                "INVALID_CAPABILITY_NAME",
                "canonical_id must be a non-empty string",
            )
        eff_role = str(principal_role or "anonymous")
        eff_hop = int(hop_depth or 0)
        eff_modules = _normalize_allowed_modules(
            allowed_modules,
            policy_modules=self.default_allowed_modules,
        )
        try:
            rec = snap.catalog.resolve(canonical_id.strip())
        except KeyError as exc:
            raise ContractHookRejection(-32602, "CAPABILITY_NOT_FOUND", str(exc)) from exc

        if rec.effect == EffectClass.DISABLED:
            raise ContractHookRejection(
                -32002,
                "CAPABILITY_DISABLED_POLICY",
                f"Capability {rec.name_mapping.canonical_id!r} is disabled by policy",
            )
        self._enforce_exposure_and_modules(
            rec,
            principal_role=eff_role,
            hop_depth=eff_hop,
            allowed_modules=eff_modules,
            internal_pipeline=False,
        )
        if eff_role not in rec.principal_scope.allowed_roles:
            raise ContractHookRejection(
                -32002,
                "ROLE_FORBIDDEN",
                f"Role {eff_role!r} is not permitted to inspect {rec.name_mapping.canonical_id!r}",
            )
        if eff_hop > 0 and not rec.principal_scope.leaf_allowed:
            raise ContractHookRejection(
                -32002,
                "MK4_LEAF_FORBIDDEN",
                f"Leaf context (hop_depth={eff_hop}) cannot access {rec.name_mapping.canonical_id!r}",
            )
        if principal_scopes is not None:
            eff_scopes = set(self._effective_scopes(eff_role, principal_scopes, hop_depth=eff_hop))
            missing = sorted(set(rec.principal_scope.required_scopes) - eff_scopes)
            if missing:
                raise ContractHookRejection(
                    -32002,
                    "MISSING_SCOPES",
                    f"MISSING_SCOPES:{','.join(missing)}",
                )

        return {
            "canonical_id": rec.name_mapping.canonical_id,
            "name": rec.name_mapping.v6_mcp_name or rec.name_mapping.canonical_id,
            "aliases": list(rec.name_mapping.aliases),
            "schema_version": rec.schema_version,
            "schema_digest": rec.schema_digest,
            "module": rec.module,
            "exposure": rec.exposure,
            "effect": rec.effect.value,
            "resource_class": rec.resource_class.value,
            "max_inline_bytes": rec.max_inline_bytes,
            "requires_permit": rec.principal_scope.requires_permit,
            "two_step_required": rec.principal_scope.two_step_required,
            "limits": {
                "default_timeout_s": rec.limits.default_timeout_s,
                "max_timeout_s": rec.limits.max_timeout_s,
                "max_payload_bytes": rec.limits.max_payload_bytes,
                "max_concurrency": rec.limits.max_concurrency,
            },
            "description": rec.description,
            "input_schema": rec.input_schema,
            "output_schema": rec.output_schema,
        }

    # ------------------------------------------------------------------
    # Handlers & dispatch lifecycle
    # ------------------------------------------------------------------
    def register_handler(self, canonical_id: str, handler: CapabilityHandler) -> None:
        with self._reload_lock:
            with self._lock:
                cur = self._policy_snapshot
                cur.catalog.resolve(canonical_id)
                updated = dict(cur.handlers)
                updated[canonical_id] = handler
                self._policy_snapshot = _PolicyRuntimeSnapshot(
                    catalog=cur.catalog,
                    catalog_digest=cur.catalog_digest,
                    mode=cur.mode,
                    enforce_capabilities=cur.enforce_capabilities,
                    v7_client=cur.v7_client,
                    handlers=MappingProxyType(updated),
                    modular_adapters_enabled=cur.modular_adapters_enabled,
                    snapshot_epoch=cur.snapshot_epoch + 1,
                )

    def has_handler(self, canonical_id: str) -> bool:
        return canonical_id in self._policy_snapshot.handlers

    def dispatch_capability(
        self,
        ctx: ContractDispatchContext,
        payload: dict[str, Any],
        *,
        _snapshot: _PolicyRuntimeSnapshot | None = None,
    ) -> dict[str, Any]:
        snap = _snapshot if _snapshot is not None else self._policy_snapshot
        handler = snap.handlers.get(ctx.canonical_id)
        if handler is None:
            raise ContractHookRejection(
                -32601,
                "CAPABILITY_HANDLER_NOT_REGISTERED",
                f"No gateway handler registered for capability {ctx.canonical_id!r}",
            )
        result = dict(handler(payload, ctx))
        if (
            not result.get("execution")
            and ctx.capability is not None
            and not ctx.capability.evidence_profile.require_cleanup_proof
            and result.get("status") != "busy"
            and result.get("exitCode", 0) == 0
        ):
            result.setdefault("exitCode", 0)
            result["execution"] = {
                "complete_tree": True,
                "cleanup_state": "not_applicable",
                "stop_confirmed": True,
                "outcome": "completed",
            }
        return result

    @staticmethod
    def validate_modular_arguments(cap: CapabilityRecord, arguments: dict[str, Any]) -> None:
        from jsonschema import Draft202012Validator  # type: ignore[import-untyped]

        schema = cap.input_schema
        validator = Draft202012Validator(schema)
        first = min(
            validator.iter_errors(arguments),
            key=lambda err: (
                [str(part) for part in err.absolute_path],
                0 if err.validator == "required" else 1,
                err.validator,
            ),
            default=None,
        )
        if "_approval" in arguments or first is not None:
            required = ", ".join(sorted(schema.get("required", [])))
            properties = ", ".join(sorted(schema.get("properties", {})))
            detail = ""
            if first is not None:
                err_path = ".".join(str(part) for part in first.absolute_path)
                raw_detail = f"{err_path}: {first.message}" if err_path else str(first.message)
                if len(raw_detail) > 200:
                    raw_detail = raw_detail[:197] + "..."
                detail = f" Detail: {raw_detail}."
            raise ContractHookRejection(
                -32602, "INPUT_SCHEMA_INVALID",
                f"Invalid arguments for {cap.name_mapping.canonical_id}. "
                f"Required [{required}]. Allowed properties [{properties}].{detail}",
            )

    def _handle_idempotent_replay(
        self,
        *,
        existing_task: Mapping[str, Any],
        gateway_task_id: str,
        workspace_id: str,
        idempotency_key: str,
        correlation_id: str,
        requested_name: str,
        canonical_id: str,
        schema_digest: str,
        request_sha256: str,
        cap: CapabilityRecord | None,
        eff_role: str,
        eff_scopes: tuple[str, ...],
        eff_hop_depth: int,
        expected_epoch: int,
        permit_id: str | None,
        allowed_modules: tuple[str, ...] | None,
        _snapshot: _PolicyRuntimeSnapshot | None = None,
    ) -> ContractDispatchContext:
        snap = _snapshot if _snapshot is not None else self._policy_snapshot
        bound_task_id = str(existing_task["task_id"])
        if isinstance(self.authority_bridge, MeshV7AuthorityBridge):
            bridge_snap = self._bridge_snapshot_from(snap)
            eff_mode = (
                self.authority_bridge._effective_mode(canonical_id, policy_snapshot=bridge_snap)
                if cap is not None
                else snap.mode
            )
        else:
            eff_mode = (
                self.authority_bridge._effective_mode(canonical_id)
                if cap is not None
                else snap.mode
            )

        if (
            existing_task["input_digest"] != request_sha256
            or existing_task["canonical_id"] != canonical_id
            or existing_task["schema_digest"] != schema_digest
        ):
            if snap.modular_adapters_enabled and cap is not None and cap.principal_scope.requires_permit:
                raise ContractHookRejection(-32002, "PERMIT_BINDING_MISMATCH", "Invocation differs from the original permit binding")
            raise ContractHookRejection(
                -32010,
                "REPLAY_CONFLICT",
                f"Idempotency key {idempotency_key!r} in workspace {workspace_id!r} "
                f"already bound to task {bound_task_id!r} with a different payload/schema.",
            )

        existing_attempt_raw = existing_task.get("active_attempt_id")
        existing_attempt_id = str(existing_attempt_raw) if existing_attempt_raw else None
        attempts = self.ledger.list_attempts_for_task(bound_task_id)

        if existing_task["task_state"] == "STOP_UNKNOWN_HOLD":
            raise ContractHookRejection(
                -32002,
                "STOP_UNKNOWN_HOLD",
                f"Task {bound_task_id!r} is in STOP_UNKNOWN_HOLD and cannot be replayed",
            )
        for att in attempts:
            if att["attempt_state"] == "DELIVERY_UNKNOWN":
                raise ContractHookRejection(
                    -32002,
                    "DELIVERY_UNKNOWN_HOLD",
                    f"Task {bound_task_id!r} has unresolved DELIVERY_UNKNOWN attempt "
                    f"{att['attempt_id']!r}; reconcile before retry",
                )

        if not attempts:
            raise ContractHookRejection(
                -32002,
                "REPLAY_NO_ATTEMPT",
                f"Task {bound_task_id!r} has no execution attempt; reconcile before retry",
            )
        replay_epoch = int(attempts[-1]["authority_epoch"])

        if eff_mode == AuthorityMode.ENFORCE:
            if expected_epoch != replay_epoch:
                raise ContractHookRejection(
                    -32002, "STALE_EPOCH", "Caller epoch differs from the original attempt epoch",
                )
            if str(existing_task["task_state"]) in {"FAILED", "CANCELLED", "CANCELED", "REJECTED"}:
                raise ContractHookRejection(
                    -32002,
                    "TERMINAL_TASK_REPLAY_FORBIDDEN",
                    f"Task {bound_task_id!r} is in terminal state {existing_task['task_state']!r} and cannot replay under ENFORCE",
                )
            with self.ledger._read_conn() as conn:
                mode_row = conn.execute(
                    "SELECT authority_mode FROM task_authority_modes WHERE task_id = ?",
                    (bound_task_id,),
                ).fetchone()
                orig_mode = str(mode_row["authority_mode"]) if mode_row is not None else None
                permit_rows = conn.execute(
                    "SELECT permit_id, authority_mode, status, issuer FROM authority_permits WHERE task_id = ?",
                    (bound_task_id,),
                ).fetchall()
            if orig_mode != AuthorityMode.ENFORCE.value:
                # Fallback if row predates task_authority_modes table: allow only if an enforce REDEEMED permit exists cleanly
                if orig_mode is None and any(
                    str(r["authority_mode"]) == "enforce"
                    and str(r["status"]) == "REDEEMED"
                    and str(r["issuer"]) != "gateway_shadow_unredeemed"
                    for r in permit_rows
                ):
                    orig_mode = AuthorityMode.ENFORCE.value
                else:
                    raise ContractHookRejection(
                        -32002,
                        "SHADOW_REPLAY_FORBIDDEN_IN_ENFORCE",
                        f"Task {bound_task_id!r} was not authorized under ENFORCE mode and cannot replay under ENFORCE",
                    )

        if cap is not None:
            replay_auth_req = AuthorityRequest(
                task_id=bound_task_id,
                attempt_id=existing_attempt_id or "idempotent_replay_check",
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
            v6_ok, v6_reason = self.authority_bridge._evaluate_v6_local(replay_auth_req)
            if not v6_ok:
                raise ContractHookRejection(-32002, "POLICY_DENIED", v6_reason)

            if eff_mode == AuthorityMode.ENFORCE:
                client = snap.v7_client
                if client is None:
                    raise ContractHookRejection(-32003, "AUTHORITY_UNAVAILABLE", "v7_client unavailable for ENFORCE replay")
                try:
                    allowed, v7_epoch, v7_reason = client.evaluate_policy(
                        workspace_id=workspace_id,
                        principal_role=eff_role,
                        principal_scopes=eff_scopes,
                        canonical_id=canonical_id,
                        schema_digest=schema_digest,
                        input_digest=request_sha256,
                        expected_epoch=expected_epoch,
                        timeout_s=self.authority_bridge.enforce_timeout_s,
                    )
                except AuthorityBridgeError as exc:
                    raise ContractHookRejection(-32002, exc.code, str(exc)) from exc
                except Exception as exc:
                    raise ContractHookRejection(-32003, "AUTHORITY_UNAVAILABLE", f"v7 evaluate_policy failed: {exc}") from exc
                if not allowed:
                    code = "STALE_EPOCH" if v7_reason == "STALE_EPOCH" else "POLICY_DENIED"
                    raise ContractHookRejection(-32002, code, f"ENFORCE replay denied: {v7_reason} (current={v7_epoch})")

            if cap.principal_scope.requires_permit:
                recorded_permits = {
                    str(att["permit_id"])
                    for att in attempts
                    if att.get("permit_id") is not None
                }
                if eff_mode == AuthorityMode.ENFORCE:
                    if not recorded_permits or permit_id not in recorded_permits:
                        raise ContractHookRejection(
                            -32002,
                            "PERMIT_REPLAY_MISMATCH",
                            f"ENFORCE replay for task {bound_task_id!r} requires a recorded redeemed enforce permit_id",
                        )
                    assert permit_id is not None
                    with self.ledger._read_conn() as conn:
                        prow = conn.execute(
                            "SELECT authority_mode, status, issuer FROM authority_permits WHERE permit_id = ?",
                            (permit_id,),
                        ).fetchone()
                    if (
                        prow is None
                        or str(prow["authority_mode"]) != "enforce"
                        or str(prow["status"]) != "REDEEMED"
                        or str(prow["issuer"]) == "gateway_shadow_unredeemed"
                    ):
                        raise ContractHookRejection(
                            -32002,
                            "PERMIT_REPLAY_INVALID",
                            f"Permit {permit_id!r} is not a redeemed ENFORCE permit",
                        )
                    get_permit = getattr(snap.v7_client, "get_permit", None)
                    if get_permit is not None:
                        v7_permit = get_permit(permit_id)
                        if (
                            v7_permit is None
                            or v7_permit.authority_mode != AuthorityMode.ENFORCE
                            or v7_permit.status != PermitStatus.REDEEMED
                        ):
                            raise ContractHookRejection(
                                -32002,
                                "PERMIT_REPLAY_INVALID",
                                f"Authority store permit {permit_id!r} is not redeemed under ENFORCE",
                            )
                elif recorded_permits and permit_id not in recorded_permits:
                    raise ContractHookRejection(
                        -32002,
                        "PERMIT_REPLAY_MISMATCH",
                        f"Idempotent replay for task {bound_task_id!r} must supply the "
                        "original permit_id bound to the existing attempt",
                    )

        replay_decision = AuthorityDecision(
            allowed=True,
            authority_epoch=replay_epoch,
            authority_mode=eff_mode,
            permit=None,
            reason_code="ALLOW_IDEMPOTENT_REPLAY",
            shadow_diff={
                "status": "SKIPPED_IDEMPOTENT_REPLAY",
                "canonical_id": canonical_id,
            },
        )
        return ContractDispatchContext(
            gateway_task_id=gateway_task_id,
            ledger_task_id=bound_task_id,
            attempt_id=existing_attempt_id,
            attempt_seq=0,
            workspace_id=workspace_id,
            idempotency_key=idempotency_key,
            correlation_id=correlation_id,
            requested_name=requested_name,
            canonical_id=canonical_id,
            schema_digest=schema_digest,
            input_digest=request_sha256,
            catalog_matched=cap is not None,
            capability=cap,
            authority_decision=replay_decision,
            authority_epoch=replay_epoch,
            authority_mode=eff_mode,
            replayed_task=True,
            modular_adapters_enabled=snap.modular_adapters_enabled,
            allowed_modules=allowed_modules,
        )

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
        _snapshot: _PolicyRuntimeSnapshot | None = None,
    ) -> ContractDispatchContext:
        """Resolve capability, enforce exposure/modules, pre-check idempotency, authorize, and reserve attempt."""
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

        raw_epoch = metadata.get("authority_epoch", 1)
        if isinstance(raw_epoch, bool) or not isinstance(raw_epoch, int) or raw_epoch < 1:
            raise ContractHookRejection(
                -32602,
                "INVALID_AUTHORITY_EPOCH",
                "metadata.authority_epoch must be an integer >= 1",
            )
        expected_epoch = raw_epoch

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
            if snap.modular_adapters_enabled and not modular_call:
                raise ContractHookRejection(-32602, "USE_MESH_INVOKE", "Invoke WP3 capabilities through the modular tool surface")
            if canonical_payload_bytes > cap.limits.max_payload_bytes:
                raise ContractHookRejection(
                    -32602,
                    "PAYLOAD_LIMIT_EXCEEDED",
                    f"Payload size {canonical_payload_bytes} exceeds "
                    f"max_payload_bytes={cap.limits.max_payload_bytes} "
                    f"for {cap.name_mapping.canonical_id}",
                )
            if modular_call:
                route = cap.backend.endpoint_ref.rpartition("#")[2]
                if (not cap.principal_scope.leaf_allowed and eff_hop_depth > 0) or (
                    route == "cli_agent_bridge" and eff_role not in cap.principal_scope.allowed_roles
                ):
                    raise ContractHookRejection(-32002, "MK4_LEAF_FORBIDDEN", "Capability unavailable to leaf callers")
                if route == "web_fetch" and "network:egress" not in eff_scopes:
                    raise ContractHookRejection(-32002, "INSUFFICIENT_SCOPE", "web_fetch requires network:egress")
                arguments = payload.get("arguments")
                if not isinstance(arguments, dict):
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
            canonical_id = f"legacy.gateway.{_safe_fs_segment(skill).lower()}"
            schema_digest = _sha256_text(f"legacy:{skill}:1.0.0")
            effect = EffectClass.READ_ONLY
            session_mode = SessionMode.STATELESS_RPC
            backend_plane = "legacy_gateway"
            initial_cleanup = "PENDING"

        source_surface = str(metadata.get("source_surface") or "a2a_gateway")[:64]
        if len(source_surface) < 2:
            source_surface = "a2a_gateway"
        worktree_path_raw = metadata.get("worktree_path") or payload.get("worktree_path")
        if (
            modular_call
            and worktree_path_raw is None
            and cap is not None
            and cap.effect != EffectClass.WRITE_TWO_STEP
            and eff_hop_depth == 0
            and eff_role == "operator"
        ):
            arg_ws = (
                payload.get("arguments", {}).get("workspace")
                if isinstance(payload.get("arguments"), dict)
                else None
            )
            if isinstance(arg_ws, str) and arg_ws.strip():
                worktree_path_raw = arg_ws.strip()
        worktree_path = (
            str(worktree_path_raw)
            if isinstance(worktree_path_raw, str) and worktree_path_raw
            else None
        )
        if modular_call and cap is not None and worktree_path is None and (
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
        if modular_call and worktree_path is not None:
            primary_root = self.ledger.repo_root.resolve()
            extra_roots: list[Path] = []
            for raw_root in os.getenv("ADDITIONAL_PROJECT_ROOTS", "").split(os.pathsep):
                clean_root = raw_root.strip()
                if not clean_root:
                    continue
                try:
                    extra_root = Path(clean_root).resolve()
                except OSError:
                    continue
                if extra_root.is_dir() and extra_root != primary_root and extra_root not in extra_roots:
                    extra_roots.append(extra_root)
            is_write_two_step = bool(cap is not None and cap.effect == EffectClass.WRITE_TWO_STEP)
            try:
                requested_worktree = Path(worktree_path).resolve(strict=True)
                inside = False
                if requested_worktree.is_dir():
                    if requested_worktree.is_relative_to(primary_root):
                        inside = True
                    else:
                        for extra_root in extra_roots:
                            if not requested_worktree.is_relative_to(extra_root):
                                continue
                            if not is_write_two_step:
                                inside = True
                                break
                            rel_parts = requested_worktree.relative_to(extra_root).parts
                            if ".worktrees" in rel_parts and rel_parts.index(".worktrees") + 1 < len(rel_parts):
                                inside = True
                                break
            except (OSError, RuntimeError, ValueError):
                inside = False
            if not inside:
                raise ContractHookRejection(-32002, "WORKTREE_SCOPE_FORBIDDEN", "Worktree must be a directory in the configured workspace")
            worktree_path = str(requested_worktree)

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

    def build_replay_result(
        self,
        ctx: ContractDispatchContext,
        *,
        gateway_record: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Return an idempotent replay response without re-executing the attempt."""
        post = self.after_dispatch(ctx, gateway_record=gateway_record or {}, result_data=None)
        base: dict[str, Any] = (
            dict(gateway_record)
            if isinstance(gateway_record, dict)
            else {
                "id": ctx.ledger_task_id,
                "task_id": ctx.ledger_task_id,
                "replayed": True,
            }
        )
        if post is not None:
            base["wp1_contract"] = post.to_dict()
        else:
            task_row = self.ledger.get_task(ctx.ledger_task_id)
            base["wp1_contract"] = {
                "task_id": ctx.ledger_task_id,
                "attempt_id": ctx.attempt_id,
                "canonical_id": ctx.canonical_id,
                "schema_digest": ctx.schema_digest,
                "authority_mode": ctx.authority_mode.value,
                "authority_epoch": ctx.authority_epoch,
                "attempt_state": "REPLAYED",
                "task_state": str(task_row["task_state"]) if task_row else "UNKNOWN",
                "acceptance_state": str(task_row["acceptance_state"]) if task_row else "PENDING",
                "shadow_diff": (
                    ctx.authority_decision.shadow_diff
                    if ctx.authority_decision is not None
                    else None
                ),
            }
        return base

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
        if (
            self.worktree_verifier is not None and error is None
            and not cancel_requested and not timed_out and not kompas_busy and raw_exit_code == 0
            and ctx.capability is not None and ctx.capability.effect == EffectClass.WRITE_TWO_STEP
            and ctx.worktree_path
        ):
            wt_decision = self.worktree_verifier.verify(
                ctx.worktree_path,
                metadata={
                    "correlation_id": ctx.correlation_id,
                    "task_id": ctx.ledger_task_id,
                    "attempt_id": ctx.attempt_id,
                    "root_conversation_id": ctx.root_conversation_id,
                },
            )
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
                else True
            )
            inline_cap = (
                ctx.capability.max_inline_bytes if ctx.capability is not None else None
            )
            default_filter = self.post_run_filter is self._default_stage3_post_run_filter
            if default_filter and is_ro and (
                not isinstance(eff_wt, (str, Path)) or not (Path(eff_wt) / ".git").exists()
            ):
                eff_wt = None
            if not default_filter or eff_wt or raw_trace:
                egress_report = self.post_run_filter.evaluate(
                    worktree_path=eff_wt,
                    trace_text=raw_trace,
                    agent=trace_agent,
                    read_only=is_ro,
                    receipt_hint=ctx.attempt_id,
                    max_inline_bytes=inline_cap,
                )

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
                from .adapters.worktree_verifier import seal_receipt_with_worktree_verification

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
                shadow_diff=receipt.shadow_diff,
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
