"""WP1/WP2 contract, selective authority enforcement, modular catalog, and ACID ledger hook.

Target repo path: agent_mesh/gateway_contract_hook.py

Connects:
- CapabilityCatalog (loaded fail-closed via load_capability_catalog)
- MeshV7AuthorityBridge (shadow / selective enforce for read_only + mesh.tasks.cancel)
- ExecutionLedgerStore (external state_dir, ACID WAL, -32010 replay conflict, startup reconcile)
- Level-1/Level-2 modular catalog exposure (allowed_modules, exposure, catalog_index, capability_schema)
"""

from __future__ import annotations

import inspect as inspect
import logging
import math as math
import os as os
import re as re
import secrets as secrets
import sqlite3 as sqlite3
import threading
from collections.abc import Iterable, Mapping
from dataclasses import asdict as asdict
from pathlib import Path
from types import MappingProxyType
from typing import Any
from pydantic import ValidationError as ValidationError
from agent_mesh.hooks.contract_builders import (
    _as_optional_int as _as_optional_int,
    _build_meta_tools as _build_meta_tools,
    _compact_summary as _compact_summary,
    _extract_verifier_verdict as _extract_verifier_verdict,
    _normalize_allowed_modules as _normalize_allowed_modules,
    _normalize_ledger_task_id as _normalize_ledger_task_id,
    _normalize_scopes as _normalize_scopes,
    _parse_cleanup_state as _parse_cleanup_state,
    _safe_fs_segment as _safe_fs_segment,
    _sha256_text as _sha256_text,
    build_wp2_enforce_capabilities as build_wp2_enforce_capabilities,
    build_wp4_production_enforce_capabilities as build_wp4_production_enforce_capabilities,
    operator_default_scopes_for_catalog as operator_default_scopes_for_catalog,
    wp4_production_enforce_requested as wp4_production_enforce_requested,
)
from agent_mesh.hooks.contract_models import (
    BREAK_GLASS_CANCEL_REASON as BREAK_GLASS_CANCEL_REASON,
    CANCEL_CANONICAL_ID as CANCEL_CANONICAL_ID,
    VALID_CAPABILITY_MODULES as VALID_CAPABILITY_MODULES,
    CancelAuthorizationResult as CancelAuthorizationResult,
    CapabilityHandler as CapabilityHandler,
    ContractDispatchContext as ContractDispatchContext,
    ContractHookRejection as ContractHookRejection,
    ContractPostDispatchResult as ContractPostDispatchResult,
    DispatchPlan as DispatchPlan,
    _DEFAULT_CANCEL_CAPABILITY as _DEFAULT_CANCEL_CAPABILITY,
    _IDEM_LOCK_STRIPES as _IDEM_LOCK_STRIPES,
    _PolicyRuntimeSnapshot as _PolicyRuntimeSnapshot,
    _SAFE_TOKEN_RE as _SAFE_TOKEN_RE,
    _TERMINAL_ATTEMPT_STATES as _TERMINAL_ATTEMPT_STATES,
    _UNTRUSTED_CATALOG_DIRS as _UNTRUSTED_CATALOG_DIRS,
    _resolve_trusted_catalog_file as _resolve_trusted_catalog_file,
    _resolve_trusted_file as _resolve_trusted_file,
)
from .stage_kit_board import (
    StageBudgetAdvisor as StageBudgetAdvisor,
    StageKitTransitionError as StageKitTransitionError,
    StageKitPolicy,
)
from .hooks.contract_discovery import (  # noqa: F401
    stage_allows as stage_allows,
    capability_schema as _capability_schema_impl,
    catalog_index as _catalog_index_impl,
    dispatch_capability_handler as _dispatch_capability_handler_impl,
    get_exposed_tools_for_context as _get_exposed_tools_for_context_impl,
    inject_workspace_argument as _inject_workspace_argument_impl,
    validate_modular_arguments as _validate_modular_arguments_impl,
)
from .hooks.contract_scope import (  # noqa: F401
    can_access_operator_tool as _can_access_operator_tool_impl,
    effective_scopes as _effective_scopes_impl,
    enforce_exposure_and_modules as _enforce_exposure_and_modules_impl,
    idempotency_stripe_lock as _idempotency_stripe_lock_impl,
    mirror_permit_to_ledger as _mirror_permit_to_ledger_impl,
    record_break_glass_audit as _record_break_glass_audit_impl,
    resolve_cancel_capability as _resolve_cancel_capability_impl,
)
from .authority_bridge import (
    AuthorityBridgeError as AuthorityBridgeError,
    AuthorityDecision as AuthorityDecision,
    AuthorityRequest as AuthorityRequest,
    AuthorityUnavailableError as AuthorityUnavailableError,
    MeshV7AuthorityBridge,
    V7AuthorityClient as V7AuthorityClient,
    _AuthorityBridgeSnapshot,
)
from .contracts.capability_catalog import (
    CapabilityCatalog,
    CapabilityRecord,
    EffectClass as EffectClass,
    SessionMode as SessionMode,
)
from .contracts.catalog_loader import (
    BUNDLED_SCHEMA_PATH as BUNDLED_SCHEMA_PATH,
    DEFAULT_CATALOG_PATH as DEFAULT_CATALOG_PATH,
    DEFAULT_REPO_ROOT as DEFAULT_REPO_ROOT,
    DEFAULT_SCHEMA_PATH,
    compute_catalog_digest,
    load_capability_catalog as load_capability_catalog,
)
from .contracts.execution_contracts import (
    AuthorityMode as AuthorityMode,
    AuthorityPermit as AuthorityPermit,
    CleanupState as CleanupState,
    EvidenceReceipt as EvidenceReceipt,
    ExecutionAttemptEnvelope as ExecutionAttemptEnvelope,
    PermitStatus as PermitStatus,
    sha256_canonical as sha256_canonical,
    utc_now_iso as utc_now_iso,
)
from .storage.ledger_init import (
    ExecutionLedgerStore,
    LedgerBoundaryError as LedgerBoundaryError,
    LedgerIdempotencyConflictError as LedgerIdempotencyConflictError,
    LedgerTransitionError as LedgerTransitionError,
)
from .hooks.policy_reload import PolicyReloadMixin as _PolicyReloadMixin
from .hooks.stage_kit_bridge import StageKitBridgeMixin as _StageKitBridgeMixin
from .hooks.idempotency_replay import IdempotencyReplayMixin as _IdempotencyReplayMixin
from .hooks.dispatch_lifecycle import DispatchLifecycleMixin as _DispatchLifecycleMixin
from .hooks.dispatch_lifecycle import _ROOT_OPERATOR_LEGACY_SKILLS as _ROOT_OPERATOR_LEGACY_SKILLS

logger = logging.getLogger(__name__)

__all__ = [
    "BREAK_GLASS_CANCEL_REASON",
    "CANCEL_CANONICAL_ID",
    "CancelAuthorizationResult",
    "CapabilityHandler",
    "ContractDispatchContext",
    "ContractHookRejection",
    "ContractPostDispatchResult",
    "DispatchPlan",
    "GatewayContractHook",
    "VALID_CAPABILITY_MODULES",
    "build_wp2_enforce_capabilities",
    "build_wp4_production_enforce_capabilities",
    "operator_default_scopes_for_catalog",
    "wp4_production_enforce_requested",
]


class GatewayContractHook(_PolicyReloadMixin, _StageKitBridgeMixin, _IdempotencyReplayMixin, _DispatchLifecycleMixin):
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
        stage_kit_policy: Any = None,
        require_commit_check_plan: bool | None = None,
        _catalog_path: Path | None = None,
        _schema_path: Path | None = None,
        _repo_root: Path | None = None,
        _require_jsonschema: bool = True,
        _enforce_read_only_and_cancel: bool = False,
        _enforce_all_catalog: bool = False,
        _explicit_enforce_capabilities: frozenset[str] | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self.stage_kit_policy = stage_kit_policy
        self._active_stage_calls: dict[tuple[str, str], int] = {}
        self._attempt_stage_keys: dict[str, tuple[str, str]] = {}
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
        if isinstance(self.stage_kit_policy, StageKitPolicy):
            self.stage_kit_policy.current_epoch = self.stage_authority_epoch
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
        from .hooks.check_plan import OperatorCheckPlanRegistry
        self._commit_check_plans = OperatorCheckPlanRegistry()
        self.require_commit_check_plan: bool | None = require_commit_check_plan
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

    @property
    def commit_check_plans(self) -> Any:
        return self._commit_check_plans

    def get_exposed_tools_for_context(
        self,
        allowed_modules: Iterable[str] | None,
        principal_role: str,
        *,
        principal_scopes: Iterable[str] | None = None,
        hop_depth: int = 0,
        agent_id: str | None = None,
        task_id: str | None = None,
        session_id: str | None = None,
        include_meta_tools: bool = True,
        promote_on_demand: Iterable[str] | None = None,
    ) -> list[dict[str, Any]]:
        """Build filtered tools/list for a session context (eager + operator_only + 2 meta-tools)."""
        snap = self._policy_snapshot
        scopes = None if principal_scopes is None else tuple(principal_scopes)
        tools = _get_exposed_tools_for_context_impl(
            catalog=snap.catalog,
            stage_kit_policy=getattr(self, "stage_kit_policy", None),
            agent_id=agent_id,
            task_id=task_id,
            session_id=session_id,
            allowed_modules=allowed_modules,
            principal_role=principal_role,
            principal_scopes=scopes,
            hop_depth=hop_depth,
            include_meta_tools=include_meta_tools,
            modular_adapters_enabled=snap.modular_adapters_enabled,
            default_allowed_modules=self.default_allowed_modules,
            role_default_scopes=self._role_default_scopes,
            promote_on_demand=promote_on_demand,
        )

        if include_meta_tools and scopes and allowed_modules is None and self.default_allowed_modules is None:
            from .bus_config import _has_scope
            from .router_bus_mcp import _CONTROL_PLANE_TOOL_DEFS, _TOOL_SCOPES

            names = {t["name"] for t in tools}
            tools.extend(t for t in _CONTROL_PLANE_TOOL_DEFS
                         if t["name"] not in names and _has_scope(scopes, _TOOL_SCOPES[t["name"]]))
        return tools

    def catalog_index(
        self,
        *,
        allowed_modules: Iterable[str] | None = None,
        principal_role: str = "anonymous",
        principal_scopes: Iterable[str] | None = None,
        hop_depth: int = 0,
        agent_id: str | None = None,
        task_id: str | None = None,
        session_id: str | None = None,
        module: str | None = None,
        query: str | None = None,
        task_kind: str | None = None,
        effect: str | None = None,
        include_schemas: bool = False,
    ) -> dict[str, Any]:
        """Level-2 meta-method: 1-line index of allowed capabilities without full schemas."""
        snap = self._policy_snapshot
        return _catalog_index_impl(
            catalog=snap.catalog,
            stage_kit_policy=getattr(self, "stage_kit_policy", None),
            agent_id=agent_id,
            task_id=task_id,
            session_id=session_id,
            catalog_digest=snap.catalog_digest,
            allowed_modules=allowed_modules,
            principal_role=principal_role,
            principal_scopes=principal_scopes,
            hop_depth=hop_depth,
            module=module,
            query=query,
            task_kind=task_kind,
            effect=effect,
            include_schemas=include_schemas,
            modular_adapters_enabled=snap.modular_adapters_enabled,
            default_allowed_modules=self.default_allowed_modules,
            role_default_scopes=self._role_default_scopes,
        )

    def capability_schema(
        self,
        canonical_id: str,
        *,
        allowed_modules: Iterable[str] | None = None,
        principal_role: str = "anonymous",
        principal_scopes: Iterable[str] | None = None,
        hop_depth: int = 0,
        agent_id: str | None = None,
        task_id: str | None = None,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        """Level-2 meta-method: load full schema for exactly one authorized capability."""
        snap = self._policy_snapshot
        return _capability_schema_impl(
            canonical_id,
            catalog=snap.catalog,
            stage_kit_policy=getattr(self, "stage_kit_policy", None),
            agent_id=agent_id,
            task_id=task_id,
            session_id=session_id,
            allowed_modules=allowed_modules,
            principal_role=principal_role,
            principal_scopes=principal_scopes,
            hop_depth=hop_depth,
            modular_adapters_enabled=snap.modular_adapters_enabled,
            default_allowed_modules=self.default_allowed_modules,
            role_default_scopes=self._role_default_scopes,
        )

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
        return _dispatch_capability_handler_impl(snap.handlers, ctx, payload)

    @staticmethod
    def validate_modular_arguments(cap: CapabilityRecord, arguments: dict[str, Any]) -> None:
        _validate_modular_arguments_impl(cap, arguments)
