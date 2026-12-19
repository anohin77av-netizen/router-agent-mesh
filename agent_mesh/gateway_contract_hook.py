"""WP1/WP2 contract, selective authority enforcement, modular catalog, and ACID ledger hook.

Target repo path: agent_mesh/gateway_contract_hook.py

Connects:
- CapabilityCatalog (loaded fail-closed via load_capability_catalog)
- MeshV7AuthorityBridge (shadow / selective enforce for read_only + mesh.tasks.cancel)
- ExecutionLedgerStore (external state_dir, ACID WAL, -32010 replay conflict, startup reconcile)
- Level-1/Level-2 modular catalog exposure (allowed_modules, exposure, catalog_index, capability_schema)
"""

from __future__ import annotations

import inspect
import logging
import math
import os
import re
import secrets
import sqlite3
import threading
from collections.abc import Iterable, Mapping
from dataclasses import asdict
from pathlib import Path
from types import MappingProxyType
from typing import Any

from pydantic import ValidationError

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

from .stage_kit_board import StageBudgetAdvisor, StageKitTransitionError, StageKitPolicy
from .hooks.contract_discovery import (
    stage_allows,
    capability_schema as _capability_schema_impl,
    catalog_index as _catalog_index_impl,
    dispatch_capability_handler as _dispatch_capability_handler_impl,
    get_exposed_tools_for_context as _get_exposed_tools_for_context_impl,
    inject_workspace_argument as _inject_workspace_argument_impl,
    validate_modular_arguments as _validate_modular_arguments_impl,
)
from .hooks.contract_scope import (
    can_access_operator_tool as _can_access_operator_tool_impl,
    effective_scopes as _effective_scopes_impl,
    enforce_exposure_and_modules as _enforce_exposure_and_modules_impl,
    idempotency_stripe_lock as _idempotency_stripe_lock_impl,
    mirror_permit_to_ledger as _mirror_permit_to_ledger_impl,
    record_break_glass_audit as _record_break_glass_audit_impl,
    resolve_cancel_capability as _resolve_cancel_capability_impl,
)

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
    CapabilityCatalog,
    CapabilityRecord,
    EffectClass,
    SessionMode,
)
from .contracts.catalog_loader import (
    BUNDLED_SCHEMA_PATH,
    DEFAULT_CATALOG_PATH,
    DEFAULT_REPO_ROOT,
    DEFAULT_SCHEMA_PATH,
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


_ROOT_OPERATOR_LEGACY_SKILLS = frozenset({
    "exec_argv", "delegate_cli_agent", "isolated_worktree_task", "delegate_acp_session",
})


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
        stage_kit_policy: Any = None,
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
        stage_kit_policy: Any = None,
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
            stage_kit_policy=stage_kit_policy,
            _catalog_path=eff_cat_path,
            _schema_path=eff_sch_path,
            _repo_root=repo_path,
            _require_jsonschema=require_jsonschema,
            _enforce_read_only_and_cancel=bool(enforce_read_only_and_cancel),
            _enforce_all_catalog=bool(enforce_all_catalog),
            _explicit_enforce_capabilities=enforce_capabilities,
        )

    def _idempotency_stripe_lock(self, workspace_id: str, idempotency_key: str) -> threading.Lock:
        return _idempotency_stripe_lock_impl(self._idem_stripes, workspace_id, idempotency_key)

    def _effective_scopes(self, role: str, scopes: Any, *, hop_depth: int = 0) -> tuple[str, ...]:
        return _effective_scopes_impl(
            role,
            scopes,
            role_default_scopes=self._role_default_scopes,
            hop_depth=hop_depth,
        )

    def _resolve_cancel_capability(self, *, catalog: CapabilityCatalog | None = None) -> CapabilityRecord:
        eff_catalog = catalog if catalog is not None else self._policy_snapshot.catalog
        return _resolve_cancel_capability_impl(eff_catalog)

    def _enforce_exposure_and_modules(
        self,
        cap: CapabilityRecord,
        *,
        principal_role: str,
        hop_depth: int,
        allowed_modules: tuple[str, ...] | None,
        internal_pipeline: bool = False,
    ) -> None:
        _enforce_exposure_and_modules_impl(
            cap,
            principal_role=principal_role,
            hop_depth=hop_depth,
            allowed_modules=allowed_modules,
            modular_adapters_enabled=self.modular_adapters_enabled,
            internal_pipeline=internal_pipeline,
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
        return _can_access_operator_tool_impl(
            cap,
            role,
            hop_depth,
            modular_adapters_enabled=mod_enabled,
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
        _record_break_glass_audit_impl(
            self.ledger,
            task_id=task_id,
            from_state=from_state,
            to_state=to_state,
            actor=actor,
            authority_epoch=authority_epoch,
            correlation_id=correlation_id,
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
        _mirror_permit_to_ledger_impl(
            self.ledger,
            task_id=task_id,
            workspace_id=workspace_id,
            canonical_id=canonical_id,
            schema_digest=schema_digest,
            input_digest=input_digest,
            authority_epoch=authority_epoch,
            authority_mode=authority_mode,
            permit_id=permit_id,
            redeemed_permit=redeemed_permit,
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
        agent_id: str | None = None,
        task_id: str | None = None,
        session_id: str | None = None,
        include_meta_tools: bool = True,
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

    @staticmethod
    def _require_stage_operator(principal_role: str, hop_depth: int) -> None:
        if principal_role not in {"operator", "orchestrator"} or int(hop_depth or 0) != 0:
            raise ContractHookRejection(-32002, "STAGE_KIT_OPERATOR_ONLY", "Root operator required")

    def stage_authority_epoch(self) -> int:
        """Stage assignments are local to the gateway's configured workspace."""
        snap = self.policy_snapshot()
        if snap.v7_client is None:
            return 0 if snap.mode.value == "enforce" else 1
        try:
            epoch = snap.v7_client.get_current_epoch(self.default_workspace_id, timeout_s=0.5)
            return epoch if type(epoch) is int and epoch >= 1 else 0
        except Exception:
            return 0  # No positive assignment can match an unavailable authority.

    def _stage_policy(self) -> Any:
        if self.stage_kit_policy is None:
            raise ContractHookRejection(-32002, "STAGE_KIT_DISABLED", "Stage policy is disabled")
        return self.stage_kit_policy

    def stage_slot(self, *, principal_role, hop_depth, agent_id):
        self._require_stage_operator(principal_role, hop_depth)
        policy = self._stage_policy()
        return dict(rev=policy.board.revision(agent_id), epoch=self.stage_authority_epoch(),
                    current=self.get_stage_kit(agent_id=agent_id, principal_role=principal_role, hop_depth=hop_depth))

    def request_stage_capability(self, *, agent_id, principal_role, hop_depth, **params):
        try:
            return self._stage_policy().request_capability(agent_id, actor=agent_id, **params)
        except StageKitTransitionError as exc:
            raise ContractHookRejection(-32002, exc.code, exc.message) from exc

    def assign_stage_kit(
        self, *, principal_role: str, hop_depth: int = 0, agent_id: str, task_id: str,
        kit: str, session_id: str = "", authority_epoch: int = 1, ttl_s: float | None = None,
        expected_rev: int | None = None, previous_result: str = "",
        artifact_ref: str | None = None, verify_artifact_exists: bool = False, actor: str = "",
    ) -> dict[str, Any]:
        self._require_stage_operator(principal_role, hop_depth)
        with self._lock:
            try:
                policy = self._stage_policy()
                if kit != "off" and authority_epoch != self.stage_authority_epoch():
                    raise ContractHookRejection(-32002, "STAGE_EPOCH_MISMATCH", "Check authority epoch")
                return policy.assign(
                    agent_id, task_id, kit, session_id=session_id, authority_epoch=authority_epoch,
                    ttl_s=ttl_s, expected_rev=expected_rev, previous_result=previous_result,
                    artifact_ref=artifact_ref, verify_artifact_exists=verify_artifact_exists,
                    actor=actor, in_flight_check=lambda aid, _sid: self.has_active_calls(aid),
                )
            except StageKitTransitionError as exc:
                raise ContractHookRejection(-32002, exc.code, exc.message) from exc

    def get_stage_kit(
        self, *, agent_id: str, task_id: str | None = None, session_id: str | None = None,
        principal_role: str = "anonymous", hop_depth: int = 0,
    ) -> dict[str, Any] | None:
        self._require_stage_operator(principal_role, hop_depth)
        policy = self._stage_policy()
        current = policy.board.current(agent_id, task_id=task_id, session_id=session_id)
        if current is None:
            return None
        result = asdict(current)
        if isinstance(policy, StageKitPolicy):
            result["reassign_required"] = current.kit != "off" and (
                current.authority_epoch != self.stage_authority_epoch()
                or not policy.matches_digest(current)
            )
        return result

    def stage_kit_history(
        self, *, task_id: str | None = None, agent_id: str | None = None,
        since_event_id: int = 0, limit: int = 50,
        principal_role: str = "anonymous", hop_depth: int = 0,
    ) -> dict[str, Any]:
        self._require_stage_operator(principal_role, hop_depth)
        return self._stage_policy().board.history(
            task_id=task_id, agent_id=agent_id, since_event_id=since_event_id, limit=limit,
        )

    @staticmethod
    def advise_stage_budget(
        *, principal_role: str | None = None, hop_depth: int = 0, **budget: Any,
    ) -> dict[str, Any]:
        if principal_role is not None:
            GatewayContractHook._require_stage_operator(principal_role, hop_depth)
        return StageBudgetAdvisor.advise(**budget)

    def has_active_calls(self, agent_id: str, session_id: str | None = None) -> bool:
        with self._lock:
            if session_id:
                return self._active_stage_calls.get((agent_id, session_id), 0) > 0
            return any(aid == agent_id and count > 0
                       for (aid, _), count in self._active_stage_calls.items())

    @staticmethod
    def stage_key_for_call(
        metadata: Mapping[str, Any], caller: str, root_conversation_id: str,
    ) -> tuple[str, str]:
        return (
            str(caller or "").strip(),
            str(root_conversation_id or metadata.get("session_id") or "").strip(),
        )

    def _release_stage_call(self, ledger_task_id: str) -> None:
        with self._lock:
            key = self._attempt_stage_keys.pop(ledger_task_id, None)
            if key is not None:
                self._active_stage_calls[key] -= 1
                if not self._active_stage_calls[key]:
                    del self._active_stage_calls[key]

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
            (modular_call or (cap is not None and snap.modular_adapters_enabled and cap.exposure == "eager"))
            and worktree_path_raw is None
            and cap is not None
            and cap.effect != EffectClass.WRITE_TWO_STEP
            and eff_hop_depth == 0
            and eff_role == "operator"
        ):
            arg_ws = (
                payload.get("arguments", {}).get("workspace")
                if isinstance(payload.get("arguments"), dict)
                else payload.get("workspace")
            )
            if isinstance(arg_ws, str) and arg_ws.strip():
                worktree_path_raw = arg_ws.strip()
        worktree_path = (
            str(worktree_path_raw)
            if isinstance(worktree_path_raw, str) and worktree_path_raw
            else None
        )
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
        if enforce_worktree_surface and worktree_path is not None:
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
            if cap is not None and isinstance(payload.get("arguments"), dict):
                payload["arguments"] = _inject_workspace_argument_impl(
                    cap,
                    payload["arguments"],
                    worktree_path=worktree_path,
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
            in frozenset({"legacy.gateway.delegate_acp_session", "legacy.gateway.mesh_pipeline_run"})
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
