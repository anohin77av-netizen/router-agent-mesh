"""PolicyReloadMixin for the gateway contract hook."""

from __future__ import annotations

import os
from collections.abc import Iterable, Mapping
from pathlib import Path
from types import MappingProxyType
from typing import Any
from agent_mesh.hooks.contract_builders import (
    build_wp2_enforce_capabilities as build_wp2_enforce_capabilities,
    build_wp4_production_enforce_capabilities as build_wp4_production_enforce_capabilities,
    operator_default_scopes_for_catalog as operator_default_scopes_for_catalog,
    wp4_production_enforce_requested as wp4_production_enforce_requested,
)
from agent_mesh.hooks.contract_models import (
    CapabilityHandler as CapabilityHandler,
    _PolicyRuntimeSnapshot as _PolicyRuntimeSnapshot,
    _resolve_trusted_catalog_file as _resolve_trusted_catalog_file,
    _resolve_trusted_file as _resolve_trusted_file,
)
from ..hooks.contract_scope import (
    can_access_operator_tool as _can_access_operator_tool_impl,
    effective_scopes as _effective_scopes_impl,
    enforce_exposure_and_modules as _enforce_exposure_and_modules_impl,
    mirror_permit_to_ledger as _mirror_permit_to_ledger_impl,
    record_break_glass_audit as _record_break_glass_audit_impl,
    resolve_cancel_capability as _resolve_cancel_capability_impl,
)
from ..authority_bridge import MeshV7AuthorityBridge, V7AuthorityClient, _AuthorityBridgeSnapshot
from ..contracts.capability_catalog import CapabilityCatalog, CapabilityRecord
from ..contracts.catalog_loader import (
    BUNDLED_SCHEMA_PATH,
    DEFAULT_CATALOG_PATH,
    DEFAULT_REPO_ROOT,
    DEFAULT_SCHEMA_PATH,
    compute_catalog_digest,
    load_capability_catalog,
)
from ..contracts.execution_contracts import AuthorityMode, AuthorityPermit
from ..storage.ledger_init import ExecutionLedgerStore

import sys
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..gateway_contract_hook import GatewayContractHook


def _catalog_loader():

    facade = sys.modules.get("agent_mesh.gateway_contract_hook")
    return getattr(facade, "load_capability_catalog", load_capability_catalog)


class PolicyReloadMixin:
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
                next_catalog = _catalog_loader()(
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
                from ..storage.authority_store import SQLiteV7AuthorityClient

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

        catalog = _catalog_loader()(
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
