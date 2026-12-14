"""Modular contract hook package exports (zero import-time side effects)."""

from __future__ import annotations

from .contract_builders import (
    build_wp2_enforce_capabilities as build_wp2_enforce_capabilities,
    build_wp4_production_enforce_capabilities as build_wp4_production_enforce_capabilities,
    operator_default_scopes_for_catalog as operator_default_scopes_for_catalog,
    wp4_production_enforce_requested as wp4_production_enforce_requested,
)
from .contract_discovery import (
    build_compact_example as build_compact_example,
    capability_schema as capability_schema,
    catalog_index as catalog_index,
    clear_validator_cache as clear_validator_cache,
    dispatch_capability_handler as dispatch_capability_handler,
    get_exposed_tools_for_context as get_exposed_tools_for_context,
    inject_workspace_argument as inject_workspace_argument,
    validate_modular_arguments as validate_modular_arguments,
)
from .contract_models import (
    BREAK_GLASS_CANCEL_REASON as BREAK_GLASS_CANCEL_REASON,
    CANCEL_CANONICAL_ID as CANCEL_CANONICAL_ID,
    VALID_CAPABILITY_MODULES as VALID_CAPABILITY_MODULES,
    CancelAuthorizationResult as CancelAuthorizationResult,
    CapabilityHandler as CapabilityHandler,
    ContractDispatchContext as ContractDispatchContext,
    ContractHookRejection as ContractHookRejection,
    ContractPostDispatchResult as ContractPostDispatchResult,
    DispatchPlan as DispatchPlan,
)
from .contract_scope import (
    can_access_operator_tool as can_access_operator_tool,
    effective_scopes as effective_scopes,
    enforce_exposure_and_modules as enforce_exposure_and_modules,
    idempotency_stripe_lock as idempotency_stripe_lock,
    mirror_permit_to_ledger as mirror_permit_to_ledger,
    record_break_glass_audit as record_break_glass_audit,
    resolve_cancel_capability as resolve_cancel_capability,
)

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
    "build_wp2_enforce_capabilities",
    "build_wp4_production_enforce_capabilities",
    "build_compact_example",
    "can_access_operator_tool",
    "capability_schema",
    "catalog_index",
    "clear_validator_cache",
    "dispatch_capability_handler",
    "effective_scopes",
    "enforce_exposure_and_modules",
    "get_exposed_tools_for_context",
    "idempotency_stripe_lock",
    "inject_workspace_argument",
    "mirror_permit_to_ledger",
    "operator_default_scopes_for_catalog",
    "record_break_glass_audit",
    "resolve_cancel_capability",
    "validate_modular_arguments",
    "wp4_production_enforce_requested",
]
