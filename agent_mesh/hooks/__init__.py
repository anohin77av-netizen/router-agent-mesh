"""Modular contract hook package exports (zero import-time side effects)."""

from __future__ import annotations

from .contract_builders import (
    build_wp2_enforce_capabilities as build_wp2_enforce_capabilities,
    build_wp4_production_enforce_capabilities as build_wp4_production_enforce_capabilities,
    operator_default_scopes_for_catalog as operator_default_scopes_for_catalog,
    wp4_production_enforce_requested as wp4_production_enforce_requested,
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
    "operator_default_scopes_for_catalog",
    "wp4_production_enforce_requested",
]
