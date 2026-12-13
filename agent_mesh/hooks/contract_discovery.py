"""Modular catalog exposure, discovery, argument validation, and capability dispatch."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from ..contracts.capability_catalog import CapabilityCatalog, CapabilityRecord, EffectClass
from ..contracts.catalog_loader import compute_catalog_digest
from .contract_builders import _build_meta_tools, _compact_summary, _normalize_allowed_modules
from .contract_models import (
    VALID_CAPABILITY_MODULES,
    CapabilityHandler,
    ContractDispatchContext,
    ContractHookRejection,
)
from .contract_scope import (
    can_access_operator_tool,
    effective_scopes,
    enforce_exposure_and_modules,
)


def get_exposed_tools_for_context(
    *,
    catalog: CapabilityCatalog,
    allowed_modules: Iterable[str] | None = None,
    principal_role: str = "anonymous",
    principal_scopes: Iterable[str] | None = None,
    hop_depth: int = 0,
    include_meta_tools: bool = True,
    modular_adapters_enabled: bool = False,
    default_allowed_modules: tuple[str, ...] | None = None,
    role_default_scopes: Mapping[str, tuple[str, ...]] | None = None,
) -> list[dict[str, Any]]:
    """Build filtered tools/list for a session context (eager + operator_only + 2 meta-tools)."""
    eff_role = str(principal_role or "anonymous")
    eff_hop = int(hop_depth or 0)
    eff_modules = _normalize_allowed_modules(
        allowed_modules,
        policy_modules=default_allowed_modules,
    )
    eff_scopes: set[str] | None = (
        set(
            effective_scopes(
                eff_role,
                principal_scopes,
                role_default_scopes=role_default_scopes,
                hop_depth=eff_hop,
            )
        )
        if principal_scopes is not None
        else None
    )

    tools: list[dict[str, Any]] = []
    for rec in catalog.records:
        if rec.effect == EffectClass.DISABLED:
            continue
        if rec.exposure in {"pipeline_only", "on_demand"}:
            continue
        if rec.exposure == "operator_only" and not can_access_operator_tool(
            rec,
            eff_role,
            eff_hop,
            modular_adapters_enabled=modular_adapters_enabled,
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
        tools.extend(_build_meta_tools(include_invoke=modular_adapters_enabled))
    return tools


def catalog_index(
    *,
    catalog: CapabilityCatalog,
    catalog_digest: str | None = None,
    allowed_modules: Iterable[str] | None = None,
    principal_role: str = "anonymous",
    principal_scopes: Iterable[str] | None = None,
    hop_depth: int = 0,
    module: str | None = None,
    query: str | None = None,
    effect: str | None = None,
    modular_adapters_enabled: bool = False,
    default_allowed_modules: tuple[str, ...] | None = None,
    role_default_scopes: Mapping[str, tuple[str, ...]] | None = None,
) -> dict[str, Any]:
    """Level-2 meta-method: 1-line index of allowed capabilities without full schemas."""
    eff_digest = catalog_digest if catalog_digest is not None else compute_catalog_digest(catalog)
    eff_role = str(principal_role or "anonymous")
    eff_hop = int(hop_depth or 0)
    eff_modules = _normalize_allowed_modules(
        allowed_modules,
        policy_modules=default_allowed_modules,
    )
    eff_scopes: set[str] | None = (
        set(
            effective_scopes(
                eff_role,
                principal_scopes,
                role_default_scopes=role_default_scopes,
                hop_depth=eff_hop,
            )
        )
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
    for rec in catalog.records:
        if rec.effect == EffectClass.DISABLED:
            continue
        if rec.exposure == "pipeline_only" and not (eff_role == "operator" and eff_hop == 0):
            continue
        if rec.exposure == "operator_only" and not can_access_operator_tool(
            rec,
            eff_role,
            eff_hop,
            modular_adapters_enabled=modular_adapters_enabled,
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
        "catalog_version": catalog.catalog_version,
        "catalog_digest": eff_digest,
        "count": len(items),
        "items": items,
    }


def capability_schema(
    canonical_id: str,
    *,
    catalog: CapabilityCatalog,
    allowed_modules: Iterable[str] | None = None,
    principal_role: str = "anonymous",
    principal_scopes: Iterable[str] | None = None,
    hop_depth: int = 0,
    modular_adapters_enabled: bool = False,
    default_allowed_modules: tuple[str, ...] | None = None,
    role_default_scopes: Mapping[str, tuple[str, ...]] | None = None,
) -> dict[str, Any]:
    """Level-2 meta-method: load full schema for exactly one authorized capability."""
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
        policy_modules=default_allowed_modules,
    )
    try:
        rec = catalog.resolve(canonical_id.strip())
    except KeyError as exc:
        raise ContractHookRejection(-32602, "CAPABILITY_NOT_FOUND", str(exc)) from exc

    if rec.effect == EffectClass.DISABLED:
        raise ContractHookRejection(
            -32002,
            "CAPABILITY_DISABLED_POLICY",
            f"Capability {rec.name_mapping.canonical_id!r} is disabled by policy",
        )
    enforce_exposure_and_modules(
        rec,
        principal_role=eff_role,
        hop_depth=eff_hop,
        allowed_modules=eff_modules,
        modular_adapters_enabled=modular_adapters_enabled,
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
        eff_scopes = set(
            effective_scopes(
                eff_role,
                principal_scopes,
                role_default_scopes=role_default_scopes,
                hop_depth=eff_hop,
            )
        )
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


def dispatch_capability_handler(
    handlers: Mapping[str, CapabilityHandler],
    ctx: ContractDispatchContext,
    payload: dict[str, Any],
) -> dict[str, Any]:
    handler = handlers.get(ctx.canonical_id)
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
            -32602,
            "INPUT_SCHEMA_INVALID",
            f"Invalid arguments for {cap.name_mapping.canonical_id}. "
            f"Required [{required}]. Allowed properties [{properties}].{detail}",
        )


__all__ = [
    "capability_schema",
    "catalog_index",
    "dispatch_capability_handler",
    "get_exposed_tools_for_context",
    "validate_modular_arguments",
]
