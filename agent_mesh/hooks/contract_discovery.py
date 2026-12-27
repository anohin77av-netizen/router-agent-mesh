"""Modular catalog exposure, discovery, argument validation, and capability dispatch."""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Iterable, Mapping
import difflib
import json
import re
import threading
from typing import Any

from ..contracts.capability_catalog import CapabilityCatalog, CapabilityRecord, EffectClass
from ..contracts.catalog_loader import compute_catalog_digest
from .contract_builders import (
    MAX_INLINE_SCHEMA_ITEMS,
    TASK_TOOLS,
    _build_meta_tools,
    _compact_summary,
    _normalize_allowed_modules,
)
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

_VALIDATOR_CACHE_MAXSIZE: int = 256
_VALIDATOR_CACHE_LOCK = threading.Lock()
_VALIDATOR_CACHE: OrderedDict[tuple[str, str], Any] = OrderedDict()
_EXAMPLE_CACHE: OrderedDict[tuple[str, str], str] = OrderedDict()
_MAX_EXAMPLE_CHARS: int = 180


_MCP_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def _mcp_wire_name(rec: CapabilityRecord) -> str:
    """Return a valid MCP tool wire name matching [A-Za-z0-9_-]+."""
    nm = rec.name_mapping
    for candidate in (nm.v6_mcp_name, nm.canonical_id, *nm.aliases):
        if candidate and _MCP_TOOL_NAME_RE.fullmatch(candidate):
            return candidate
    return re.sub(r"[^A-Za-z0-9_-]", "_", nm.canonical_id)


def _get_cached_validator(cap: CapabilityRecord) -> Any:
    """Return a thread-safe cached Draft202012Validator keyed by (canonical_id, schema_digest)."""
    from jsonschema import Draft202012Validator  # type: ignore[import-untyped]

    key = (cap.name_mapping.canonical_id, str(cap.schema_digest or ""))
    with _VALIDATOR_CACHE_LOCK:
        cached = _VALIDATOR_CACHE.get(key)
        if cached is not None:
            _VALIDATOR_CACHE.move_to_end(key)
            return cached
    validator = Draft202012Validator(cap.input_schema)
    with _VALIDATOR_CACHE_LOCK:
        _VALIDATOR_CACHE[key] = validator
        _VALIDATOR_CACHE.move_to_end(key)
        while len(_VALIDATOR_CACHE) > _VALIDATOR_CACHE_MAXSIZE:
            _VALIDATOR_CACHE.popitem(last=False)
    return validator


def clear_validator_cache() -> None:
    """Clear cached JSON Schema validators and generated examples (for tests/reloads)."""
    with _VALIDATOR_CACHE_LOCK:
        _VALIDATOR_CACHE.clear()
        _EXAMPLE_CACHE.clear()


def _sample_value_for_schema(prop_name: str, prop_schema: Any, *, depth: int = 0) -> Any:
    if not isinstance(prop_schema, Mapping):
        return "<value>"
    if "const" in prop_schema:
        return prop_schema["const"]
    if "default" in prop_schema and prop_schema["default"] is not None:
        return prop_schema["default"]
    enum_vals = prop_schema.get("enum")
    if isinstance(enum_vals, list) and enum_vals:
        return enum_vals[0]
    any_of = prop_schema.get("anyOf")
    if isinstance(any_of, list) and any_of and depth < 2:
        for branch in any_of:
            if isinstance(branch, Mapping) and branch.get("type") != "null":
                return _sample_value_for_schema(prop_name, branch, depth=depth + 1)
    raw_type = prop_schema.get("type")
    if isinstance(raw_type, list):
        non_null = [t for t in raw_type if t != "null"]
        raw_type = non_null[0] if non_null else "string"
    if raw_type == "string":
        low = prop_name.lower()
        if "path" in low:
            return "path/to/file.py"
        if "url" in low:
            return "https://example.com"
        if "query" in low:
            return "symbol_name"
        if "task" in low:
            return "task_001"
        min_len = int(prop_schema.get("minLength") or 1)
        return "x" * max(1, min(min_len, 4)) if min_len > 3 else "value"
    if raw_type == "integer":
        minimum = prop_schema.get("minimum")
        return int(minimum) if isinstance(minimum, (int, float)) else 1
    if raw_type == "number":
        minimum = prop_schema.get("minimum")
        return float(minimum) if isinstance(minimum, (int, float)) else 1.0
    if raw_type == "boolean":
        return True
    if raw_type == "array":
        min_items = int(prop_schema.get("minItems") or 0)
        if min_items > 0 and depth < 2:
            item_val = _sample_value_for_schema(prop_name, prop_schema.get("items"), depth=depth + 1)
            return [item_val]
        return []
    if raw_type == "object":
        return {}
    return "value"


def build_compact_example(input_schema: Mapping[str, Any], *, max_chars: int = _MAX_EXAMPLE_CHARS) -> str:
    """Build a deterministic 1-line JSON example object satisfying required schema fields."""
    properties = input_schema.get("properties")
    props: Mapping[str, Any] = properties if isinstance(properties, Mapping) else {}
    required = input_schema.get("required")
    req_keys = [str(k) for k in required] if isinstance(required, list) else []
    selected_keys = list(req_keys)
    if not selected_keys and props:
        selected_keys = [sorted(props.keys())[0]]
    example_obj: dict[str, Any] = {}
    for key in selected_keys:
        if key in props:
            example_obj[key] = _sample_value_for_schema(key, props[key])
    rendered = json.dumps(example_obj, ensure_ascii=False, separators=(",", ":"))
    if len(rendered) > max_chars:
        rendered = rendered[: max_chars - 3] + "..."
    return rendered


def _get_cached_example(cap: CapabilityRecord) -> str:
    key = (cap.name_mapping.canonical_id, str(cap.schema_digest or ""))
    with _VALIDATOR_CACHE_LOCK:
        cached = _EXAMPLE_CACHE.get(key)
        if cached is not None:
            _EXAMPLE_CACHE.move_to_end(key)
            return cached
    rendered = build_compact_example(cap.input_schema)
    with _VALIDATOR_CACHE_LOCK:
        _EXAMPLE_CACHE[key] = rendered
        _EXAMPLE_CACHE.move_to_end(key)
        while len(_EXAMPLE_CACHE) > _VALIDATOR_CACHE_MAXSIZE:
            _EXAMPLE_CACHE.popitem(last=False)
    return rendered


def stage_allows(
    policy: Any, rec: CapabilityRecord, agent_id: str | None,
    task_id: str | None, session_id: str | None,
    *, role: str | None = None, hop_depth: int = 0,
) -> bool:
    names = rec.name_mapping
    try:
        return policy.is_allowed(
            agent_id, names.v6_mcp_name or names.canonical_id, module=rec.module,
            canonical_id=names.canonical_id, task_id=task_id, session_id=session_id,
            role=role, hop_depth=hop_depth,
        )
    except TypeError:
        return policy.is_allowed(
            agent_id, names.v6_mcp_name or names.canonical_id, module=rec.module,
            canonical_id=names.canonical_id, task_id=task_id, session_id=session_id,
        )


def _stage_scoped_checker(
    policy: Any, agent_id: str | None, task_id: str | None, session_id: str | None,
    *, role: str, hop_depth: int,
) -> Any:
    if not callable(getattr(policy, "for_request", None)) or agent_id is None:
        return None
    try:
        return policy.for_request(agent_id, task_id, session_id, role=role, hop_depth=hop_depth)
    except TypeError:
        return policy.for_request(agent_id, task_id, session_id)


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
    stage_kit_policy: Any = None,
    agent_id: str | None = None,
    task_id: str | None = None,
    session_id: str | None = None,
    promote_on_demand: Iterable[str] | None = None,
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
    promoted: set[str] = set()
    if promote_on_demand is not None:
        for raw in promote_on_demand:
            if len(promoted) >= 12:
                break
            if isinstance(raw, str) and re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,95}", raw):
                promoted.add(raw)

    tools: list[dict[str, Any]] = []
    scoped = _stage_scoped_checker(
        stage_kit_policy, agent_id, task_id, session_id, role=eff_role, hop_depth=eff_hop,
    )
    for rec in catalog.records:
        if rec.effect == EffectClass.DISABLED:
            continue
        if rec.exposure == "pipeline_only":
            continue
        if rec.exposure == "on_demand":
            if not promoted:
                continue
            nm = rec.name_mapping
            identifiers = {
                _mcp_wire_name(rec),
                nm.canonical_id,
                *((nm.v6_mcp_name,) if nm.v6_mcp_name else ()),
                *nm.aliases,
            }
            if not identifiers.intersection(promoted):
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
        if stage_kit_policy is not None and agent_id is not None:
            mapping = rec.name_mapping
            if not (scoped(mapping.v6_mcp_name or mapping.canonical_id, module=rec.module,
                           canonical_id=mapping.canonical_id) if scoped else
                    stage_allows(stage_kit_policy, rec, agent_id, task_id, session_id,
                                 role=eff_role, hop_depth=eff_hop)):
                continue
        tools.append(
            {
                "name": _mcp_wire_name(rec),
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
    task_kind: str | None = None,
    effect: str | None = None,
    include_schemas: bool = False,
    max_inline_schemas: int = MAX_INLINE_SCHEMA_ITEMS,
    modular_adapters_enabled: bool = False,
    default_allowed_modules: tuple[str, ...] | None = None,
    role_default_scopes: Mapping[str, tuple[str, ...]] | None = None,
    stage_kit_policy: Any = None,
    agent_id: str | None = None,
    task_id: str | None = None,
    session_id: str | None = None,
) -> dict[str, Any]:
    """Level-2 meta-method: 1-line index of allowed capabilities (optional inline schemas when <= max_inline_schemas)."""
    if task_kind is not None and (not isinstance(task_kind, str) or task_kind not in TASK_TOOLS):
        raise ContractHookRejection(-32602, "INVALID_TASK_KIND", "Unknown task_kind")
    if not isinstance(include_schemas, bool):
        raise ContractHookRejection(
            -32602,
            "INVALID_INCLUDE_SCHEMAS",
            "include_schemas must be a boolean",
        )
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

    scoped = _stage_scoped_checker(
        stage_kit_policy, agent_id, task_id, session_id, role=eff_role, hop_depth=eff_hop,
    )

    def _match(apply_task_kind: bool) -> tuple[list[dict[str, Any]], list[CapabilityRecord]]:
        found_items: list[dict[str, Any]] = []
        found_records: list[CapabilityRecord] = []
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
            if (
                apply_task_kind
                and task_kind is not None
                and rec.name_mapping.canonical_id not in TASK_TOOLS[task_kind]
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

            if stage_kit_policy is not None and agent_id is not None:
                mapping = rec.name_mapping
                if not (scoped(mapping.v6_mcp_name or mapping.canonical_id, module=rec.module,
                               canonical_id=mapping.canonical_id) if scoped else
                        stage_allows(stage_kit_policy, rec, agent_id, task_id, session_id,
                                     role=eff_role, hop_depth=eff_hop)):
                    continue
            found_records.append(rec)
            found_items.append(
                {
                    "canonical_id": rec.name_mapping.canonical_id,
                    "name": rec.name_mapping.v6_mcp_name or rec.name_mapping.canonical_id,
                    "module": rec.module,
                    "exposure": rec.exposure,
                    "effect": rec.effect.value,
                    "summary": _compact_summary(rec.description),
                }
            )
        return found_items, found_records

    items, matched_records = _match(apply_task_kind=True)
    widened_search = False
    if task_kind is not None and query_norm is not None and not items:
        items, matched_records = _match(apply_task_kind=False)
        if items:
            widened_search = True

    response: dict[str, Any] = {
        "catalog_version": catalog.catalog_version,
        "catalog_digest": eff_digest,
        "count": len(items),
        "items": items,
    }
    if widened_search:
        response["widened_search"] = True
        response["widened_from_task_kind"] = task_kind
    if include_schemas:
        limit = max(1, int(max_inline_schemas))
        if len(items) <= limit:
            for item, rec in zip(items, matched_records):
                item["schema_digest"] = rec.schema_digest
                item["input_schema"] = rec.input_schema
                item["limits"] = {
                    "default_timeout_s": rec.limits.default_timeout_s,
                    "max_timeout_s": rec.limits.max_timeout_s,
                }
            response["schemas_included"] = True
        else:
            response["schemas_included"] = False
            response["schemas_omitted_reason"] = (
                f"Matched {len(items)} capabilities (limit={limit}); "
                "narrow query/module filter or call mesh_capability_schema."
            )
    return response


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
    stage_kit_policy: Any = None,
    agent_id: str | None = None,
    task_id: str | None = None,
    session_id: str | None = None,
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

    if stage_kit_policy is not None and agent_id is not None:
        if not stage_allows(stage_kit_policy, rec, agent_id, task_id, session_id,
                            role=eff_role, hop_depth=eff_hop):
            raise ContractHookRejection(-32002, "STAGE_KIT_DENIED", "Kit excludes this capability")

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
    schema = cap.input_schema
    validator = _get_cached_validator(cap)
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
        prop_names = sorted(str(k) for k in schema.get("properties", {}))
        properties = ", ".join(prop_names)
        typo_hint = ""
        if isinstance(arguments, dict) and prop_names:
            unknown_keys = sorted(set(arguments.keys()) - set(prop_names) - {"_approval"})
            suggestions: list[str] = []
            for bad_key in unknown_keys[:3]:
                matches = difflib.get_close_matches(bad_key, prop_names, n=1, cutoff=0.6)
                if matches:
                    suggestions.append(f"{bad_key!r}->{matches[0]!r}")
            if suggestions:
                typo_hint = f" Did you mean: {', '.join(suggestions)}?"
        detail = ""
        if first is not None:
            err_path = ".".join(str(part) for part in first.absolute_path)
            raw_detail = f"{err_path}: {first.message}" if err_path else str(first.message)
            if len(raw_detail) > 200:
                raw_detail = raw_detail[:197] + "..."
            detail = f" Detail: {raw_detail}."
        example = _get_cached_example(cap)
        raise ContractHookRejection(
            -32602,
            "INPUT_SCHEMA_INVALID",
            f"Invalid arguments for {cap.name_mapping.canonical_id}. "
            f"Required [{required}]. Allowed properties [{properties}].{typo_hint}{detail} "
            f"Example: {example}",
        )


def inject_workspace_argument(
    cap: CapabilityRecord,
    arguments: dict[str, Any],
    *,
    worktree_path: str | None,
) -> dict[str, Any]:
    """Return arguments with validated worktree_path injected into 'workspace' when omitted."""
    if not worktree_path:
        return arguments
    props = cap.input_schema.get("properties")
    if not isinstance(props, Mapping) or "workspace" not in props:
        return arguments
    current = arguments.get("workspace")
    if isinstance(current, str) and current.strip():
        return arguments
    updated = dict(arguments)
    updated["workspace"] = worktree_path
    return updated


__all__ = [
    "build_compact_example",
    "capability_schema",
    "catalog_index",
    "clear_validator_cache",
    "dispatch_capability_handler",
    "get_exposed_tools_for_context",
    "inject_workspace_argument",
    "validate_modular_arguments",
]
