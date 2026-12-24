"""Capability set builders and normalization helpers for contract hooks."""

from __future__ import annotations

import hashlib
import os
import secrets
from collections.abc import Iterable
from typing import Any

from agent_mesh.hooks.contract_models import (
    CANCEL_CANONICAL_ID,
    VALID_CAPABILITY_MODULES,
    ContractHookRejection,
    _SAFE_TOKEN_RE,
)

from ..contracts.capability_catalog import CapabilityCatalog, EffectClass
from ..contracts.execution_contracts import CleanupState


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


MAX_INLINE_SCHEMA_ITEMS: int = 3


# Suggestions only. The caller still passes all scope, module and stage filters.
TASK_TOOLS = {
    "search": ("code.universal.search", "code.ast.search", "code.source.slice"),
    "symbol": ("code.ast.search", "code.lsp.navigate", "code.source.slice"),
    "test": ("workspace.fact.probe", "code.tests.run"),
    "review": ("code.anomaly.check", "config.anomaly.check", "sql.anomaly.check"),
    "edit": ("code.write.preview", "code.write.commit"),
    "sdk": ("code.sdk.search", "code.ai_sdk.search", "code.sdk.reuse_check"),
    "cad": ("cad.kompas.search", "cad.kompas.snapshot", "cad.kompas.assembly_tree"),
    "delegate": ("ops.cli.agent_bridge", "mesh.agent.handoff_envelope", "mesh.cli.anomaly_check"),
}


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
                "Compact 1-line index of allowed capabilities (filter by module, query, effect). "
                "When task_kind+query yields 0 matches, search widens across allowed capabilities "
                "with widened_search=true. "
                "Set include_schemas=true to inline input schemas when <= 3 items match."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "module": {"type": "string", "enum": sorted(VALID_CAPABILITY_MODULES)},
                    "task_kind": {"type": "string", "enum": sorted(TASK_TOOLS),
                                  "description": "Shortlist for one task. Omit for all allowed capabilities."},
                    "query": {"type": "string", "maxLength": 128},
                    "effect": {"type": "string", "enum": valid_effects},
                    "include_health": {"type": "boolean", "description": "Optional Shared MCP hints only."},
                    "include_schemas": {
                        "type": "boolean",
                        "default": False,
                        "description": (
                            f"Inline full input_schema and limits when <= {MAX_INLINE_SCHEMA_ITEMS} "
                            "capabilities match the filter."
                        ),
                    },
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


__all__ = [
    "build_wp2_enforce_capabilities",
    "build_wp4_production_enforce_capabilities",
    "operator_default_scopes_for_catalog",
    "wp4_production_enforce_requested",
]
