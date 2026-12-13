"""Scope enforcement, exposure policy, idempotency locks, and ledger mirroring."""

from __future__ import annotations

import hashlib
import threading
from collections.abc import Mapping, Sequence
from typing import Any

from ..contracts.capability_catalog import CapabilityCatalog, CapabilityRecord
from ..contracts.execution_contracts import AuthorityMode, AuthorityPermit, utc_now_iso
from ..storage.ledger_init import ExecutionLedgerStore
from .contract_builders import _normalize_scopes
from .contract_models import (
    BREAK_GLASS_CANCEL_REASON,
    CANCEL_CANONICAL_ID,
    ContractHookRejection,
    _DEFAULT_CANCEL_CAPABILITY,
)


def idempotency_stripe_lock(
    stripes: Sequence[threading.Lock],
    workspace_id: str,
    idempotency_key: str,
) -> threading.Lock:
    if not stripes:
        raise ValueError("stripes must be a non-empty sequence of locks")
    digest = hashlib.blake2b(
        f"{workspace_id}\x00{idempotency_key}".encode("utf-8"),
        digest_size=2,
    ).digest()
    idx = int.from_bytes(digest, "big") % len(stripes)
    return stripes[idx]


def effective_scopes(
    role: str,
    scopes: Any,
    *,
    role_default_scopes: Mapping[str, tuple[str, ...]] | None = None,
    hop_depth: int = 0,
) -> tuple[str, ...]:
    merged = set(_normalize_scopes(scopes))
    if int(hop_depth or 0) == 0 and role_default_scopes:
        merged.update(role_default_scopes.get(role, ()))
    return tuple(sorted(merged))


def resolve_cancel_capability(catalog: CapabilityCatalog) -> CapabilityRecord:
    try:
        return catalog.resolve(CANCEL_CANONICAL_ID)
    except KeyError:
        return _DEFAULT_CANCEL_CAPABILITY


def can_access_operator_tool(
    cap: CapabilityRecord,
    role: str,
    hop_depth: int,
    *,
    modular_adapters_enabled: bool = False,
) -> bool:
    return hop_depth == 0 and (
        role == "operator"
        or (
            bool(modular_adapters_enabled)
            and role == "orchestrator"
            and role in cap.principal_scope.allowed_roles
        )
    )


def enforce_exposure_and_modules(
    cap: CapabilityRecord,
    *,
    principal_role: str,
    hop_depth: int,
    allowed_modules: tuple[str, ...] | None,
    modular_adapters_enabled: bool = False,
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
    if cap.exposure == "operator_only" and not can_access_operator_tool(
        cap,
        principal_role,
        hop_depth,
        modular_adapters_enabled=modular_adapters_enabled,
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


def record_break_glass_audit(
    ledger: ExecutionLedgerStore,
    *,
    task_id: str,
    from_state: str | None,
    to_state: str,
    actor: str,
    authority_epoch: int,
    correlation_id: str,
) -> None:
    now = utc_now_iso()
    with ledger._write_tx() as conn:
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


def mirror_permit_to_ledger(
    ledger: ExecutionLedgerStore,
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

    with ledger._write_tx() as conn:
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
                    WHEN authority_permits.authority_mode = 'shadow'
                         AND excluded.authority_mode = 'enforce'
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


__all__ = [
    "can_access_operator_tool",
    "effective_scopes",
    "enforce_exposure_and_modules",
    "idempotency_stripe_lock",
    "mirror_permit_to_ledger",
    "record_break_glass_audit",
    "resolve_cancel_capability",
]
