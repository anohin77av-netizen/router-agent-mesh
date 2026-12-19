"""IdempotencyReplayMixin for the gateway contract hook."""

from __future__ import annotations

import threading
from collections.abc import Mapping
from typing import Any
from agent_mesh.hooks.contract_models import (
    ContractDispatchContext as ContractDispatchContext,
    ContractHookRejection as ContractHookRejection,
    _PolicyRuntimeSnapshot as _PolicyRuntimeSnapshot,
)
from ..hooks.contract_scope import idempotency_stripe_lock as _idempotency_stripe_lock_impl
from ..authority_bridge import (
    AuthorityBridgeError,
    AuthorityDecision,
    AuthorityRequest,
    MeshV7AuthorityBridge,
)
from ..contracts.capability_catalog import CapabilityRecord
from ..contracts.execution_contracts import AuthorityMode, PermitStatus


class IdempotencyReplayMixin:
    def _idempotency_stripe_lock(self, workspace_id: str, idempotency_key: str) -> threading.Lock:
        return _idempotency_stripe_lock_impl(self._idem_stripes, workspace_id, idempotency_key)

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
