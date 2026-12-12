"""Federated Authority Bridge between router_v6 Agent Mesh and v7 Task Authority.

Target repo path: agent_mesh/authority_bridge.py
Supports:
- mode='off': pure v6 local authorization
- mode='shadow': v6 remains authoritative; v7 checked under bounded timeout with diff logging
- mode='enforce': v7 epoch and single-use permit redemption are mandatory (fail-closed)
"""

from __future__ import annotations

import logging
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Protocol

from .contracts.capability_catalog import CapabilityRecord, EffectClass
from .contracts.execution_contracts import (
    AuthorityMode,
    AuthorityPermit,
    PermitStatus,
    utc_now_iso,
)

logger = logging.getLogger(__name__)


class AuthorityBridgeError(RuntimeError):
    code: str = "AUTHORITY_ERROR"


class StaleEpochError(AuthorityBridgeError):
    code: str = "STALE_EPOCH"


class PermitReplayError(AuthorityBridgeError):
    code: str = "PERMIT_REPLAYED"


class PolicyDeniedError(AuthorityBridgeError):
    code: str = "POLICY_DENIED"


class AuthorityUnavailableError(AuthorityBridgeError):
    code: str = "AUTHORITY_UNAVAILABLE"


@dataclass(frozen=True, slots=True)
class AuthorityRequest:
    task_id: str
    attempt_id: str
    workspace_id: str
    principal_role: str
    principal_scopes: tuple[str, ...]
    capability: CapabilityRecord
    input_digest: str
    expected_epoch: int
    idempotency_key: str
    hop_depth: int = 0
    permit_id: str | None = None


@dataclass(frozen=True, slots=True)
class AuthorityDecision:
    allowed: bool
    authority_epoch: int
    authority_mode: AuthorityMode
    permit: AuthorityPermit | None = None
    reason_code: str = "ALLOW"
    shadow_diff: dict[str, Any] | None = None


class V7AuthorityClient(Protocol):
    """Transport-agnostic client interface for v7 task authority (HTTP/IPC/local)."""

    def get_current_epoch(self, workspace_id: str, *, timeout_s: float) -> int: ...

    def evaluate_policy(
        self,
        *,
        workspace_id: str,
        principal_role: str,
        principal_scopes: tuple[str, ...],
        canonical_id: str,
        schema_digest: str,
        input_digest: str,
        expected_epoch: int,
        timeout_s: float,
    ) -> tuple[bool, int, str]: ...

    def redeem_permit(
        self,
        *,
        permit_id: str,
        task_id: str,
        attempt_id: str,
        workspace_id: str,
        canonical_id: str,
        schema_digest: str,
        input_digest: str,
        expected_epoch: int,
        timeout_s: float,
    ) -> AuthorityPermit: ...


class InMemoryV7AuthorityStore:
    """Reference local/test v7 authority implementation with strict epoch & permit semantics."""

    def __init__(self, *, initial_epoch: int = 1, permit_ttl_s: float = 180.0) -> None:
        self._lock = threading.RLock()
        self._epochs: dict[str, int] = {}
        self._default_epoch = int(initial_epoch)
        self._permit_ttl_s = float(permit_ttl_s)
        self._permits: dict[str, AuthorityPermit] = {}

    def get_current_epoch(self, workspace_id: str, *, timeout_s: float = 1.0) -> int:
        with self._lock:
            return self._epochs.get(workspace_id, self._default_epoch)

    def bump_epoch(self, workspace_id: str) -> int:
        with self._lock:
            nxt = self._epochs.get(workspace_id, self._default_epoch) + 1
            self._epochs[workspace_id] = nxt
            return nxt

    def issue_permit(
        self,
        *,
        task_id: str,
        workspace_id: str,
        canonical_id: str,
        schema_digest: str,
        input_digest: str,
        ttl_s: float | None = None,
        authority_mode: AuthorityMode = AuthorityMode.ENFORCE,
    ) -> AuthorityPermit:
        with self._lock:
            epoch = self.get_current_epoch(workspace_id)
            now = datetime.now(timezone.utc)
            exp = now + timedelta(seconds=float(ttl_s or self._permit_ttl_s))
            permit = AuthorityPermit(
                permit_id=f"prm_{secrets.token_hex(12)}",
                task_id=task_id,
                canonical_id=canonical_id,
                schema_digest=schema_digest,
                input_digest=input_digest,
                workspace_id=workspace_id,
                authority_epoch=epoch,
                authority_mode=authority_mode,
                issuer="v7_task_authority",
                status=PermitStatus.ISSUED,
                issued_at_utc=now.isoformat(),
                expires_at_utc=exp.isoformat(),
            )
            self._permits[permit.permit_id] = permit
            return permit

    def evaluate_policy(
        self,
        *,
        workspace_id: str,
        principal_role: str,
        principal_scopes: tuple[str, ...],
        canonical_id: str,
        schema_digest: str,
        input_digest: str,
        expected_epoch: int,
        timeout_s: float = 1.0,
    ) -> tuple[bool, int, str]:
        with self._lock:
            current = self.get_current_epoch(workspace_id)
            if expected_epoch < current:
                return False, current, "STALE_EPOCH"
            if expected_epoch > current:
                return False, current, "FUTURE_EPOCH_INVALID"
            return True, current, "ALLOW"

    def redeem_permit(
        self,
        *,
        permit_id: str,
        task_id: str,
        attempt_id: str,
        workspace_id: str,
        canonical_id: str,
        schema_digest: str,
        input_digest: str,
        expected_epoch: int,
        timeout_s: float = 1.0,
    ) -> AuthorityPermit:
        with self._lock:
            current = self.get_current_epoch(workspace_id)
            if expected_epoch != current:
                raise StaleEpochError(
                    f"expected_epoch={expected_epoch} != current_epoch={current}"
                )
            permit = self._permits.get(permit_id)
            if permit is None:
                raise PolicyDeniedError(f"Unknown permit_id: {permit_id}")
            if (
                permit.workspace_id != workspace_id
                or permit.task_id != task_id
                or permit.canonical_id != canonical_id
                or permit.schema_digest != schema_digest
                or permit.input_digest != input_digest
            ):
                raise PolicyDeniedError("Permit binding mismatch (candidate/input/schema tampered)")
            if permit.authority_mode != AuthorityMode.ENFORCE:
                raise PolicyDeniedError("Shadow permits cannot be redeemed under ENFORCE mode")
            if permit.authority_epoch < current:
                raise StaleEpochError("Permit bound to superseded authority_epoch")
            if permit.status == PermitStatus.REVOKED:
                raise PolicyDeniedError("Permit was revoked")
            if permit.status == PermitStatus.REDEEMED:
                # Idempotent retry for the exact same attempt is allowed;
                # any other attempt_id is a strict replay violation.
                if permit.redeemed_attempt_id == attempt_id:
                    return permit
                raise PermitReplayError(
                    f"Permit {permit_id} already redeemed by attempt {permit.redeemed_attempt_id}"
                )
            if permit.is_expired():
                expired = permit.model_copy(update={"status": PermitStatus.EXPIRED})
                self._permits[permit_id] = expired
                raise PolicyDeniedError("Permit expired")

            redeemed = permit.model_copy(
                update={
                    "status": PermitStatus.REDEEMED,
                    "redeemed_attempt_id": attempt_id,
                    "redeemed_at_utc": utc_now_iso(),
                }
            )
            self._permits[permit_id] = redeemed
            return redeemed


_UNSET = object()


@dataclass(frozen=True, slots=True)
class _AuthorityBridgeSnapshot:
    mode: AuthorityMode
    enforce_capabilities: frozenset[str] | None
    v7_client: V7AuthorityClient | None


class MeshV7AuthorityBridge:
    """Authorizes capability calls across router_v6 local policy and v7 task authority."""

    def __init__(
        self,
        *,
        mode: AuthorityMode = AuthorityMode.SHADOW,
        v7_client: V7AuthorityClient | None = None,
        enforce_capabilities: frozenset[str] | None = None,
        shadow_timeout_s: float = 0.15,
        enforce_timeout_s: float = 2.0,
        circuit_breaker_threshold: int = 5,
        circuit_breaker_cooldown_s: float = 30.0,
    ) -> None:
        self._lock = threading.RLock()
        self._policy_snapshot = _AuthorityBridgeSnapshot(
            mode=mode,
            enforce_capabilities=enforce_capabilities,
            v7_client=v7_client,
        )
        self._on_snapshot_mutated: Callable[[_AuthorityBridgeSnapshot], None] | None = None
        self.shadow_timeout_s = float(shadow_timeout_s)
        self.enforce_timeout_s = float(enforce_timeout_s)
        self._cb_threshold = int(circuit_breaker_threshold)
        self._cb_cooldown_s = float(circuit_breaker_cooldown_s)
        self._consecutive_shadow_errors = 0
        self._cb_open_until_mono = 0.0

    @property
    def mode(self) -> AuthorityMode:
        return self._policy_snapshot.mode

    @mode.setter
    def mode(self, value: AuthorityMode) -> None:
        with self._lock:
            cur = self._policy_snapshot
            nxt = _AuthorityBridgeSnapshot(
                mode=value,
                enforce_capabilities=cur.enforce_capabilities,
                v7_client=cur.v7_client,
            )
            self._policy_snapshot = nxt
            cb = self._on_snapshot_mutated
        if cb is not None:
            cb(nxt)

    @property
    def enforce_capabilities(self) -> frozenset[str] | None:
        return self._policy_snapshot.enforce_capabilities

    @enforce_capabilities.setter
    def enforce_capabilities(self, value: frozenset[str] | None) -> None:
        with self._lock:
            cur = self._policy_snapshot
            nxt = _AuthorityBridgeSnapshot(
                mode=cur.mode,
                enforce_capabilities=value,
                v7_client=cur.v7_client,
            )
            self._policy_snapshot = nxt
            cb = self._on_snapshot_mutated
        if cb is not None:
            cb(nxt)

    @property
    def v7_client(self) -> V7AuthorityClient | None:
        return self._policy_snapshot.v7_client

    @v7_client.setter
    def v7_client(self, value: V7AuthorityClient | None) -> None:
        with self._lock:
            cur = self._policy_snapshot
            nxt = _AuthorityBridgeSnapshot(
                mode=cur.mode,
                enforce_capabilities=cur.enforce_capabilities,
                v7_client=value,
            )
            self._policy_snapshot = nxt
            cb = self._on_snapshot_mutated
        if cb is not None:
            cb(nxt)

    def policy_snapshot(self) -> _AuthorityBridgeSnapshot:
        return self._policy_snapshot

    def swap_policy_snapshot(
        self,
        *,
        mode: AuthorityMode,
        enforce_capabilities: frozenset[str] | None,
        v7_client: V7AuthorityClient | None,
    ) -> _AuthorityBridgeSnapshot:
        with self._lock:
            nxt = _AuthorityBridgeSnapshot(
                mode=mode,
                enforce_capabilities=enforce_capabilities,
                v7_client=v7_client,
            )
            self._policy_snapshot = nxt
            return nxt

    def _effective_mode(
        self,
        canonical_id: str,
        *,
        policy_snapshot: _AuthorityBridgeSnapshot | None = None,
    ) -> AuthorityMode:
        snap = policy_snapshot if policy_snapshot is not None else self._policy_snapshot
        if snap.mode != AuthorityMode.ENFORCE:
            return snap.mode
        if snap.enforce_capabilities is not None and canonical_id not in snap.enforce_capabilities:
            return AuthorityMode.SHADOW
        return AuthorityMode.ENFORCE

    def _evaluate_v6_local(self, req: AuthorityRequest) -> tuple[bool, str]:
        cap = req.capability
        if cap.effect == EffectClass.DISABLED:
            return False, "CAPABILITY_DISABLED_POLICY"
        if req.hop_depth > 0 and not cap.principal_scope.leaf_allowed:
            return False, "MK4_LEAF_FORBIDDEN"
        if req.principal_role not in cap.principal_scope.allowed_roles:
            return False, "ROLE_FORBIDDEN"
        missing = set(cap.principal_scope.required_scopes) - set(req.principal_scopes)
        if missing:
            return False, f"MISSING_SCOPES:{','.join(sorted(missing))}"
        if cap.principal_scope.requires_permit and not req.permit_id:
            return False, "PERMIT_REQUIRED"
        return True, "ALLOW"

    def authorize(
        self,
        req: AuthorityRequest,
        *,
        policy_snapshot: _AuthorityBridgeSnapshot | None = None,
    ) -> AuthorityDecision:
        snap = policy_snapshot if policy_snapshot is not None else self._policy_snapshot
        v6_ok, v6_reason = self._evaluate_v6_local(req)
        eff_mode = self._effective_mode(
            req.capability.name_mapping.canonical_id,
            policy_snapshot=snap,
        )

        if not v6_ok:
            # v6 local safety invariants (MK4, scopes, disabled stubs) always fail-closed.
            raise PolicyDeniedError(v6_reason)

        if eff_mode == AuthorityMode.OFF:
            return AuthorityDecision(
                allowed=True,
                authority_epoch=req.expected_epoch,
                authority_mode=AuthorityMode.OFF,
                reason_code="ALLOW_V6_ONLY",
            )

        if eff_mode == AuthorityMode.SHADOW:
            shadow_diff = self._run_shadow_check(
                req,
                v6_ok=v6_ok,
                v6_reason=v6_reason,
                v7_client=snap.v7_client,
            )
            return AuthorityDecision(
                allowed=True,
                authority_epoch=req.expected_epoch,
                authority_mode=AuthorityMode.SHADOW,
                reason_code="ALLOW_V6_SHADOW",
                shadow_diff=shadow_diff,
            )

        # ENFORCE mode: fail-closed if v7 is missing or unreachable.
        client = snap.v7_client
        if client is None:
            raise AuthorityUnavailableError("v7_client is not configured for enforce mode")

        try:
            allowed, v7_epoch, reason = client.evaluate_policy(
                workspace_id=req.workspace_id,
                principal_role=req.principal_role,
                principal_scopes=req.principal_scopes,
                canonical_id=req.capability.name_mapping.canonical_id,
                schema_digest=req.capability.schema_digest or "",
                input_digest=req.input_digest,
                expected_epoch=req.expected_epoch,
                timeout_s=self.enforce_timeout_s,
            )
        except AuthorityBridgeError:
            raise
        except Exception as exc:
            raise AuthorityUnavailableError(f"v7 evaluate_policy failed: {exc}") from exc

        if not allowed:
            if reason == "STALE_EPOCH":
                raise StaleEpochError(f"v7 rejected stale epoch {req.expected_epoch} (current={v7_epoch})")
            raise PolicyDeniedError(f"v7 denied policy: {reason}")

        redeemed_permit: AuthorityPermit | None = None
        if req.capability.principal_scope.requires_permit:
            assert req.permit_id is not None
            try:
                redeemed_permit = client.redeem_permit(
                    permit_id=req.permit_id,
                    task_id=req.task_id,
                    attempt_id=req.attempt_id,
                    workspace_id=req.workspace_id,
                    canonical_id=req.capability.name_mapping.canonical_id,
                    schema_digest=req.capability.schema_digest or "",
                    input_digest=req.input_digest,
                    expected_epoch=v7_epoch,
                    timeout_s=self.enforce_timeout_s,
                )
            except AuthorityBridgeError:
                raise
            except Exception as exc:
                raise AuthorityUnavailableError(f"v7 redeem_permit failed: {exc}") from exc
            if redeemed_permit.authority_mode != AuthorityMode.ENFORCE:
                raise PolicyDeniedError("Permit authority_mode must be 'enforce'")

        return AuthorityDecision(
            allowed=True,
            authority_epoch=v7_epoch,
            authority_mode=AuthorityMode.ENFORCE,
            permit=redeemed_permit,
            reason_code="ALLOW_V7_ENFORCED",
        )

    def _run_shadow_check(
        self,
        req: AuthorityRequest,
        *,
        v6_ok: bool,
        v6_reason: str,
        v7_client: Any = _UNSET,
    ) -> dict[str, Any]:
        client: V7AuthorityClient | None = (
            self._policy_snapshot.v7_client if v7_client is _UNSET else v7_client
        )
        if client is None:
            return {"status": "SKIPPED_NO_CLIENT", "match": None}

        now_mono = time.monotonic()
        with self._lock:
            if now_mono < self._cb_open_until_mono:
                return {"status": "CIRCUIT_OPEN", "match": None}

        started = time.perf_counter()
        try:
            v7_ok, v7_epoch, v7_reason = client.evaluate_policy(
                workspace_id=req.workspace_id,
                principal_role=req.principal_role,
                principal_scopes=req.principal_scopes,
                canonical_id=req.capability.name_mapping.canonical_id,
                schema_digest=req.capability.schema_digest or "",
                input_digest=req.input_digest,
                expected_epoch=req.expected_epoch,
                timeout_s=self.shadow_timeout_s,
            )
            elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
            with self._lock:
                self._consecutive_shadow_errors = 0
            return {
                "status": "OK",
                "elapsed_ms": elapsed_ms,
                "v6_allowed": v6_ok,
                "v6_reason": v6_reason,
                "v7_allowed": v7_ok,
                "v7_reason": v7_reason,
                "v7_epoch": v7_epoch,
                "match": (v6_ok == v7_ok) and (req.expected_epoch == v7_epoch),
            }
        except Exception as exc:
            elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
            logger.warning("v7 shadow check error (non-blocking in shadow): %s", exc)
            with self._lock:
                self._consecutive_shadow_errors += 1
                if self._consecutive_shadow_errors >= self._cb_threshold:
                    self._cb_open_until_mono = time.monotonic() + self._cb_cooldown_s
            return {
                "status": "UNREACHABLE",
                "elapsed_ms": elapsed_ms,
                "error": f"{type(exc).__name__}: {exc}",
                "match": False,
            }
