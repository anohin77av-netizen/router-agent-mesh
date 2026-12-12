"""Deterministic outcome classification for Execution Attempts (Python 3.11+).

Separates confirmed cancel, stop unknown, transport error, policy denial,
and incomplete evidence so exit_code == 0 never closes a task by itself.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class FailureClass(str, Enum):
    NONE = "NONE"
    CANCELED_CONFIRMED = "CANCELED_CONFIRMED"
    STOP_UNKNOWN = "STOP_UNKNOWN"
    TRANSPORT_ERROR = "TRANSPORT_ERROR"
    BACKEND_UNAVAILABLE = "BACKEND_UNAVAILABLE"
    POLICY_DENIED = "POLICY_DENIED"
    STALE_EPOCH = "STALE_EPOCH"
    STALE_ARTIFACT = "STALE_ARTIFACT"
    EVIDENCE_INCOMPLETE = "EVIDENCE_INCOMPLETE"
    VERIFICATION_FAILED = "VERIFICATION_FAILED"


@dataclass(frozen=True, slots=True)
class AttemptObservation:
    """Raw facts gathered from AuthorityBridge, Supervisor, Transport, and Verifier."""

    policy_denied: bool = False
    stale_epoch: bool = False
    transport_error: bool = False
    cancel_requested: bool = False
    stop_confirmed: bool = False
    complete_tree: bool = False
    cleanup_state: str = "UNKNOWN"
    require_cleanup_proof: bool = True
    require_independent_verifier: bool = False
    verifier_verdict: str | None = None
    missing_evidence_fields: tuple[str, ...] = ()
    raw_exit_code: int | None = None
    backend_unavailable: bool = False


def classify_attempt_outcome(obs: AttemptObservation) -> tuple[FailureClass, bool]:
    """Return (failure_class, can_close_task_as_accepted).

    Priority is strictly fail-closed:
    policy/epoch -> stop_unknown -> confirmed_cancel -> transport -> evidence -> verifier.
    """
    if obs.stale_epoch:
        return FailureClass.STALE_EPOCH, False
    if obs.policy_denied:
        return FailureClass.POLICY_DENIED, False

    cleanup_ok = (not obs.require_cleanup_proof) or (
        obs.cleanup_state == "VERIFIED" and obs.complete_tree
    )

    if obs.cancel_requested:
        if obs.stop_confirmed and cleanup_ok:
            return FailureClass.CANCELED_CONFIRMED, False
        return FailureClass.STOP_UNKNOWN, False

    if obs.backend_unavailable:
        return FailureClass.BACKEND_UNAVAILABLE, False

    if obs.transport_error:
        if obs.require_cleanup_proof and not cleanup_ok:
            return FailureClass.STOP_UNKNOWN, False
        return FailureClass.TRANSPORT_ERROR, False

    if obs.require_cleanup_proof and not cleanup_ok:
        return FailureClass.STOP_UNKNOWN, False

    if obs.missing_evidence_fields:
        return FailureClass.EVIDENCE_INCOMPLETE, False

    if obs.verifier_verdict == "STALE":
        return FailureClass.STALE_ARTIFACT, False

    if obs.require_independent_verifier:
        if obs.verifier_verdict is None or obs.verifier_verdict == "INCOMPLETE":
            return FailureClass.EVIDENCE_INCOMPLETE, False
        if obs.verifier_verdict != "PASS":
            return FailureClass.VERIFICATION_FAILED, False

    if obs.raw_exit_code not in (None, 0):
        return FailureClass.VERIFICATION_FAILED, False

    return FailureClass.NONE, True
