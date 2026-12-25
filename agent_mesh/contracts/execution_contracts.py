"""Core execution, authority, and evidence contracts (Pydantic v2, Python 3.11+).

Target repo path: agent_mesh/contracts/execution_contracts.py
Companion module: agent_mesh/contracts/capability_catalog.py (CapabilityRecord)
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .capability_catalog import CapabilityRecord, EffectClass, SessionMode

_SHA256_RE = r"^[0-9a-f]{64}$"
_NONCE_RE = r"^[a-zA-Z0-9_-]{16,64}$"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def canonical_json_bytes(payload: Any) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")


def sha256_canonical(payload: Any) -> str:
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()


class AuthorityMode(str, Enum):
    OFF = "off"
    SHADOW = "shadow"
    ENFORCE = "enforce"


class PermitStatus(str, Enum):
    ISSUED = "ISSUED"
    REDEEMED = "REDEEMED"
    REVOKED = "REVOKED"
    EXPIRED = "EXPIRED"


class CleanupState(str, Enum):
    NOT_APPLICABLE = "NOT_APPLICABLE"
    PENDING = "PENDING"
    VERIFIED = "VERIFIED"
    QUARANTINED = "QUARANTINED"
    UNKNOWN = "UNKNOWN"


class AuthorityPermit(BaseModel):
    """Single-use, epoch-bound authorization token for privileged operations."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    permit_id: str = Field(..., min_length=8, max_length=128)
    task_id: str = Field(..., min_length=4, max_length=128)
    canonical_id: str = Field(..., min_length=5, max_length=96)
    schema_digest: str = Field(..., pattern=_SHA256_RE)
    input_digest: str = Field(..., pattern=_SHA256_RE)
    workspace_id: str = Field(..., min_length=1, max_length=128)
    authority_epoch: int = Field(..., ge=1)
    authority_mode: AuthorityMode
    issuer: str = Field(..., min_length=2, max_length=64)
    status: PermitStatus = PermitStatus.ISSUED
    redeemed_attempt_id: str | None = Field(default=None, max_length=128)
    issued_at_utc: str = Field(default_factory=utc_now_iso)
    expires_at_utc: str
    redeemed_at_utc: str | None = None

    def is_expired(self, now: datetime | None = None) -> bool:
        ref = now or datetime.now(timezone.utc)
        exp = datetime.fromisoformat(self.expires_at_utc)
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        return ref >= exp


class ExecutionAttemptEnvelope(BaseModel):
    """Immutable execution envelope linking task, attempt, authority, and workspace."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    task_id: str = Field(..., min_length=4, max_length=128)
    attempt_id: str = Field(..., min_length=4, max_length=128)
    attempt_seq: int = Field(..., ge=1)
    attempt_nonce: str = Field(..., pattern=_NONCE_RE)
    idempotency_key: str = Field(..., min_length=1, max_length=128)
    correlation_id: str = Field(..., min_length=4, max_length=128)
    parent_task_id: str | None = Field(default=None, max_length=128)
    hop_depth: int = Field(default=0, ge=0, le=16)
    hop_signature: str = Field(..., min_length=16, max_length=256)

    principal_role: str = Field(..., min_length=2, max_length=64)
    principal_scopes: tuple[str, ...] = Field(default=())
    source_surface: str = Field(..., min_length=2, max_length=64)
    workspace_id: str = Field(..., min_length=1, max_length=128)
    worktree_path: str | None = Field(default=None, max_length=247)
    base_git_head: str | None = Field(default=None, pattern=r"^[0-9a-f]{40}$")

    requested_name: str = Field(..., min_length=1, max_length=128)
    canonical_id: str = Field(..., min_length=5, max_length=96)
    schema_digest: str = Field(..., pattern=_SHA256_RE)
    input_digest: str = Field(..., pattern=_SHA256_RE)
    effect: EffectClass
    session_mode: SessionMode

    authority_epoch: int = Field(..., ge=1)
    permit_id: str | None = Field(default=None, max_length=128)
    deadline_s: float = Field(..., gt=0.0, le=3600.0)
    created_at_utc: str = Field(default_factory=utc_now_iso)

    @property
    def job_name(self) -> str:
        return f"Local\\RouterAgentMesh_{self.attempt_nonce}"

    @model_validator(mode="after")
    def _validate_envelope_invariants(self) -> ExecutionAttemptEnvelope:
        if self.effect == EffectClass.WRITE_TWO_STEP and not self.permit_id:
            raise ValueError("write_two_step envelope must include a non-empty permit_id")
        if self.effect == EffectClass.WRITE_TWO_STEP and not self.worktree_path:
            raise ValueError("write_two_step envelope must be bound to an isolated worktree_path")
        return self

    def validate_against_capability(self, cap: CapabilityRecord) -> None:
        if cap.name_mapping.canonical_id != self.canonical_id:
            raise ValueError("canonical_id mismatch against CapabilityRecord")
        if cap.schema_digest != self.schema_digest:
            raise ValueError("schema_digest mismatch against CapabilityRecord")
        if self.session_mode not in cap.session_modes.supported:
            raise ValueError(f"UNSUPPORTED_SESSION_MODE: {self.session_mode.value}")
        if self.deadline_s > cap.limits.max_timeout_s:
            raise ValueError(
                f"deadline_s={self.deadline_s} exceeds max_timeout_s={cap.limits.max_timeout_s}"
            )
        if self.hop_depth > 0 and not cap.principal_scope.leaf_allowed:
            raise PermissionError(f"MK4_LEAF_FORBIDDEN: {self.canonical_id}")
        if self.principal_role not in cap.principal_scope.allowed_roles:
            raise PermissionError(f"ROLE_FORBIDDEN: {self.principal_role}")
        missing_scopes = set(cap.principal_scope.required_scopes) - set(self.principal_scopes)
        if missing_scopes:
            raise PermissionError(f"MISSING_SCOPES: {sorted(missing_scopes)}")
        if cap.principal_scope.requires_permit and not self.permit_id:
            raise PermissionError(f"PERMIT_REQUIRED: {self.canonical_id}")


class GpuProfileProof(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    execution_provider_actual: Literal[
        "TensorrtExecutionProvider",
        "CUDAExecutionProvider",
        "DmlExecutionProvider",
        "CPUExecutionProvider",
    ]
    cuda_kernel_ms: float = Field(..., ge=0.0)
    host_wall_ms: float = Field(..., ge=0.0)
    peak_vram_mb: float = Field(..., ge=0.0)
    profiler_source: Literal[
        "nvml_and_ort_profile",
        "torch_profiler",
        "onnxruntime_dml_profile",
        "nsys_export",
        "cpu_only_none",
    ]

    @model_validator(mode="after")
    def _verify_gpu_claim(self) -> GpuProfileProof:
        if self.execution_provider_actual in {
            "TensorrtExecutionProvider",
            "CUDAExecutionProvider",
            "DmlExecutionProvider",
        }:
            if self.cuda_kernel_ms <= 0.0 or self.profiler_source == "cpu_only_none":
                raise ValueError(
                    "EVIDENCE_INCOMPLETE: GPU provider claimed without positive device kernel profile"
                )
        return self


class EvidenceReceipt(BaseModel):
    """Tamper-evident receipt required to close or audit any task attempt."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    receipt_id: str = Field(..., min_length=8, max_length=128)
    task_id: str = Field(..., min_length=4, max_length=128)
    attempt_id: str = Field(..., min_length=4, max_length=128)
    requested_name: str = Field(..., min_length=1, max_length=128)
    canonical_id: str = Field(..., min_length=5, max_length=96)
    schema_digest: str = Field(..., pattern=_SHA256_RE)
    input_digest: str = Field(..., pattern=_SHA256_RE)
    output_digest: str = Field(..., pattern=_SHA256_RE)
    authority_epoch: int = Field(..., ge=1)
    permit_id: str | None = None

    outcome: str = Field(..., min_length=2, max_length=64)
    cleanup_state: CleanupState
    stop_confirmed: bool
    complete_tree: bool
    raw_exit_code: int | None = None

    candidate_sha256: str | None = Field(default=None, pattern=_SHA256_RE)
    manifest_sha256: str | None = Field(default=None, pattern=_SHA256_RE)
    artifact_digest: str | None = Field(default=None, pattern=_SHA256_RE)
    verifier_verdict: Literal["PASS", "FAIL", "STALE", "INCOMPLETE"] | None = None
    verifier_digest: str | None = Field(default=None, pattern=_SHA256_RE)

    fallback_used: bool = False
    fallback_reason: str | None = None
    gpu_profile_proof: GpuProfileProof | None = None
    shadow_diff: dict[str, Any] | None = None
    replayed: bool = False
    created_at_utc: str = Field(default_factory=utc_now_iso)
    receipt_sha256: str | None = Field(default=None, pattern=_SHA256_RE)

    @field_validator("fallback_reason")
    @classmethod
    def _clean_reason(cls, value: str | None) -> str | None:
        return value.strip() if isinstance(value, str) else value

    @model_validator(mode="after")
    def _seal_and_verify_receipt(self) -> EvidenceReceipt:
        if self.fallback_used and not self.fallback_reason:
            raise ValueError("fallback_used=True requires explicit fallback_reason")
        material = self.model_dump(exclude={"receipt_sha256", "replayed"}, mode="json")
        expected = sha256_canonical(material)
        if self.receipt_sha256 is None:
            object.__setattr__(self, "receipt_sha256", expected)
        elif self.receipt_sha256 != expected:
            raise ValueError("receipt_sha256 integrity verification failed")
        return self
