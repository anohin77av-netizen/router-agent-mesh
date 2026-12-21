"""Unified Capability Catalog contracts (Pydantic v2) for router_v6 <-> v7.

Target repo path: agent_mesh/contracts/capability_catalog.py
Python: 3.11+, Pydantic: 2.x
"""

from __future__ import annotations

import hashlib
import json
import re
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_CANONICAL_ID_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){2,4}$")
_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class EffectClass(str, Enum):
    READ_ONLY = "read_only"
    EXECUTE = "execute"
    STAGED_PREVIEW = "staged_preview"
    WRITE_TWO_STEP = "write_two_step"
    QUARANTINE_ARTIFACT = "quarantine_artifact"
    CONTROL_CANCEL = "control_cancel"
    DISABLED = "disabled"


class ResourceClass(str, Enum):
    CPU_LIGHT = "cpu_light"
    IO_WORKSPACE = "io_workspace"
    CLI_SLOT = "cli_slot"
    KOMPAS_SINGLE_INSTANCE = "kompas_single_instance"
    GPU_COMPUTE = "gpu_compute"
    UI_DESKTOP_LEASE = "ui_desktop_lease"
    GDRIVE_SYNC = "gdrive_sync"


class SessionMode(str, Enum):
    STATELESS_RPC = "stateless_rpc"
    NATIVE_ACP = "native_acp"
    ACP_EMULATED = "acp_emulated"
    ADDRESSED_QUEUE = "addressed_queue"
    FILE_INBOX = "file_inbox"


class BackendKind(str, Enum):
    LOCAL_INDEX = "local_index"
    HTTP_MCP_STATELESS = "http_mcp_stateless"
    WIN32_NAMED_PIPE = "win32_named_pipe"
    HEADLESS_CLI = "headless_cli"
    ACP_SESSION = "acp_session"
    GPU_WORKER = "gpu_worker"
    GDRIVE_INBOX = "gdrive_inbox"
    V7_RPC = "v7_rpc"
    DISABLED_STUB = "disabled_stub"


class VerificationStatus(str, Enum):
    PROJECTED = "projected"
    UNVERIFIED_CURRENT_SESSION = "unverified_current_session"
    VERIFIED_LIVE = "verified_live"


class FallbackPolicy(str, Enum):
    NONE_FAIL_CLOSED = "none_fail_closed"
    CPU_FALLBACK = "cpu_fallback"
    PLANE_A_FALLBACK = "plane_a_fallback"
    MANUAL_QUARANTINE = "manual_quarantine"


class ParityMode(str, Enum):
    NATIVE_PARITY = "native_parity"
    PROXY_PASSTHROUGH = "proxy_passthrough"
    ALIAS_OR_STUB = "alias_or_stub"
    UNSUPPORTED_FAIL_CLOSED = "unsupported_fail_closed"


CapabilityModule = Literal[
    "code_read",
    "code_verify",
    "code_edit",
    "cad_kompas",
    "data_sql_web",
    "ops_desktop",
]
CapabilityExposure = Literal["eager", "on_demand", "pipeline_only", "operator_only"]
DEFAULT_MAX_INLINE_BYTES: int = 8192


class NameMapping(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    canonical_id: str = Field(..., description="Canonical dotted capability ID")
    v6_mcp_name: str | None = Field(default=None, min_length=1, max_length=128)
    v6_a2a_skill_id: str | None = Field(default=None, min_length=1, max_length=128)
    v7_capability_name: str | None = Field(default=None, min_length=1, max_length=128)
    aliases: tuple[str, ...] = Field(default=())
    deprecated_aliases: tuple[str, ...] = Field(default=())

    @field_validator("canonical_id")
    @classmethod
    def _validate_canonical_id(cls, value: str) -> str:
        if not _CANONICAL_ID_RE.fullmatch(value):
            raise ValueError(
                "canonical_id must match dotted snake_case (3-5 segments), "
                f"got: {value!r}"
            )
        return value


class BackendSpec(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: BackendKind
    endpoint_ref: str = Field(..., min_length=1, max_length=256)
    plane: str | None = Field(default=None, max_length=64)
    stateless: bool = True
    availability_status: VerificationStatus = VerificationStatus.UNVERIFIED_CURRENT_SESSION


class PrincipalScopeSpec(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    allowed_roles: tuple[str, ...] = Field(..., min_length=1)
    required_scopes: tuple[str, ...] = Field(default=())
    leaf_allowed: bool = Field(
        default=False,
        description="MK4 invariant: False blocks invocation from leaf CLI contexts.",
    )
    requires_permit: bool = False
    two_step_required: bool = False
    workspace_scoped: bool = True


class LimitSpec(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    default_timeout_s: float = Field(..., gt=0.0, le=3600.0)
    max_timeout_s: float = Field(..., gt=0.0, le=3600.0)
    max_payload_bytes: int = Field(..., ge=1024, le=104_857_600)
    max_concurrency: int = Field(..., ge=1, le=64)
    queue_wait_s: float = Field(default=15.0, ge=0.0, le=600.0)
    single_instance_lock_id: str | None = Field(default=None, max_length=128)
    vram_limit_mb: int | None = Field(default=None, ge=256, le=65536)
    calibration_status: Literal["target", "hypothesis", "measured"] = "target"

    @model_validator(mode="after")
    def _check_timeout_order(self) -> LimitSpec:
        if self.default_timeout_s > self.max_timeout_s:
            raise ValueError("default_timeout_s cannot exceed max_timeout_s")
        return self


class SessionModeSpec(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    supported: tuple[SessionMode, ...] = Field(..., min_length=1)
    default: SessionMode

    @model_validator(mode="after")
    def _check_default_in_supported(self) -> SessionModeSpec:
        if self.default not in self.supported:
            raise ValueError("default session mode must be listed in supported")
        return self


class FallbackSpec(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    policy: FallbackPolicy = FallbackPolicy.NONE_FAIL_CLOSED
    target_capability_id: str | None = None
    allowed_reasons: tuple[str, ...] = Field(default=())
    require_explicit_flag: bool = False
    record_in_receipt: bool = True

    @model_validator(mode="after")
    def _check_fallback_consistency(self) -> FallbackSpec:
        if self.policy != FallbackPolicy.NONE_FAIL_CLOSED and not self.allowed_reasons:
            raise ValueError("non-fail-closed fallback must declare allowed_reasons")
        return self


class EvidenceProfile(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    profile_id: str = Field(..., min_length=3, max_length=64)
    required_fields: tuple[str, ...] = Field(
        default=(
            "task_id",
            "attempt_id",
            "canonical_id",
            "schema_digest",
            "input_digest",
            "output_digest",
            "authority_epoch",
            "outcome",
        )
    )
    require_cleanup_proof: bool = False
    require_independent_verifier: bool = False
    require_gpu_profile: bool = False
    require_manifest_sha256: bool = False
    redact_mk7: bool = True


class ParitySpec(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    mode: ParityMode
    v7_route: str | None = Field(default=None, max_length=128)
    error_code_if_unsupported: str | None = Field(default=None, max_length=64)
    notes: str = Field(default="", max_length=512)

    @model_validator(mode="after")
    def _check_parity_fields(self) -> ParitySpec:
        if self.mode == ParityMode.UNSUPPORTED_FAIL_CLOSED and not self.error_code_if_unsupported:
            raise ValueError("unsupported_fail_closed parity requires error_code_if_unsupported")
        return self


def compute_capability_schema_digest(
    *,
    canonical_id: str,
    schema_version: str,
    effect: EffectClass,
    resource_class: ResourceClass,
    input_schema: dict[str, Any],
    output_schema: dict[str, Any],
) -> str:
    """Compute deterministic SHA-256 digest of the capability contract."""
    material = {
        "canonical_id": canonical_id,
        "schema_version": schema_version,
        "effect": effect.value,
        "resource_class": resource_class.value,
        "input_schema": input_schema,
        "output_schema": output_schema,
    }
    raw = json.dumps(material, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode(
        "utf-8"
    )
    return hashlib.sha256(raw).hexdigest()


class CapabilityRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name_mapping: NameMapping
    schema_version: str
    schema_digest: str | None = Field(
        default=None,
        description="Auto-computed if omitted; verified strictly if provided.",
    )
    capability_owner: str = Field(..., min_length=2, max_length=64)
    description: str = Field(..., min_length=5, max_length=512)
    module: CapabilityModule = "code_read"
    exposure: CapabilityExposure = "eager"
    max_inline_bytes: int = Field(default=DEFAULT_MAX_INLINE_BYTES, ge=256, le=1_048_576)
    backend: BackendSpec
    principal_scope: PrincipalScopeSpec
    effect: EffectClass
    resource_class: ResourceClass
    session_modes: SessionModeSpec
    limits: LimitSpec
    fallback: FallbackSpec
    evidence_profile: EvidenceProfile
    parity_v6_v7: ParitySpec
    input_schema: dict[str, Any]
    output_schema: dict[str, Any]

    @field_validator("schema_version")
    @classmethod
    def _validate_semver(cls, value: str) -> str:
        if not _SEMVER_RE.fullmatch(value):
            raise ValueError(f"schema_version must be SemVer X.Y.Z, got: {value!r}")
        return value

    @field_validator("schema_digest")
    @classmethod
    def _validate_digest_format(cls, value: str | None) -> str | None:
        if value is not None and not _SHA256_RE.fullmatch(value):
            raise ValueError("schema_digest must be a 64-char lowercase hex SHA-256")
        return value

    @model_validator(mode="after")
    def _enforce_contract_invariants(self) -> CapabilityRecord:
        expected = compute_capability_schema_digest(
            canonical_id=self.name_mapping.canonical_id,
            schema_version=self.schema_version,
            effect=self.effect,
            resource_class=self.resource_class,
            input_schema=self.input_schema,
            output_schema=self.output_schema,
        )
        if self.schema_digest is None:
            object.__setattr__(self, "schema_digest", expected)
        elif self.schema_digest != expected:
            raise ValueError(
                f"schema_digest mismatch for {self.name_mapping.canonical_id}: "
                f"got {self.schema_digest}, expected {expected}"
            )

        if self.effect == EffectClass.WRITE_TWO_STEP:
            if not (self.principal_scope.requires_permit and self.principal_scope.two_step_required):
                raise ValueError("write_two_step requires requires_permit=True and two_step_required=True")
            if self.fallback.policy != FallbackPolicy.NONE_FAIL_CLOSED:
                raise ValueError("write_two_step must use fallback.policy=none_fail_closed")
            if not self.evidence_profile.require_independent_verifier:
                raise ValueError("write_two_step requires require_independent_verifier=True")

        if self.resource_class == ResourceClass.KOMPAS_SINGLE_INSTANCE:
            if not self.limits.single_instance_lock_id:
                raise ValueError("kompas_single_instance requires limits.single_instance_lock_id")
            if self.limits.max_concurrency != 1:
                raise ValueError("kompas_single_instance must have max_concurrency == 1")

        if self.resource_class == ResourceClass.GPU_COMPUTE:
            if self.limits.vram_limit_mb is None:
                raise ValueError("gpu_compute requires explicit limits.vram_limit_mb")

        if self.effect == EffectClass.DISABLED and self.backend.kind != BackendKind.DISABLED_STUB:
            raise ValueError("effect=disabled requires backend.kind=disabled_stub")

        return self


class CatalogConflictError(RuntimeError):
    """Raised when two CapabilityRecords claim overlapping names or aliases."""


class CapabilityCatalog(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    catalog_version: str = Field(..., pattern=r"^\d+\.\d+\.\d+$")
    records: tuple[CapabilityRecord, ...] = Field(..., min_length=1)

    @model_validator(mode="after")
    def _ensure_unique_names(self) -> CapabilityCatalog:
        seen: dict[str, str] = {}
        for rec in self.records:
            cid = rec.name_mapping.canonical_id
            candidates = [
                cid,
                rec.name_mapping.v6_mcp_name,
                rec.name_mapping.v6_a2a_skill_id,
                rec.name_mapping.v7_capability_name,
                *rec.name_mapping.aliases,
                *rec.name_mapping.deprecated_aliases,
            ]
            for name in candidates:
                if not name:
                    continue
                if name == "probe_fact" and cid == "workspace.fact.probe":
                    raise CatalogConflictError("probe_fact is a separate software probe; rebuild the WP3 catalog")
                owner = seen.get(name)
                if owner is not None and owner != cid:
                    raise CatalogConflictError(
                        f"Name collision {name!r} between {owner!r} and {cid!r}"
                    )
                seen[name] = cid
        return self

    def resolve(self, name: str) -> CapabilityRecord:
        for rec in self.records:
            m = rec.name_mapping
            if name in (
                m.canonical_id,
                m.v6_mcp_name,
                m.v6_a2a_skill_id,
                m.v7_capability_name,
                *m.aliases,
                *m.deprecated_aliases,
            ):
                return rec
        raise KeyError(f"CAPABILITY_NOT_FOUND: {name}")
