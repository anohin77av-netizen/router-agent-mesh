"""Normalized Mesh Event Journal with Provenance and Secret Redaction.

Supports:
- Monotonic sequence tracking per task/session/turn.
- Provenance tracking (agent_reported, client_executed, guardian_observed, independently_verified).
- Recursive sanitization of credentials and bearer tokens before persistence.
- Cursor replay (after_id) for reliable observer consumption.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
import json
import re
import secrets
import time
from typing import Any

SENSITIVE_KEY_SUBSTRINGS = {
    "token",
    "authorization",
    "api_key",
    "apikey",
    "secret",
    "password",
    "passwd",
    "private_key",
}
_ENV_KEY_RE = re.compile(r"(?:^|[_-])env(?:$|[_-])|environ")
_AUTH_KEY_RE = re.compile(r"(?:^|[_-])o?auth(?:$|[_-])")

BEARER_REGEX = re.compile(r"(?i)\b(?:(?:Bearer\s+[A-Za-z0-9_\-\.]+)|(?:sk-[A-Za-z0-9_\-]{8,}))")


class EventProvenance(str, Enum):
    AGENT_REPORTED = "agent_reported"
    CLIENT_EXECUTED = "client_executed"
    GUARDIAN_OBSERVED = "guardian_observed"
    INDEPENDENTLY_VERIFIED = "independently_verified"


def redact_secrets(val: Any) -> Any:
    """Recursively redact passwords, API keys, tokens, and authorization values."""
    if isinstance(val, dict):
        cleaned: dict[str, Any] = {}
        for k, v in val.items():
            k_str = str(k).lower()
            if (
                any(sub in k_str for sub in SENSITIVE_KEY_SUBSTRINGS)
                or _ENV_KEY_RE.search(k_str)
                or _AUTH_KEY_RE.search(k_str)
            ):
                cleaned[k] = "<redacted>"
            else:
                cleaned[k] = redact_secrets(v)
        return cleaned
    if isinstance(val, list):
        return [redact_secrets(item) for item in val]
    if isinstance(val, tuple):
        return tuple(redact_secrets(item) for item in val)
    if isinstance(val, str):
        if BEARER_REGEX.search(val):
            return BEARER_REGEX.sub("<redacted>", val)
        return val
    return val


@dataclass
class NormalizedMeshEvent:
    schema_version: int = 1
    event_id: str = field(default_factory=lambda: f"evt_{secrets.token_hex(8)}")
    seq: int = 0
    task_id: str | None = None
    session_id: str | None = None
    turn_id: str | None = None
    attempt_nonce: str | None = None
    kind: str = "generic"
    producer: str = "mesh"
    provenance: str = EventProvenance.AGENT_REPORTED.value
    payload: dict[str, Any] = field(default_factory=dict)
    artifact_ref: str | None = None
    created_at: float = field(default_factory=time.time)
    id: int | None = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        if isinstance(data.get("provenance"), EventProvenance):
            data["provenance"] = data["provenance"].value
        return data

    @classmethod
    def from_row(cls, row: tuple[Any, ...]) -> NormalizedMeshEvent:
        (
            row_id,
            schema_version,
            event_id,
            seq,
            task_id,
            session_id,
            turn_id,
            attempt_nonce,
            kind,
            producer,
            provenance,
            payload_json,
            artifact_ref,
            created_at,
        ) = row
        try:
            payload = json.loads(payload_json) if payload_json else {}
        except Exception:
            payload = {"raw": payload_json}
        return cls(
            id=row_id,
            schema_version=schema_version,
            event_id=event_id,
            seq=seq,
            task_id=task_id,
            session_id=session_id,
            turn_id=turn_id,
            attempt_nonce=attempt_nonce,
            kind=kind,
            producer=producer,
            provenance=provenance,
            payload=payload,
            artifact_ref=artifact_ref,
            created_at=created_at,
        )
