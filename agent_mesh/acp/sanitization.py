"""ACP client redaction, config sanitization, and protocol error helpers."""
from __future__ import annotations

import json
import re
from typing import Any

from ..events import redact_secrets

try:
    from scripts.redaction import redact as _repo_redact_fn
except Exception:
    _repo_redact_fn = None

_AUDIT_SECRET_PATTERNS = (
    re.compile(r"Bearer\s+[A-Za-z0-9._\-]{16,}"),
    re.compile(r"sk-[A-Za-z0-9_\-]{16,}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{16,}"),
    re.compile(r"AIza[0-9A-Za-z\-_]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),
    re.compile(r"https?://[^\s:@/]+:[^\s@/]+@"),
)

AUTO_COMPACT_OVERRIDE_ENV = "AGY_CLI_AUTO_COMPACT_OVERRIDE"

_COMPACT_INT_RE = re.compile(r"^[1-9]\d*$")
_COMPACT_SUFFIX_RE = re.compile(r"^(?:[1-9]\d*(?:\.\d+)?|0\.\d+)([KkMm])$")
_COMPACT_PCT_RE = re.compile(r"^(?:[1-9]\d*(?:\.\d+)?|0\.\d+)%$")
_SESSION_RPC_METHODS = frozenset(
    {
        "session/load",
        "session/resume",
        "session/prompt",
        "session/close",
        "session/delete",
        "session/set_mode",
        "session/fork",
        "session/set_model",
        "session/set_config_option",
    }
)
_SESSION_NOT_FOUND_MARKERS = (
    "fs_not_found",
    "path not found",
    "no rollout found for thread id",
    "invalid session id",
    "does not match any session",
    "no conversation found",
    "unknown sessionid",
    "session not found",
)
_CODEX_HOOK_FEATURE_KEYS = frozenset({"hooks", "codex_hooks"})
_CODEX_TOP_LEVEL_STRIP_KEYS = frozenset(
    {"features", "hooks", "codex_hooks", "features.hooks", "features.codex_hooks"}
)


def _redact_audit_text(text: str) -> str:
    out = str(redact_secrets(text))
    if _repo_redact_fn is not None:
        try:
            out = str(_repo_redact_fn(out, generic=False))
        except TypeError:
            out = str(_repo_redact_fn(out))
        except Exception:
            pass
    for pat in _AUDIT_SECRET_PATTERNS:
        out = pat.sub("<redacted>", out)
    return out


def _redact_audit_value(val: Any) -> Any:
    if isinstance(val, str):
        return _redact_audit_text(val)
    if isinstance(val, list):
        return [_redact_audit_value(item) for item in val]
    if isinstance(val, dict):
        return {k: _redact_audit_value(v) for k, v in val.items()}
    return val


def _is_session_not_found(method: str, code: int, message: Any, data: Any) -> bool:
    if method not in _SESSION_RPC_METHODS:
        return False
    if code == -32002:
        return True
    if code not in (-32603, -32602):
        return False
    diagnostics = [message]
    if isinstance(data, dict):
        if str(data.get("code") or "").upper() == "FS_NOT_FOUND":
            return True
        diagnostics.extend((data.get("details"), data.get("message")))
    return any(
        marker in str(diagnostic).lower()
        for diagnostic in diagnostics
        for marker in _SESSION_NOT_FOUND_MARKERS
    )


def validate_auto_compact_override(value: str) -> str:
    """Validate and normalize AGY_CLI_AUTO_COMPACT_OVERRIDE (700000, 800K, 0.5M, 80%)."""
    if not isinstance(value, str):
        raise ValueError(f"{AUTO_COMPACT_OVERRIDE_ENV} must be a string")
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{AUTO_COMPACT_OVERRIDE_ENV} must not be empty")
    if _COMPACT_INT_RE.fullmatch(cleaned):
        return cleaned
    suffix_match = _COMPACT_SUFFIX_RE.fullmatch(cleaned)
    if suffix_match is not None and float(cleaned[:-1]) > 0.0:
        return f"{cleaned[:-1]}{suffix_match.group(1).upper()}"
    if _COMPACT_PCT_RE.fullmatch(cleaned):
        pct = float(cleaned[:-1])
        if 0.0 < pct <= 100.0:
            return cleaned
    raise ValueError(
        f"Invalid {AUTO_COMPACT_OVERRIDE_ENV} value {value!r}; "
        "expected positive token count (700000), K/M shorthand (800K, 0.5M), or percentage (1%-100%)"
    )


class AcpClientError(Exception):
    """Raised when an ACP client protocol or execution error occurs."""

    def __init__(
        self,
        message: str,
        *,
        rpc_code: int | None = None,
        rpc_data: Any = None,
        method: str | None = None,
    ) -> None:
        super().__init__(message)
        self.rpc_code: int | None = (
            rpc_code if rpc_code is not None else getattr(type(self), "rpc_code", None)
        )
        self.rpc_data = rpc_data
        self.method = method


class AcpSessionNotFoundError(AcpClientError):
    """Raised when ACP reports a nonexistent sessionId (-32002 agy/qwen, or -32603 FS_NOT_FOUND grok)."""


def clean_codex_config(ambient: str | None) -> str:
    """CODEX_CONFIG for clean read-only mode: keep the operator's other settings, force hooks off.

    The adapter reads this JSON at startup, so an ambient value must never leave hooks enabled.
    """
    base: dict[str, Any] = {}
    if ambient:
        try:
            parsed = json.loads(ambient)
        except (ValueError, RecursionError):
            parsed = None
        if isinstance(parsed, dict):
            base = parsed
    features = base.get("features")
    merged = {
        k: v
        for k, v in base.items()
        if k.lower() not in _CODEX_TOP_LEVEL_STRIP_KEYS
    }
    clean_features = (
        {
            k: v
            for k, v in features.items()
            if k.lower() not in _CODEX_HOOK_FEATURE_KEYS
        }
        if isinstance(features, dict)
        else {}
    )
    clean_features["hooks"] = False
    merged["features"] = clean_features
    try:
        return json.dumps(merged, allow_nan=False)
    except (ValueError, RecursionError):
        return '{"features":{"hooks":false}}'
