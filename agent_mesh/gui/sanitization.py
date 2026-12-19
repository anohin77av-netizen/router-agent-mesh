"""Observer text/value sanitization and pagination error helpers."""
from __future__ import annotations

import hashlib
import re
from typing import Any, Sequence

MAX_TEXT_FIELD_CHARS = 4096

_SENSITIVE_KEY_PARTS = (
    "token",
    "secret",
    "password",
    "passwd",
    "authorization",
    "cookie",
    "owner_key",
    "api_key",
    "apikey",
    "private_key",
    "credential",
    "hop",
    "signing",
    "signature",
    "env",
    "headers",
    "bearer",
)

_SECRET_VALUE_RE = re.compile(
    r"(?i:\b(?:Bearer|Basic)\s+)[A-Za-z0-9._~+/=-]{6,}"
    r"|\bsk-[A-Za-z0-9_-]{12,}"
    r"|\bgh[pousr]_[A-Za-z0-9]{12,}"
    r"|\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r"|(?i:\b(?:token|secret|password|passwd|api_key|apikey|owner_key))\s*[:=]\s*['\"]?[A-Za-z0-9._~+/=-]{6,}['\"]?"
    r"|\bCANARY_[A-Z0-9_]*(?:SECRET|TOKEN|KEY)[A-Z0-9_]*"
)


class PaginationError(ValueError):
    """Raised when pagination parameters violate explicit bounds."""


def _is_sensitive_key(key: str) -> bool:
    lower = key.lower()
    if lower in {"owner_fingerprint", "token_required", "auth_required", "envelope_valid"}:
        return False
    return any(part in lower for part in _SENSITIVE_KEY_PARTS)


def _scrub_string(value: str, extra_secrets: Sequence[str] = ()) -> str:
    cleaned = _SECRET_VALUE_RE.sub("<redacted>", value)
    for sec in extra_secrets:
        if sec and len(sec) >= 6 and sec in cleaned:
            cleaned = cleaned.replace(sec, "<redacted>")
    return cleaned


def truncate_text(
    value: str | None,
    *,
    max_chars: int = MAX_TEXT_FIELD_CHARS,
    extra_secrets: Sequence[str] = (),
) -> tuple[str | None, bool, int]:
    """Scrub secrets and enforce an explicit character ceiling with truncation metadata."""
    if value is None:
        return None, False, 0
    scrubbed = _scrub_string(str(value), extra_secrets=extra_secrets)
    orig_len = len(scrubbed)
    if orig_len <= max_chars:
        return scrubbed, False, orig_len
    return scrubbed[:max_chars] + "… [усечено]", True, orig_len


def sanitize_for_observer(
    value: Any,
    *,
    extra_secrets: Sequence[str] = (),
    max_depth: int = 6,
) -> Any:
    """Recursively scrub secrets, env, headers, and arbitrary nested structures."""
    if max_depth <= 0:
        return "<truncated_depth>"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        text, _, _ = truncate_text(value, extra_secrets=extra_secrets)
        return text
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if _is_sensitive_key(key_str):
                out[key_str] = "<redacted>"
            else:
                out[key_str] = sanitize_for_observer(v, extra_secrets=extra_secrets, max_depth=max_depth - 1)
        return out
    if isinstance(value, (list, tuple)):
        return [
            sanitize_for_observer(item, extra_secrets=extra_secrets, max_depth=max_depth - 1)
            for item in list(value)[:100]
        ]
    return _scrub_string(str(value), extra_secrets=extra_secrets)


def _owner_fingerprint(owner_key: Any) -> str:
    if not owner_key or not isinstance(owner_key, str):
        return "unknown"
    digest = hashlib.sha256(owner_key.encode("utf-8")).hexdigest()[:12]
    return f"sha256:{digest}"
