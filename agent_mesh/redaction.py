"""Unified MK7 secret redaction and scanning module for Router Agent Mesh.

Replaces 8+ duplicated secret regex/dict-scrubbing implementations across
``events.py``, ``gui_viewmodel.py``, ``gemini_mcp_ingress.py``,
``acp_contract_guard.py``, ``gdrive_inbox_exchange.py``,
``gemini_desktop_ui_adapter.py``, ``forum_operator.py``, and
``unified_telemetry.py``.

Design invariants:
- Pure Python stdlib (zero third-party imports; safe for fast-path/hook imports).
- Deterministic, bounded recursion (``max_depth``) with fail-closed key matching.
- Preserves safe boolean/fingerprint keys (``owner_fingerprint``,
  ``token_required``, ``auth_required``, ``envelope_valid``).
- Supports configurable ``replacement`` marker (default ``"<redacted>"`` for
  backward compatibility with ``events.redact_secrets``).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import re
from typing import Any
import unicodedata

DEFAULT_REPLACEMENT: str = "<redacted>"

SAFE_NON_SECRET_KEYS: frozenset[str] = frozenset(
    {
        "owner_fingerprint",
        "token_required",
        "auth_required",
        "envelope_valid",
        "token_used",
        "token_limit",
        "token_unit",
        "input_tokens_est",
        "avg_input_tokens_est",
        "context_tokens",
        "max_reply_tokens",
        "max_tokens",
        "total_tokens",
        "meta_tokens",
        "first_token_s",
    }
)

SENSITIVE_KEY_SUBSTRINGS: frozenset[str] = frozenset(
    {
        "token",
        "authorization",
        "api_key",
        "apikey",
        "secret",
        "password",
        "passwd",
        "private_key",
        "credential",
        "cookie",
        "owner_key",
        "bearer",
    }
)

_ENV_KEY_RE = re.compile(r"(?:^|[_-])env(?:$|[_-])|environ")
_AUTH_KEY_RE = re.compile(r"(?:^|[_-])o?auth(?:$|[_-])")

# Retained for backward compatibility with callers importing BEARER_REGEX from events.py
BEARER_REGEX: re.Pattern[str] = re.compile(
    r"(?i)\b(?:(?:Bearer\s+[A-Za-z0-9._~+/=-]{8,})|(?:sk-[A-Za-z0-9_-]{8,}))"
)

_NAMED_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str], int], ...] = (
    (
        "pem_block",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE)-----[\s\S]*?"
            r"-----END [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE)-----"
        ),
        0,
    ),
    (
        "pem_header",
        re.compile(r"-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE)-----"),
        0,
    ),
    (
        "github_token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{12,})\b"),
        0,
    ),
    (
        "cloud_api_key",
        re.compile(
            r"\b(?:AIza[0-9A-Za-z_-]{12,}|AKIA[0-9A-Z]{16}|hf_[A-Za-z0-9]{12,}"
            r"|glpat-[A-Za-z0-9_-]{12,}|ya29\.[\w.-]{12,})\b"
        ),
        0,
    ),
    (
        "jwt_token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        0,
    ),
    (
        "provider_sk_key",
        re.compile(r"\b(?:sk|xai)-[A-Za-z0-9_-]{8,}\b"),
        0,
    ),
    (
        "authorization_header",
        re.compile(
            r"""(?i)(\bauthorization["']?\s*[:=]\s*+(?:(?:bearer|basic|token)\s+)?+["']?+)"""
            r"""(?!<redacted>|\[REDACTED\])((?<=")(?:\\.|[^"\\])+|(?<=')(?:\\.|[^'\\])+|[^\s,;"'}]+)"""
        ),
        1,
    ),
    (
        "auth_scheme_value",
        re.compile(r"""(?i)\b((?:Bearer|Basic)\s+(?:\\["']|['"])?)(?!<redacted>|\[REDACTED\])[A-Za-z0-9._~+/=-]{6,}"""),
        0,
    ),
    (
        "url_credentials",
        re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://[^/\s:@]+:)([^/\s@]+)(@)"),
        2,  # special 3-group substitution handled below
    ),
    (
        "kv_secret_assignment",
        re.compile(
            r"""(?i)(['"]?\b(?:api[_-]?key|apikey|secret[_-]?key|access[_-]?token|refresh[_-]?token"""
            r"""|auth[_-]?token|approval[_-]?token|bearer[_-]?token|client[_-]?secret|private[_-]?key|owner[_-]?key"""
            r"""|password|passwd|secret|token)\b['"]?\s*[:=]\s*['"]?)"""
            r"""(?!<redacted>|\[REDACTED\])([^\s'",;}{]{6,})"""
        ),
        1,
    ),
    (
        "canary_secret",
        re.compile(r"\bCANARY_[A-Z0-9_]*(?:SECRET|TOKEN|KEY)[A-Z0-9_]*\b"),
        0,
    ),
)

_FRAG_SECRET_RE = re.compile(
    r"#(?=[0-9a-fA-F]{8,}\b)(?:[0-9a-fA-F]*[a-fA-F][0-9a-fA-F]*|[0-9]{16,})\b"
)
_DETAIL_SECRET_KEYS = (
    r"access_token|refresh_token|client_secret|api_key|session_id|password|passwd"
    r"|signature|secret|token|auth|key"
)
_DETAIL_AUTH_RE = re.compile(
    r"""(?i)\b(authorization)\s*[:=]\s*(?:(?:bearer|basic)\s+)?(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;]+)"""
)
_DETAIL_BEARER_RE = re.compile(r"""(?i)\bbearer\s+(?!<redacted>|\[redacted\])[^\s,;"']+""")
_DETAIL_KV_RE = re.compile(
    r"""(?i)(["']?\b(?:"""
    + _DETAIL_SECRET_KEYS
    + r""")\b["']?\s*[:=]\s*)("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;&"'}]+)"""
)


def is_sensitive_key(key: str, *, include_headers_and_sig: bool = False) -> bool:
    """Return True if a dictionary key name indicates secret/credential material."""
    lower = str(key).strip().lower()
    if lower in SAFE_NON_SECRET_KEYS:
        return False
    if any(sub in lower for sub in SENSITIVE_KEY_SUBSTRINGS):
        return True
    if _ENV_KEY_RE.search(lower) or _AUTH_KEY_RE.search(lower):
        return True
    if include_headers_and_sig and any(
        part in lower for part in ("headers", "signing", "signature", "hop")
    ):
        return True
    return False


_PUBLIC_STAGING_HANDLE_RE = re.compile(r"^stage_[0-9a-f]{32}$")
_BARE_TOKEN_PREFIX_RE = re.compile(r"""^['"]?token['"]?\s*[:=]\s*['"]?$""", re.IGNORECASE)


def _is_public_staging_kv(prefix: str, value: str) -> bool:
    return bool(
        _BARE_TOKEN_PREFIX_RE.fullmatch(prefix.strip())
        and _PUBLIC_STAGING_HANDLE_RE.fullmatch(value)
    )


def _apply_named_patterns(
    text: str,
    *,
    replacement: str,
    skip_names: frozenset[str] = frozenset(),
) -> str:
    def _sub_mode2(m: re.Match[str]) -> str:
        return f"{m.group(1)}{replacement}{m.group(3)}"

    def _sub_mode1(m: re.Match[str]) -> str:
        if _is_public_staging_kv(m.group(1), m.group(2)):
            return m.group(0)
        return f"{m.group(1)}{replacement}"

    cleaned = text
    for name, pattern, mode in _NAMED_SECRET_PATTERNS:
        if name in skip_names:
            continue
        if mode == 2:
            cleaned = pattern.sub(_sub_mode2, cleaned)
        elif mode == 1:
            cleaned = pattern.sub(_sub_mode1, cleaned)
        else:
            cleaned = pattern.sub(replacement, cleaned)
    return cleaned


def redact_text(
    text: str,
    *,
    replacement: str = DEFAULT_REPLACEMENT,
    extra_secrets: Sequence[str] = (),
) -> str:
    """Redact all known secret patterns and optional literal secrets from a string."""
    if not isinstance(text, str) or not text:
        return text
    cleaned = _apply_named_patterns(text, replacement=replacement)
    for sec in extra_secrets:
        if isinstance(sec, str) and len(sec) >= 6 and sec in cleaned:
            cleaned = cleaned.replace(sec, replacement)
    return cleaned


def redact_secrets(
    val: Any,
    *,
    replacement: str = DEFAULT_REPLACEMENT,
    extra_secrets: Sequence[str] = (),
    include_headers_and_sig: bool = False,
    max_depth: int = 16,
) -> Any:
    """Recursively redact sensitive keys and secret patterns from dicts, lists, tuples, and strings."""
    if max_depth <= 0:
        return "<truncated_depth>"
    if isinstance(val, Mapping):
        cleaned: dict[Any, Any] = {}
        for k, v in val.items():
            key_str = str(k)
            if (
                key_str.strip().lower() == "token"
                and isinstance(v, str)
                and _PUBLIC_STAGING_HANDLE_RE.fullmatch(v)
            ):
                cleaned[k] = v
            elif is_sensitive_key(key_str, include_headers_and_sig=include_headers_and_sig):
                cleaned[k] = replacement
            else:
                cleaned[k] = redact_secrets(
                    v,
                    replacement=replacement,
                    extra_secrets=extra_secrets,
                    include_headers_and_sig=include_headers_and_sig,
                    max_depth=max_depth - 1,
                )
        return cleaned
    if isinstance(val, list):
        return [
            redact_secrets(
                item,
                replacement=replacement,
                extra_secrets=extra_secrets,
                include_headers_and_sig=include_headers_and_sig,
                max_depth=max_depth - 1,
            )
            for item in val
        ]
    if isinstance(val, tuple):
        return tuple(
            redact_secrets(
                item,
                replacement=replacement,
                extra_secrets=extra_secrets,
                include_headers_and_sig=include_headers_and_sig,
                max_depth=max_depth - 1,
            )
            for item in val
        )
    if isinstance(val, str):
        return redact_text(val, replacement=replacement, extra_secrets=extra_secrets)
    return val


def scan_secrets(label: str, text: str) -> list[str]:
    """Return rule labels for every MK7 secret pattern matched in text (fail-closed scanner)."""
    if not isinstance(text, str) or not text:
        return []
    findings: list[str] = []
    for name, pattern, mode in _NAMED_SECRET_PATTERNS:
        if mode == 1:
            if any(
                not _is_public_staging_kv(m.group(1), m.group(2))
                for m in pattern.finditer(text)
            ):
                findings.append(f"{label}:{name}")
        elif pattern.search(text):
            findings.append(f"{label}:{name}")
    return findings


def contains_secret(text: str) -> bool:
    """Return True if text matches any MK7 secret pattern."""
    return bool(scan_secrets("text", text))


def sanitize_detail(
    text: Any,
    *,
    limit: int = 280,
    replacement: str = "[redacted]",
) -> str:
    """Short single-line secret-free and control-char-free description for UI/DB display."""
    if text is None:
        return ""
    stripped = "".join(
        " " if c.isspace() else c
        for c in str(text)
        if c.isspace() or unicodedata.category(c) not in ("Cc", "Cf")
    )
    cleaned = _DETAIL_AUTH_RE.sub(lambda m: f"{m.group(1)}: {replacement}", stripped)
    cleaned = _DETAIL_BEARER_RE.sub(f"Bearer {replacement}", cleaned)
    cleaned = _DETAIL_KV_RE.sub(lambda m: f"{m.group(1)}{replacement}", cleaned)
    cleaned = _apply_named_patterns(
        cleaned,
        replacement=replacement,
        skip_names=frozenset({"auth_scheme_value", "kv_secret_assignment"}),
    )
    cleaned = _FRAG_SECRET_RE.sub(f"#{replacement}", cleaned)
    cleaned = " ".join(cleaned.split())
    if limit >= 0 and len(cleaned) > limit:
        cleaned = cleaned[: max(0, limit - 1)].rstrip() + "…"
    return cleaned


__all__ = [
    "BEARER_REGEX",
    "DEFAULT_REPLACEMENT",
    "SAFE_NON_SECRET_KEYS",
    "SENSITIVE_KEY_SUBSTRINGS",
    "contains_secret",
    "is_sensitive_key",
    "redact_secrets",
    "redact_text",
    "sanitize_detail",
    "scan_secrets",
]
