"""PR 1 tests: unified agent_mesh.redaction MK7 engine and backward-compat re-exports."""

from __future__ import annotations

import pytest

from agent_mesh import events
from agent_mesh.redaction import (
    contains_secret,
    is_sensitive_key,
    redact_secrets,
    redact_text,
    sanitize_detail,
    scan_secrets,
)


@pytest.mark.parametrize(
    ("raw", "secret_fragment"),
    [
        ("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig12345678", "sig12345678"),
        ("key=sk-proj-abcdef1234567890", "abcdef1234567890"),
        ("ghp_1234567890abcdefghij", "1234567890abcdefghij"),
        ("AIzaSyA1234567890abcdef", "1234567890abcdef"),
        ("AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"),
        ("https://alice:SuperPass99@example.com/api", "SuperPass99"),
        ("password='MySecretPassword123'", "MySecretPassword123"),
        ("-----BEGIN PRIVATE KEY-----\nMIIEvQIBADAN\n-----END PRIVATE KEY-----", "MIIEvQIBADAN"),
        ("CANARY_TEST_SECRET_999", "CANARY_TEST_SECRET_999"),
    ],
)
def test_redact_text_and_scan_secrets_cover_all_mk7_classes(raw: str, secret_fragment: str) -> None:
    assert contains_secret(raw) is True
    assert scan_secrets("unit", raw) != []
    cleaned = redact_text(raw)
    assert secret_fragment not in cleaned
    assert "<redacted>" in cleaned


def test_redact_secrets_preserves_safe_keys_and_scrubs_sensitive_keys() -> None:
    payload = {
        "owner_fingerprint": "sha256:abcdef123456",
        "token_required": True,
        "auth_required": True,
        "input_tokens_est": 4200,
        "authorization": "Bearer secret-val-99999",
        "nested": {"api_key": "raw-key", "note": "safe-note"},
        "items": ("ok", "sk-secret1234567890"),
    }
    out = redact_secrets(payload)
    assert out["owner_fingerprint"] == "sha256:abcdef123456"
    assert out["token_required"] is True
    assert out["auth_required"] is True
    assert out["input_tokens_est"] == 4200
    assert out["authorization"] == "<redacted>"
    assert out["nested"]["api_key"] == "<redacted>"
    assert out["nested"]["note"] == "safe-note"
    assert isinstance(out["items"], tuple)
    assert "secret1234567890" not in out["items"][1]


def test_redact_secrets_depth_bound_and_extra_secrets() -> None:
    deep: dict[str, object] = {}
    cur = deep
    for _ in range(25):
        nxt: dict[str, object] = {}
        cur["child"] = nxt
        cur = nxt
    cur["leaf"] = "x"
    bounded = redact_secrets(deep, max_depth=5)
    assert isinstance(bounded, dict)

    text = "leak CUSTOM_LITERAL_987654 here"
    assert "CUSTOM_LITERAL_987654" not in redact_text(text, extra_secrets=["CUSTOM_LITERAL_987654"])


def test_sanitize_detail_strips_control_chars_and_url_fragment() -> None:
    raw = "Error\x00\n  http://127.0.0.1:4940/#deadbeef12345678  Bearer tok1234567890"
    out = sanitize_detail(raw, limit=120)
    assert "\x00" not in out
    assert "\n" not in out
    assert "deadbeef12345678" not in out
    assert "tok1234567890" not in out


def test_events_reexports_unified_redact_secrets() -> None:
    assert events.redact_secrets is redact_secrets
    assert is_sensitive_key("bearer_token") is True
    assert is_sensitive_key("total_tokens") is False


def test_public_staging_handle_preserved_only_for_bare_token_key() -> None:
    handle = "stage_" + "0123456789abcdef" * 2
    payload = {
        "staging_id": handle,
        "confirm_arguments": {"token": handle, "path": "a.md", "content": "hi\n"},
        "approval_token": handle,
        "access_token": handle,
        "token": "not-a-staging-handle-secret",
    }
    out = redact_secrets(payload)
    assert out["confirm_arguments"]["token"] == handle
    assert out["staging_id"] == handle
    assert out["approval_token"] == "<redacted>"
    assert out["access_token"] == "<redacted>"
    assert out["token"] == "<redacted>"

    json_ok = f'{{"token": "{handle}", "path": "a.md"}}'
    assert contains_secret(json_ok) is False
    assert redact_text(json_ok) == json_ok

    json_secret = f'{{"approval_token": "{handle}"}}'
    assert contains_secret(json_secret) is True
    assert handle not in redact_text(json_secret)

    json_real_tok = '{"token": "supersecretvalue123"}'
    assert contains_secret(json_real_tok) is True
    assert "supersecretvalue123" not in redact_text(json_real_tok)
