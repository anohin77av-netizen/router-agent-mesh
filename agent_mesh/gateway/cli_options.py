"""Pure CLI option helpers for the MK4 gateway (leaf module: no gateway/handoff imports)."""

from __future__ import annotations


from collections.abc import Mapping
import json
import math
import re
from typing import Any

from agent_mesh.events import redact_secrets
from agent_mesh.qwen_serve_supervisor import (
    QwenTransportError,
)

_ALWAYS_FORBIDDEN_AGY_SETTINGS_KEYS = frozenset(
    {"hooks", "mcpservers", "subagents", "maxsubagentdepth", "exec", "command", "shell"}
)
_READONLY_FORBIDDEN_AGY_SETTINGS_KEYS = frozenset(
    {
        "allowwrite",
        "dangerouslyskippermissions",
        "autoapprove",
        "bypasspermissions",
        "skippermissions",
        "permissions",
        "permissionmode",
        "approvalmode",
        "write",
        "edited",
    }
)


def _trim_utf8(text: str, max_bytes: int) -> str:
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    marker = " …[truncated]"
    budget = max(0, max_bytes - len(marker.encode("utf-8")))
    return raw[:budget].decode("utf-8", errors="ignore") + marker


def _clean_opt_str(value: Any, field: str, *, max_len: int = 256) -> str | None:
    if value is None:
        return None
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > max_len
        or any(ch in value for ch in ("\r", "\n", "\0"))
    ):
        raise ValueError(f"{field} must be a single-line string of at most {max_len} characters")
    return value.strip()


def wait_any_timeout(value: Any) -> float:
    """Clamp legacy finite waits consistently at the MCP and direct Gateway entry points."""
    if value is None:
        return 30.0
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("timeout_s must be a number")
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError("timeout_s must be finite")
    if value < 0:
        raise ValueError("timeout_s must be >= 0")
    return float(min(value, 120))


def _bounded_float(value: Any, field: str, *, default: float, low: float, high: float) -> float:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field} must be a number")
    num = float(value)
    if num != num or num < low or num > high:
        raise ValueError(f"{field} must be within [{low}, {high}]")
    return num


def _norm_agy_key(key: str) -> str:
    return re.sub(r"[-_\s]", "", str(key)).casefold()


def _validate_agy_settings_recursive(
    node: Any,
    *,
    read_only: bool,
    exc_cls: type[Exception] = QwenTransportError,
    readonly_label: str = "read-only",
) -> None:
    if isinstance(node, str) and "\x00" in node:
        raise exc_cls("agy settings must not contain NUL bytes")
    if isinstance(node, Mapping):
        for key, val in node.items():
            if not isinstance(key, str) or not key.strip():
                raise exc_cls("agy settings keys must be non-empty strings")
            if "\x00" in key:
                raise exc_cls("agy settings must not contain NUL bytes")
            nk = _norm_agy_key(key)
            if nk in _ALWAYS_FORBIDDEN_AGY_SETTINGS_KEYS:
                raise exc_cls(f"forbidden agy setting key: {key!r}")
            if nk == "depth":
                if isinstance(val, bool) or not isinstance(val, (int, str)):
                    raise exc_cls("agy settings depth must be integer <= 1")
                try:
                    dv = int(val) if isinstance(val, int) else int(val.strip())
                except ValueError as exc:
                    raise exc_cls(f"invalid agy settings depth: {val!r}") from exc
                if dv < 0 or dv > 1:
                    raise exc_cls("agy settings depth violates MK4 recursion limit (<= 1)")
            if read_only:
                if nk in _READONLY_FORBIDDEN_AGY_SETTINGS_KEYS:
                    raise exc_cls(f"forbidden write setting {key!r} in {readonly_label} agy launch")
                if nk == "sandbox" and (
                    val is False
                    or val is None
                    or val == 0
                    or not isinstance(val, (bool, str))
                    or (isinstance(val, str) and val.strip().casefold() in {"", "false", "0", "off", "no", "none", "disabled"})
                ):
                    raise exc_cls(f"agy settings cannot disable sandbox in {readonly_label} mode")
                if nk == "mode" and (not isinstance(val, str) or val.strip().casefold() != "plan"):
                    raise exc_cls(f"agy settings.mode must be 'plan' in {readonly_label} mode")
            _validate_agy_settings_recursive(
                val, read_only=read_only, exc_cls=exc_cls, readonly_label=readonly_label
            )
    elif isinstance(node, (list, tuple)):
        for item in node:
            _validate_agy_settings_recursive(
                item, read_only=read_only, exc_cls=exc_cls, readonly_label=readonly_label
            )


def _mk7_redact_fallback(text: str) -> str:
    cleaned = redact_secrets(text)
    for pat, repl in (
        (r"(-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE)-----[\s\S]*?-----END [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE)-----)", "[REDACTED]"),
        (r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b", "[REDACTED]"),
        (r"\bAIza[0-9A-Za-z\-_]{25,}\b|\bAKIA[0-9A-Z]{16}\b", "[REDACTED]"),
        (r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b", "[REDACTED]"),
        (r"\bsk-[A-Za-z0-9\-_]{10,}\b", "[REDACTED_KEY]"),
        (r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{8,}", r"\1[REDACTED]"),
        (r"([A-Za-z][A-Za-z0-9+.-]*://[^/\s:@]+:)([^/\s@]+)(@)", r"\1[REDACTED]\3"),
        (r"(?i)(['\"]?(?:api[_-]?key|password|passwd|secret|token|private[_-]?key)['\"]?\s*[:=]\s*['\"]?)([^\s'\",;}{]{6,})", r"\1[REDACTED]"),
    ):
        cleaned = re.sub(pat, repl, cleaned)
    return cleaned


def _gateway_agy_settings_args(
    raw_settings: Any,
    *,
    read_only: bool = True,
    exc_cls: type[Exception] = QwenTransportError,
    readonly_label: str = "read-only",
    limit_label: str = "inline limit (16384 B)",
) -> list[str]:
    if not isinstance(raw_settings, Mapping) or not raw_settings:
        raise exc_cls("agy settings must be a non-empty JSON object mapping")
    _validate_agy_settings_recursive(
        raw_settings, read_only=read_only, exc_cls=exc_cls, readonly_label=readonly_label
    )
    try:
        from scripts.agy_protocol import build_session_settings_args

        return build_session_settings_args(raw_settings, read_only=read_only)
    except ImportError:
        pass
    except Exception as exc:
        raise exc_cls(str(exc)) from exc
    try:
        serialized = json.dumps(dict(raw_settings), ensure_ascii=False, separators=(",", ":"), sort_keys=True, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise exc_cls(f"agy settings is not valid JSON: {exc}") from exc
    if "\x00" in serialized:
        raise exc_cls("agy settings must not contain NUL bytes")
    if _mk7_redact_fallback(serialized) != serialized:
        raise exc_cls("agy settings must not contain secret-like material")
    if len(serialized.encode("utf-8")) > 16384:
        raise exc_cls(f"agy settings exceeds {limit_label}")
    return ["--settings", serialized]


def _gateway_agy_stream_input(prompt: str) -> bytes:
    try:
        from scripts.agy_protocol import build_stream_input

        return build_stream_input(prompt)
    except ImportError:
        message = {
            "event": "user",
            "message": {"role": "user", "content": [{"type": "text", "text": prompt}]},
        }
        return (json.dumps(message, ensure_ascii=False) + "\n").encode("utf-8")


def _extract_headless_cli_output(agent: str, stdout: str) -> tuple[str | None, dict[str, Any] | None]:
    """Best-effort extraction of readable reply & metadata from streaming/JSON CLI stdout."""
    raw = (stdout or "").strip()
    if not raw:
        return None, None

    if agent == "qwen":
        try:
            events = json.loads(raw)
        except json.JSONDecodeError:
            events = None
        if isinstance(events, list):
            result_text = None
            sid = None
            for ev in reversed(events):
                if isinstance(ev, dict):
                    if sid is None and isinstance(ev.get("session_id"), str):
                        sid = ev["session_id"]
                    if result_text is None and ev.get("type") == "result" and isinstance(ev.get("result"), str):
                        result_text = ev["result"]
            if result_text is not None:
                return result_text, ({"session_id": sid} if sid else None)

    if agent == "claude":
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            obj = None
        if isinstance(obj, dict):
            res = obj.get("result")
            if isinstance(res, str):
                meta = {}
                if isinstance(obj.get("session_id"), str):
                    meta["session_id"] = obj["session_id"]
                if "structured_output" in obj:
                    meta["structured_output"] = obj["structured_output"]
                return res, (meta or None)

    if agent == "grok":
        chunks: list[str] = []
        final_text: str | None = None
        for line in raw.splitlines():
            s = line.strip()
            if not s or not s.startswith("{"):
                continue
            try:
                ev = json.loads(s)
            except json.JSONDecodeError:
                continue
            if not isinstance(ev, dict):
                continue
            for key in ("result", "text", "content", "delta"):
                val = ev.get(key)
                if isinstance(val, str) and val:
                    if key == "result":
                        final_text = val
                    else:
                        chunks.append(val)
            msg = ev.get("message")
            if isinstance(msg, dict) and isinstance(msg.get("content"), str) and msg["content"]:
                chunks.append(msg["content"])
        if final_text is not None:
            return final_text, None
        if chunks:
            return "".join(chunks), None

    if agent == "codex":
        messages: list[str] = []
        for line in raw.splitlines():
            s = line.strip()
            if not s or not s.startswith("{"):
                continue
            try:
                ev = json.loads(s)
            except json.JSONDecodeError:
                continue
            if not isinstance(ev, dict):
                continue
            item = ev.get("item")
            if isinstance(item, dict) and item.get("type") == "agent_message" and isinstance(item.get("text"), str):
                messages.append(item["text"])
            elif isinstance(ev.get("msg"), dict):
                m = ev["msg"]
                if isinstance(m.get("message"), str):
                    messages.append(m["message"])
                elif isinstance(m.get("last_agent_message"), str):
                    messages.append(m["last_agent_message"])
        if messages:
            return messages[-1], None

    return None, None


build_agy_settings_args = _gateway_agy_settings_args
build_agy_stream_input = _gateway_agy_stream_input
