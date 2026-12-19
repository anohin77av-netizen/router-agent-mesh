"""Structured and streaming agent response parsing."""

from __future__ import annotations

import json
from typing import Any


def _extract_json_payload(raw_text: str) -> dict[str, Any] | None:
    inner = raw_text.strip()
    if not inner:
        return None
    if inner.startswith("```"):
        lines = inner.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        inner = "\n".join(lines).strip()
    try:
        obj = json.loads(inner)
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        return None


_TEXT_BLOCK_TYPES = frozenset({"text", "output_text"})


def _join_text_blocks(content: Any) -> str | None:
    """Collect text/output_text blocks. A plain string is returned as-is."""
    if isinstance(content, str):
        return content
    if not isinstance(content, list):
        return None
    parts: list[str] = []
    for block in content:
        if not isinstance(block, dict):
            continue
        if block.get("type") not in _TEXT_BLOCK_TYPES:
            continue
        text = block.get("text")
        if isinstance(text, str):
            parts.append(text)
    if not parts:
        return None
    return "\n".join(parts)


def _extract_text_candidate(event: dict[str, Any]) -> str | None:
    if event.get("type") in {"thinking", "thought", "reasoning"}:
        return None
    for key in ("response", "result", "text"):
        if isinstance(event.get(key), str):
            return str(event[key])
    nested_res = event.get("result")
    if isinstance(nested_res, dict):
        for key in ("response", "result", "text", "output", "message"):
            if isinstance(nested_res.get(key), str):
                return str(nested_res[key])
    item = event.get("item")
    if isinstance(item, dict):
        if isinstance(item.get("text"), str):
            return str(item["text"])
        blocked = _join_text_blocks(item.get("content"))
        if blocked is not None:
            return blocked
    blocked = _join_text_blocks(event.get("content"))
    if blocked is not None:
        return blocked
    msg = event.get("message")
    if isinstance(msg, dict):
        if isinstance(msg.get("content"), str):
            return str(msg["content"])
        blocked = _join_text_blocks(msg.get("content"))
        if blocked is not None:
            return blocked
    return None


def _extract_event_session_id(obj: Any) -> tuple[str, str] | None:
    if not isinstance(obj, dict):
        return None
    for k in ("provider_session_id", "conversation_id", "session_id", "sessionId", "thread_id"):
        val = obj.get(k)
        if isinstance(val, str) and val.strip():
            return k, val.strip()
    for nested_key, fallback_key in (("thread", "thread_id"), ("session", "session_id")):
        nested = obj.get(nested_key)
        if isinstance(nested, dict):
            val = nested.get("id")
            if isinstance(val, str) and val.strip():
                return fallback_key, val.strip()
    res = obj.get("result")
    if isinstance(res, dict):
        return _extract_event_session_id(res)
    return None


def _extract_session_id_from_parsed(parsed_obj: Any) -> str | None:
    found = _extract_event_session_id(parsed_obj)
    return found[1] if found is not None else None


def _extract_structured_payload(event: dict[str, Any]) -> dict[str, Any] | None:
    """Return pre-validated schema output from grok (`structuredOutput`) or agy (`result.structured_output`)."""
    for key in ("structuredOutput", "structured_output"):
        candidate = event.get(key)
        if isinstance(candidate, dict) and candidate:
            return candidate
    res = event.get("result")
    if isinstance(res, dict):
        for key in ("structured_output", "structuredOutput"):
            candidate = res.get(key)
            if isinstance(candidate, dict) and candidate:
                return candidate
    return None


def _parse_dsh_ndjson_events(
    events: list[dict[str, Any]],
    parsed: dict[str, Any],
) -> tuple[bool, dict[str, Any], str | None]:
    if _extract_event_session_id(parsed) is None:
        for ev in events:
            found = _extract_event_session_id(ev)
            if found is not None:
                parsed[found[0]] = found[1]
                break

    if any(ev.get("type") == "error" for ev in events):
        return False, parsed, "executor emitted a DSH error event"

    final_events = [ev for ev in events if ev.get("type") == "final"]
    if len(final_events) != 1:
        return False, parsed, "incomplete DSH NDJSON output: missing terminal final event"
    final_ev = final_events[0]

    reason = final_ev.get("reason")
    if reason is not None:
        if isinstance(reason, dict):
            kind = str(reason.get("kind") or reason.get("status") or "").strip().lower()
            if kind and kind != "completed":
                return False, parsed, f"executor terminal reason.kind={kind}"
        elif isinstance(reason, str):
            kind = reason.strip().lower()
            if kind and kind != "completed":
                return False, parsed, f"executor terminal reason={kind}"

    status_val = str(final_ev.get("status") or parsed.get("status") or "").strip().lower()
    if status_val in {"error", "failed"}:
        return False, parsed, f"executor reported status={status_val}"

    struct_obj = _extract_structured_payload(final_ev)
    raw_final_text = final_ev.get("text")
    final_text = raw_final_text if isinstance(raw_final_text, str) and raw_final_text.strip() else ""
    text_chunks = [
        ev["text"] for ev in events if ev.get("type") == "text" and isinstance(ev.get("text"), str)
    ]
    joined_text = "".join(text_chunks)

    reply_text: str | None = None
    if final_text:
        reply_text = final_text
    elif joined_text.strip():
        reply_text = joined_text
    elif struct_obj is not None:
        reply_text = json.dumps(struct_obj, ensure_ascii=False)

    envelope_obj = struct_obj
    if envelope_obj is None and reply_text is not None:
        envelope_obj = _extract_json_payload(reply_text)

    if reply_text is None and envelope_obj is None:
        return False, parsed, "empty DSH terminal response"

    if envelope_obj is not None:
        parsed["envelope"] = envelope_obj
    if reply_text is not None:
        parsed["reply_text"] = reply_text
    return True, parsed, None


def extract_dsh_ndjson_result(raw_stdout: bytes | str) -> tuple[bool, dict[str, Any], str | None] | None:
    """Parse multiline DSH `--json` NDJSON if present; returns None for plain non-JSON output."""
    text = (
        raw_stdout.decode("utf-8", errors="replace").strip()
        if isinstance(raw_stdout, bytes)
        else str(raw_stdout).strip()
    )
    if not text:
        return None
    events: list[dict[str, Any]] = []
    try:
        top = json.loads(text)
        if isinstance(top, dict):
            events = [top]
        elif isinstance(top, list):
            events = [item for item in top if isinstance(item, dict)]
    except json.JSONDecodeError:
        for line in text.splitlines():
            clean = line.strip()
            if not clean.startswith("{"):
                continue
            try:
                cand = json.loads(clean)
            except json.JSONDecodeError:
                continue
            if isinstance(cand, dict):
                events.append(cand)
    if not events:
        return None
    dsh_types = {"session", "status", "thinking", "tool_call", "tool_result", "text", "final", "error"}
    if not any(ev.get("type") in dsh_types for ev in events):
        return None
    return _parse_dsh_ndjson_events(events, dict(events[-1]))


def _parse_agent_response(
    raw_stdout: bytes,
    *,
    expect_json: bool,
    require_agy_terminal: bool = False,
) -> tuple[bool, Any, str | None]:
    text = raw_stdout.decode("utf-8", errors="replace").strip()
    if not text:
        if expect_json:
            return False, None, "empty response from executor"
        return True, {"text": ""}, None
    if not expect_json:
        return True, {"text": text}, None

    events: list[dict[str, Any]] = []
    try:
        top = json.loads(text)
        if isinstance(top, dict):
            events = [top]
        elif isinstance(top, list):
            events = [item for item in top if isinstance(item, dict)]
            if not events:
                return False, None, "executor JSON array contains no event objects"
        else:
            return False, None, "executor JSON response must be an object or event list"
    except json.JSONDecodeError:
        for line in text.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                cand = json.loads(line)
                if isinstance(cand, dict):
                    events.append(cand)
            except json.JSONDecodeError:
                continue
        if not events:
            return False, None, "invalid JSON response from executor"

    parsed = dict(events[-1])
    ev_types = {ev.get("type") for ev in events if isinstance(ev.get("type"), str)}
    is_dsh_stream = (
        "final" in ev_types
        or "thinking" in ev_types
        or any(ev.get("type") == "status" and isinstance(ev.get("phase"), str) for ev in events)
        or (
            any(ev.get("type") == "session" and "sessionId" in ev for ev in events)
            and not (ev_types & {"end", "result", "turn.completed"})
        )
    )
    if is_dsh_stream:
        return _parse_dsh_ndjson_events(events, parsed)

    reply_text: str | None = None
    envelope_obj: dict[str, Any] | None = None
    for ev in reversed(events):
        if envelope_obj is None:
            struct_obj = _extract_structured_payload(ev)
            if struct_obj is not None:
                envelope_obj = struct_obj
        cand_text = _extract_text_candidate(ev)
        if cand_text is None:
            if envelope_obj is not None and reply_text is not None:
                break
            continue
        if isinstance(parsed.get("response"), str) and not cand_text.strip():
            return False, parsed, "empty nested response from executor"
        if reply_text is None and cand_text.strip():
            reply_text = cand_text
        if envelope_obj is None:
            inner_obj = _extract_json_payload(cand_text)
            if inner_obj is not None:
                envelope_obj = inner_obj
        if envelope_obj is not None and reply_text is not None:
            break
    if envelope_obj is not None:
        parsed["envelope"] = envelope_obj
    if reply_text is not None:
        parsed["reply_text"] = reply_text

    # Preserve session/thread metadata across stream events (e.g. codex thread.started)
    if _extract_event_session_id(parsed) is None:
        for ev in events:
            found = _extract_event_session_id(ev)
            if found is not None:
                parsed[found[0]] = found[1]
                break

    if isinstance(parsed.get("response"), str) and not parsed["response"].strip():
        return False, parsed, "empty nested response from executor"
    nested_res = parsed.get("result")
    if isinstance(nested_res, dict):
        if isinstance(nested_res.get("response"), str) and not nested_res["response"].strip():
            return False, parsed, "empty nested response from executor"
        nested_status = str(nested_res.get("status") or "").lower()
        if nested_status in {"error", "failed"}:
            return False, parsed, f"executor reported status={nested_status}"
    status_val = str(parsed.get("status") or "").lower()
    if status_val in {"error", "failed"}:
        return False, parsed, f"executor reported status={status_val}"
    agy_events = {ev.get("event") for ev in events if isinstance(ev.get("event"), str)}
    if require_agy_terminal or (agy_events & {"init", "step_update", "error", "result"}):
        if any(ev.get("event") == "error" for ev in events):
            return False, parsed, "executor emitted an error event"
        if events[-1].get("event") != "result" or sum(1 for ev in events if ev.get("event") == "result") != 1:
            return False, parsed, "incomplete AGY stream-json output: missing terminal result event"
        term_res = events[-1].get("result")
        if not isinstance(term_res, dict):
            return False, parsed, "invalid AGY terminal result payload"
        term_status = str(term_res.get("status") or "").lower()
        if term_status != "success":
            return False, parsed, f"executor terminal status={term_status or 'missing'}"
        if not str(term_res.get("response") or "").strip() and not (
            term_res.get("structured_output") or term_res.get("structuredOutput")
        ):
            return False, parsed, "empty AGY terminal response"
    return True, parsed, None
