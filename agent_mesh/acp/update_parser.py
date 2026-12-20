"""Parsing helpers for ACP session/update notification streams."""
from __future__ import annotations

import json
import re
from typing import Any


def _extract_token_usage(result: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(result, dict):
        return None
    for key in ("usage", "tokenUsage", "token_usage"):
        val = result.get(key)
        if isinstance(val, dict) and val:
            return dict(val)
    meta = result.get("meta")
    if isinstance(meta, dict):
        for key in ("usage", "tokenUsage", "token_usage"):
            val = meta.get(key)
            if isinstance(val, dict) and val:
                return dict(val)
    return None


def _extract_tool_call_errors(updates: list[dict[str, Any]]) -> list[dict[str, Any]]:
    errors: list[dict[str, Any]] = []
    for upd in updates:
        if not isinstance(upd, dict):
            continue
        inner = upd.get("update") if isinstance(upd.get("update"), dict) else upd
        if not isinstance(inner, dict):
            continue
        status = str(inner.get("status") or "").strip().lower()
        raw_err = inner.get("error")
        err_msg: str | None = None
        if isinstance(raw_err, str) and raw_err.strip():
            err_msg = raw_err.strip()
        elif isinstance(raw_err, dict):
            msg = raw_err.get("message") or raw_err.get("error") or raw_err.get("reason")
            if isinstance(msg, str) and msg.strip():
                err_msg = msg.strip()
        if status in {"failed", "error"} or err_msg is not None:
            if err_msg is None:
                content = inner.get("content")
                if isinstance(content, str) and content.strip():
                    err_msg = content.strip()
                elif isinstance(content, dict) and isinstance(content.get("text"), str):
                    err_msg = content["text"].strip()
            errors.append(
                {
                    "tool_call_id": inner.get("toolCallId") or inner.get("tool_call_id"),
                    "title": inner.get("title") or inner.get("name"),
                    "status": status or "error",
                    "error": (err_msg or "tool call failed without message")[:1024],
                }
            )
            if len(errors) >= 64:
                break
    return errors


def _extract_chunk_text(inner: dict[str, Any]) -> str:
    content = inner.get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, dict):
        text = content.get("text")
        if isinstance(text, str):
            return text
    elif isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict) and isinstance(item.get("text"), str):
                parts.append(item["text"])
        if parts:
            return "".join(parts)
    text = inner.get("text")
    return text if isinstance(text, str) else ""


def _partition_update_segments(updates: list[dict[str, Any]]) -> tuple[list[str], str, bool]:
    ended_on_tool_call = False
    segments: list[str] = []
    current_chunks: list[str] = []
    thought_chunks: list[str] = []
    for upd in updates:
        if not isinstance(upd, dict):
            continue
        inner = upd.get("update") if isinstance(upd.get("update"), dict) else upd
        if not isinstance(inner, dict):
            continue
        kind = str(inner.get("sessionUpdate") or "").strip()
        if kind == "agent_message_chunk":
            chunk = _extract_chunk_text(inner)
            if chunk:
                current_chunks.append(chunk)
                if chunk.strip():
                    ended_on_tool_call = False
        elif kind in ("tool_call", "tool_call_update"):
            ended_on_tool_call = True
            if current_chunks:
                segments.append("".join(current_chunks))
                current_chunks = []
        elif kind == "agent_thought_chunk":
            chunk = _extract_chunk_text(inner)
            if chunk:
                thought_chunks.append(chunk)
    if current_chunks:
        segments.append("".join(current_chunks))
    non_empty_segments = [s for s in segments if s.strip()]
    return non_empty_segments, "".join(thought_chunks), ended_on_tool_call


def _json_objects(text: str) -> list[tuple[str, dict[str, Any]]]:
    objects = []
    for candidate in [text, *re.findall(r"```(?:json)?\s*(.*?)```", text, re.I | re.S)]:
        try:
            value = json.loads(candidate)
        except (ValueError, RecursionError):
            continue
        if isinstance(value, dict):
            objects.append((candidate.strip(), value))
    return objects


def _has_json_object(text: str) -> bool:
    return bool(_json_objects(text))


def _extract_json_envelope_text(text: str) -> str | None:
    for candidate, value in _json_objects(text):
        if isinstance(value.get("status"), str) and isinstance(value.get("summary"), str):
            return candidate
    return None


def _extract_update_texts(updates: list[dict[str, Any]]) -> tuple[str, str]:
    non_empty_segments, thought_text, _ = _partition_update_segments(updates)
    if not non_empty_segments:
        return "", thought_text
    for segment in reversed(non_empty_segments):
        if _extract_json_envelope_text(segment) is not None:
            return segment.strip(), thought_text
    return non_empty_segments[-1].strip(), thought_text


def _extract_update_metadata(updates: list[dict[str, Any]]) -> dict[str, Any]:
    non_empty_segments, _, ended_on_tool_call = _partition_update_segments(updates)
    message_ids: list[str] = []
    seen_ids: set[str] = set()
    for upd in updates:
        if not isinstance(upd, dict):
            continue
        inner = upd.get("update") if isinstance(upd.get("update"), dict) else upd
        if not isinstance(inner, dict):
            continue
        inner_meta = inner.get("_meta") if isinstance(inner.get("_meta"), dict) else {}
        for cand in (upd.get("messageId"), inner.get("messageId"), inner_meta.get("messageId")):
            if isinstance(cand, str):
                clean = cand.strip()[:256]
                if clean and clean not in seen_ids:
                    seen_ids.add(clean)
                    message_ids.append(clean)
    return {
        "message_ids": message_ids,
        "last_message_id": message_ids[-1] if message_ids else None,
        "ended_on_tool_call": ended_on_tool_call,
        "narration_segments": [s[:512] for s in non_empty_segments[:-1][:16]],
    }


def _find_meta_key(node: Any, target_key: str, depth: int = 0) -> Any:
    if depth > 6 or not isinstance(node, dict):
        return None
    if target_key in node:
        val = node[target_key]
        if isinstance(val, dict) and val:
            return dict(val)
        if isinstance(val, str) and val.strip():
            return val.strip()
    for val in node.values():
        if isinstance(val, dict):
            found = _find_meta_key(val, target_key, depth + 1)
            if found is not None:
                return found
    return None


def _extract_session_failure(updates: list[dict[str, Any]]) -> dict[str, Any] | str | None:
    failure: dict[str, Any] | str | None = None
    for upd in updates:
        if not isinstance(upd, dict):
            continue
        inner = upd.get("update") if isinstance(upd.get("update"), dict) else upd
        if not isinstance(inner, dict):
            continue
        if str(inner.get("sessionUpdate") or "").strip() != "session_info_update":
            continue
        for err_cand in (inner.get("error"), upd.get("error")):
            if isinstance(err_cand, dict) and err_cand:
                failure = dict(err_cand)
            elif isinstance(err_cand, str) and err_cand.strip():
                failure = err_cand.strip()
        for meta_cand in (inner.get("_meta"), upd.get("_meta")):
            found = _find_meta_key(meta_cand, "sessionFailure")
            if found is not None:
                failure = found
    return failure
