"""Bounded public diagnostics shared by artifact publication and MCP rendering."""

from __future__ import annotations

from collections.abc import Mapping
import json
import math
from typing import Any

from .redaction import redact_secrets


_REJECTION_FINDING_FIELDS: tuple[str, ...] = (
    "anomaly_type",
    "severity",
    "symbol_name",
    "target_location",
    "details",
)
_REJECTION_FINDING_SOURCES: dict[str, tuple[str, ...]] = {
    "anomaly_type": ("anomaly_type", "finding_type", "type", "rule_id"),
    "target_location": ("target_location", "location"),
    "details": ("details", "message"),
}
_MAX_REJECTION_FINDINGS = 5
_MAX_REJECTION_DETAILS_CHARS = 200
_MAX_REJECTION_JSON_CHARS = 2000


def _first_finding_value(raw: Mapping[str, Any], sources: tuple[str, ...]) -> tuple[bool, Any]:
    for src in sources:
        if src not in raw:
            continue
        candidate = raw[src]
        if candidate is None or (isinstance(candidate, str) and not candidate.strip()):
            continue
        return True, candidate
    return False, None


def _to_json_safe(value: Any, *, max_depth: int = 8) -> Any:
    if max_depth <= 0:
        return "<truncated>"
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    if isinstance(value, str):
        return value
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for k, v in value.items():
            safe_k = redact_secrets(k if isinstance(k, str) else str(k))
            out[str(safe_k)] = _to_json_safe(v, max_depth=max_depth - 1)
        return out
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_to_json_safe(item, max_depth=max_depth - 1) for item in value]
    return str(value)


def _format_rejection_finding(raw: Mapping[str, Any]) -> dict[str, Any]:
    entry: dict[str, Any] = {}
    for key in _REJECTION_FINDING_FIELDS:
        sources = _REJECTION_FINDING_SOURCES.get(key)
        if sources is not None:
            found, raw_val = _first_finding_value(raw, sources)
            if not found:
                continue
        else:
            if key not in raw or raw[key] is None:
                continue
            raw_val = raw[key]
        val = redact_secrets(_to_json_safe(raw_val))
        if key == "details" or isinstance(val, str):
            if isinstance(val, str):
                text_val = val
            elif isinstance(val, (dict, list)):
                text_val = redact_secrets(json.dumps(val, ensure_ascii=False, separators=(",", ":"), default=str))
            else:
                text_val = redact_secrets(str(val))
            entry[key] = one_line(text_val)
        else:
            entry[key] = val if len(_dump(val)) <= _MAX_REJECTION_DETAILS_CHARS else one_line(_dump(val))
    return entry


def _dump(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def one_line(value: str, limit: int = _MAX_REJECTION_DETAILS_CHARS) -> str:
    safe = " ".join(redact_secrets(value).split())
    return safe if len(safe) <= limit else safe[:limit - 3] + "..."


def _count(value: Any) -> int:
    return value if type(value) is int and 0 <= value < 2**63 else 0


def rejection_preview(result: Mapping[str, Any], *, receipt_id: str = "",
                      limit: int = _MAX_REJECTION_JSON_CHARS) -> dict[str, Any]:
    raw = result.get("findings")
    rows = [r for r in raw if isinstance(r, Mapping)] if isinstance(raw, (list, tuple)) else []
    total = max(len(rows), _count(result.get("total_anomalies")), _count(result.get("findings_total")))
    data: dict[str, Any] = {"counts": {}, "severity_counts": {}, "findings": [], "findings_total": total}
    if not total and not any(isinstance(result.get(k), Mapping) and result[k] for k in ("counts", "severity_counts")):
        return {}
    receipt = result.get("receipt")
    for value in (result.get("receipt_id"), receipt.get("receipt_id") if isinstance(receipt, Mapping) else None,
                  receipt_id):
        if isinstance(value, str) and value.strip():
            data["receipt_id"] = one_line(value, 128)
            break
    if result.get("findings_truncated") is True or total > _MAX_REJECTION_FINDINGS or total > len(rows):
        data["findings_truncated"] = True
    for row in rows[:_MAX_REJECTION_FINDINGS]:
        finding = _format_rejection_finding(row)
        if finding:
            data["findings"].append(finding)
    if result.get("counts_truncated") is True:
        data["counts_truncated"] = True
    for key in ("counts", "severity_counts"):
        counts = result.get(key)
        if isinstance(counts, Mapping):
            for name, count in counts.items():
                if len(data[key]) >= 32 or len(str(name)) > 96:
                    data["counts_truncated"] = True
                    break
                if type(count) is int and 0 <= count < 2**63:
                    data[key][redact_secrets(str(name))] = count
                else:
                    data["counts_truncated"] = True
    # Reserve the first diagnostic even if an untrusted count map dominates the response.
    if len(_dump(data)) > limit:
        for key in ("counts", "severity_counts"):
            if len(_dump(data[key])) > limit // 4:
                data[key] = {}
                data["counts_truncated"] = True
    while len(_dump(data)) > limit and len(data["findings"]) > 1:
        data["findings"].pop()
        data["findings_truncated"] = True
    if len(_dump(data)) > limit and data["findings"]:
        data["findings_truncated"] = True
        first = data["findings"][0]
        for key in ("symbol_name", "target_location", "severity", "details"):
            if len(_dump(data)) <= limit or len(first) == 1:
                break
            first.pop(key, None)
        if len(_dump(data)) > limit:
            data.pop("receipt_id", None)
            for key, value in first.items():
                first[key] = one_line(str(value), 48)
    return data if len(_dump(data)) <= limit else {}


def test_preview(result: Mapping[str, Any]) -> dict[str, Any]:
    summary = result.get("summary")
    if not isinstance(summary, Mapping):
        return {}
    counts = {k: _count(summary[k]) for k in ("passed", "failed", "errors") if type(summary.get(k)) is int}
    raw = result.get("failures")
    rows = [r for r in raw if isinstance(r, Mapping)] if isinstance(raw, (list, tuple)) else []
    for key in ("skipped", "xfailed", "xpassed", "collection_error"):
        count = _count(summary.get(key))
        if key == "collection_error" and not count:
            count = sum(r.get("outcome") == key for r in rows)
        if count:
            counts[key] = count
    named = [r for r in rows if isinstance(r.get("test_id"), str) and r["test_id"].strip()]
    if not counts and not named:
        return {}
    failures = []
    for row in named:
        reason = ""
        for key in ("message", "error_class", "short_traceback"):
            value = row.get(key)
            if isinstance(value, str) and value.strip():
                reason = redact_secrets(value).strip()
                if key == "short_traceback":
                    reason = reason.splitlines()[0]
                break
        item = {"test_id": redact_secrets(row["test_id"]), "message": one_line(reason)}
        if type(row.get("line")) is int and 0 <= row["line"] < 2**63:
            item["line"] = row["line"]
        failures.append(item)
    execution = result.get("execution")
    omitted = _count(execution.get("omitted_failures")) if isinstance(execution, Mapping) else 0
    return {"summary": counts, "failures": failures,
            "omitted_failures": _count(result.get("omitted_failures", omitted)) + len(named) - len(failures)}


def with_rejection_preview(stub: dict[str, Any], result: Mapping[str, Any], max_bytes: int) -> dict[str, Any]:
    """Attach diagnostics only within the space left by the artifact and mandatory evidence."""
    verification = result.get("verification_result")
    if not isinstance(verification, Mapping) or verification.get("gate_outcome") not in ("REJECT", "ERROR"):
        return stub
    preview = rejection_preview(result)
    if preview:
        preview["total_anomalies"] = preview.pop("findings_total")
    else:
        preview = test_preview(result)
    if preview.get("failures"):
        rows = preview["failures"]
        total = len(rows) + preview["omitted_failures"]
        for compact in (False, True):
            items = [{"test_id": r["test_id"]} for r in rows] if compact else rows
            candidate = {**stub, **preview, "failures": items}
            if len(_dump(candidate).encode("utf-8")) <= max_bytes:
                return candidate
        preview["failures"] = rows[:8]
        preview["omitted_failures"] = total - len(preview["failures"])
    while preview:
        candidate = {**stub, **preview}
        if len(_dump(candidate).encode("utf-8")) <= max_bytes:
            return candidate
        if preview.get("findings"):
            if len(preview["findings"]) == 1 and (preview.get("counts") or preview.get("severity_counts")):
                preview["counts"] = preview["severity_counts"] = {}
                preview["counts_truncated"] = True
            else:
                preview["findings"].pop()
                preview["findings_truncated"] = True
        elif preview.get("failures"):
            preview["failures"].pop()
            preview["omitted_failures"] += 1
        else:
            break
    return stub
