"""Read-only aggregate telemetry for the local Mesh runtime."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from contextlib import closing
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import tempfile
import time
from typing import Any

from agent_mesh.events import redact_secrets


def _connect(path: Path) -> sqlite3.Connection:
    return sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, timeout=0.25)


def _identifier(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _tables(db: sqlite3.Connection) -> list[str]:
    return [
        row[0] for row in db.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name"
        )
        if not row[0].startswith("sqlite_")
    ]


def _columns(db: sqlite3.Connection, table: str) -> set[str]:
    return {row[1].lower() for row in db.execute(f"PRAGMA table_info({_identifier(table)})")}


def _label(value: object) -> str:
    if isinstance(value, str):
        if redact_secrets(value) == value and re.fullmatch(r"[\w./:@<>-]{1,160}", value):
            return value
    return "<redacted>"


def _router_audit(path: Path) -> dict[str, Any]:
    empty = {"available": False, "path": str(path), "total_calls": 0, "error_count": 0, "by_tool": {}}
    predicates = {
        "ok": "IN ('0', 'false', 'no')",
        "success": "IN ('0', 'false', 'no')",
        "allowed": "IN ('0', 'false', 'no')",
        "status": "IN ('error', 'failed', 'failure', 'fail', 'denied', 'timeout')",
        "error": "NOT IN ('', '0', 'false', 'none', 'null')",
    }
    try:
        if not path.is_file():
            return empty
        with closing(_connect(path)) as db:
            for table in _tables(db):
                columns = _columns(db, table)
                tool = next((name for name in ("tool_name", "tool") if name in columns), None)
                if tool is None:
                    continue
                errors = [
                    f"LOWER(TRIM(CAST({_identifier(name)} AS TEXT))) {predicate}"
                    for name, predicate in predicates.items() if name in columns
                ]
                if not errors and not columns.intersection({"duration_ms", "latency_ms"}):
                    continue
                failure = " OR ".join(errors) or "0"
                rows = db.execute(
                    f"SELECT {_identifier(tool)}, COUNT(*), "
                    f"SUM(CASE WHEN {failure} THEN 1 ELSE 0 END) "
                    f"FROM {_identifier(table)} GROUP BY {_identifier(tool)}"
                )
                counts: Counter[str] = Counter()
                error_count = 0
                for label, count, failed in rows:
                    counts[_label(label)] += count
                    error_count += failed
                return {
                    **empty,
                    "available": bool(counts),
                    "total_calls": sum(counts.values()),
                    "error_count": error_count,
                    "by_tool": dict(sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:20]),
                }
    except (OSError, sqlite3.Error):
        pass
    return empty


def _gateway_ledger(path: Path) -> dict[str, Any]:
    result: dict[str, Any] = dict.fromkeys(
        ("total", "running", "completed", "failed", "canceled", "quarantined"), 0
    )
    result.update(available=False, by_owner={})
    try:
        if not path.is_file():
            return result
        with closing(_connect(path)) as db:
            # TaskBook initializes and migrates its database on construction.
            # Project only the metadata needed for these counters.
            rows = db.execute("""
                SELECT json_extract(safe_record, '$.owner_key'),
                       json_extract(safe_record, '$.status.state'),
                       json_extract(safe_record, '$.outcome'),
                       json_extract(safe_record, '$.cleanup_state')
                FROM (
                    SELECT CASE WHEN json_valid(record) THEN record END AS safe_record
                    FROM tasks
                )
            """)
            owners: Counter[str] = Counter()
            for owner, state, outcome, cleanup in rows:
                result["total"] += 1
                owners[_label(owner if owner is not None else "unknown")] += 1
                if state == "running":
                    result["running"] += 1
                elif outcome in ("completed", "failed", "canceled"):
                    result[outcome] += 1
                if cleanup == "quarantined":
                    result["quarantined"] += 1
            result.update(available=True, by_owner=dict(owners))
    except (OSError, sqlite3.Error):
        pass
    return result


def _hooks(path: Path | str | None) -> dict[str, Any]:
    empty = dict.fromkeys(("events", "sessions_observed", "tool_calls", "tool_denials", "shadow_would_deny"), 0)
    result: dict[str, Any] = dict(empty, available=False, contracts_observed=[], avg_tool_duration_ms=0.0, by_model={})
    try:
        from tool_broker.compliance.antigravity_statistics import default_statistics_path, summarize_statistics

        source = default_statistics_path() if path is None else Path(path)
        if not source.is_file():
            return result
        summary = summarize_statistics(source)
        return {
            **{key: int(summary.get(key, 0)) for key in empty},
            "available": True,
            "contracts_observed": [_label(contract) for contract in summary["contracts_observed"]],
            "avg_tool_duration_ms": float(summary["avg_tool_duration_ms"]),
            "by_model": {_label(k): int(v) for k, v in (summary.get("by_model") or {}).items()},
        }
    except (ImportError, OSError, ValueError, TypeError, KeyError, AttributeError):
        return result


def _count_rows(path: Path, prefix: str, table_names: set[str]) -> int:
    try:
        if path.is_file():
            with closing(_connect(path)) as db:
                return sum(
                    db.execute(f"SELECT COUNT(*) FROM {_identifier(table)}").fetchone()[0]
                    for table in _tables(db) if table in table_names or table.startswith(prefix)
                )
    except (OSError, sqlite3.Error):
        pass
    return 0


def _bridges(state: Path) -> dict[str, int]:
    try:
        artifacts = sum(path.is_file() for path in (state / "egress_artifacts").rglob("*"))
        chatgpt = sum(
            _count_rows(path, "chatgpt_", {"tasks"})
            for path in state.glob("chatgpt_web*.sqlite3")
        )
    except OSError:
        artifacts = chatgpt = 0
    return {
        "egress_artifact_count": artifacts,
        "staging_records": _count_rows(state / "two_step_staging.sqlite3", "staging", set()),
        "chatgpt_web_tasks": chatgpt,
    }


def collect_unified_telemetry(
    state_dir: Path | str,
    workspace: Path | str | None = None,
    tool_audit_db: Path | str | None = None,
    hook_events_path: Path | str | None = None,
) -> dict[str, Any]:
    state = Path(state_dir).resolve()
    audit_path = (
        Path(tool_audit_db) if tool_audit_db is not None else
        Path(os.getenv("LOCALAPPDATA") or tempfile.gettempdir()) / "router_v6" / "tool_audit.db"
    )
    return {
        "schema_version": 1,
        "timestamp": time.time(),
        "state_dir": str(state),
        "workspace": str(Path(workspace).resolve()) if workspace is not None else None,
        "router_mcp": _router_audit(audit_path),
        "gateway_ledger": _gateway_ledger(state / "tasks.sqlite3"),
        "antigravity_hooks": _hooks(hook_events_path),
        "bridges_and_egress": _bridges(state),
    }


def render_unified_telemetry(snapshot: dict[str, Any]) -> str:
    router = snapshot["router_mcp"]
    gateway = snapshot["gateway_ledger"]
    hooks = snapshot["antigravity_hooks"]
    bridges = snapshot["bridges_and_egress"]
    return "\n".join((
        "Router Agent Mesh Unified Telemetry",
        f"Router MCP: {router['total_calls']} calls, {router['error_count']} errors",
        f"Gateway ledger: {gateway['total']} tasks, {gateway['running']} running",
        f"Antigravity hooks: {hooks['events']} events, {hooks['tool_denials']} tool denials",
        f"Bridges: {bridges['staging_records']} staged, {bridges['chatgpt_web_tasks']} ChatGPT web tasks",
        f"Egress: {bridges['egress_artifact_count']} artifacts",
    ))


_INLINE_SECRET_RE = re.compile(
    r"(?:"
    r"\b(?:gh[pousr]_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{12,}|AIza[0-9A-Za-z_-]{12,}"
    r"|hf_[A-Za-z0-9]{12,}|glpat-[A-Za-z0-9_-]{12,}|AKIA[0-9A-Z]{16}|ya29\.[\w.-]{12,})"
    r"|(?i:\b(?:api[_-]?key|password|passwd|secret|private[_-]?key|auth[_-]?token)\s*[:=]\s*['\"]?[^\s'\",;}{]+)"
    r")"
)
_WRITE_WORKER_TOKENS = ("writer", "write", "editor", "edit", "patch", "apply")


def _redact_text_value(value: Any) -> str:
    if value is None:
        return ""
    text = redact_secrets(str(value))
    if isinstance(text, str):
        text = _INLINE_SECRET_RE.sub("<redacted>", text)
    return str(text)


def _redact_extra_mapping(extra: Mapping[str, Any] | None) -> dict[str, Any] | None:
    if extra is None:
        return None
    redacted = redact_secrets(dict(extra))

    def _clean_leaf(node: Any) -> Any:
        if isinstance(node, dict):
            return {str(k): _clean_leaf(v) for k, v in node.items()}
        if isinstance(node, list):
            return [_clean_leaf(item) for item in node]
        if isinstance(node, str):
            return _INLINE_SECRET_RE.sub("<redacted>", node)
        return node

    cleaned = _clean_leaf(redacted)
    return cleaned if isinstance(cleaned, dict) else None


def default_bus_worker_runs_path() -> Path:
    return (
        Path(os.environ.get("LOCALAPPDATA") or tempfile.gettempdir())
        / "router_v6"
        / "bus_worker_runs.jsonl"
    )


def record_bus_worker_run(
    *,
    worker: str,
    context_level: str = "L1",
    cwd_name: str = "",
    input_tokens_est: int = 0,
    latency_s: float = 0.0,
    status: str = "ok",
    failure_kind: str | None = None,
    mode: str = "sync",
    extra: Mapping[str, Any] | None = None,
    log_path: Path | None = None,
) -> Path:
    target = Path(log_path) if log_path is not None else default_bus_worker_runs_path()
    record: dict[str, Any] = {
        "ts": time.time(),
        "worker": _redact_text_value(worker),
        "context_level": _redact_text_value(context_level or "L1"),
        "cwd_name": _redact_text_value(cwd_name),
        "input_tokens_est": max(0, int(input_tokens_est or 0)),
        "latency_s": round(max(0.0, float(latency_s or 0.0)), 4),
        "status": _redact_text_value(status or "ok").lower(),
        "failure_kind": _redact_text_value(failure_kind) if failure_kind else None,
        "mode": _redact_text_value(mode or "sync").lower(),
    }
    safe_extra = _redact_extra_mapping(extra)
    if safe_extra is not None:
        record["extra"] = safe_extra
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
        with open(target, "a", encoding="utf-8") as fh:
            fh.write(line)
            fh.flush()
    except OSError:
        pass
    return target


def _percentile_90(values: list[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil(0.90 * len(ordered)) - 1))
    return round(float(ordered[idx]), 4)


def _is_read_only_worker(worker: str, rows: list[dict[str, Any]]) -> bool:
    explicit_false = any(
        isinstance(row.get("extra"), dict) and row["extra"].get("read_only") is False
        for row in rows
    )
    if explicit_false:
        return False
    explicit_true = any(
        isinstance(row.get("extra"), dict) and row["extra"].get("read_only") is True
        for row in rows
    )
    if explicit_true:
        return True
    lowered = worker.lower()
    return not any(tok in lowered for tok in _WRITE_WORKER_TOKENS)


def _aggregate_bus_worker_runs(source: Path) -> tuple[dict[str, Any], dict[str, bool]]:
    empty: dict[str, Any] = {
        "available": False,
        "path": str(source),
        "total_runs": 0,
        "workers": {},
    }
    if not source.is_file():
        return empty, {}

    by_worker: dict[str, list[dict[str, Any]]] = {}
    try:
        with open(source, "r", encoding="utf-8", errors="replace") as fh:
            for raw_line in fh:
                text = raw_line.strip()
                if not text:
                    continue
                try:
                    row = json.loads(text)
                except (ValueError, TypeError):
                    continue
                if not isinstance(row, dict):
                    continue
                worker = _redact_text_value(row.get("worker") or "unknown") or "unknown"
                by_worker.setdefault(worker, []).append(row)
    except OSError:
        return empty, {}

    workers_summary: dict[str, Any] = {}
    read_only_flags: dict[str, bool] = {}
    total_runs = 0

    for worker in sorted(by_worker):
        rows = by_worker[worker]
        total = len(rows)
        total_runs += total
        ok_count = 0
        error_count = 0
        timeout_count = 0
        latencies: list[float] = []
        tokens: list[int] = []
        failures: Counter[str] = Counter()
        context_levels: Counter[str] = Counter()
        modes: Counter[str] = Counter()

        for row in rows:
            status = str(row.get("status") or "ok").strip().lower()
            if status in {"ok", "success", "completed", "done"}:
                ok_count += 1
            elif status in {"timeout", "timed_out"}:
                timeout_count += 1
            else:
                error_count += 1

            try:
                latencies.append(max(0.0, float(row.get("latency_s") or 0.0)))
            except (TypeError, ValueError):
                latencies.append(0.0)
            try:
                tokens.append(max(0, int(row.get("input_tokens_est") or 0)))
            except (TypeError, ValueError):
                tokens.append(0)

            fk = row.get("failure_kind")
            if isinstance(fk, str) and fk.strip():
                failures[_redact_text_value(fk.strip())] += 1

            ctx = str(row.get("context_level") or "L1").strip() or "L1"
            context_levels[_redact_text_value(ctx)] += 1

            mode = str(row.get("mode") or "sync").strip().lower() or "sync"
            modes[_redact_text_value(mode)] += 1

        workers_summary[worker] = {
            "total": total,
            "ok": ok_count,
            "error": error_count,
            "timeout": timeout_count,
            "p90_latency_s": _percentile_90(latencies),
            "avg_input_tokens_est": round(sum(tokens) / len(tokens), 2) if tokens else 0.0,
            "top_failures": dict(
                sorted(failures.items(), key=lambda item: (-item[1], item[0]))[:10]
            ),
            "context_levels": dict(sorted(context_levels.items())),
            "modes": dict(sorted(modes.items())),
        }
        read_only_flags[worker] = _is_read_only_worker(worker, rows)

    return (
        {
            "available": total_runs > 0,
            "path": str(source),
            "total_runs": total_runs,
            "workers": workers_summary,
        },
        read_only_flags,
    )


def summarize_bus_worker_runs(log_path: Path | None = None) -> dict[str, Any]:
    source = Path(log_path) if log_path is not None else default_bus_worker_runs_path()
    summary, _ = _aggregate_bus_worker_runs(source)
    return summary


def recommend_adaptive_routing(log_path: Path | None = None) -> list[dict[str, str]]:
    source = Path(log_path) if log_path is not None else default_bus_worker_runs_path()
    summary, read_only_flags = _aggregate_bus_worker_runs(source)
    recommendations: list[dict[str, str]] = []

    for worker, stats in summary.get("workers", {}).items():
        p90 = float(stats.get("p90_latency_s") or 0.0)
        modes = stats.get("modes") or {}
        total = int(stats.get("total") or 0)
        if p90 > 120.0 and int(modes.get("submit", 0)) < total:
            recommendations.append(
                {
                    "worker": str(worker),
                    "kind": "use_async_submit",
                    "severity": "action",
                    "recommendation": (
                        f'Recommend mode="submit" for worker {worker!r}: '
                        f"p90_latency_s={p90:.1f}s exceeds 120.0s."
                    ),
                    "reason": f"p90_latency_s={p90:.1f} > 120.0",
                }
            )

        avg_tokens = float(stats.get("avg_input_tokens_est") or 0.0)
        context_levels = stats.get("context_levels") or {}
        has_higher_ctx = any(str(lvl).upper() != "L0" for lvl in context_levels) or not context_levels
        if avg_tokens > 18000.0 and read_only_flags.get(worker, False) and has_higher_ctx:
            recommendations.append(
                {
                    "worker": str(worker),
                    "kind": "downgrade_context_level",
                    "severity": "action",
                    "recommendation": (
                        f"Recommend downgrade context_level -> L0 for read-only worker {worker!r}: "
                        f"avg_input_tokens_est={avg_tokens:.0f} exceeds 18000."
                    ),
                    "reason": f"avg_input_tokens_est={avg_tokens:.0f} > 18000",
                }
            )

        for failure_kind, count in (stats.get("top_failures") or {}).items():
            if int(count) >= 2:
                recommendations.append(
                    {
                        "worker": str(worker),
                        "kind": "repeated_failure",
                        "severity": "warn",
                        "recommendation": (
                            f"Flag repeated failure_kind={failure_kind!r} on worker {worker!r} "
                            f"({int(count)} occurrences)."
                        ),
                        "reason": f"failure_kind={failure_kind} count={int(count)}",
                    }
                )

    return recommendations
