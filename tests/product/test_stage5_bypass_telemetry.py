"""Stage 5 (Measure 5) tests: compute_bypass_metrics & collect_unified_telemetry."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3

from agent_mesh.unified_telemetry import (
    collect_unified_telemetry,
    compute_bypass_metrics,
    render_unified_telemetry,
)


def _seed_tool_audit(db_path: Path) -> None:
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            "CREATE TABLE tool_calls (tool_name TEXT, ts REAL, error_code TEXT, session_id TEXT)"
        )
        rows = [
            ("universal_code_search", 100.0, "", "s1"),
            ("code_slicer", 105.0, "", "s1"),
            ("code_test_runner", 110.0, "INPUT_SCHEMA_INVALID", "s1"),
            ("Bash", 125.0, "", "s1"),  # fallback within 15s of schema reject
            ("code_test_runner", 200.0, "INPUT_SCHEMA_INVALID", "s2"),  # no bash fallback
            ("ai_sdk_search", 210.0, "", "s2"),
        ]
        conn.executemany("INSERT INTO tool_calls VALUES (?, ?, ?, ?)", rows)
        conn.commit()
    finally:
        conn.close()


def test_compute_bypass_metrics_all_4_kpis(tmp_path: Path) -> None:
    db_path = tmp_path / "tool_audit.db"
    _seed_tool_audit(db_path)

    gov_path = tmp_path / "bus_governance_audit.jsonl"
    gov_rows = [
        {"tool_name": "Bash", "rules": ["GOV3001"], "elapsed_ms": 18.5, "correlation_id": "s3", "ts_epoch": 300.0},
        {"tool_name": "Edit", "rules": [], "elapsed_ms": 9.2, "correlation_id": "s3", "ts_epoch": 305.0},
        {"tool_name": "Bash", "rules": ["GOV3002"], "elapsed_ms": 42.1, "correlation_id": "s3", "ts_epoch": 310.0},
        {"tool_name": "Read", "rules": [], "elapsed_ms": 5.0, "correlation_id": "s3", "ts_epoch": 315.0},
    ]
    gov_path.write_text("\n".join(json.dumps(r) for r in gov_rows) + "\n", encoding="utf-8")

    metrics = compute_bypass_metrics(tool_audit_db=db_path, governance_audit_jsonl=gov_path)
    assert metrics["available"] is True
    assert metrics["bus_calls"] == 5
    assert metrics["bypass_shell_calls"] == 3  # 1 in tool_audit + 2 in gov_audit
    assert metrics["bus_adoption_rate"] == round(5 / 8, 4)
    assert metrics["pretooluse_redirects"] == 2
    assert metrics["pretooluse_redirect_rate"] == 0.5
    assert metrics["schema_rejects"] == 2
    assert metrics["schema_reject_bash_fallbacks"] == 1
    assert metrics["schema_reject_to_bash_fallback_rate"] == 0.5
    assert metrics["hook_overhead_ms"]["samples"] == 4
    assert metrics["hook_overhead_ms"]["max"] == 42.1

    snap = collect_unified_telemetry(
        state_dir=tmp_path,
        tool_audit_db=db_path,
        governance_audit_jsonl=gov_path,
    )
    rendered = render_unified_telemetry(snap)
    assert "Bypass KPIs:" in rendered
    assert "adoption=62.5%" in rendered
