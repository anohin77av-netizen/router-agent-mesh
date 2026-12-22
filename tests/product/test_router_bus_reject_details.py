"""Tests for appending compact rejection details JSON in RouterBusMcpServer."""

from __future__ import annotations

import copy
import json
from unittest.mock import Mock

from agent_mesh.router_bus_mcp import RouterBusMcpServer


def _call_rejected(monkeypatch, task_result: dict, *, tool_name: str = "mesh_invoke") -> dict:
    monkeypatch.setenv("MESH_MCP_VIEW", "full")
    rpc = {"jsonrpc": "2.0", "id": 1, "result": task_result}
    server = RouterBusMcpServer(
        board=Mock(),
        bearer_token="",
        modular_mcp_tools=True,
        transport_fn=lambda _req: rpc,
    )
    monkeypatch.setattr(server, "_call_tool_with_context", lambda *_a, **_kw: rpc)
    resp = server.handle_rpc(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool_name, "arguments": {}}}
    )
    return resp["result"]


def test_rejection_with_findings_appends_compact_json_and_preserves_contract(monkeypatch):
    long_details = "DELETE FROM orders without WHERE clause; " + ("x" * 240)
    task = {
        "id": "task-1",
        "status": {"state": "rejected"},
        "error_code": "REJECT",
        "error_cause": "Структурная регрессия SQL: MISSING_WHERE (1 шт.)",
        "wp1_contract": {"receipt_id": "rcpt_wp1_fallback"},
        "tool_result": {
            "counts": {"MISSING_WHERE": 1},
            "severity_counts": {"CRITICAL": 1},
            "receipt": {"receipt_id": "rcpt_gate_12345678"},
            "findings": [
                {
                    "anomaly_type": "MISSING_WHERE",
                    "severity": "CRITICAL",
                    "symbol_name": "purge_orders",
                    "target_location": "app/db.py:42",
                    "details": long_details,
                    "extra_ignored_field": "must_not_appear",
                    "code_snippet": "DELETE FROM orders",
                }
            ],
        },
    }
    snapshot = copy.deepcopy(task)

    result = _call_rejected(monkeypatch, task)
    assert result["isError"] is True
    assert result["structuredContent"] == {
        "code": "REJECT",
        "message": "Структурная регрессия SQL: MISSING_WHERE (1 шт.)",
        "data": snapshot,
    }

    text = result["content"][0]["text"]
    lines = text.split("\n")
    assert len(lines) == 2
    assert lines[0] == "REJECT: Структурная регрессия SQL: MISSING_WHERE (1 шт.)"
    assert len(lines[1]) <= 2000

    parsed = json.loads(lines[1])
    assert parsed["counts"] == {"MISSING_WHERE": 1}
    assert parsed["severity_counts"] == {"CRITICAL": 1}
    assert parsed["receipt_id"] == "rcpt_gate_12345678"
    assert parsed["findings_total"] == 1
    assert len(parsed["findings"]) == 1
    finding = parsed["findings"][0]
    assert set(finding.keys()) == {
        "anomaly_type",
        "severity",
        "symbol_name",
        "target_location",
        "details",
    }
    assert finding["anomaly_type"] == "MISSING_WHERE"
    assert finding["severity"] == "CRITICAL"
    assert finding["symbol_name"] == "purge_orders"
    assert finding["target_location"] == "app/db.py:42"
    assert len(finding["details"]) <= 200
    assert finding["details"].endswith("...")
    assert "must_not_appear" not in lines[1]


def test_rejection_nested_in_artifacts_uses_nested_tool_result(monkeypatch):
    task = {
        "status": {"state": "rejected"},
        "error_code": "REJECT",
        "error_cause": "Gate failed",
        "artifacts": [
            {
                "name": "mk4_bus_artifact",
                "parts": [
                    {
                        "kind": "data",
                        "data": {
                            "tool_result": {
                                "counts": {"BARE_EXCEPT": 1},
                                "severity_counts": {"HIGH": 1},
                                "findings": [
                                    {
                                        "anomaly_type": "BARE_EXCEPT",
                                        "severity": "HIGH",
                                        "symbol_name": "run_step",
                                        "target_location": "mod.py:10",
                                        "details": "bare except block",
                                    }
                                ],
                            }
                        },
                    }
                ],
            }
        ],
    }

    result = _call_rejected(monkeypatch, task)
    lines = result["content"][0]["text"].split("\n")
    assert len(lines) == 2
    assert lines[0] == "REJECT: Gate failed"
    parsed = json.loads(lines[1])
    assert "receipt_id" not in parsed
    assert parsed["counts"] == {"BARE_EXCEPT": 1}
    assert parsed["severity_counts"] == {"HIGH": 1}
    assert parsed["findings_total"] == 1
    assert parsed["findings"][0]["symbol_name"] == "run_step"


def test_rejection_with_more_than_five_findings_caps_at_five(monkeypatch):
    findings = [
        {
            "anomaly_type": "SILENT_EXCEPT",
            "severity": "MEDIUM",
            "symbol_name": f"fn_{idx}",
            "target_location": f"pkg/mod.py:{10 + idx}",
            "details": f"issue number {idx}",
        }
        for idx in range(8)
    ]
    task = {
        "status": {"state": "rejected"},
        "error_code": "REJECT",
        "error_cause": "Too many anomalies",
        "tool_result": {
            "counts": {"SILENT_EXCEPT": 8},
            "severity_counts": {"MEDIUM": 8},
            "findings": findings,
        },
    }

    result = _call_rejected(monkeypatch, task)
    lines = result["content"][0]["text"].split("\n")
    assert len(lines) == 2
    parsed = json.loads(lines[1])
    assert parsed["findings_total"] == 8
    assert len(parsed["findings"]) == 5
    assert [f["symbol_name"] for f in parsed["findings"]] == [f"fn_{i}" for i in range(5)]
    assert len(result["structuredContent"]["data"]["tool_result"]["findings"]) == 8


def test_rejection_exceeding_2000_chars_drops_findings_from_end_and_stays_valid_json(monkeypatch):
    findings = [
        {
            "anomaly_type": "LONG_ANOMALY_TYPE_" + ("A" * 60),
            "severity": "CRITICAL",
            "symbol_name": f"sym_{idx}_" + ("S" * 180),
            "target_location": f"very/deep/path/module_{idx}_" + ("P" * 180) + ".py:999",
            "details": f"detail_{idx}_" + ("D" * 250),
        }
        for idx in range(5)
    ]
    task = {
        "status": {"state": "rejected"},
        "error_code": "REJECT",
        "error_cause": "Oversized findings",
        "tool_result": {
            "counts": {"LONG_ANOMALY": 5},
            "severity_counts": {"CRITICAL": 5},
            "receipt_id": "rcpt_oversize_1234",
            "findings": findings,
        },
    }

    result = _call_rejected(monkeypatch, task)
    lines = result["content"][0]["text"].split("\n")
    assert len(lines) == 2
    assert lines[0] == "REJECT: Oversized findings"
    assert len(lines[1]) <= 2000

    parsed = json.loads(lines[1])
    assert parsed["findings_total"] == 5
    assert 0 < len(parsed["findings"]) < 5
    kept_names = [f["symbol_name"] for f in parsed["findings"]]
    assert kept_names == [findings[i]["symbol_name"] for i in range(len(kept_names))]
    assert parsed["receipt_id"] == "rcpt_oversize_1234"


def test_rejection_without_findings_or_counts_leaves_text_unchanged_byte_for_byte(monkeypatch):
    for task in (
        {
            "status": {"state": "rejected"},
            "error_code": "REJECT",
            "error_cause": "Plain failure without gate findings",
            "tool_result": {"status": "failed", "error": "boom"},
        },
        {
            "status": {"state": "rejected"},
            "error_code": "REJECT",
            "error_cause": "Empty gate containers",
            "tool_result": {"findings": [], "counts": {}, "severity_counts": {}},
        },
        {
            "status": {"state": "failed"},
            "error_code": "TASK_FAILED",
            "error_cause": "No tool result at all",
        },
    ):
        result = _call_rejected(monkeypatch, task)
        expected = f"{task['error_code']}: {task['error_cause']}"
        assert result["content"][0]["text"] == expected
        assert result["isError"] is True


def test_rejection_with_invalid_findings_and_nonstandard_field_types_does_not_raise(monkeypatch):
    # Case 1: findings is wrong type alongside counts
    task_wrong_type = {
        "status": {"state": "rejected"},
        "error_code": "REJECT",
        "error_cause": "Malformed findings",
        "tool_result": {
            "counts": {"MISSING_WHERE": 1},
            "severity_counts": "not-a-dict",
            "receipt_id": 12345,
            "findings": "not-a-list",
        },
    }
    res1 = _call_rejected(monkeypatch, task_wrong_type)
    lines1 = res1["content"][0]["text"].split("\n")
    assert len(lines1) == 2
    parsed1 = json.loads(lines1[1])
    assert parsed1["counts"] == {"MISSING_WHERE": 1}
    assert parsed1["severity_counts"] == {}
    assert "receipt_id" not in parsed1
    assert parsed1["findings"] == []
    assert parsed1["findings_total"] == 0

    # Case 2: findings is wrong type alone -> no crash, text unchanged
    task_wrong_alone = {
        "status": {"state": "rejected"},
        "error_code": "REJECT",
        "error_cause": "Wrong type alone",
        "tool_result": {"findings": 98765},
    }
    res2 = _call_rejected(monkeypatch, task_wrong_alone)
    assert res2["content"][0]["text"] == "REJECT: Wrong type alone"

    # Case 3: mixed invalid items and exotic field types inside findings
    task_mixed = {
        "status": {"state": "rejected"},
        "error_code": "REJECT",
        "error_cause": "Exotic field types",
        "tool_result": {
            "findings": [
                "not-a-mapping",
                None,
                42,
                {
                    "anomaly_type": 404,
                    "severity": ["HIGH"],
                    "symbol_name": ("mod", "fn"),
                    "target_location": {"file": "a.py", "line": 12},
                    "details": {"bad_float": float("nan"), "raw": b"bytes-info", "obj": object()},
                },
            ]
        },
    }
    res3 = _call_rejected(monkeypatch, task_mixed)
    lines3 = res3["content"][0]["text"].split("\n")
    assert len(lines3) == 2
    assert len(lines3[1]) <= 2000
    parsed3 = json.loads(lines3[1])
    assert parsed3["findings_total"] == 1
    assert len(parsed3["findings"]) == 1
    assert isinstance(parsed3["findings"][0]["details"], str)
    assert len(parsed3["findings"][0]["details"]) <= 200


def test_rejection_redacts_secret_like_values_in_details(monkeypatch):
    fake_sk = "sk" + "-" + "projTest" + "SecretValue987654321"
    fake_bearer = "Bea" + "rer " + "tok_secret_value_1234567890"
    task = {
        "status": {"state": "rejected"},
        "error_code": "REJECT",
        "error_cause": "Secret found in diff",
        "tool_result": {
            "counts": {"SECRET_CHECK": 2},
            "severity_counts": {"CRITICAL": 2},
            "findings": [
                {
                    "anomaly_type": "SECRET_CHECK",
                    "severity": "CRITICAL",
                    "symbol_name": "load_cfg",
                    "target_location": "cfg.py:15",
                    "details": f"key={fake_sk} header={fake_bearer}",
                },
                {
                    "anomaly_type": "SECRET_CHECK",
                    "severity": "CRITICAL",
                    "symbol_name": "load_cfg_boundary",
                    "target_location": "cfg.py:25",
                    "details": ("z" * 190) + " " + fake_sk,
                },
            ],
        },
    }

    result = _call_rejected(monkeypatch, task)
    text = result["content"][0]["text"]
    assert fake_sk not in text
    assert "SecretValue987654321" not in text
    assert "tok_secret_value_1234567890" not in text

    lines = text.split("\n")
    assert len(lines) == 2
    parsed = json.loads(lines[1])
    assert "<redacted>" in parsed["findings"][0]["details"]
    assert len(parsed["findings"][1]["details"]) <= 200
