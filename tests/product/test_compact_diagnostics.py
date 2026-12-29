import copy
import json

import pytest

from agent_mesh.rejection import with_rejection_preview
from agent_mesh.router_bus_mcp import (
    RouterBusMcpServer, _extract_task_failure_detail, _format_rejection_details_json, _format_test_failures,
)


@pytest.mark.parametrize("source", ["health", "stderr", "logs", "error", "reason", "message"])
@pytest.mark.parametrize("prefix", ["api_key=", "sk-", "ghp_", "Bearer ", "Authorization: "])
def test_failure_redacts_before_normalizing_and_cutting(source, prefix):
    limit = 240 if source in ("stderr", "logs") else 400
    raw = "before\n\t" + " " * 480 + "after " + "x" * (limit - 40) + " " + prefix + "SYNTHETIC" * 10
    tool = {source: {"reason": raw} if source == "health" else raw}
    _, text = _extract_task_failure_detail({"tool_result": tool}, "failed")
    assert "before after" in text and "SYNTH" not in text and len(text) <= 400
    assert "<redacted>" in text


def test_health_and_cause_precedence():
    tool = {"status": "degraded", "health": {"reason": "Synthetic disconnect"}}
    entry = {"tool_result": tool}
    assert _extract_task_failure_detail(entry, "failed")[1] == "Synthetic disconnect"
    tool["error"] = "Broken"
    assert _extract_task_failure_detail(entry, "failed")[1] == "Broken"
    entry["error_cause"] = "Explicit"
    assert _extract_task_failure_detail(entry, "failed")[1] == "Explicit"
    assert _extract_task_failure_detail({"tool_result": {"status": "degraded"}}, "failed")[1] == "status=degraded"


def test_failed_tests_reasons_and_counts():
    failures = [
        {"test_id": "t::case_0", "message": None, "error_class": "", "line": 0},
        {"test_id": "t::case_1", "short_traceback": " \n  first line\nignored", "line": 7},
        {"test_id": "t::case_2", "message": " boom\n  detail", "error_class": "ignored", "line": True},
        {"test_id": "t::case_3", "error_class": "Class", "outcome": "collection_error"},
        {"test_id": "t::case_4", "message": "api_key=SYNTHETIC"},
        {"test_id": "t::case_5"}, {"test_id": "t::case_6"}, {}, None,
    ]
    tool = {"summary": {"passed": 3, "failed": 5, "errors": 1, "skipped": 2, "xpassed": 1, "xfailed": 0},
            "failures": failures}
    lines = _format_test_failures({"tool_result": tool}).splitlines()
    assert lines == [
        "tests: passed=3 failed=5 errors=1 skipped=2 xpassed=1 collection_error=1",
        "FAIL t::case_0 (line 0)", "FAIL t::case_1 (line 7): first line", "FAIL t::case_2: boom detail",
        "FAIL t::case_3: Class", "FAIL t::case_4: api_key=<redacted>", "FAIL t::case_5", "FAIL t::case_6",
    ]
    assert _format_test_failures({"tool_result": {"status": "error"}}) == ""
    assert _format_test_failures({"tool_result": {"summary": {"errors": 1}, "failures": None}}) == "tests: errors=1"


@pytest.mark.parametrize("key", ["message", "error_class", "short_traceback"])
def test_failed_tests_limits_and_secrets(key):
    value = "t\n " + "x" * 175 + " ghp_" + "SYNTHETIC" * 8 + " y" * 120
    result = {"summary": {"failed": 12}, "failures": [{"test_id": value, key: value}] * 12}
    text = _format_test_failures({"tool_result": result})
    assert "SYNTH" not in text and "None" not in text and len(text) <= 2000
    assert text.splitlines()[1].startswith("FAIL t x") and "structuredContent.data" in text
    assert all(len(line) <= 407 and not line.endswith(": ") for line in text.splitlines())


@pytest.mark.parametrize("ref", [{"$ref": "#/tool_result"}, {"artifact_ref": "synthetic"}, {},
                                 {"status": "stored_as_artifact", "artifact": {"path": "never-open"}}])
@pytest.mark.parametrize("wrapped", [True, False])
def test_references_do_not_mask_data(ref, wrapped):
    data = {"findings": [{"type": "synthetic", "message": "api_key=SYNTHETIC"}], "total_anomalies": 8,
            "receipt": {"receipt_id": "synthetic-id"}}
    task = {"tool_result": ref, "artifacts": [{"name": "mk4_bus_artifact", "parts": [
        {"kind": "data", "data": {"tool_result": {"$ref": "#/tool_result"}}},
        {"kind": "text", "text": "ignored"},
        {"kind": "data", "data": {"tool_result": data} if wrapped else data},
    ]}]}
    frozen = copy.deepcopy(task)
    details = json.loads(_format_rejection_details_json(task))
    assert details["findings"] == [{"anomaly_type": "synthetic", "details": "api_key=<redacted>"}]
    assert details["findings_total"] == 8 and details["findings_truncated"]
    assert details["receipt_id"] == "synthetic-id" and task == frozen
    assert _format_rejection_details_json({"tool_result": ref}) == ""


def test_hostile_counts_and_first_finding_fit():
    huge = "例" * 4000
    row = {"type": huge, "location": huge, "message": "api_key=SYNTHETIC " + huge, "severity": huge,
           "symbol_name": huge}
    data = {"counts": {str(i) * 20: i for i in range(500)}, "severity_counts": {huge: 1},
            "findings": [row] * 12, "receipt_id": huge, "verification_result": {"gate_outcome": "REJECT"}}
    text = _format_rejection_details_json({"tool_result": data})
    got = json.loads(text)
    assert got["findings"] and got["findings_total"] == 12 and got["findings_truncated"]
    assert "SYNTH" not in text and len(text) <= 2000 and got["counts_truncated"]
    stub = {"status": "stored_as_artifact", "artifact": {"path": "synthetic"}}
    assert with_rejection_preview(stub, data, 96) == stub
    assert with_rejection_preview(stub, {**data, "verification_result": {"gate_outcome": "PASS"}}, 8192) == stub


def test_error_frame_has_bounded_text_and_redacted_structured_data(monkeypatch):
    monkeypatch.setenv("MESH_MCP_VIEW", "compact")
    literal = "SYNTHETIC-AUTH-ONLY"
    message = "Synthetic failure " + literal + " Authorization: SYNTHETICVALUE " + "x" * 3000
    tool = {"summary": {"failed": 7}, "failures": [{"test_id": "test", "message": message}] * 7,
            "error": message, "findings": [{"type": "synthetic", "message": message}] * 12}
    failed = {"status": {"state": "failed"}, "tool_result": tool, "error_code": "ghp_" + "SYNTHETIC" * 5}
    bus = RouterBusMcpServer(board=object(), bearer_token=literal, modular_mcp_tools=True, transport_fn=lambda rpc: {
        "jsonrpc": "2.0", "id": rpc["id"], "result": failed,
    })
    result = bus.handle_rpc({
        "method": "tools/call", "params": {"name": "mesh_invoke",
                                         "arguments": {"canonical_id": "test.synthetic", "arguments": {}}},
    })["result"]
    assert result["isError"] and "SYNTHETIC" not in json.dumps(result)
    text = result["content"][0]["text"]
    assert len(text) <= 2000 and json.loads(text.splitlines()[-1])["findings"]
    assert len(result["structuredContent"]["data"]["tool_result"]["failures"]) == 7
    assert literal in tool["error"]


def test_repeated_redaction_and_verdict_from_stub():
    from agent_mesh.redaction import redact_secrets

    for raw in ('Authorization: "SYNTHETIC QUOTED"', "Authorization: Bearer SYNTHETIC", "Authorization: SYNTHETIC"):
        safe = redact_secrets(raw)
        assert "SYNTHETIC" not in safe and "QUOTED" not in safe and redact_secrets(safe) == safe
    failure = {
        "tool_result": {"status": "stored_as_artifact", "verification_result": {"gate_outcome": "REJECT"}},
        "artifacts": [{"parts": [{"data": {"findings": [{"type": "synthetic"}]}}]}],
    }
    assert _extract_task_failure_detail(failure, "failed")[0] == "REJECT"
    assert json.loads(_format_rejection_details_json(failure))["findings"]
