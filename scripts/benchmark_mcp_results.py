"""Measure synthetic MCP result JSON. Run python -m scripts.benchmark_mcp_results with dev dependencies."""

import json

import tiktoken

from agent_mesh.mcp_view import success
from agent_mesh.task_store import TaskBook


def cases():
    yield "universal_code_search", "code.universal.search", {
        "status": "success", "mode": "repo", "pattern": "validate", "total_matches": 6,
        "matches": [{"path": f"src/module_{i}.py", "line": i + 2, "text": "def validate(data):"} for i in range(6)],
    }
    yield "code_slicer", "code.source.slice", {
        "status": "success", "source_path": "src/sample.py", "source_sha256": "d" * 64,
        "start_line": 1, "end_line": 24, "total_lines": 90,
        "code": "".join(f"def step_{i}(value):\n    return value + {i}\n\n" for i in range(8)),
    }
    yield "lsp_navigate", "code.lsp.navigate", {
        "status": "ok",
        "locations": [{"path": f"src/module_{i}.py", "line": 7, "character": 0, "end_line": 7,
                       "end_character": 8, "preview": "validate(request)"} for i in range(12)],
    }
    yield "code_sandbox_exec", "code.sandbox.exec", {
        "status": "success", "exit_code": 0, "stdout": "Synthetic smoke OK\n", "stderr": "",
    }
    yield "code_lint_and_format", "code.quality.lint_format", {
        "status": "partial", "fixed": False, "remaining_violations": 0, "diagnostics": [],
        "logs": "[Format]: 1 file would be reformatted",
        "diff": "--- a/sample.py\n+++ b/sample.py\n" + "".join(
            f"@@ -{i} +{i} @@\n-value_{i}=transform( x )\n+value_{i} = transform(x)\n" for i in range(1, 49)
        ),
    }


def task(i, cid, result):
    process = cid == "code.sandbox.exec"
    task_id = f"synthetic-task-{i}"
    data = TaskBook._new_queued_record(
        task_id, "<redacted>", root_conversation_id="synthetic-root", tool_call_id=f"call-{i}",
        request_sha256="a" * 64, metadata={"correlation_id": f"synthetic-{i}", "capability": cid},
    )
    execution = dict(complete_tree=True, stop_confirmed=True, outcome="completed",
                     cleanup_state="verified" if process else "not_applicable")
    value = {**result, "exitCode": 0, "execution": execution}
    if process:
        data.update(execution)
    if cid == "code.quality.lint_format":
        value.update(verification_result=dict(gate="code_lint_and_format", gate_outcome="PASS", disposition="PASS"),
                     format_diff_detected=True)
    artifact = value if process else {"tool_result": value}
    data.update(
        status={"state": "completed"}, acceptance="ACCEPTED", cli_exit=0, envelope_valid=True, outcome="completed",
        transport_status="ok", execution_started=True, created_at=1700000000.1, updated_at=1700000001.2,
        tool_result=value, artifacts=[{"name": "mk4_bus_artifact", "parts": [{"kind": "data", "data": artifact}]}],
        wp1_contract=dict(receipt_id=f"synthetic-receipt-{i}", receipt_sha256="b" * 64, task_id=task_id,
                          attempt_id=f"attempt-{i}", canonical_id=cid, schema_digest="c" * 64,
                          authority_mode="enforce", authority_epoch=1, attempt_state="COMPLETED_RAW",
                          task_state="ACCEPTED", acceptance_state="ACCEPTED", shadow_diff=None),
    )
    return data


def main():
    encoder = tiktoken.get_encoding("o200k_base")
    payloads, rows = {}, []
    for i, (name, cid, result) in enumerate(cases()):
        payloads[name] = task(i, cid, result)
        rows.append(dict(canonical_id=cid, ok=True, outcome="ok", result=payloads[name]))
    payloads["mesh_batch_invoke"] = dict(results=rows, ok_count=5, error_count=0, pending_count=0, unknown_count=0)
    reports = {}
    for name, payload in payloads.items():
        reports[name] = {}
        for profile in ("full", "agent", "adaptive", "adaptive+compact_results", "compact"):
            view, flag, _ = profile.partition("+")
            value = success(payload, view, task=name != "mesh_batch_invoke", compact_results=bool(flag), tool_name=name)
            encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
            reports[name][profile] = dict(chars=len(encoded), utf8_bytes=len(encoded.encode()),
                                         tokens=len(encoder.encode(encoded)),
                                         text_tokens=len(encoder.encode(value["content"][0]["text"])))
    print(json.dumps(reports, indent=2))


if __name__ == "__main__":
    main()
