import json
from types import SimpleNamespace

import pytest
from agent_mesh import failure_index, mcp_view
from agent_mesh.adapters.stateless_adapter import _bind_workspace_fact_probe_args
from agent_mesh.gateway_contract_hook import ContractHookRejection
from agent_mesh.rejection import with_rejection_preview
from agent_mesh.router_bus_mcp import RouterBusMcpServer, _format_test_failures


def call(monkeypatch, view, response):
    monkeypatch.setenv("MESH_MCP_VIEW", view)
    server = RouterBusMcpServer(board=object(), bearer_token="synthetic", modular_mcp_tools=True,
                                transport_fn=lambda rpc: {"jsonrpc": "2.0", "id": rpc["id"], **response})
    return server.handle_rpc({"method": "tools/call", "params": {"name": "mesh_invoke",
                              "arguments": {"canonical_id": "code.tests.run", "arguments": {}}}})["result"]


@pytest.mark.parametrize("view", ["compact", "full"])
@pytest.mark.parametrize("state,gate", [("completed", "PASS"), ("failed", "REJECT"),
                                         ("failed", "ERROR"), ("rejected", "INCOMPLETE")])
def test_mcp(monkeypatch, view, state, gate):
    tool = {"verification_result": {"gate_outcome": gate}, "summary": {"passed": 7},
            "execution": {"verification": "passed"}, "junit_sha256": "a" * 64}
    task = {"id": "sample", "status": {"state": state}, "tool_result": tool,
            "acceptance": "ACCEPTED" if state == "completed" else "REJECTED",
            "cleanup_state": "verified", "complete_tree": True, "stop_confirmed": True, "cli_exit": 0,
            "artifacts": [{"name": "mk4_bus_artifact", "parts": [{"kind": "data", "data": tool}]}]}
    result = call(monkeypatch, view, {"result": task})
    assert result["isError"] == (state != "completed")
    if state == "completed":
        out = json.loads(result["content"][0]["text"])
        assert out["tool_result"] == tool and out["complete_tree"] is True
        assert mcp_view.single_copy(task)["tool_result"] == tool
        task["status"]["state"] = "rejected"
        assert call(monkeypatch, view, {"result": task})["isError"]


def test_non_git_hint(monkeypatch):
    result = call(monkeypatch, "compact", {"error": {"message": "Git required",
                  "data": {"error_code": "WORKSPACE_NOT_GIT_WORKTREE"}}})
    text = result["content"][0]["text"]
    assert result["isError"] and "allow_non_git" in text and "hop_depth=0" in text


def test_all_ids_and_pages():
    rows = [{"test_id": f"sample::case_{i}", "message": "x" * 300} for i in range(14)]
    tool = {"summary": {"failed": len(rows)}, "failures": rows, "verification_result": {"gate_outcome": "REJECT"}}
    text = _format_test_failures({"tool_result": tool})
    assert all(f"FAIL {row['test_id']}" in text.splitlines() for row in rows)
    rows = [{"test_id": "片" * 150 + str(i)} for i in range(100)]
    ref = failure_index.remember("job", rows)
    stub = {"status": "stored_as_artifact", "failure_index": ref}
    out = with_rejection_preview(stub, {**tool, "summary": {"failed": 100}, "failures": rows}, 1000)
    assert len(json.dumps(out, ensure_ascii=False).encode()) <= 1000
    task = {"id": "job", "artifacts": [{"name": "mk4_bus_artifact", "parts": [{"kind": "data", "data": out}]}]}
    assert "failure_offset" in _format_test_failures(task)
    offset, actual = 0, []
    while offset is not None:
        part = failure_index.page("job", task, offset)
        actual.extend(part["test_ids"])
        offset = part["next_offset"]
    assert actual == [r["test_id"] for r in rows]
    for args in [("foreign", task, 0), ("job", {}, 0), ("job", task, True), ("job", task, -1)]:
        with pytest.raises(ValueError):
            failure_index.page(*args)


def test_topology_binding(tmp_path):
    plan = SimpleNamespace(worktree_path=str(tmp_path))
    for key in ("workspace", "workspace_root"):
        args = {"target": "topology", "params": {key: str(tmp_path)}}
        assert _bind_workspace_fact_probe_args(plan, args)["workspace"] == str(tmp_path)
    for path in (".", str(tmp_path.parent), str(tmp_path / ".." / tmp_path.name)):
        with pytest.raises(ContractHookRejection):
            _bind_workspace_fact_probe_args(plan, {"target": "topology", "workspace": path})
    with pytest.raises(ContractHookRejection):
        _bind_workspace_fact_probe_args(SimpleNamespace(worktree_path=None), {"target": "topology"})


def test_expiry_and_unicode(monkeypatch):
    now = [1]
    monkeypatch.setattr(failure_index, "time", SimpleNamespace(monotonic=lambda: now[0]))
    ref = failure_index.remember("expiry", [{"test_id": "case::Я" * 80}])
    task = {"tool_result": {"failure_index": ref}}
    assert failure_index.page("expiry", task, 0)["test_ids"][0] == "case::Я" * 80
    now[0] += ref["ttl_s"]
    with pytest.raises(ValueError):
        failure_index.page("expiry", task, 0)


def test_page_request_goes_to_authorized_task_route(monkeypatch):
    monkeypatch.setenv("MESH_MCP_VIEW", "compact")
    calls = []

    def transport(rpc):
        calls.append(rpc)
        return {"jsonrpc": "2.0", "id": rpc["id"], "result": {"test_ids": ["one", "synthetic-credential"]}}

    server = RouterBusMcpServer(board=object(), bearer_token="synthetic-credential",
                                modular_mcp_tools=True, transport_fn=transport)
    result = server.handle_rpc({"method": "tools/call", "params": {"name": "get_task",
                                "arguments": {"task_id": "job", "failure_offset": 0}}})["result"]
    assert calls[0]["method"] == "tasks/get" and calls[0]["params"] == {"id": "job", "failure_offset": 0}
    assert not result["isError"] and "synthetic-credential" not in json.dumps(result)
