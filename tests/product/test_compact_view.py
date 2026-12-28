import copy
import json
from types import SimpleNamespace

import pytest

from agent_mesh.gemini_mcp_bridge import GeminiMcpStdioBridge
from agent_mesh.mcp_view import VALID_VIEWS, bridge_response, call_view, compact_task, selected_tools, success
from agent_mesh.router_bus_mcp import RouterBusMcpServer
from agent_mesh.router_bus_mcp_bridge import RouterBusMcpStdioBridge, validate_bridge_args


def record(**extra):
    value = {"status": "success", "matches": ["synthetic"], "execution": {
        "stop_confirmed": True, "cleanup_state": "not_applicable", "complete_tree": True,
    }}
    return {
        "id": "test", "status": {"state": "completed"}, "acceptance": "ACCEPTED", "tool_result": value,
        "artifacts": [{"name": "mk4_bus_artifact", "parts": [{"kind": "data", "data": {"tool_result": value}}]}],
        "owner_key": "<redacted>", "metadata": {"source": "synthetic"}, "request_sha256": "a" * 64,
        "created_at": 1.0, "updated_at": 2.0, "root_conversation_id": "test", "tool_call_id": "test",
        "transport_status": "ok", "cli_exit": 0, "error_cause": None, "envelope_valid": True, "outcome": "completed",
        "cancel_requested": False, "stop_confirmed": True, "cleanup_state": "verified", "complete_tree": True,
        "execution_started": True, "pid": None, "create_time": None, "attempt": None,
        "wp1_contract": {"receipt_id": "synthetic-receipt", "receipt_sha256": "b" * 64, "shadow_diff": None},
        **extra,
    }


def decoded(result):
    assert not result["isError"]
    if result["content"]:
        text = json.loads(result["content"][0]["text"])
        assert result.get("structuredContent", text) == text
        return text
    return result["structuredContent"]


def test_defaults_and_deviations():
    original = record()
    frozen = copy.deepcopy(original)
    expected = {key: original[key] for key in ("id", "status", "acceptance", "tool_result")}
    assert compact_task(original) == {**expected, "receipt_id": "synthetic-receipt"}
    assert original == frozen
    deviations = dict(stop_confirmed=False, cleanup_state="not_started", complete_tree=False,
                      execution_started=False, pid=42, create_time=1.5, attempt={"n": 2}, error_cause="late",
                      cli_exit=False, transport_status="pending", envelope_valid=1, cancel_requested=True,
                      outcome="failed", untrusted_subagent_output=True, unknown={"proof": True})
    for key, value in deviations.items():
        assert compact_task(record(**deviations))[key] == value
    assert compact_task(record(cleanup_state="failed"))["cleanup_state"] == "failed"
    search = compact_task(record(stop_confirmed=False, cleanup_state="not_started"))
    assert search["stop_confirmed"] is False and search["cleanup_state"] == "not_started"
    assert search["tool_result"]["execution"]["stop_confirmed"] is True


@pytest.mark.parametrize("change", [
    {"receipt_error": "invalid"}, {"authority_mode": "shadow"}, {"authority_mode": None},
    {"acceptance_state": "QUARANTINED"}, {"task_state": "FAILED"}, {"attempt_state": "STOP_UNKNOWN"},
    {"receipt_id": "  "}, {"diagnostic": None}, {"apply_outcome": {"error": "synthetic"}},
])
def test_unusual_wp1(change):
    original = record()
    original["wp1_contract"].update(change)
    assert compact_task(original)["wp1_contract"] == original["wp1_contract"]


def test_wp1_allowlist_and_collisions():
    contract = dict(receipt_id="inner", receipt_sha256="b" * 64, task_id="test", attempt_id="t1",
                    canonical_id="test.echo", schema_digest="a" * 64, authority_epoch=1, authority_mode="enforce",
                    attempt_state="COMPLETED_RAW", task_state="ACCEPTED", acceptance_state="ACCEPTED",
                    shadow_diff={"match": False})
    out = compact_task(record(wp1_contract=contract))
    assert "wp1_contract" not in out and out["receipt_id"] == "inner" and out["shadow_diff"] == {"match": False}
    for key in ("receipt_id", "shadow_diff"):
        task = {key: "outer", **record(wp1_contract=contract)}
        for ordered in (task, dict(reversed(list(task.items())))):
            out = compact_task(ordered)
            assert out[key] == "outer" and out["wp1_contract"] == contract


@pytest.mark.parametrize("change", [
    {"acceptance": "REJECTED_VERIFICATION"}, {"acceptance": None}, {"status": {"state": "failed"}},
    {"status": "completed"}, {"id": None}, {"tool_result": []},
])
def test_unaccepted_or_malformed_unchanged(change):
    task = record(**change)
    assert decoded(success(task, "compact", task=True)) == task


@pytest.mark.parametrize("parts", [[], [{"kind": "text", "text": "proof"}],
                                   [{"kind": "data", "data": {"tool_result": {"x": 1}}}]])
def test_no_vacuous_mirror(parts):
    for artifacts in ([], [{"name": "mk4_bus_artifact", "parts": parts}]):
        assert compact_task(record(artifacts=artifacts))["artifacts"] == artifacts


def test_mixed_mirror_and_opaque_result():
    task = record()
    task["tool_result"].update(tool_result=record(), results=[{"result": record()}], ok_count=1)
    parts = task["artifacts"][0]["parts"]
    parts[0]["data"]["extra"] = "proof"
    parts.extend([{"kind": "text", "text": "evidence"}, {"kind": "data", "data": {"distinct": True}}])
    frozen = copy.deepcopy(task)
    batch = {"tasks": [{"result": {"results": [{"result": task}], "ok_count": 1}}], "pending_ids": []}
    out = decoded(success(batch, "adaptive", compact_results=True))
    child = out["tasks"][0]["result"]["results"][0]["result"]
    assert child["tool_result"] == task["tool_result"] and "metadata" not in child
    got = child["artifacts"][0]["parts"]
    assert got[1:] == parts[1:] and task == frozen
    assert got[0]["data"] == {"extra": "proof", "tool_result": {"$ref": "#/tasks/0/result/results/0/result/tool_result"}}


def test_depth_and_non_envelopes():
    for depth in (15, 16, 17):
        payload = record()
        for _ in range(depth):
            payload = {"results": [{"result": payload}], "ok_count": 1}
        out = decoded(success(payload, "compact", task=True))
        for _ in range(depth):
            out = out["results"][0]["result"]
        assert ("metadata" in out) == (depth >= 16)
    raw = {"results": [{"result": record()}]}
    assert decoded(success(raw, "compact")) == raw


def test_alias_and_validation():
    tools = {"read": {"name": "read", "exposure": "eager"},
             "admin": {"name": "admin", "exposure": "operator_only"}}
    assert selected_tools(tools, set(), view="compact") == list(tools.values())
    assert selected_tools(tools, {"admin"}, view="compact", hide_operator_only=True) == [tools["read"]]
    assert call_view("compact", "get_task") == "agent"
    assert call_view("compact", "mesh_invoke") == "compact"
    assert call_view("adaptive", "get_task", compact_results=True) == "adaptive"
    argv = ["--role", "operator", "--mcp-view", "adaptive", "--core-tool", "code_slicer"]
    assert not validate_bridge_args(argv).compact_results
    assert validate_bridge_args(argv + ["--compact-results"]).compact_results
    for extra in (["--compact-results"] * 2, ["--compact-results=bad"], ["--compact-results", "false"]):
        with pytest.raises(ValueError):
            validate_bridge_args(argv + extra)


def frame(name, args):
    return {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}}


@pytest.mark.parametrize("view", sorted(VALID_VIEWS))
def test_server_and_bridge_profiles(monkeypatch, view):
    original = record()
    tools = [{"name": name} for name in ("mesh_catalog_index", "mesh_capability_schema", "mesh_invoke", "get_task")]
    tools.extend([{"name": name, "exposure": "eager", "canonical_id": "code." + name} for name in ("read", "extra")])

    def transport(rpc):
        result = {"tools": tools} if rpc["method"] == "mesh.exposed_tools" else original
        return {"jsonrpc": "2.0", "id": rpc["id"], "result": result}

    def server(view, compact):
        monkeypatch.setenv("MESH_MCP_VIEW", view)
        monkeypatch.setenv("MESH_MCP_COMPACT_RESULTS", "1" if compact else "0")
        return RouterBusMcpServer(board=object(), bearer_token="synthetic-auth-only",
                                  modular_mcp_tools=True, transport_fn=transport)

    full = server("full", False)
    listing = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
    calls = (frame("mesh_invoke", {"canonical_id": "code.read", "arguments": {}}),
             frame("get_task", {"task_id": "test"}))
    cfg = SimpleNamespace(gateway_url="http://localhost", workspace=None, hop_token=None,
                          read_token=lambda: "synthetic-auth-only")

    def forward(url, headers, body, timeout):
        return 200, json.dumps(full.handle_rpc(json.loads(body), authorization=headers["Authorization"])).encode()

    def bridge(compact):
        return RouterBusMcpStdioBridge(runtime_config=cfg, mcp_view=view, core_tools=("read",),
                                       compact_results=compact, http_post=forward)

    enabled = view != "compact"
    for ask, normal in [(server(view, enabled).handle_rpc, server(view, False).handle_rpc),
                        (bridge(enabled).handle_frame, bridge(False).handle_frame)]:
        assert ask(listing)["result"] == normal(listing)["result"]
        assert ask(listing)["result"]["tools"]
        out = ask(calls[0])["result"]
        assert ("structuredContent" in out) == (view in ("full", "structured"))
        assert bool(out["content"]) == (view != "structured")
        assert decoded(out) == compact_task(original)
        assert decoded(ask(calls[1])["result"]) == original
    if view == "adaptive":
        names = {t["name"] for t in bridge(True).handle_frame(listing)["result"]["tools"]}
        assert "read" in names and "extra" not in names
    batch = frame("mesh_batch_invoke", {"calls": [{"canonical_id": "code.read", "arguments": {}}]})
    assert decoded(server(view, enabled).handle_rpc(batch)["result"])["results"][0]["result"] == compact_task(original)


@pytest.mark.parametrize("upstream", ["agent", "full", "structured"])
def test_layered_and_gemini(upstream):
    task = record()
    response = {"result": success(task, upstream, task=True)}
    bridge = GeminiMcpStdioBridge(runtime_config=SimpleNamespace(gateway_url="http://localhost"),
                                 mcp_view="agent", compact_results=True)
    got = bridge._post_forward_response(frame("example", {}), response)
    assert "metadata" not in decoded(got["result"])
    assert bridge_response("tools/call", got, "agent", set(), compact_results=True) == got
    full = {"result": success(task, "full")}
    assert decoded(bridge._post_forward_response(frame("get_task", {}), full)["result"]) == task
    for extra in ({"content": [{"type": "text", "text": "custom"}]}, {"isError": True}):
        other = {"result": {**full["result"], **extra}}
        assert bridge._post_forward_response(frame("example", {}), other) == other
