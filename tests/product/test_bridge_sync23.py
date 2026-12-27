import pytest

from agent_mesh.router_bus_mcp_bridge import validate_bridge_args


@pytest.mark.parametrize("role", ["worker", "operator", "reviewer", "observer"])
def test_profile_roundtrip(role):
    options = ["--role", role, "--mcp-view=minimal", "--hide-operator-only",
               "--module", "code", "--module", "ops", "--pin", "board_summary"]
    args = validate_bridge_args(options)
    assert (args.role, args.mcp_view, args.hide_operator_only) == (role, "minimal", True)
    assert args.module == ["code", "ops"] and args.pin == ["board_summary"]


@pytest.mark.parametrize("extra", [["--role=operator"], ["--mcp-view", "bad"], ["--rol", "operator"],
                                   ["--pin"], ["--help"], ["--module="], ["--unknown"]])
def test_validation_rejects_ambiguous_args(extra):
    with pytest.raises(ValueError):
        validate_bridge_args(["--role", "worker", *extra])
    with pytest.raises(ValueError):
        validate_bridge_args([])


@pytest.mark.parametrize("view", ["minimal", "task", "reviewer", "worker", "orchestrator"])
@pytest.mark.parametrize("partial", [True, False])
def test_degraded_list(view, partial):
    from agent_mesh.mcp_view import bridge_response
    tools = [{"name": "board_summary"}, {"name": "large_tool"}, {"name": "read", "canonical_id": "read.file"}]
    if partial:
        tools.extend([{"name": "mesh_catalog_index"}, {"name": "mesh_capability_schema"}])
    response = {"result": {"tools": tools, "count": len(tools), "_meta": {"other": 1}}}
    out = bridge_response("tools/list", response, view, {"read.file", "nonexistent"})
    listed = out["result"]
    assert {t["name"] for t in listed["tools"]} == {t["name"] for t in tools} - {"large_tool"}
    assert listed["count"] == len(tools) - 1
    assert listed["_meta"]["other"] == 1
    assert "mesh_invoke" in listed["_meta"]["router-agent-mesh/profile"]["missing"]
    assert bridge_response("tools/list", out, view, {"read.file"}) == out
    for legacy in ("agent", "full", "structured"):
        assert bridge_response("tools/list", response, legacy, set()) == response


def test_explicit_profile_without_modular_gateway(tmp_path, monkeypatch):
    from agent_mesh.router_bus_mcp import RouterBusMcpServer
    from agent_mesh.codex_message_board_mcp import CodexMessageBoard
    monkeypatch.setenv("MESH_MCP_VIEW", "minimal")
    bus = RouterBusMcpServer(board=CodexMessageBoard(tmp_path / "board.json"),
                             modular_mcp_tools=False, bearer_token="fixture")
    result = bus.handle_rpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]
    assert {t["name"] for t in result["tools"]} <= {"tasks_wait_any", "board_summary"}
    assert "mesh_invoke" in result["_meta"]["router-agent-mesh/profile"]["missing"]
