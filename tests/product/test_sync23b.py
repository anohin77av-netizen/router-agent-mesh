from unittest.mock import Mock

import pytest

from agent_mesh.router_bus_mcp import RouterBusMcpServer
from agent_mesh.router_bus_mcp_bridge import validate_bridge_args
from test_acp_worker_read_tools import _DummyGateway, _make_bridge


def test_core_visible_on_first_list():
    args = validate_bridge_args(["--role", "operator", "--mcp-view", "adaptive",
                                 "--core-tool", "board_post", "--core-tool", "code.read"])
    tools = [{"name": "board_post"}, {"name": "code_slicer", "canonical_id": "code.read"},
             {"name": "other"}, {"name": "acp_dispatch"}]
    bridge, _ = _make_bridge({"result": {"tools": tools}}, mcp_view=args.mcp_view, core_tools=args.core_tool)
    out = bridge.handle_frame({"id": 1, "method": "tools/list"})
    assert [t["name"] for t in out["result"]["tools"]] == ["board_post", "code_slicer", "acp_dispatch"]


def test_kit_end_to_end(tmp_path):
    gw = _DummyGateway(tmp_path, tmp_path / "state")
    payload = dict(profile_id="codex_acp", prompt="check", board_mcp=True, read_tools_mcp=True,
                   task_tools=["code_slicer", "board_read"], task_skills=["review"])
    result = gw.execute_acp_session_skill(payload)
    request = gw.captured_requests[-1]
    assert request["operation"] == "start" and "[review]" in request["prompt"]
    assert request["allowed_mcp_tools"] == ("board_read", "code_slicer")
    assert result["assigned_kit"]["tools"] == list(request["allowed_mcp_tools"])
    args = validate_bridge_args(request["mcp_servers"][0]["args"][3:])
    body = {"result": {"tools": [{"name": n} for n in ["code_slicer", "board_post", "board_read"]]}}
    bridge, post = _make_bridge(body, board_only=args.board_only, read_tools=args.read_tools,
                                only_tools=args.only_tool)
    assert len(bridge.handle_frame({"id": 1, "method": "tools/list"})["result"]["tools"]) == 2
    post.reset_mock()
    denied = bridge.handle_frame({"id": 2, "method": "tools/call", "params": {"name": "board_post"}})
    assert denied["result"]["isError"] and not post.called
    gw.execute_acp_session_skill(dict(payload, task_tools=[], task_skills=[]))
    other = gw.captured_requests[-1]
    assert "mcp_servers" not in other and "[review]" not in other["prompt"]
    assert request["session_affinity_key"] != other["session_affinity_key"]


@pytest.mark.parametrize("extra", [
    {"task_tools": ["mesh_invoke"]}, {"task_tools": ["board_read"]},
    {"task_tools": ["code_slicer"], "allow_fs_read": False, "read_tools_mcp": True},
    {"task_tools": None}, {"task_skills": ["unknown"]}, {"task_skills": ["edit"]},
    {"task_tools": [], "operation": "resume", "session_id": "old"},
])
def test_bad_kit_never_dispatches(tmp_path, extra):
    gw = _DummyGateway(tmp_path, tmp_path / "state")
    with pytest.raises(ValueError):
        gw.execute_acp_session_skill(dict(profile_id="codex_acp", prompt="check", **extra))
    assert not gw.captured_requests


def test_batch_preflight(monkeypatch):
    bus = RouterBusMcpServer(board=Mock(), bearer_token="", modular_mcp_tools=True)
    post = Mock(return_value={"result": {}})
    monkeypatch.setattr(bus, "_post_gateway", post)
    monkeypatch.setattr(bus, "_check_recursion_guard", lambda **kw: 1)
    item = dict(profile_id="codex_acp", prompt="check")
    args = dict(tasks=[item, dict(item, task_tools=["router_ast_search"])], wait=False,
                task_tools=["code_slicer"], task_skills=["locate"])
    frame = {"method": "tools/call", "params": {"name": "acp_dispatch", "arguments": args}}
    bus.handle_rpc(frame)
    assert not post.called
    args["tasks"][1]["task_tools"] = []
    bus.handle_rpc(frame)
    assert [c.args[0]["params"]["message"]["parts"][0]["data"]["task_tools"]
            for c in post.call_args_list] == [["code_slicer"], []]


@pytest.mark.parametrize("bad_ro", [None, 0, "false", 1])
def test_task_kit_rejects_non_bool_read_only(bad_ro):
    from agent_mesh.task_kit import assignment

    with pytest.raises(ValueError, match="boolean"):
        assignment({"task_skills": ["edit"], "read_only": bad_ro})


def test_missing_core_reported_in_meta():
    tools = [{"name": "board_post"}, {"name": "code_slicer", "canonical_id": "code.source.slice"},
             {"name": "mesh_catalog_index"}, {"name": "mesh_capability_schema"},
             {"name": "mesh_invoke"}, {"name": "acp_dispatch"}]
    bridge, post = _make_bridge(
        {"result": {"tools": tools}},
        mcp_view="adaptive",
        core_tools=("board_post", "code.source.slice", "missing_tool_xyz"),
    )
    out = bridge.handle_frame({"id": 1, "method": "tools/list"})
    # Verify bridge sent promote_on_demand hint for adaptive core tools
    import json
    sent_frame = json.loads(post.call_args.args[2].decode("utf-8"))
    assert sent_frame["params"]["_meta"]["promote_on_demand"] == [
        "board_post", "code.source.slice", "missing_tool_xyz"
    ]
    meta = out["result"]["_meta"]["router-agent-mesh/profile"]
    assert meta["view"] == "adaptive"
    assert meta["missing_core"] == ["missing_tool_xyz"]
    assert "missing" not in meta

    # When all core tools are present, profile meta is omitted
    bridge_ok, _ = _make_bridge(
        {"result": {"tools": tools}},
        mcp_view="adaptive",
        core_tools=("board_post", "code.source.slice"),
    )
    out_ok = bridge_ok.handle_frame({"id": 2, "method": "tools/list"})
    assert "_meta" not in out_ok["result"]


def test_promote_on_demand_respects_authorization_and_pipeline_only():
    from pathlib import Path
    from agent_mesh.contracts.catalog_loader import load_capability_catalog
    from agent_mesh.hooks.contract_discovery import get_exposed_tools_for_context

    cat_path = Path(r"C:\Users\Virpl\Claude\Projects\router_v6\config\wp3_capability_catalog.json")
    if not cat_path.exists():
        pytest.skip("router_v6 catalog not present")
    catalog = load_capability_catalog(cat_path)
    base = get_exposed_tools_for_context(
        catalog=catalog, principal_role="operator", modular_adapters_enabled=True,
    )
    base_names = {t["name"] for t in base}
    assert "code_anomaly_check" not in base_names

    promoted = get_exposed_tools_for_context(
        catalog=catalog,
        principal_role="operator",
        modular_adapters_enabled=True,
        promote_on_demand=["code_anomaly_check", "config_anomaly_check"],
    )
    promoted_names = {t["name"] for t in promoted}
    # Authorized on_demand tool IS promoted
    assert "code_anomaly_check" in promoted_names
    # pipeline_only tool is NEVER promoted
    assert "config_anomaly_check" not in promoted_names

    # Unauthorized role / empty scopes CANNOT promote on_demand tool
    denied = get_exposed_tools_for_context(
        catalog=catalog,
        principal_role="anonymous",
        modular_adapters_enabled=True,
        promote_on_demand=["code_anomaly_check"],
    )
    assert "code_anomaly_check" not in {t["name"] for t in denied}


def test_failed_acp_task_preserves_assigned_kit(tmp_path):
    gw = _DummyGateway(tmp_path, tmp_path / "state")
    gw.execute_acp_session_skill = Mock(side_effect=RuntimeError("boom"))
    payload = {
        "profile_id": "codex_acp",
        "prompt": "check",
        "read_only": True,
        "read_tools_mcp": True,
        "task_tools": ["code_slicer"],
        "task_skills": ["locate"],
    }
    captured = {}

    class _TaskSvc:
        def finish_task(self, task_id, **kw):
            captured.update(kw)
            return kw

    gw.task_service = _TaskSvc()
    gw._stop_locks = {"t-err": __import__("threading").Lock()}
    gw._cancel_events = {}
    gw.contract_hook = None
    gw._run_acp_session_async("t-err", payload, gw._stop_locks["t-err"], None, None)
    assert captured["state"] == "failed"
    assert captured["artifact"]["assigned_kit"] == {"tools": ["code_slicer"], "skills": ["locate"]}
