import copy
import json

import pytest

from agent_mesh.hooks.contract_builders import _build_meta_tools
from agent_mesh.router_bus_mcp import RouterBusMcpServer
from agent_mesh.mcp_view import selected_tools, single_copy


def server(monkeypatch, mode, **kwargs):
    if mode is None:
        monkeypatch.delenv("MESH_MCP_VIEW", raising=False)
    else:
        monkeypatch.setenv("MESH_MCP_VIEW", mode)
    return RouterBusMcpServer(board=object(), bearer_token="operator", modular_mcp_tools=True, **kwargs)


def call(bus, name="mesh_invoke", **args):
    return bus.handle_rpc(
        dict(jsonrpc="2.0", id=4, method="tools/call", params=dict(name=name, arguments=args)),
        authorization="Bearer operator",
    )["result"]


def listing(bus):
    return bus.handle_rpc(
        dict(jsonrpc="2.0", id=3, method="tools/list", params={}), authorization="Bearer operator"
    )["result"]["tools"]


def task():
    value = {"matches": ["Найдено " + str(i) for i in range(300)]}
    return dict(
        id="test",
        status={"state": "completed"},
        authority_epoch=9,
        receipt="receipt",
        tool_result=value,
        artifacts=[
            dict(name="mk4_bus_artifact", parts=[dict(kind="data", data={"tool_result": value, "extra": 42})])
        ],
    )


@pytest.mark.parametrize("view", [None, "full", "agent", "structured"])
def test_modes(monkeypatch, view):
    original = task()
    frozen = copy.deepcopy(original)

    def transport(rpc):
        assert rpc["method"] == "mesh.invoke"
        return dict(jsonrpc="2.0", id=1, result=original)

    bus = server(monkeypatch, view, transport_fn=transport)
    out = call(bus, canonical_id="code.ast.search", arguments={"query": "q"})
    assert not out["isError"] and original == frozen
    if view in (None, "full"):
        assert out["structuredContent"] == json.loads(out["content"][0]["text"]) == original
        return
    if view == "agent":
        assert "structuredContent" not in out
        data = json.loads(out["content"][0]["text"])
    else:
        assert out["content"] == []
        data = out["structuredContent"]
    assert data["artifacts"][0]["parts"][0]["data"] == {"tool_result": {"$ref": "#/tool_result"}, "extra": 42}
    assert json.dumps(out, ensure_ascii=False).count("Найдено 299") == 1
    assert {**data, "artifacts": original["artifacts"]} == original


def test_retain_non_mirrors():
    data = task()
    data["tool_result"] = {"value": True}
    parts = data["artifacts"][0]["parts"]
    parts.extend(
        [
            {"kind": "data", "data": {"value": 1}},
            {"kind": "data", "data": {"value": True}},
            {"kind": "text", "text": "evidence"},
        ]
    )
    got = single_copy(data)["artifacts"][0]["parts"]
    assert got[:2] == parts[:2] and got[3] == parts[3]
    assert got[2]["data"] == {"$ref": "#/tool_result"}


def test_missing_meta_and_pin():
    tools = {t["name"]: t for t in _build_meta_tools(include_invoke=True)}
    tools["read"] = dict(name="read", canonical_id="read.one", exposure="eager")
    tools["admin"] = dict(name="admin", canonical_id="admin.one", exposure="operator_only")
    assert len(selected_tools(tools, set())) == 4
    assert selected_tools(tools, {"read.one"}) == list(tools.values())
    del tools["mesh_invoke"]
    assert selected_tools(tools, set()) == list(tools.values())


def test_gateway_catalog_round_trip(monkeypatch, gateway, tmp_path):
    from test_stage2_discovery_and_eager import _make_hook, _sample_catalog

    monkeypatch.setattr(gateway, "contract_hook", _make_hook(tmp_path, _sample_catalog()))
    monkeypatch.delenv("MESH_MCP_PIN", raising=False)

    def connect(mode):
        return server(
            monkeypatch,
            mode,
            token_registry=gateway.token_registry,
            require_auth=True,
            gateway_dispatch_fn=gateway.handle_jsonrpc,
        )

    direct = listing(connect("full"))
    bus = connect("agent")
    lazy = listing(bus)
    names = {x["name"] for x in lazy}
    assert "router_ast_search" in {x["name"] for x in direct} - names
    assert {
        "mesh_catalog_index",
        "mesh_invoke",
        "mesh_capability_schema",
        "board_summary",
        "tasks_wait_any",
    } <= names
    index = call(bus, "mesh_catalog_index", query="code.ast.search", include_schemas=True)
    item = json.loads(index["content"][0]["text"])["items"][0]
    assert item["canonical_id"] == "code.ast.search" and "input_schema" in item
    assert call(bus, canonical_id=item["canonical_id"], arguments={"unknown": 1})["isError"]
    monkeypatch.setenv("MESH_MCP_PIN", "code.ast.search")
    assert "router_ast_search" in {x["name"] for x in listing(connect("agent"))}


def test_denied(monkeypatch, gateway):
    bus = server(
        monkeypatch,
        "agent",
        token_registry=gateway.token_registry,
        require_auth=True,
        gateway_dispatch_fn=gateway.handle_jsonrpc,
    )
    assert "error" in bus.handle_rpc({"method": "tools/list"}, authorization="Bearer missing")
    assert bus.handle_rpc(
        {"method": "tools/call", "params": {"name": "mesh_invoke"}}, authorization="Bearer missing"
    )["result"]["isError"]


def test_invalid_mode(monkeypatch):
    with pytest.raises(ValueError):
        server(monkeypatch, "guess")


def test_per_client_bridge(monkeypatch):
    from types import SimpleNamespace
    from agent_mesh.router_bus_mcp_bridge import RouterBusMcpStdioBridge
    from agent_mesh.mcp_view import success

    cfg = SimpleNamespace(gateway_url="http://localhost", workspace=None)
    bridge = RouterBusMcpStdioBridge(runtime_config=cfg, mcp_view="agent")
    result = success(task(), "full")
    frame = {"id": 5, "result": result}
    monkeypatch.setattr(bridge, "_forward_rpc", lambda *a, **kw: (True, frame, None))
    answer = bridge.handle_frame({"method": "tools/call", "params": {"name": "mesh_invoke"}})
    assert "structuredContent" not in answer["result"]
    assert json.dumps(answer, ensure_ascii=False).count("Найдено 299") == 1
    result["content"].append({"type": "text", "text": "distinct"})
    assert bridge.handle_frame({"method": "tools/call"}) == frame
    frame["result"] = {
        "tools": _build_meta_tools(include_invoke=True)
        + [dict(name="read", canonical_id="code.read", exposure="eager")],
        "count": 4,
    }
    assert bridge.handle_frame({"method": "tools/list"})["result"]["count"] == 3
    bridge.board_only = True
    assert bridge.handle_frame({"method": "tools/list"})["result"]["count"] == 0
    assert bridge.handle_frame({"method": "tools/call", "params": {"name": "mesh_invoke"}})["result"][
        "isError"
    ]


def test_minimal_view_and_hide_operator_only():
    tools = {t["name"]: t for t in _build_meta_tools(include_invoke=True)}
    tools["read"] = dict(name="read", canonical_id="code.read", exposure="eager")
    tools["vscode_open"] = dict(name="vscode_open", canonical_id="ops.vscode.open", exposure="operator_only")
    tools["board_summary"] = dict(name="board_summary")

    assert [t["name"] for t in selected_tools(tools, set(), hide_operator_only=True)] == [
        "mesh_catalog_index",
        "mesh_capability_schema",
        "mesh_invoke",
        "board_summary",
    ]
    with_pin = {t["name"] for t in selected_tools(tools, {"ops.vscode.open"}, hide_operator_only=True)}
    assert "vscode_open" in with_pin and "read" not in with_pin

    # Incomplete _DISCOVERY keeps all tools so nothing can be lost.
    incomplete = dict(tools)
    del incomplete["mesh_invoke"]
    assert selected_tools(incomplete, set(), hide_operator_only=True) == list(incomplete.values())


def test_bridge_allowed_modules_injection():
    from types import SimpleNamespace
    from agent_mesh.router_bus_mcp_bridge import RouterBusMcpStdioBridge

    captured = []

    def fake_post(url, headers, body, timeout):
        req = json.loads(body)
        captured.append(req)
        if req["method"] == "tools/list":
            tools = _build_meta_tools(include_invoke=True) + [
                dict(name="read", canonical_id="code.read", exposure="eager"),
                dict(name="vscode_open", canonical_id="ops.vscode.open", exposure="operator_only"),
            ]
            return 200, json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": {"tools": tools, "count": len(tools)}}).encode()
        payload = {"status": {"state": "completed"}, "tool_result": {"ok": True}}
        return 200, json.dumps({
            "jsonrpc": "2.0",
            "id": req["id"],
            "result": {
                "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
                "structuredContent": payload,
                "isError": False,
            },
        }).encode()

    cfg = SimpleNamespace(gateway_url="http://localhost", workspace=None, hop_token=None, read_token=lambda: "demo")
    bridge = RouterBusMcpStdioBridge(
        runtime_config=cfg,
        mcp_view="minimal",
        allowed_modules=("code_read",),
        http_post=fake_post,
    )
    listed = bridge.handle_frame({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
    assert captured[0]["params"]["_meta"]["allowed_modules"] == ["code_read"]
    assert listed["result"]["count"] == 3

    # Caller's explicit allowed_modules is never overwritten.
    bridge.handle_frame({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {"name": "mesh_invoke", "_meta": {"allowed_modules": ["cad_kompas"]}},
    })
    assert captured[1]["params"]["_meta"]["allowed_modules"] == ["cad_kompas"]

    call_out = bridge.handle_frame({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "mesh_invoke"}})
    assert "structuredContent" not in call_out["result"]


def test_gemini_bridge_mcp_view(monkeypatch):
    from types import SimpleNamespace
    from agent_mesh.gemini_mcp_bridge import GeminiMcpStdioBridge
    from agent_mesh.mcp_view import success

    cfg = SimpleNamespace(gateway_url="http://localhost", workspace=None, hop_token=None, read_token=lambda: "demo")
    bridge = GeminiMcpStdioBridge(runtime_config=cfg, mcp_view="agent")
    monkeypatch.setenv("GEMINI_MESH_INCLUDE_CHATGPT", "0")

    tl_frame = {
        "jsonrpc": "2.0",
        "id": 1,
        "result": {"tools": [{"name": "read_desktop_gemini_ui"}, {"name": "ask_desktop_chatgpt_ui"}]},
    }
    monkeypatch.setattr(bridge, "_forward_rpc", lambda *a, **kw: (True, tl_frame, None))
    tl_out = bridge.handle_frame({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
    assert [t["name"] for t in tl_out["result"]["tools"]] == ["read_desktop_gemini_ui"]

    payload = {"ok": True, "text": "done"}
    call_frame = {"jsonrpc": "2.0", "id": 2, "result": success(payload, "full")}
    monkeypatch.setattr(bridge, "_forward_rpc", lambda *a, **kw: (True, call_frame, None))
    call_out = bridge.handle_frame({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "read_desktop_gemini_ui"}})
    assert "structuredContent" not in call_out["result"]
    assert json.loads(call_out["result"]["content"][0]["text"]) == payload

    # /mcp/gemini omits isError on success
    omitted_frame = {
        "jsonrpc": "2.0",
        "id": 20,
        "result": {"content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}], "structuredContent": payload},
    }
    monkeypatch.setattr(bridge, "_forward_rpc", lambda *a, **kw: (True, omitted_frame, None))
    omitted_out = bridge.handle_frame({"jsonrpc": "2.0", "id": 20, "method": "tools/call", "params": {"name": "read_desktop_gemini_ui"}})
    assert "structuredContent" not in omitted_out["result"]
    assert json.loads(omitted_out["result"]["content"][0]["text"]) == payload

    err_frame = {"jsonrpc": "2.0", "id": 3, "result": {"content": [{"type": "text", "text": "err"}], "isError": True}}
    monkeypatch.setattr(bridge, "_forward_rpc", lambda *a, **kw: (True, err_frame, None))
    assert bridge.handle_frame({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "read_desktop_gemini_ui"}}) == err_frame
