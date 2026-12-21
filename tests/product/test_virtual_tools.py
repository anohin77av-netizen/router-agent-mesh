import json
import pytest
from test_stage2_discovery_and_eager import _sample_catalog, _make_hook
from test_wave1_orchestrator_ergonomics import _operator_bus, MK4A2AGateway, ScopedTokenRegistry
from agent_mesh.virtual_tools import TRIO, project


@pytest.fixture
def bus(tmp_path, monkeypatch):
    monkeypatch.setenv("MESH_MCP_VIEW", "virtual")
    monkeypatch.delenv("MESH_MCP_PIN", raising=False)
    gw = MK4A2AGateway(
        None,
        repo_root=tmp_path,
        state_dir=tmp_path / "state",
        token_registry=ScopedTokenRegistry({"operator": "op", "worker": "worker"}),
    )
    gw.contract_hook = _make_hook(tmp_path, _sample_catalog())
    return _operator_bus(tmp_path, gw, view="virtual")


def rpc(bus, name=None, token="op", **args):
    params = {} if name is None else dict(name=name, arguments=args)
    return bus.handle_rpc(
        dict(jsonrpc="2.0", id=3, method="tools/list" if not name else "tools/call", params=params),
        authorization="Bearer " + token,
    )


def value(r):
    assert not r["result"].get("isError"), r
    return json.loads(r["result"]["content"][0]["text"])


def test_swapping(bus):
    first = rpc(bus)
    assert {t["name"] for t in first["result"]["tools"]} == set(TRIO)
    assert rpc(bus) == first
    for group in ("search", "test", "coordination", "search"):
        result = value(rpc(bus, TRIO[0], task_kind=group))
        assert result["count"]
        assert rpc(bus) == first
    cid = "local.read.board_summary"
    entry = value(rpc(bus, TRIO[0], task_kind="coordination", query="board_summary", include_schemas=True))
    assert entry["count"] == 1
    assert value(rpc(bus, TRIO[1], canonical_id=cid))["input_schema"] == entry["items"][0]["input_schema"]
    summary = value(rpc(bus, TRIO[2], canonical_id=cid, arguments={}))
    assert "revision" in summary
    assert rpc(bus) == first


@pytest.mark.parametrize(
    "target", ["board_post", "inbox_lease", "acp_dispatch", "mesh_invoke", "cancel_task"]
)
def test_no_hidden_writes(bus, target):
    assert "error" in rpc(bus, TRIO[2], canonical_id="local.read." + target, arguments={})


def test_denials(bus):
    cid = "local.read.board_summary"
    assert "error" in rpc(bus, TRIO[1], token="bad", canonical_id=cid)
    assert "error" in rpc(bus, TRIO[2], canonical_id=cid, arguments={"_meta": {"authorization": "bad"}})
    bus.token_registry.scopes_by_role["operator"] = {"task:get"}
    assert "error" in rpc(bus, TRIO[2], canonical_id=cid, arguments={})


def test_pins_and_missing_trio(bus):
    bus._pins = {"inbox_ack"}
    assert {t["name"] for t in rpc(bus)["result"]["tools"]} == set(TRIO) | {"inbox_ack"}
    assert "error" in project({"result": {"tools": [{"name": "unrelated"}]}}, set())


def test_module_filter_and_legacy(bus):
    denied = bus.handle_rpc(
        {
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "mesh_invoke",
                "_meta": {"allowed_modules": ["code_read"]},
                "arguments": {"canonical_id": "local.read.board_summary", "arguments": {}},
            },
        },
        authorization="Bearer op",
    )
    assert "error" in denied
    assert "error" in project({"result": {"tools": [{"name": n, "inputSchema": {}} for n in TRIO]}}, set())
    bus._view = "task"
    assert "board_summary" in {t["name"] for t in rpc(bus)["result"]["tools"]}


def test_standard_gateway_no_change(bus):
    virtual = value(rpc(bus, TRIO[0], task_kind="test", include_schemas=True))
    bus._view = "task"
    assert virtual == value(rpc(bus, TRIO[0], task_kind="test", include_schemas=True))
