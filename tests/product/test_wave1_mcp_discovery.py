import sqlite3
from contextlib import closing
from types import SimpleNamespace

import pytest

from agent_mesh.bus_config import ScopedTokenRegistry
from agent_mesh.codex_message_board_mcp import CodexMessageBoard
from agent_mesh.router_bus_mcp import RouterBusMcpServer


@pytest.fixture
def bus(tmp_path, monkeypatch):
    for key in ("MESH_ROLE", "MESH_LEAF", "ROUTER_BUS_HOP", "ROUTER_V6_DELEGATION_DEPTH"):
        monkeypatch.delenv(key, raising=False)
    reg = ScopedTokenRegistry({r: r for r in ("operator", "worker", "reviewer", "observer")})
    return RouterBusMcpServer(board=CodexMessageBoard(tmp_path / "board.sqlite3"), token_registry=reg,
                              require_auth=True, bearer_token="", modular_mcp_tools=False)


def listing(bus, role, **params):
    return bus.handle_rpc(dict(id=1, method="tools/list", params=params), authorization="Bearer " + role)


@pytest.mark.parametrize("role,count", [("operator", 14), ("worker", 11), ("reviewer", 6), ("observer", 5)])
def test_roles(bus, role, count):
    names = {t["name"] for t in listing(bus, role)["result"]["tools"]}
    assert len(names) == count and {"board_summary", "tasks_wait_any"} <= names
    assert ("delegate_cli_agent" in names) == (role == "operator")
    assert ("forum_write" in names) == (role in {"operator", "worker", "reviewer"})
    assert listing(bus, "invalid")["error"]["code"] == -32001


def test_restricted_and_direct_call(bus):
    bus.token_registry.scopes_by_role["worker"] = {"board:read"}
    names = {t["name"] for t in listing(bus, "worker")["result"]["tools"]}
    assert names == {"board_summary", "board_read", "forum_read"}
    with pytest.raises(PermissionError):
        bus.call_tool("tasks_wait_any", {"task_ids": ["unknown"]}, meta={"authorization": "Bearer worker"})


def test_modular(bus):
    from agent_mesh.gateway_contract_hook import GatewayContractHook
    hook = SimpleNamespace(_policy_snapshot=SimpleNamespace(catalog=SimpleNamespace(records=[]),
                           modular_adapters_enabled=False), default_allowed_modules=None, _role_default_scopes={})

    def gateway(rpc):
        tools = GatewayContractHook.get_exposed_tools_for_context(
            hook, rpc["params"]["allowed_modules"], "observer", principal_scopes=["task:get", "board:read"])
        return {"result": {"tools": tools, "count": len(tools)}}

    bus.modular_mcp_tools = True
    bus.contract_hook = hook
    bus._transport_fn = gateway
    for modules in (None, [], ["code_read"]):
        result = listing(bus, "observer", allowed_modules=modules)["result"]
        names = {t["name"] for t in result["tools"]}
        assert result["count"] == len(names)
        for tool in ("tasks_wait_any", "board_summary"):
            assert (tool in names) == (modules is None)


def test_delta_and_expiry(bus):
    def read(role="worker", **args):
        return bus.call_tool("board_summary", dict(limit=1, **args), meta={"authorization": "Bearer " + role})

    board = bus.board
    post = dict(channel="dev", sender="a", role="worker", summary="ok")
    first = board.post(**post)
    rev = read()["revision"]
    assert read(since_revision=rev)["changes"] == {}
    second = board.post(**post)
    board.claim_task(task_id="task", owner_id="a")
    board.send_inbox(recipient=bus.token_registry.authenticate("worker").owner_id, summary="hi", sender_owner="a")
    delta = read(since_revision=rev)
    changes = delta["changes"]
    assert changes["removed_post_seqs"] == [first["seq"]]
    assert changes["recent_posts"][0]["seq"] == second["seq"]
    assert changes["open_claims"][0]["task_id"] == "task" and changes["inbox_queue"]["total"] == 1
    with closing(sqlite3.connect(board.db_path)) as db, db:
        db.execute("UPDATE board_messages SET expires_at=0")
        db.execute("UPDATE task_claims SET lease_until=0")
    assert read(since_revision=delta["revision"])["changes"] == {
        "removed_claim_ids": ["task"], "removed_post_seqs": [second["seq"]], "active_posts_by_channel": {"dev": 0}}
    assert read("reviewer", since_revision=rev)["reset"]
    assert read(since_revision=rev, channel="dev")["reset"]
    with pytest.raises(ValueError):
        read(since_revision=True)


def test_wait_gateway_ownership(bus, tmp_path):
    from agent_mesh.a2a_mk4_gateway import MK4A2AGateway
    from agent_mesh.bus_lifecycle import owner_key_for_token
    gateway = MK4A2AGateway(None, repo_root=tmp_path, state_dir=tmp_path / "state", token_registry=bus.token_registry)
    gateway._book.register_queued("work", owner_key_for_token("worker"))
    bus._gateway_dispatch_fn = gateway.handle_jsonrpc
    params = dict(name="tasks_wait_any", arguments=dict(task_ids=["work"], timeout_s=0))
    frame = dict(id=1, method="tools/call", params=params)
    own = bus.handle_rpc(frame, authorization="Bearer worker")["result"]
    other = bus.handle_rpc(frame, authorization="Bearer observer")["result"]
    assert own["structuredContent"]["pending"] == [{"id": "work", "state": "queued"}]
    assert other["isError"] and other["structuredContent"]["code"] == "-32002"
