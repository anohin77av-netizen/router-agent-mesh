import pytest

from agent_mesh.a2a_mk4_gateway import MK4A2AGateway
from agent_mesh.bus_config import ScopedTokenRegistry
from agent_mesh.codex_message_board_mcp import CodexMessageBoard
from agent_mesh.context_levels import build_context_pack, estimate_tokens
from agent_mesh.router_bus_mcp import RouterBusMcpServer


@pytest.mark.parametrize("limit", [300, 600, 800])
def test_compact(limit):
    pack = build_context_pack("я" * 5000, level="L0_compact", context_tokens=limit)
    assert pack.metadata["truncated"] and pack.metadata["budget_tokens"] == limit
    assert estimate_tokens(pack.system_instructions + "\n\n" + pack.task_prompt) <= limit
    assert build_context_pack("x").level == "L1"
    for bad in (True, 299, 801, 500.0):
        with pytest.raises(ValueError):
            build_context_pack("x", level="L0_compact", context_tokens=bad)


def test_authenticated_handoff(tmp_path, monkeypatch):
    seen = []

    def dispatch(request):
        seen.append(request)
        return dict(output="source note", complete_tree=True, cleanup_state="verified")

    registry = ScopedTokenRegistry({"operator": "unit-test"})
    gateway = MK4A2AGateway(None, repo_root=tmp_path, state_dir=tmp_path / "state",
                            token_registry=registry, acp_dispatcher=dispatch)

    def send(task, **options):
        data = dict(skill="delegate_acp_session", profile_id="agy_acp", prompt="review", **options)
        rpc = dict(id=1, method="message/send", params=dict(id=task, data=data))
        return gateway.handle_jsonrpc(rpc, authorization="Bearer unit-test")

    assert send("source")["result"]["status"]["state"] == "completed"
    assert seen[0]["prompt"] == "review"
    uri = "mesh://tasks/source/summary"
    options = dict(context_level="L0_compact", context_pack_uri=uri, mode="async")
    assert send("next", **options)["result"]["mode"] == "async"
    gateway._book.wait_settled("next", 5)
    assert seen[1]["prompt"].count("source note") == 1 and seen[1]["context_pack_uri"] is None
    for invalid in ("file:///x", "https://example.org", "mesh://tasks/../summary",
                    "mesh://tasks/missing/summary", uri + "?x", " " + uri):
        assert send("bad", context_pack_uri=invalid)["error"]["code"] == -32602
    assert send("bad", context_level="L2")["error"]["code"] == -32602
    registry.scopes_by_role["operator"].remove("task:get")
    assert send("bad", **options)["error"]["code"] == -32602
    registry.scopes_by_role["operator"].add("task:get")
    record = gateway.task_service.get_task("source")
    monkeypatch.setattr(gateway.task_service, "get_task", lambda _: dict(record, owner_key="other"))
    assert send("bad", **options)["error"]["code"] == -32602
    assert gateway._book.get("bad") is None and len(seen) == 2


def test_cli_pack_before_dispatch(tmp_path, monkeypatch):
    gateway = MK4A2AGateway(None, repo_root=tmp_path, state_dir=tmp_path / "state",
                            token_registry=ScopedTokenRegistry({"operator": "unit-test"}))
    calls = []
    monkeypatch.setattr(gateway, "delegate_cli_skill", lambda p: calls.append(p) or {"exitCode": 0})
    for agent in ("agy", "cursor"):
        data = dict(skill="delegate_cli_agent", agent=agent, prompt="review")
        if agent == "agy":
            data.update(context_level="L0_compact")
        rpc = dict(id=1, method="message/send", params=dict(id=agent, data=data))
        gateway.handle_jsonrpc(rpc, authorization="Bearer unit-test")
    assert calls[0]["prompt"] == build_context_pack("review", level="L0_compact").system_instructions + "\n\nreview"
    assert calls[1]["prompt"] == "review"


def test_worktree_mcp_forwarding(tmp_path, monkeypatch):
    for key in ("MESH_ROLE", "MESH_LEAF", "ROUTER_BUS_HOP", "ROUTER_V6_DELEGATION_DEPTH"):
        monkeypatch.delenv(key, raising=False)
    calls = []
    mcp = RouterBusMcpServer(board=CodexMessageBoard(tmp_path / "board.sqlite3"), bearer_token="unit-test",
                             modular_mcp_tools=False, transport_fn=lambda rpc: calls.append(rpc) or {})
    mcp.call_tool("isolated_worktree_task", dict(agent="agy", task_id="work", prompt="review",
                                                context_level="L0_compact", context_tokens=400))
    data = calls[0]["params"]["message"]["parts"][0]["data"]
    assert data["context_tokens"] == 400 and data["context_level"] == "L0_compact"
