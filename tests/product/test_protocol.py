"""Public adapter countertests: credentials, inherited depth and frame isolation."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from agent_mesh.acp_a2a_bridge import AcpToA2ABridge
from agent_mesh.bus_config import ScopedTokenRegistry
from agent_mesh.codex_message_board_mcp import CodexMessageBoard
from agent_mesh.router_bus_mcp import RecursionDepthError, RouterBusMcpServer
import agent_mesh.acp_a2a_bridge as acp_module
import agent_mesh.router_bus_mcp as mcp_module


@pytest.fixture(autouse=True)
def clean_mesh_environment(monkeypatch):
    for name in (
        "MESH_WORKSPACE", "MESH_STATE_DIR", "MESH_GATEWAY_URL", "MESH_ROLE",
        "MESH_TOKEN_FILE", "MESH_LEAF", "ROUTER_BUS_HOP", "ROUTER_V6_DELEGATION_DEPTH",
        "ROUTER_V6_GATEWAY_TOKEN", "ROUTER_V6_GATEWAY_TOKEN_FILE", "ROUTER_V6_STATE_DIR",
    ):
        monkeypatch.delenv(name, raising=False)


def bus(tmp_path: Path, **kwargs):
    return RouterBusMcpServer(board=CodexMessageBoard(tmp_path / "board.json"), **kwargs)


class Reply:
    def __enter__(self):
        return self

    def __exit__(self, *_args):
        pass

    def read(self):
        return b'{"jsonrpc":"2.0","id":1,"result":{"id":"task-1"}}'


def test_leaf_never_implicitly_loads_operator(monkeypatch, tmp_path):
    calls = []

    def load(*_args, **_kwargs):
        calls.append(True)
        return ScopedTokenRegistry({"operator": "test-only-operator"})

    monkeypatch.setattr(ScopedTokenRegistry, "load_from_disk", load)
    monkeypatch.setenv("ROUTER_BUS_HOP", "test-signed-hop")
    client = bus(tmp_path, transport_fn=lambda _request: {})
    assert calls == []
    with pytest.raises(RecursionDepthError):
        client.call_tool("delegate_cli_agent", {"argv": ["unit-no-process"]})


def test_explicit_zero_depth_cannot_clear_inherited_hop(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setenv("ROUTER_BUS_HOP", "test-signed-hop")
    client = bus(tmp_path, bearer_token="test-only-operator", current_depth=0,
                 transport_fn=lambda request: calls.append(request) or {})
    with pytest.raises(RecursionDepthError):
        client.call_tool("delegate_cli_agent", {"argv": ["unit-no-process"]})
    assert calls == []


def test_worker_get_forwards_inherited_signed_hop(monkeypatch, tmp_path):
    requests = []
    monkeypatch.setenv("ROUTER_BUS_HOP", "test-signed-hop")
    monkeypatch.setattr(mcp_module, "open_loopback_safe", lambda request, **_kw: requests.append(request) or Reply())
    client = bus(tmp_path, bearer_token="test-only-worker")
    client.call_tool("get_task", {"task_id": "task-1"})
    assert requests[0].get_header("X-router-bus-hop") == "test-signed-hop"


@pytest.mark.parametrize("frame", [[], 12, "not-an-object", None])
def test_mcp_rejects_non_object_frames_without_crashing(tmp_path, frame):
    client = bus(tmp_path, bearer_token="test-only-operator")
    result = client.handle_rpc(frame)
    assert result["error"]["code"] == -32600
    assert client.handle_rpc({"jsonrpc": "2.0", "id": 2, "method": "initialize"})["id"] == 2


def test_mcp_stdio_continues_after_bad_json(monkeypatch, tmp_path):
    client = bus(tmp_path, bearer_token="test-only-operator")
    output = io.StringIO()
    monkeypatch.setattr(mcp_module, "RouterBusMcpServer", lambda *_a, **_kw: client)
    monkeypatch.setattr(mcp_module.sys, "argv", ["agent-mesh-mcp", "--workspace", str(tmp_path),
                         "--state-dir", str(tmp_path / "private")])
    monkeypatch.setattr(mcp_module.sys, "stdin", io.StringIO('{bad-json\n{"jsonrpc":"2.0","id":2,"method":"initialize"}\n'))
    monkeypatch.setattr(mcp_module.sys, "stdout", output)
    mcp_module.main()
    rows = [json.loads(line) for line in output.getvalue().splitlines()]
    assert rows[0]["error"]["code"] == -32700
    assert rows[1]["id"] == 2 and "result" in rows[1]


@pytest.mark.parametrize("argv", ["python", [], [12], ["a\x00b"], [""]])
def test_invalid_argv_is_rejected_before_transport(tmp_path, argv):
    calls = []
    client = bus(tmp_path, bearer_token="test-only-operator",
                 transport_fn=lambda request: calls.append(request) or {})
    with pytest.raises(ValueError):
        client.call_tool("delegate_cli_agent", {"argv": argv})
    assert calls == []


def test_unsupported_worktree_options_are_not_silently_forwarded(tmp_path):
    calls = []
    client = bus(tmp_path, bearer_token="test-only-operator",
                 transport_fn=lambda request: calls.append(request) or {})
    with pytest.raises(ValueError):
        client.call_tool("isolated_worktree_task", {"agent": "unit", "task_id": "t", "prompt": "x",
                                                   "base_ref": "unimplemented-ref", "stall_timeout_s": 7})
    assert calls == []


@pytest.mark.parametrize("line", ["{bad-json", "[]", "12"])
def test_acp_bad_frame_does_not_crash_next_frame(line):
    bridge = AcpToA2ABridge()
    assert "error" in bridge.handle_line(line)
    assert "result" in bridge.handle_line('{"jsonrpc":"2.0","id":1,"method":"initialize"}')


def test_acp_leaf_refuses_execution_before_http(monkeypatch):
    calls = []
    monkeypatch.setenv("ROUTER_BUS_HOP", "test-signed-hop")
    monkeypatch.setattr(acp_module, "open_loopback_safe", lambda request, **_kw: calls.append(request) or Reply())
    monkeypatch.setattr(mcp_module.urllib.request, "urlopen", lambda request, **_kw: calls.append(request) or Reply())
    bridge = AcpToA2ABridge(authorization="Bearer test-only-worker")
    response = bridge.handle_line(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "session/prompt",
                                            "params": {"data": {"skill": "exec_argv", "argv": ["unit-no-process"]}}}))
    assert "error" in response
    assert calls == []
