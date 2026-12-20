"""Offline regression expectations for router-agent-mesh at abd6788."""

import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from agent_mesh.gemini_mcp_bridge import GeminiMcpStdioBridge
from agent_mesh.acp_contract_guard import AcpTurnResult
from agent_mesh.acp_pipeline_orchestrator import WarmAcpDispatcher, resolve_default_acp_watchdog
from agent_mesh.router_bus_mcp import RouterBusMcpServer
from agent_mesh.gateway.acp_dispatch_mixin import AcpDispatchMixin


@pytest.mark.parametrize("event", ["stable", "new_context", "denied", "call_denied", "initialize"])
def test_gemini_catalog_freshness(event):
    config = SimpleNamespace(gateway_url="http://localhost", read_token=Mock(return_value="fixture-a"))
    response = {"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "synthetic_catalog_item"}]}}
    replies = [(200, json.dumps(response).encode())]
    if event in {"denied", "call_denied"}:
        replies.append((403, b"denied"))
    if event == "initialize":
        replies.append((200, b'{"jsonrpc":"2.0","id":2,"result":{}}'))
    replies.append(OSError("offline"))
    client = GeminiMcpStdioBridge(runtime_config=config, http_post=Mock(side_effect=replies))

    def request(i, method="tools/list"):
        return client.handle_frame(dict(jsonrpc="2.0", id=i, method=method))

    assert request(1)["result"] == response["result"]
    if event == "new_context":
        config.read_token.return_value = "fixture-b"
    if event == "initialize":
        request(2, "initialize")
    if event == "denied":
        assert "error" in request(2)
    if event == "call_denied":
        assert request(2, "tools/call")["result"]["isError"]
    result = request(3)
    found = any(t["name"] == "synthetic_catalog_item" for t in result["result"]["tools"])
    assert found == (event == "stable"), (event, "old catalog returned", found)


def _submit(monkeypatch, args):
    monkeypatch.setenv("MESH_MCP_VIEW", "full")
    captured = []

    def fake_post(payload, **kwargs):
        captured.append(payload["params"]["message"]["parts"][0]["data"])
        return {"jsonrpc": "2.0", "result": {"id": "fixture", "status": {"state": "submitted"}}}

    server = RouterBusMcpServer(board=Mock(), bearer_token="", modular_mcp_tools=True)
    monkeypatch.setattr(server, "_post_gateway", fake_post)
    monkeypatch.setattr(server, "_check_recursion_guard", lambda **kw: 1)
    server.handle_rpc(
        {
            "method": "tools/call",
            "params": {"name": "acp_dispatch", "arguments": {"wait": False, "mode": "async", **args}},
        }
    )
    assert len(captured) == 1
    return captured[0]


@pytest.mark.parametrize(
    "overrides",
    [
        {},
        {"ttft_timeout_s": 100},
        {"idle_timeout_s": 530},
        {"ttft_timeout_s": 100, "idle_timeout_s": 530},
        {"ttft_timeout_s": 100, "idle_timeout_s": 530, "watchdog": {"keepalive_grace_s": 120}},
    ],
)
def test_watchdog_partial_override(tmp_path, monkeypatch, overrides):
    monkeypatch.delenv("ACP_WATCHDOG_IDLE_TIMEOUT_S", raising=False)
    req = _submit(monkeypatch, dict(profile_id="codex_acp", prompt="test", **overrides))
    observations = []

    class Fake:
        pool = None

        def execute_turn(self, req):
            observations.append(req.watchdog)
            return AcpTurnResult(
                ok=True,
                agent=req.agent,
                operation=req.operation,
                turn_id=req.correlation_id,
                session_id="s1",
                reply_text="ok",
                stop_reason="end_turn",
                elapsed_s=0.1,
                updates_count=1,
            )

    dispatch = WarmAcpDispatcher(state_dir=tmp_path / "state", workspace=tmp_path, guard=Fake())
    dispatch.dispatch_request(dict(req, task_id="test"))
    wd = observations[0]
    base = resolve_default_acp_watchdog("codex_acp")
    assert (wd.ttft_timeout_s, wd.idle_timeout_s, wd.keepalive_grace_s) == (
        overrides.get("ttft_timeout_s", base.ttft_timeout_s),
        overrides.get("idle_timeout_s", base.idle_timeout_s),
        base.keepalive_grace_s,
    )


@pytest.mark.parametrize("batch", ["single", "top_level", "per_task"])
def test_fs_preference_consistency(monkeypatch, batch):
    task = dict(profile_id="codex_acp", prompt="test")
    if batch == "per_task":
        task["allow_fs_read"] = False
    args = {"tasks": [task]} if batch != "single" else task
    out = _submit(monkeypatch, dict(**args, allow_fs_read=False))
    norm = AcpDispatchMixin()._normalize_acp_session_payload(out)
    assert (norm["allow_fs_read"], norm["read_tools_mcp"]) == (False, False)


def test_batch_restriction_cannot_be_relaxed(monkeypatch):
    item = dict(profile_id="codex_acp", prompt="test", allow_fs_read=True, read_tools_mcp=True)
    data = _submit(monkeypatch, dict(tasks=[item], allow_fs_read=False))
    assert data["allow_fs_read"] is False and data["read_tools_mcp"] is False


def test_gateway_consistent_without_mcp():
    item = dict(profile_id="codex_acp", prompt="test", allow_fs_read=False, read_tools_mcp=True)
    data = AcpDispatchMixin()._normalize_acp_session_payload(item)
    assert data["allow_fs_read"] is False and data["read_tools_mcp"] is False
