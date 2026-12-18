"""Tests for Wave 1 orchestrator ergonomics, batch ACP/mesh dispatch, and headless CLI extraction."""

from __future__ import annotations

import json
from pathlib import Path


from agent_mesh.a2a_mk4_gateway import AGENT_ARGV_TEMPLATES, MK4A2AGateway, _extract_headless_cli_output
from agent_mesh.bus_config import ScopedTokenRegistry
from agent_mesh.codex_message_board_mcp import CodexMessageBoard
from agent_mesh.mcp_view import VALID_VIEWS, bridge_response
from agent_mesh.router_bus_mcp import RouterBusMcpServer


def _operator_bus(tmp_path: Path, gateway: MK4A2AGateway, *, view: str = "orchestrator") -> RouterBusMcpServer:
    bus = RouterBusMcpServer(
        board=CodexMessageBoard(tmp_path / "board.sqlite3"),
        token_registry=gateway.token_registry,
        require_auth=True,
        bearer_token="",
        gateway_dispatch_fn=gateway.handle_jsonrpc,
        modular_mcp_tools=True,
    )
    bus._view = view
    return bus


def test_orchestrator_view_registered_and_preserves_control_plane(tmp_path, monkeypatch):
    from test_stage2_discovery_and_eager import _make_hook, _sample_catalog

    assert "orchestrator" in VALID_VIEWS
    reg = ScopedTokenRegistry({"operator": "op"})
    gw = MK4A2AGateway(None, repo_root=tmp_path, state_dir=tmp_path / "state", token_registry=reg)
    gw.contract_hook = _make_hook(tmp_path, _sample_catalog())

    bus = _operator_bus(tmp_path, gw, view="orchestrator")
    resp = bus.handle_rpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}, authorization="Bearer op")
    names = {t["name"] for t in resp["result"]["tools"]}
    assert {"acp_dispatch", "mesh_pipeline_run", "mesh_batch_invoke", "isolated_worktree_task", "board_summary", "tasks_wait_any"} <= names
    assert "router_ast_search" not in names

    # bridge_response on orchestrator view behaves compactly (no duplicate structuredContent)
    frame = {
        "jsonrpc": "2.0",
        "id": 2,
        "result": {
            "content": [{"type": "text", "text": json.dumps({"tool_result": {"ok": True}})}],
            "structuredContent": {"tool_result": {"ok": True}},
            "isError": False,
        },
    }
    bridged = bridge_response("tools/call", frame, "orchestrator", set())
    assert "structuredContent" not in bridged["result"]


def test_acp_dispatch_single_and_batch(tmp_path):
    reg = ScopedTokenRegistry({"operator": "op"})
    gw = MK4A2AGateway(None, repo_root=tmp_path, state_dir=tmp_path / "state", token_registry=reg)
    seen: list[str] = []

    def fake_acp(req):
        seen.append(req["profile_id"])
        return {
            "status": "ok",
            "output": f"done:{req['profile_id']}",
            "session_id": f"sess-{req['profile_id']}",
            "profile_id": req["profile_id"],
            "exitCode": 0,
        }

    gw.acp_dispatcher = fake_acp
    bus = _operator_bus(tmp_path, gw)

    single = bus.handle_rpc(
        {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {"name": "acp_dispatch", "arguments": {"profile_id": "codex_acp", "prompt": "check"}},
        },
        authorization="Bearer op",
    )["result"]
    assert single["isError"] is False
    assert "done:codex_acp" in single["content"][0]["text"]

    batch = bus.handle_rpc(
        {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "acp_dispatch",
                "arguments": {
                    "tasks": [
                        {"profile_id": "qwen_acp", "prompt": "t1"},
                        {"profile_id": "claude_acp", "prompt": "t2"},
                    ],
                    "wait": True,
                    "timeout_s": 5.0,
                },
            },
        },
        authorization="Bearer op",
    )["result"]
    assert batch["isError"] is False
    payload = json.loads(batch["content"][0]["text"])
    assert len(payload["tasks"]) == 2
    assert payload["pending_ids"] == []
    assert set(seen) >= {"codex_acp", "qwen_acp", "claude_acp"}


def test_mesh_batch_invoke_and_pipeline_acp_review(tmp_path):
    from test_stage2_discovery_and_eager import _make_hook, _sample_catalog

    reg = ScopedTokenRegistry({"operator": "op"})
    gw = MK4A2AGateway(None, repo_root=tmp_path, state_dir=tmp_path / "state", token_registry=reg)
    gw.contract_hook = _make_hook(tmp_path, _sample_catalog())
    gw.acp_dispatcher = lambda req: {"status": "ok", "output": f"review:{req['profile_id']}", "exitCode": 0}
    bus = _operator_bus(tmp_path, gw)

    # Reject unknown capability in batch cleanly per-item without crashing
    batch = bus.handle_rpc(
        {
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": {"name": "mesh_batch_invoke", "arguments": {"calls": [{"canonical_id": "unknown.cap", "arguments": {}}]}},
        },
        authorization="Bearer op",
    )["result"]
    parsed_batch = json.loads(batch["content"][0]["text"])
    assert parsed_batch["error_count"] == 1

    rev = bus.handle_rpc(
        {
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/call",
            "params": {
                "name": "mesh_pipeline_run",
                "arguments": {
                    "pipeline": "acp_feedback_review",
                    "prompt": "Audit diffs",
                    "cwd": str(tmp_path),
                    "profiles": ["qwen_acp", "claude_acp"],
                },
            },
        },
        authorization="Bearer op",
    )["result"]
    assert rev["isError"] is False
    rev_data = json.loads(rev["content"][0]["text"])
    pipe_data = rev_data["artifacts"][0]["parts"][0]["data"]
    assert "[qwen_acp=ok]" in pipe_data["summary"]
    assert "[claude_acp=ok]" in pipe_data["summary"]


def test_agent_argv_templates_and_headless_extractors():
    assert "claude" in AGENT_ARGV_TEMPLATES
    assert "--output-format" in AGENT_ARGV_TEMPLATES["grok"]
    assert "streaming-json" in AGENT_ARGV_TEMPLATES["grok"]
    assert "--allowed-tools" in AGENT_ARGV_TEMPLATES["qwen"]

    grok_ndjson = '{"delta":"hi "}\n{"result":"hi world"}\n{"truncated'
    txt, _ = _extract_headless_cli_output("grok", grok_ndjson)
    assert txt == "hi world"

    grok_partial = '{"delta":"part 1"}\n{"delta":" part 2"}\n{"cut'
    txt2, _ = _extract_headless_cli_output("grok", grok_partial)
    assert txt2 == "part 1 part 2"

    qwen_json = json.dumps([{"type": "system"}, {"type": "result", "session_id": "s1", "result": "qwen ok"}])
    qtxt, qmeta = _extract_headless_cli_output("qwen", qwen_json)
    assert qtxt == "qwen ok" and qmeta == {"session_id": "s1"}

    codex_jsonl = '{"type":"item.completed","item":{"type":"agent_message","text":"codex ok"}}\n'
    ctxt, _ = _extract_headless_cli_output("codex", codex_jsonl)
    assert ctxt == "codex ok"
