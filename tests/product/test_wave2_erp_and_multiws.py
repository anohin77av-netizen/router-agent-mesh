"""Tests for Wave 2 decomposition, multi-workspace allowlist, ChatGPT authoring, tasks_wait_any cap, and canonical ledger IDs."""
from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path
from unittest.mock import MagicMock

from agent_mesh import acp_client, gui_viewmodel
from agent_mesh.acp import (
    clean_codex_config as acp_clean_codex_config,
    update_parser as acp_update_parser,
)
from agent_mesh.allowed_roots import load_allowed_roots_file, resolve_extra_allowed_roots
from agent_mesh.authority_bridge import MeshV7AuthorityBridge
from agent_mesh.bus_config import ScopedTokenRegistry
from agent_mesh.codex_message_board_mcp import CodexMessageBoard
from agent_mesh.contracts.execution_contracts import AuthorityMode
from agent_mesh.gateway_contract_hook import GatewayContractHook
from agent_mesh.gemini_mcp_ingress import GeminiMcpIngress
from agent_mesh.gui import (
    git_trust as gui_git_trust,
    sanitization as gui_sanitization,
    sqlite_readers as gui_sqlite_readers,
)
from agent_mesh.handoff_adapter import HandoffAdapter
from agent_mesh.router_bus_mcp import RouterBusMcpServer
from agent_mesh.storage.ledger_init import ExecutionLedgerStore
from tests.product.test_hooks_scope_discovery import _make_catalog


def test_allowed_roots_reads_env_override_file(tmp_path, monkeypatch):
    import os

    from agent_mesh.allowed_roots import is_forbidden_system_root

    ws = tmp_path / "ws_main"
    extra = tmp_path / "ws_extra"
    ws.mkdir()
    extra.mkdir()
    bad_entries = [str(Path(tmp_path.anchor)), "~nonexistent_router_user_999999", str(extra)]
    if os.name == "nt":
        bad_entries.append(os.getenv("WINDIR", r"C:\Windows"))
        bad_entries.append(os.getenv("ProgramFiles", r"C:\Program Files"))
        bad_entries.append(os.getenv("SystemDrive", "C:").rstrip("\\/") + "\\Users")
        assert is_forbidden_system_root(Path(os.getenv("ProgramFiles", r"C:\Program Files")))
        assert not is_forbidden_system_root(extra)
    cfg = tmp_path / "allowed_roots.json"
    cfg.write_text(json.dumps({"allowed_roots": bad_entries}), encoding="utf-8")
    monkeypatch.setenv("ADDITIONAL_PROJECT_ROOTS", "")
    monkeypatch.setenv("ROUTER_ALLOWED_ROOTS_FILE", str(cfg))

    assert load_allowed_roots_file() == (extra.resolve(),)
    assert extra.resolve() in resolve_extra_allowed_roots(ws)

    # Whitespace ADDITIONAL_PROJECT_ROOTS suppresses parent Projects/ auto-allow
    projects_dir = tmp_path / "Projects"
    primary = projects_dir / "repo_a"
    primary.mkdir(parents=True)
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    monkeypatch.setenv("ADDITIONAL_PROJECT_ROOTS", "   ")
    assert projects_dir.resolve() not in resolve_extra_allowed_roots(primary)


def test_tasks_wait_any_clamps_timeout_to_120(tmp_path):
    from agent_mesh.router_bus_mcp import _CONTROL_PLANE_TOOL_DEFS

    wait_tool = next(t for t in _CONTROL_PLANE_TOOL_DEFS if t["name"] == "tasks_wait_any")
    assert wait_tool["inputSchema"]["properties"]["timeout_s"]["maximum"] == 120

    seen_rpcs = []

    def transport(rpc):
        seen_rpcs.append(rpc)
        return {"jsonrpc": "2.0", "id": rpc["id"], "result": {"tasks": [], "pending_ids": []}}

    bus = RouterBusMcpServer(
        board=CodexMessageBoard(tmp_path / "board.db"),
        token_registry=ScopedTokenRegistry({"operator": "op"}),
        require_auth=True,
        transport_fn=transport,
        modular_mcp_tools=True,
    )
    bus._view = "orchestrator"
    bus.handle_rpc(
        {
            "method": "tools/call",
            "id": 2,
            "params": {
                "name": "tasks_wait_any",
                "arguments": {"task_ids": ["t1"], "timeout_s": 250},
            },
        },
        authorization="Bearer op",
    )
    assert seen_rpcs[0]["params"]["timeout_s"] == 120.0

    neg_resp = bus.handle_rpc(
        {
            "method": "tools/call",
            "id": 3,
            "params": {
                "name": "tasks_wait_any",
                "arguments": {"task_ids": ["t1"], "timeout_s": -1},
            },
        },
        authorization="Bearer op",
    )
    assert neg_resp["result"]["isError"] is True
    assert "timeout_s must be >= 0" in neg_resp["result"]["structuredContent"]["message"]
    assert len(seen_rpcs) == 1


def test_desktop_author_to_worktree_chatgpt_sync_and_missing(tmp_path, monkeypatch):
    ws = tmp_path / "ws"
    wt = ws / ".worktrees" / "T_gpt"
    ws.mkdir()
    wt.mkdir(parents=True)
    adapter = HandoffAdapter(workspace=ws, state_dir=tmp_path / "state")
    reg = ScopedTokenRegistry({"operator": "op"})

    # 1. Unavailable adapter fails closed cleanly
    ingress_none = GeminiMcpIngress(adapter, token_registry=reg, chatgpt_ui_adapter=None)
    monkeypatch.setattr(ingress_none, "_chatgpt_adapter", lambda: None)
    resp_err = ingress_none.handle_rpc(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "desktop_author_to_worktree",
                "arguments": {
                    "workspace_id": "ws1",
                    "worktree_path": str(wt),
                    "target_rel_path": "mod.py",
                    "prompt": "Write add(a,b)",
                    "app": "chatgpt",
                },
            },
        },
        authorization="Bearer op",
    )
    assert resp_err["error"]["data"]["error_code"] == "CHATGPT_UNAVAILABLE"

    # 2. Fresh ingress lazily builds ChatGPT adapter, stages code, and passes repair_feedback
    mock_gpt = MagicMock()
    mock_gpt.ask_desktop_chat.return_value = {"reply": "```python\ndef add(a, b):\n    return a + b\n```"}
    monkeypatch.setattr("agent_mesh.gemini_mcp_ingress.ChatGptDesktopUIAdapter", lambda: mock_gpt)
    ingress_ok = GeminiMcpIngress(adapter, token_registry=reg)
    assert ingress_ok.chatgpt_ui_adapter is None
    tools = ingress_ok.handle_rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}, authorization="Bearer op")
    dt_tool = next(t for t in tools["result"]["tools"] if t["name"] == "desktop_author_to_worktree")
    assert "chatgpt" in dt_tool["inputSchema"]["properties"]["app"]["enum"]

    resp_ok = ingress_ok.handle_rpc(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "desktop_author_to_worktree",
                "arguments": {
                    "workspace_id": "ws1",
                    "worktree_path": str(wt),
                    "target_rel_path": "mod.py",
                    "prompt": "Write add(a,b)",
                    "repair_feedback": "Handle ints",
                    "app": "chatgpt",
                    "wait": True,
                },
            },
        },
        authorization="Bearer op",
    )
    payload = json.loads(resp_ok["result"]["content"][0]["text"])
    assert payload["ok"] is True
    assert payload["app"] == "chatgpt"
    assert ingress_ok.chatgpt_ui_adapter is mock_gpt
    assert (wt / "mod.py").read_text(encoding="utf-8").strip() == "def add(a, b):\n    return a + b"
    sent_prompt = mock_gpt.ask_desktop_chat.call_args.kwargs["prompt"]
    assert "Handle ints" in sent_prompt


def test_desktop_author_to_worktree_defaults_async_chatgpt_split_lease_and_fail_fast(tmp_path, monkeypatch):
    from agent_mesh.chatgpt_desktop_ui_adapter import ChatGptPromptNotInsertedError

    ws = tmp_path / "ws"
    wt = ws / ".worktrees" / "T_gpt_async"
    ws.mkdir()
    wt.mkdir(parents=True)
    adapter = HandoffAdapter(workspace=ws, state_dir=tmp_path / "state")
    reg = ScopedTokenRegistry({"operator": "op"})

    class _SplitGpt:
        def __init__(self) -> None:
            self.submitted = []
            self.awaited = []

        def submit_desktop_chat(self, *, workspace_id, prompt, new_chat=False, attachments=None):
            self.submitted.append((workspace_id, prompt, new_chat, attachments))
            return {
                "hwnd": 77,
                "window_title": "ChatGPT",
                "previous": "",
                "ready_before": 0,
                "attached": [],
                "new_chat": new_chat,
            }

        def await_desktop_chat_reply(self, **kwargs):
            self.awaited.append(kwargs)
            return {"ok": True, "reply": "```python\ndef mul(a, b):\n    return a * b\n```"}

        def ask_desktop_chat(self, **kwargs):
            raise AssertionError("split-lease must avoid ask_desktop_chat")

    gpt = _SplitGpt()
    ingress = GeminiMcpIngress(adapter, token_registry=reg, chatgpt_ui_adapter=gpt)
    tools = ingress.handle_rpc({"jsonrpc": "2.0", "id": 10, "method": "tools/list", "params": {}}, authorization="Bearer op")
    dt_tool = next(t for t in tools["result"]["tools"] if t["name"] == "desktop_author_to_worktree")
    assert dt_tool["inputSchema"]["properties"]["wait"]["default"] is False

    # Omitting wait must default to async split-lease.
    resp = ingress.handle_rpc(
        {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "desktop_author_to_worktree",
                "arguments": {
                    "workspace_id": "ws1",
                    "worktree_path": str(wt),
                    "target_rel_path": "mul.py",
                    "prompt": "Write mul(a,b)",
                    "app": "chatgpt",
                },
            },
        },
        authorization="Bearer op",
    )
    job = json.loads(resp["result"]["content"][0]["text"])
    assert job["mode"] == "async" and job["app"] == "chatgpt"
    assert len(gpt.submitted) == 1

    done_resp = ingress.handle_rpc(
        {
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {"name": "get_desktop_job", "arguments": {"workspace_id": "ws1", "job_id": job["job_id"], "wait_s": 5.0}},
        },
        authorization="Bearer op",
    )
    done = json.loads(done_resp["result"]["content"][0]["text"])
    assert done["status"] == "completed"
    assert (wt / "mul.py").read_text(encoding="utf-8").strip() == "def mul(a, b):\n    return a * b"
    assert len(gpt.awaited) == 1

    # Fail-fast synchronously on CHATGPT_PROMPT_NOT_INSERTED even when wait=False.
    class _FailInsertGpt:
        def submit_desktop_chat(self, **kwargs):
            raise ChatGptPromptNotInsertedError("CHATGPT_PROMPT_NOT_INSERTED: failed")

        def await_desktop_chat_reply(self, **kwargs):
            raise AssertionError("must not poll after failed submit")

    ingress_fail = GeminiMcpIngress(adapter, token_registry=reg, chatgpt_ui_adapter=_FailInsertGpt())
    fail_resp = ingress_fail.handle_rpc(
        {
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": {
                "name": "desktop_author_to_worktree",
                "arguments": {
                    "workspace_id": "ws1",
                    "worktree_path": str(wt),
                    "target_rel_path": "x.py",
                    "prompt": "Write x",
                    "app": "chatgpt",
                },
            },
        },
        authorization="Bearer op",
    )
    assert fail_resp["error"]["data"]["error_code"] == "CHATGPT_PROMPT_NOT_INSERTED"


def test_dispatch_lifecycle_records_canonical_acp_and_pipeline_ids(tmp_path):
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    state_dir = tmp_path / "state"
    ledger = ExecutionLedgerStore(state_dir=state_dir, repo_root=repo_dir, auto_init=True)
    hook = GatewayContractHook(
        catalog=_make_catalog(),
        authority_bridge=MeshV7AuthorityBridge(mode=AuthorityMode.SHADOW),
        ledger=ledger,
        reconcile_on_startup=False,
    )
    for task_id, skill, expected_canon in [
        ("t-acp-1", "delegate_acp_session", "mesh.acp.session"),
        ("t-pipe-1", "mesh_pipeline_run", "mesh.pipeline.run"),
    ]:
        digest = hashlib.sha256(task_id.encode("utf-8")).hexdigest()
        ctx = hook.before_dispatch(
            task_id=task_id,
            payload={"skill": skill, "prompt": "ping"},
            metadata={},
            request_sha256=digest,
            canonical_payload_bytes=len(task_id),
            role="operator",
            scopes=["read"],
            caller="test",
            hop_depth=0,
        )
        assert ctx.canonical_id == expected_canon
        hook.after_dispatch(
            ctx,
            gateway_record={"id": task_id, "outcome": "completed", "cancel_requested": False},
            result_data={
                "status": "ok",
                "exitCode": 0,
                "execution": {"outcome": "completed", "cleanup_state": "session_open", "complete_tree": False},
            },
            error=None,
        )
    db_path = Path(ledger.db_path)
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    rows = con.execute("SELECT task_id, canonical_id, task_state FROM tasks ORDER BY task_id").fetchall()
    con.close()
    assert ("t-acp-1", "mesh.acp.session", "ACCEPTED") in rows
    assert ("t-pipe-1", "mesh.pipeline.run", "ACCEPTED") in rows


def test_wave2_submodule_reexports_match_facades():
    assert gui_viewmodel._worktree_is_trusted is gui_git_trust._worktree_is_trusted
    assert gui_viewmodel.sanitize_for_observer is gui_sanitization.sanitize_for_observer
    assert gui_viewmodel.inspect_sqlite_schema is gui_sqlite_readers.inspect_sqlite_schema
    assert acp_client.clean_codex_config is acp_clean_codex_config
    assert acp_client._extract_update_texts is acp_update_parser._extract_update_texts
    assert acp_update_parser._extract_update_texts(
        [{"update": {"sessionUpdate": "agent_message_chunk", "content": {"text": "hello"}}}]
    ) == ("hello", "")


def test_gemini_uia_probe_uses_enumwindows_and_matches_ru_composer():
    from agent_mesh import gemini_desktop_ui_adapter as gda

    script = gda._PERSISTENT_UIA_WORKER_PS
    assert "Win32UiaProbe" in script
    assert "EnumWindows" in script
    assert "RootElement.FindAll" not in script
    assert "$root.FindAll" not in script
    assert script.count("Введите запрос для Gemini") >= 2
