"""Tests for Wave 2 async Desktop split-lease jobs and desktop_author_to_worktree pipeline."""

from __future__ import annotations

import json
from pathlib import Path

from agent_mesh.bus_config import ScopedTokenRegistry
from agent_mesh.gemini_mcp_ingress import GeminiMcpIngress


class _FakeHandoffAdapter:
    def __init__(self, workspace: Path, state_dir: Path) -> None:
        self.workspace = workspace.resolve()
        self.state_dir = state_dir.resolve()

    def _allowed_workspace_roots(self) -> tuple[Path, ...]:
        return (self.workspace,)


class _FakeQwenAdapter:
    def __init__(self, reply_text: str) -> None:
        self.reply_text = reply_text
        self.prompts: list[str] = []
        self.submitted = 0
        self.awaited = 0

    def submit_desktop_chat(self, *, workspace_id, prompt, new_chat=False, model=""):
        self.submitted += 1
        self.prompts.append(prompt)
        return {
            "ws_url": "ws://127.0.0.1:9229/fake",
            "url": "https://chat.qwen.ai/",
            "title": "Qwen",
            "prev_count": 0,
            "prev_reply": "",
            "used_model": model or "Qwen3-Max",
        }

    def await_desktop_chat_reply(self, **kwargs):
        self.awaited += 1
        return {"ok": True, "app": "qwen", "reply": self.reply_text}

    def ask_desktop_chat(self, *, workspace_id, prompt, **kwargs):
        self.prompts.append(prompt)
        return {"ok": True, "app": "qwen", "reply": self.reply_text}


class _FakeGeminiAdapter:
    def __init__(self, reply_text: str) -> None:
        self.reply_text = reply_text

    def submit_desktop_chat(self, *, workspace_id, prompt, title_prefix="", new_chat=False):
        return {"hwnd": 101, "chat_title": "Test", "prev_reply": "", "clear_verified": True}

    def await_desktop_chat_reply(self, **kwargs):
        return {"ok": True, "hwnd": 101, "chat_title": "Test", "reply": self.reply_text}

    def ask_desktop_chat(self, *, workspace_id, prompt, **kwargs):
        return {"ok": True, "hwnd": 101, "chat_title": "Test", "reply": self.reply_text}


def _make_ingress(tmp_path: Path, qwen_reply: str = "```python\ndef f():\n    return 1\n```\n", gemini_reply: str = "ok"):
    reg = ScopedTokenRegistry({"operator": "op-tok", "observer": "obs-tok"})
    adapter = _FakeHandoffAdapter(tmp_path, tmp_path / "state")
    return GeminiMcpIngress(
        adapter,
        token_registry=reg,
        desktop_ui_adapter=_FakeGeminiAdapter(gemini_reply),
        qwen_cdp_adapter=_FakeQwenAdapter(qwen_reply),
    )


def _rpc(ingress: GeminiMcpIngress, tool: str, args: dict, token: str = "op-tok") -> dict:
    return ingress.handle_rpc(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": args}},
        authorization=f"Bearer {token}",
    )


def test_async_desktop_gemini_and_qwen_split_lease_jobs(tmp_path):
    ingress = _make_ingress(tmp_path, qwen_reply="qwen answer", gemini_reply="gemini answer")

    q_job = json.loads(_rpc(ingress, "ask_desktop_qwen_ui", {"workspace_id": "ws1", "prompt": "hi", "wait": False, "reply_timeout_s": 220})["result"]["content"][0]["text"])
    assert q_job["mode"] == "async" and q_job["app"] == "qwen"

    g_job = json.loads(_rpc(ingress, "ask_desktop_gemini_ui", {"workspace_id": "ws1", "prompt": "hi", "wait": False, "reply_timeout_s": 220})["result"]["content"][0]["text"])
    assert g_job["mode"] == "async" and g_job["app"] == "gemini"

    q_done = json.loads(_rpc(ingress, "get_desktop_job", {"workspace_id": "ws1", "job_id": q_job["job_id"], "wait_s": 5.0})["result"]["content"][0]["text"])
    assert q_done["status"] == "completed" and q_done["result"]["reply"] == "qwen answer"

    g_done = json.loads(_rpc(ingress, "get_desktop_job", {"workspace_id": "ws1", "job_id": g_job["job_id"], "wait_s": 5.0})["result"]["content"][0]["text"])
    assert g_done["status"] == "completed" and g_done["result"]["reply"] == "gemini answer"

    wrong_ws = _rpc(ingress, "get_desktop_job", {"workspace_id": "ws2", "job_id": q_job["job_id"]})
    assert wrong_ws["error"]["code"] == -32003


def test_desktop_author_to_worktree_sync_multifile_and_async(tmp_path):
    wt = tmp_path / ".worktrees" / "T_demo"
    wt.mkdir(parents=True)
    multifile = json.dumps({"files": {"pkg/a.py": "def a():\n    return 10\n", "pkg/b.py": "def b():\n    return 20\n"}})
    ingress = _make_ingress(tmp_path, qwen_reply=multifile)

    res = _rpc(
        ingress,
        "desktop_author_to_worktree",
        {
            "workspace_id": "ws1",
            "worktree_path": ".worktrees/T_demo",
            "target_rel_path": "pkg/a.py",
            "allowed_targets": ["pkg/a.py", "pkg/b.py"],
            "prompt": "Write a and b",
            "repair_feedback": "Fix return type",
            "wait": False,
        },
    )
    job = json.loads(res["result"]["content"][0]["text"])
    assert job["mode"] == "async"
    assert "--- CLI VERIFICATION FEEDBACK TO FIX ---" in ingress.qwen_cdp_adapter.prompts[-1]

    done = json.loads(_rpc(ingress, "get_desktop_job", {"workspace_id": "ws1", "job_id": job["job_id"], "wait_s": 5.0})["result"]["content"][0]["text"])
    assert done["status"] == "completed"
    assert set(done["result"]["staged_files"]) == {"pkg/a.py", "pkg/b.py"}
    assert (wt / "pkg" / "a.py").read_text(encoding="utf-8") == "def a():\n    return 10\n"


def test_desktop_author_blocks_mk1_mk7_and_escapes(tmp_path):
    wt = tmp_path / ".worktrees" / "T_sec"
    wt.mkdir(parents=True)

    # Escape worktree_path
    ingress = _make_ingress(tmp_path)
    esc = _rpc(ingress, "desktop_author_to_worktree", {
        "workspace_id": "ws1",
        "worktree_path": "../outside",
        "target_rel_path": "x.py",
        "prompt": "hi",
    })
    assert esc["error"]["code"] == -32003

    # MK1 win32com inside agent_mesh/
    com_ingress = _make_ingress(tmp_path, qwen_reply="```python\nimport win32com.client\n```\n")
    mk1 = _rpc(com_ingress, "desktop_author_to_worktree", {
        "workspace_id": "ws1",
        "worktree_path": ".worktrees/T_sec",
        "target_rel_path": "agent_mesh/bad.py",
        "prompt": "hi",
        "wait": True,
    })
    assert mk1["error"]["data"]["error_code"] == "MK1_COM_IMPORT_FORBIDDEN"

    # Observer role denied
    obs = _rpc(ingress, "desktop_author_to_worktree", {
        "workspace_id": "ws1",
        "worktree_path": ".worktrees/T_sec",
        "target_rel_path": "ok.py",
        "prompt": "hi",
    }, token="obs-tok")
    assert obs["error"]["code"] == -32002
