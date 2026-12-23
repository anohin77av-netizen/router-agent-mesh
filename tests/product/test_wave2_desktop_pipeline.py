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


def test_gemini_new_chat_not_ready_falls_back_with_trailing_space(tmp_path):
    from agent_mesh.gemini_desktop_ui_adapter import (
        DesktopSessionProbe,
        GeminiDesktopUIAdapter,
        UIAdapterError,
    )

    class _FakeDriver:
        def __init__(self) -> None:
            self.submitted: list[str] = []
            self.focused: int = 0
            self.reply_calls = 0

        def probe_session(self) -> DesktopSessionProbe:
            return DesktopSessionProbe(visible_window_count=1, gemini_hwnd=321)

        def try_activate_gemini(self) -> None:
            return None

        def focus_window(self, hwnd: int) -> bool:
            self.focused += 1
            return True

        def is_window_focused(self, hwnd: int) -> bool:
            return True

        def read_chat_title(self, hwnd: int) -> str:
            return "Active Chat"

        def open_or_select_chat(self, hwnd: int, title_prefix: str) -> str:
            raise UIAdapterError("New chat Edit was not ready within 10s")

        def read_latest_reply(self, hwnd: int, *, use_markers: bool = True) -> str:
            self.reply_calls += 1
            return "prev" if self.reply_calls <= 2 else "Fallback OK"

        def submit_prompt(self, hwnd: int, text: str) -> bool:
            self.submitted.append(text)
            return True

        def is_reply_generating(self) -> bool:
            return False

    drv = _FakeDriver()
    ui = GeminiDesktopUIAdapter(_FakeHandoffAdapter(tmp_path, tmp_path / "state"), tmp_path / "state", driver=drv)

    ask_res = ui.ask_desktop_chat(
        workspace_id="ws-fallback",
        prompt="hello",
        new_chat=True,
        reply_timeout_s=3.0,
        stable_ms=50,
    )
    assert ask_res["ok"] is True
    assert ask_res["reply"] == "Fallback OK"
    assert drv.submitted[-1] == "hello "
    assert drv.focused >= 2

    sub_res = ui.submit_desktop_chat(
        workspace_id="ws-fallback",
        prompt="hello2",
        new_chat=True,
    )
    assert sub_res["chat_title"] == "Active Chat"
    assert drv.submitted[-1] == "hello2 "


def test_qwen_unclosed_fence_and_pre_copy_button_handling(monkeypatch, tmp_path):
    import shutil
    import subprocess
    from agent_mesh.qwen_desktop_cdp_adapter import (
        CdpTarget,
        QwenDesktopCdpAdapter,
        UITimeoutError,
        _QWEN_READ_STATE_JS,
        _has_unclosed_code_fence,
    )

    assert _has_unclosed_code_fence("```python\ndef f():\n    return") is True
    assert _has_unclosed_code_fence("```python\ndef f():\n    return 1\n```") is False

    # Verify _QWEN_READ_STATE_JS ignores code-block Copy button and reconstructs fences once done.
    if shutil.which("node"):
        node_probe = r"""
        const fs = require('fs');
        const payload = JSON.parse(fs.readFileSync(0, 'utf8'));
        class El {
          constructor(tag, cls, attrs, text) {
            this.tagName = tag.toUpperCase();
            this.className = cls || '';
            this.attrs = attrs || {};
            this.textContent = text || '';
            this.childNodes = [];
            this.parentElement = null;
            this.nodeType = 1;
          }
          append(c) { c.parentElement = this; this.childNodes.push(c); return c; }
          get children() { return this.childNodes; }
          get innerText() { return this.childNodes.length ? this.childNodes.map(c => c.innerText).join('\n') : this.textContent; }
          getAttribute(name) { return name === 'class' ? this.className : (this.attrs[name] ?? null); }
          matchesSimple(sel) {
            let rest = sel.trim();
            const tag = /^[A-Za-z][\w-]*/.exec(rest);
            if (tag) { if (this.tagName.toLowerCase() !== tag[0].toLowerCase()) return false; rest = rest.slice(tag[0].length); }
            const classes = (this.className || '').split(/\s+/);
            while (rest.startsWith('.')) {
              const cls = /^\.([A-Za-z0-9_-]+)/.exec(rest);
              if (!cls || !classes.includes(cls[1])) return false;
              rest = rest.slice(cls[0].length);
            }
            while (rest.startsWith('[')) {
              const box = /^\[([^\]]+)\]/.exec(rest);
              if (!box) return false;
              const b = box[1];
              let ok = false, m;
              if ((m = /^([A-Za-z0-9_-]+)="([^"]*)"$/.exec(b))) ok = this.getAttribute(m[1]) === m[2];
              else if ((m = /^([A-Za-z0-9_-]+)\*="([^"]*)"$/.exec(b))) ok = String(this.getAttribute(m[1]) || '').includes(m[2]);
              if (!ok) return false;
              rest = rest.slice(box[0].length);
            }
            return rest.length === 0;
          }
          closest(sel) {
            let n = this;
            while (n) { if (n.matchesSimple(sel)) return n; n = n.parentElement; }
            return null;
          }
          querySelectorAll(sel) {
            const parts = sel.split(',').map(s => s.trim()).filter(Boolean);
            const out = [];
            const walk = (n) => { for (const c of n.childNodes) { if (parts.some(p => c.matchesSimple(p))) out.push(c); walk(c); } };
            walk(this);
            return out;
          }
          querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
        }
        function evalScenario(streaming) {
          const root = new El('div');
          const turn = root.append(new El('div', 'qwen-chat-message-assistant'));
          const ans = turn.append(new El('div', 'response-message-content phase-answer'));
          const pre = ans.append(new El('pre', 'qwen-markdown-code'));
          const hdr = pre.append(new El('div', 'qwen-markdown-code-header'));
          hdr.append(new El('div', 'qwen-markdown-code-header-actions')).append(new El('button', 'qwen-markdown-code-header-action-item', {'aria-label': 'Копировать'}));
          const body = pre.append(new El('div', streaming ? 'qwen-markdown-code-body qwen-markdown-code-body-streaming python' : 'qwen-markdown-code-body python'));
          body.append(new El('code', '', {}, streaming ? 'def f():\n    return' : 'def f():\n    return 1'));
          if (!streaming) turn.append(new El('button', '', {'aria-label': 'Копировать'}));
          const document = { title: 'Qwen', querySelector: s => root.querySelector(s), querySelectorAll: s => root.querySelectorAll(s) };
          const location = { href: 'https://chat.qwen.ai/' };
          return eval(payload.js);
        }
        process.stdout.write(JSON.stringify({ streaming: evalScenario(true), done: evalScenario(false) }));
        """
        proc = subprocess.run(
            ["node", "-e", node_probe],
            input=json.dumps({"js": _QWEN_READ_STATE_JS}, ensure_ascii=False),
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
        )
        res = json.loads(proc.stdout)
        assert res["streaming"]["hasFooterCopy"] is False
        assert res["streaming"]["hasStreamingCodeBody"] is True
        assert res["streaming"]["generating"] is True
        assert res["done"]["hasFooterCopy"] is True
        assert res["done"]["hasStreamingCodeBody"] is False
        assert res["done"]["generating"] is False
        assert "```python\ndef f():\n    return 1\n```" in res["done"]["reply"]

    # Also verify Python poll rejects incomplete unclosed fence on deadline.
    clock = [0.0]
    monkeypatch.setattr("agent_mesh.qwen_desktop_cdp_adapter.time.monotonic", lambda: clock[0])
    monkeypatch.setattr("agent_mesh.qwen_desktop_cdp_adapter.time.sleep", lambda s: clock.__setitem__(0, clock[0] + s))

    class _FakeWS:
        def __init__(self, states):
            self.states = list(states)
            self.sent = []
            self.last = None

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def send(self, raw):
            self.sent.append(json.loads(raw))

        def recv(self, timeout=None):
            if self.states:
                self.last = self.states.pop(0)
            return json.dumps({"id": self.sent[-1]["id"], "result": {"result": {"type": "object", "value": self.last}}})

    target = CdpTarget(id="wv", target_type="webview", title="Qwen", url="https://chat.qwen.ai/", ws_url="ws://127.0.0.1:9229/wv")
    monkeypatch.setattr("agent_mesh.qwen_desktop_cdp_adapter.discover_cdp_targets", lambda *a, **kw: [target])
    monkeypatch.setattr("agent_mesh.qwen_desktop_cdp_adapter.select_qwen_cdp_target", lambda ts: ts[0])
    ws = _FakeWS([
        {"hasInput": True, "assistantCount": 0, "reply": "", "generating": False},
        {"ok": True, "method": "button", "prevTurns": 0},
        {"assistantCount": 1, "reply": "```python\ndef f():\n    return", "hasPhaseAnswer": True, "hasFooterCopy": False, "hasStreamingCodeBody": True, "streamingIncomplete": True, "generating": False},
    ])
    monkeypatch.setattr("agent_mesh.qwen_desktop_cdp_adapter.ws_connect", lambda *a, **kw: ws)
    try:
        QwenDesktopCdpAdapter().ask_desktop_chat(workspace_id="ws", prompt="hi", reply_timeout_s=1.0, stable_ms=50)
        raise AssertionError("Expected UITimeoutError on unclosed fence")
    except UITimeoutError:
        pass


def test_extract_code_blocks_strips_qwen_dom_line_number_gutter():
    from agent_mesh.desktop_code_pipeline import extract_code_blocks

    dom_text = (
        'python\n1\n2\n3\n4\n'
        '"""Doc."""\n'
        'from\u00a0__future__\u00a0import\u00a0annotations\n'
        'def\u00a0f()\u00a0->\u00a0int:\n'
        '\u00a0\u00a0\u00a0\u00a0return\u00a01'
    )
    blocks = extract_code_blocks(dom_text, language="python")
    assert len(blocks) == 1
    assert blocks[0] == '"""Doc."""\nfrom __future__ import annotations\ndef f() -> int:\n    return 1'
    assert "\u00a0" not in blocks[0]
    assert not blocks[0].startswith("1\n")

    comment_text = "python\n1\n2\n# comment\ndef g():\n    return 2"
    blocks_comment = extract_code_blocks(comment_text, language="python")
    assert len(blocks_comment) == 1
    assert blocks_comment[0] == "# comment\ndef g():\n    return 2"


def test_qwen_submit_js_switches_mms_trigger_and_reports_mismatch():
    import json
    import shutil
    import subprocess
    from agent_mesh.qwen_desktop_cdp_adapter import _build_qwen_submit_js

    if not shutil.which("node"):
        return

    probe = r"""
    const payload = JSON.parse(require('fs').readFileSync(0, 'utf8'));
    async function runCase(desired) {
      let currentModel = 'Qwen3.7-Plus';
      let menuOpen = false;
      const items = [
        { label: 'Qwen3.7-Plus', click() { currentModel = 'Qwen3.7-Plus'; menuOpen = false; } },
        { label: 'Qwen4-Max', click() { currentModel = 'Qwen4-Max'; menuOpen = false; } },
        { label: 'Qwen3.8-Max', click() { currentModel = 'Qwen3.8-Max'; menuOpen = false; } },
      ].map(m => ({
        querySelector: s => (s.includes('name-text') ? { innerText: m.label } : null),
        innerText: m.label,
        click: m.click,
      }));
      const trigger = {
        get innerText() { return currentModel; },
        click() { menuOpen = !menuOpen; },
      };
      const ta = {
        value: '',
        focus() {},
        dispatchEvent() {},
      };
      const sendBtn = { disabled: false, clicked: false, click() { this.clicked = true; } };
      const document = {
        body: { click() { menuOpen = false; } },
        dispatchEvent() { menuOpen = false; },
        querySelector(s) {
          if (s.includes('.mms-trigger')) return trigger;
          if (s.includes('textarea')) return ta;
          if (s.includes('send-button')) return sendBtn;
          return null;
        },
        querySelectorAll(s) {
          if (s.includes('.mms-list__item')) return menuOpen ? items : [];
          return [];
        },
      };
      const window = { HTMLTextAreaElement: { prototype: {} } };
      class Event { constructor(t, o) { this.t = t; this.o = o; } }
      class KeyboardEvent { constructor(t, o) { this.t = t; this.o = o; } }
      return await eval(desired === 'Qwen4-Max' ? payload.jsMatch : payload.jsMiss);
    }
    Promise.all([runCase('Qwen4-Max'), runCase('NonExistent-99')]).then(([match, miss]) => {
      process.stdout.write(JSON.stringify({ match, miss }));
    });
    """
    proc = subprocess.run(
        ["node", "-e", probe],
        input=json.dumps(
            {
                "jsMatch": _build_qwen_submit_js("hi", model="Qwen4-Max"),
                "jsMiss": _build_qwen_submit_js("hi", model="NonExistent-99"),
            },
            ensure_ascii=False,
        ),
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    data = json.loads(proc.stdout)
    assert data["match"]["ok"] is True
    assert data["match"]["selectedModel"] == "Qwen4-Max"
    assert data["match"]["modelMatched"] is True
    assert data["miss"]["ok"] is True
    assert data["miss"]["selectedModel"] == "Qwen3.7-Plus"
    assert data["miss"]["modelMatched"] is False
    assert "Qwen4-Max" in data["miss"]["availableModels"]


def test_qwen_poll_detects_stalled_unclosed_fence_stream(monkeypatch):
    import json
    from agent_mesh.qwen_desktop_cdp_adapter import _poll_qwen_ws_reply
    from agent_mesh.gemini_desktop_ui_adapter import UITimeoutError

    stalled_state = {
        "assistantCount": 2,
        "reply": "```python\ndef broken():\n    pass",
        "hasPhaseAnswer": True,
        "hasFooterCopy": False,
        "hasStopBtn": False,
        "thinking": False,
        "hasStreamingCodeBody": False,
        "streamingIncomplete": True,
        "generating": False,
    }

    class _StallWS:
        def __init__(self):
            self.sent = []

        def send(self, raw):
            self.sent.append(json.loads(raw))

        def recv(self, timeout=None):
            return json.dumps(
                {"id": self.sent[-1]["id"], "result": {"result": {"type": "object", "value": stalled_state}}}
            )

    try:
        _poll_qwen_ws_reply(
            _StallWS(),
            call_id=1,
            prev_count=1,
            prev_reply="",
            url="https://chat.qwen.ai/c/stalled",
            title="Qwen",
            used_model="Qwen4-Max",
            reply_timeout_s=5.0,
            stable_ms=50,
            stream_stall_s=0.15,
        )
        raise AssertionError("Expected UITimeoutError(UI_STREAM_STALLED)")
    except UITimeoutError as exc:
        msg = str(exc)
        assert "UI_STREAM_STALLED" in msg
        assert "hasFooterCopy=False" in msg
        assert "hasStopBtn=False" in msg
        assert "unclosed_fence=True" in msg


def test_qwen_poll_does_not_stall_while_stop_btn_active_or_growing():
    import json
    from agent_mesh.qwen_desktop_cdp_adapter import _poll_qwen_ws_reply

    states = [
        {
            "assistantCount": 2,
            "reply": "```python\ndef ok():",
            "hasPhaseAnswer": True,
            "hasFooterCopy": False,
            "hasStopBtn": True,
            "thinking": False,
            "hasStreamingCodeBody": True,
            "streamingIncomplete": True,
            "generating": True,
        },
        {
            "assistantCount": 2,
            "reply": "```python\ndef ok():\n    return 42",
            "hasPhaseAnswer": True,
            "hasFooterCopy": False,
            "hasStopBtn": True,
            "thinking": False,
            "hasStreamingCodeBody": True,
            "streamingIncomplete": True,
            "generating": True,
        },
        {
            "assistantCount": 2,
            "reply": "```python\ndef ok():\n    return 42\n```",
            "hasPhaseAnswer": True,
            "hasFooterCopy": True,
            "hasStopBtn": False,
            "thinking": False,
            "hasStreamingCodeBody": False,
            "streamingIncomplete": False,
            "generating": False,
        },
    ]

    class _GrowWS:
        def __init__(self):
            self.sent = []
            self.idx = 0

        def send(self, raw):
            self.sent.append(json.loads(raw))

        def recv(self, timeout=None):
            val = states[min(self.idx, len(states) - 1)]
            self.idx += 1
            return json.dumps(
                {"id": self.sent[-1]["id"], "result": {"result": {"type": "object", "value": val}}}
            )

    res = _poll_qwen_ws_reply(
        _GrowWS(),
        call_id=1,
        prev_count=1,
        prev_reply="",
        url="https://chat.qwen.ai/c/growing",
        title="Qwen",
        used_model="Qwen4-Max",
        reply_timeout_s=2.0,
        stable_ms=50,
        stream_stall_s=0.1,
    )
    assert res["ok"] is True
    assert "return 42" in res["reply"]
    assert res["model"] == "Qwen4-Max"


def test_qwen_poll_gives_grace_period_after_active_indicator_clears(monkeypatch):
    import json
    import agent_mesh.qwen_desktop_cdp_adapter as mod
    from agent_mesh.gemini_desktop_ui_adapter import UITimeoutError

    clock = {"t": 0.0}
    monkeypatch.setattr(mod.time, "monotonic", lambda: clock["t"])
    monkeypatch.setattr(mod.time, "sleep", lambda s: clock.__setitem__("t", clock["t"] + s))

    active_state = {
        "assistantCount": 2,
        "reply": "```python\ndef slow():",
        "hasPhaseAnswer": True,
        "hasFooterCopy": False,
        "hasStopBtn": True,
        "thinking": False,
        "hasStreamingCodeBody": True,
        "streamingIncomplete": True,
        "generating": True,
    }
    inactive_state = {
        **active_state,
        "hasStopBtn": False,
        "hasStreamingCodeBody": False,
        "generating": False,
    }
    complete_state = {
        **inactive_state,
        "reply": "```python\ndef slow():\n    return 7\n```",
        "hasFooterCopy": True,
        "streamingIncomplete": False,
    }

    class _TransWS:
        def __init__(self, mode):
            self.sent = []
            self.mode = mode

        def send(self, raw):
            self.sent.append(json.loads(raw))

        def recv(self, timeout=None):
            t = clock["t"]
            if t < 50.0:
                val = active_state
            elif self.mode == "finish" and t >= 52.0:
                val = complete_state
            else:
                val = inactive_state
            return json.dumps(
                {"id": self.sent[-1]["id"], "result": {"result": {"type": "object", "value": val}}}
            )

    # Case 1: finishes 2s after stop button clears (>45s elapsed, must NOT false-stall!)
    res = mod._poll_qwen_ws_reply(
        _TransWS("finish"),
        call_id=1,
        prev_count=1,
        prev_reply="",
        url="https://chat.qwen.ai/c/grace",
        title="Qwen",
        used_model="Qwen4-Max",
        reply_timeout_s=120.0,
        stable_ms=100,
        stream_stall_s=45.0,
    )
    assert res["ok"] is True and "return 7" in res["reply"]

    # Case 2: stays stalled 45s AFTER stop button clears -> raises UI_STREAM_STALLED at ~95s
    clock["t"] = 0.0
    try:
        mod._poll_qwen_ws_reply(
            _TransWS("stall"),
            call_id=1,
            prev_count=1,
            prev_reply="",
            url="https://chat.qwen.ai/c/grace-stall",
            title="Qwen",
            used_model="Qwen4-Max",
            reply_timeout_s=120.0,
            stable_ms=100,
            stream_stall_s=45.0,
        )
        raise AssertionError("Expected UI_STREAM_STALLED after grace period")
    except UITimeoutError as exc:
        assert "UI_STREAM_STALLED" in str(exc)
        assert clock["t"] >= 95.0


def test_qwen_poll_rejects_dropped_or_stale_sample_after_streaming(monkeypatch):
    from types import SimpleNamespace
    import pytest
    import agent_mesh.qwen_desktop_cdp_adapter as mod

    for drop in ({}, {"assistantCount": 1, "reply": "old"}):
        now = [0.0]
        monkeypatch.setattr(
            mod,
            "time",
            SimpleNamespace(
                monotonic=lambda: now[0],
                sleep=lambda delta: now.__setitem__(0, now[0] + delta),
            ),
        )
        first = {
            "assistantCount": 2,
            "reply": "partial",
            "generating": True,
            "streamingIncomplete": True,
        }
        monkeypatch.setattr(
            mod,
            "_cdp_eval_on_ws",
            lambda *a, **k: first if now[0] == 0.0 else drop,
        )
        with pytest.raises(mod.UITimeoutError):
            mod._poll_qwen_ws_reply(
                None,
                call_id=1,
                prev_count=1,
                prev_reply="old",
                url="",
                title="",
                used_model="",
                reply_timeout_s=2.0,
                stable_ms=300,
            )


def test_qwen_poll_recovers_complete_reply_after_empty_sample(monkeypatch):
    from types import SimpleNamespace
    import agent_mesh.qwen_desktop_cdp_adapter as mod

    now = [0.0]
    monkeypatch.setattr(
        mod,
        "time",
        SimpleNamespace(
            monotonic=lambda: now[0],
            sleep=lambda delta: now.__setitem__(0, now[0] + delta),
        ),
    )

    def read(*args, **kwargs):
        if now[0] == 0.0:
            return {
                "assistantCount": 2,
                "reply": "partial",
                "generating": True,
                "streamingIncomplete": True,
            }
        if now[0] < 0.6:
            return {}
        return {
            "assistantCount": 2,
            "reply": "complete",
            "hasFooterCopy": True,
            "hasPhaseAnswer": True,
        }

    monkeypatch.setattr(mod, "_cdp_eval_on_ws", read)
    result = mod._poll_qwen_ws_reply(
        None,
        call_id=1,
        prev_count=1,
        prev_reply="old",
        url="",
        title="",
        used_model="",
        reply_timeout_s=2.0,
        stable_ms=300,
    )
    assert result["reply"] == "complete"


def test_qwen_poll_detects_stall_when_phase_think_persists_in_dom(monkeypatch):
    from types import SimpleNamespace
    import pytest
    import agent_mesh.qwen_desktop_cdp_adapter as mod

    now = [0.0]
    monkeypatch.setattr(
        mod,
        "time",
        SimpleNamespace(
            monotonic=lambda: now[0],
            sleep=lambda delta: now.__setitem__(0, now[0] + delta),
        ),
    )
    stalled = {
        "assistantCount": 2,
        "reply": "```python\ndef broken():\n    pass",
        "thinking": True,
        "hasPhaseAnswer": True,
        "hasStopBtn": False,
        "hasFooterCopy": False,
        "generating": True,
        "streamingIncomplete": True,
    }
    monkeypatch.setattr(mod, "_cdp_eval_on_ws", lambda *a, **k: stalled)
    with pytest.raises(mod.UIStreamStalledError) as exc_info:
        mod._poll_qwen_ws_reply(
            None,
            call_id=1,
            prev_count=1,
            prev_reply="",
            url="https://chat.qwen.ai/c/think",
            title="Qwen",
            used_model="Qwen4-Max",
            reply_timeout_s=10.0,
            stable_ms=100,
            stream_stall_s=1.0,
        )
    exc = exc_info.value
    assert isinstance(exc, mod.UITimeoutError)
    assert exc.code == "UI_STREAM_STALLED"
    assert "UI_STREAM_STALLED" in str(exc)


def test_qwen_poll_deadline_does_not_recover_while_stop_btn_active(monkeypatch):
    from types import SimpleNamespace
    import pytest
    import agent_mesh.qwen_desktop_cdp_adapter as mod

    now = [0.0]
    monkeypatch.setattr(
        mod,
        "time",
        SimpleNamespace(
            monotonic=lambda: now[0],
            sleep=lambda delta: now.__setitem__(0, now[0] + delta),
        ),
    )
    final_state = {
        "assistantCount": 2,
        "reply": "almost done",
        "hasStopBtn": True,
        "generating": False,
        "streamingIncomplete": False,
        "hasFooterCopy": False,
        "hasPhaseAnswer": True,
    }
    monkeypatch.setattr(mod, "_cdp_eval_on_ws", lambda *a, **k: final_state)
    with pytest.raises(mod.UITimeoutError):
        mod._poll_qwen_ws_reply(
            None,
            call_id=1,
            prev_count=1,
            prev_reply="",
            url="https://chat.qwen.ai/c/stop",
            title="Qwen",
            used_model="Qwen4-Max",
            reply_timeout_s=0.0,
            stable_ms=100,
        )


def test_qwen_poll_missing_samples_do_not_count_as_confirmed_stall(monkeypatch):
    from types import SimpleNamespace
    import agent_mesh.qwen_desktop_cdp_adapter as mod

    now = [0.0]
    monkeypatch.setattr(
        mod,
        "time",
        SimpleNamespace(
            monotonic=lambda: now[0],
            sleep=lambda delta: now.__setitem__(0, now[0] + delta),
        ),
    )

    partial = {
        "assistantCount": 2,
        "reply": "```python\ndef x():",
        "hasPhaseAnswer": True,
        "hasFooterCopy": False,
        "hasStopBtn": False,
        "thinking": False,
        "generating": True,
        "streamingIncomplete": True,
    }
    complete = {
        "assistantCount": 2,
        "reply": "```python\ndef x():\n    return 1\n```",
        "hasPhaseAnswer": True,
        "hasFooterCopy": True,
        "hasStopBtn": False,
        "thinking": False,
        "generating": False,
        "streamingIncomplete": False,
    }

    def read(*args, **kwargs):
        t = now[0]
        if t < 0.2:
            return partial
        if t < 2.0:
            return {}
        if t < 2.3:
            return partial
        return complete

    monkeypatch.setattr(mod, "_cdp_eval_on_ws", read)
    result = mod._poll_qwen_ws_reply(
        None,
        call_id=1,
        prev_count=1,
        prev_reply="",
        url="https://chat.qwen.ai/c/gap",
        title="Qwen",
        used_model="Qwen4-Max",
        reply_timeout_s=5.0,
        stable_ms=100,
        stream_stall_s=1.0,
    )
    assert result["ok"] is True
    assert "return 1" in result["reply"]


def test_qwen_poll_deadline_recovers_fallback_markdown_with_persistent_thinking(monkeypatch):
    from types import SimpleNamespace
    import agent_mesh.qwen_desktop_cdp_adapter as mod

    now = [0.0]
    monkeypatch.setattr(
        mod,
        "time",
        SimpleNamespace(
            monotonic=lambda: now[0],
            sleep=lambda delta: now.__setitem__(0, now[0] + delta),
        ),
    )
    final_state = {
        "assistantCount": 2,
        "reply": "fallback markdown answer",
        "thinking": True,
        "hasPhaseAnswer": False,
        "hasFooterCopy": True,
        "hasStopBtn": False,
        "generating": False,
        "streamingIncomplete": False,
    }
    monkeypatch.setattr(mod, "_cdp_eval_on_ws", lambda *a, **k: final_state)
    res = mod._poll_qwen_ws_reply(
        None,
        call_id=1,
        prev_count=1,
        prev_reply="",
        url="https://chat.qwen.ai/c/fallback",
        title="Qwen",
        used_model="Qwen4-Max",
        reply_timeout_s=0.0,
        stable_ms=100,
    )
    assert res["ok"] is True
    assert res["reply"] == "fallback markdown answer"
    assert res["recovered_on_deadline"] is True


def test_qwen_wait_input_ready_hydration_and_timeout(monkeypatch):
    from types import SimpleNamespace
    import pytest
    import agent_mesh.qwen_desktop_cdp_adapter as mod

    now = [0.0]
    monkeypatch.setattr(
        mod,
        "time",
        SimpleNamespace(
            monotonic=lambda: now[0],
            sleep=lambda delta: now.__setitem__(0, now[0] + delta),
        ),
    )
    seq = iter([
        {"hasInput": False},
        {"hasInput": False},
        {"hasInput": True},
    ])
    monkeypatch.setattr(mod, "_cdp_eval_on_ws", lambda *a, **k: next(seq))
    next_id, ready_state = mod._wait_qwen_input_ready(None, 1, timeout_s=5.0, poll_s=0.25)
    assert next_id == 4 and ready_state["hasInput"] is True

    monkeypatch.setattr(mod, "_cdp_eval_on_ws", lambda *a, **k: {"hasInput": False})
    with pytest.raises(mod.CdpProtocolError, match="QWEN_INPUT_NOT_FOUND"):
        mod._wait_qwen_input_ready(None, 1, timeout_s=0.5, poll_s=0.25)


def test_async_desktop_default_timeout_and_cap(tmp_path):
    seen: list[dict] = []

    class _RecordingIngress(GeminiMcpIngress):
        def _spawn_desktop_job(self, **kwargs):
            seen.append(kwargs)
            return {"mode": "async", "job_id": "j1", "app": kwargs["app"]}

    reg = ScopedTokenRegistry({"operator": "op-tok"})
    adapter = _FakeHandoffAdapter(tmp_path, tmp_path / "state")
    ingress = _RecordingIngress(
        adapter,
        token_registry=reg,
        desktop_ui_adapter=_FakeGeminiAdapter("ok"),
        qwen_cdp_adapter=_FakeQwenAdapter("ok"),
    )
    _rpc(ingress, "ask_desktop_gemini_ui", {"workspace_id": "ws1", "prompt": "hi", "wait": False})
    _rpc(ingress, "ask_desktop_qwen_ui", {"workspace_id": "ws1", "prompt": "hi", "wait": False, "reply_timeout_s": 350})
    assert seen[0]["reply_timeout_s"] == 240.0
    assert seen[1]["reply_timeout_s"] == 350.0
    over = _rpc(ingress, "ask_desktop_qwen_ui", {"workspace_id": "ws1", "prompt": "hi", "wait": False, "reply_timeout_s": 400})
    assert over["error"]["code"] == -32602
    sync_over = _rpc(ingress, "ask_desktop_qwen_ui", {"workspace_id": "ws1", "prompt": "hi", "wait": True, "reply_timeout_s": 350})
    assert sync_over["error"]["code"] == -32602
