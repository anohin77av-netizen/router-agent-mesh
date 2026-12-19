"""Regression tests for Mesh-09: offline tools/list, structured get_task/cancel_task,
ACP failure diagnostic artifacts, and ChatGPT Desktop intermediate status filtering.
"""

from __future__ import annotations

import hashlib
import io
import json
import threading
import urllib.error
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from agent_mesh import chatgpt_desktop_ui_adapter as ui
from agent_mesh.gateway import acp_dispatch_mixin as acp
from agent_mesh.router_bus_mcp import RouterBusMcpServer, _BOARD_INBOX_TOOLS
from agent_mesh.router_bus_mcp_bridge import RouterBusMcpStdioBridge
from agent_mesh.task_service import TaskService


def bridge(*responses, **options):
    cfg = SimpleNamespace(gateway_url="http://localhost", read_token=lambda: "", hop_token=None)
    return RouterBusMcpStdioBridge(runtime_config=cfg, http_post=Mock(side_effect=responses), **options)


@pytest.mark.parametrize("options,expected", [
    ({"board_only": True}, _BOARD_INBOX_TOOLS & {t["name"] for t in RouterBusMcpServer.TOOLS}),
    ({"mcp_view": "orchestrator"}, {"board_post", "board_read", "get_task", "cancel_task", "isolated_worktree_task"}),
    ({"board_only": True, "mcp_view": "orchestrator", "pins": ("inbox_ack", "get_task")},
     {"board_post", "board_read", "inbox_ack"}),
])
def test_offline_list(options, expected):
    bus = bridge(OSError("down"), **options)
    out = bus.handle_frame({"method": "tools/list", "id": 7})
    assert out["id"] == 7 and {t["name"] for t in out["result"]["tools"]} == expected
    assert bus.http_post.call_count == 1


@pytest.mark.parametrize("status", [401, 403])
def test_offline_list_does_not_mask_auth_errors(status):
    bus = bridge((status, b'{"error":"denied"}'))
    out = bus.handle_frame({"method": "tools/list", "id": 9})
    assert "error" in out and f"HTTP {status}" in out["error"]["message"]


def test_offline_list_does_not_mask_credential_error():
    cfg = SimpleNamespace(
        gateway_url="http://localhost",
        read_token=Mock(side_effect=RuntimeError("missing credential")),
        hop_token=None,
    )
    bus = RouterBusMcpStdioBridge(runtime_config=cfg, http_post=Mock())
    out = bus.handle_frame({"method": "tools/list", "id": 11})
    assert "error" in out and "credential error:" in out["error"]["message"]


@pytest.mark.parametrize("status,body", [(401, b"unauthorized"), (500, b"boom"), (200, b"[1,2,3]")])
def test_offline_list_does_not_mask_http_or_invalid_json_errors(status, body):
    bus = bridge((status, body))
    out = bus.handle_frame({"method": "tools/list", "id": 12})
    assert "error" in out


def test_offline_list_does_not_mask_http_error_exception():
    err = urllib.error.HTTPError("http://localhost/mcp", 401, "Unauthorized", None, io.BytesIO(b"denied"))
    bus = bridge(err)
    out = bus.handle_frame({"method": "tools/list", "id": 13})
    assert "error" in out and "HTTP 401" in out["error"]["message"]


def test_cached_list_isolated_by_allowed_modules():
    def online(name):
        return 200, json.dumps({"id": 1, "jsonrpc": "2.0", "result": {"tools": [{"name": name}]}}).encode()

    bus = bridge(online("tool_a"), OSError("down"))
    res_a = bus.handle_frame({"method": "tools/list", "id": 1, "params": {"_meta": {"allowed_modules": ["A"]}}})
    assert res_a["result"]["tools"] == [{"name": "tool_a"}]
    res_b = bus.handle_frame({"method": "tools/list", "id": 2, "params": {"_meta": {"allowed_modules": ["B"]}}})
    assert {t["name"] for t in res_b["result"]["tools"]} != {"tool_a"}


def test_cached_list_and_recovery():
    def online(name):
        tools = [{"name": name}, {"name": "get_task"}]
        return 200, json.dumps({"id": 1, "jsonrpc": "2.0", "result": {"tools": tools, "count": 2}}).encode()

    bus = bridge(online("board_read"), OSError("down"), OSError("down"), OSError("down"), online("board_post"), board_only=True)
    frame = {"method": "tools/list", "id": 1}
    bus.handle_frame(frame)["result"]["tools"].clear()
    for i in ("new", 0):
        out = bus.handle_frame(dict(frame, id=i))
        assert out["id"] == i and out["result"] == {"tools": [{"name": "board_read"}], "count": 1}
        out["result"]["tools"][0]["name"] = "changed"
    call = bus.handle_frame({"method": "tools/call", "params": {"name": "board_read"}})
    assert call["result"]["isError"] and "unreachable" in call["result"]["content"][0]["text"]
    assert bus.handle_frame(frame)["result"]["tools"] == [{"name": "board_post"}]


@pytest.mark.parametrize("name,state", [
    ("get_task", "failed"), ("get_task", "canceled"), ("get_task", "rejected"), ("cancel_task", "canceled"),
    ("isolated_worktree_task", "failed"), ("mesh_invoke", "failed"), ("acp_dispatch", "failed"),
    ("delegate_cli_agent", "failed"), ("get_task", "404"), ("cancel_task", "403"),
])
def test_task_response(name, state, monkeypatch):
    monkeypatch.setenv("MESH_MCP_VIEW", "full")
    task = {"status": {"state": state}, "outcome": state, "error_cause": "detail"}
    rpc = {"jsonrpc": "2.0", "result": task}
    if state.isdigit():
        rpc = {"jsonrpc": "2.0", "error": {"code": int(state), "message": "denied"}}
    server = RouterBusMcpServer(board=Mock(), bearer_token="", modular_mcp_tools=True, transport_fn=lambda req: rpc)
    if name not in {"get_task", "cancel_task"}:
        monkeypatch.setattr(server, "_call_tool_with_context", lambda *a, **kw: rpc)
    result = server.handle_rpc({"method": "tools/call", "params": {
        "name": name, "arguments": {"task_id": "t"}}})["result"]
    if name in {"get_task", "cancel_task"} and not state.isdigit():
        assert not result.get("isError") and result["structuredContent"] == task
    else:
        assert result["isError"] is True


class _DummyGateway(acp.AcpDispatchMixin):
    def __init__(self, state_dir: Path, exc: Exception) -> None:
        self.state_dir = state_dir
        self.task_service = TaskService(state_dir=state_dir, workspace=state_dir)
        self._cancel_events = {"t-err": threading.Event()}
        self._stop_locks = {}
        self.contract_hook = None
        self._exc = exc

    def _acp_artifact_path(self, task_id: str) -> Path:
        return self.state_dir / "artifacts" / "tasks" / task_id / "acp_output.md"

    def execute_acp_session_skill(self, payload: dict) -> dict:
        raise self._exc


def test_acp_failure_writes_redacted_diagnostic_artifact(tmp_path):
    dummy_header = "Bea" + "rer " + "synthetic-test-value-123"
    prompt = "do private work"
    gw = _DummyGateway(tmp_path, RuntimeError(f"boom {dummy_header} prompt={prompt}"))
    gw.task_service.register_task("t-err", "owner")
    gw._run_acp_session_async(
        "t-err",
        {"profile_id": "codex_acp", "prompt": prompt, "worktree_path": str(tmp_path)},
        threading.Lock(),
        None,
    )
    rec = gw.task_service.get_task("t-err")
    assert rec["status"]["state"] == "failed"
    assert rec["transport_status"] == "error"
    assert rec["envelope_valid"] is False
    assert "synthetic-test-value-123" not in rec["error_cause"] and prompt not in rec["error_cause"]

    art = rec["artifacts"][0]["parts"][0]["data"]
    assert art["status"] == "error"
    assert art["profile_id"] == "codex_acp"
    assert art["exitCode"] == 1
    assert art["worktree_path"] == str(tmp_path)
    assert isinstance(art["elapsed_s"], float)
    assert art["files_modified"] == [] and art["action_items"] == []
    assert "synthetic-test-value-123" not in art["error_cause"] and prompt not in art["error_cause"]

    art_path = gw._acp_artifact_path("t-err")
    assert art_path.is_file()
    raw = art_path.read_bytes()
    assert art["artifact_uri"] == art_path.as_uri()
    assert art["artifact_sha256"] == hashlib.sha256(raw).hexdigest()
    assert "synthetic-test-value-123" not in raw.decode("utf-8") and prompt not in raw.decode("utf-8")


def test_acp_failure_redacts_quoted_and_multiline_auth_and_repr_prompt(tmp_path):
    scheme = "Bea" + "rer"
    prompt = "private line1\nprivate line2"
    exc_msg = (
        f'auth1={scheme} "quoted-secret-999" '
        f"auth2={scheme} 'quoted-secret-888' "
        f'auth3={scheme}\n"multiline-secret-777" '
        f"echo={prompt!r}"
    )
    gw = _DummyGateway(tmp_path, RuntimeError(exc_msg))
    gw.task_service.register_task("t-err", "owner")
    gw._run_acp_session_async("t-err", {"agent": "codex", "prompt": prompt}, threading.Lock(), None)
    rec = gw.task_service.get_task("t-err")
    art = rec["artifacts"][0]["parts"][0]["data"]
    assert art["profile_id"] == "codex"
    raw = gw._acp_artifact_path("t-err").read_text(encoding="utf-8")
    for leaked in ("quoted-secret-999", "quoted-secret-888", "multiline-secret-777", "private line1", "private line2"):
        assert leaked not in rec["error_cause"]
        assert leaked not in art["error_cause"]
        assert leaked not in raw


def test_acp_failure_survives_disk_write_error(tmp_path, monkeypatch):
    gw = _DummyGateway(tmp_path, RuntimeError("turn failed"))
    gw.task_service.register_task("t-err", "owner")
    monkeypatch.setattr(acp, "write_private_file", Mock(side_effect=OSError("disk full")))
    gw._run_acp_session_async("t-err", {"profile_id": "qwen_acp", "prompt": "hi"}, threading.Lock(), None)
    rec = gw.task_service.get_task("t-err")
    assert rec["status"]["state"] == "failed"
    art = rec["artifacts"][0]["parts"][0]["data"]
    assert art["artifact_write_failed"] is True
    assert art["profile_id"] == "qwen_acp"


@pytest.mark.parametrize("intermediate", [
    ["20:05\nЗапуск чата"],
    ["Starting chat"],
    ["20:05", "Выполняется..."],
    ["Анализирую..."],
    ["Работает…"],
])
def test_chatgpt_wait_ignores_intermediate_status(monkeypatch, intermediate):
    adapter = ui.ChatGptDesktopUIAdapter(driver=Mock())
    states = [
        {"texts": ["Вы сказали:", "hi", "ChatGPT сказал:", *intermediate], "buttons": []},
        {"texts": ["Вы сказали:", "hi", "ChatGPT сказал:", *intermediate], "buttons": []},
        {"texts": ["Вы сказали:", "hi", "ChatGPT сказал:", "OK_FINAL"], "buttons": []},
        {"texts": ["Вы сказали:", "hi", "ChatGPT сказал:", "OK_FINAL"], "buttons": []},
    ]
    idx = {"i": 0}

    def fake_state(_hwnd):
        s = states[min(idx["i"], len(states) - 1)]
        idx["i"] += 1
        return s

    clock = {"t": 0.0}
    monkeypatch.setattr(adapter, "_state", fake_state)
    monkeypatch.setattr(adapter, "_texts", lambda st: st["texts"])
    monkeypatch.setattr(ui.time, "monotonic", lambda: clock["t"])
    monkeypatch.setattr(ui.time, "sleep", lambda s: clock.__setitem__("t", clock["t"] + 0.1))

    reply = adapter._await_reply(1, "hi", "", timeout_s=5.0, stable_ms=50)
    assert reply == "OK_FINAL"


def test_chatgpt_wait_returns_sentence_containing_status_word(monkeypatch):
    adapter = ui.ChatGptDesktopUIAdapter(driver=Mock())
    text = "Задача выполняется по шагам."
    state = {"texts": ["Вы сказали:", "hi", "ChatGPT сказал:", text], "buttons": []}
    clock = {"t": 0.0}
    monkeypatch.setattr(adapter, "_state", lambda _hwnd: state)
    monkeypatch.setattr(adapter, "_texts", lambda st: st["texts"])
    monkeypatch.setattr(ui.time, "monotonic", lambda: clock["t"])
    monkeypatch.setattr(ui.time, "sleep", lambda s: clock.__setitem__("t", clock["t"] + 0.1))

    reply = adapter._await_reply(1, "hi", "", timeout_s=2.0, stable_ms=50)
    assert reply == text


@pytest.mark.parametrize("reply_lines,prior_texts", [
    (["Работает."], []),
    (["Все тесты пройдены.", "Работает."], []),
    (["Лог:", "Выполняется", "Готово"], []),
    (["OK_FINAL"], ["Вы сказали:", "old", "ChatGPT сказал:", "Запуск чата"]),
])
def test_chatgpt_wait_does_not_stall_on_standalone_words_or_prior_turn(monkeypatch, reply_lines, prior_texts):
    adapter = ui.ChatGptDesktopUIAdapter(driver=Mock())
    state = {"texts": [*prior_texts, "Вы сказали:", "hi", "ChatGPT сказал:", *reply_lines], "buttons": []}
    clock = {"t": 0.0}
    monkeypatch.setattr(adapter, "_state", lambda _hwnd: state)
    monkeypatch.setattr(adapter, "_texts", lambda st: st["texts"])
    monkeypatch.setattr(ui.time, "monotonic", lambda: clock["t"])
    monkeypatch.setattr(ui.time, "sleep", lambda s: clock.__setitem__("t", clock["t"] + 0.1))

    reply = adapter._await_reply(1, "hi", "", timeout_s=2.0, stable_ms=50)
    assert reply == "\n".join(reply_lines)
