"""Offline discovery isolation and current-turn UI regression tests."""

from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import threading
from types import SimpleNamespace
import urllib.error
from unittest.mock import Mock

import pytest

from agent_mesh import chatgpt_desktop_ui_adapter as ui
from agent_mesh import router_bus_mcp_bridge as mcp


def online(name="sample_a_only", request_id=1):
    frame = {"jsonrpc": "2.0", "id": request_id, "result": {"tools": [{"name": name}]}}
    return 200, json.dumps(frame).encode()


def bridge(*responses, role="operator", **options):
    cfg = SimpleNamespace(gateway_url="http://localhost", read_token=Mock(return_value="local"),
                          hop_token=None, role=role)
    return mcp.RouterBusMcpStdioBridge(runtime_config=cfg, http_post=Mock(side_effect=responses), **options)


def listing(bus, i, params=None):
    res = bus.handle_frame({"method": "tools/list", "id": i, "params": params or {}})
    assert res["id"] == i
    return {t["name"] for t in res["result"]["tools"]}


@pytest.mark.parametrize("a,b", [
    ({"allowed_modules": ["A"]}, {"allowed_modules": ["B"]}),
    ({"_meta": {"allowed_modules": []}}, {}),
    ({"cursor": "page1"}, {"cursor": "page2"}),
    *[({"_meta": {k: "a"}}, {"_meta": {k: "b"}})
      for k in ("session_id", "stage_task_id", "board_task_id", "root_conversation_id",
                "rootConversationId", "antigravity.google/root_conversation_id")],
])
def test_offline_context(a, b):
    bus = bridge(online(), OSError())
    assert listing(bus, 1, a) == {"sample_a_only"}
    assert "sample_a_only" not in listing(bus, 2, b)


@pytest.mark.parametrize("change", ["token", "hop", "role", "stage_env"])
def test_identity_and_injected_context(monkeypatch, change):
    bus = bridge(online(), OSError())
    monkeypatch.setenv("MESH_STAGE_TASK_ID", "first")
    listing(bus, 1)
    cfg = bus.runtime_config
    if change == "token":
        cfg.read_token.return_value = "other"
    elif change == "hop":
        cfg.hop_token = "other"
    elif change == "role":
        cfg.role = "observer"
    else:
        monkeypatch.setenv("MESH_STAGE_TASK_ID", "second")
    assert "sample_a_only" not in listing(bus, 2)
    assert cfg.read_token.call_count == 2


def test_snapshot_expiry_does_not_slide(monkeypatch):
    clock = Mock(return_value=100.0)
    monkeypatch.setattr(mcp, "time", SimpleNamespace(monotonic=clock), raising=False)
    bus = bridge(online(), OSError(), OSError(), online("live", 4))
    listing(bus, 1)
    clock.return_value = 159.0
    assert listing(bus, 2) == {"sample_a_only"}
    clock.return_value = 160.0
    assert "sample_a_only" not in listing(bus, 3)
    assert listing(bus, 4) == {"live"}


@pytest.mark.parametrize("error", [
    (403, b"denied"), (401, b"unauthorized"), (200, b'{"id":2,"error":{"code":-32001}}'),
    (200, b"not-json"),
])
def test_failure_invalidates_earlier_list(error):
    bus = bridge(online(), error, OSError())
    listing(bus, 1)
    assert "error" in bus.handle_frame({"method": "tools/list", "id": 2})
    assert "sample_a_only" not in listing(bus, 3)


def test_failed_error_body_is_still_http_error():
    err = urllib.error.HTTPError("http://localhost", 403, "denied", {}, None)
    err.read = Mock(side_effect=http.client.IncompleteRead(b""))
    bus = bridge(online(), err, OSError())
    listing(bus, 1)
    assert "HTTP 403" in bus.handle_frame({"method": "tools/list", "id": 2})["error"]["message"]
    assert "sample_a_only" not in listing(bus, 3)


def test_truncated_response_cannot_replay_list():
    bus = bridge(online(), http.client.IncompleteRead(b""), OSError())
    listing(bus, 1)
    assert "error" in bus.handle_frame({"method": "tools/list", "id": 2})
    assert "sample_a_only" not in listing(bus, 3)


def test_only_last_snapshot_survives():
    bus = bridge(online(), online("sample_b_only", 2), OSError())
    listing(bus, 1, {"_meta": {"allowed_modules": ["A"]}})
    listing(bus, 2, {"_meta": {"allowed_modules": ["B"]}})
    assert "sample_a_only" not in listing(bus, 3, {"_meta": {"allowed_modules": ["A"]}})


def test_initialize_resets_cache():
    bus = bridge(online(), OSError(), OSError())
    listing(bus, 1)
    bus.handle_frame({"method": "initialize", "id": 2})
    assert "sample_a_only" not in listing(bus, 3)


def test_delayed_response_cannot_overwrite_newer_snapshot():
    started, release = threading.Event(), threading.Event()

    def post(url, headers, payload, timeout):
        i = json.loads(payload)["id"]
        if i == 1:
            started.set()
            assert release.wait(5)
            return online("first")
        if i == 2:
            return online("second", 2)
        raise OSError()

    bus = bridge()
    bus.http_post = post
    with ThreadPoolExecutor(max_workers=1) as pool:
        first = pool.submit(listing, bus, 1)
        try:
            assert started.wait(5)
            assert listing(bus, 2) == {"second"}
        finally:
            release.set()
        assert first.result() == {"first"}
    assert listing(bus, 3) == {"second"}


@pytest.mark.parametrize("options,params,expected", [
    ({}, {}, {"board_summary", "tasks_wait_any"}),
    ({"board_only": True}, {}, {"board_summary"}),
    ({"role": "observer", "pins": ("cancel_task",)}, {}, {"board_summary", "tasks_wait_any"}),
    ({"role": "chatgpt_web"}, {}, set()),
    ({"allowed_modules": ("tasks",)}, {}, {"tasks_wait_any"}),
    ({}, {"allowed_modules": ["board"], "_meta": {"allowed_modules": ["tasks"]}}, {"board_summary"}),
    ({}, {"allowed_modules": []}, set()),
])
def test_minimal_cold_start(options, params, expected):
    bus = bridge(OSError(), OSError(), mcp_view="minimal", **options)
    assert listing(bus, 1, params) == expected
    call = bus.handle_frame({"id": 2, "method": "tools/call", "params": {"name": "board_summary"}})
    assert call["result"]["isError"]
    assert bus.http_post.call_count == 2


def wait_for_ui(monkeypatch, frames, old="Думаю, нужно проверить отчёт."):
    adapter = ui.ChatGptDesktopUIAdapter(driver=Mock())
    states = []
    for texts, buttons in frames:
        page = ["Вы сказали:", "old", "ChatGPT сказал:", old, "Вы сказали:", "new", "ChatGPT сказал:", *texts]
        states.append({"texts": page, "buttons": buttons})
    clock = [0]
    monkeypatch.setattr(ui, "time", SimpleNamespace(
        monotonic=lambda: clock[0] / 10,
        sleep=lambda _: clock.__setitem__(0, clock[0] + 1)))
    monkeypatch.setattr(adapter, "_state", lambda _: states[min(clock[0] - 1, len(states) - 1)])
    return adapter._await_reply(1, "new", "", timeout_s=2, stable_ms=50)


@pytest.mark.parametrize("old,answer", [
    ("Думаю, что да.", "OK_FINAL"), ("Stop generating", "OK_FINAL"), ("Thinking...", "OK_FINAL"),
    ("История", "Думаю, это верно."), ("История", "Думает ли агент о сроках?"),
    ("History", "Thinking about the problem helped."), ("History", "Searching is expensive."),
])
def test_history_and_prose(monkeypatch, old, answer):
    assert wait_for_ui(monkeypatch, [([answer, "Ответ готов"], [])], old) == answer
    assert ui.extract_reply_texts([answer], "") == answer


@pytest.mark.parametrize("pending,buttons", [
    (["Thinking for 3 seconds"], []), (["Ищу в интернете…"], []), (["Генерируется ответ..."], []),
    (["partial", "Думает…"], []), (["partial", "Выполняется..."], []),
    (["partial", "Stop generating"], []), (["partial", "Answer ready"], [{"n": "Stop generating"}]),
])
def test_live_generation_still_blocks(monkeypatch, pending, buttons):
    frames = [(pending, buttons)] * 4 + [(["final", "Answer ready"], [])]
    assert wait_for_ui(monkeypatch, frames, "history") == "final"


def test_no_final_reply_raises(monkeypatch):
    with pytest.raises(ui.UITimeoutError):
        wait_for_ui(monkeypatch, [(["Thinking..."], [])], "history")


def test_mixed_ui_nodes():
    button = {"n": "Attach"}
    page = {"buttons": [None, "placeholder", button], "texts": [None, {"t": "example.txt"}]}
    driver = Mock(probe_page=Mock(return_value=page))
    assert ui.Win32ChatGptDriver._find_button(page, ("attach",)) == button
    assert ui.Win32ChatGptDriver._attachment_visible(driver, 1, "example.txt")
    assert not ui.Win32ChatGptDriver._attachment_visible(driver, 1, "missing.txt")


def test_read_preserves_sentence_and_redacts():
    page = {"accessible": True, "texts": ["ChatGPT said:", "Thinking about it helped."],
            "composer": {"value": "Bearer synthetic-example-01234"}}
    driver = Mock(find_window=Mock(return_value=1), probe_page=Mock(return_value=page))
    result = ui.ChatGptDesktopUIAdapter(driver=driver).read_desktop_chat(workspace_id="test")
    assert result["reply"] == "Thinking about it helped."
    assert "synthetic-example" not in json.dumps(result)
