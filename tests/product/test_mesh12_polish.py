import hashlib
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from agent_mesh import allowed_roots, gemini_mcp_bridge as bridge, launch_policy as policy
from agent_mesh.acp.update_parser import _extract_update_metadata, _extract_update_texts
from agent_mesh.chatgpt_desktop_ui_adapter import _GENERATING_RE, _reply_fragments
from agent_mesh.redaction import redact_text


@pytest.mark.parametrize("error", ["Agent Mesh Gateway is unreachable", "Gateway HTTP 502:",
                                   "Gateway HTTP 503:", "Gateway HTTP 504:"])
def test_tools_cache(monkeypatch, error):
    client = bridge.GeminiMcpStdioBridge(runtime_config=Mock())
    clock = Mock()
    clock.monotonic.return_value = 10.0
    monkeypatch.setattr(bridge, "time", clock)
    monkeypatch.setenv("GEMINI_MESH_INCLUDE_CHATGPT", "0")

    def request(i):
        return client.handle_frame({"jsonrpc": "2.0", "id": i, "method": "tools/list"})

    def forward(frame, **kwargs):
        i = frame["id"]
        if i == 1:
            request(2)["result"]["tools"].clear()
        if i > 2:
            return False, None, error
        return True, {"id": i, "result": {"tools": [{"name": f"dynamic_{i}"}]}}, None

    monkeypatch.setattr(client, "_forward_rpc", forward)
    request(1)
    clock.monotonic.return_value = 70.0
    hit = request(3)
    assert hit == {"id": 3, "result": {"tools": [{"name": "dynamic_2"}]}}
    hit["result"]["tools"].clear()
    assert request(4)["result"]["tools"][0]["name"] == "dynamic_2"
    monkeypatch.setenv("GEMINI_MESH_INCLUDE_CHATGPT", "1")
    assert request(5)["result"]["tools"] != [{"name": "dynamic_2"}]
    monkeypatch.setenv("GEMINI_MESH_INCLUDE_CHATGPT", "0")
    clock.monotonic.return_value = 70.01
    assert request(6) == bridge._filter_stdio_tools_list(
        {"jsonrpc": "2.0", "id": 6, "result": {"tools": list(bridge.GeminiMcpIngress.TOOLS)}}
    )


def test_pin_same_read(tmp_path, monkeypatch):
    path = tmp_path / "roots"
    assert policy._read_pinned_target(path) == (path.resolve(), None)
    path.write_bytes(b"roots")
    monkeypatch.setattr(policy, "_pin", None)
    monkeypatch.delenv("MESH_ALLOWED_ROOTS_SHA256", raising=False)
    monkeypatch.setattr(allowed_roots, "get_allowed_roots_file", lambda: path)
    resolved = path.resolve()
    with patch.object(Path, "resolve", side_effect=[resolved, resolved]):
        policy.pin_roots()
    assert policy._pin == (resolved, hashlib.sha256(b"roots").hexdigest())
    with patch.object(Path, "resolve", side_effect=[resolved, tmp_path]):
        with pytest.raises(OSError, match="allowed roots target changed during read"):
            policy._read_pinned_target(path)


def test_split_status():
    fragments = _reply_fragments(["Thinking...", "12s"], "question")
    assert fragments == ["Thinking... 12s"]
    assert _GENERATING_RE.fullmatch(fragments[0])


def test_escaped_auth():
    value = "Bea" + "rer " + r'\"example123\"'
    assert "example123" not in redact_text(value)


@pytest.mark.parametrize("fenced", [False, True])
def test_envelope_and_tool_boundary(fenced):
    answer = '{"status":"ok","summary":"done"}'
    if fenced:
        answer = f"```json\n{answer}\n```"

    def message(text):
        return {"sessionUpdate": "agent_message_chunk", "content": text}

    tool = {"sessionUpdate": "tool_call"}
    updates = [message(answer), tool, message("trailing narration")]
    assert _extract_update_texts(updates) == (answer, "")
    assert not _extract_update_metadata(updates)["ended_on_tool_call"]
    updates.extend([{"sessionUpdate": "tool_call_update"}, message(" ")])
    assert _extract_update_metadata(updates)["ended_on_tool_call"]
    assert _extract_update_texts([message('{"status":"ok"}'), tool, message("last")]) == ("last", "")
