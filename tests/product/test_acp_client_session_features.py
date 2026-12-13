"""Product tests for AcpClient additionalDirectories, session/delete, and session capabilities."""

from __future__ import annotations

from pathlib import Path
import sys

import pytest

from agent_mesh.acp_client import AcpClient, AcpClientError
from agent_mesh.agent_profiles import AgentProfile


def _make_client(tmp_path: Path, session_caps: dict[str, object]) -> AcpClient:
    profile = AgentProfile(
        id="mock_cli",
        transport="acp_stdio",
        executable=sys.executable,
        argv=[sys.executable],
    )
    client = AcpClient(profile=profile, run_dir=tmp_path / "run", workspace=tmp_path)
    client._initialized = True
    client._capabilities_declared = True
    client.server_capabilities = {
        "loadSession": True,
        "sessionCapabilities": session_caps,
    }
    return client


def test_new_session_passes_resolved_additional_directories(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    extra = tmp_path / "extra_dir"
    extra.mkdir()
    client = _make_client(tmp_path, {"additionalDirectories": {}})
    captured: list[tuple[str, dict[str, object]]] = []

    def fake_call(method: str, params: dict[str, object], **_kwargs: object) -> dict[str, object]:
        captured.append((method, params))
        return {"sessionId": "sess_1"}

    monkeypatch.setattr(client, "_call_acp", fake_call)
    sid = client.new_session(additional_directories=[extra])

    assert sid == "sess_1"
    assert len(captured) == 1
    method, params = captured[0]
    assert method == "session/new"
    assert params["additionalDirectories"] == [str(extra.resolve())]


def test_additional_directories_requires_advertised_capability(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    extra = tmp_path / "extra_dir"
    extra.mkdir()
    client = _make_client(tmp_path, {"resume": {}})
    called = False

    def fake_call(*_args: object, **_kwargs: object) -> dict[str, object]:
        nonlocal called
        called = True
        return {"sessionId": "sess_1"}

    monkeypatch.setattr(client, "_call_acp", fake_call)
    with pytest.raises(AcpClientError, match="additionalDirectories"):
        client.new_session(additional_directories=[extra])
    assert not called


def test_additional_directories_rejects_relative_or_missing_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = _make_client(tmp_path, {"additionalDirectories": {}})
    called = False

    def fake_call(*_args: object, **_kwargs: object) -> dict[str, object]:
        nonlocal called
        called = True
        return {"sessionId": "sess_1"}

    monkeypatch.setattr(client, "_call_acp", fake_call)
    with pytest.raises(AcpClientError, match="existing absolute directory"):
        client.new_session(additional_directories=[Path("relative_dir")])
    with pytest.raises(AcpClientError, match="existing absolute directory"):
        client.new_session(additional_directories=[tmp_path / "does_not_exist"])
    assert not called


def test_new_session_without_additional_directories_omits_wire_field(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = _make_client(tmp_path, {"additionalDirectories": {}})
    captured: list[dict[str, object]] = []

    def fake_call(_method: str, params: dict[str, object], **_kwargs: object) -> dict[str, object]:
        captured.append(params)
        return {"sessionId": "sess_1"}

    monkeypatch.setattr(client, "_call_acp", fake_call)
    client.new_session()

    assert len(captured) == 1
    assert "additionalDirectories" not in captured[0]


def test_session_methods_forward_additional_directories(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    extra = tmp_path / "shared"
    extra.mkdir()
    client = _make_client(
        tmp_path,
        {"additionalDirectories": {}, "resume": {}, "fork": {}},
    )
    calls: list[tuple[str, dict[str, object]]] = []

    def fake_call(method: str, params: dict[str, object], **_kwargs: object) -> dict[str, object]:
        calls.append((method, params))
        if method == "session/fork":
            return {"sessionId": "sess_forked"}
        return {"sessionId": "sess_1"}

    monkeypatch.setattr(client, "_call_acp", fake_call)
    client.load_session("sess_1", additional_directories=[extra])
    client.resume_session("sess_1", additional_directories=[extra])
    client.fork_session("sess_1", additional_directories=[extra])

    expected = [str(extra.resolve())]
    assert [m for m, _ in calls] == ["session/load", "session/resume", "session/fork"]
    for _method, params in calls:
        assert params["additionalDirectories"] == expected


def test_delete_session_clears_state_and_requires_capability(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = _make_client(tmp_path, {"delete": {}})
    client.session_id = "sess_del"
    client.active_mode = "auto"
    client.active_turn_id = "turn_1"
    calls: list[tuple[str, dict[str, object]]] = []

    def fake_call(method: str, params: dict[str, object], **_kwargs: object) -> dict[str, object]:
        calls.append((method, params))
        return {"deleted": True}

    monkeypatch.setattr(client, "_call_acp", fake_call)
    res = client.delete_session()
    assert res == {"deleted": True}
    assert calls == [("session/delete", {"sessionId": "sess_del"})]
    assert client.session_id is None
    assert client.active_mode is None
    assert client.active_turn_id is None

    no_delete_client = _make_client(tmp_path, {"close": {}})
    no_delete_client.session_id = "sess_keep"
    with pytest.raises(AcpClientError, match="session/delete"):
        no_delete_client.delete_session()


def test_supports_session_operation_accepts_bool_true_and_dict(tmp_path: Path) -> None:
    client_bool = _make_client(tmp_path, {"title": True})
    assert client_bool.supports_session_operation("title") is True
    assert client_bool.supports_session_operation("missing") is False

    client_dict = _make_client(tmp_path, {"title": {}})
    assert client_dict.supports_session_operation("title") is True
    assert client_dict.supports_session_operation("delete") is False
