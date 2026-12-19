"""Tests for claude 2.1.353 / agy 1.6.1 clean RO hardening and Mesh-Guard-07 / Mesh-27 controls."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

import agent_mesh.acp_client as acp_client_mod
from agent_mesh.a2a_mk4_gateway import MK4A2AGateway
from agent_mesh.acp_client import AcpClient
from agent_mesh.acp_contract_guard import AcpContractGuard, AcpTurnRequest
from agent_mesh.agent_profiles import get_profile_by_id
from agent_mesh.bus_config import ScopedTokenRegistry
from agent_mesh.codex_message_board_mcp import CodexMessageBoard
from agent_mesh.router_bus_mcp import RouterBusMcpServer
from agent_mesh.session_pool import AcpSessionPool, SessionPoolKey


class _CaptureGuardianServer:
    captured: list[dict[str, Any]] = []

    def __init__(self, **kwargs: Any) -> None:
        self.kwargs = kwargs
        self.ipc_port = 51234
        self.ipc_token = "tok"
        self.stderr_lines: list[Any] = []
        _CaptureGuardianServer.captured.append(kwargs)

    def start(self) -> None:
        pass


class _CaptureGuardianClient:
    def __init__(self, **_kwargs: Any) -> None:
        pass

    def claim_controller(self, **_kwargs: Any) -> None:
        pass


def test_clean_read_only_sets_claude_safe_mode_and_agy_customizations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _CaptureGuardianServer.captured.clear()
    monkeypatch.setattr(acp_client_mod, "GuardianControlServer", _CaptureGuardianServer)
    monkeypatch.setattr(acp_client_mod, "GuardianControlClient", _CaptureGuardianClient)

    ws = tmp_path / "ws"
    ws.mkdir()

    monkeypatch.setenv("CLAUDE_CODE_SAFE_MODE", "0")
    claude_profile = get_profile_by_id("claude_acp")
    claude_client = AcpClient(
        profile=claude_profile,
        run_dir=tmp_path / "run_claude",
        workspace=ws,
        clean_read_only=True,
    )
    claude_client.start()
    claude_cfg = _CaptureGuardianServer.captured[-1]
    assert claude_cfg["env"]["ROUTER_ACP_CLEAN_READONLY"] == "1"
    assert claude_cfg["env"]["CLAUDE_CODE_SAFE_MODE"] == "1"
    assert claude_cfg["env"]["CLAUDE_PROJECT_DIR"] == str(ws.resolve())

    agy_profile = get_profile_by_id("agy_acp")
    agy_profile.argv = [*agy_profile.argv, "--include-default-customizations=true"]
    orig_argv = list(agy_profile.argv)
    agy_client = AcpClient(
        profile=agy_profile,
        run_dir=tmp_path / "run_agy",
        workspace=ws,
        clean_read_only=True,
    )
    agy_client.start()
    agy_cfg = _CaptureGuardianServer.captured[-1]
    assert agy_cfg["env"]["ROUTER_ACP_CLEAN_READONLY"] == "1"
    assert agy_cfg["argv"].count("--include-default-customizations=false") == 1
    assert "--include-default-customizations=true" not in agy_cfg["argv"]
    assert agy_profile.argv == orig_argv

    agy_profile_two_tok = get_profile_by_id("agy_acp")
    agy_profile_two_tok.argv = [*agy_profile_two_tok.argv, "--include-default-customizations", "true"]
    agy_client_two = AcpClient(
        profile=agy_profile_two_tok,
        run_dir=tmp_path / "run_agy_two",
        workspace=ws,
        clean_read_only=True,
    )
    agy_client_two.start()
    agy_cfg_two = _CaptureGuardianServer.captured[-1]
    assert agy_cfg_two["argv"].count("--include-default-customizations=false") == 1
    assert "--include-default-customizations" not in agy_cfg_two["argv"]
    assert "true" not in agy_cfg_two["argv"]


def test_handle_callback_writes_linked_allow_and_deny_audit_rows(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    fixture = ws / "fixture.txt"
    fixture.write_text("hello mesh27\n", encoding="utf-8")
    audit_path = tmp_path / "acp_child_tool_audit.jsonl"

    client_allow = AcpClient(
        profile=get_profile_by_id("qwen_acp"),
        run_dir=tmp_path / "run_allow",
        workspace=ws,
        allow_fs_read=True,
        clean_read_only=True,
    )
    client_allow.set_turn_audit_context(
        task_id="mesh27-allow-1",
        correlation_id="mesh27-allow-1",
        audit_log_path=audit_path,
    )
    resp_allow = client_allow._handle_callback(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "fs/read_text_file",
            "params": {"path": str(fixture)},
        }
    )
    assert "result" in resp_allow

    client_deny = AcpClient(
        profile=get_profile_by_id("qwen_acp"),
        run_dir=tmp_path / "run_deny",
        workspace=ws,
        allow_fs_read=False,
        clean_read_only=True,
    )
    client_deny.set_turn_audit_context(
        task_id="mesh27-deny-1",
        correlation_id="mesh27-deny-1",
        audit_log_path=audit_path,
    )
    resp_read_denied = client_deny._handle_callback(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "fs/read_text_file",
            "params": {"path": str(fixture)},
        }
    )
    assert "error" in resp_read_denied
    resp_write_denied = client_deny._handle_callback(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "fs/write_text_file",
            "params": {"path": str(ws / "blocked.txt"), "content": "nope"},
        }
    )
    assert "error" in resp_write_denied
    assert not (ws / "blocked.txt").exists()

    rows = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(rows) == 3
    assert rows[0]["task_id"] == "mesh27-allow-1"
    assert rows[0]["method"] == "fs/read_text_file"
    assert rows[0]["decision"] == "allow"
    assert rows[1]["task_id"] == "mesh27-deny-1"
    assert rows[1]["method"] == "fs/read_text_file"
    assert rows[1]["decision"] == "deny"
    assert rows[2]["task_id"] == "mesh27-deny-1"
    assert rows[2]["method"] == "fs/write_text_file"
    assert rows[2]["decision"] == "deny"


def test_audit_write_error_increments_counter(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    bad_audit_dir = tmp_path / "not_a_file"
    bad_audit_dir.mkdir()

    client = AcpClient(
        profile=get_profile_by_id("qwen_acp"),
        run_dir=tmp_path / "run_bad",
        workspace=ws,
        clean_read_only=True,
    )
    client.set_turn_audit_context(
        task_id="bad-audit-1",
        correlation_id="bad-audit-1",
        audit_log_path=bad_audit_dir,
    )
    client._record_client_callback(
        {"id": 1, "method": "fs/read_text_file", "params": {}},
        {"jsonrpc": "2.0", "id": 1, "result": {}},
    )
    assert client._audit_write_errors == 1


def test_invalid_run_dir_does_not_skip_audit_log_write(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    audit_path = tmp_path / "acp_child_tool_audit.jsonl"

    client = AcpClient(
        profile=get_profile_by_id("qwen_acp"),
        run_dir=tmp_path / "run_valid",
        workspace=ws,
        clean_read_only=True,
    )
    # Simulate corrupt/non-path run_dir so Path(run_dir) raises TypeError.
    client.run_dir = 123  # type: ignore[assignment]
    client.set_turn_audit_context(
        task_id="bad-rundir-1",
        correlation_id="bad-rundir-1",
        audit_log_path=audit_path,
    )
    client._record_client_callback(
        {"id": 1, "method": "fs/read_text_file", "params": {}},
        {"jsonrpc": "2.0", "id": 1, "result": {}},
    )
    rows = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(rows) == 1
    assert rows[0]["task_id"] == "bad-rundir-1"
    assert rows[0]["decision"] == "allow"


class _DummyAcpClient:
    _initialized = True
    session_id: str | None = None
    last_session_modes: Any = None
    active_mode: Any = None

    def __init__(self, _key: Any) -> None:
        pass

    def start(self) -> None:
        pass

    def initialize(self, **_kwargs: Any) -> None:
        pass

    def new_session(self, **_kwargs: Any) -> None:
        self.session_id = "sid-1"

    def close(self) -> dict[str, Any]:
        return {"cleanup_state": "verified", "complete_tree": True}

    def prompt(self, _prompt: str, **_kwargs: Any) -> dict[str, Any]:
        raise AssertionError("prompt must not run when audit log is unwritable")


class _MidTurnAuditFailClient(_DummyAcpClient):
    _audit_write_errors = 0

    def prompt(self, _prompt: str, **_kwargs: Any) -> dict[str, Any]:
        self._audit_write_errors += 1
        return {
            "stopReason": "end_turn",
            "response_text": "ok",
            "session_id": self.session_id,
            "updates_count": 0,
        }


def test_contract_guard_fails_closed_on_mid_turn_audit_write_error(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    state = tmp_path / "state"
    state.mkdir()

    pool = AcpSessionPool(
        state_dir=state / "pool",
        client_factory=_MidTurnAuditFailClient,
        fail_closed_on_quarantined_key=True,
    )
    guard = AcpContractGuard(
        pool=pool,
        state_dir=state,
        repo_root=ws,
        native_allowlist=["codex_acp"],
        single_agent_pilot=False,
        supported_operations={"codex_acp": frozenset({"start"})},
    )
    key = SessionPoolKey(
        profile_id="codex_acp",
        role="read_only",
        profile_revision="1",
        model_config_digest="default",
        canonical_workspace=str(ws.resolve()),
        owner_key="op",
        policy_digest="ro:clean=1",
    )
    req = AcpTurnRequest(
        agent="codex_acp",
        operation="start",
        prompt="ping",
        workspace=ws,
        pool_key=key,
        correlation_id="audit-mid-fail-1",
        deadline_s=30.0,
        idempotency_key="audit-mid-fail-1-0",
        read_only=True,
    )
    with pytest.raises(RuntimeError, match="audit log write failed during turn"):
        guard.execute_turn(req)


def test_contract_guard_fails_closed_when_audit_log_unwritable(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    state = tmp_path / "state"
    state.mkdir()
    # Make acp_child_tool_audit.jsonl a directory so append open fails before turn execution.
    (state / "acp_child_tool_audit.jsonl").mkdir()

    pool = AcpSessionPool(
        state_dir=state / "pool",
        client_factory=_DummyAcpClient,
        fail_closed_on_quarantined_key=True,
    )
    guard = AcpContractGuard(
        pool=pool,
        state_dir=state,
        repo_root=ws,
        native_allowlist=["codex_acp"],
        single_agent_pilot=False,
        supported_operations={"codex_acp": frozenset({"start"})},
    )
    key = SessionPoolKey(
        profile_id="codex_acp",
        role="read_only",
        profile_revision="1",
        model_config_digest="default",
        canonical_workspace=str(ws.resolve()),
        owner_key="op",
        policy_digest="ro:clean=1",
    )
    req = AcpTurnRequest(
        agent="codex_acp",
        operation="start",
        prompt="ping",
        workspace=ws,
        pool_key=key,
        correlation_id="audit-fail-closed-1",
        deadline_s=30.0,
        idempotency_key="audit-fail-closed-1-0",
        read_only=True,
    )
    with pytest.raises((IsADirectoryError, PermissionError, OSError)):
        guard.execute_turn(req)


def test_router_bus_forwards_allow_fs_read_and_blocks_worker_and_replay_conflict(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    state = tmp_path / "state"
    seen_calls: list[dict[str, Any]] = []

    registry = ScopedTokenRegistry(
        {"operator": "tok-op", "worker": "tok-worker", "observer": "tok-observer"}
    )
    gw = MK4A2AGateway(None, repo_root=ws, state_dir=state, token_registry=registry)

    def fake_dispatch(req: dict[str, Any]) -> dict[str, Any]:
        seen_calls.append(dict(req))
        return {"status": "ok", "output": "done", "exitCode": 0}

    gw.acp_dispatcher = fake_dispatch

    def route(rpc: dict[str, Any], **kw: Any) -> dict[str, Any]:
        if rpc["method"] == "mesh.exposed_tools":
            return {"jsonrpc": "2.0", "id": rpc["id"], "result": {"tools": []}}
        return gw.handle_jsonrpc(rpc, **kw)

    server = RouterBusMcpServer(
        board=CodexMessageBoard(state / "board.db"),
        token_registry=registry,
        require_auth=True,
        bearer_token="",
        modular_mcp_tools=True,
        gateway_dispatch_fn=route,
    )

    # 1. Worker and observer must be denied acp_dispatch with zero launches.
    for tok in ("tok-worker", "tok-observer"):
        res_denied = server.handle_rpc(
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "acp_dispatch",
                    "arguments": {"profile_id": "codex_acp", "prompt": "hi", "task_id": "guard-denied"},
                },
            },
            authorization=f"Bearer {tok}",
        )
        assert res_denied.get("error") or res_denied.get("result", {}).get("isError") is True
    assert len(seen_calls) == 0

    # 2. Operator forwards allow_fs_read=False cleanly.
    res_ok = server.handle_rpc(
        {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "acp_dispatch",
                "arguments": {
                    "profile_id": "codex_acp",
                    "prompt": "reply ok",
                    "task_id": "guard-idemp-1",
                    "read_only": True,
                    "allow_fs_read": False,
                },
            },
        },
        authorization="Bearer tok-op",
    )
    assert not res_ok.get("error")
    assert len(seen_calls) == 1
    assert seen_calls[0]["allow_fs_read"] is False

    # 3. Same task_id + identical payload returns existing receipt without re-launching.
    res_replay = server.handle_rpc(
        {
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "acp_dispatch",
                "arguments": {
                    "profile_id": "codex_acp",
                    "prompt": "reply ok",
                    "task_id": "guard-idemp-1",
                    "read_only": True,
                    "allow_fs_read": False,
                },
            },
        },
        authorization="Bearer tok-op",
    )
    assert not res_replay.get("error")
    assert len(seen_calls) == 1

    # 4. Same task_id + modified payload returns RPC -32010 conflict without re-launching.
    res_conflict = server.handle_rpc(
        {
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": {
                "name": "acp_dispatch",
                "arguments": {
                    "profile_id": "codex_acp",
                    "prompt": "TAMPERED",
                    "task_id": "guard-idemp-1",
                    "read_only": True,
                    "allow_fs_read": False,
                },
            },
        },
        authorization="Bearer tok-op",
    )
    assert res_conflict["result"]["isError"] is True
    assert "-32010" in res_conflict["result"]["content"][0]["text"]
    assert "conflicts" in res_conflict["result"]["content"][0]["text"].lower()
    assert len(seen_calls) == 1
