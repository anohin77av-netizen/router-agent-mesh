from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from agent_mesh import context_levels
from agent_mesh.acp_client_tools import AcpClientTools
from agent_mesh.acp_contract_guard import BLOCKED_NESTED_CLIS, evaluate_acp_permission
from agent_mesh.gateway.acp_dispatch_mixin import AcpDispatchMixin
from agent_mesh.hooks.stage_kit_bridge import StageKitBridgeMixin
from agent_mesh.session_pool import AcpSessionPool, PooledSessionSlot, PooledSessionState, SessionPoolKey


def test_drain(tmp_path):
    tools = AcpClientTools(tmp_path)
    result = tools.handle_request({"method": "craft/drainMidTurnQueue", "id": 7})
    assert result == {"jsonrpc": "2.0", "id": 7, "result": {"messages": []}}
    unknown = tools.handle_request({"method": "craft/drainMidTurnQueueExtra", "id": 8})
    assert unknown["error"]["code"] == -32601


def test_shell(tmp_path):
    def action(command, **metadata):
        raw = {"command": command, "description": "test", "cwd": str(tmp_path), **metadata}
        tool = {"title": "run_shell_command", "kind": "execute", "rawInput": raw, "locations": []}
        return evaluate_acp_permission({"toolCall": tool}, workspace=tmp_path).action

    for command in ("pytest -q -rs --tb=short tests/x.py", 'pytest -k "foo or bar" tests/x.py',
                    "pytest -k foo tests/x.py", "ruff check tests/x.py"):
        assert action(command, directory=".", is_background=False) == "allow_once"
    for command in (*BLOCKED_NESTED_CLIS, "git push", "git reset --hard", "Remove-Item -Recurse x",
                    "pytest ../x.py", 'pytest -k "foo;bar" tests/x.py', "pytest -k (foo) tests/x.py"):
        assert action(command) == "reject_once"
    assert action("pytest tests/x.py", is_background="false") == "reject_once"
    assert action("pytest tests/x.py", description=123) == "reject_once"
    sub = tmp_path / "sub"
    sub.mkdir()
    assert action("pytest tests/x.py", directory=str(sub)) == "reject_once"
    for key in ("cwd", "directory"):
        for value in ("..", "", None):
            assert action("pytest x.py", **{key: value}) == "reject_once"


def test_workspace(tmp_path):
    pool = AcpSessionPool(tmp_path)
    root = tmp_path / "work"

    def add(path, state=PooledSessionState.IDLE):
        key = SessionPoolKey("owner", "role", "profile", "rev", str(path), "model", "policy")
        slot = PooledSessionSlot(key, state)
        pool._slots[key] = slot
        return slot

    idle = add(root)
    client = Mock()
    client.close.return_value = {"cleanup_state": "verified", "complete_tree": True}
    pool._register_starting_client(idle, client)
    add(root / "sub")
    busy = add(root / "busy", PooledSessionState.BUSY)
    waiting = add(root / "waiting", PooledSessionState.WAITING_PERMISSION)
    locked = add(root / "locked")
    locked.turn_lock.acquire()
    queued = add(root / "queued")
    queued.queue_size = 1
    other = add(tmp_path / "work2")
    assert pool.evict_workspace(root) == 2
    client.close.assert_called_once_with()
    assert idle.state == PooledSessionState.DEAD
    assert set(pool._slots) == {s.key for s in (busy, waiting, locked, queued, other)}


def test_release(tmp_path):
    gateway = AcpDispatchMixin()
    gateway.repo_root = tmp_path
    wt = tmp_path / ".worktrees" / "T_rel"
    wt.mkdir(parents=True)
    pool = Mock()
    gateway.acp_dispatcher = SimpleNamespace(guard=SimpleNamespace(pool=pool), dispatch=Mock(side_effect=RuntimeError))
    gateway._validate_cwd = lambda raw: wt.resolve()
    gateway._allowed_workspace_roots = lambda explicit_env_only=False: (tmp_path.resolve(),)
    payload = {"profile_id": "qwen_acp", "prompt": "test"}
    assert gateway._normalize_acp_session_payload(payload)["release_after_turn"] is False
    with pytest.raises(ValueError, match="release_after_turn"):
        gateway._normalize_acp_session_payload(dict(payload, release_after_turn=1))
    # repo_root itself is NOT evicted
    with pytest.raises(RuntimeError):
        gateway.execute_acp_session_skill(dict(payload, release_after_turn=True))
    pool.evict_workspace.assert_not_called()
    # isolated worktree IS evicted
    with pytest.raises(RuntimeError):
        gateway.execute_acp_session_skill(dict(payload, worktree_path=str(wt), release_after_turn=True))
    pool.evict_workspace.assert_called_once_with(wt.resolve())


def test_epoch(monkeypatch):
    bridge = StageKitBridgeMixin()
    bridge.policy_snapshot = lambda: SimpleNamespace(v7_client=None, mode=SimpleNamespace(value="enforce"))
    monkeypatch.delenv("ROUTER_V7_ARCHIVED", raising=False)
    assert bridge.stage_authority_epoch() == 0
    monkeypatch.setenv("ROUTER_V7_ARCHIVED", "1")
    assert bridge.stage_authority_epoch() == 1


def test_headers():
    for header in (context_levels._LEAF_INVARIANT_HEADER, context_levels._ORCHESTRATOR_INVARIANT_HEADER):
        assert "500-800" in header and "[READING_EXTEND]" in header


def test_release_after_turn_detailed_eviction_truthfulness(tmp_path):
    from agent_mesh.session_pool import AcpSessionPool

    def _run_case(*, close_ok: bool) -> dict:
        pool = AcpSessionPool(tmp_path / f"pool_{close_ok}")
        wt = tmp_path / f"wt_{close_ok}"
        wt.mkdir()
        key = SessionPoolKey("owner", "worker", "codex_acp", "1", str(wt.resolve()), "m", "ro")
        slot = PooledSessionSlot(key, PooledSessionState.IDLE)
        pool._slots[key] = slot
        client = Mock()
        client.close.return_value = (
            {"cleanup_state": "verified", "complete_tree": True}
            if close_ok
            else {"cleanup_state": "unknown", "complete_tree": False}
        )
        pool._register_starting_client(slot, client)

        gateway = AcpDispatchMixin()
        gateway.repo_root = tmp_path
        gateway.state_dir = tmp_path / f"state_{close_ok}"
        gateway.acp_dispatcher = SimpleNamespace(
            guard=SimpleNamespace(pool=pool),
            dispatch=lambda _req: {
                "status": "ok",
                "output": "ACP_DB26_OK",
                "exitCode": 0,
                "execution": {"complete_tree": False, "cleanup_state": "session_open", "outcome": "completed"},
            },
        )
        gateway._validate_cwd = lambda raw: wt.resolve()
        gateway._allowed_workspace_roots = lambda explicit_env_only=False: (tmp_path.resolve(),)
        return gateway.execute_acp_session_skill(
            {"profile_id": "codex_acp", "prompt": "hi", "worktree_path": str(wt), "release_after_turn": True}
        )

    ok_res = _run_case(close_ok=True)
    assert ok_res["execution"]["cleanup_state"] == "verified"
    assert ok_res["execution"]["complete_tree"] is True
    assert ok_res["execution"]["stop_confirmed"] is True
    assert ok_res["execution"]["session_released"] is True

    bad_res = _run_case(close_ok=False)
    assert bad_res["execution"]["cleanup_state"] == "quarantined"
    assert bad_res["execution"]["complete_tree"] is False
    assert bad_res["execution"]["stop_confirmed"] is False
    assert bad_res["execution"]["session_released"] is False
