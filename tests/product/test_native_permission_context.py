"""Native ACP permission context and database expiry compare-and-swap regressions."""
import hashlib
import json
import sqlite3

import pytest

from agent_mesh.acp_client_tools import AcpClientTools
from agent_mesh.task_service import TaskService

OPTIONS = [{"optionId": "allow", "kind": "allow_once"},
           {"optionId": "deny", "kind": "reject_once"}]


def test_native_toolcall_persists_canonical_arguments_and_context(tmp_path):
    service = TaskService(state_dir=tmp_path / "state", workspace=tmp_path)
    captured = {}
    original = service.create_permission

    def create_and_deny(**kwargs):
        perm = original(**kwargs)
        captured.update(perm)
        service.resolve_permission(perm["permission_id"], "deny", "deny", caller="owner")
        return perm

    service.create_permission = create_and_deny
    tools = AcpClientTools(tmp_path, task_service=service, owner_key="owner")
    tools.set_turn_context("turn", "task", "session")
    tool_call = {"toolCallId": "call-1", "name": "run_command", "kind": "execute",
                 "title": "write fixture", "rawInput": {"CommandLine": "echo hello > effect.txt"},
                 "args": {"CommandLine": "echo hello > effect.txt"}}
    frame = {"jsonrpc": "2.0", "id": "rpc-1", "method": "session/request_permission",
             "params": {"sessionId": "session", "toolCall": tool_call, "options": OPTIONS}}
    result = tools.handle_request(frame)
    assert result["result"]["outcome"] == {"outcome": "selected", "optionId": "deny"}
    assert json.loads(captured["operation"]) == tool_call
    canonical = json.dumps(tool_call, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    assert captured["operation"] == canonical
    assert captured["operation_digest"] == hashlib.sha256(canonical.encode()).hexdigest()
    assert (captured["owner_key"], captured["session_id"], captured["turn_id"],
            captured["task_id"], captured["request_id"]) == ("owner", "session", "turn", "task", "rpc-1")
    assert not (tmp_path / "effect.txt").exists()
    changed = json.loads(json.dumps(frame))
    changed["params"]["toolCall"]["rawInput"]["CommandLine"] = "different command"
    assert tools.handle_request(changed)["result"]["outcome"] == {"outcome": "cancelled"}
    assert len([event for event in service.get_mesh_events(task_id="task")
                if event.kind == "permission_requested"]) == 1


@pytest.mark.parametrize("decision", ["allow", "deny"])
def test_expired_permission_cannot_resolve_without_sweeper(tmp_path, decision):
    service = TaskService(state_dir=tmp_path / "state", workspace=tmp_path)
    perm = service.create_permission("owner", "session", "turn", "rpc", "operation",
                                     options=OPTIONS, timeout_s=10)
    with sqlite3.connect(service.db_path) as db:
        db.execute("UPDATE permissions SET expires_at=0 WHERE permission_id=?", (perm["permission_id"],))
    with pytest.raises(PermissionError):
        service.resolve_permission(perm["permission_id"], decision, decision, caller="owner")
    assert service.get_permission(perm["permission_id"])["status"] == "expired"


def test_expiry_changed_between_snapshot_and_cas_cannot_grant(tmp_path, monkeypatch):
    service = TaskService(state_dir=tmp_path / "state", workspace=tmp_path)
    perm = service.create_permission("owner", "session", "turn", "rpc", "operation", options=OPTIONS)
    original = service.get_permission
    first = True

    def stale_snapshot(permission_id):
        nonlocal first
        snapshot = original(permission_id)
        if first:
            first = False
            with sqlite3.connect(service.db_path) as db:
                db.execute("UPDATE permissions SET expires_at=0 WHERE permission_id=?", (permission_id,))
        return snapshot

    monkeypatch.setattr(service, "get_permission", stale_snapshot)
    with pytest.raises(PermissionError):
        service.resolve_permission(perm["permission_id"], "allow", "allow", caller="owner")
    assert original(perm["permission_id"])["status"] == "expired"


def test_permission_deny_replay_is_idempotent_and_cannot_become_allow(tmp_path):
    service = TaskService(state_dir=tmp_path / "state", workspace=tmp_path)
    perm = service.create_permission("owner", "session", "turn", "rpc", "operation", options=OPTIONS)
    first = service.resolve_permission(perm["permission_id"], "deny", "deny", caller="owner")
    assert service.resolve_permission(perm["permission_id"], "deny", "deny", caller="owner") == first
    with pytest.raises(RuntimeError):
        service.resolve_permission(perm["permission_id"], "allow", "allow", caller="owner")
    with pytest.raises(PermissionError):
        service.resolve_permission(perm["permission_id"], "deny", "deny", caller="foreign")
