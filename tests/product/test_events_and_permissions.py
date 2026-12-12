"""Tests for Package W1: Event Journal (I02) and Permission Continuation (I01)."""

from __future__ import annotations

from pathlib import Path
import threading
import time

import pytest

from agent_mesh.events import (
    EventProvenance,
    redact_secrets,
)
from agent_mesh.task_service import TaskService


def test_redact_secrets_recursive():
    payload = {
        "user": "alice",
        "token": "secret_token_12345",
        "authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.test",
        "headers": {
            "api_key": "sk-1234567890abcdef",
            "normal_header": "content-type",
            "password": "mypassword",
            "env": {"SECRET_VAL": "supersecret", "PUBLIC": "hello"},
        },
        "nested_list": [
            {"access_token": "tok_xyz"},
            "Bearer another_secret_token",
            "normal string",
        ],
        "envelope": {"status": "ok", "data": {"nonce_read": "abc"}, "api_key": "sk-1234567890abcdef"},
        "extra_env": {"FOO": "bar"},
        "basic_auth": "user:pass",
        "authority_mode": "enforce",
        "authority_epoch": 2,
        "cancel_authority": {"authority_mode": "enforce", "break_glass_used": True},
    }
    redacted = redact_secrets(payload)

    assert redacted["user"] == "alice"
    assert redacted["token"] == "<redacted>"
    assert redacted["authorization"] == "<redacted>"
    assert redacted["headers"]["api_key"] == "<redacted>"
    assert redacted["headers"]["normal_header"] == "content-type"
    assert redacted["headers"]["password"] == "<redacted>"
    assert redacted["headers"]["env"] == "<redacted>"
    assert redacted["nested_list"][0]["access_token"] == "<redacted>"
    assert redacted["nested_list"][1] == "<redacted>"
    assert redacted["nested_list"][2] == "normal string"
    assert redacted["envelope"]["status"] == "ok"
    assert redacted["envelope"]["data"]["nonce_read"] == "abc"
    assert redacted["envelope"]["api_key"] == "<redacted>"
    assert redacted["extra_env"] == "<redacted>"
    assert redacted["basic_auth"] == "<redacted>"
    assert redacted["authority_mode"] == "enforce"
    assert redacted["authority_epoch"] == 2
    assert redacted["cancel_authority"] == {"authority_mode": "enforce", "break_glass_used": True}


def test_events_schema_and_cursor_replay(tmp_path: Path):
    db_path = tmp_path / "tasks.sqlite3"
    service = TaskService(db_path=db_path)

    # Record 5 events
    for i in range(1, 6):
        evt = service.record_mesh_event(
            task_id="task_1",
            session_id="sess_1",
            turn_id="turn_1",
            kind=f"step_{i}",
            producer="test_runner",
            provenance=EventProvenance.CLIENT_EXECUTED,
            payload={"index": i, "token": f"secret_{i}"},
        )
        assert evt.id is not None
        assert evt.seq == i
        assert evt.payload["token"] == "<redacted>"

    # Cursor replay
    events_page1 = service.get_mesh_events(task_id="task_1", after_id=0, limit=3)
    assert len(events_page1) == 3
    assert [e.kind for e in events_page1] == ["step_1", "step_2", "step_3"]
    next_cursor = events_page1[-1].id

    events_page2 = service.get_mesh_events(task_id="task_1", after_id=next_cursor, limit=3)
    assert len(events_page2) == 2
    assert [e.kind for e in events_page2] == ["step_4", "step_5"]


def test_permission_lifecycle_cas_and_idempotency(tmp_path: Path):
    db_path = tmp_path / "tasks.sqlite3"
    service = TaskService(db_path=db_path)

    perm = service.create_permission(
        owner_key="owner_alice",
        session_id="sess_1",
        turn_id="turn_1",
        task_id="task_1",
        request_id="req_42",
        operation="fs/write_file",
        options=[
            {"optionId": "opt-allow-1", "kind": "allow_once"},
            {"optionId": "opt-deny-1", "kind": "reject_once"},
        ],
        timeout_s=10.0,
    )
    perm_id = perm["permission_id"]
    assert perm["status"] == "pending"

    # Task state transitioned to input-required
    task = service.get_task("task_1")
    assert task["status"]["state"] == "input-required"

    # Attempt to resolve by wrong owner raises PermissionError
    with pytest.raises(PermissionError):
        service.resolve_permission(perm_id, decision="approve_once", caller="owner_bob")

    # Resolve by correct owner
    res = service.resolve_permission(
        perm_id,
        decision="approve_once",
        selected_option_id="opt-allow-1",
        caller="owner_alice",
    )
    assert res["status"] == "resolved"
    assert res["selected_option_id"] == "opt-allow-1"

    # Task state transitioned back to running
    task = service.get_task("task_1")
    assert task["status"]["state"] == "running"

    # Idempotent second call with same decision
    res2 = service.resolve_permission(
        perm_id,
        decision="approve_once",
        selected_option_id="opt-allow-1",
        caller="owner_alice",
    )
    assert res2["status"] == "resolved"
    assert res2["selected_option_id"] == "opt-allow-1"


def test_permission_expiration_and_timeout(tmp_path: Path):
    db_path = tmp_path / "tasks.sqlite3"
    service = TaskService(db_path=db_path)

    perm = service.create_permission(
        owner_key="owner_alice",
        session_id="sess_1",
        turn_id="turn_1",
        task_id="task_exp",
        request_id="req_99",
        operation="terminal/run",
        timeout_s=0.05,
    )
    perm_id = perm["permission_id"]

    time.sleep(0.1)
    service.check_expired_permissions()

    p_check = service.get_permission(perm_id)
    assert p_check["status"] == "expired"

    # Resolving expired permission fails
    with pytest.raises(PermissionError):
        service.resolve_permission(perm_id, decision="approve_once", caller="owner_alice")


def test_acp_client_tools_permission_options_and_deferred(tmp_path: Path):
    from agent_mesh.acp_client_tools import AcpClientTools

    ws = tmp_path / "workspace"
    ws.mkdir()
    db_path = tmp_path / "tasks.sqlite3"
    service = TaskService(db_path=db_path)

    tools = AcpClientTools(
        workspace=ws,
        permission_policy={"auto_approve": ["fs/read_file"], "auto_deny": ["fs/delete_file"], "permission_timeout_s": 2.0},
        task_service=service,
        owner_key="test_owner",
    )
    tools.set_turn_context(turn_id="turn_t1", task_id="task_t1", session_id="sess_t1")

    # 1. Auto-approved with options -> returns selected optionId
    opts_allow = [
        {"optionId": "opt-read-allow", "kind": "allow_once"},
        {"optionId": "opt-read-deny", "kind": "reject_once"},
    ]
    resp_allow = tools.session_request_permission({
        "operation": "fs/read_file",
        "requestId": "r1",
        "options": opts_allow,
    })
    assert resp_allow == {"outcome": {"outcome": "selected", "optionId": "opt-read-allow"}}

    # 2. Auto-denied with options -> returns reject optionId
    opts_deny = [
        {"optionId": "opt-del-allow", "kind": "allow_once"},
        {"optionId": "opt-del-deny", "kind": "reject_once"},
    ]
    resp_deny = tools.session_request_permission({
        "operation": "fs/delete_file",
        "requestId": "r2",
        "options": opts_deny,
    })
    assert resp_deny == {"outcome": {"outcome": "selected", "optionId": "opt-del-deny"}}

    # 3. Interactive/deferred permission resolved in another thread
    opts_custom = [
        {"optionId": "opt-exec-1", "kind": "allow_once"},
        {"optionId": "opt-exec-2", "kind": "reject_once"},
    ]

    def resolver_thread():
        # wait until permission is created in SQLite
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            perms = service.list_pending_permissions(owner_key="test_owner")
            if perms:
                service.resolve_permission(
                    perms[0]["permission_id"],
                    decision="approve_once",
                    selected_option_id="opt-exec-1",
                    caller="test_owner",
                )
                break
            time.sleep(0.05)

    th = threading.Thread(target=resolver_thread)
    th.start()

    resp_interactive = tools.session_request_permission({
        "operation": "terminal/run",
        "requestId": "r3",
        "options": opts_custom,
    })
    th.join(timeout=3.0)

    assert resp_interactive == {"outcome": {"outcome": "selected", "optionId": "opt-exec-1"}}
