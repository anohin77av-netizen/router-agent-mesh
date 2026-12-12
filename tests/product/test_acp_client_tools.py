"""Product tests for AcpClientTools (Package P5).

Tests:
1. session/request_permission (auto-approve vs fail-closed deny).
2. fs/read_text_file and fs/write_text_file workspace containment.
3. Internal MK5 Read-Before-Edit verification gate.
4. terminal/* execution and MK4 server-side recursion guard (Gate C09).
"""

from __future__ import annotations

from pathlib import Path
import sys

import pytest

from agent_mesh.acp_client_tools import BLOCKED_NESTED_CLIS, AcpClientTools


def test_permission_request_auto_approve_vs_deny(tmp_path: Path):
    tools = AcpClientTools(
        workspace=tmp_path,
        permission_policy={"auto_approve": ["fs/read_text_file"], "legacy_permission_outcomes": True},
    )

    # 1. Allowed operation
    resp1 = tools.handle_request({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "session/request_permission",
        "params": {"operation": "fs/read_text_file", "requestId": "req_1"},
    })
    assert resp1["result"]["outcome"] == "approve_once"

    # 2. Denied operation (fail-closed)
    resp2 = tools.handle_request({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "session/request_permission",
        "params": {"operation": "terminal/create", "requestId": "req_2"},
    })
    assert resp2["result"]["outcome"] == "deny"

    # Check receipts
    assert len(tools.permission_receipts) == 2
    assert tools.permission_receipts[0]["outcome"] == "approve_once"
    assert tools.permission_receipts[1]["outcome"] == "deny"


def test_h02_fail_closed_permission_selection(tmp_path: Path):
    """H02 / N01: auto-deny priority, exact match, fail-closed when option absent."""
    op = "fs/write_text_file"

    # 1. auto_deny has priority even if also in auto_approve
    tools_both = AcpClientTools(
        workspace=tmp_path,
        permission_policy={"auto_approve": [op], "auto_deny": [op]},
    )
    resp = tools_both.handle_request({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "session/request_permission",
        "params": {
            "operation": op,
            "requestId": "req_conflict",
            "options": [{"optionId": "opt_allow", "kind": "allow_once"}],
        },
    })
    # Deny has priority, and only allow was offered -> fail-closed deny, never allow!
    assert resp["result"]["outcome"] == {"outcome": "cancelled"}

    # 2. auto_deny with only allow offered -> fail-closed deny
    tools_deny = AcpClientTools(
        workspace=tmp_path,
        permission_policy={"auto_deny": [op]},
    )
    resp_deny_allow_only = tools_deny.handle_request({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "session/request_permission",
        "params": {
            "operation": op,
            "requestId": "req_deny_allow_only",
            "options": [{"optionId": "opt_allow", "kind": "allow_once"}],
        },
    })
    assert resp_deny_allow_only["result"]["outcome"] == {"outcome": "cancelled"}

    # 3. auto_deny with exact reject_once offered -> selects reject_once
    resp_deny_exact = tools_deny.handle_request({
        "jsonrpc": "2.0",
        "id": 12,
        "method": "session/request_permission",
        "params": {
            "operation": op,
            "requestId": "req_deny_exact",
            "options": [
                {"optionId": "opt_allow", "kind": "allow_once"},
                {"optionId": "opt_reject", "kind": "reject_once"},
            ],
        },
    })
    assert resp_deny_exact["result"]["outcome"] == {"outcome": "selected", "optionId": "opt_reject"}

    # 4. auto_approve with only allow_always offered -> fail-closed deny (no auto allow_always)
    tools_approve = AcpClientTools(
        workspace=tmp_path,
        permission_policy={"auto_approve": [op]},
    )
    resp_approve_always = tools_approve.handle_request({
        "jsonrpc": "2.0",
        "id": 13,
        "method": "session/request_permission",
        "params": {
            "operation": op,
            "requestId": "req_approve_always",
            "options": [{"optionId": "opt_always", "kind": "allow_always"}],
        },
    })
    assert resp_approve_always["result"]["outcome"] == {"outcome": "cancelled"}

    # 5. auto_approve with exact allow_once offered -> selects allow_once
    resp_approve_exact = tools_approve.handle_request({
        "jsonrpc": "2.0",
        "id": 14,
        "method": "session/request_permission",
        "params": {
            "operation": op,
            "requestId": "req_approve_exact",
            "options": [
                {"optionId": "opt_always", "kind": "allow_always"},
                {"optionId": "opt_once", "kind": "allow_once"},
            ],
        },
    })
    assert resp_approve_exact["result"]["outcome"] == {"outcome": "selected", "optionId": "opt_once"}

    # 6. Reusing the actual RPC id with different options must cancel.
    resp_replay = tools_approve.handle_request({
        "jsonrpc": "2.0",
        "id": 14,
        "method": "session/request_permission",
        "params": {
            "operation": op,
            "requestId": "req_approve_exact",
            "options": [{"optionId": "opt_new", "kind": "allow_once"}],
        },
    })
    assert resp_replay["result"]["outcome"] == {"outcome": "cancelled"}


def test_workspace_boundary_enforcement(tmp_path: Path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    outside_file = outside_dir / "secret.txt"
    outside_file.write_text("classified", encoding="utf-8")

    tools = AcpClientTools(workspace=workspace)

    # Attempt to read outside file
    read_resp = tools.handle_request({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "fs/read_text_file",
        "params": {"path": str(outside_file)},
    })
    assert "error" in read_resp
    assert read_resp["error"]["code"] == -32001
    assert "outside workspace" in read_resp["error"]["message"]

    # Attempt to write outside file
    write_resp = tools.handle_request({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "fs/write_text_file",
        "params": {"path": "../../outside/escaped.txt", "content": "bad"},
    })
    assert "error" in write_resp
    assert write_resp["error"]["code"] == -32001


def test_mk5_read_before_edit_gate(tmp_path: Path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    existing_file = workspace / "module.py"
    existing_file.write_text("original_content", encoding="utf-8")

    tools = AcpClientTools(workspace=workspace)

    # 1. Edit existing file WITHOUT prior read -> MUST FAIL (MK5)
    resp_blind_edit = tools.handle_request({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "fs/write_text_file",
        "params": {"path": "module.py", "content": "overwritten"},
    })
    assert "error" in resp_blind_edit
    assert resp_blind_edit["error"]["code"] == -32001
    assert "MK5 read-before-edit required" in resp_blind_edit["error"]["message"]
    assert existing_file.read_text(encoding="utf-8") == "original_content"

    # 2. Read the file
    resp_read = tools.handle_request({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "fs/read_text_file",
        "params": {"path": "module.py"},
    })
    assert resp_read.get("result", {}).get("content") == "original_content"

    # 3. Simulate external modification on disk
    existing_file.write_text("modified_by_another_tool", encoding="utf-8")

    # 4. Edit after external modification -> MUST FAIL
    resp_stale_edit = tools.handle_request({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "fs/write_text_file",
        "params": {"path": "module.py", "content": "attempted_overwrite"},
    })
    assert "error" in resp_stale_edit
    assert resp_stale_edit["error"]["code"] == -32001
    assert "modified externally" in resp_stale_edit["error"]["message"]

    # 5. Re-read fresh content
    tools.handle_request({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "fs/read_text_file",
        "params": {"path": "module.py"},
    })

    # 6. Edit after fresh read -> MUST SUCCEED
    resp_valid_edit = tools.handle_request({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "fs/write_text_file",
        "params": {"path": "module.py", "content": "final_validated_edit"},
    })
    assert resp_valid_edit.get("result", {}).get("success") is True
    assert existing_file.read_text(encoding="utf-8") == "final_validated_edit"

    # 7. Brand new file -> SUCCEEDS without prior read
    resp_new_file = tools.handle_request({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "fs/write_text_file",
        "params": {"path": "new_module.py", "content": "brand_new"},
    })
    assert resp_new_file.get("result", {}).get("success") is True
    assert (workspace / "new_module.py").read_text(encoding="utf-8") == "brand_new"


@pytest.mark.parametrize("cli_binary", sorted(BLOCKED_NESTED_CLIS))
def test_mk4_recursion_guard_blocks_nested_ai_clis(tmp_path: Path, cli_binary: str):
    tools = AcpClientTools(workspace=tmp_path)

    resp = tools.handle_request({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "terminal/create",
        "params": {"command": f"{cli_binary} --help"},
    })
    assert "error" in resp
    assert resp["error"]["code"] == -32001
    assert "MK4 recursion violation" in resp["error"]["message"]
    assert tools.blocked_spawn_attempts >= 1


def test_terminal_normal_execution_and_idempotent_lifecycle(tmp_path: Path):
    tools = AcpClientTools(workspace=tmp_path)

    # Spawn standard non-AI command
    create_resp = tools.handle_request({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "terminal/create",
        "params": {"argv": [sys.executable, "-c", "print('hello terminal')"]},
    })
    term_id = create_resp.get("result", {}).get("terminalId")
    assert term_id is not None

    # Wait for exit
    exit_resp = tools.handle_request({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "terminal/wait_for_exit",
        "params": {"terminalId": term_id},
    })
    assert exit_resp.get("result", {}).get("exitCode") == 0

    # Read output
    out_resp = tools.handle_request({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "terminal/output",
        "params": {"terminalId": term_id},
    })
    assert "hello terminal" in out_resp.get("result", {}).get("output", "")

    # Idempotent kill and release
    kill1 = tools.handle_request({"jsonrpc": "2.0", "id": 4, "method": "terminal/kill", "params": {"terminalId": term_id}})
    assert kill1.get("result", {}).get("killed") is True
    kill2 = tools.handle_request({"jsonrpc": "2.0", "id": 5, "method": "terminal/kill", "params": {"terminalId": term_id}})
    assert kill2.get("result", {}).get("killed") is True

    rel1 = tools.handle_request({"jsonrpc": "2.0", "id": 6, "method": "terminal/release", "params": {"terminalId": term_id}})
    assert rel1.get("result", {}).get("released") is True
    rel2 = tools.handle_request({"jsonrpc": "2.0", "id": 7, "method": "terminal/release", "params": {"terminalId": term_id}})
    assert rel2.get("result", {}).get("released") is True
