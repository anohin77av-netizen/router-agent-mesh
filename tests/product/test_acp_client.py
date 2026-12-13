"""Product tests for Router ACP Client (Package P4).

Tests:
1. ACP v1 initialize handshake and capability negotiation.
2. session/new creation.
3. Turn 1 execution, session/update streaming, stopReason handling, and turn_receipt.
4. Turn 2 in the same session preserves process PID and integer creation_time (no relaunch).
5. session_close_receipt separation and verified teardown.
"""

from __future__ import annotations

from pathlib import Path
import sys

import pytest

from agent_mesh.acp_client import AcpClient, AcpClientError
from agent_mesh.agent_profiles import AgentProfile


ACP_SERVER_MOCK_SCRIPT = """
import sys, json

session_id = None
saved_mode = None
protocol_ok = False

while True:
    line = sys.stdin.readline()
    if not line:
        break
    line = line.strip()
    if not line:
        continue
    try:
        msg = json.loads(line)
        method = msg.get("method")
        req_id = msg.get("id")
        params = msg.get("params") or {}

        if method == "initialize":
            protocol_ok = True
            sys.stdout.write(json.dumps({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": 1,
                    "agentInfo": {"name": "mock-acp-cli", "version": "1.0"},
                    "agentCapabilities": {"sessions": True, "prompts": True, "sessionCapabilities": {"resume": {}}}
                }
            }) + "\\n")
            sys.stdout.flush()

        elif method == "session/new":
            session_id = "sess_mock_12345"
            sys.stdout.write(json.dumps({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"sessionId": session_id}
            }) + "\\n")
            sys.stdout.flush()

        elif method in ("session/set_mode", "session/setMode"):
            saved_mode = params.get("modeId") or params.get("mode") or "auto"
            sys.stdout.write(json.dumps({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"sessionId": params.get("sessionId"), "modeId": saved_mode}
            }) + "\\n")
            sys.stdout.flush()

        elif method == "session/resume":
            session_id = params.get("sessionId")
            sys.stdout.write(json.dumps({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "sessionId": session_id,
                    "modes": {"currentModeId": saved_mode or "auto"},
                    "status": "resumed"
                }
            }) + "\\n")
            sys.stdout.flush()

        elif method == "session/prompt":
            # Emit a session/update notification first
            sys.stdout.write(json.dumps({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": params.get("sessionId"),
                    "update": {"sessionUpdate": "agent_message_chunk", "content": "Thinking..."}
                }
            }) + "\\n")
            sys.stdout.flush()

            # Emit final response
            sys.stdout.write(json.dumps({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "sessionId": params.get("sessionId"),
                    "stopReason": "end_turn",
                    "output": "Turn complete"
                }
            }) + "\\n")
            sys.stdout.flush()
    except Exception as exc:
        sys.stderr.write(f"error: {exc}\\n")
        sys.stderr.flush()
"""


@pytest.fixture
def mock_acp_script(tmp_path: Path) -> Path:
    script = tmp_path / "mock_acp_cli.py"
    script.write_text(ACP_SERVER_MOCK_SCRIPT, encoding="utf-8")
    return script


def test_prompt_deadline_requests_cancel_and_keeps_unconfirmed_turn_active(tmp_path: Path):
    methods = []

    class Guardian:
        def submit_frame(self, _op_id, _turn_id, frame):
            methods.append(frame["method"])

        def read_frames(self, *_args, **_kwargs):
            return {"status": "ok", "frames": []}

        def inspect(self):
            return {"active_processes": 1}

    profile = AgentProfile(
        id="mock_cli", transport="acp_stdio", executable=sys.executable, argv=[sys.executable],
    )
    client = AcpClient(profile=profile, run_dir=tmp_path)
    client.session_id = "sess_mock"
    client.guardian_client = Guardian()

    receipt = client.prompt("timeout", turn_budget_s=0.01, persist_receipt=False)

    assert methods == ["session/prompt", "session/cancel"]
    assert receipt["stop_reason"] == "cancel_unconfirmed"
    assert receipt["result"] is None
    assert client.active_turn_id == receipt["turn_id"]
    assert not list(tmp_path.glob("turn_receipt_*.json"))
    with pytest.raises(AcpClientError, match="unresolved turn"):
        client.prompt("second prompt")


def test_prompt_rejects_failed_submission_without_polling(tmp_path: Path):
    class Guardian:
        request_id = None

        def submit_frame(self, _op_id, _turn_id, frame):
            if frame["params"]["prompt"][0]["text"] == "rejected":
                return {"status": "error"}
            self.request_id = frame["id"]
            return {"status": "ok"}

        def read_frames(self, _stream, *, from_seq, max_frames):
            assert self.request_id is not None, "Rejected submission must not be polled"
            return {"status": "ok", "frames": [{"seq": from_seq, "frame": {
                "id": self.request_id, "result": {"stopReason": "end_turn"},
            }}]}

        def inspect(self):
            return {"active_processes": 1}

    profile = AgentProfile(
        id="mock_cli", transport="acp_stdio", executable=sys.executable, argv=[sys.executable],
    )
    client = AcpClient(profile=profile, run_dir=tmp_path)
    client.session_id = "sess_mock"
    client.guardian_client = Guardian()
    with pytest.raises(AcpClientError, match="rejected the ACP prompt"):
        client.prompt("rejected")
    assert client.active_turn_id is None
    assert client.prompt("retry", persist_receipt=False)["stop_reason"] == "end_turn"


def test_prompt_drains_full_batches_and_throttles_empty_poll_inspection(tmp_path: Path, monkeypatch):
    from agent_mesh import acp_client

    sleeps = []
    monkeypatch.setattr(acp_client.time, "sleep", sleeps.append)
    monkeypatch.setattr(acp_client.time, "monotonic", lambda: 1 + sum(sleeps))

    class Guardian:
        polls = 0
        inspections = 0

        def submit_frame(self, _op_id, _turn_id, frame):
            self.req_id = frame["id"]

        def read_frames(self, _stream, *, from_seq, max_frames):
            self.polls += 1
            if self.polls == 1:
                frames = [{"seq": seq, "frame": {}} for seq in range(max_frames)]
            elif self.polls == 2:
                assert from_seq == max_frames
                assert not sleeps
                frames = []
            elif self.polls < 5:
                frames = []
            else:
                frames = [{"seq": from_seq, "frame": {
                    "id": self.req_id, "result": {"stopReason": "end_turn"},
                }}]
            return {"status": "ok", "frames": frames}

        def inspect(self):
            self.inspections += 1
            return {"active_processes": 1}

    profile = AgentProfile(
        id="mock_cli", transport="acp_stdio", executable=sys.executable, argv=[sys.executable],
    )
    client = AcpClient(profile=profile, run_dir=tmp_path)
    client.session_id = "sess_mock"
    guardian = Guardian()
    client.guardian_client = guardian
    assert client.prompt("drain", persist_receipt=False)["stop_reason"] == "end_turn"
    assert guardian.inspections == 2  # First empty poll and final receipt.


@pytest.mark.windows_only
def test_acp_client_full_cycle_and_second_turn_preserves_identity(tmp_path: Path, mock_acp_script: Path):
    profile = AgentProfile(
        id="mock_cli",
        transport="acp_stdio",
        executable=sys.executable,
        argv=[sys.executable, str(mock_acp_script)],
    )

    run_dir = tmp_path / "client_run"
    client = AcpClient(profile=profile, run_dir=run_dir, workspace=tmp_path)

    updates_received = []

    def on_update(update: dict):
        updates_received.append(update)

    try:
        # 1. Initialize
        init_res = client.initialize()
        assert init_res["protocolVersion"] == 1
        assert client.server_info["name"] == "mock-acp-cli"

        # 2. session/new
        sess_id = client.new_session()
        assert sess_id == "sess_mock_12345"

        # 3. Turn 1
        receipt1 = client.prompt("Hello ACP Turn 1", on_update=on_update)
        assert receipt1["turn_index"] == 1
        assert receipt1["stop_reason"] == "end_turn"
        assert receipt1["launch_count"] == 1
        assert isinstance(receipt1["child_create_time"], int)
        pid1 = receipt1["child_pid"]
        ct1 = receipt1["child_create_time"]
        assert len(updates_received) >= 1

        # Check turn 1 receipt file exists on disk
        t1_file = run_dir / "turn_receipt_1.json"
        assert t1_file.exists()

        # 4. Turn 2 in the SAME session
        receipt2 = client.prompt("Hello ACP Turn 2")
        assert receipt2["turn_index"] == 2
        assert receipt2["stop_reason"] == "end_turn"
        assert receipt2["child_pid"] == pid1
        assert receipt2["child_create_time"] == ct1
        assert receipt2["launch_count"] == 1  # Process was NOT relaunched!

        t2_file = run_dir / "turn_receipt_2.json"
        assert t2_file.exists()

    finally:
        # 5. Session close
        close_receipt = client.close()
        assert close_receipt["total_turns"] == 2
        assert close_receipt["child_pid"] == pid1
        assert close_receipt["child_create_time"] == ct1
        assert close_receipt["launch_count"] == 1
        assert (run_dir / "session_close_receipt.json").exists()


@pytest.mark.windows_only
def test_acp_client_set_mode_and_resume_preserves_mode(tmp_path: Path, mock_acp_script: Path):
    profile = AgentProfile(
        id="mock_cli_mode",
        transport="acp_stdio",
        executable=sys.executable,
        argv=[sys.executable, str(mock_acp_script)],
    )
    run_dir = tmp_path / "client_run_mode"
    client = AcpClient(profile=profile, run_dir=run_dir, workspace=tmp_path)
    try:
        client.initialize()
        sess_id = client.new_session()
        assert sess_id == "sess_mock_12345"

        mode_res = client.set_mode("auto")
        assert mode_res["modeId"] == "auto"
        assert client.active_mode == "auto"

        resume_res = client.resume_session(sess_id)
        assert resume_res["status"] == "resumed"
        assert client.session_id == sess_id
        assert client.active_mode == "auto"
    finally:
        client.close()


def test_acp_client_tools_multi_round_permission_reprompt(tmp_path: Path):
    from agent_mesh.acp_client_tools import AcpClientTools
    tools = AcpClientTools(
        workspace=tmp_path,
        permission_policy={"auto_approve": ["git.commit", "git.log"], "auto_deny": ["format_c"]},
    )
    tools.set_turn_context(turn_id="turn_1", session_id="sess_1")

    options_1 = [{"optionId": "allow_once", "kind": "allow_once"}]
    res1 = tools.handle_request({
        "jsonrpc": "2.0",
        "id": 101,
        "method": "session/request_permission",
        "params": {
            "operation": "git.log",
            "options": options_1,
        },
    })
    assert res1["result"]["outcome"] == {"outcome": "selected", "optionId": "allow_once"}

    # Multi-round permission round 2 in the same turn: must process cleanly without deadlock
    options_2 = [{"optionId": "allow_once", "kind": "allow_once"}, {"optionId": "reject_once", "kind": "reject_once"}]
    res2 = tools.handle_request({
        "jsonrpc": "2.0",
        "id": 102,
        "method": "session/request_permission",
        "params": {
            "operation": "git.commit",
            "options": options_2,
        },
    })
    assert res2["result"]["outcome"] == {"outcome": "selected", "optionId": "allow_once"}
    assert len(tools.permission_receipts) == 2

