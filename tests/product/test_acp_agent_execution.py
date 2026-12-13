"""Execution truthfulness of the public ACP Agent endpoint."""
from pathlib import Path
import io
import pytest
from agent_mesh.acp_agent import AcpAgentServer
from agent_mesh.task_service import TaskService


def test_unconfigured_prompt_never_creates_a_fake_completed_task(tmp_path: Path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    service = TaskService(state_dir=tmp_path / "state", workspace=workspace)
    server = AcpAgentServer(service, in_stream=io.BytesIO(), out_stream=io.BytesIO())
    server.handle_request({"method": "initialize", "params": {"protocolVersion": 1}})
    session = server.handle_request({"method": "session/new", "params": {"cwd": str(workspace)}})
    with pytest.raises(ValueError, match="configured ACP profile"):
        server.handle_request({"method": "session/prompt", "params": {"sessionId": session["sessionId"], "prompt": [{"type": "text", "text": "produce actual output"}]}})
    assert service.all_tasks() == []



def configured_server(tmp_path):
    import sys
    from agent_mesh.agent_profiles import AgentProfile
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    service = TaskService(state_dir=tmp_path / "state", workspace=workspace)
    profile = AgentProfile(id="peer", transport="acp_stdio", executable=sys.executable,
        argv=[sys.executable, str(Path(__file__).parent / "fixtures/acp_execution_peer.py")])
    output = io.BytesIO()
    server = AcpAgentServer(service, in_stream=io.BytesIO(), out_stream=output,
                            default_agent_profile=profile)
    server.handle_request({"method": "initialize", "params": {"protocolVersion": 1}})
    session = server.handle_request({"method": "session/new", "params": {"cwd": str(workspace)}})
    return server, service, workspace, output, session["sessionId"]


@pytest.mark.windows_only
def test_configured_prompt_executes_real_peer_and_preserves_blocks(tmp_path):
    import json
    server, service, workspace, output, session = configured_server(tmp_path)
    blocks = [{"type": "text", "text": "actual-request"},
              {"type": "resource_link", "uri": "file:///fixture.py"}]
    response = server.handle_request({"method": "session/prompt", "params": {"sessionId": session, "prompt": blocks}})
    assert response["stopReason"] == "end_turn"
    assert json.loads((workspace / "peer_prompt.json").read_text()) == blocks
    frames = [json.loads(line) for line in output.getvalue().splitlines()]
    assert frames[0]["params"]["sessionId"] == session
    assert frames[0]["params"]["update"]["content"]["text"] == "real-peer-output-7f15"
    task, = service.all_tasks()
    assert task["status"]["state"] == "completed"
    assert task["cleanup_state"] == "verified"
    assert task["stop_confirmed"] is True
    artifact = task["artifacts"][0]["parts"][0]["data"]
    assert artifact["turn"]["child_pid"] > 0
    assert artifact["execution"]["complete_tree"] is True
    assert task["cli_exit"] is None
    assert server._clients == {}


@pytest.mark.windows_only
def test_cancel_active_real_peer_preserves_confirmed_stop(tmp_path):
    import threading
    import time
    server, service, workspace, output, session = configured_server(tmp_path)
    result = {}
    def prompt():
        result["response"] = server.handle_request({"method": "session/prompt", "params": {"sessionId": session, "prompt": [{"type": "text", "text": "block-until-cancel"}]}})
    thread = threading.Thread(target=prompt)
    thread.start()
    deadline = time.monotonic() + 10
    while not (workspace / "peer_prompt.json").exists() and time.monotonic() < deadline:
        time.sleep(.01)
    assert (workspace / "peer_prompt.json").exists()
    server.handle_notification({"method": "session/cancel", "params": {"sessionId": session}})
    thread.join(10)
    assert not thread.is_alive()
    assert result["response"]["stopReason"] == "cancelled"
    task, = service.all_tasks()
    assert task["status"]["state"] == "canceled"
    assert task["cleanup_state"] == "verified"
    assert task["stop_confirmed"] is True
    assert server._clients == {}



def test_legacy_prompt_requires_explicit_agent_before_forwarding(monkeypatch):
    import json
    from agent_mesh.acp_a2a_bridge import AcpToA2ABridge
    bridge = AcpToA2ABridge()
    def forbid(*args):
        raise AssertionError("unconfigured prompt must never dispatch")
    monkeypatch.setattr(bridge, "_forward_to_a2a", forbid)
    result = bridge.handle_line(json.dumps({"id": 1, "method": "session/prompt", "params": {"prompt": [{"type": "text", "text": "hello"}]}}))
    assert result["error"]["code"] == -32602


def test_legacy_text_blocks_preserve_exact_text(monkeypatch):
    import json
    from agent_mesh.acp_a2a_bridge import AcpToA2ABridge
    bridge = AcpToA2ABridge()
    received = []
    monkeypatch.setattr(bridge, "_forward_to_a2a", lambda payload, req_id: received.append(payload) or {"result": {"ok": True}})
    response = bridge.handle_line(json.dumps({"id": 1, "method": "session/prompt", "params": {"agent": "cursor", "prompt": [{"type": "text", "text": "line 1"}, {"type": "text", "text": "line 2"}]}}))
    assert response["result"]["ok"] is True
    assert received == [{"skill": "delegate_cli_agent", "agent": "cursor", "prompt": "line 1\nline 2"}]


def test_acp_public_main_constructs_real_service_and_wires_profile(tmp_path, monkeypatch):
    import sys
    from agent_mesh import acp_a2a_bridge as entry
    captured = {}
    class Server:
        def __init__(self, **kwargs):
            captured.update(kwargs)
            self.transport = self
        def start(self):
            pass
        def join(self):
            pass
        def close(self):
            pass
    monkeypatch.setattr("agent_mesh.acp_agent.AcpAgentServer", Server)
    monkeypatch.setattr(sys, "stdin", type("Input", (), {"buffer": io.BytesIO()})())
    monkeypatch.setattr(sys, "stdout", type("Output", (), {"buffer": io.BytesIO()})())
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    entry.main(["--workspace", str(workspace), "--state-dir", str(tmp_path / "state"), "--agent-profile", "cursor"])
    assert isinstance(captured["task_service"], TaskService)
    assert captured["default_agent_profile"] == "cursor"



@pytest.mark.windows_only
def test_configured_profile_id_loads_from_same_workspace(tmp_path):
    import json
    server, service, workspace, output, session = configured_server(tmp_path)
    profile = server.default_agent_profile
    config = workspace / "configs/agent_mesh_agents.json"
    config.parent.mkdir()
    config.write_text(json.dumps({"workspace-peer": profile.to_dict()}), encoding="utf-8")
    server.default_agent_profile = "workspace-peer"
    result = server.handle_request({"method": "session/prompt", "params": {"sessionId": session, "prompt": [{"type": "text", "text": "workspace profile"}]}})
    assert result["stopReason"] == "end_turn"
    assert (workspace / "peer_prompt.json").exists()


@pytest.mark.windows_only
def test_real_peer_inherits_leaf_context_and_drops_operator_environment(tmp_path, monkeypatch):
    import json
    import os
    monkeypatch.setenv("MESH_ROLE", "operator")
    monkeypatch.setenv("MESH_LEAF", "0")
    monkeypatch.setenv("ROUTER_V6_DELEGATION_DEPTH", "0")
    monkeypatch.setenv("MESH_TOKEN_FILE", "synthetic-not-a-real-token-file")
    monkeypatch.setenv("ROUTER_V6_GATEWAY_TOKEN", "synthetic-test-only")
    server, service, workspace, output, session = configured_server(tmp_path)
    server.handle_request({"method": "session/prompt", "params": {"sessionId": session, "prompt": [{"type": "text", "text": "env probe"}]}})
    env = json.loads((workspace / "peer_env.json").read_text())
    assert env["MESH_ROLE"] == "worker"
    assert env["MESH_LEAF"] == "1"
    assert env["ROUTER_V6_DELEGATION_DEPTH"] == "1"
    assert env["MESH_TOKEN_FILE"] is None
    assert env["ROUTER_V6_GATEWAY_TOKEN"] is None
    assert env["PYTHONPATH"] == os.environ.get("PYTHONPATH")


def test_server_close_retains_unknown_client_owner(tmp_path):
    server, service, workspace, output, session = configured_server(tmp_path)
    class UnknownClient:
        def close(self):
            return {"cleanup_state": "unknown", "complete_tree": False}
    client = UnknownClient()
    server._clients["owned"] = client
    receipt = server.close()
    assert receipt["cleanup_state"] == "unknown"
    assert receipt["complete_tree"] is False
    assert server._clients["owned"] is client



def test_observer_cannot_launch_configured_acp_provider(tmp_path):
    from agent_mesh.runtime_config import RuntimeConfig
    server, service, workspace, output, session = configured_server(tmp_path)
    server.config = RuntimeConfig(workspace=workspace, state_dir=service.state_dir, role="observer")
    with pytest.raises(PermissionError, match="Only an operator"):
        server.handle_request({"method": "session/prompt", "params": {"sessionId": session, "prompt": [{"type": "text", "text": "must not launch"}]}})
    assert service.all_tasks() == []
    assert not (workspace / "peer_prompt.json").exists()



@pytest.mark.windows_only
def test_real_public_acp_module_executes_prompt_then_exits_cleanly_at_eof(tmp_path):
    import json
    import os
    import queue
    import subprocess
    import sys
    import threading
    import time
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    config = workspace / "configs/agent_mesh_agents.json"
    config.parent.mkdir()
    peer = Path(__file__).parent / "fixtures/acp_execution_peer.py"
    config.write_text(json.dumps({"actual-peer": {"transport": "acp_stdio", "executable": sys.executable, "argv": [sys.executable, str(peer.resolve())]}}), encoding="utf-8")
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[2]))
    frames = queue.Queue()
    transcript = []
    error_path = tmp_path / "public_stderr.log"
    with error_path.open("wb") as error_stream:
        proc = subprocess.Popen([sys.executable, "-m", "agent_mesh.acp_a2a_bridge", "--workspace", str(workspace), "--state-dir", str(tmp_path / "state"), "--role", "operator", "--agent-profile", "actual-peer"], cwd=tmp_path, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=error_stream)
        def read():
            for line in proc.stdout:
                frame = json.loads(line)
                transcript.append(frame)
                frames.put(frame)
        reader = threading.Thread(target=read, daemon=True)
        reader.start()
        def request(request_id, method, params):
            proc.stdin.write((json.dumps({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}) + "\n").encode())
            proc.stdin.flush()
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                try:
                    response = frames.get(timeout=.1)
                except queue.Empty:
                    assert proc.poll() is None, error_path.read_text(errors="replace")
                    continue
                if response.get("id") == request_id:
                    return response
            raise AssertionError("public ACP response missing")
        try:
            assert request(1, "initialize", {"protocolVersion": 1})["result"]["protocolVersion"] == 1
            session = request(2, "session/new", {"cwd": str(workspace)})["result"]["sessionId"]
            assert request(3, "session/prompt", {"sessionId": session, "prompt": [{"type": "text", "text": "actual-public-main"}]})["result"]["stopReason"] == "end_turn"
            proc.stdin.close()
            assert proc.wait(timeout=10) == 0, error_path.read_text(errors="replace")
            reader.join(timeout=2)
            assert any("real-peer-output-7f15" in json.dumps(frame) for frame in transcript)
            assert json.loads((workspace / "peer_prompt.json").read_text()) == [{"type": "text", "text": "actual-public-main"}]
        finally:
            if proc.poll() is None:
                proc.stdin.close()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.terminate()
                    proc.wait(timeout=5)
            proc.stdout.close()


def test_transport_join_drains_accepted_requests_at_clean_eof():
    import json
    from agent_mesh.acp_transport import AcpTransport
    input_frames = b"".join((json.dumps({"jsonrpc": "2.0", "id": number, "method": "echo", "params": {"number": number}}) + "\n").encode() for number in range(3))
    output = io.BytesIO()
    transport = AcpTransport(in_stream=io.BytesIO(input_frames), out_stream=output,
        on_request=lambda request: request["params"])
    transport.start()
    assert transport.join(timeout_s=5) is True
    responses = [json.loads(line) for line in output.getvalue().splitlines()]
    assert [response["id"] for response in responses] == [0, 1, 2]
    assert transport._closed.is_set()
