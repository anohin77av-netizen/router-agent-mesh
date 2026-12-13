"""Conformance and safety tests for Router ACP Agent Server (R07)."""

from __future__ import annotations

from pathlib import Path
import time
import sys
from typing import Any

import pytest
from agent_mesh.acp_agent import AcpAgentServer
from agent_mesh.agent_profiles import AgentProfile
from agent_mesh.runtime_config import RuntimeConfig
from agent_mesh.task_service import TaskService
from tests.product.fixtures.acp_peer import PipeStream


class AcpAgentTestHarness:
    def __init__(self, tmp_path: Path, *, leaf: bool = False) -> None:
        self.state_dir = tmp_path / "state"
        self.workspace = tmp_path / "workspace"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.workspace.mkdir(parents=True, exist_ok=True)

        self.service = TaskService(state_dir=self.state_dir, workspace=self.workspace)
        self.config = RuntimeConfig(
            workspace=self.workspace,
            state_dir=self.state_dir,
            role="operator",
            leaf=leaf,
        )

        # Streams: client writes to client_out (read by server), server writes to server_out (read by client)
        self.client_out = PipeStream()
        self.server_out = PipeStream()

        self.server = AcpAgentServer(
            task_service=self.service,
            in_stream=self.client_out,
            out_stream=self.server_out,
            config=self.config,
            default_agent_profile=AgentProfile(id="deterministic-peer", transport="acp_stdio",
                executable=sys.executable,
                argv=[sys.executable, str(Path(__file__).parent / "fixtures/acp_execution_peer.py")]),
        )
        self.server.start()

    def close(self) -> None:
        self.server.close()
        self.client_out.close()
        self.server_out.close()

    def send_rpc(self, method: str, params: dict[str, Any] | None = None, req_id: int | str = 1) -> dict[str, Any]:
        msg = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            msg["params"] = params
        import json
        self.client_out.write((json.dumps(msg) + "\n").encode("utf-8"))

        # Wait for response matching req_id
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            line = self.server_out.readline()
            if line:
                parsed = json.loads(line.decode("utf-8").strip())
                if "method" in parsed:
                    # Server notification (e.g. session/update)
                    continue
                if parsed.get("id") == req_id:
                    return parsed
            time.sleep(0.02)
        raise TimeoutError(f"No response matching id {req_id} received from ACP agent server")

    def send_notification(self, method: str, params: dict[str, Any] | None = None) -> None:
        msg = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        import json
        self.client_out.write((json.dumps(msg) + "\n").encode("utf-8"))


def test_initialize_conformance_v1(tmp_path: Path) -> None:
    h = AcpAgentTestHarness(tmp_path)
    try:
        resp = h.send_rpc("initialize", {"protocolVersion": 1, "clientInfo": {"name": "test-client"}})
        assert resp["id"] == 1
        assert "result" in resp
        res = resp["result"]
        assert res["protocolVersion"] == 1
        assert isinstance(res["protocolVersion"], int)
        assert res["agentCapabilities"]["sessions"] is True
        assert res["agentCapabilities"]["prompts"] is True
        assert res["agentCapabilities"]["cancel"] is True
    finally:
        h.close()


def test_request_before_initialize_rejected(tmp_path: Path) -> None:
    h = AcpAgentTestHarness(tmp_path)
    try:
        resp = h.send_rpc("session/new", {"cwd": str(h.workspace)})
        assert "error" in resp
        assert "Not initialized" in resp["error"]["message"]
    finally:
        h.close()


def test_session_new_unique_and_isolated(tmp_path: Path) -> None:
    h = AcpAgentTestHarness(tmp_path)
    try:
        h.send_rpc("initialize", {"protocolVersion": 1})
        r1 = h.send_rpc("session/new", {"cwd": str(h.workspace)}, req_id=2)
        r2 = h.send_rpc("session/new", {"cwd": str(h.workspace)}, req_id=3)

        s1 = r1["result"]["sessionId"]
        s2 = r2["result"]["sessionId"]
        assert s1.startswith("sess_") and s2.startswith("sess_")
        assert s1 != s2
    finally:
        h.close()


@pytest.mark.windows_only
def test_prompt_content_blocks_parsing(tmp_path: Path) -> None:
    h = AcpAgentTestHarness(tmp_path)
    try:
        h.send_rpc("initialize", {"protocolVersion": 1})
        s_res = h.send_rpc("session/new", {"cwd": str(h.workspace)}, req_id=2)
        sess_id = s_res["result"]["sessionId"]

        # Valid text content block
        blocks = [
            {"type": "text", "text": "Analyze the codebase for dead code."},
            {"type": "resource_link", "uri": "file:///test.py"},
        ]
        p_res = h.send_rpc("session/prompt", {"sessionId": sess_id, "prompt": blocks}, req_id=3)
        assert p_res["id"] == 3
        assert p_res["result"]["stopReason"] == "end_turn"

        # Invalid/unsupported block type
        bad_blocks = [{"type": "image", "data": "base64..."}]
        bad_res = h.send_rpc("session/prompt", {"sessionId": sess_id, "prompt": bad_blocks}, req_id=4)
        assert "error" in bad_res
        assert "Unsupported content block type" in bad_res["error"]["message"]
    finally:
        h.close()


def test_leaf_context_guard_blocks_delegation(tmp_path: Path) -> None:
    h = AcpAgentTestHarness(tmp_path, leaf=True)
    try:
        h.send_rpc("initialize", {"protocolVersion": 1})
        s_res = h.send_rpc("session/new", {"cwd": str(h.workspace)}, req_id=2)
        sess_id = s_res["result"]["sessionId"]

        # Leaf context refuses execution delegation
        p_res = h.send_rpc(
            "session/prompt",
            {"sessionId": sess_id, "prompt": [{"type": "text", "text": "echo hi"}]},
            req_id=3,
        )
        assert "error" in p_res
        assert "Leaf context refuses execution delegation" in p_res["error"]["message"]
    finally:
        h.close()
