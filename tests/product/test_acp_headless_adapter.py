"""Product tests for ACP Headless CLI Adapter (Package WP1 / Gate G10 / H01).

Tests:
1. Nonzero exit code produces error stopReason (fixes F01 false success).
2. Separate stdout, stderr, and exitCode in response.
3. Timeout produces error stopReason.
4. Structured provider is_error flag produces error stopReason.
5. Successful zero exit code produces end_turn.
"""

from __future__ import annotations

import io
import json
import subprocess
import sys
from unittest.mock import patch

from agent_mesh.acp_headless_adapter import run_adapter


def _run_single_request(agent_id: str, request: dict, mock_proc: subprocess.CompletedProcess | Exception) -> dict:
    capture = io.StringIO()
    with patch("agent_mesh.acp_headless_adapter.secrets.token_hex", return_value="sesshex"):
        init_req = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": 1}}
        new_req = {"jsonrpc": "2.0", "id": 2, "method": "session/new", "params": {}}
        patched_req = json.loads(json.dumps(request))
        patched_params = dict(patched_req.get("params") or {})
        patched_params["sessionId"] = f"sess_{agent_id}_sesshex"
        patched_req["params"] = patched_params
        req_str = "\n".join(json.dumps(frame) for frame in (init_req, new_req, patched_req)) + "\n"

        with patch.object(sys, "stdin", io.StringIO(req_str)), \
             patch.object(sys, "stdout", capture), \
             patch("shutil.which", return_value="mock_binary"):
            if isinstance(mock_proc, Exception):
                with patch("subprocess.run", side_effect=mock_proc):
                    run_adapter(agent_id)
            else:
                with patch("subprocess.run", return_value=mock_proc):
                    run_adapter(agent_id)

    lines = [json.loads(line) for line in capture.getvalue().splitlines() if line.strip()]
    assert len(lines) >= 1
    for line in reversed(lines):
        if line.get("id") == request.get("id"):
            return line
    return lines[-1]


def test_nonzero_exit_code_produces_error_stop_reason():
    """H01 / F01: nonzero exit must always be error regardless of stdout content."""
    mock_proc = subprocess.CompletedProcess(
        args=["mock_binary"],
        returncode=7,
        stdout="failed command partial output",
        stderr="detailed separate error description",
    )
    req = {
        "jsonrpc": "2.0",
        "id": 101,
        "method": "session/prompt",
        "params": {"sessionId": "sess_test", "prompt": [{"type": "text", "text": "do something"}]},
    }

    resp = _run_single_request("codex", req, mock_proc)
    result = resp.get("result", {})

    assert result.get("stopReason") == "error", "Nonzero exit code must yield stopReason='error'"
    assert result.get("exitCode") == 7, "exitCode must be preserved"
    assert "detailed separate error description" in result.get("stderr", "")
    assert "failed command partial output" in result.get("stdout", "")
    # Check output preserves error information
    output = result.get("output", "")
    assert "detailed separate error description" in output
    assert "failed command partial output" in output


def test_timeout_produces_error_stop_reason():
    """H01: Timeout must yield stopReason='error'."""
    exc = subprocess.TimeoutExpired(cmd=["mock_binary"], timeout=90)
    req = {
        "jsonrpc": "2.0",
        "id": 102,
        "method": "session/prompt",
        "params": {"sessionId": "sess_test", "prompt": "test timeout"},
    }

    resp = _run_single_request("cursor", req, exc)
    result = resp.get("result", {})

    assert result.get("stopReason") == "error"
    assert "timed out" in result.get("output", "").lower()


def test_structured_is_error_produces_error():
    """H01: Structured error in stdout must yield stopReason='error' even with exit code 0."""
    structured_error = json.dumps({"is_error": True, "message": "internal model refusal"})
    mock_proc = subprocess.CompletedProcess(
        args=["mock_binary"],
        returncode=0,
        stdout=structured_error,
        stderr="",
    )
    req = {
        "jsonrpc": "2.0",
        "id": 103,
        "method": "session/prompt",
        "params": {"sessionId": "sess_test", "prompt": "test structured error"},
    }

    resp = _run_single_request("codex", req, mock_proc)
    result = resp.get("result", {})

    assert result.get("stopReason") == "error"
    assert result.get("exitCode") == 0


def test_successful_zero_exit_code_produces_end_turn():
    """Normal success produces end_turn."""
    mock_proc = subprocess.CompletedProcess(
        args=["mock_binary"],
        returncode=0,
        stdout="clean completion text",
        stderr="",
    )
    req = {
        "jsonrpc": "2.0",
        "id": 104,
        "method": "session/prompt",
        "params": {"sessionId": "sess_test", "prompt": "normal run"},
    }

    resp = _run_single_request("codex", req, mock_proc)
    result = resp.get("result", {})

    assert result.get("stopReason") == "end_turn"
    assert result.get("exitCode") == 0
    assert result.get("output") == "clean completion text"
