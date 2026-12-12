"""Explicit per-workspace trust and configurable bounded leaf timeouts."""
import io
import json
import subprocess
import sys
from unittest.mock import patch

import pytest

from agent_mesh.acp_headless_adapter import main, run_adapter


def _acp_frames(prompt: str, req_id: int = 10) -> str:
    return "\n".join(
        json.dumps(frame)
        for frame in (
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": 1}},
            {"jsonrpc": "2.0", "id": 2, "method": "session/new", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "session/prompt",
                "params": {"sessionId": "sess_cursor_sesshex", "prompt": prompt},
            },
        )
    ) + "\n"


def invoke_cursor(**options):
    output = io.StringIO()
    proc = subprocess.CompletedProcess([], 0, 'ok', '')
    with patch("agent_mesh.acp_headless_adapter.secrets.token_hex", return_value="sesshex"), \
         patch.object(sys, 'stdin', io.StringIO(_acp_frames('read only'))), \
         patch.object(sys, 'stdout', output), \
         patch('subprocess.run', return_value=proc) as run:
        run_adapter('cursor', **options)
    return run.call_args


def test_cursor_trust_is_disabled_by_default():
    call = invoke_cursor()
    assert '--trust' not in call.args[0]
    assert call.kwargs['timeout'] == 90
    assert call.args[0][-1] == 'read only'


def test_cursor_explicit_trust_is_exact_workspace_and_read_only_mode(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    call = invoke_cursor(trust_workspace=tmp_path, cli_timeout_s=175.5)
    argv = call.args[0]
    assert argv[argv.index('--mode') + 1] == 'plan'
    assert argv.count('--trust') == 1
    assert argv[-1] == 'read only'
    assert call.kwargs['timeout'] == 175.5


def test_trust_refuses_other_workspace_or_agent(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    other = tmp_path / 'other'
    other.mkdir()
    with pytest.raises(ValueError, match='workspace'):
        run_adapter('cursor', trust_workspace=other)
    with pytest.raises(ValueError, match='workspace'):
        run_adapter('codex', trust_workspace=tmp_path)


@pytest.mark.parametrize('budget', [0, -1, float('nan'), float('inf'), True])
def test_invalid_timeout_is_rejected_before_dispatch(budget):
    with pytest.raises(ValueError, match='timeout'):
        run_adapter('cursor', cli_timeout_s=budget)


def test_parser_forwards_explicit_trust_and_timeout(tmp_path):
    with patch('agent_mesh.acp_headless_adapter.run_adapter', return_value=0) as run:
        assert main(['--agent', 'cursor', '--trust-workspace', str(tmp_path),
                     '--cli-timeout-s', '210']) == 0
    assert run.call_args.kwargs == {'trust_workspace': tmp_path, 'cli_timeout_s': 210.0}


def test_timeout_partial_byte_streams_remain_json_serializable():
    output = io.StringIO()
    error = subprocess.TimeoutExpired(['leaf'], 3, output=b'partial output', stderr=b'partial error')
    with patch("agent_mesh.acp_headless_adapter.secrets.token_hex", return_value="sesshex"), \
         patch.object(sys, 'stdin', io.StringIO(_acp_frames('bounded request', req_id=7))), \
         patch.object(sys, 'stdout', output), \
         patch('subprocess.run', side_effect=error):
        run_adapter('cursor', cli_timeout_s=3)
    result = json.loads(output.getvalue().splitlines()[-1])['result']
    assert result['stopReason'] == 'error'
    assert result['stdout'] == 'partial output'
    assert result['stderr'] == 'partial error'
