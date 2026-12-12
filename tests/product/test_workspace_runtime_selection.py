import pytest

from agent_mesh import cli
from agent_mesh.runtime_config import RuntimeConfig


def test_cli_and_protocol_choose_same_default(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    for name in ['MESH_STATE_DIR', 'MESH_WORKSPACE', 'ROUTER_V6_STATE_DIR']:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv('LOCALAPPDATA', str(tmp_path.parent / 'private-runtime-base'))
    cfg = RuntimeConfig.from_env(workspace=tmp_path)
    assert cli.default_state_dir() == cfg.state_dir


def test_flags_before_subcommand_are_not_silently_dropped(tmp_path):
    ns = cli.build_parser().parse_args(['--workspace', str(tmp_path), '--state-dir', str(tmp_path.parent / 'state'), 'status'])
    assert ns.workspace == str(tmp_path)
    assert ns.state_dir == str(tmp_path.parent / 'state')


def test_env_and_explicit_selection_and_binding(tmp_path):
    from agent_mesh.workspace_runtime import bind_runtime, resolve_runtime_paths
    workspace = tmp_path / 'workspace'
    workspace.mkdir()
    other = tmp_path / 'other'
    other.mkdir()
    state = tmp_path / 'state'
    paths = resolve_runtime_paths(environ={'MESH_WORKSPACE': str(workspace), 'MESH_STATE_DIR': str(state)})
    assert paths.workspace == workspace
    assert paths.state_dir == state
    assert not state.exists(), 'resolution is side-effect-free'
    bind_runtime(paths)
    assert resolve_runtime_paths(state_dir=state, environ={}).workspace == workspace
    with pytest.raises(ValueError, match='bound'):
        resolve_runtime_paths(workspace=other, state_dir=state, environ={})
    with pytest.raises(ValueError, match='outside'):
        resolve_runtime_paths(workspace=workspace, state_dir=workspace / 'state', environ={})


def test_invalid_init_does_not_create_inside_workspace(tmp_path):
    ws = tmp_path / 'workspace'
    ws.mkdir()
    bad = ws / 'state'
    assert cli.main(['init', '--workspace', str(ws), '--state-dir', str(bad)]) != 0
    assert not bad.exists()


def test_inspector_requires_initialized_runtime_instead_of_empty_fallback(tmp_path):
    ws = tmp_path / 'workspace'
    ws.mkdir()
    state = tmp_path / 'never-initialized'
    assert cli.main(['inspector', '--workspace', str(ws), '--state-dir', str(state)]) != 0
    assert not state.exists()


def test_profiles_distinguish_emulated_and_native_capabilities():
    from agent_mesh.agent_profiles import get_default_profiles
    profiles = get_default_profiles()
    for name in ['cursor', 'codex']:
        caps = profiles[name].observed_capabilities
        assert caps['native_acp'] is False
        assert caps['native_conversation_continuation'] is False
        assert caps['permission_callbacks'] is False
        assert caps['fs_tools'] is False
        assert caps['terminal'] is False
        assert caps['emulated_acp'] is True


def test_init_conflict_preserves_credentials(tmp_path):
    ws = tmp_path / 'workspace'
    ws.mkdir()
    state = tmp_path / 'state'
    assert cli.main(['init', '--workspace', str(ws), '--state-dir', str(state)]) == 0
    token = (state / 'credentials/observer.token').read_bytes()
    other = tmp_path / 'other'
    other.mkdir()
    assert cli.main(['init', '--workspace', str(other), '--state-dir', str(state), '--force']) != 0
    assert (state / 'credentials/observer.token').read_bytes() == token


def test_exec_prints_transport_failure_reason(tmp_path, monkeypatch, capsys):
    from agent_mesh.qwen_shell_transport import QwenTransportResult
    import agent_mesh.workspace_runtime as runtime
    monkeypatch.setattr(runtime, 'execute_registered', lambda *a, **kw: (
        QwenTransportResult(1, b'', b'', {'transport_error': 'injected guardian startup failure'}), {}))
    assert cli.main(['exec', '--workspace', str(tmp_path), '--state-dir', str(tmp_path.parent / 'state'), '--', 'unused']) == 1
    assert 'injected guardian startup failure' in capsys.readouterr().err
