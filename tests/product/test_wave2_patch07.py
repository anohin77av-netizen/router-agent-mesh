import json
import os

import pytest

from agent_mesh.a2a_mk4_gateway import MK4A2AGateway
from agent_mesh.allowed_roots import load_allowed_roots_file
from agent_mesh.bus_config import ScopedTokenRegistry
from agent_mesh.gemini_mcp_ingress import GeminiMcpIngress
from agent_mesh.handoff_adapter import HandoffAdapter


@pytest.fixture
def setup(tmp_path, monkeypatch):
    root, extra = tmp_path / "main", tmp_path / "second"
    root.mkdir()
    extra.mkdir()
    file = tmp_path / "roots.json"
    file.write_text(json.dumps({"allowed_roots": [str(extra)]}), encoding="utf-8")
    monkeypatch.setenv("ADDITIONAL_PROJECT_ROOTS", "")
    monkeypatch.setenv("ROUTER_ALLOWED_ROOTS_FILE", str(file))
    reg = ScopedTokenRegistry({"operator": "test-op"})
    gw = MK4A2AGateway(None, repo_root=root, state_dir=tmp_path / "state", token_registry=reg)
    ingress = GeminiMcpIngress(HandoffAdapter(workspace=root, state_dir=tmp_path / "state"), token_registry=reg)
    return root, extra.resolve(), file, gw, ingress


def test_bom_file(setup):
    _, extra, file, _, _ = setup
    file.write_bytes(b"\xef\xbb\xbf" + file.read_bytes())
    assert load_allowed_roots_file(file) == (extra,)


def test_same_extra_root_visible_to_ingress(setup):
    _, extra, _, gw, ingress = setup
    assert gw._validate_cwd(str(extra)) == extra
    assert extra in ingress._allowed_workspace_roots()


@pytest.mark.skipif(os.name == "nt", reason="No live desktop interaction")
def test_unavailable_chatgpt(setup):
    root, _, _, _, ingress = setup
    wt = root / ".worktrees" / "test"
    wt.mkdir(parents=True)
    args = dict(workspace_id="test", worktree_path=str(wt), target_rel_path="test.py",
                prompt="Return a constant", app="chatgpt")
    res = ingress.handle_rpc(dict(jsonrpc="2.0", id=1, method="tools/call",
        params=dict(name="desktop_author_to_worktree", arguments=args)), authorization="Bearer test-op")
    assert not (wt / "test.py").exists()
    assert res["error"]["data"]["error_code"] == "CHATGPT_UNAVAILABLE"


def test_explicit_write_only(setup, monkeypatch):
    _, extra, _, gw, ingress = setup
    wt = extra / ".worktrees" / "T_demo"
    wt.mkdir(parents=True)
    assert extra not in gw._allowed_workspace_roots(explicit_env_only=True)
    with pytest.raises(PermissionError):
        ingress._resolve_safe_worktree_root(str(wt))
    monkeypatch.setenv("ADDITIONAL_PROJECT_ROOTS", str(extra))
    assert extra in gw._allowed_workspace_roots(explicit_env_only=True)
    assert ingress._resolve_safe_worktree_root(str(wt)) == wt


def test_invalid_config_and_legacy_paths(setup):
    _, extra, file, _, _ = setup
    file.write_bytes(b"\xff" + str(extra).encode())
    assert load_allowed_roots_file(file) == ()
    file.write_text("[\n" + str(extra), encoding="utf-8")
    assert load_allowed_roots_file(file) == ()
    file.write_text("# legacy\n" + str(extra), encoding="utf-8")
    assert load_allowed_roots_file(file) == (extra,)


def test_parent_opt_in(tmp_path, monkeypatch):
    from agent_mesh.allowed_roots import resolve_extra_allowed_roots as roots

    primary = tmp_path / "Projects" / "repo"
    primary.mkdir(parents=True)
    monkeypatch.setenv("ROUTER_ALLOWED_ROOTS_FILE", str(tmp_path / "missing"))
    for name in ("ADDITIONAL_PROJECT_ROOTS", "ROUTER_ENABLE_DEFAULT_PROJECTS_ROOT",
                 "ROUTER_DISABLE_DEFAULT_PROJECTS_ROOT", "PYTEST_CURRENT_TEST"):
        monkeypatch.delenv(name, raising=False)
    assert roots(primary) == ()
    monkeypatch.setenv("ROUTER_ENABLE_DEFAULT_PROJECTS_ROOT", "1")
    assert roots(primary) == (primary.parent.resolve(),)
    assert roots(primary, explicit_env_only=True) == ()
    monkeypatch.setenv("ROUTER_DISABLE_DEFAULT_PROJECTS_ROOT", "1")
    assert roots(primary) == ()


@pytest.mark.parametrize("value", [-1, True, float("nan"), float("inf"), "120"])
def test_invalid_waits(value):
    from agent_mesh.gateway.cli_options import wait_any_timeout

    with pytest.raises(ValueError):
        wait_any_timeout(value)


def test_gateway_clamps_wait(setup):
    from agent_mesh.gateway.cli_options import wait_any_timeout

    assert [wait_any_timeout(x) for x in (None, 0, 0.5, 120, 250)] == [30, 0, 0.5, 120, 120]
    _, _, _, gw, _ = setup
    result = gw._rpc_tasks_wait_any(req_id=2, params={"task_ids": ["unit"], "timeout_s": 250},
                                    role="operator", scopes=frozenset({"task:get"}), max_depth=1, caller="operator", hop_depth=0)
    assert result.get("result", {}).get("unknown") == ["unit"], result
