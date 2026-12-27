"""Regression tests for operator cross-root context injection and ignored file filtering."""

from __future__ import annotations

import subprocess
from pathlib import Path

from agent_mesh.acp_contract_guard import _WT_WALK_SKIP_DIRS, _filter_git_ignored
from agent_mesh.router_bus_mcp_bridge import RouterBusMcpStdioBridge
from agent_mesh.runtime_config import RuntimeConfig


def _operator_bridge(repo_a: Path, state_dir: Path) -> RouterBusMcpStdioBridge:
    cfg = RuntimeConfig(workspace=repo_a, state_dir=state_dir, role="operator", leaf=False)
    return RouterBusMcpStdioBridge(runtime_config=cfg)


def test_operator_skips_default_worktree_for_explicit_workspace(tmp_path: Path) -> None:
    repo_a = tmp_path / "repo_a"
    repo_b = tmp_path / "repo_b"
    state = tmp_path / "state"
    for d in (repo_a, repo_b, state):
        d.mkdir()
    bridge = _operator_bridge(repo_a, state)

    direct = bridge._inject_session_context({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "code_test_runner",
            "arguments": {"path": "tests/t.py", "workspace": str(repo_b)},
        },
    })
    assert "worktree_path" not in direct["params"]["_meta"]
    assert "workspace_id" not in direct["params"]["_meta"]
    assert direct["params"]["_meta"]["correlation_id"].startswith("bridge-")

    invoked = bridge._inject_session_context({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "mesh_invoke",
            "arguments": {
                "canonical_id": "code.tests.run",
                "arguments": {"path": "t.py", "workspace": str(repo_b)},
            },
        },
    })
    assert "worktree_path" not in invoked["params"]["_meta"]
    assert "workspace_id" not in invoked["params"]["_meta"]


def test_operator_skips_default_worktree_for_external_abs_paths_only(tmp_path: Path) -> None:
    repo_a = tmp_path / "repo_a"
    repo_b = tmp_path / "repo_b"
    state = tmp_path / "state"
    for d in (repo_a, repo_b, state):
        d.mkdir()
    bridge = _operator_bridge(repo_a, state)

    for tool, args in (
        ("code_slicer", {"path": str(repo_b / "mod.py")}),
        ("universal_code_search", {"path": str(repo_b)}),
        ("router_ast_search", {"path": str(repo_b / "mod.py"), "query": "overview"}),
        ("mesh_invoke", {"canonical_id": "code.source.slice", "arguments": {"path": str(repo_b / "mod.py")}}),
    ):
        meta = bridge._inject_session_context({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": tool, "arguments": args},
        })["params"]["_meta"]
        assert "worktree_path" not in meta, f"{tool} unexpectedly got worktree_path"
        assert "workspace_id" not in meta, f"{tool} unexpectedly got workspace_id"

    for args in (
        {"path": "a.py"},
        {"path": str(repo_a / "a.py")},
    ):
        meta = bridge._inject_session_context({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "code_slicer", "arguments": args},
        })["params"]["_meta"]
        assert meta["worktree_path"] == str(repo_a.resolve())
        assert meta["workspace_id"] == repo_a.name


def test_worker_keeps_pinned_worktree_even_with_external_paths(tmp_path: Path) -> None:
    repo_a = tmp_path / "repo_a"
    wt = repo_a / ".worktrees" / "T_1"
    repo_b = tmp_path / "repo_b"
    state = tmp_path / "state"
    for d in (repo_a, wt, repo_b, state):
        d.mkdir(parents=True)

    worker_cfg = RuntimeConfig(workspace=wt, state_dir=state, role="worker", leaf=True)
    bridge = RouterBusMcpStdioBridge(runtime_config=worker_cfg, worktree_path=wt)

    for tool, args in (
        ("code_test_runner", {"path": "tests/t.py", "workspace": str(repo_b)}),
        ("code_slicer", {"path": str(repo_b / "mod.py")}),
    ):
        meta = bridge._inject_session_context({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": tool, "arguments": args},
        })["params"]["_meta"]
        assert meta["worktree_path"] == str(wt.resolve())
        assert meta["workspace_id"] == wt.name


def test_filter_git_ignored_and_skip_dirs(tmp_path: Path) -> None:
    assert ".tmp" in _WT_WALK_SKIP_DIRS
    assert ".pyinstaller_cache" in _WT_WALK_SKIP_DIRS

    plain = tmp_path / "plain"
    plain.mkdir()
    sample = ["a.py", "build/out.bin", "app.log"]
    assert _filter_git_ignored(plain, sample) == sample

    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    (repo / ".gitignore").write_text("build/\ndist/\n*.log\n", encoding="utf-8")
    (repo / "src").mkdir()
    (repo / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "build").mkdir()
    (repo / "build" / "temp.o").write_bytes(b"0")
    (repo / "dist").mkdir()
    (repo / "dist" / "app.exe").write_bytes(b"0")
    (repo / "run.log").write_text("ok\n", encoding="utf-8")

    filtered = _filter_git_ignored(
        repo,
        ["src/app.py", "build/temp.o", "dist/app.exe", "run.log"],
    )
    assert filtered == ["src/app.py"]
