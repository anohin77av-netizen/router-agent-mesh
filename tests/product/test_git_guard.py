"""Defensive checks with benign fixtures. Never install or execute repository commands."""
from __future__ import annotations

import ast
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from agent_mesh import safe_git, worker_access
from agent_mesh.adapters.worktree_verifier import _git as verifier_git
from agent_mesh.gdrive_inbox_exchange import _git_info
from agent_mesh.hooks import readonly_manifest as manifest
from agent_mesh.hooks.contract_models import ContractHookRejection
from agent_mesh.hooks.dispatch_lifecycle import _diff_worktree_snapshots
from agent_mesh.safe_git import git_command, linked_gitdir
from agent_mesh.worktree_isolation import GitWorktreeManager
from tests.product.test_readonly_post_run_guard import _init_repo, _make_hook, _ro_payload, _run


@pytest.mark.parametrize("source,role,modular", [
    ("metadata", "operator", True), ("arguments", "operator", True),
    ("outside", "operator", True), ("outside", "operator", False),
    ("metadata", "worker", True), ("payload", "operator", False),
    ("conflict", "operator", True),
])
def test_unassigned_path_never_launches_git(tmp_path, source, role, modular):
    repo = _init_repo(tmp_path, dirty=False)
    hook, _ = _make_hook(tmp_path, repo)
    hook.modular_adapters_enabled = modular
    path = (tmp_path if source == "outside" else repo) / "other"
    path.mkdir()
    payload, metadata = _ro_payload(), {}
    if source in {"arguments", "conflict"}:
        payload["arguments"]["workspace"] = str(path)
        if source == "conflict":
            metadata["worktree_path"] = str(repo)
    elif source == "payload":
        payload["worktree_path"] = str(path)
    else:
        metadata["worktree_path"] = str(path)
    with patch("subprocess.run") as spy, pytest.raises(ContractHookRejection) as exc:
        hook.before_dispatch(task_id="guard-case", payload=payload, metadata=metadata,
                             request_sha256="e"*64, canonical_payload_bytes=64, role=role,
                             scopes=(), caller="op-1", hop_depth=0, modular_call=modular)
    assert exc.value.code == "WORKTREE_SCOPE_FORBIDDEN"
    spy.assert_not_called()


@pytest.mark.parametrize("name", [".env", "build/file", ".git/hooks/example", ".git/config", "empty"])
def test_hidden_delta_fails_without_git(tmp_path, name):
    repo = _init_repo(tmp_path, dirty=False)
    hook, _ = _make_hook(tmp_path, repo)
    (repo / ".gitignore").write_text(".env\nbuild/\n")
    target = repo / name
    target.parent.mkdir(exist_ok=True)
    if name not in {".git/config", "empty"}:
        target.write_bytes(b"old")

    def change():
        if name == "empty":
            target.mkdir()
            return
        before = target.stat()
        target.write_bytes(b"new" if name != ".git/config" else target.read_bytes() + b"\n")
        os.utime(target, ns=(before.st_atime_ns, before.st_mtime_ns))

    with patch("subprocess.run") as spy:
        _, result = _run(hook, repo, payload=_ro_payload(), modular=True, rogue=change)
    spy.assert_not_called()
    assert result.acceptance_state == "REJECTED_VERIFICATION"
    assert name in result.shadow_diff["anomaly_filter"]["changed_files"]


def test_limits_never_fall_back(tmp_path, monkeypatch):
    repo = _init_repo(tmp_path, dirty=False)
    hook, _ = _make_hook(tmp_path, repo)
    # Model a single coarse clock tick without changing clocks used by the gateway.
    monkeypatch.setattr(manifest, "time", SimpleNamespace(monotonic=lambda: 17.0))
    with patch("subprocess.run") as spy:
        with monkeypatch.context() as m:
            m.setattr(manifest, "MAX_ENTRIES", 1)
            with pytest.raises(ContractHookRejection) as exc:
                _run(hook, repo, payload=_ro_payload(), modular=True)
            assert exc.value.code == "WORKTREE_SNAPSHOT_UNAVAILABLE"
        _, result = _run(hook, repo, payload=_ro_payload(), modular=True,
                         rogue=lambda: monkeypatch.setattr(manifest, "MAX_SECONDS", 0))
    spy.assert_not_called()
    assert result.acceptance_state == "REJECTED_VERIFICATION"
    assert "<snapshot-unavailable>" in result.shadow_diff["anomaly_filter"]["changed_files"]


def test_external_link_not_followed(tmp_path):
    repo = _init_repo(tmp_path, dirty=False)
    external = tmp_path / "outside"
    external.mkdir()
    try:
        (repo / "link").symlink_to(external, target_is_directory=True)
    except OSError:
        pytest.skip("symlink creation unavailable")
    before = manifest.snapshot(str(repo))
    (external / "file").touch()
    assert before and before == manifest.snapshot(str(repo))


@pytest.mark.parametrize("header", ['[filter "fixture"]', '[include]', '[includeIf "gitdir:./"]'])
def test_reject_unsafe_config_before_launch(tmp_path, header):
    repo = _init_repo(tmp_path, dirty=False)
    with (repo / ".git/config").open("a") as out:
        out.write("\n" + header + "\n")
    with patch("subprocess.run") as spy:
        with pytest.raises(ValueError):
            verifier_git(repo, "status")
        with pytest.raises(ValueError):
            _git_info(repo)
    spy.assert_not_called()


def test_linked_lifecycle_and_environment(tmp_path, monkeypatch):
    repo = _init_repo(tmp_path, dirty=False)
    manager = GitWorktreeManager(repo)
    monkeypatch.setenv("GUARD_TEST_SECRET", "fixture")
    monkeypatch.setenv("GIT_CONFIG_COUNT", "0")
    hook, flt = _make_hook(tmp_path, repo)
    safe_git._user_flags.cache_clear()
    try:
        with patch("subprocess.run", wraps=subprocess.run) as spy:
            wt = manager.create_task_worktree(agent="qa", task_id="one")
            private = linked_gitdir(wt.path)
            assert private.parent == repo / ".git/worktrees"
            before = manifest.snapshot(str(wt.path))
            (private / "note").touch()
            (repo / ".git/hooks/example").touch()
            after = manifest.snapshot(str(wt.path))
            assert before and after
            assert set(_diff_worktree_snapshots(before, after)) == {".git/worktree/note", ".git/hooks/example"}
            _, res = _run(hook, wt.path, payload=_ro_payload(), modular=True)
            assert res.acceptance_state == "ACCEPTED"
            (wt.path / "mod.py").write_text("x = 5\n")
            assert _git_info(wt.path)["git_status"]
            assert verifier_git(wt.path, "rev-parse", "HEAD")
            pairs, diff, errors = flt._discover_git_changes(wt.path, tmp_path / "refs")
            assert pairs and diff and not errors
            assert "x = 5" in manager.capture_diff_artifact(wt)["patch"]
            manager.cleanup_worktree(wt)
            assert not wt.path.exists()
    finally:
        safe_git._user_flags.cache_clear()
    config_calls = 0
    repo_calls = 0
    for call in spy.call_args_list:
        cmd, env = call.args[0], call.kwargs["env"]
        assert "GUARD_TEST_SECRET" not in env and "GIT_CONFIG_COUNT" not in env
        assert {"core.fsmonitor=false", f"core.hooksPath={os.devnull}", "protocol.allow=never"} <= set(cmd)
        if "config" in cmd and ("--global" in cmd or "--system" in cmd):
            config_calls += 1
            assert call.kwargs.get("cwd") == os.path.abspath(os.sep)
            assert call.kwargs.get("stdin") == subprocess.DEVNULL
            assert "--get" in cmd and cmd[-1] in {"core.excludesFile", "core.autocrlf", "core.eol"}
            if "--global" in cmd:
                assert env["GIT_CONFIG_NOSYSTEM"] == "1"
            else:
                assert env["GIT_CONFIG_GLOBAL"] == os.devnull
        else:
            repo_calls += 1
            assert env["GIT_CONFIG_NOSYSTEM"] == "1" and env["GIT_CONFIG_GLOBAL"] == os.devnull
            assert any(a.startswith("--git-dir=") for a in cmd)
            assert any(a.startswith("--work-tree=") for a in cmd)
            if "diff" in cmd or "show" in cmd:
                assert {"--no-ext-diff", "--no-textconv", "--ignore-submodules=all"} <= set(cmd)
    assert repo_calls >= 5
    assert config_calls >= 1


def test_fake_registration_refused(tmp_path):
    repo = _init_repo(tmp_path, dirty=False)
    folder = repo / ".worktrees" / "unregistered"
    (folder / ".git").mkdir(parents=True)
    (folder / ".git/config").touch()
    with pytest.raises(ValueError):
        git_command(folder, "status")


@pytest.mark.parametrize("writable,expected", [(True, "unknown"), (False, "absent")])
def test_missing_files_require_protected_parent(tmp_path, monkeypatch, writable, expected):
    repo = _init_repo(tmp_path, dirty=False)
    state = tmp_path / "state"
    state.mkdir()
    monkeypatch.setattr(worker_access, "_can_change", lambda path: writable)
    result = worker_access.inspect(repo, state, state / "allowed_roots.json")
    assert result["roots"] == result["tokens"] == result["worktrees"] == expected


def test_git_invocation_inventory():
    root = Path(__file__).resolve().parents[2] / "agent_mesh"
    found = []
    for path in root.rglob("*.py"):
        if path == root / "safe_git.py":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8-sig"))
        for node in ast.walk(tree):
            if isinstance(node, (ast.List, ast.Tuple)) and node.elts:
                first = node.elts[0]
                if isinstance(first, ast.Constant) and first.value in ("git", "git.exe"):
                    found.append((str(path.relative_to(root)), node.lineno))
    assert not found


def test_supervised_git_starts_with_clean_environment(tmp_path, monkeypatch):
    import json
    from unittest.mock import Mock
    from agent_mesh.qwen_detach_spawn import _wait

    repo = _init_repo(tmp_path, dirty=False)
    monkeypatch.setenv("GUARD_TEST_SECRET", "fixture")
    supervisor = Mock()
    supervisor.execute.return_value = SimpleNamespace(exit_code=0)
    GitWorktreeManager(repo, supervisor).create_task_worktree(agent="qa", task_id="test")
    args = supervisor.execute.call_args
    kwargs = args.kwargs
    assert kwargs["clean_env"] and "GUARD_TEST_SECRET" not in kwargs["extra_env"]
    cfg = {"argv": args.args[0], "env": kwargs["extra_env"], "clean_env": True}
    (tmp_path / "spawn_argv.json").write_text(json.dumps(cfg))
    with patch("subprocess.Popen") as popen:
        popen.return_value.wait.return_value = 0
        assert _wait(tmp_path) == 0
        assert popen.call_args.kwargs["env"] == cfg["env"]


def test_disappearing_db_requires_denied_parent(tmp_path, monkeypatch):
    repo = _init_repo(tmp_path, dirty=False)
    state = tmp_path / "store"
    state.mkdir()
    original = Path.iterdir
    monkeypatch.setattr(Path, "iterdir", lambda p: iter([state / "old.db-wal"]) if p == state else original(p))
    monkeypatch.setattr(worker_access, "_can_change", lambda p: False)
    assert worker_access.inspect(repo, state, state / "roots")["database_0"] == "absent"
    monkeypatch.setattr(worker_access, "_can_change", lambda p: p == state)
    assert worker_access.inspect(repo, state, state / "roots")["database_0"] == "unknown"

@pytest.mark.parametrize("budget", [0.0, -1.0, float("nan"), float("inf")])
def test_invalid_snapshot_budget_does_no_io(tmp_path, monkeypatch, budget):
    monkeypatch.setattr(manifest, "MAX_SECONDS", budget)
    with patch.object(manifest, "Path", side_effect=AssertionError("unexpected filesystem access")):
        assert manifest.snapshot(str(tmp_path)) is None


@pytest.mark.parametrize("ticks,expected", [
    ([10, 11], False),  # first directory
    ([10, 10, 11], False),  # after traversal
    ([10, 10, 10, 11], False),  # immediately before return
    ([10, 10, 10, 10.99], True),
])
def test_snapshot_deadline_is_exclusive(tmp_path, monkeypatch, ticks, expected):
    clock = iter(ticks)
    monkeypatch.setattr(manifest, "time", SimpleNamespace(monotonic=lambda: next(clock)))
    monkeypatch.setattr(manifest, "MAX_SECONDS", 1.0)
    assert (manifest.snapshot(str(tmp_path)) is not None) is expected


def test_readonly_subdir_inside_extra_allowed_root_accepted(tmp_path, monkeypatch):
    repo = _init_repo(tmp_path, dirty=False)
    extra_root = tmp_path / "projects"
    subdir = extra_root / "TZ_Doors_677"
    subdir.mkdir(parents=True)
    (subdir / "doc.txt").write_text("hello\n", encoding="utf-8")
    monkeypatch.setenv("ADDITIONAL_PROJECT_ROOTS", str(extra_root))
    hook, flt = _make_hook(tmp_path, repo)
    payload = {"skill": "delegate_acp_session", "read_only": True, "worktree_path": str(subdir)}
    with patch("subprocess.run") as spy, patch.object(flt, "evaluate", wraps=flt.evaluate) as ev:
        ctx, res = _run(hook, subdir, payload=payload, modular=False)
    spy.assert_not_called()
    assert ev.call_count == 0
    assert ctx.pre_worktree_snapshot is not None
    assert ctx.pre_worktree_snapshot[1] == "manifest-v1"
    assert res.task_state == "ACCEPTED"
    assert res.acceptance_state == "ACCEPTED"


def test_readonly_subdir_rejects_write_dotgit_traversal_and_links(tmp_path, monkeypatch):
    repo = _init_repo(tmp_path, dirty=False)
    extra_root = tmp_path / "projects"
    subdir = extra_root / "TZ_Doors_677"
    dotgit = subdir / ".git"
    wt_fake = extra_root / ".worktrees" / "fake"
    outside = tmp_path / "outside_target"
    for p in (dotgit, wt_fake, outside):
        p.mkdir(parents=True)
    monkeypatch.setenv("ADDITIONAL_PROJECT_ROOTS", str(extra_root))
    hook, _ = _make_hook(tmp_path, repo)

    def _call(worktree: str, *, read_only: bool = True) -> None:
        payload = {"skill": "delegate_acp_session", "read_only": read_only, "worktree_path": worktree}
        with pytest.raises(ContractHookRejection) as exc:
            hook.before_dispatch(
                task_id=f"sub-deny-{abs(hash((worktree, read_only))) % 10**8}",
                payload=payload,
                metadata={"worktree_path": worktree},
                request_sha256="e" * 64,
                canonical_payload_bytes=64,
                role="operator",
                scopes=(),
                caller="op-1",
                hop_depth=0,
                modular_call=False,
            )
        assert exc.value.code == "WORKTREE_SCOPE_FORBIDDEN"

    _call(str(subdir), read_only=False)
    _call(str(dotgit), read_only=True)
    _call(str(wt_fake), read_only=True)
    _call(str(extra_root / "x" / ".." / "TZ_Doors_677"), read_only=True)

    link_path = extra_root / "junction_to_outside"
    if os.name == "nt":
        subprocess.run(
            ["cmd.exe", "/d", "/c", "mklink", "/J", str(link_path), str(outside)],
            check=True,
            capture_output=True,
        )
        try:
            _call(str(link_path), read_only=True)
        finally:
            link_path.rmdir()
    else:
        link_path.symlink_to(outside, target_is_directory=True)
        _call(str(link_path), read_only=True)


def test_user_flags_cold_start_uses_clean_env(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    (home / "global_ignore").write_text("*.secret\n", encoding="utf-8")
    (home / ".gitconfig").write_text(
        f"[core]\n\texcludesFile = {(home / 'global_ignore').as_posix()}\n\tautocrlf = true\n",
        encoding="utf-8",
    )
    decoy = {
        "GUARD_TEST_SECRET": "fixture",
        "OPENAI_API_KEY": "sk-test-never-leak",
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "core.autocrlf",
        "GIT_CONFIG_VALUE_0": "false",
        "GIT_DIR": str(tmp_path / "poison"),
    }
    # Restoring an empty GIT_CONFIG_VALUE_0 via putenv can remove it from
    # the native Windows environment inherited by later Git subprocesses.
    ambient = dict(os.environ, HOME=str(home), USERPROFILE=str(home), **decoy)
    ambient.pop("XDG_CONFIG_HOME", None)
    monkeypatch.setattr(safe_git, "os", SimpleNamespace(**{**vars(os), "environ": ambient}))
    allowed = {
        "PATH", "SYSTEMROOT", "WINDIR", "PROGRAMDATA", "HOMEDRIVE", "HOMEPATH",
        "HOME", "USERPROFILE", "XDG_CONFIG_HOME",
        "GIT_ATTR_NOSYSTEM", "GIT_OPTIONAL_LOCKS", "GIT_TERMINAL_PROMPT",
        "GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_GLOBAL", "LC_ALL",
    }
    safe_git._user_flags.cache_clear()
    try:
        with patch("subprocess.run", wraps=subprocess.run) as spy:
            flags = safe_git.user_flags()
    finally:
        safe_git._user_flags.cache_clear()
    assert spy.call_count >= 1
    assert "core.autocrlf=true" in flags
    assert any(
        f.startswith("core.excludesFile=") and Path(f.split("=", 1)[1]).name == "global_ignore"
        for f in flags
    )
    for call in spy.call_args_list:
        env = call.kwargs["env"]
        assert not (set(decoy) & set(env))
        assert set(env.keys()) <= allowed
