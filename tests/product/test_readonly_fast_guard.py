"""Tests for root worktree pruning, packed-ref HEAD tracking, and trusted_git_fast read-only guard."""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from agent_mesh.authority_bridge import InMemoryV7AuthorityStore, MeshV7AuthorityBridge
from agent_mesh.contracts.capability_catalog import CapabilityCatalog
from agent_mesh.contracts.execution_contracts import AuthorityMode
from agent_mesh.gateway_contract_hook import GatewayContractHook
from agent_mesh.hooks import readonly_manifest as manifest
from agent_mesh.hooks.dispatch_lifecycle import _diff_worktree_snapshots
from agent_mesh.pipeline_anomaly_filter import PostRunEgressFilter
from agent_mesh.safe_git import linked_gitdir
from agent_mesh.storage.ledger_init import ExecutionLedgerStore
from agent_mesh.worktree_isolation import GitWorktreeManager
from tests.product.test_readonly_post_run_guard import _git, _init_repo
from tests.product.test_stage3_zero_ceremony import _make_record

_SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "additionalProperties": False,
    "required": ["path"],
    "properties": {"path": {"type": "string"}, "workspace": {"type": "string"}},
}


def _make_fast_hook(tmp_path: Path, repo: Path) -> tuple[GatewayContractHook, PostRunEgressFilter]:
    state = tmp_path / "state"
    state.mkdir(exist_ok=True)
    cat = CapabilityCatalog(
        catalog_version="3.0.0",
        records=(
            _make_record("code.universal.search", "universal_search", input_schema=_SCHEMA),
            _make_record("code.tests.run", "code_test_runner", input_schema=_SCHEMA),
            _make_record("ops.cli.agent_bridge", "cli_agent_bridge", input_schema=_SCHEMA),
        ),
    )
    ledger = ExecutionLedgerStore(state_dir=state, repo_root=repo, auto_init=True)
    bridge = MeshV7AuthorityBridge(mode=AuthorityMode.ENFORCE, v7_client=InMemoryV7AuthorityStore())
    hook = GatewayContractHook(
        catalog=cat,
        authority_bridge=bridge,
        ledger=ledger,
        reconcile_on_startup=False,
        strict_catalog=False,
    )
    hook.modular_adapters_enabled = True
    flt = PostRunEgressFilter(scripts_dir=tmp_path / "scripts", mode=AuthorityMode.ENFORCE)
    hook.post_run_filter = flt
    hook._default_stage3_post_run_filter = flt
    return hook, flt


def _dispatch(
    hook: GatewayContractHook,
    wt: Path,
    *,
    capability: str = "code.universal.search",
    role: str = "operator",
    hop_depth: int | None = 0,
    task_id: str = "task-fast-1",
    rogue=None,
):
    ctx = hook.before_dispatch(
        task_id=task_id,
        payload={"capability": capability, "arguments": {"path": "mod.py"}},
        metadata={"worktree_path": str(wt)},
        request_sha256="a" * 64,
        canonical_payload_bytes=64,
        role=role,
        scopes=(),
        caller="op-1",
        hop_depth=hop_depth,
        modular_call=True,
    )
    if rogue is not None:
        rogue()
    res = hook.after_dispatch(
        ctx,
        gateway_record={"cancel_requested": False, "outcome": "completed"},
        result_data={
            "exitCode": 0,
            "status": "ok",
            "execution": {"complete_tree": True, "cleanup_state": "NOT_APPLICABLE", "outcome": "completed"},
        },
        error=None,
    )
    assert res is not None
    return ctx, res


def test_root_snapshot_prunes_real_worktrees_and_git_worktrees(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, dirty=False)
    wt_other = repo / ".worktrees" / "wt_other"
    git_wt_other = repo / ".git" / "worktrees" / "wt_other"
    wt_other.mkdir(parents=True)
    git_wt_other.mkdir(parents=True)
    (wt_other / "a.txt").write_text("before\n", encoding="utf-8")
    (git_wt_other / "HEAD").write_text("ref: refs/heads/other\n", encoding="utf-8")

    before = manifest.snapshot(str(repo))
    assert before is not None
    assert before[1] == "manifest-v1"
    keys = dict(before[2])
    assert not any(k == ".worktrees" or k.startswith(".worktrees/") for k in keys)
    assert not any(k == ".git/worktrees" or k.startswith(".git/worktrees/") for k in keys)

    (wt_other / "a.txt").write_text("after\n", encoding="utf-8")
    (wt_other / "new.txt").write_text("concurrent\n", encoding="utf-8")
    (git_wt_other / "index").write_bytes(b"idx")

    after = manifest.snapshot(str(repo))
    assert after == before


def test_root_snapshot_does_not_prune_reparse_worktrees(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = _init_repo(tmp_path, dirty=False)
    wt_dir = repo / ".worktrees"
    wt_dir.mkdir()
    (wt_dir / "hidden.txt").write_text("secret\n", encoding="utf-8")
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    orig_lstat = Path.lstat

    def fake_lstat(self: Path, *args, **kwargs):
        st = orig_lstat(self, *args, **kwargs)
        if self == wt_dir:
            return SimpleNamespace(
                st_mode=st.st_mode,
                st_dev=st.st_dev,
                st_ino=st.st_ino,
                st_size=st.st_size,
                st_mtime_ns=st.st_mtime_ns,
                st_ctime_ns=st.st_ctime_ns,
                st_file_attributes=getattr(st, "st_file_attributes", 0) | reparse_flag,
            )
        return st

    monkeypatch.setattr(Path, "lstat", fake_lstat)
    snap = manifest.snapshot(str(repo))
    assert snap is not None
    rows = dict(snap[2])
    assert ".worktrees" in rows
    assert ":link:" in rows[".worktrees"]
    assert ".worktrees/hidden.txt" not in rows


def test_root_snapshot_does_not_prune_symlink_worktrees(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, dirty=False)
    external = tmp_path / "ext_wt"
    external.mkdir()
    (external / "outside.txt").write_text("ext\n", encoding="utf-8")
    try:
        (repo / ".worktrees").symlink_to(external, target_is_directory=True)
    except OSError:
        pytest.skip("symlink creation unavailable")

    before = manifest.snapshot(str(repo))
    assert before is not None
    rows = dict(before[2])
    assert ".worktrees" in rows
    assert ":link:" in rows[".worktrees"]
    assert ".worktrees/outside.txt" not in rows
    (external / "outside.txt").write_text("changed\n", encoding="utf-8")
    assert manifest.snapshot(str(repo)) == before


def test_linked_worktree_snapshot_detects_self_private_gitdir_and_hooks(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, dirty=False)
    manager = GitWorktreeManager(repo)
    wt = manager.create_task_worktree(agent="qa", task_id="wt_guard_check")
    try:
        private = linked_gitdir(wt.path)
        before = manifest.snapshot(str(wt.path))
        assert before is not None
        (wt.path / "local.py").write_text("y = 1\n", encoding="utf-8")
        (private / "private_note").write_text("p\n", encoding="utf-8")
        (repo / ".git" / "hooks" / "shared_hook").write_text("echo\n", encoding="utf-8")
        after = manifest.snapshot(str(wt.path))
        assert after is not None
        changed = set(_diff_worktree_snapshots(before, after))
        assert {"local.py", ".git/worktree/private_note", ".git/hooks/shared_hook"} <= changed
    finally:
        manager.cleanup_worktree(wt)


def test_default_env_unset_stays_manifest_v1_without_subprocess(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("MESH_READONLY_GUARD_MODE", raising=False)
    repo = _init_repo(tmp_path, dirty=False)
    hook, _ = _make_fast_hook(tmp_path, repo)
    with patch("subprocess.run") as spy:
        ctx, res = _dispatch(hook, repo, capability="code.universal.search", role="operator", hop_depth=0)
    spy.assert_not_called()
    assert ctx.pre_worktree_snapshot is not None
    assert ctx.pre_worktree_snapshot[1] == "manifest-v1"
    assert res.acceptance_state == "ACCEPTED"


def test_trusted_git_fast_uses_safe_git_and_ignores_worktrees(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MESH_READONLY_GUARD_MODE", "trusted_git_fast")
    repo = _init_repo(tmp_path, dirty=False)
    wt_other = repo / ".worktrees" / "wt_other"
    wt_other.mkdir(parents=True)
    (wt_other / "work.py").write_text("a = 1\n", encoding="utf-8")
    hook, _ = _make_fast_hook(tmp_path, repo)

    def mutate_other_wt() -> None:
        (wt_other / "work.py").write_text("a = 2\n", encoding="utf-8")
        (wt_other / "extra.py").write_text("b = 1\n", encoding="utf-8")

    with patch("subprocess.run", wraps=subprocess.run) as spy:
        ctx, res = _dispatch(
            hook,
            repo,
            capability="code.universal.search",
            role="operator",
            hop_depth=0,
            rogue=mutate_other_wt,
        )
    assert ctx.pre_worktree_snapshot is not None
    assert ctx.pre_worktree_snapshot[1] == "git-fast-v1"
    assert res.acceptance_state == "ACCEPTED"
    assert spy.call_count >= 2
    for call in spy.call_args_list:
        cmd, env = call.args[0], call.kwargs["env"]
        assert "core.fsmonitor=false" in cmd
        assert f"core.hooksPath={os.devnull}" in cmd
        assert "protocol.allow=never" in cmd
        assert env["GIT_OPTIONAL_LOCKS"] == "0"
        assert env["GIT_CONFIG_NOSYSTEM"] == "1"


@pytest.mark.parametrize("target_kind", ["tracked", "env", "config", "hook", "head"])
def test_trusted_git_fast_detects_mutations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, target_kind: str
) -> None:
    monkeypatch.setenv("MESH_READONLY_GUARD_MODE", "trusted_git_fast")
    repo = _init_repo(tmp_path, dirty=False)
    (repo / ".gitignore").write_text(".env\n", encoding="utf-8")
    _git(repo, "add", ".gitignore")
    _git(repo, "commit", "-q", "-m", "ignore env")
    env_file = repo / ".env"
    env_file.write_text("KEY=1\n", encoding="utf-8")
    hook_file = repo / ".git" / "hooks" / "sample-hook"
    hook_file.write_text("old\n", encoding="utf-8")
    hook, _ = _make_fast_hook(tmp_path, repo)

    def mutate() -> None:
        if target_kind == "tracked":
            (repo / "mod.py").write_text("x = 99\n", encoding="utf-8")
        elif target_kind == "env":
            before = env_file.stat()
            env_file.write_text("KEY=2\n", encoding="utf-8")
            os.utime(env_file, ns=(before.st_atime_ns, before.st_mtime_ns))
        elif target_kind == "config":
            cfg = repo / ".git" / "config"
            before = cfg.stat()
            cfg.write_bytes(cfg.read_bytes() + b"\n")
            os.utime(cfg, ns=(before.st_atime_ns, before.st_mtime_ns))
        elif target_kind == "hook":
            before = hook_file.stat()
            hook_file.write_text("new\n", encoding="utf-8")
            os.utime(hook_file, ns=(before.st_atime_ns, before.st_mtime_ns))
        elif target_kind == "head":
            (repo / "mod.py").write_text("x = 7\n", encoding="utf-8")
            _git(repo, "commit", "-qam", "advance head")

    ctx, res = _dispatch(hook, repo, task_id=f"task-fast-mut-{target_kind}", rogue=mutate)
    assert ctx.pre_worktree_snapshot is not None
    assert ctx.pre_worktree_snapshot[1] == "git-fast-v1"
    assert res.acceptance_state == "REJECTED_VERIFICATION"
    changed = set(res.shadow_diff["anomaly_filter"]["changed_files"])
    expected_key = {
        "tracked": "mod.py",
        "env": ".env",
        "config": ".git/config",
        "hook": ".git/hooks/sample-hook",
        "head": "<HEAD>",
    }[target_kind]
    assert expected_key in changed


@pytest.mark.parametrize(
    "case",
    [
        ("worker", 0, "code.universal.search"),
        ("operator", None, "code.universal.search"),
        ("operator", False, "code.universal.search"),
        ("operator", 1, "code.universal.search"),
        ("operator", 0, "code.tests.run"),
        ("operator", 0, "ops.cli.agent_bridge"),
    ],
)
def test_trusted_git_fast_ineligible_cases_stay_strict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: tuple[str, int | None, str]
) -> None:
    monkeypatch.setenv("MESH_READONLY_GUARD_MODE", "trusted_git_fast")
    role, hop_depth, capability = case
    repo = _init_repo(tmp_path, dirty=False)
    hook, _ = _make_fast_hook(tmp_path, repo)
    with patch("subprocess.run") as spy:
        ctx, res = _dispatch(
            hook,
            repo,
            capability=capability,
            role=role,
            hop_depth=hop_depth,
            task_id=f"task-ineligible-{role}-{hop_depth}-{capability}",
        )
    spy.assert_not_called()
    assert ctx.pre_worktree_snapshot is not None
    assert ctx.pre_worktree_snapshot[1] == "manifest-v1"
    assert res.acceptance_state == "ACCEPTED"


def test_trusted_git_fast_linked_worktree_stays_strict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MESH_READONLY_GUARD_MODE", "trusted_git_fast")
    repo = _init_repo(tmp_path, dirty=False)
    manager = GitWorktreeManager(repo)
    wt = manager.create_task_worktree(agent="qa", task_id="wt_no_fast")
    try:
        hook, _ = _make_fast_hook(tmp_path, repo)
        with patch("subprocess.run") as spy:
            ctx, res = _dispatch(hook, wt.path, capability="code.universal.search", role="operator", hop_depth=0)
        spy.assert_not_called()
        assert ctx.pre_worktree_snapshot is not None
        assert ctx.pre_worktree_snapshot[1] == "manifest-v1"
        assert res.acceptance_state == "ACCEPTED"
    finally:
        manager.cleanup_worktree(wt)


def test_trusted_git_fast_unsafe_config_falls_back_to_strict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MESH_READONLY_GUARD_MODE", "trusted_git_fast")
    repo = _init_repo(tmp_path, dirty=False)
    with (repo / ".git" / "config").open("a", encoding="utf-8") as out:
        out.write('\n[filter "fixture"]\n')
    hook, _ = _make_fast_hook(tmp_path, repo)
    with patch("subprocess.run") as spy:
        ctx, res = _dispatch(hook, repo, capability="code.universal.search", role="operator", hop_depth=0)
    spy.assert_not_called()
    assert ctx.pre_worktree_snapshot is not None
    assert ctx.pre_worktree_snapshot[1] == "manifest-v1"
    assert res.acceptance_state == "ACCEPTED"


def test_fast_baseline_failure_falls_back_and_post_failure_rejects(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MESH_READONLY_GUARD_MODE", "trusted_git_fast")
    repo = _init_repo(tmp_path, dirty=False)
    hook, _ = _make_fast_hook(tmp_path, repo)

    with patch("agent_mesh.hooks.dispatch_lifecycle.snapshot_trusted_git_fast", return_value=None):
        ctx, res = _dispatch(hook, repo, task_id="task-fast-fallback")
    assert ctx.pre_worktree_snapshot is not None
    assert ctx.pre_worktree_snapshot[1] == "manifest-v1"
    assert res.acceptance_state == "ACCEPTED"

    def break_fast_post() -> None:
        with (repo / ".git" / "config").open("a", encoding="utf-8") as out:
            out.write('\n[include]\n')

    ctx2, res2 = _dispatch(hook, repo, task_id="task-fast-post-fail", rogue=break_fast_post)
    assert ctx2.pre_worktree_snapshot is not None
    assert ctx2.pre_worktree_snapshot[1] == "git-fast-v1"
    assert res2.acceptance_state == "REJECTED_VERIFICATION"
    assert "<snapshot-unavailable>" in res2.shadow_diff["anomaly_filter"]["changed_files"]


def test_diff_worktree_snapshots_mode_and_root_mismatch(tmp_path: Path) -> None:
    root_a = str(tmp_path / "a")
    root_b = str(tmp_path / "b")
    s1 = (root_a, "git-fast-v1", (), "h1")
    s2 = (root_a, "manifest-v1", (), "h1")
    s3 = (root_b, "git-fast-v1", (), "h1")
    assert _diff_worktree_snapshots(s1, s2) == ("<snapshot-mode-mismatch>",)
    assert _diff_worktree_snapshots(s1, s3) == ("<snapshot-mode-mismatch>",)


def test_snapshot_packed_ref_head_mutation_attributes_to_head(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, dirty=False)
    _git(repo, "pack-refs", "--all")
    packed = repo / ".git" / "packed-refs"
    assert packed.is_file()
    before = manifest.snapshot(str(repo))
    assert before is not None

    content = packed.read_text(encoding="utf-8")
    before_stat = packed.stat()
    packed.write_text(content + "# mutated\n", encoding="utf-8")
    os.utime(packed, ns=(before_stat.st_atime_ns, before_stat.st_mtime_ns))

    after = manifest.snapshot(str(repo))
    assert after is not None
    changed = _diff_worktree_snapshots(before, after)
    assert "<HEAD>" in changed
    assert ".git/packed-refs" in changed


def test_trusted_git_fast_detects_index_only_and_staged_blob_mutations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MESH_READONLY_GUARD_MODE", "trusted_git_fast")
    repo = _init_repo(tmp_path, dirty=False)
    mod = repo / "mod.py"
    hook, _ = _make_fast_hook(tmp_path, repo)

    def flip_assume_unchanged() -> None:
        _git(repo, "update-index", "--assume-unchanged", "mod.py")

    ctx1, res1 = _dispatch(hook, repo, task_id="task-fast-index-flag", rogue=flip_assume_unchanged)
    assert ctx1.pre_worktree_snapshot is not None
    assert ctx1.pre_worktree_snapshot[1] == "git-fast-v1"
    assert res1.acceptance_state == "REJECTED_VERIFICATION"
    assert ".git/index" in res1.shadow_diff["anomaly_filter"]["changed_files"]
    _git(repo, "update-index", "--no-assume-unchanged", "mod.py")

    # Pre-existing MM state (HEAD=v1, index=v2, WT=v3); mutate staged blob to v4 without changing XY.
    mod.write_text("x = 2\n", encoding="utf-8")
    _git(repo, "add", "mod.py")
    mod.write_text("x = 3\n", encoding="utf-8")
    blob_v4 = subprocess.run(
        ["git", "-C", str(repo), "hash-object", "-w", "--stdin"],
        input=b"x = 4\n",
        capture_output=True,
        check=True,
    ).stdout.decode("ascii").strip()

    def mutate_staged_blob() -> None:
        _git(repo, "update-index", "--cacheinfo", f"100644,{blob_v4},mod.py")

    ctx2, res2 = _dispatch(hook, repo, task_id="task-fast-mm-blob", rogue=mutate_staged_blob)
    assert ctx2.pre_worktree_snapshot is not None
    assert ctx2.pre_worktree_snapshot[1] == "git-fast-v1"
    assert res2.acceptance_state == "REJECTED_VERIFICATION"
    changed2 = res2.shadow_diff["anomaly_filter"]["changed_files"]
    assert "mod.py" in changed2 and ".git/index" in changed2


def test_jsonrpc_router_passes_explicit_zero_hop_only_without_hop_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agent_mesh.bus_lifecycle import sign_hop
    from agent_mesh.gateway.jsonrpc_router import JsonRpcRouterMixin

    monkeypatch.setenv("MESH_READONLY_GUARD_MODE", "trusted_git_fast")
    repo = _init_repo(tmp_path, dirty=False)
    hook, _ = _make_fast_hook(tmp_path, repo)
    secret = b"hop-secret-fixture-bytes"
    seen: list[tuple[object, str | None]] = []

    class _Stop(RuntimeError):
        pass

    orig_before = hook.before_dispatch

    def _capture_before(*args, **kwargs):
        ctx = orig_before(*args, **kwargs)
        seen.append((kwargs.get("hop_depth"), ctx.pre_worktree_snapshot[1] if ctx.pre_worktree_snapshot else None))
        raise _Stop("captured")

    monkeypatch.setattr(hook, "before_dispatch", _capture_before)
    principal = SimpleNamespace(
        role="operator",
        scopes=frozenset({"task:send", "task:get"}),
        max_depth=2,
        token="op-token",
        owner_id="op-owner",
    )

    class _Router(JsonRpcRouterMixin):
        def __init__(self) -> None:
            self.token_registry = SimpleNamespace(authenticate=lambda tok: principal if tok == "op-token" else None)
            self._hop_secret = secret
            self._book = SimpleNamespace(owner_of=lambda _tid: None)
            self.contract_hook = hook

    router = _Router()
    rpc = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "mesh.invoke",
        "params": {
            "canonical_id": "code.universal.search",
            "arguments": {"path": "mod.py", "workspace": str(repo)},
        },
    }

    rpc_hop = {
        "jsonrpc": "2.0",
        "id": 2,
        "method": "mesh.invoke",
        "params": {
            "canonical_id": "code.universal.search",
            "arguments": {"path": "mod.py"},
            "metadata": {"worktree_path": str(repo)},
        },
    }

    with pytest.raises(_Stop):
        router.handle_jsonrpc(rpc, authorization="Bearer op-token", hop_token=None)
    with pytest.raises(_Stop):
        router.handle_jsonrpc(rpc_hop, authorization="Bearer op-token", hop_token=sign_hop(secret, 1))

    assert seen == [(0, "git-fast-v1"), (1, "manifest-v1")]
