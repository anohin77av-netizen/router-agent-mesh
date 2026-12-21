import re
import subprocess
import sys
from unittest.mock import patch

from agent_mesh.hooks.dispatch_lifecycle import (
    _parse_porcelain_v2_z,
    _snapshot_worktree_state,
)
from tests.product.test_readonly_post_run_guard import (
    _git, _init_repo, _make_hook, _ro_payload, _run,
)


def test_head_change_requires_review(tmp_path):
    repo = _init_repo(tmp_path, dirty=False)
    hook, _ = _make_hook(tmp_path, repo)

    def commit_change():
        (repo / "mod.py").write_text("x = 4\n", encoding="utf-8")
        _git(repo, "commit", "-qam", "new revision")

    _, res = _run(hook, repo, payload=_ro_payload(), modular=True, rogue=commit_change)
    assert res.acceptance_state == "REJECTED_VERIFICATION"
    assert "<HEAD>" in res.shadow_diff["anomaly_filter"]["changed_files"]


def test_external_edit_has_unknown_author(tmp_path):
    repo = _init_repo(tmp_path, dirty=False)
    hook, _ = _make_hook(tmp_path, repo)

    def other_editor():
        subprocess.run(
            [sys.executable, "-c", "open('draft.txt','w').close()"], cwd=repo, check=True
        )

    _, res = _run(hook, repo, payload=_ro_payload(), modular=True, rogue=other_editor)
    assert res.acceptance_state == "REJECTED_VERIFICATION"
    reason = res.shadow_diff["anomaly_filter"]["checks"][0]["reasons"][0]
    assert "code.tests.run mutated worktree" not in reason


def test_parse_porcelain_v2_z_covers_all_entry_kinds():
    oid = "a" * 40
    raw = "\0".join([
        f"# branch.oid {oid}",
        "# branch.head main",
        "1 .M N... 100644 100644 100644 1111111 1111111 dir/mod file.py",
        "2 R. N... 100644 100644 100644 1111111 2222222 R100 new name.py",
        "old name.py",
        "u UU N... 100644 100644 100644 100644 111 222 333 conflict file.py",
        "? untracked file.txt",
        "! ignored.log",
        "",
    ])
    head, entries = _parse_porcelain_v2_z(raw)
    assert head == oid
    assert entries == [
        ("1:.M:N...", "dir/mod file.py"),
        ("2:R.:N...", "new name.py"),
        ("<-", "old name.py"),
        ("u:UU:N...", "conflict file.py"),
        ("??", "untracked file.txt"),
    ]
    unborn_head, unborn_entries = _parse_porcelain_v2_z("# branch.oid (initial)\0# branch.head main\0")
    assert unborn_head is None
    assert unborn_entries == []


def test_snapshot_uses_single_git_process(tmp_path):
    repo = _init_repo(tmp_path, dirty=False)
    with patch("agent_mesh.hooks.dispatch_lifecycle.subprocess.run", wraps=subprocess.run) as spy:
        snap = _snapshot_worktree_state(str(repo))
    assert snap is not None
    assert spy.call_count == 1
    cmd = spy.call_args.args[0]
    assert "--no-optional-locks" in cmd
    assert "--porcelain=v2" in cmd
    assert "--branch" in cmd
    assert re.fullmatch(r"[0-9a-f]{40}", snap[3])
