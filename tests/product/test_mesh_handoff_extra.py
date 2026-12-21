import subprocess
import sys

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
