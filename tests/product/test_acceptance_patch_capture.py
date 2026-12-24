"""No 'completed' before the verdict; patches respect the operator's ignore rules; big repos work."""

import subprocess
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_stage_kit_runtime_wiring import rpc

from agent_mesh import safe_git
from agent_mesh.hooks import readonly_manifest
from agent_mesh.hooks.dispatch_lifecycle import _diff_worktree_snapshots, _snapshot_worktree_state
from agent_mesh.task_store import TaskBook
from agent_mesh.worktree_isolation import GitWorktreeManager, is_secret_file_name

DONE = {"execution": {"complete_tree": True, "cleanup_state": "verified", "outcome": "completed"},
        "exitCode": 0, "status": "ok", "profile_id": "qwen_acp", "summary": "answer",
        "files_modified": [], "action_items": []}


def start(gateway, task_id):
    return rpc(gateway, "tasks/send", {"id": task_id, "data": {
        "skill": "delegate_acp_session", "profile_id": "qwen_acp", "prompt": "p", "mode": "async"}})


def poll(gateway, task_id):
    return rpc(gateway, "tasks/get", {"id": task_id})["result"]


def until(check, seconds=10.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        value = check()
        if value:
            return value
        time.sleep(0.02)
    raise AssertionError("condition not reached")


@pytest.fixture
def fake_run(gateway, monkeypatch):
    gateway.contract_hook.stage_kit_policy = None
    monkeypatch.setattr(gateway, "execute_acp_session_skill", lambda payload: dict(DONE))
    return gateway


@pytest.mark.parametrize("verdict,final", [("ACCEPTED", "completed"), ("REJECTED_VERIFICATION", "failed")])
def test_completed_is_not_shown_before_the_verdict(fake_run, monkeypatch, verdict, final):
    entered, release = threading.Event(), threading.Event()

    def verify(ctx, **kwargs):
        entered.set()
        assert release.wait(10)
        state = "COMPLETED" if verdict == "ACCEPTED" else "FAILED"
        return SimpleNamespace(acceptance_state=verdict, task_state=state, to_dict=lambda: {})

    monkeypatch.setattr(fake_run.contract_hook, "after_dispatch", verify)
    start(fake_run, "gate-1")
    assert entered.wait(10)
    during = poll(fake_run, "gate-1")["status"]
    release.set()
    assert during == {"state": "working", "message": "verifying"}
    until(lambda: poll(fake_run, "gate-1")["status"]["state"] == final)
    assert poll(fake_run, "gate-1")["acceptance"] == verdict


def test_failed_verification_does_not_stay_completed(fake_run, monkeypatch):
    def verify(ctx, **kwargs):
        raise RuntimeError("verifier crashed")

    monkeypatch.setattr(fake_run.contract_hook, "after_dispatch", verify)
    start(fake_run, "gate-2")
    until(lambda: poll(fake_run, "gate-2")["status"]["state"] == "failed")


def test_unstorable_verdict_keeps_the_task_held(fake_run, monkeypatch):
    monkeypatch.setattr(fake_run.contract_hook, "after_dispatch", lambda ctx, **kw: SimpleNamespace(
        acceptance_state="REJECTED_VERIFICATION", task_state="FAILED", to_dict=lambda: {}))

    def broken(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(fake_run.task_service, "record_acceptance", broken)
    start(fake_run, "gate-3")
    until(lambda: (fake_run._book.get("gate-3") or {}).get("status", {}).get("state") == "completed")
    time.sleep(0.3)
    assert poll(fake_run, "gate-3")["status"]["state"] == "working"


@pytest.mark.parametrize("state", ["canceled", "cancelled", "cancel_unconfirmed"])
def test_later_verdict_keeps_the_cancel_status(tmp_path, state):
    book = TaskBook(tmp_path / "t.json")
    book._apply("c", lambda task: ({"id": "c", "status": {"state": state}}, None))
    book.record_acceptance("c", "REJECTED_VERIFICATION", task_state="FAILED")
    assert book.get("c")["status"] == {"state": state}
    assert book.get("c")["acceptance"] == "REJECTED_VERIFICATION"


def git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout


@pytest.fixture
def operator(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    (home / "ignore").write_text("*.secret\n")
    (home / ".gitconfig").write_text(
        f"[core]\n\texcludesFile = {(home / 'ignore').as_posix()}\n\tautocrlf = true\n"
        "[user]\n\tname = u\n\temail = u@u\n")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    safe_git._user_flags.cache_clear()
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    (repo / "a.py").write_bytes(b"one\ntwo\n")
    git(repo, "add", "a.py")
    git(repo, "commit", "-qm", "i")
    yield GitWorktreeManager(repo)
    safe_git._user_flags.cache_clear()


def test_patch_follows_operator_ignore_rules_and_drops_new_secrets(operator):
    worktree = Path(operator.create_task_worktree(agent="codex", task_id="t1").path)
    (worktree / "x.secret").write_text("ignored-globally")
    for name in (".env", ".env.local", "server.pem", "id.key"):
        (worktree / name).write_text("sentinel-secret")
    (worktree / ".env.example").write_text("KEY=")
    (worktree / "a.py").write_bytes(b"one\r\ntwo\r\nthree\r\n")
    patch, status = operator.capture_patch_and_status(worktree)
    assert "sentinel-secret" not in patch and "ignored-globally" not in patch
    assert ".env.example" in patch and "+three" in patch
    assert "+one" not in patch  # line endings alone are not a change
    assert "x.secret" not in status


@pytest.mark.parametrize("name,secret", [
    (".env", True), ("a/.env.prod", True), ("k.PEM", True), (".env.example", False),
    ("environment.py", False), ("monkey.py", False),
])
def test_secret_file_names(name, secret):
    assert is_secret_file_name(name) is secret


def test_large_dependency_tree_does_not_refuse_the_snapshot(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    (repo / "node_modules").mkdir()
    for number in range(4):
        (repo / "node_modules" / f"{number}.bin").write_bytes(b"x" * 100_000)
    (repo / "src.py").write_text("a")
    monkeypatch.setattr(readonly_manifest, "MAX_HASH_BYTES", 200_000)
    monkeypatch.setattr(readonly_manifest, "MAX_DEPENDENCY_HASH_BYTES", 150_000)
    before = _snapshot_worktree_state(str(repo))
    assert before is not None
    (repo / "node_modules" / "3.bin").write_bytes(b"y" * 100_001)
    assert "node_modules/3.bin" in _diff_worktree_snapshots(before, _snapshot_worktree_state(str(repo)))
