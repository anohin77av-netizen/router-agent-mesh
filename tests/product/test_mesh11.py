"""Follow-up to Mesh 10: long status labels, sensitive roots in the editable file, git submodules."""

import json
import os
import subprocess

import pytest

from agent_mesh.allowed_roots import is_sensitive_root, load_allowed_roots_file, resolve_extra_allowed_roots
from agent_mesh.chatgpt_desktop_ui_adapter import _GENERATING_RE, extract_reply_texts
from agent_mesh.gui_viewmodel import MeshGuiObserverReader


@pytest.mark.parametrize("label", [
    "Thinking", "Thinking...", "Thinking for 12s", "Thinking for 1m 5s", "Thinking for 1 minute",
    "Thinking for 2 minutes 3 seconds", "Thinking for 1h 2m", "12:30 Thinking for 3 min",
    "Думает", "Думает 12 секунд", "Думает 1 мин", "Думает 1 мин 5 с", "Думаю 2 минуты…",
    "Размышляет 5 сек", "Генерирует ответ", "Searching the web...", "Ищет в интернете",
])
def test_status_labels_with_any_duration_are_recognised(label):
    assert _GENERATING_RE.fullmatch(label)


@pytest.mark.parametrize("sentence", [
    "Думаю, это верно.", "Thinking about it helped.", "Thinking for a minute helped me.",
    "Thinking 3 options through", "Думает 1 мин и это нормально", "Thinking for 5 apples",
    "Thinking for 1m 5s is too long", "Generating 5 files",
])
def test_ordinary_sentences_are_not_status(sentence):
    assert not _GENERATING_RE.fullmatch(sentence)


def test_long_status_node_is_not_returned_as_a_reply():
    texts = ["Вы сказали:", "вопрос", "ChatGPT сказал:", "Думает 1 мин 5 с"]
    assert extract_reply_texts(texts, "вопрос") == ""
    texts = ["Вы сказали:", "вопрос", "ChatGPT сказал:", "Думает 1 мин 5 с", "Готовый ответ."]
    assert extract_reply_texts(texts, "вопрос") == "Готовый ответ."


@pytest.fixture
def world(tmp_path, monkeypatch):
    home = tmp_path / "home"
    for rel in (".ssh", ".aws/inner", ".config/gcloud", "proj", "proj/sub", ".claude"):
        (home / rel).mkdir(parents=True)
    state = tmp_path / "state"
    (state / "sub").mkdir(parents=True)
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    (tmp_path / "ok").mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("MESH_STATE_DIR", str(state))
    monkeypatch.setenv("ADDITIONAL_PROJECT_ROOTS", "")
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    return tmp_path, home, state, cfg / "allowed_roots.json"


def test_editable_file_cannot_grant_sensitive_roots(world, monkeypatch):
    tmp_path, home, state, file = world
    entries = [
        home, home.parent, tmp_path, home / ".ssh", home / ".aws", home / ".aws" / "inner",
        home / ".config" / "gcloud", home / ".claude", state, state / "sub", file.parent,
        home / "proj", home / "proj" / "sub", tmp_path / "ok",
    ]
    file.write_text(json.dumps({"allowed_roots": [str(p) for p in entries]}), encoding="utf-8")
    monkeypatch.setenv("ROUTER_ALLOWED_ROOTS_FILE", str(file))
    assert set(load_allowed_roots_file()) == {
        (home / "proj").resolve(), (home / "proj" / "sub").resolve(), (tmp_path / "ok").resolve(),
    }
    assert is_sensitive_root(home / ".ssh" / "keys") and not is_sensitive_root(home / "proj")


def test_operator_environment_roots_are_unchanged(world, monkeypatch):
    tmp_path, home, state, file = world
    monkeypatch.setenv("ADDITIONAL_PROJECT_ROOTS", str(home))
    primary = tmp_path / "ok"
    assert home.resolve() in resolve_extra_allowed_roots(primary, explicit_env_only=True)


def test_unreadable_or_odd_entries_are_skipped(world, monkeypatch):
    tmp_path, home, state, file = world
    file.write_text(json.dumps(["\x00bad", "", str(tmp_path / "ok")]), encoding="utf-8")
    monkeypatch.setenv("ROUTER_ALLOWED_ROOTS_FILE", str(file))
    assert load_allowed_roots_file() == ((tmp_path / "ok").resolve(),)


@pytest.fixture
def linked_workspace(tmp_path):
    def git(cwd, *args):
        env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
               "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
        subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, env=env)

    root = tmp_path / "ws"
    root.mkdir()
    git(root, "init", "-q")
    (root / "a.txt").write_text("one\n")
    git(root, "add", "a.txt")
    git(root, "commit", "-qm", "init")
    (root / ".worktrees").mkdir()
    git(root, "worktree", "add", "-q", str(root / ".worktrees" / "good"))
    return root.resolve()


def test_gui_git_ignores_submodules(tmp_path, linked_workspace, monkeypatch):
    root = linked_workspace
    seen = []
    real = subprocess.run

    def spy(cmd, *args, **kwargs):
        seen.append(cmd)
        return real(cmd, *args, **kwargs)

    monkeypatch.setattr(subprocess, "run", spy)
    MeshGuiObserverReader(state_dir=tmp_path / "state", workspace=root).read_worktree_diffs()
    git_calls = [c for c in seen if c and os.path.basename(c[0]).lower() in {"git", "git.exe"} and ("status" in c or "diff" in c)]
    assert len(git_calls) == 2 and all("--ignore-submodules=all" in c for c in git_calls)


def test_default_and_legacy_state_are_excluded(world, monkeypatch):
    root, home, state, file = world
    for key in ("LOCALAPPDATA", "XDG_STATE_HOME"):
        monkeypatch.setenv(key, str(root / "local"))
    monkeypatch.delenv("MESH_STATE_DIR")
    monkeypatch.setenv("ROUTER_V6_STATE_DIR", str(state))
    default = root / "local" / "router_agent_mesh" / "workspaces" / "state"
    default.mkdir(parents=True)
    file.write_text(json.dumps([str(p) for p in (state, default, root / "local", home / "proj")]))
    assert load_allowed_roots_file(file) == ((home / "proj").resolve(),)


def test_custom_state_is_excluded_in_gateway_and_handoff(world, monkeypatch):
    from agent_mesh.a2a_mk4_gateway import MK4A2AGateway
    from agent_mesh.bus_config import ScopedTokenRegistry
    from agent_mesh.handoff_adapter import HandoffAdapter

    root, home, _, file = world
    ws, state = root / "ok", root / "runtime" / "chosen"
    state.mkdir(parents=True)
    monkeypatch.setenv("ROUTER_ALLOWED_ROOTS_FILE", str(file))
    file.write_text(json.dumps([str(p) for p in (state, state.parent, home / "proj")]))
    gw = MK4A2AGateway(None, repo_root=ws, state_dir=state,
                       token_registry=ScopedTokenRegistry({"operator": "test-op"}))
    handoff = HandoffAdapter(workspace=ws, state_dir=state)
    for service in (gw, handoff):
        assert service._allowed_workspace_roots() == (ws.resolve(), (home / "proj").resolve())


def test_credential_symlink_target_and_alias(world):
    root, home, _, file = world
    store = root / "storage" / "vault"
    store.mkdir(parents=True)
    try:
        (home / ".azure").symlink_to(store, target_is_directory=True)
    except OSError:
        pytest.skip("directory symlinks unavailable")
    file.write_text(json.dumps([str(p) for p in (store, store.parent, home / ".azure", home / "proj")]))
    assert load_allowed_roots_file(file) == ((home / "proj").resolve(),)


def test_appdata_and_config_parent(world, monkeypatch):
    root, home, _, file = world
    roaming = root / "data" / "roaming"
    (roaming / "key").mkdir(parents=True)
    monkeypatch.setenv("APPDATA", str(roaming))
    (file.parent / "project").mkdir()
    file.write_text(json.dumps([str(p) for p in (roaming, roaming.parent, roaming / "key",
                                                home / ".config", file.parent, file.parent / "project")]))
    assert load_allowed_roots_file(file) == ((file.parent / "project").resolve(),)


@pytest.mark.parametrize("label", ["Thinking for 1m 5s", "Думает 1 мин 5 с", "12:30 Думаю 2 минуты…"])
def test_ready_reply_can_follow_retained_status(monkeypatch, label):
    from types import SimpleNamespace
    from agent_mesh import chatgpt_desktop_ui_adapter as ui

    adapter = ui.ChatGptDesktopUIAdapter(driver=object())
    clock = [0]
    monkeypatch.setattr(ui, "time", SimpleNamespace(
        monotonic=lambda: clock[0] / 10, sleep=lambda _: clock.__setitem__(0, clock[0] + 1)))

    def state(_hwnd):
        texts = ["Вы сказали:", "test", "ChatGPT сказал:", label]
        if clock[0] > 4:
            texts.extend(["Итог", "Ответ готов"])
        return {"texts": texts, "buttons": []}

    monkeypatch.setattr(adapter, "_state", state)
    assert adapter._await_reply(1, "test", "", timeout_s=2, stable_ms=50) == "Итог"


def test_split_status_does_not_leave_duration_in_reply():
    page = ["Вы сказали:", "hi", "ChatGPT сказал:", "12:30", "Thinking", "for 1m 5s", "Done"]
    assert extract_reply_texts(page, "hi") == "Done"


@pytest.mark.parametrize("trusted", [True, False])
def test_desktop_diff_checks_git_root(tmp_path, monkeypatch, trusted):
    from types import SimpleNamespace
    from unittest.mock import Mock
    from agent_mesh.gemini_mcp_ingress import GeminiMcpIngress

    ws = tmp_path.resolve()
    repo = ws if trusted else ws / "unregistered"
    (repo / ".git").mkdir(parents=True)
    (repo / ".git" / "config").write_text("[core]\n\tbare = false\n")
    adapter = SimpleNamespace(workspace=ws, _allowed_write_roots=lambda: (ws,))
    ingress = GeminiMcpIngress.__new__(GeminiMcpIngress)
    ingress.adapter = adapter
    run = Mock(return_value=subprocess.CompletedProcess([], 0, stdout="stat"))
    monkeypatch.setattr(subprocess, "run", run)
    out = ingress._stage_worktree_from_reply(
        reply_text="```python\nprint(7)\n```", worktree_root=repo,
        target_rel_path="main.py", language="python", block_index=0, allowed_targets=None)
    assert out["staged_files"] == ["main.py"]
    if not trusted:
        run.assert_not_called()
        assert out["diff_stat"] == ""
        return
    cmd = run.call_args.args[0]
    assert {"--ignore-submodules=all", "--no-ext-diff", "--no-textconv", "--literal-pathspecs"} <= set(cmd)
    assert run.call_args.kwargs["env"]["GIT_OPTIONAL_LOCKS"] == "0"
    assert out["diff_stat"] == "stat"


def test_desktop_diff_real_registered_worktree(linked_workspace):
    from types import SimpleNamespace
    from agent_mesh.gemini_mcp_ingress import GeminiMcpIngress

    ingress = GeminiMcpIngress.__new__(GeminiMcpIngress)
    ingress.adapter = SimpleNamespace(_allowed_write_roots=lambda: (linked_workspace,))
    wt = linked_workspace / ".worktrees" / "good"
    result = ingress._stage_worktree_from_reply(
        reply_text="```text\ntwo\n```", worktree_root=wt,
        target_rel_path="a.txt", language="text", block_index=0, allowed_targets=None)
    assert "a.txt" in result["diff_stat"]
    assert (wt / "a.txt").read_text().strip() == "two"


def test_invalid_boundary_cannot_grant_roots(world, monkeypatch):
    from pathlib import Path
    root, home, _, file = world
    file.write_text(json.dumps([str(home / "proj")]))
    real = Path.resolve

    def resolve(path, *args, **kwargs):
        if path == home / ".aws":
            raise OSError("unavailable")
        return real(path, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", resolve)
    assert load_allowed_roots_file(file) == ()
    monkeypatch.setenv("ADDITIONAL_PROJECT_ROOTS", str(home / "proj"))
    assert resolve_extra_allowed_roots(root / "ok", explicit_env_only=True) == ((home / "proj").resolve(),)
