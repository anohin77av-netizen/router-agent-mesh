"""A greeting does not hide a promise; no account names in bundles; batch launchers stay safe."""

import importlib.util
from pathlib import Path

import pytest

from agent_mesh.acp_contract_guard import _check_substantive_acp_output
from agent_mesh.agent_profiles import avoid_batch_shim


def gate(text):
    return _check_substantive_acp_output(reply_text=text, read_only=True, allow_worktree_write=False,
                                         files_modified=[], has_successful_write_cb=False,
                                         denied_tool_count=0, tool_err_count=0)


@pytest.mark.parametrize("text", [
    "Hello! I'll check the P1 issue.", "Привет! Сначала изучу код.", "Great question. I will review app.py:1.",
    "Thanks for the context, I'll look at line 10.",
])
def test_greeting_does_not_hide_a_promise(text):
    assert gate(text) == "preamble_only_incomplete"


@pytest.mark.parametrize("text", [
    "Hello! No issues found.", "Конечно. Уязвимостей не найдено.", "Thanks. The test on line 10 fails.",
])
def test_greeting_before_a_result_is_fine(text):
    assert gate(text) is None


@pytest.fixture
def sanitize(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", "/home/ivan.petrov")
    monkeypatch.setenv("USERPROFILE", r"C:\Users\ivan.petrov")
    script = Path(__file__).resolve().parents[2] / "scripts" / "export_wave_bundle.py"
    spec = importlib.util.spec_from_file_location("export_wave_bundle_t", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return lambda text: module._sanitize_text(text, state_dir=tmp_path / "s", workspace_dir=None)


@pytest.mark.parametrize("path", [
    r"D:\Work\ivan.petrov\a.py", r"\\server\share\Users\ivan.petrov\a", "/mnt/c/Users/ivan.petrov/a",
    r"C:\Users\Ivan Petrov\proj\a.py", "/home/ivan.petrov/a", "/Users/ivan.petrov/a",
    "C%3A%5CUsers%5Civan.petrov", "owner ivan.petrov logged in",
])
def test_account_names_are_removed(sanitize, path):
    out = sanitize(path)
    assert "ivan.petrov" not in out and "Petrov" not in out


@pytest.mark.parametrize("text", [
    "https://example.com/home/about", "see docs/Users/guide.md", "ivan.petrovich and xivan.petrov",
])
def test_unrelated_text_is_kept(sanitize, text):
    assert sanitize(text) == text


@pytest.mark.parametrize("prompt", ["fix the bug", "say: all good", "a=b; c"])
def test_ordinary_prompts_keep_the_launcher(tmp_path, prompt):
    argv = [str(tmp_path / "cursor-agent.cmd"), "-p", prompt]
    assert avoid_batch_shim(argv) == argv


@pytest.mark.parametrize("prompt", ['x" & calc.exe & "', "50% done | next", "line one\nline two", "a > b"])
def test_metacharacters_go_through_the_powershell_sibling(tmp_path, prompt):
    (tmp_path / "cursor-agent.ps1").write_text("# shim\n")
    argv = avoid_batch_shim([str(tmp_path / "cursor-agent.cmd"), "-p", prompt])
    assert "-File" in argv and argv[-2:] == ["-p", prompt]


def test_without_a_sibling_the_launch_is_refused(tmp_path):
    with pytest.raises(ValueError):
        avoid_batch_shim([str(tmp_path / "tool.cmd"), "a & b"])
    assert avoid_batch_shim(["node", "a & b"]) == ["node", "a & b"]
    assert avoid_batch_shim([]) == []
