"""Exporter never publishes what it did not scan; a promise is not a result."""

import json
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from agent_mesh.acp_contract_guard import _check_substantive_acp_output

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "export_wave_bundle.py"
TOKEN = "ghp_" + "A1b2" * 9


def export(state, out, *extra):
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--state-dir", str(state), "--out-dir", str(out), *extra],
        capture_output=True, text=True,
    )


def make_state(tmp_path, note="hello"):
    state = tmp_path / "state"
    state.mkdir(exist_ok=True)
    (state / "bus_worker_runs.jsonl").write_text(json.dumps({"status": "ok", "note": note}) + "\n", encoding="utf-8")
    return state


@pytest.mark.parametrize("name", [".env", "dump.bin", "notes.txt"])
def test_non_empty_output_directory_is_refused(tmp_path, name):
    out = tmp_path / "out"
    out.mkdir()
    (out / name).write_text(TOKEN)
    result = export(make_state(tmp_path), out, "--zip", str(tmp_path / "b.zip"))
    assert result.returncode == 3 and "not empty" in result.stderr
    assert not (tmp_path / "b.zip").exists() and (out / name).read_text() == TOKEN


def test_zip_holds_only_files_of_this_run(tmp_path):
    out, archive = tmp_path / "out", tmp_path / "b.zip"
    assert export(make_state(tmp_path), out, "--zip", str(archive)).returncode == 0
    with zipfile.ZipFile(archive) as zf:
        names = set(zf.namelist())
        listed = {f["path"] for f in json.loads(zf.read("manifest.json"))["files"]}
    assert names == listed | {"manifest.json", "secret_scan.json"}


def test_failed_scan_leaves_no_data_and_no_old_zip(tmp_path):
    archive = tmp_path / "b.zip"
    assert export(make_state(tmp_path), tmp_path / "first", "--zip", str(archive)).returncode == 0
    junit = tmp_path / "junit"
    junit.mkdir()
    (junit / "r.xml").write_text(f"<t>{TOKEN}</t>")
    out = tmp_path / "second"
    result = export(make_state(tmp_path, TOKEN), out, "--junit-dir", str(junit), "--zip", str(archive))
    assert result.returncode == 2
    assert not archive.exists()
    assert [p.name for p in out.rglob("*")] == ["secret_scan.json"]
    assert TOKEN not in (out / "secret_scan.json").read_text()


def test_zip_argument_never_deletes_other_files(tmp_path):
    victim = tmp_path / "important.txt"
    victim.write_text("keep me")
    result = export(make_state(tmp_path), tmp_path / "out", "--zip", str(victim))
    assert result.returncode == 3 and victim.read_text() == "keep me"


def gate(text, write=False):
    return _check_substantive_acp_output(
        reply_text=text, read_only=not write, allow_worktree_write=write, files_modified=[],
        has_successful_write_cb=False, denied_tool_count=0, tool_err_count=0,
    )


@pytest.mark.parametrize("promise", [
    "Проверю репозиторий.", "Сначала изучу код, затем отвечу.", "I will check which tests PASS or FAIL.",
    "Let me look at line 10.", "I'll open app.py:1 and review it.", "Now I will fix the P1 issue.",
    "I'll check whether it is safe.", "Let me check: is it safe?", "I'll check. Then I'll report.",
])
def test_promises_are_incomplete(promise):
    assert gate(promise) == "preamble_only_incomplete"


@pytest.mark.parametrize("answer", [
    "Let me be direct: no bugs found, the change is safe.",
    "I'll summarize: the function is correct and needs nothing else.",
    "Начинаю с вывода: уязвимостей не найдено.",
    "I'll answer briefly. No issues found.",
    "Проверю вывод. Ошибка найдена в app.py:12.",
    'Let me report. {"verdict": "pass"}',
    "The test on line 10 fails.",
    "PASS",
])
def test_short_answers_are_accepted(answer):
    assert gate(answer) is None


def test_write_promise_is_still_a_noop():
    assert gate("I'll start updating the module now.", write=True) == "write_noop_incomplete"


def test_sanitize_text_redacts_nested_quadruple_escaped_paths(tmp_path):
    import importlib.util

    spec = importlib.util.spec_from_file_location("export_wave_bundle", SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    state_dir = tmp_path / "state_root"
    workspace_dir = tmp_path / "ws_root"
    samples = [
        r"C:\Users\Alice\proj\file.py",
        r"C:\\Users\\Alice\\proj\\file.py",
        r"C:\\\\Users\\\\Alice\\\\proj\\\\file.py",
        f"{state_dir}\\tasks.sqlite3",
        str(state_dir).replace("\\", "\\\\") + r"\\tasks.sqlite3",
        str(state_dir).replace("\\", "\\\\\\\\") + r"\\\\tasks.sqlite3",
        str(workspace_dir).replace("\\", "\\\\\\\\") + r"\\\\app.py",
    ]
    cleaned = mod._sanitize_text(
        "\n".join(samples), state_dir=state_dir, workspace_dir=workspace_dir
    )
    assert "alice" not in cleaned.lower()
    assert "<USER_HOME>" in cleaned
    assert "<STATE_DIR>" in cleaned
    assert "<WORKSPACE>" in cleaned
