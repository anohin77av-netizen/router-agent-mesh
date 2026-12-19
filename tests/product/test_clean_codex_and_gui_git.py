"""Clean read-only Codex config merging and hardened git calls in the live board."""

import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_mesh_guard07_and_audit_controls import _CaptureGuardianClient, _CaptureGuardianServer

import agent_mesh.acp_client as acp_client_mod
import agent_mesh.gui_viewmodel as viewmodel
from agent_mesh.acp_client import AcpClient, clean_codex_config
from agent_mesh.agent_profiles import get_profile_by_id
from agent_mesh.gui_viewmodel import MeshGuiObserverReader


def merged(ambient):
    return json.loads(clean_codex_config(ambient))


def test_default_disables_hooks():
    assert merged(None) == {"features": {"hooks": False}}
    assert merged("") == {"features": {"hooks": False}}


def test_ambient_settings_survive_but_hooks_stay_off():
    assert merged('{"model": "x", "features": {"hooks": true, "other": 1}}') == {
        "model": "x", "features": {"hooks": False, "other": 1},
    }


@pytest.mark.parametrize("ambient", [
    '{"features.hooks": true}', '{"hooks": {"PreToolUse": []}}', '{"features": "on"}', "not-json", "[1]", "null",
])
def test_unsafe_or_invalid_ambient_never_enables_hooks(ambient):
    result = merged(ambient)
    assert result["features"]["hooks"] is False
    assert "features.hooks" not in result and "hooks" not in result


def test_real_client_forces_hooks_off_over_ambient_value(tmp_path, monkeypatch):
    _CaptureGuardianServer.captured.clear()
    monkeypatch.setattr(acp_client_mod, "GuardianControlServer", _CaptureGuardianServer)
    monkeypatch.setattr(acp_client_mod, "GuardianControlClient", _CaptureGuardianClient)
    monkeypatch.setenv("CODEX_CONFIG", '{"model": "x", "features": {"hooks": true}}')
    workspace = tmp_path / "ws"
    workspace.mkdir()
    client = AcpClient(profile=get_profile_by_id("codex_acp"), run_dir=tmp_path / "run",
                       workspace=workspace, clean_read_only=True)
    client.start()
    config = json.loads(_CaptureGuardianServer.captured[-1]["env"]["CODEX_CONFIG"])
    assert config == {"model": "x", "features": {"hooks": False}}


def git(cwd, *args):
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@t"}
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, env=env)


@pytest.fixture
def workspace(tmp_path):
    root = tmp_path / "ws"
    root.mkdir()
    git(root, "init", "-q")
    (root / "a.txt").write_text("one\n")
    git(root, "add", "a.txt")
    git(root, "commit", "-qm", "init")
    (root / ".worktrees").mkdir()
    git(root, "worktree", "add", "-q", str(root / ".worktrees" / "good"))
    (root / ".worktrees" / "good" / "a.txt").write_text("two\n")
    return root


def read(root, tmp_path):
    return {w["name"]: w for w in MeshGuiObserverReader(state_dir=tmp_path / "state", workspace=root)
            .read_worktree_diffs()["worktrees"]}


def test_linked_worktree_is_reported(workspace, tmp_path):
    result = read(workspace, tmp_path)
    assert "a.txt" in result["good"]["status"] and "a.txt" in result["good"]["diff_stat"]


def symlink(link, target):
    try:
        link.symlink_to(target, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks are not available here")


def _overwrite_git_marker(marker, content):
    """Overwrite a linked-worktree .git file even when Git sets Windows HIDDEN/READONLY."""
    if sys.platform == "win32" and marker.exists():
        import ctypes

        attrs = ctypes.windll.kernel32.GetFileAttributesW(str(marker))
        if attrs != -1:
            ctypes.windll.kernel32.SetFileAttributesW(str(marker), attrs & ~0x3)  # clear RO|HIDDEN
    marker.write_text(content, encoding="utf-8")


def test_agent_made_repositories_are_not_touched(workspace, tmp_path, monkeypatch):
    root = workspace / ".worktrees"
    outside = tmp_path / "outside"
    outside.mkdir()
    git(outside, "init", "-q")
    names = ["standalone", "redirected"]
    standalone = root / "standalone"
    standalone.mkdir()
    git(standalone, "init", "-q")
    redirected = root / "redirected"
    redirected.mkdir()
    (redirected / ".git").write_text(f"gitdir: {outside / '.git'}\n")
    try:
        (root / "link").symlink_to(outside, target_is_directory=True)
        names.append("link")
    except OSError:
        pass
    calls = []
    real = subprocess.run

    def spy(cmd, *args, **kwargs):
        calls.append((cmd, str(kwargs.get("cwd") or "")))
        return real(cmd, *args, **kwargs)

    monkeypatch.setattr(subprocess, "run", spy)
    result = read(workspace, tmp_path)
    for name in names:
        assert result[name]["status"] == "untrusted worktree: git not run", name
    assert all(
        str(root / name) not in " ".join(map(str, cmd)) and str(root / name) not in cwd
        for cmd, cwd in calls
        for name in names
    )


def test_git_runs_with_repository_settings_disabled(workspace, tmp_path, monkeypatch):
    seen = []
    real = subprocess.run

    def spy(cmd, *args, **kwargs):
        seen.append((cmd, kwargs.get("env"), kwargs))
        return real(cmd, *args, **kwargs)

    monkeypatch.setattr(subprocess, "run", spy)
    read(workspace, tmp_path)
    assert len(seen) == 2
    for cmd, env, kw in seen:
        assert "core.fsmonitor=false" in cmd and f"core.hooksPath={os.devnull}" in cmd
        assert env["GIT_CONFIG_GLOBAL"] == os.devnull and env["GIT_OPTIONAL_LOCKS"] == "0"
        assert env["GIT_CONFIG_NOSYSTEM"] == "1" and "GITHUB_TOKEN" not in env
        assert kw.get("encoding") == "utf-8" and kw.get("errors") == "replace"
    assert "--no-ext-diff" in seen[1][0] and "--no-textconv" in seen[1][0]


def test_helper_rejects_gitdir_outside_main_repository(workspace, tmp_path):
    trusted = viewmodel._trusted_worktree_root(workspace)
    assert trusted == (workspace / ".git" / "worktrees").resolve()
    other = tmp_path / "elsewhere"
    other.mkdir()
    marker = workspace / ".worktrees" / "good" / ".git"
    original = marker.read_text(encoding="utf-8")
    try:
        _overwrite_git_marker(marker, f"gitdir: {other}\n")
        assert not viewmodel._worktree_is_trusted(workspace / ".worktrees" / "good", workspace / ".worktrees", trusted)
    finally:
        _overwrite_git_marker(marker, original)
    assert viewmodel._worktree_is_trusted(workspace / ".worktrees" / "good", workspace / ".worktrees", trusted)


def test_helper_rejects_redirected_commondir(workspace, tmp_path):
    trusted = viewmodel._trusted_worktree_root(workspace)
    wt = workspace / ".worktrees" / "good"
    marker_text = (wt / ".git").read_text(encoding="utf-8").strip()
    gitdir = (wt / marker_text[8:].strip()).resolve()
    commondir = gitdir / "commondir"
    original = commondir.read_text(encoding="utf-8")
    fake_common = tmp_path / "fake_common"
    fake_common.mkdir()
    try:
        commondir.write_text(str(fake_common) + "\n", encoding="utf-8")
        assert not viewmodel._worktree_is_trusted(wt, workspace / ".worktrees", trusted)
    finally:
        commondir.write_text(original, encoding="utf-8")
    assert viewmodel._worktree_is_trusted(wt, workspace / ".worktrees", trusted)


def test_symlinked_marker_is_rejected(tmp_path):
    root = tmp_path / "ws"
    root.mkdir()
    other = tmp_path / "x"
    other.mkdir()
    symlink(root / ".git", other)
    assert viewmodel._trusted_worktree_root(root) is None
    assert Path(root / ".git").is_symlink()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows NTFS junctions")
def test_ntfs_junction_worktree_and_git_dir_are_rejected(workspace, tmp_path, monkeypatch):
    wt_root = workspace / ".worktrees"
    good = wt_root / "good"
    j_sibling = wt_root / "junction_to_sibling"
    ws2 = tmp_path / "ws_junction_git"
    ws2.mkdir()
    j_git = ws2 / ".git"
    subprocess.run(["cmd", "/c", "mklink", "/J", str(j_sibling), str(good)], check=True, capture_output=True)
    subprocess.run(["cmd", "/c", "mklink", "/J", str(j_git), str(workspace / ".git")], check=True, capture_output=True)
    try:
        assert viewmodel._trusted_worktree_root(ws2) is None
        calls = []
        real = subprocess.run

        def spy(cmd, *args, **kwargs):
            calls.append((cmd, str(kwargs.get("cwd") or "")))
            return real(cmd, *args, **kwargs)

        monkeypatch.setattr(subprocess, "run", spy)
        result = read(workspace, tmp_path)
        assert result["junction_to_sibling"]["status"] == "untrusted worktree: git not run"
        assert all(
            str(j_sibling) not in " ".join(map(str, cmd)) and str(j_sibling) not in cwd
            for cmd, cwd in calls
        )
    finally:
        subprocess.run(["cmd", "/c", "rmdir", str(j_sibling)], check=False, capture_output=True)
        subprocess.run(["cmd", "/c", "rmdir", str(j_git)], check=False, capture_output=True)


@pytest.mark.parametrize("bad", ['{"n":NaN}', '{"n":Infinity}', '{"n":-Infinity}', '{"n":1e999}'])
def test_output_is_standard_json(bad):
    def invalid(value):
        pytest.fail("non-finite number in CODEX_CONFIG: " + value)
    parsed = json.loads(clean_codex_config(bad), parse_constant=invalid)
    assert parsed == {"features": {"hooks": False}}


def test_damaged_metadata_does_not_break_other_rows(workspace, tmp_path):
    broken = workspace / ".worktrees" / "broken"
    broken.mkdir()
    (broken / ".git").write_bytes(b"\xff")
    result = read(workspace, tmp_path)
    assert "a.txt" in result["good"]["status"]
    assert result["broken"]["status"] == "untrusted worktree: git not run"


@pytest.mark.parametrize("status_rc,diff_rc", [(128, 128), (128, 0), (0, 128)])
def test_git_failure_distinct_from_clean(workspace, tmp_path, monkeypatch, status_rc, diff_rc):
    def fake_run(cmd, *args, **kw):
        rc = status_rc if "status" in cmd else diff_rc
        return SimpleNamespace(returncode=rc, stdout="M a.txt\n" if rc == 0 else "", stderr="git error")

    monkeypatch.setattr(subprocess, "run", fake_run)
    row = read(workspace, tmp_path)["good"]
    assert row["status"] == "git status or diff unavailable"
    assert row["diff_stat"] == ""


def test_secret_straddling_truncation_limit_is_scrubbed(workspace, tmp_path, monkeypatch):
    sentinel = "DUMMY_" + "VALUE_9876543210ABCDEF"
    reader = MeshGuiObserverReader(state_dir=tmp_path / "state", workspace=workspace, extra_secrets=(sentinel,))
    payload = ("x" * 1010) + sentinel

    def fake_run(cmd, *args, **kw):
        return SimpleNamespace(returncode=0, stdout=payload if "status" in cmd else "", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    row = {w["name"]: w for w in reader.read_worktree_diffs()["worktrees"]}["good"]
    assert sentinel[:14] not in row["status"]
    assert "<redacted>" in row["status"]


def test_non_clean_config_unchanged(tmp_path, monkeypatch):
    _CaptureGuardianServer.captured.clear()
    monkeypatch.setattr(acp_client_mod, "GuardianControlServer", _CaptureGuardianServer)
    monkeypatch.setattr(acp_client_mod, "GuardianControlClient", _CaptureGuardianClient)
    ambient = '{"model":"x","features":{"hooks":true}}'
    monkeypatch.setenv("CODEX_CONFIG", ambient)
    workspace = tmp_path / "ws"
    workspace.mkdir()
    AcpClient(profile=get_profile_by_id("codex_acp"), run_dir=tmp_path / "run",
              workspace=workspace, clean_read_only=False).start()
    assert _CaptureGuardianServer.captured[-1]["env"]["CODEX_CONFIG"] == ambient


def test_registration_must_match_existing_worktree(workspace, tmp_path):
    root = workspace / ".worktrees"
    moved = root / "moved"
    (root / "good").rename(moved)
    assert read(workspace, tmp_path)["moved"]["status"] == "untrusted worktree: git not run"


def test_clean_codex_config_normalizes_case_colliding_env_overrides(tmp_path, monkeypatch):
    _CaptureGuardianServer.captured.clear()
    monkeypatch.setattr(acp_client_mod, "GuardianControlServer", _CaptureGuardianServer)
    monkeypatch.setattr(acp_client_mod, "GuardianControlClient", _CaptureGuardianClient)
    monkeypatch.setenv("CODEX_CONFIG", '{"model": "from-env", "features": {"hooks": true}}')
    profile = get_profile_by_id("codex_acp")
    profile.env_overrides["codex_config"] = '{"model": "from-override", "features": {"hooks": true, "x": 2}}'
    workspace = tmp_path / "ws"
    workspace.mkdir()
    AcpClient(profile=profile, run_dir=tmp_path / "run", workspace=workspace, clean_read_only=True).start()
    child_env = _CaptureGuardianServer.captured[-1]["env"]
    matching = [k for k in child_env if k.upper() == "CODEX_CONFIG"]
    assert matching == ["CODEX_CONFIG"]
    assert json.loads(child_env["CODEX_CONFIG"]) == {
        "model": "from-override",
        "features": {"hooks": False, "x": 2},
    }


@pytest.mark.parametrize(
    "ambient",
    [
        '{"model": "x", "features": {"codex_hooks": true, "other": 1}}',
        '{"model": "x", "features": {"CODEX_HOOKS": true, "hooks": true, "other": 1}}',
        '{"model": "x", "features.codex_hooks": true, "codex_hooks": true, "features": {"other": 1}}',
        '{"model": "x", "FEATURES": {"hooks": true}, "features": {"other": 1}}',
    ],
)
def test_codex_hooks_alias_and_case_variants_are_stripped(ambient):
    result = merged(ambient)
    assert result == {"model": "x", "features": {"hooks": False, "other": 1}}
    blocked_top = {"codex_hooks", "features.codex_hooks", "hooks", "features.hooks"}
    assert not any(k.lower() in blocked_top for k in result)
    assert "codex_hooks" not in {k.lower() for k in result["features"]}


@pytest.mark.skipif(os.name == "nt", reason="POSIX case-sensitive environment keys")
def test_exact_uppercase_codex_config_wins_over_lowercase_ambient_key(tmp_path, monkeypatch):
    _CaptureGuardianServer.captured.clear()
    monkeypatch.setattr(acp_client_mod, "GuardianControlServer", _CaptureGuardianServer)
    monkeypatch.setattr(acp_client_mod, "GuardianControlClient", _CaptureGuardianClient)
    monkeypatch.delenv("CODEX_CONFIG", raising=False)
    monkeypatch.delenv("codex_config", raising=False)
    monkeypatch.setenv("CODEX_CONFIG", '{"model": "canonical", "features": {"codex_hooks": true}}')
    monkeypatch.setenv("codex_config", '{"model": "shadow", "features": {"hooks": true}}')
    workspace = tmp_path / "ws"
    workspace.mkdir()
    AcpClient(
        profile=get_profile_by_id("codex_acp"),
        run_dir=tmp_path / "run",
        workspace=workspace,
        clean_read_only=True,
    ).start()
    child_env = _CaptureGuardianServer.captured[-1]["env"]
    assert [k for k in child_env if k.upper() == "CODEX_CONFIG"] == ["CODEX_CONFIG"]
    assert json.loads(child_env["CODEX_CONFIG"]) == {
        "model": "canonical",
        "features": {"hooks": False},
    }


@pytest.mark.skipif(os.name == "nt", reason="POSIX case-sensitive environment keys")
def test_empty_exact_codex_config_does_not_fall_back_to_lowercase(tmp_path, monkeypatch):
    _CaptureGuardianServer.captured.clear()
    monkeypatch.setattr(acp_client_mod, "GuardianControlServer", _CaptureGuardianServer)
    monkeypatch.setattr(acp_client_mod, "GuardianControlClient", _CaptureGuardianClient)
    monkeypatch.delenv("CODEX_CONFIG", raising=False)
    monkeypatch.delenv("codex_config", raising=False)
    monkeypatch.setenv("CODEX_CONFIG", "")
    monkeypatch.setenv("codex_config", '{"model": "shadow", "features": {"hooks": true}}')
    workspace = tmp_path / "ws"
    workspace.mkdir()
    AcpClient(
        profile=get_profile_by_id("codex_acp"),
        run_dir=tmp_path / "run",
        workspace=workspace,
        clean_read_only=True,
    ).start()
    child_env = _CaptureGuardianServer.captured[-1]["env"]
    assert [k for k in child_env if k.upper() == "CODEX_CONFIG"] == ["CODEX_CONFIG"]
    assert json.loads(child_env["CODEX_CONFIG"]) == {"features": {"hooks": False}}


@pytest.mark.parametrize(
    "bad_ptr",
    [
        r"\\attacker\share\repo",
        "//attacker/share/repo",
        r"\/attacker/share/repo",
        r"/\attacker\share\repo",
        r"\\.\pipe\probe",
        r"\/./pipe/probe",
        "C:relative/gitdir",
    ],
)
def test_unc_and_device_gitdir_rejected_without_stat(workspace, tmp_path, monkeypatch, bad_ptr):
    bad = workspace / ".worktrees" / "unc_probe"
    bad.mkdir()
    (bad / ".git").write_text(f"gitdir: {bad_ptr}\n", encoding="utf-8")
    probed = []
    real_lstat = Path.lstat
    real_resolve = Path.resolve

    def spy_lstat(self):
        s = str(self)
        if "attacker" in s or "pipe" in s or "relative" in s:
            probed.append(("lstat", s))
        return real_lstat(self)

    def spy_resolve(self, *args, **kwargs):
        s = str(self)
        if "attacker" in s or "pipe" in s or "relative" in s:
            probed.append(("resolve", s))
        return real_resolve(self, *args, **kwargs)

    monkeypatch.setattr(Path, "lstat", spy_lstat)
    monkeypatch.setattr(Path, "resolve", spy_resolve)
    result = read(workspace, tmp_path)
    assert result["unc_probe"]["status"] == "untrusted worktree: git not run"
    assert probed == []


def test_reparse_worktrees_root_is_not_enumerated(tmp_path, monkeypatch):
    ws = tmp_path / "ws_link_root"
    ws.mkdir()
    git(ws, "init", "-q")
    outside = tmp_path / "outside_root"
    outside.mkdir()
    (outside / "leaked_outside_dir").mkdir()
    wt_root = ws / ".worktrees"
    if sys.platform == "win32":
        subprocess.run(["cmd", "/c", "mklink", "/J", str(wt_root), str(outside)], check=True, capture_output=True)
    else:
        symlink(wt_root, outside)
    try:
        calls = []
        real = subprocess.run

        def spy(cmd, *args, **kwargs):
            calls.append(cmd)
            return real(cmd, *args, **kwargs)

        monkeypatch.setattr(subprocess, "run", spy)
        rows = MeshGuiObserverReader(state_dir=tmp_path / "state", workspace=ws).read_worktree_diffs()["worktrees"]
        assert rows == [{"name": ".worktrees", "status": "untrusted worktree: git not run", "diff_stat": ""}]
        assert calls == []
    finally:
        if sys.platform == "win32":
            subprocess.run(["cmd", "/c", "rmdir", str(wt_root)], check=False, capture_output=True)
        elif wt_root.is_symlink():
            wt_root.unlink()


@pytest.mark.parametrize("location,snippet", [
    ("common", '\n[filter "probe"]\n\tclean = {cmd}\n'),
    ("worktree", '[filter "probe"]\n\tclean = {cmd}\n'),
    ("worktree", '\ufeff[filter "probe"]\n\tclean = {cmd}\n'),
    ("common", '\n[include]\n\tpath = {other}\n'),
    ("common", '\n[includeIf "gitdir:./"]\n\tpath = {other}\n'),
])
def test_filter_clean_and_include_git_config_fail_closed(workspace, tmp_path, location, snippet):
    wt = workspace / ".worktrees" / "good"
    marker_text = (wt / ".git").read_text(encoding="utf-8").strip()
    gitdir = (wt / marker_text[8:].strip()).resolve()
    ran = tmp_path / "filter_ran.txt"
    script = tmp_path / "probe_filter.py"
    script.write_text(
        f"import pathlib, sys; pathlib.Path({str(ran)!r}).write_text('RAN'); sys.stdout.write(sys.stdin.read())\n",
        encoding="utf-8",
    )
    (wt / ".gitattributes").write_text("* filter=probe\n", encoding="utf-8")
    (wt / "a.txt").write_text("three\n", encoding="utf-8")
    other_cfg = tmp_path / "extra.cfg"
    other_cfg.write_text("", encoding="utf-8")
    cfg_path = (workspace / ".git" / "config") if location == "common" else (gitdir / "config.worktree")
    existed = cfg_path.exists()
    original = cfg_path.read_text(encoding="utf-8") if existed else ""
    cmd = f'"{Path(sys.executable).as_posix()}" "{script.as_posix()}"'
    try:
        rendered = snippet.format(cmd=cmd, other=other_cfg.as_posix())
        if location == "common":
            cfg_path.write_text(original + rendered, encoding="utf-8")
        else:
            cfg_path.write_text(rendered, encoding="utf-8")
        row = read(workspace, tmp_path)["good"]
        assert row["status"] == "untrusted worktree: git not run"
        assert not ran.exists()
    finally:
        if existed:
            cfg_path.write_text(original, encoding="utf-8")
        else:
            cfg_path.unlink(missing_ok=True)
    assert "a.txt" in read(workspace, tmp_path)["good"]["status"]


@pytest.mark.parametrize("bom_header", [
    '\ufeff[filter "probe"]\n\tclean = echo RAN\n',
    '\ufeff[include]\n\tpath = extra.cfg\n',
    '\ufeff[includeIf "gitdir:./"]\n\tpath = extra.cfg\n',
])
def test_bom_prefixed_common_git_config_fails_closed(workspace, tmp_path, bom_header):
    cfg_path = workspace / ".git" / "config"
    original = cfg_path.read_bytes()
    try:
        cfg_path.write_bytes(bom_header.encode("utf-8") + original)
        row = read(workspace, tmp_path)["good"]
        assert row["status"] == "untrusted worktree: git not run"
    finally:
        cfg_path.write_bytes(original)
    assert "a.txt" in read(workspace, tmp_path)["good"]["status"]
