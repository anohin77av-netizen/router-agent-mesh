"""Regression coverage for SmartBuffer. Shell strings are classified, never executed."""
from concurrent.futures import ThreadPoolExecutor
import sys
import time
from unittest.mock import patch

import pytest

from agent_mesh import permission_buffer as pb
from agent_mesh.acp_client_tools import AcpClientTools, _permission_metrics
from agent_mesh.acp_contract_guard import evaluate_acp_permission


def request(script, number=1, **extra):
    return {
        "requestId": str(number),
        "toolCall": {"kind": "execute", "toolCallId": str(number),
                     "rawInput": {"command": f"pwsh -NoProfile -Command '{script}'", **extra}},
        "options": [{"kind": "allow_once", "optionId": "yes"},
                    {"kind": "reject_once", "optionId": "no"}],
    }


def client(workspace, **kwargs):
    tools = AcpClientTools(
        workspace, permission_policy={"use_structured_evaluator": True, "script_policy": "smart"},
        allowed_change_scope=("*",), **kwargs,
    )
    tools.set_turn_context("turn1", "task1", "session1")
    return tools


def decide(root, script, scope, **extra):
    return evaluate_acp_permission(
        request(script, **extra), workspace=root, allowed_change_scope=scope, script_policy="smart",
    ).action


@pytest.mark.parametrize("script", [
    "git diff | Out-File -FilePath scratch/diff.txt",
    "git status | Tee-Object -FilePath scratch/log.txt",
    "New-Item -ItemType Directory -Path scratch/run1 -Force",
    '$env:TMP=(New-Item -ItemType Directory -Path "scratch/tmp" -Force).FullName; git status',
    "pytest --basetemp=scratch/run tests",
    "python -m pytest --basetemp scratch/tmp tests",
    "Remove-Item -LiteralPath scratch/run -Recurse -Force",
    'foreach ($name in @("scratch/run")) { Remove-Item -LiteralPath $name -Recurse -Force }',
])
def test_scratch_scope(tmp_path, script):
    if pb._find_powershell_binary() is None:
        assert decide(tmp_path, script, ("*",)) != "allow_once"
        return
    assert decide(tmp_path, script, ("src/",)) != "allow_once"
    assert decide(tmp_path, script, ("scratch/",)) == "allow_once"
    assert decide(tmp_path, script, ("*",), cwd="src") == "allow_once"
    assert decide(tmp_path, script, ("scratch/",), cwd="src") != "allow_once"
    assert decide(tmp_path, script, ("src/scratch/*",), cwd="src") == "allow_once"


@pytest.mark.parametrize("name", ["scratch/NUL.txt", "scratch/COM1", "scratch/./file", "scratch//file"])
def test_ambiguous_destinations(tmp_path, name):
    assert decide(tmp_path, "git status | Out-File " + name, ("*",)) != "allow_once"


@pytest.mark.skipif(pb._find_powershell_binary() is None, reason="requires PowerShell")
def test_revalidate_output_when_filesystem_changes(tmp_path):
    tools = client(tmp_path)
    script = "git status | Out-File scratch/result.txt"
    assert tools.session_request_permission(request(script))["outcome"]["optionId"] == "yes"
    (tmp_path / "scratch").mkdir()
    original = tmp_path / "source.txt"
    original.write_text("unchanged")
    try:
        (tmp_path / "scratch/result.txt").hardlink_to(original)
    except OSError:
        pytest.skip("volume does not support hard links")
    assert tools.session_request_permission(request(script, 2))["outcome"]["optionId"] == "no"
    assert tools.permission_buffer.summary()["cache_hits"] == 0


def test_directory_alias_requires_review(tmp_path):
    (tmp_path / "src").mkdir()
    try:
        (tmp_path / "scratch").symlink_to(tmp_path / "src", target_is_directory=True)
    except OSError:
        pytest.skip("symlinks are unavailable")
    assert decide(tmp_path, "git status | Out-File scratch/report.txt", ("*",)) != "allow_once"


def test_transient_failure_retries_without_session_switch(tmp_path):
    tools = client(tmp_path)
    script = "git status 2>&1 | Out-String"
    with patch.object(pb.PsAstCanonicalBuffer, "verify_equivalence", side_effect=[False, True]) as verify:
        for i, expected in enumerate(["no", "yes", "yes"]):
            assert tools.session_request_permission(request(script, i))["outcome"]["optionId"] == expected
        assert verify.call_count == 2
    assert tools.permission_buffer.summary()["cache_hits"] == 1


def test_decision_cache_separates_context_and_honors_review(tmp_path):
    tools = client(tmp_path)
    for i, context in enumerate([
        ("t", "job", "s", "a"), ("t", "job", "s", "b"), ("t", "job", "s2", "b"),
        ("t", "job2", "s2", "b"), ("t2", "job2", "s2", "b"),
    ]):
        tools.set_turn_context(*context)
        assert tools.session_request_permission(request("git status", i))["outcome"]["optionId"] == "yes"
    assert tools.permission_buffer.summary()["cache_hits"] == 0
    req = request("git status", 6)
    req["_meta"] = {"antigravity": {"autoReview": {"escalated": True}}}
    assert tools.session_request_permission(req)["outcome"]["optionId"] == "no"


def test_cooldown_expiration_bounded_and_independent():
    buf = pb.PermissionEscalationBuffer(cooldown_maxsize=8, session_maxsize=4, streak_ttl_s=30)
    with patch.object(pb.time, "monotonic", return_value=0) as now:
        for i in range(1000):
            buf.record_unanswered_timeout("u", str(i), str(i), cooldown_s=20)
        assert buf.summary()["active_cooldowns"] == 8
        assert buf.summary()["sessions_with_timeouts"] == 4
        buf.record_unanswered_timeout("u", "999", "last", cooldown_s=2)
        assert buf.effective_timeout("u", "999", 120) == 5
        assert not buf.check_cooldown("other", "999", "last")
        now.return_value = 3
        assert not buf.check_cooldown("u", "999", "last")
        assert buf.check_cooldown("u", "999", "999")
        now.return_value = 31
        assert buf.effective_timeout("u", "999", 120) == 120
        assert not buf._cooldowns and not buf._unanswered_streak


def test_last_poll_observes_committed_operator_decision(tmp_path):
    class Service:
        resolved = False

        def create_permission(self, **kwargs):
            return {"permission_id": "id"}

        def get_permission(self, permission_id):
            if self.resolved:
                return {"status": "resolved", "selected_option_id": "no"}
            return {"status": "pending"}

        def check_expired_permissions(self):
            self.resolved = True

    tools = client(tmp_path, task_service=Service())
    tools.permission_policy["permission_timeout_s"] = 0.01
    metrics = {}
    token = _permission_metrics.set(metrics)
    try:
        assert tools.session_request_permission(request("unknown"))["outcome"]["optionId"] == "no"
        assert metrics["review_result"] == "resolved"
        assert tools.permission_buffer.summary()["active_cooldowns"] == 0
    finally:
        _permission_metrics.reset(token)


def test_pipe_failure_timeout_and_recovery(monkeypatch):
    # A real pipe stalled before the reader starts, followed by a malformed reply and recovery.
    popen = pb.subprocess.Popen
    children = []
    workers = iter([
        "import time; time.sleep(20)",
        "print('malformed', flush=True)",
        '''import sys
for line in sys.stdin:
    print('{"ok":true}', flush=True)''',
    ])

    def launch(args, **kwargs):
        proc = popen([sys.executable, "-I", "-S", "-c", next(workers)], **kwargs)
        children.append(proc)
        return proc

    monkeypatch.setattr(pb, "_find_powershell_binary", lambda: sys.executable)
    monkeypatch.setattr(pb.subprocess, "Popen", launch)
    buf = pb.PsAstCanonicalBuffer(timeout_s=0.2, startup_timeout_s=1.5)
    metrics = {}
    token = _permission_metrics.set(metrics)
    try:
        script = "git status # " + "x" * 60000
        start = time.monotonic()
        assert not buf.verify_equivalence(script, "git status")
        assert metrics["parser_state"] == "timeout" and time.monotonic() - start < 8
        assert not buf.verify_equivalence(script, "git status")
        assert metrics["parser_state"] == "io_error"
        assert buf.verify_equivalence(script, "git status")
        assert metrics["parser_state"] == "cold"
        assert buf.verify_equivalence(script, "git status")
        assert metrics["parser_state"] == "hit"
    finally:
        _permission_metrics.reset(token)
        buf.close()
    assert len(children) == 3 and all(proc.poll() is not None for proc in children)


def test_parser_limits_without_launch():
    buf = pb.PsAstCanonicalBuffer()
    for bad in ("", "x" * 65537, "\0", "\ud800"):
        assert not buf.verify_equivalence(bad, "git status")
    assert buf._proc is None


@pytest.mark.skipif(pb._find_powershell_binary() is None, reason="requires PowerShell")
def test_concurrent_parser_and_positive_lru():
    buf = pb.PsAstCanonicalBuffer(maxsize=3)
    try:
        def check(i):
            return buf.verify_equivalence(f"git status # {i}", "git status" if i % 2 else "git diff")

        with ThreadPoolExecutor(max_workers=4) as pool:
            assert list(pool.map(check, range(16))) == [False, True] * 8
        assert len(buf._cache) == 3 and all(buf._cache.values())
    finally:
        buf.close()
    assert not buf._cache and buf._proc is None


@pytest.mark.parametrize("timeout", [float("inf"), float("nan"), -1, 0])
def test_bad_deadline_cancels_without_creating_review(tmp_path, timeout):
    tools = client(tmp_path, task_service=object())
    tools.permission_policy["permission_timeout_s"] = timeout
    assert tools.session_request_permission(request("unknown"))["outcome"]["outcome"] == "cancelled"


def test_repeated_directory_arguments_require_review(tmp_path):
    script = "New-Item -ItemType Directory -Path scratch/one -Path scratch/two"
    assert decide(tmp_path, script, ("*",)) != "allow_once"


def test_real_qwen_direct_sys_executable_pytest_and_ruff_allowed(tmp_path):
    (tmp_path / "tests" / "sub").mkdir(parents=True)
    for cmd in (
        f'"{sys.executable}" -m pytest -q --tb=short tests/test_a.py tests/sub/test_b.py',
        f'"{sys.executable}" -m ruff check tests/test_a.py',
    ):
        res = evaluate_acp_permission(
            {
                "toolCall": {
                    "kind": "execute",
                    "rawInput": {"command": cmd, "directory": str(tmp_path)},
                }
            },
            workspace=tmp_path,
            allowed_change_scope=("*",),
            script_policy="smart",
        )
        assert res.action == "allow_once", cmd
        assert res.reason == "Targeted check"


def test_real_codex_pwsh_trusted_python_and_pwd_temp_allowed(tmp_path):
    (tmp_path / "tests").mkdir(exist_ok=True)
    script = f'$env:TEMP=$env:TMP=$PWD.Path; & "{sys.executable}" -m pytest -q --tb=short tests/test_a.py'
    res = evaluate_acp_permission(
        request(script, cwd=str(tmp_path)),
        workspace=tmp_path,
        allowed_change_scope=("*",),
        script_policy="smart",
    )
    assert res.action == "allow_once"
    assert res.reason == "Safe worktree verification script"

    if pb._find_powershell_binary() is not None:
        script_pipe = (
            f'$env:TEMP=$env:TMP=$PWD.Path; & "{sys.executable}" -m pytest -q --tb=short tests/test_a.py '
            "2>&1 | Select-Object -First 20"
        )
        res_pipe = evaluate_acp_permission(
            request(script_pipe, cwd=str(tmp_path)),
            workspace=tmp_path,
            allowed_change_scope=("*",),
            script_policy="smart",
        )
        assert res_pipe.action == "allow_once"


def test_real_codex_pwsh_with_env_path_escalates_not_outside_workspace(tmp_path):
    (tmp_path / "tests").mkdir(exist_ok=True)
    cmd = (
        '"C:\\Program Files (x86)\\PowerShell\\7\\pwsh.exe" -Command '
        '\'$env:TEMP=$env:TMP=$PWD.Path; '
        "$env:PATH='C:\\Program Files\\Python312;C:\\Windows\\System32;C:\\Windows'; "
        f'& "{sys.executable}" -m pytest -q --tb=short tests/test_a.py\''
    )
    res = evaluate_acp_permission(
        {"toolCall": {"kind": "execute", "rawInput": {"command": cmd, "cwd": str(tmp_path)}}},
        workspace=tmp_path,
        allowed_change_scope=("*",),
        script_policy="smart",
    )
    assert res.action == "escalate"
    assert res.reason != "Outside workspace"


@pytest.mark.parametrize("cmd", [
    '"C:\\evil\\python.exe" -m pytest -q tests/test_a.py',
    'py -m pytest -q tests/test_a.py',
    '"pytest -q tests/test_a.py',
    f'"{sys.executable}" -m pytest -q "tests/test_a.py',
    f'"\\\\?\\{sys.executable}" -m pytest -q tests/test_a.py',
    f'"{sys.executable}." -m pytest -q tests/test_a.py',
    f'"{sys.executable}" -c "print(1)"',
    f'"{sys.executable}" -m http.server',
    "pwsh -NoProfile -Command '& \"C:\\evil\\python.exe\" -m pytest -q tests/test_a.py'",
    f"pwsh -NoProfile -Command '& \"{sys.executable}\" -m pytest -q tests/test_a.py & calc.exe'",
    f"cmd /c '& \"{sys.executable}\" -m pytest -q tests/test_a.py'",
    "pwsh -NoProfile -Command '& $cmd'",
    "pwsh -NoProfile -Command '& calc.exe'",
    f"pwsh -NoProfile -Command '$env:TEMP=\"C:/outside\"; & \"{sys.executable}\" -m pytest -q tests/test_a.py'",
])
def test_trusted_python_security_negatives_blocked(tmp_path, cmd):
    (tmp_path / "tests").mkdir(exist_ok=True)
    res = evaluate_acp_permission(
        {"toolCall": {"kind": "execute", "rawInput": {"command": cmd, "cwd": str(tmp_path)}}},
        workspace=tmp_path,
        allowed_change_scope=("*",),
        script_policy="smart",
    )
    assert res.action != "allow_once", cmd


def test_trusted_python_path_escape_still_rejected(tmp_path):
    res = evaluate_acp_permission(
        {
            "toolCall": {
                "kind": "execute",
                "rawInput": {"command": f'"{sys.executable}" -m pytest ../outside.py', "cwd": str(tmp_path)},
            }
        },
        workspace=tmp_path,
        allowed_change_scope=("*",),
        script_policy="smart",
    )
    assert res.action == "reject_once"
    assert res.reason == "Outside workspace"


def test_real_qwen_live_timeout_and_risk_metadata(tmp_path):
    (tmp_path / "tests").mkdir(exist_ok=True)
    base = {
        "command": f'"{sys.executable}" -m pytest -q --tb=short tests/test_context_levels.py',
        "description": "Run pytest smoke test",
        "directory": str(tmp_path),
    }
    res_ok = evaluate_acp_permission(
        {"toolCall": {"kind": "execute", "rawInput": {**base, "timeout": 300000, "risk": False}}},
        workspace=tmp_path,
        allowed_change_scope=("*",),
        script_policy="smart",
    )
    assert res_ok.action == "allow_once"
    assert res_ok.reason == "Targeted check"

    res_risk_true = evaluate_acp_permission(
        {"toolCall": {"kind": "execute", "rawInput": {**base, "timeout": 300000, "risk": True}}},
        workspace=tmp_path,
        allowed_change_scope=("*",),
        script_policy="smart",
    )
    assert res_risk_true.action == "escalate"

    for bad_meta in (
        {"risk": "false"},
        {"timeout": -1},
        {"timeout": True},
        {"timeout": "fast"},
    ):
        res_bad = evaluate_acp_permission(
            {"toolCall": {"kind": "execute", "rawInput": {**base, **bad_meta}}},
            workspace=tmp_path,
            allowed_change_scope=("*",),
            script_policy="smart",
        )
        assert res_bad.action == "reject_once", bad_meta


def test_real_codex_live_double_quoted_escaped_pwsh(tmp_path):
    (tmp_path / "tests").mkdir(exist_ok=True)
    escaped_exe = sys.executable.replace("\\", "\\\\")
    cmd = (
        '"C:\\\\Program Files (x86)\\\\PowerShell\\\\7\\\\pwsh.exe" -NoProfile -Command '
        f'"& \\"{escaped_exe}\\" -m pytest -q --tb=short tests/test_context_levels.py"'
    )
    res = evaluate_acp_permission(
        {"toolCall": {"kind": "execute", "rawInput": {"command": cmd, "cwd": str(tmp_path)}}},
        workspace=tmp_path,
        allowed_change_scope=("*",),
        script_policy="smart",
    )
    assert res.action == "allow_once"
    assert res.reason == "Safe worktree verification script"

    for bad_cmd in (
        'pwsh -NoProfile -Command "& \\"C:\\\\evil\\\\python.exe\\" -m pytest -q tests/test_a.py"',
        'pwsh -NoProfile -Command "Write-Output \\"$(calc.exe)\\""',
        'pwsh -NoProfile -Command "git status \\" ; calc.exe"',
    ):
        res_bad = evaluate_acp_permission(
            {"toolCall": {"kind": "execute", "rawInput": {"command": bad_cmd, "cwd": str(tmp_path)}}},
            workspace=tmp_path,
            allowed_change_scope=("*",),
            script_policy="smart",
        )
        assert res_bad.action != "allow_once", bad_cmd


def test_host_symlink_sys_executable_allowed_but_other_symlink_rejected(tmp_path, monkeypatch):
    from agent_mesh import ps_containment as pc

    (tmp_path / "tests").mkdir(exist_ok=True)
    host_link = tmp_path / "host_python_link"
    evil_link = tmp_path / "evil_python_link"
    use_real_symlinks = False
    try:
        host_link.symlink_to(sys.executable)
        evil_link.symlink_to(sys.executable)
        use_real_symlinks = True
    except OSError:
        # Windows without Developer Mode / SeCreateSymbolicLinkPrivilege: simulate symlink via real files.
        host_link.write_bytes(b"")
        evil_link.write_bytes(b"")

    monkeypatch.setattr(pc.sys, "executable", str(host_link))
    assert pc.is_trusted_python_head(str(host_link)) is True
    assert pc.is_trusted_python_head(str(evil_link)) is False

    res_ok = evaluate_acp_permission(
        {
            "toolCall": {
                "kind": "execute",
                "rawInput": {"command": f'"{host_link}" -m pytest -q tests/test_a.py', "cwd": str(tmp_path)},
            }
        },
        workspace=tmp_path,
        allowed_change_scope=("*",),
        script_policy="smart",
    )
    assert res_ok.action == "allow_once"

    res_evil = evaluate_acp_permission(
        {
            "toolCall": {
                "kind": "execute",
                "rawInput": {"command": f'"{evil_link}" -m pytest -q tests/test_a.py', "cwd": str(tmp_path)},
            }
        },
        workspace=tmp_path,
        allowed_change_scope=("*",),
        script_policy="smart",
    )
    assert res_evil.action != "allow_once"
    if use_real_symlinks:
        assert host_link.is_symlink() and evil_link.is_symlink()


def test_real_qwen_read_file_and_readonly_roots(tmp_path):
    from agent_mesh import acp_client_tools as act

    ws = tmp_path / "ws"
    ws.mkdir()
    ro = tmp_path / "pkg_ro"
    ro.mkdir()
    ro_file = ro / "runtime_config.py"
    ro_file.write_text("# ok\n", encoding="utf-8")
    (ro / ".env").write_text("SECRET=1\n", encoding="utf-8")
    other = tmp_path / "other"
    other.mkdir()
    other_file = other / "secret.txt"
    other_file.write_text("no\n", encoding="utf-8")

    # Exact live qwen_acp read_file frame shape (rawInput.file_path + locations).
    def read_req(target, *, kind="read"):
        return {
            "toolCall": {
                "kind": kind,
                "locations": [{"path": str(target)}],
                "rawInput": {"file_path": str(target)},
                "_meta": {"toolName": "read_file"},
            },
            "options": [
                {"kind": "allow_once", "optionId": "yes"},
                {"kind": "reject_once", "optionId": "no"},
            ],
        }

    # Allowed inside readonly_roots for read and search.
    assert evaluate_acp_permission(
        read_req(ro_file), workspace=ws, readonly_roots=(ro,), script_policy="smart",
    ).action == "allow_once"
    assert evaluate_acp_permission(
        {"toolCall": {"kind": "search", "locations": [], "rawInput": {"path": str(ro), "pattern": "*.py"}}},
        workspace=ws, readonly_roots=(ro,), script_policy="smart",
    ).action == "allow_once"

    # Strictly denied for write/edit, outside dir, .env, traversal, and mismatched locations.
    assert evaluate_acp_permission(
        read_req(ro_file, kind="write"), workspace=ws, allowed_change_scope=("*",),
        readonly_roots=(ro,), script_policy="smart",
    ).action == "reject_once"
    assert evaluate_acp_permission(
        read_req(other_file), workspace=ws, readonly_roots=(ro,), script_policy="smart",
    ).action == "reject_once"
    assert evaluate_acp_permission(
        read_req(ro / ".env"), workspace=ws, readonly_roots=(ro,), script_policy="smart",
    ).action == "reject_once"
    assert evaluate_acp_permission(
        read_req(str(ro) + "/../other/secret.txt"), workspace=ws, readonly_roots=(ro,), script_policy="smart",
    ).action == "reject_once"
    assert evaluate_acp_permission(
        {
            "toolCall": {
                "kind": "read",
                "locations": [{"path": str(ws / "a.py")}],
                "rawInput": {"file_path": str(ro_file)},
            }
        },
        workspace=ws, readonly_roots=(ro,), script_policy="smart",
    ).action == "escalate"

    # AcpClientTools automatically permits reading the agent_mesh package when allow_fs_read=True,
    # and strictly denies it when allow_fs_read=False.
    pkg_file = act.Path(act.__file__).resolve().parent / "runtime_config.py"
    tools_rw = AcpClientTools(
        ws, permission_policy={"use_structured_evaluator": True, "script_policy": "smart"},
        allow_fs_read=True, allowed_change_scope=("*",),
    )
    tools_rw.set_turn_context("t1", "task1", "s1")
    assert tools_rw.session_request_permission(read_req(pkg_file))["outcome"]["optionId"] == "yes"
    read_res = tools_rw.fs_read_text_file({"path": str(pkg_file)})
    assert "def " in read_res["content"]
    assert pkg_file not in tools_rw.read_snapshots
    with pytest.raises(PermissionError):
        tools_rw.fs_write_text_file({"path": str(pkg_file), "content": "nope"})

    tools_ro_custom = AcpClientTools(ws, allow_fs_read=True, readonly_roots=(ro,))
    assert tools_ro_custom.fs_read_text_file({"path": str(ro_file)})["content"] == "# ok\n"
    with pytest.raises(PermissionError):
        tools_ro_custom.fs_read_text_file({"path": str(ro / ".env")})
    with pytest.raises(PermissionError):
        tools_ro_custom.fs_read_text_file({"path": str(other_file)})

    tools_no_fs = AcpClientTools(
        ws, permission_policy={"use_structured_evaluator": True, "script_policy": "smart"},
        allow_fs_read=False,
    )
    tools_no_fs.set_turn_context("t2", "task2", "s2")
    assert tools_no_fs.session_request_permission(read_req(pkg_file))["outcome"]["optionId"] == "no"
    with pytest.raises(PermissionError):
        tools_no_fs.fs_read_text_file({"path": str(pkg_file)})
