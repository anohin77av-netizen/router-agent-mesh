"""22 defensive tests. PowerShell examples go only to ParseInput."""
from dataclasses import replace
import json
from pathlib import Path
import subprocess
import sys
import threading

import pytest

from agent_mesh import permission_buffer as pb, windows_worker as ww, worker_access
from agent_mesh.acp_client import AcpClient
from agent_mesh.acp_contract_guard import AcpContractGuard, AcpTurnRequest, evaluate_acp_permission
from agent_mesh.agent_profiles import get_profile_by_id
from agent_mesh.guardian import worker_env
from agent_mesh.session_pool import AcpSessionPool
from agent_mesh.stage_kit_board import StageKitBoard, StageKitPolicy
from test_acp_cancel_and_mk7 import _FakeAcpClient, _make_pool_key

CASES = json.loads(Path(__file__).with_name("permission_cases.json").read_text(encoding="utf-8"))
NATIVE = pytest.mark.skipif(pb._find_powershell_binary() is None, reason="requires PowerShell")


def evaluate(root, script, mode):
    req = {"toolCall": {"kind": "execute", "rawInput": {"command": f"pwsh -NoProfile -Command '{script}'"}}}
    return evaluate_acp_permission(req, workspace=root, allowed_change_scope=("*",), script_policy=mode).action


@pytest.mark.parametrize("mode", ["strict", "balanced", "smart", "native"])
def test_corpus(tmp_path, mode):
    for case in CASES["DANGER"] + CASES["REVIEW"]:
        assert evaluate(tmp_path, case, mode) != "allow_once", case
    if mode in {"smart", "native"} and not pb._find_powershell_binary():
        assert evaluate(tmp_path, "git status | Out-File scratch/status.txt", mode) != "allow_once"
        return
    for case in CASES["WORK"]:
        assert evaluate(tmp_path, case, mode) == "allow_once", case
    if mode in {"smart", "native"}:
        for case in CASES["SMART"]:
            assert evaluate(tmp_path, case, mode) == "allow_once", case


def test_native_fails_closed_when_missing(tmp_path, monkeypatch):
    pb.close_default_ast_buffer()
    monkeypatch.setattr(pb, "_find_powershell_binary", lambda: None)
    assert evaluate(tmp_path, "git status", "native") == "escalate"
    assert evaluate(tmp_path, "git status", "smart") == "allow_once"
    assert evaluate(tmp_path, "git status | Out-File scratch/status.txt", "smart") == "escalate"


@NATIVE
def test_typed_ast_blocks_unsupported_commands_even_when_tokens_match():
    buf = pb.PsAstCanonicalBuffer()
    try:
        for src in ("custom-command", "git status | Out-String -BadOption", "Write-Output $(git status)"):
            assert not buf.verify_equivalence(src, src)
        assert buf.verify_equivalence("git status", "git status")
    finally:
        buf.close()


@pytest.mark.parametrize(("profile", "allowed"), [
    ("codex_acp", "OPENAI_API_KEY"), ("claude_acp", "ANTHROPIC_API_KEY"),
    ("grok_acp", "XAI_API_KEY"), ("qwen_acp", "DASHSCOPE_API_KEY"), ("agy_acp", "GEMINI_API_KEY"),
    ("", None), ("codex_acp_extra", None),
])
def test_child_environment(tmp_path, profile, allowed):
    keys = ["OPENAI_API_KEY", "ANTHROPIC_API_KEY", "DASHSCOPE_API_KEY", "GEMINI_API_KEY",
            "XAI_API_KEY", "GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY", "SSH_AUTH_SOCK",
            "OTHER_VALUE", "ROUTER_V6_GATEWAY_TOKEN", "MESH_TOKEN_FILE", "MESH_ACP_CONTAINER_ROOT"]
    env = worker_env(dict.fromkeys(keys, "synthetic"), profile_id=profile)
    assert set(env) == ({allowed} if allowed else set())
    assert not worker_env({"Github_Token": "x", "SSH_AUTH_SOCK": "s"}, ambient=False)
    code = "import os,json; print(json.dumps(sorted(k for k,v in os.environ.items() if v=='synthetic')))"
    from os import environ
    if sys.platform == "win32":
        env["SystemRoot"] = environ["SystemRoot"]
    result = subprocess.check_output([sys.executable, "-I", "-S", "-c", code], env=env, cwd=tmp_path)
    assert json.loads(result) == ([allowed] if allowed else [])


@pytest.mark.parametrize("active,good", [(0, True), (1, False), (None, False), (False, False)])
def test_write_cancellation_closes_exact_client(tmp_path, active, good):
    repo = tmp_path / "repo"
    work = repo / ".worktrees" / "task"
    work.mkdir(parents=True)
    state = tmp_path / "state"
    event = threading.Event()
    calls = []

    def prompt(client, text, cancel):
        event.set()
        return {"stop_reason": "cancelled", "result": {"stopReason": "cancelled"}}

    client = _FakeAcpClient(on_prompt=prompt)

    def close():
        calls.append("close")
        return {"cleanup_state": "verified", "complete_tree": True, "active_processes": active}

    client.close = close
    pool = AcpSessionPool(state / "pool", client_factory=lambda key: client, fail_closed_on_quarantined_key=True)
    guard = AcpContractGuard(pool=pool, state_dir=state, repo_root=repo,
                             native_allowlist=("agy",), single_agent_pilot=False,
                             secret_scanner=lambda text: False)
    key = _make_pool_key(work, read_only=False)
    req = AcpTurnRequest(agent="agy_acp", operation="start", prompt="edit", pool_key=key,
                         workspace=work, idempotency_key="one", correlation_id="one", read_only=False,
                         capability_module="code_edit", cancel_event=event)
    try:
        result = guard.execute_write_turn(req)
        assert calls == ["close"]
        assert result.complete_tree is result.stop_confirmed is good
        assert result.stop_reason == ("cancelled" if good else "cancel_unconfirmed")
        assert pool.get_slot(key) is None
        if not good:
            with pytest.raises(RuntimeError, match="STOP_UNKNOWN"):
                with pool.acquire(replace(key, profile_id="qwen_acp")):
                    pytest.fail("unverified writer may still hold this workspace")
    finally:
        pool.shutdown(grace_s=0.1)


def test_stage_trusts_bound_profile_only(tmp_path):
    p = StageKitPolicy(StageKitBoard(tmp_path / "s.sqlite"), {"base": []}, exempt_agents=("codex", "operator"))
    assert not p.is_exempt("operator", role="worker")
    assert not p.is_exempt("codex", role="worker")
    assert not p.is_exempt("acp-codex_acp-task", role="worker")
    p.bind_worker_profile("arbitrary", "codex_acp")
    assert p.is_exempt("arbitrary", role="worker")
    with pytest.raises(ValueError):
        p.bind_worker_profile("arbitrary", "agy_acp")
    p.bind_worker_profile("mixed", "")
    assert not p.is_exempt("mixed", role="worker")


def test_linked_tree_inventory(tmp_path):
    git = tmp_path / "repo" / ".git"
    admin = git / "worktrees" / "test"
    admin.mkdir(parents=True)
    wt = tmp_path / "wt"
    wt.mkdir()
    (wt / ".git").write_text("gitdir: " + str(admin), encoding="utf-8")
    report = worker_access.inspect_assignment(git.parent, wt)
    assert report["worktree"] == "allowed" and report["git_admin"] == "accessible"
    (wt / ".git").write_text("gitdir: " + str(tmp_path), encoding="utf-8")
    assert worker_access.inspect_assignment(git.parent, wt)["git_admin"] == "unknown"


def test_reject_unsafe_container_paths(tmp_path):
    with pytest.raises(PermissionError):
        ww._path(tmp_path / "x", exists=False)
    with pytest.raises(PermissionError):
        ww.image("python", ww.Container(tmp_path, "name", "pytest", False))


def test_container_never_silently_switches_back(tmp_path, monkeypatch):
    monkeypatch.setenv("MESH_ACP_CONTAINER_ROOT", str(tmp_path))
    client = AcpClient(get_profile_by_id("agy_acp"), tmp_path / "run", workspace=tmp_path)
    with pytest.raises(PermissionError):
        client.start()
    with pytest.raises(PermissionError):
        client._prepare_session_mcp_servers([{"name": "local"}])
    for method in ("terminal/create", "fs/read_text_file", "fs/write_text_file"):
        assert "error" in client._handle_callback({"id": 9, "method": method, "params": {}})
    monkeypatch.delenv("MESH_ACP_CONTAINER_ROOT")
    with pytest.raises(PermissionError):
        client.start()


@pytest.mark.skipif(sys.platform != "win32", reason="requires NTFS")
def test_real_scratch_junction(tmp_path):
    target = tmp_path / "src"
    target.mkdir()
    link = tmp_path / "scratch"
    subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", str(link), str(target)],
                   check=True, capture_output=True)
    try:
        assert evaluate(tmp_path, "git status | Out-File scratch/check.txt", "smart") != "allow_once"
    finally:
        link.rmdir()


@pytest.mark.skipif(sys.platform != "win32", reason="requires Windows AppContainer")
def test_real_appcontainer_probe(tmp_path):
    root = tmp_path / ".worktrees" / "isolated"
    root.parent.mkdir()
    private = tmp_path / "private"
    private.mkdir()
    (private / "db").write_bytes(b"synthetic")
    box = ww.provision(root, "pytest", protected=(str(private), str(private / "db")))
    try:
        # Hosted runtimes can be private. Grant RX only to a disposable, stdlib-only copy.
        import os
        import shutil
        base = Path(sys.base_prefix)
        runtime = tmp_path / "runtime"
        runtime.mkdir()
        shutil.copyfile(base / "python.exe", runtime / "python.exe")
        for dll in (*base.glob("python*.dll"), *base.glob("vcruntime*.dll")):
            shutil.copyfile(dll, runtime / dll.name)
        for directory in ("Lib", "DLLs"):
            shutil.copytree(base / directory, runtime / directory,
                            ignore=shutil.ignore_patterns("site-packages", "__pycache__", "test", "idlelib"))
        acl = Path(os.environ["SystemRoot"]) / "System32" / "icacls.exe"
        subprocess.run([str(acl), str(runtime), "/grant", f"*{ww._profile_sid(box.name)}:(OI)(CI)RX"],
                       check=True, capture_output=True)
        assert ww.run(box, str(runtime / "python.exe"), probe=True, timeout=30) == 0
        # The deliberately readable runtime must fail the same check.
        readable = replace(box, protected=(str(runtime),))
        assert ww.run(readable, str(runtime / "python.exe"), probe=True, timeout=30) == 51
    finally:
        ww._delete_profile(box.name)


def test_unconfirmed_writer_survives_task_finalization():
    from agent_mesh.task_store import TaskBook
    book = TaskBook()
    book.create_queued("cancel22", "owner")
    assert book.claim_execution("cancel22")
    result = book.finish("cancel22", state="failed", transport_status="ok", cli_exit=1,
                         envelope_valid=True, error_cause=None, require_cleanup_proof=False,
                         artifact={"execution": {"outcome": "canceled", "complete_tree": False,
                                                 "cleanup_state": "unknown", "reason": "cancel_unconfirmed"}})
    assert result["status"]["state"] == "cancel_unconfirmed"
    assert result["stop_confirmed"] is False and result["outcome"] is None


def test_git_config_only_accepts_explicit_safe_values():
    import os
    safe = {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    assert worker_env(safe, ambient=False) == safe
    assert not worker_env(safe)
    assert not worker_env(dict.fromkeys(safe, "unsafe"), ambient=False)


def test_gateway_binds_the_issued_worker_owner(tmp_path):
    from types import SimpleNamespace
    from agent_mesh.gateway.acp_dispatch_mixin import AcpDispatchMixin
    p = StageKitPolicy(StageKitBoard(tmp_path / "s.sqlite"), {"base": []}, exempt_agents=("codex",))
    gw = AcpDispatchMixin()
    gw.state_dir = gw.repo_root = tmp_path
    gw.gateway_url = "http://127.0.0.1:4940"
    gw.contract_hook = SimpleNamespace(stage_kit_policy=p)
    gw._acp_worker_tokens_lock = threading.Lock()
    gw._acp_worker_tokens = {}
    gw.token_registry = SimpleNamespace(add_token=lambda *a, **kw: None)
    gw._ensure_acp_worker_mcp_server(worker_owner_id="anon", profile_binding="codex_acp")
    assert p.is_exempt("anon", role="worker")
    with pytest.raises(ValueError):
        gw._ensure_acp_worker_mcp_server(worker_owner_id="anon", profile_binding="agy_acp")


def test_container_protected_inventory(tmp_path):
    work = tmp_path / "task"
    work.mkdir()
    private = tmp_path / "state"
    private.mkdir()
    assert ww._protected_paths(work, [str(private)]) == (str(private),)
    for value in ("relative", str(work), str(private / "missing")):
        with pytest.raises(OSError):
            ww._protected_paths(work, [value])


_ALL_PROVIDER_KEYS = {
    "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CODE_GIT_BASH_PATH",
    "XAI_API_KEY", "DASHSCOPE_API_KEY", "GEMINI_API_KEY", "CURSOR_API_KEY", "DEEPSEEK_API_KEY",
}
_AMBIENT_SECRET_KEYS = {
    "GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY", "SSH_AUTH_SOCK", "DSH_ROUTER_V6_TOKEN",
    "ANTIGRAVITY_CSRF_TOKEN", "ROUTER_V6_GATEWAY_TOKEN", "MESH_TOKEN_FILE", "HTTP_PROXY",
}


@pytest.mark.parametrize(("profile", "expected"), [
    ("codex", {"OPENAI_API_KEY"}),
    ("codex_worker", {"OPENAI_API_KEY"}),
    ("codex_acp", {"OPENAI_API_KEY"}),
    ("claude", {"ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CODE_GIT_BASH_PATH"}),
    ("claude_worker", {"ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CODE_GIT_BASH_PATH"}),
    ("claude_acp", {"ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CODE_GIT_BASH_PATH"}),
    ("grok", {"XAI_API_KEY"}),
    ("grok_worker", {"XAI_API_KEY"}),
    ("grok_acp", {"XAI_API_KEY"}),
    ("qwen", {"DASHSCOPE_API_KEY"}),
    ("qwen_worker", {"DASHSCOPE_API_KEY"}),
    ("qwen_acp", {"DASHSCOPE_API_KEY"}),
    ("agy", {"GEMINI_API_KEY"}),
    ("agy_worker", {"GEMINI_API_KEY"}),
    ("agy_acp", {"GEMINI_API_KEY"}),
    ("cursor", {"CURSOR_API_KEY"}),
    ("cursor_worker", {"CURSOR_API_KEY"}),
    ("dsh", {"DEEPSEEK_API_KEY"}),
    ("dsh_worker", {"DEEPSEEK_API_KEY"}),
    ("", set()),
    ("codex_acp_extra", set()),
    ("dsh_extra", set()),
    ("cursor_extra", set()),
])
def test_worker_env_isolates_all_provider_profiles(profile, expected):
    source = dict.fromkeys(_ALL_PROVIDER_KEYS | _AMBIENT_SECRET_KEYS, "synthetic")
    assert set(worker_env(source, profile_id=profile)) == expected
    assert set(worker_env(source, profile_id=profile, ambient=False)) == expected


def test_worker_env_preserves_windows_system_vars():
    win_vars = {
        "OS", "COMPUTERNAME", "ALLUSERSPROFILE", "PUBLIC", "COMMONPROGRAMW6432",
        "PSMODULEPATH", "NODE_OPTIONS", "POWERSHELL_TELEMETRY_OPTOUT",
    }
    source = {**dict.fromkeys(win_vars, "val"), "HTTP_PROXY": "http://proxy", "GITHUB_TOKEN": "tok"}
    assert set(worker_env(source, profile_id="")) == win_vars


def test_guardian_execution_manager_profile_env_isolation(tmp_path, monkeypatch):
    from agent_mesh.execution import ExecutionManager

    synthetic_keys = [
        "DEEPSEEK_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN",
        "CURSOR_API_KEY", "DSH_ROUTER_V6_TOKEN", "GITHUB_TOKEN",
    ]
    for key in synthetic_keys:
        monkeypatch.setenv(key, "synthetic_env_test")
    workspace = tmp_path / "ws"
    state_dir = tmp_path / "state"
    workspace.mkdir()
    state_dir.mkdir()
    manager = ExecutionManager(state_dir=state_dir, workspace=workspace, provider="direct")
    code = "import os,json; print(json.dumps(sorted(k for k,v in os.environ.items() if v=='synthetic_env_test')))"
    argv = [sys.executable, "-I", "-S", "-c", code]

    def _run(**kwargs):
        res = manager.execute(argv, cwd=workspace, deadline_s=30.0, **kwargs)
        assert res.exit_code == 0, res.stderr
        return json.loads(res.stdout.strip())

    assert _run(profile_id="dsh") == ["DEEPSEEK_API_KEY"]
    assert _run(profile_id="claude") == ["ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN"]
    assert _run() == []
    assert _run(profile_id="dsh", clean_env=True) == []


@NATIVE
def test_typed_ast_allows_windows_exe_heads():
    buf = pb.PsAstCanonicalBuffer()
    try:
        for src in (
            "git.exe status",
            "rg.exe foo src",
            "ruff.exe check src",
            "pytest.exe -q tests",
            "py -m pytest -q tests",
        ):
            assert buf.verify_equivalence(src, src), src
    finally:
        buf.close()
