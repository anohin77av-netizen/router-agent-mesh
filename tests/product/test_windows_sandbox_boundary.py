"""Tests for Windows-native Sandbox Controller & Execution Boundary (agent_mesh/windows_sandbox_boundary.py).

Covers:
- Files & cwd: workspace containment, .., NUL, NTFS ADS (:stream), reserved
  device names (CON/NUL), symlink/reparse point rejection, 247-char CreateProcessW cap.
- Rights & MK4: leaf recursion block (including all CLI profiles, cursor untouched),
  read-only write/bypass flag rejection, shell wrapper rejection.
- Environment & MK7: credential scrubbing, forbidden key injection block, secret in argv block.
- Failure taxonomy: POLICY_DENIED vs CLI_SANDBOX_DENIED vs OS_PERMISSION_DENIED vs
  TIMEOUT_OR_KILL_UNCONFIRMED vs OK.
"""

from __future__ import annotations

from pathlib import Path
import stat
from types import SimpleNamespace

import pytest

from agent_mesh.windows_sandbox_boundary import (
    BoundaryDenialCode,
    BoundaryViolationError,
    WindowsJobResourceLimits,
    WindowsSandboxPolicy,
    classify_windows_outcome,
    prepare_windows_launch,
    strip_win_extended_prefix,
)


def _policy(tmp_path: Path, **overrides) -> WindowsSandboxPolicy:
    ws = tmp_path / "ws"
    ws.mkdir(exist_ok=True)
    state = tmp_path / "state"
    state.mkdir(exist_ok=True)
    params = dict(workspace=ws, state_dir=state, role="operator", hop_depth=0, read_only=True)
    params.update(overrides)
    return WindowsSandboxPolicy(**params)


def test_happy_path_normalizes_env_and_job_limits(tmp_path: Path) -> None:
    pol = _policy(tmp_path, allow_network=False, scrub_provider_keys=True)
    spec = prepare_windows_launch(
        ["codex", "exec", "-s", "read-only", "--json", "--", "inspect"],
        pol.workspace,
        pol,
        check_reparse=False,
    )
    assert spec.cli_profile == "codex"
    assert spec.cwd == pol.workspace.resolve()
    assert spec.extra_env["PYTHONUTF8"] == "1"
    assert spec.extra_env["GIT_TERMINAL_PROMPT"] == "0"
    assert spec.extra_env["PIP_NO_INDEX"] == "1"
    assert "ROUTER_V6_GATEWAY_TOKEN" in spec.drop_env
    assert "OPENAI_API_KEY" in spec.drop_env
    assert "HTTP_PROXY" in spec.drop_env
    assert spec.job_limits.active_process_limit == 32
    assert spec.job_limits.job_memory_limit_bytes == 2048 * 1024 * 1024
    assert len(spec.policy_digest) == 16


def test_rejects_cwd_escape_traversal_ads_reserved_and_long_path(tmp_path: Path) -> None:
    pol = _policy(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()

    with pytest.raises(BoundaryViolationError) as e_out:
        prepare_windows_launch(["python", "-V"], outside, pol, check_reparse=False)
    assert e_out.value.code is BoundaryDenialCode.POLICY_DENIED
    assert e_out.value.rule_id == "WIN_SBX_CWD_ESCAPE"

    with pytest.raises(BoundaryViolationError) as e_trav:
        prepare_windows_launch(["python", "-V"], str(pol.workspace / ".." / "outside"), pol, check_reparse=False)
    assert e_trav.value.rule_id == "WIN_SBX_PATH_TRAVERSAL"

    with pytest.raises(BoundaryViolationError) as e_ads:
        prepare_windows_launch(["python", "-V"], f"{pol.workspace}:hidden_stream", pol, check_reparse=False)
    assert e_ads.value.rule_id == "WIN_SBX_NTFS_ADS"

    with pytest.raises(BoundaryViolationError) as e_dev:
        prepare_windows_launch(["python", "-V"], str(pol.workspace / "CON"), pol, check_reparse=False)
    assert e_dev.value.rule_id == "WIN_SBX_RESERVED_DEVICE"

    pol_short = _policy(tmp_path, max_cwd_chars=32)
    deep = pol_short.workspace / ("a" * 40)
    deep.mkdir()
    with pytest.raises(BoundaryViolationError) as e_len:
        prepare_windows_launch(["python", "-V"], deep, pol_short, check_reparse=False)
    assert e_len.value.rule_id == "WIN_SBX_CWD_TOO_LONG"


def test_rejects_state_dir_inside_workspace_and_reparse_point(tmp_path: Path, monkeypatch) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    bad_pol = WindowsSandboxPolicy(workspace=ws, state_dir=ws / "nested_state", role="operator")
    with pytest.raises(BoundaryViolationError) as e_st:
        prepare_windows_launch(["python", "-V"], ws, bad_pol, check_reparse=False)
    assert e_st.value.rule_id == "WIN_SBX_STATE_INSIDE_WORKSPACE"

    # Simulate Windows junction / DriveFS reparse point via lstat
    pol = _policy(tmp_path)
    sub = pol.workspace / "junction_dir"
    sub.mkdir()
    real_lstat = Path.lstat

    def _fake_lstat(self: Path):
        if self.name == "junction_dir":
            return SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=0x0400)
        return real_lstat(self)

    monkeypatch.setattr(Path, "lstat", _fake_lstat)
    with pytest.raises(BoundaryViolationError) as e_rep:
        prepare_windows_launch(["python", "-V"], sub, pol, check_reparse=True)
    assert e_rep.value.rule_id == "WIN_SBX_REPARSE_REJECTED"


def test_mk4_leaf_recursion_shell_wrapper_readonly_and_mk7_secret(tmp_path: Path) -> None:
    # MK4 leaf recursion blocked for worker / hop_depth>=1 (including cursor)
    pol_leaf = _policy(tmp_path, role="worker", hop_depth=1)
    for cli in ("codex", "claude", "agy", "grok", "qwen", "cursor"):
        with pytest.raises(BoundaryViolationError) as exc:
            prepare_windows_launch([cli, "--help"], pol_leaf.workspace, pol_leaf, check_reparse=False)
        assert exc.value.rule_id == "WIN_SBX_MK4_LEAF_RECURSION"

    # Shell wrapper blocked by default
    pol_op = _policy(tmp_path, role="operator", read_only=True)
    with pytest.raises(BoundaryViolationError) as e_sh:
        prepare_windows_launch(["powershell.exe", "-Command", "echo 1"], pol_op.workspace, pol_op, check_reparse=False)
    assert e_sh.value.rule_id == "WIN_SBX_SHELL_WRAPPER_FORBIDDEN"

    # Read-only write/bypass flags blocked
    for bad_argv in (
        ["claude", "--dangerously-skip-permissions", "-p", "hi"],
        ["codex", "exec", "-s", "workspace-write", "hi"],
        ["agy", "--mode", "accept-edits", "-p", "hi"],
        ["qwen", "--approval-mode", "auto-edit", "-p", "hi"],
    ):
        with pytest.raises(BoundaryViolationError) as e_ro:
            prepare_windows_launch(bad_argv, pol_op.workspace, pol_op, check_reparse=False)
        assert e_ro.value.code is BoundaryDenialCode.POLICY_DENIED

    # Secret in argv blocked and redacted in error detail
    with pytest.raises(BoundaryViolationError) as e_sec:
        prepare_windows_launch(
            ["python", "script.py", "--hdr", "Bearer super-secret-token-999999999"],
            pol_op.workspace,
            pol_op,
            check_reparse=False,
        )
    assert e_sec.value.rule_id == "WIN_SBX_MK7_SECRET_IN_ARGV"
    assert "super-secret-token-999999999" not in str(e_sec.value)

    # Injecting scrubbed gateway token via extra_env blocked
    with pytest.raises(BoundaryViolationError) as e_env:
        prepare_windows_launch(
            ["python", "-V"],
            pol_op.workspace,
            pol_op,
            extra_env={"ROUTER_V6_GATEWAY_TOKEN": "leaked"},
            check_reparse=False,
        )
    assert e_env.value.rule_id == "WIN_SBX_ENV_FORBIDDEN_KEY"


def test_outcome_classification_separates_policy_cli_sandbox_os_and_timeout() -> None:
    # 1. Clean verified exit 0 -> OK
    ok = classify_windows_outcome(
        exit_code=0,
        stdout='{"status":"ok"}',
        stderr="",
        execution_meta={"cleanup_state": "verified", "complete_tree": True},
    )
    assert ok.ok is True and ok.code is BoundaryDenialCode.OK

    # 2. CLI sandbox denial EVEN on exit 0 -> CLI_SANDBOX_DENIED (no false PASS)
    sbx = classify_windows_outcome(
        exit_code=0,
        stdout="",
        stderr="jetski: sandbox_auto_denied for tool write_file",
        execution_meta={"cleanup_state": "verified", "complete_tree": True},
    )
    assert sbx.ok is False and sbx.code is BoundaryDenialCode.CLI_SANDBOX_DENIED

    # 3. Windows OS ACL error -> OS_PERMISSION_DENIED
    acl = classify_windows_outcome(
        exit_code=1,
        stderr="OSError: [WinError 5] Access is denied",
        execution_meta={"cleanup_state": "verified", "complete_tree": True},
    )
    assert acl.ok is False and acl.code is BoundaryDenialCode.OS_PERMISSION_DENIED

    # 4. Unconfirmed cleanup or timeout -> TIMEOUT_OR_KILL_UNCONFIRMED
    tmo = classify_windows_outcome(
        exit_code=0,
        execution_meta={"cleanup_state": "unknown", "complete_tree": False},
    )
    assert tmo.ok is False and tmo.code is BoundaryDenialCode.TIMEOUT_OR_KILL_UNCONFIRMED

    # 5. Extended prefix stripping
    assert str(strip_win_extended_prefix(Path(r"\\?\C:\router_v6"))) == r"C:\router_v6"


def test_network_and_normalized_env(tmp_path):
    from agent_mesh.windows_sandbox_boundary import NetworkPolicyMode
    policy = _policy(tmp_path, network_mode=NetworkPolicyMode.LOOPBACK_ONLY,
                     allowed_endpoints=("http://[::1]:8080",))
    spec = prepare_windows_launch(["git", "status"], ".", policy, drop_env=None)
    assert spec.extra_env["NO_PROXY"] == "127.0.0.1,localhost,::1"
    assert "HTTP_PROXY" in spec.drop_env
    for key in ("openai_api_key", "Mesh_role", "Http_Proxy", "invalid=key"):
        with pytest.raises(BoundaryViolationError):
            prepare_windows_launch(["git", "status"], ".", policy, extra_env={key: "x"})
    for mode in (NetworkPolicyMode.LOOPBACK_ONLY, NetworkPolicyMode.OFFLINE):
        bad = _policy(tmp_path, network_mode=mode, allowed_endpoints=("https://example.org",))
        with pytest.raises(BoundaryViolationError):
            prepare_windows_launch(["git", "status"], ".", bad)


def test_no_success_without_cleanup():
    assert not classify_windows_outcome(exit_code=0).ok


def test_limits_reject_invalid_values():
    for kwargs in ({"kill_on_job_close": False}, {"active_process_limit": 1.5},
                   {"job_memory_limit_mb": True}, {"die_on_unhandled_exception": "true"}):
        with pytest.raises(ValueError):
            WindowsJobResourceLimits(**kwargs)


def test_policy_through_manager_guardian_and_win32(tmp_path, monkeypatch):
    import os
    from threading import Event
    from unittest.mock import Mock
    from agent_mesh import execution, guardian, windows_job

    # Replace module references only. Changing os.name globally breaks pathlib.
    platform = Mock(wraps=os, name="platform")
    platform.name = "nt"
    platform.pathsep = ";"
    monkeypatch.setattr(execution, "os", platform)
    monkeypatch.setattr(guardian, "os", platform)
    limits = WindowsJobResourceLimits(active_process_limit=4, job_memory_limit_mb=256)
    policy = _policy(tmp_path, deadline_s=8, job_limits=limits)
    manager = execution.ExecutionManager(policy.state_dir, workspace=policy.workspace)
    attempt = manager.prepare("limits")
    stop = Event()
    stop.set()
    manager.execute(["git", "status"], cwd=".", deadline_s=10, attempt=attempt,
                    cancel_event=stop, sandbox_policy=policy)
    cfg = guardian.read_json(Path(attempt["run_dir"]) / "spawn_argv.json")
    assert cfg["execution_budget_s"] == 8
    assert cfg["boundary_policy_digest"]
    assert "OPENAI_API_KEY" in cfg["drop_env"]
    api = Mock()
    api.create_job_object.return_value = 123
    api.set_job_limits = windows_job.WindowsJobApi.set_job_limits.__get__(api)
    monkeypatch.setattr(windows_job, "WindowsJobApi", lambda: api)
    job = guardian._create_containment_job(cfg["job_name"], cfg["job_limits"])
    try:
        args = api.kernel.SetInformationJobObject.call_args.args
        info = args[2]._obj
        assert args[0] == 123
        assert info.JobMemoryLimit == 256 * 1024**2
        assert info.BasicLimitInformation.ActiveProcessLimit == 4
        assert info.BasicLimitInformation.LimitFlags == 0x2608
    finally:
        job.close()


def test_windows_live_dispatch(tmp_path):
    import os
    import sys
    from agent_mesh.execution import ExecutionManager
    if os.name != "nt":
        pytest.skip("requires Windows")
    policy = _policy(tmp_path)
    manager = ExecutionManager(policy.state_dir, workspace=policy.workspace)
    result = manager.execute([sys.executable, "-c", "print(42)"], cwd=policy.workspace,
                             deadline_s=15, sandbox_policy=policy)
    assert result.exit_code == 0, result.execution
    assert result.stdout.strip() == "42"
    assert result.execution["complete_tree"] is True
    assert result.execution["boundary_policy_digest"]


def test_output_limit(tmp_path):
    from agent_mesh.execution import _read_boundary_output
    output = tmp_path / "output.bin"
    output.write_bytes(b"abcdef")
    assert _read_boundary_output(output, 5) == (b"abcde", True)
    assert _read_boundary_output(output, 6) == (b"abcdef", False)
