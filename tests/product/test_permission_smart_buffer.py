"""Tests for the 3-contour intelligent permission buffer (21C-SmartBuffer)."""

from __future__ import annotations

import json
import time

import pytest

from agent_mesh.acp_client import AcpClient
from agent_mesh.acp_client_tools import _permission_metrics
from agent_mesh.acp_contract_guard import evaluate_acp_permission
from agent_mesh.agent_profiles import get_profile_by_id
from agent_mesh.permission_buffer import (
    _find_powershell_binary,
    close_default_ast_buffer,
    compute_effect_digest,
)

_REQUIRES_PWSH = pytest.mark.skipif(
    _find_powershell_binary() is None,
    reason="requires pwsh/powershell",
)

OPTIONS = [
    {"optionId": "yes", "kind": "allow_once"},
    {"optionId": "no", "kind": "reject_once"},
]


@pytest.fixture(scope="module", autouse=True)
def _cleanup_ast_buffer():
    yield
    close_default_ast_buffer()


def _wrap_req(script: str, *, wrapper: str | None = None, tool_call_id: str = "tc-1") -> dict:
    cmd = wrapper if wrapper is not None else f"pwsh -NoProfile -Command '{script}'"
    return {
        "toolCall": {
            "toolCallId": tool_call_id,
            "kind": "execute",
            "rawInput": {"command": cmd},
        },
        "options": OPTIONS,
    }


def _decide(root, script: str, *, policy: str = "smart", wrapper: str | None = None, **extra):
    (root / "src").mkdir(exist_ok=True)
    (root / "tests").mkdir(exist_ok=True)
    return evaluate_acp_permission(
        _wrap_req(script, wrapper=wrapper),
        workspace=root,
        allowed_change_scope=("*",),
        script_policy=policy,
        **extra,
    )


@_REQUIRES_PWSH
def test_smart_allows_multiline_comments_and_quotes_in_comments(tmp_path):
    script = "# step 1: check ''x'' | dry; run\npytest -q tests\n# step 2\ngit status"
    assert _decide(tmp_path, script, policy="smart").action == "allow_once"
    assert _decide(tmp_path, script, policy="balanced").action == "escalate"
    assert _decide(tmp_path, script, policy="strict").action == "escalate"


def test_smart_blocks_comment_quote_smuggling_and_lookalikes(tmp_path):
    for bad in (
        "git status # ''\ncalc.exe # ''",
        "Write-Output 'a\u2019; calc.exe; \u2019b'",
        'Write-Output "a\u201d; calc.exe; \u201cb"',
        "git status # '\ncalc.exe",
        "git status —short",
        "git status # text\u2028next",
        "# only",
        "git status\ngit status 2> notes.txt",
        "git status 1>&2",
        "git status & calc.exe",
    ):
        assert _decide(tmp_path, bad, policy="smart").action != "allow_once", bad


@_REQUIRES_PWSH
def test_smart_allows_stderr_merge_and_out_string(tmp_path):
    for good in (
        "pytest -q tests 2>&1 | Select-Object -First 20",
        "git status 2>&1 | Out-String",
        "git status 2>&1 | Out-String -Stream -Width 120",
    ):
        assert _decide(tmp_path, good, policy="smart").action == "allow_once", good
    assert _decide(tmp_path, "pytest -q tests 2>&1 | Select-Object -First 20", policy="balanced").action != "allow_once"
    assert _decide(tmp_path, "git status | Out-String -Width 0", policy="smart").action != "allow_once"
    assert _decide(tmp_path, "git status | Out-String notes.txt", policy="smart").action != "allow_once"


def test_smart_allows_full_pwsh_path_double_quotes_and_interior_dashes(tmp_path):
    full_path_cmd = (
        '"C:\\Program Files\\PowerShell\\7\\pwsh.exe" '
        "-NoProfile -ExecutionPolicy Bypass -Command 'git status # ok'"
    )
    assert _decide(tmp_path, "", policy="smart", wrapper=full_path_cmd).action == "allow_once"

    double_cmd = 'pwsh -NoProfile -Command "git status # ok"'
    assert _decide(tmp_path, "", policy="smart", wrapper=double_cmd).action == "allow_once"
    assert _decide(tmp_path, "", policy="balanced", wrapper=double_cmd).action != "allow_once"

    assert _decide(tmp_path, 'rg "2020–2026" src', policy="smart").action == "allow_once"
    assert _decide(tmp_path, 'Write-Output "A—B"', policy="smart").action == "allow_once"
    assert _decide(tmp_path, 'rg "2020–2026" src', policy="balanced").action != "allow_once"


@_REQUIRES_PWSH
def test_scratch_output_buffer_policy(tmp_path):
    tee_ok = "pytest -q tests 2>&1 | Tee-Object -FilePath out/scratch/pytest.log | Select-Object -First 20"
    out_ok = "git diff | Out-File -FilePath scratch/diff.txt -Encoding utf8"
    assert _decide(tmp_path, tee_ok, policy="smart").action == "allow_once"
    assert _decide(tmp_path, out_ok, policy="smart").action == "allow_once"
    assert _decide(tmp_path, tee_ok, policy="balanced").action != "allow_once"
    assert _decide(tmp_path, out_ok, policy="balanced").action != "allow_once"

    for bad in (
        "git status | Out-File -FilePath notes.txt",
        "git status | Out-File -FilePath src/app.py",
        "git status | Out-File -FilePath C:/Windows/Temp/x.txt",
        "git status | Out-File -FilePath out/scratch/../src/app.py",
        "git status | Out-File -FilePath out/scratch/x.txt -Encoding badenc",
        "git status | Tee-Object -Variable leak",
        "git status | Tee-Object -FilePath src/app.py",
        "git status | Tee-Object -FilePath out/scratch/a.log -FilePath out/scratch/b.log",
    ):
        assert _decide(tmp_path, bad, policy="smart").action != "allow_once", bad


def test_effect_digest_ignores_volatile_ids_and_invalidates_on_write(tmp_path):
    req1 = _wrap_req("git status # check", tool_call_id="call-1")
    req2 = _wrap_req("git status # check", tool_call_id="call-2")
    req1["requestId"] = "rpc-1"
    req2["requestId"] = "rpc-2"
    req1["_meta"] = {"trace": 1}
    req2["_meta"] = {"trace": 2}
    assert compute_effect_digest(req1) == compute_effect_digest(req2)

    client = AcpClient(profile=get_profile_by_id("qwen_acp"), run_dir=tmp_path, workspace=tmp_path)
    client.tools.permission_policy = {
        "use_structured_evaluator": True,
        "script_policy": "smart",
    }
    client.tools.allowed_change_scope = ("*",)
    client.tools.set_turn_context("turn-1", "task-1", "sess-1")

    client._handle_callback({"id": 1, "method": "session/request_permission", "params": req1})
    client._handle_callback({"id": 2, "method": "session/request_permission", "params": req2})

    rows = [
        json.loads(line)["permission_timing"]
        for line in (tmp_path / "client_callbacks.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert rows[0]["cache_hit"] is False
    assert rows[1]["cache_hit"] is True
    assert rows[0]["reason_code"] == "SAFE_WORKTREE_SCRIPT"
    assert rows[0]["policy_mode"] == "smart"

    # Writing a file bumps _write_generation and invalidates cached decision.
    client.tools.fs_write_text_file({"path": "new_note.txt", "content": "hi"})
    req3 = _wrap_req("git status # check", tool_call_id="call-3")
    client._handle_callback({"id": 3, "method": "session/request_permission", "params": req3})
    row3 = json.loads(
        (tmp_path / "client_callbacks.jsonl").read_text(encoding="utf-8").splitlines()[-1]
    )["permission_timing"]
    assert row3["cache_hit"] is False


def test_timeout_circuit_breaker_and_operator_reset(tmp_path):
    class FakeService:
        def __init__(self):
            self.calls = 0
            self.resolve_next = False
            self._perms = {}

        def create_permission(self, **kwargs):
            self.calls += 1
            pid = f"p-{self.calls}"
            self._perms[pid] = {
                "permission_id": pid,
                "status": "resolved" if self.resolve_next else "pending",
                "selected_option_id": "no" if self.resolve_next else None,
            }
            return self._perms[pid]

        def get_permission(self, pid):
            return self._perms.get(pid)

        def check_expired_permissions(self):
            for perm in self._perms.values():
                if perm["status"] == "pending":
                    perm["status"] = "expired"

    svc = FakeService()
    client = AcpClient(profile=get_profile_by_id("qwen_acp"), run_dir=tmp_path, workspace=tmp_path)
    client.tools.permission_policy = {
        "use_structured_evaluator": True,
        "script_policy": "smart",
        "permission_timeout_s": 0.08,
        "escalation_cooldown_s": 60.0,
        "unattended_streak_threshold": 2,
        "unattended_permission_timeout_s": 0.06,
    }
    client.tools.allowed_change_scope = ("*",)
    client.tools.task_service = svc
    client.tools.set_turn_context("turn-1", "task-1", "sess-1")

    # 1st attempt expires unanswered
    req1 = _wrap_req("unknown-cmd marker_secret_xyz", tool_call_id="tc-a")
    resp1 = client._handle_callback({"id": 10, "method": "session/request_permission", "params": req1})
    assert resp1["result"]["outcome"] == {"outcome": "cancelled"}
    assert svc.calls == 1

    # 2nd identical attempt (new toolCallId / rpc id) hits cooldown immediately
    req2 = _wrap_req("unknown-cmd marker_secret_xyz", tool_call_id="tc-b")
    t0 = time.monotonic()
    resp2 = client._handle_callback({"id": 11, "method": "session/request_permission", "params": req2})
    elapsed_ms = (time.monotonic() - t0) * 1000
    assert resp2["result"]["outcome"] == {"outcome": "cancelled"}
    assert svc.calls == 1
    assert elapsed_ms < 25.0

    # A different unknown command triggers 2nd unanswered timeout (streak=2)
    req3 = _wrap_req("another-unknown marker_secret_xyz", tool_call_id="tc-c")
    client._handle_callback({"id": 12, "method": "session/request_permission", "params": req3})
    assert svc.calls == 2
    assert client.tools.permission_buffer.effective_timeout(
        client.tools.owner_key, "sess-1", 120.0, streak_threshold=2, unattended_timeout_s=5.0
    ) == 5.0

    # Operator resolution resets unattended streak back to 0
    svc.resolve_next = True
    req4 = _wrap_req("third-unknown marker_secret_xyz", tool_call_id="tc-d")
    resp4 = client._handle_callback({"id": 13, "method": "session/request_permission", "params": req4})
    assert resp4["result"]["outcome"] == {"outcome": "selected", "optionId": "no"}
    assert client.tools.permission_buffer.effective_timeout(
        client.tools.owner_key, "sess-1", 120.0, streak_threshold=2, unattended_timeout_s=5.0
    ) == 120.0

    # Privacy checks: no raw secret markers in logs or ring-buffer summary
    log_text = (tmp_path / "client_callbacks.jsonl").read_text(encoding="utf-8")
    summary = client.tools.permission_buffer.summary()
    assert "marker_secret_xyz" not in log_text
    assert "marker_secret_xyz" not in json.dumps(summary)
    assert summary["reviews"].get("buffered_cooldown") == 1
    assert _permission_metrics.get() is None
