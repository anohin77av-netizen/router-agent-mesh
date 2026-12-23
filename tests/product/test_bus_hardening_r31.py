"""Tests for Bus Hardening R3.1 (P0-1, P0-2, P1)."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from agent_mesh.acp_contract_guard import (
    AcpContractGuard,
    AcpTurnRequest,
    _check_substantive_acp_output,
)
from agent_mesh.contracts.execution_contracts import AuthorityMode
from agent_mesh.gemini_desktop_ui_adapter import (
    DesktopSessionProbe,
    GeminiDesktopUIAdapter,
    UIStaleContextError,
)
from agent_mesh.handoff_adapter import HandoffAdapter
from agent_mesh.hooks.contract_models import ContractDispatchContext
from agent_mesh.hooks.dispatch_lifecycle import _resolve_base_git_head
from agent_mesh.pipeline_anomaly_filter import PostRunEgressFilter
from agent_mesh.qwen_desktop_cdp_adapter import (
    UIFirstTokenTimeoutError,
    _poll_qwen_ws_reply,
)
from agent_mesh.session_pool import SessionPoolKey
from agent_mesh.task_service import TaskService
from agent_mesh.task_store import TaskBook


def _git_init_repo(root: Path) -> str:
    root.mkdir(parents=True, exist_ok=True)
    for args in (
        ["init"],
        ["config", "user.email", "test@example.invalid"],
        ["config", "user.name", "Test"],
        ["config", "commit.gpgsign", "false"],
    ):
        subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)
    (root / "tracked.py").write_text("VALUE = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(root), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "commit", "-qm", "init"], check=True, capture_output=True)
    return subprocess.run(
        ["git", "-C", str(root), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()


# ---------------------------------------------------------------------------
# P0-1a: Unified Acceptance Truth (TaskBook / TaskService / tasks/wait_any)
# ---------------------------------------------------------------------------


def test_task_book_record_acceptance_reconciles_rejected_verification(tmp_path: Path):
    book = TaskBook(tmp_path / "tasks.sqlite3")
    book.create_queued("t-rej", "owner-1")
    book.claim_execution("t-rej")
    book.finish(
        "t-rej",
        state="completed",
        artifact={"exitCode": 0, "summary": "ok"},
        transport_status="ok",
        cli_exit=0,
        envelope_valid=True,
        error_cause=None,
        require_cleanup_proof=False,
    )
    updated = book.record_acceptance(
        "t-rej",
        "REJECTED_VERIFICATION",
        wp1_contract={"acceptance_state": "REJECTED_VERIFICATION", "task_state": "FAILED"},
        task_state="FAILED",
    )
    assert updated is not None
    assert updated["acceptance"] == "REJECTED_VERIFICATION"
    assert updated["status"]["state"] == "failed"
    assert updated["outcome"] == "failed"
    assert updated["raw_outcome"] == "completed"
    assert updated["wp1_contract"]["acceptance_state"] == "REJECTED_VERIFICATION"

    persisted = book.get("t-rej")
    assert persisted is not None
    assert persisted["acceptance"] == "REJECTED_VERIFICATION"
    assert persisted["status"]["state"] == "failed"


def test_task_service_record_acceptance_accepted_and_incomplete(tmp_path: Path):
    svc = TaskService(state_dir=tmp_path, workspace=tmp_path)
    svc.register_task("t-ok", "owner-1")
    svc.finish_task("t-ok", state="completed", cli_exit=0, cleanup_verified=True)
    ok_rec = svc.record_acceptance("t-ok", "ACCEPTED", task_state="ACCEPTED")
    assert ok_rec is not None
    assert ok_rec["acceptance"] == "ACCEPTED"
    assert ok_rec["status"]["state"] == "completed"

    svc.register_task("t-inc", "owner-1")
    svc.finish_task("t-inc", state="completed", cli_exit=0, cleanup_verified=True)
    inc_rec = svc.record_acceptance("t-inc", "EVIDENCE_INCOMPLETE", task_state="QUARANTINED")
    assert inc_rec is not None
    assert inc_rec["acceptance"] == "EVIDENCE_INCOMPLETE"
    assert inc_rec["status"]["state"] == "failed"
    assert inc_rec["status"]["message"] == "evidence_incomplete"
    assert inc_rec["outcome"] == "failed"
    assert inc_rec["raw_outcome"] == "completed"


def test_tasks_wait_any_includes_acceptance(tmp_path: Path):
    from agent_mesh.a2a_mk4_gateway import MK4A2AGateway
    from agent_mesh.bus_config import ScopedTokenRegistry

    reg = ScopedTokenRegistry(tokens_by_role={"operator": "op-tok-test-value-123456"})
    gw = MK4A2AGateway(supervisor=MagicMock(), repo_root=tmp_path, state_dir=tmp_path, token_registry=reg)
    from agent_mesh.bus_lifecycle import owner_key_for_token

    owner = owner_key_for_token("op-tok-test-value-123456")
    gw.task_service.register_task("t-wait-1", owner)
    gw.task_service.finish_task("t-wait-1", state="completed", cli_exit=0, cleanup_verified=True)
    gw.task_service.record_acceptance("t-wait-1", "REJECTED_VERIFICATION", task_state="FAILED")

    resp = gw.handle_jsonrpc(
        {"jsonrpc": "2.0", "id": 1, "method": "tasks/wait_any", "params": {"task_ids": ["t-wait-1"], "timeout_s": 1.0}},
        authorization="Bearer op-tok-test-value-123456",
    )
    completed = resp["result"]["completed"]
    assert len(completed) == 1
    assert completed[0]["id"] == "t-wait-1"
    assert completed[0]["acceptance"] == "REJECTED_VERIFICATION"
    assert completed[0]["state"] == "failed"


# ---------------------------------------------------------------------------
# P0-1b/c: base_git_head + changed_files_scope + empty JSON/YAML ref
# ---------------------------------------------------------------------------


def test_resolve_base_git_head_returns_40_hex_oid(tmp_path: Path):
    head = _git_init_repo(tmp_path / "repo")
    assert _resolve_base_git_head(str(tmp_path / "repo")) == head
    assert _resolve_base_git_head(str(tmp_path / "nonexistent")) is None


def test_pipeline_anomaly_filter_scopes_changed_files_and_empty_yaml_ref(tmp_path: Path):
    repo = tmp_path / "repo"
    _git_init_repo(repo)
    # Pre-existing unrelated dirty file & new JSON/YAML files
    (repo / "unrelated.py").write_text("VALUE = 999\n", encoding="utf-8")
    (repo / "new_cfg.yaml").write_text("enabled: true\n", encoding="utf-8")
    (repo / "new_cfg.json").write_text('{"mode": "fast"}\n', encoding="utf-8")

    flt = PostRunEgressFilter(scripts_dir=tmp_path, mode=AuthorityMode.ENFORCE)
    staging = tmp_path / "staging"
    staging.mkdir()

    # Empty scope skips ALL pre-existing dirty files
    pairs_empty, _, errs_empty = flt._discover_git_changes(repo, staging, changed_files_scope=())
    assert pairs_empty == []
    assert errs_empty == []

    # Scoped only to new_cfg.yaml & new_cfg.json excludes unrelated.py and seeds empty mapping refs
    pairs, _, errs = flt._discover_git_changes(
        repo, staging, changed_files_scope=("new_cfg.yaml", "new_cfg.json")
    )
    assert errs == []
    names = sorted(p[0] for p in pairs)
    assert names == ["new_cfg.json", "new_cfg.yaml"]
    for _rel, ref_path, _tgt in pairs:
        assert ref_path.read_text(encoding="utf-8") == "{}"


def test_dispatch_context_tracks_acp_read_only_and_base_head():
    ctx = ContractDispatchContext(
        gateway_task_id="t1",
        ledger_task_id="t1",
        attempt_id="att_1",
        attempt_seq=1,
        workspace_id="ws",
        idempotency_key="ik",
        correlation_id="corr_1",
        requested_name="delegate_acp_session",
        canonical_id="mesh.acp.session",
        schema_digest="a" * 64,
        input_digest="b" * 64,
        catalog_matched=False,
        capability=None,
        authority_decision=None,
        authority_epoch=1,
        authority_mode=AuthorityMode.ENFORCE,
        replayed_task=False,
        base_git_head="c" * 40,
        is_read_only_action=False,
    )
    assert ctx.base_git_head == "c" * 40
    assert ctx.is_read_only_action is False


# ---------------------------------------------------------------------------
# P0-2: Substantive ACP Output Gate (Kill preamble false-PASS)
# ---------------------------------------------------------------------------


def test_substantive_acp_output_gate_rejects_preamble_and_tool_denied():
    qwen_preamble = (
        "I'll audit the target repository read-only first by inspecting its "
        "structure, modules, and configuration files to understand what is present "
        "before summarizing anything."
    )
    assert (
        _check_substantive_acp_output(
            reply_text=qwen_preamble,
            read_only=True,
            allow_worktree_write=False,
            files_modified=[],
            has_successful_write_cb=False,
            denied_tool_count=0,
            tool_err_count=0,
        )
        == "preamble_only_incomplete"
    )

    ru_preamble = "Сейчас я проверю структуру репозитория и посмотрю основные файлы."
    assert (
        _check_substantive_acp_output(
            reply_text=ru_preamble,
            read_only=True,
            allow_worktree_write=False,
            files_modified=[],
            has_successful_write_cb=False,
            denied_tool_count=0,
            tool_err_count=0,
        )
        == "preamble_only_incomplete"
    )

    # Tool denied must fail even when successful_tool_count > 0 if reply lacks substance
    assert (
        _check_substantive_acp_output(
            reply_text="Unable to run shell command because permission was refused.",
            read_only=True,
            allow_worktree_write=False,
            files_modified=[],
            has_successful_write_cb=False,
            denied_tool_count=1,
            tool_err_count=0,
        )
        == "tool_denied_incomplete"
    )

    # Write turn with preamble and 0 modified files
    assert (
        _check_substantive_acp_output(
            reply_text="I'll start updating the module now.",
            read_only=False,
            allow_worktree_write=True,
            files_modified=[],
            has_successful_write_cb=False,
            denied_tool_count=0,
            tool_err_count=0,
        )
        == "write_noop_incomplete"
    )

    # Explicit no-op explanation passes
    assert (
        _check_substantive_acp_output(
            reply_text="No changes needed; already fixed in HEAD.",
            read_only=False,
            allow_worktree_write=True,
            files_modified=[],
            has_successful_write_cb=False,
            denied_tool_count=0,
            tool_err_count=0,
        )
        is None
    )

    for prose_preamble in (
        "Let me check if the tests pass.",
        "I'll review the code and report any findings.",
        "I'll check if everything is ok.",
        "Сейчас я проверю, есть ли finding в коде.",
    ):
        assert (
            _check_substantive_acp_output(
                reply_text=prose_preamble,
                read_only=True,
                allow_worktree_write=False,
                files_modified=[],
                has_successful_write_cb=False,
                denied_tool_count=0,
                tool_err_count=0,
            )
            == "preamble_only_incomplete"
        ), prose_preamble

    # Tool denied must fail even when prose mentions "pass"
    assert (
        _check_substantive_acp_output(
            reply_text="I'll check if the tests pass.",
            read_only=True,
            allow_worktree_write=False,
            files_modified=[],
            has_successful_write_cb=False,
            denied_tool_count=1,
            tool_err_count=0,
        )
        == "tool_denied_incomplete"
    )

    # RW preamble mentioning "pass" with 0 modified files
    assert (
        _check_substantive_acp_output(
            reply_text="I'll edit foo.py so the tests pass.",
            read_only=False,
            allow_worktree_write=True,
            files_modified=[],
            has_successful_write_cb=False,
            denied_tool_count=0,
            tool_err_count=0,
        )
        == "write_noop_incomplete"
    )

    # RW explicit no-op starting with preamble is accepted
    assert (
        _check_substantive_acp_output(
            reply_text="Let me check — no changes needed.",
            read_only=False,
            allow_worktree_write=True,
            files_modified=[],
            has_successful_write_cb=False,
            denied_tool_count=0,
            tool_err_count=0,
        )
        is None
    )

    # Short factual answers MUST still pass
    for ok_reply in ("OK", "PASS", "4", "yes", "42", "VERDICT: PASS — 0 defects"):
        assert (
            _check_substantive_acp_output(
                reply_text=ok_reply,
                read_only=True,
                allow_worktree_write=False,
                files_modified=[],
                has_successful_write_cb=False,
                denied_tool_count=0,
                tool_err_count=0,
            )
            is None
        )


def test_acp_contract_guard_rejects_236b_preamble_end_turn(tmp_path: Path):
    from agent_mesh.session_pool import AcpSessionPool

    preamble = "I'll audit the target repo read-only and inspect the main modules before reporting back."
    fake_client = MagicMock()
    fake_client._initialized = True
    fake_client.session_id = "sid-1"
    fake_client.active_mode = None
    fake_client.last_session_modes = None
    fake_client.last_session_models = None
    fake_client.active_turn_id = None
    fake_client.tools = None
    fake_client.prompt.return_value = {
        "session_id": "sid-1",
        "turn_id": "turn-1",
        "response_text": preamble,
        "result": {"stopReason": "end_turn"},
        "client_callbacks": [{"method": "session/request_permission", "outcome": "approved"}],
    }

    pool = AcpSessionPool(state_dir=tmp_path / "pool", fail_closed_on_quarantined_key=True, client_factory=lambda _k: fake_client)
    guard = AcpContractGuard(pool=pool, state_dir=tmp_path / "guard", repo_root=tmp_path, native_allowlist=("qwen",), single_agent_pilot=False)
    key = SessionPoolKey(
        owner_key="owner-1",
        role="operator",
        profile_id="qwen_acp",
        profile_revision="1",
        canonical_workspace=str(tmp_path.resolve()),
        model_config_digest="default",
        policy_digest="ro",
    )
    res = guard.execute_turn(
        AcpTurnRequest(
            agent="qwen",
            operation="start",
            prompt="Audit this repo.",
            pool_key=key,
            workspace=tmp_path,
            idempotency_key="idem-1",
            correlation_id="corr-1",
        )
    )
    assert res.ok is False
    assert res.stop_reason == "preamble_only_incomplete"


# ---------------------------------------------------------------------------
# P1: Gemini Desktop turn correlation & UIStaleContextError
# ---------------------------------------------------------------------------


class _FakeGeminiDriver:
    def __init__(self, *, initial_title="Chat - Google Gemini", prev_reply="old answer", new_reply="fresh answer", unmarked_reply=None):
        self.title = initial_title
        self.prev_reply = prev_reply
        self.new_reply = new_reply
        self.unmarked_reply = unmarked_reply
        self._submitted = False
        self._last_start_marker = ""

    def probe_session(self):
        return DesktopSessionProbe(visible_window_count=1, gemini_hwnd=101, gemini_title="Gemini")

    def try_activate_gemini(self):
        return None

    def focus_window(self, hwnd: int) -> bool:
        return True

    def is_window_focused(self, hwnd: int) -> bool:
        return True

    def read_chat_title(self, hwnd: int) -> str:
        return self.title

    def open_or_select_chat(self, hwnd: int, title_prefix: str) -> str:
        return self.title

    def submit_prompt(self, hwnd: int, text: str) -> bool:
        self._submitted = True
        self._last_start_marker = text.strip()[:32]
        return True

    def read_latest_reply(self, hwnd: int, *, use_markers: bool = True) -> str:
        if not use_markers and self.unmarked_reply is not None:
            return self.unmarked_reply
        if not self._submitted:
            return self.prev_reply
        return self.new_reply

    def is_reply_generating(self) -> bool:
        return False


def test_gemini_desktop_correlation_fields_and_stale_guard(tmp_path: Path):
    drv = _FakeGeminiDriver(prev_reply="old", new_reply="correlated new reply")
    adapter = GeminiDesktopUIAdapter(MagicMock(spec=HandoffAdapter), tmp_path, driver=drv)
    out = adapter.ask_desktop_chat(
        workspace_id="ws",
        prompt="hello gemini",
        reply_timeout_s=2.0,
        stable_ms=80,
        request_id="req_fixed_1",
    )
    assert out["ok"] is True
    assert out["request_id"] == "req_fixed_1"
    assert out["correlation_verified"] is True
    assert len(out["prompt_sha256"]) == 64
    assert len(out["response_sha256"]) == 64
    assert out["prev_reply_sha256"] != out["response_sha256"]

    # Unmarked fallback returning identical stale previous text must raise UIStaleContextError
    stale_drv = _FakeGeminiDriver(prev_reply="stale reply", new_reply="stale reply", unmarked_reply="stale reply")
    stale_adapter = GeminiDesktopUIAdapter(MagicMock(spec=HandoffAdapter), tmp_path / "s", driver=stale_drv)
    with pytest.raises(UIStaleContextError):
        stale_adapter.poll_reply(
            101,
            timeout_s=0.3,
            stable_ms=60,
            previous_text="stale reply",
            initial_title="Chat - Google Gemini",
            prompt="hello",
            strict_correlation=True,
        )


# ---------------------------------------------------------------------------
# P1: Qwen Desktop 4-phase timeout & phase_timings_s
# ---------------------------------------------------------------------------


def test_qwen_first_token_timeout_and_phase_timings():
    never_starts = {
        "title": "Qwen",
        "url": "https://chat.qwen.ai",
        "hasInput": True,
        "assistantCount": 1,
        "reply": "old",
        "hasPhaseAnswer": False,
        "hasFooterCopy": False,
        "hasStopBtn": False,
        "thinking": False,
        "hasStreamingCodeBody": False,
        "streamingIncomplete": False,
        "generating": False,
    }
    with patch("agent_mesh.qwen_desktop_cdp_adapter._cdp_eval_on_ws", return_value=never_starts):
        with pytest.raises(UIFirstTokenTimeoutError):
            _poll_qwen_ws_reply(
                ws=MagicMock(),
                call_id=1,
                prev_count=1,
                prev_reply="old",
                url="https://chat.qwen.ai",
                title="Qwen",
                used_model="Qwen4-Max",
                reply_timeout_s=5.0,
                stable_ms=60,
                first_token_timeout_s=0.2,
                completion_timeout_s=5.0,
                ready_s=0.05,
                submit_s=0.02,
            )

    ready_state = {
        "title": "Qwen",
        "url": "https://chat.qwen.ai",
        "hasInput": True,
        "assistantCount": 2,
        "reply": "new reply complete",
        "hasPhaseAnswer": True,
        "hasFooterCopy": True,
        "hasStopBtn": False,
        "thinking": False,
        "hasStreamingCodeBody": False,
        "streamingIncomplete": False,
        "generating": False,
    }
    with patch("agent_mesh.qwen_desktop_cdp_adapter._cdp_eval_on_ws", return_value=ready_state):
        out = _poll_qwen_ws_reply(
            ws=MagicMock(),
            call_id=1,
            prev_count=1,
            prev_reply="old",
            url="https://chat.qwen.ai",
            title="Qwen",
            used_model="Qwen4-Max",
            reply_timeout_s=5.0,
            stable_ms=60,
            first_token_timeout_s=1.0,
            completion_timeout_s=5.0,
            ready_s=0.05,
            submit_s=0.02,
        )
    assert out["ok"] is True
    assert out["reply"] == "new reply complete"
    timings = out["phase_timings_s"]
    assert timings["ready_s"] == 0.05
    assert timings["submit_s"] == 0.02
    assert timings["first_token_s"] is not None
    assert timings["completion_s"] >= timings["first_token_s"]


# ---------------------------------------------------------------------------
# P1: scripts/export_wave_bundle.py
# ---------------------------------------------------------------------------


def test_export_wave_bundle_sanitizes_and_detects_secrets(tmp_path: Path):
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    local_user_path = str(Path.home() / "Claude" / "Projects" / "demo.py")
    (state_dir / "bus_worker_runs.jsonl").write_text(
        json.dumps({"status": "ok", "cli_exit": 0, "path": local_user_path}) + "\n",
        encoding="utf-8",
    )

    with sqlite3.connect(state_dir / "tasks.sqlite3") as conn:
        conn.execute("CREATE TABLE tasks (id TEXT PRIMARY KEY, record TEXT NOT NULL)")
        conn.execute(
            "INSERT INTO tasks VALUES (?, ?)",
            ("t1", json.dumps({"id": "t1", "acceptance": "ACCEPTED", "status": {"state": "completed"}, "path": local_user_path})),
        )
    with sqlite3.connect(state_dir / "execution_ledger.sqlite3") as conn:
        conn.execute(
            "CREATE TABLE tasks (task_id TEXT, acceptance_state TEXT, created_at_utc TEXT, updated_at_utc TEXT)"
        )
        conn.execute(
            "INSERT INTO tasks VALUES (?, ?, ?, ?)",
            ("t1", "ACCEPTED", "2026-12-23T12:00:00Z", "2026-12-23T12:00:01Z"),
        )
        conn.execute("CREATE TABLE attempts (task_id TEXT, started_at_utc TEXT)")
        conn.execute("CREATE TABLE evidence_receipts (task_id TEXT, created_at_utc TEXT)")
    with sqlite3.connect(state_dir / "message_board.sqlite3") as conn:
        conn.execute("CREATE TABLE board_messages (seq INTEGER, summary TEXT)")
        conn.execute("INSERT INTO board_messages VALUES (1, 'hello')")

    junit_dir = tmp_path / "junit"
    junit_dir.mkdir()
    fake_xml_tok = "sk" + "-" + "XmlSecretValue1234567890"
    (junit_dir / "test.xml").write_text(
        f'<testsuite name="s"><testcase name="t" file="C:\\\\Users\\\\OtherUser\\\\proj\\\\t.py">{fake_xml_tok}</testcase></testsuite>\n',
        encoding="utf-8",
    )
    script = Path(__file__).resolve().parents[2] / "scripts" / "export_wave_bundle.py"
    out_clean = tmp_path / "bundle_clean"
    r_ok = subprocess.run(
        [
            sys.executable,
            str(script),
            "--state-dir",
            str(state_dir),
            "--out-dir",
            str(out_clean),
            "--wave-id",
            "test-wave",
            "--junit-dir",
            str(junit_dir),
            "--sanitize-paths",
        ],
        capture_output=True,
        text=True,
    )
    assert r_ok.returncode == 0, r_ok.stderr + r_ok.stdout
    scan_ok = json.loads((out_clean / "secret_scan.json").read_text(encoding="utf-8"))
    assert scan_ok["status"] == "PASS"
    assert scan_ok["hits"] == 0
    xml_out = (out_clean / "junit" / "test.xml").read_text(encoding="utf-8")
    assert fake_xml_tok not in xml_out
    assert "OtherUser" not in xml_out
    manifest = json.loads((out_clean / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["stats"]["worker_ok_count"] == 1
    assert manifest["stats"]["ledger_accepted_count"] == 1
    assert manifest["stats"]["divergence_count"] == 0
    assert str(Path.home()) not in (out_clean / "worker_runs_delta.jsonl").read_text(encoding="utf-8")

    # Inject a dynamically assembled secret-like string -> exporter MUST return exit code 2
    fake_tok = "sk" + "-" + "TestSecretValue1234567890"
    (state_dir / "bus_worker_runs.jsonl").write_text(
        json.dumps({"status": "ok", "cli_exit": 0, "note": fake_tok}) + "\n",
        encoding="utf-8",
    )
    out_leak = tmp_path / "bundle_leak"
    r_leak = subprocess.run(
        [sys.executable, str(script), "--state-dir", str(state_dir), "--out-dir", str(out_leak)],
        capture_output=True,
        text=True,
    )
    assert r_leak.returncode == 2
    scan_leak = json.loads((out_leak / "secret_scan.json").read_text(encoding="utf-8"))
    assert scan_leak["status"] == "FAIL"
    assert scan_leak["hits"] >= 1
