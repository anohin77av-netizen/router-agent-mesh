"""Regression tests for R3.3 async ACP cancel/process identity and MK7 regex scoping."""

from __future__ import annotations

import shutil
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from agent_mesh.a2a_mk4_gateway import MK4A2AGateway
from agent_mesh.acp_client import AcpClient
from agent_mesh.acp_contract_guard import (
    AcpContractGuard,
    AcpTurnRequest,
    AcpTurnResult,
    build_mk7_secret_scanner,
)
from agent_mesh.acp_pipeline_orchestrator import WarmAcpDispatcher
from agent_mesh.agent_profiles import AgentProfile
from agent_mesh.redaction import contains_secret
from agent_mesh.session_pool import AcpSessionPool, SessionPoolKey
from agent_mesh.transport_result import QwenTransportResult


class _DummySupervisor:
    def execute(self, argv: list[str], **_kwargs: Any) -> QwenTransportResult:
        return QwenTransportResult(
            0, b"ok", b"", {"complete_tree": True, "cleanup_state": "verified", "outcome": "completed"}
        )


def _make_pool_key(workspace: Path, profile_id: str = "agy_acp", read_only: bool = True) -> SessionPoolKey:
    return SessionPoolKey(
        owner_key="gateway",
        role="worker" if read_only else "operator",
        profile_id=profile_id,
        profile_revision="1",
        canonical_workspace=str(workspace.resolve()),
        model_config_digest="default",
        policy_digest="ro" if read_only else "rw",
    )


def _wait_until(predicate, timeout_s: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return False


def _make_gateway_with_dispatcher(
    tmp_path: Path,
    dispatcher: WarmAcpDispatcher,
    *,
    grace_s: float = 0.25,
) -> tuple[MK4A2AGateway, str]:
    workspace = tmp_path / "ws"
    workspace.mkdir(exist_ok=True)
    state_dir = tmp_path / "state"
    gw = MK4A2AGateway(
        _DummySupervisor(),
        repo_root=workspace,
        state_dir=state_dir,
        acp_dispatcher=dispatcher,
    )
    gw._acp_cancel_grace_s = grace_s
    token = gw.token_registry.get_token_for_role("operator")
    return gw, token


def _send_async_acp(gw: MK4A2AGateway, token: str, task_id: str, prompt: str = "hello") -> dict[str, Any]:
    return gw.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tasks/send",
            "params": {
                "id": task_id,
                "data": {
                    "skill": "delegate_acp_session",
                    "profile_id": "agy_acp",
                    "prompt": prompt,
                    "mode": "async",
                    "read_only": True,
                },
            },
        },
        authorization=f"Bearer {token}",
    )


def _cancel_rpc(gw: MK4A2AGateway, token: str, task_id: str) -> dict[str, Any]:
    return gw.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tasks/cancel",
            "params": {"id": task_id},
        },
        authorization=f"Bearer {token}",
    )


class _FakeServer:
    def __init__(self, pid: int, create_time: int) -> None:
        self.child_pid = pid
        self.child_create_time = create_time


class _FakeAcpClient:
    def __init__(
        self,
        *,
        pid: int = 55555,
        create_time: int = 133456789012345678,
        on_prompt=None,
        spawn_on_init: bool = False,
    ) -> None:
        self._initialized = not spawn_on_init
        self._spawn_on_init = spawn_on_init
        self._pid = pid
        self._create_time = create_time
        self.server = None if spawn_on_init else _FakeServer(pid, create_time)
        self.guardian_client = None
        self.session_id = "sess_fake_1"
        self.active_turn_id: str | None = None
        self.prompt_calls = 0
        self._on_prompt = on_prompt

    def start(self) -> None:
        if not self._spawn_on_init and self.server is None:
            self.server = _FakeServer(self._pid, self._create_time)

    def initialize(self, timeout_s: float = 15.0) -> dict[str, Any]:
        if self._spawn_on_init:
            self.server = _FakeServer(self._pid, self._create_time)
        self._initialized = True
        return {"protocolVersion": 1}

    def new_session(self, **_kwargs: Any) -> str:
        self.session_id = "sess_fake_1"
        return self.session_id

    def prompt(
        self,
        prompt: str,
        *,
        session_id: str | None = None,
        turn_budget_s: float | None = None,
        on_update=None,
        cancel_event: threading.Event | None = None,
        **_kwargs: Any,
    ) -> dict[str, Any]:
        self.prompt_calls += 1
        self.active_turn_id = f"turn_{self.prompt_calls}"
        assert self._on_prompt is not None
        receipt = self._on_prompt(self, prompt, cancel_event)
        if receipt.get("stop_reason") != "cancel_unconfirmed":
            self.active_turn_id = None
        return receipt

    def close(self) -> dict[str, Any]:
        return {
            "cleanup_state": "verified",
            "complete_tree": True,
            "stop_confirmed": True,
            "active_processes": 0,
        }


_SELF_CONTAINED_REDACTION_PY = '''"""Minimal self-contained mirror of router_v6 scripts/redaction.py contract."""

from __future__ import annotations

import re

_KEY_NAME_RE = re.compile(
    r"""(?<![\\w.-])(?:(?P<lead>["'])(?P<qname>[\\w.-]+)(?P=lead)|(?P<uname>[\\w.-]+))(?=\\s*[=:])"""
)
_KEY_WORD_RE = re.compile(r"token|api[_-]?key|secret|passw(?:or)?d", re.IGNORECASE)
_KEY_VAL_RE = re.compile(
    r"""\\s*(?P<sep>[=:])\\s*(?:(?P<val_quote>["'])(?P<qval>[^"'\\r\\n]*?)(?P=val_quote)|(?P<uval>\\S+))"""
)
_BARE_SECRET_KEYS = frozenset(
    {"token", "secret", "password", "passwd", "api_key", "apikey", "access_token", "client_secret", "private_key"}
)
_PY_COMPOUND_RE = re.compile(r"^[+-]?[ \\t]*(?:if|elif|while|for|with|def|async|class|except|match|case)\\b")
_CAMEL_IDENT_RE = re.compile(r"[a-z][A-Z]")


def redact(value: str, *, generic: bool = True) -> str:
    value = re.sub(r"\\b(Bearer|Basic)\\s+\\S+", r"\\1 ***", value, flags=re.IGNORECASE)
    out: list[str] = []
    pos = 0
    for m in _KEY_NAME_RE.finditer(value):
        if m.start() < pos:
            continue
        name = m.group("qname") or m.group("uname")
        if not _KEY_WORD_RE.search(name):
            continue
        tail = _KEY_VAL_RE.match(value, m.end())
        if tail is None:
            continue
        if tail.group("sep") == ":":
            line_start = value.rfind("\\n", 0, m.start()) + 1
            line_end = value.find("\\n", m.end())
            if line_end == -1:
                line_end = len(value)
            if (
                tail.start("sep") < line_end
                and value[tail.end("sep") : line_end].strip(" \\t\\r") == ""
                and _PY_COMPOUND_RE.match(value[line_start:line_end])
            ):
                continue
            _last_ident = name.rsplit(".", 1)[-1]
            _after_eol = value[line_end + 1 :] if line_end < len(value) else ""
            if (
                tail.start("sep") < line_end
                and value[tail.end("sep") : line_end].strip(" \\t\\r") == ""
                and value[line_start : m.start()].strip(" \\t") not in ("", "-")
                and "_" not in _last_ident
                and "-" not in _last_ident
                and _CAMEL_IDENT_RE.search(_last_ident) is not None
                and re.match(r"^[ \\t]*-[ \\t]+\\S+[ \\t]+\\S+", _after_eol) is not None
            ):
                continue
        val_quote = tail.group("val_quote")
        if val_quote:
            out.append(value[pos : tail.start("qval")])
            out.append("***")
            pos = tail.end("qval")
        else:
            out.append(value[pos : m.end()])
            out.append("=***")
            pos = tail.end()
    out.append(value[pos:])
    value = "".join(out)
    value = re.sub(
        r"(?<![A-Za-z0-9])(?:sk-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{36,})",
        "***",
        value,
    )
    if not generic:
        return value
    return re.sub(r"[A-Za-z0-9_-]{32,}", "***", value)
'''


def _build_ref_repo_root(tmp_path: Path) -> Path:
    repo_root = tmp_path / "ref_repo"
    scripts_dir = repo_root / "scripts"
    scripts_dir.mkdir(parents=True, exist_ok=True)
    sibling_v6 = Path(__file__).resolve().parents[3] / "router_v6" / "scripts" / "redaction.py"
    if sibling_v6.is_file():
        shutil.copy2(sibling_v6, scripts_dir / "redaction.py")
    else:
        (scripts_dir / "redaction.py").write_text(_SELF_CONTAINED_REDACTION_PY, encoding="utf-8")
    return repo_root


def test_mk7_scanner_allows_benign_engineering_prompts(tmp_path: Path) -> None:
    empty_root = tmp_path / "empty_repo"
    empty_root.mkdir()
    fallback_scanner = build_mk7_secret_scanner(empty_root)
    ref_scanner = build_mk7_secret_scanner(_build_ref_repo_root(tmp_path))

    benign_all = [
        "kompas_core.cancellation.CancellationToken:\n      - Keeps job history",
        "KP_SHELL_MODE=legacy|unified",
        "--shell-mode unified",
    ]
    for text in benign_all:
        assert fallback_scanner(text) is False, f"fallback falsely flagged: {text!r}"
        assert contains_secret(text) is False, f"agent_mesh.redaction falsely flagged: {text!r}"

    for text in (
        "Review kompas_core.cancellation.CancellationToken:\n      - Keeps job history",
        "KP_SHELL_MODE=legacy|unified",
        "--shell-mode unified",
    ):
        assert ref_scanner(text) is False, f"ref scanner falsely flagged: {text!r}"


def test_mk7_scanner_still_blocks_real_secrets(tmp_path: Path) -> None:
    empty_root = tmp_path / "empty_repo"
    empty_root.mkdir()
    fallback_scanner = build_mk7_secret_scanner(empty_root)
    ref_scanner = build_mk7_secret_scanner(_build_ref_repo_root(tmp_path))

    single_line_secrets = [
        "Authorization: Bearer abcdefghijklmnopqrstuvwxyz1234",
        "token sk-abcdefghijklmnopqrstuvwxyz",
        "ghp_abcdefghijklmnopqrstuvwxyz1234567890",
        "api_key=supersecret123",
        "-----BEGIN RSA PRIVATE KEY-----",
    ]
    for secret in single_line_secrets:
        assert fallback_scanner(secret) is True, f"fallback missed secret: {secret!r}"
        assert contains_secret(secret) is True, f"agent_mesh.redaction missed secret: {secret!r}"
        assert ref_scanner(secret) is True, f"ref scanner missed secret: {secret!r}"

    for yaml_secret in (
        "api_key:\n  my_val77\n",
        "Here is my api_key:\n  my_val77\n",
        "Here is my apiKey:\n  abcdefghijklmnop\n",
        "Here is my refreshToken:\n  abcdefghijklmnop\n",
        "Here is my refreshToken:\n  - abcdefghijklmnop\n",
        "Here is my refresh_token:\n  abcdefghijklmnop\n",
        "password:\n  abcdefghijklmnop\n",
    ):
        assert ref_scanner(yaml_secret) is True, f"ref scanner missed YAML secret: {yaml_secret!r}"
    assert fallback_scanner("password:\n  abcdefghijklmnop\n") is True
    assert contains_secret("password:\n  abcdefghijklmnop\n") is True


def test_async_acp_publishes_process_identity_and_kills_on_unresponsive_cancel(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pid, ctime = 44556, 1735000000
    live = {(pid, ctime)}
    kills: list[tuple[int, float]] = []
    entered = threading.Event()
    saw_cancel = threading.Event()
    release_worker = threading.Event()

    def _on_prompt(_client: _FakeAcpClient, _prompt: str, cancel_event: threading.Event | None) -> dict[str, Any]:
        entered.set()
        if cancel_event is not None and cancel_event.wait(timeout=3.0):
            saw_cancel.set()
        release_worker.wait(timeout=3.0)
        return {
            "turn_id": "turn_1",
            "session_id": "sess_fake_1",
            "stop_reason": "cancel_unconfirmed",
            "result": None,
            "response_text": "",
        }

    client = _FakeAcpClient(pid=pid, create_time=ctime, on_prompt=_on_prompt, spawn_on_init=True)
    ws = tmp_path / "ws"
    ws.mkdir()
    state_dir = tmp_path / "state"
    pool = AcpSessionPool(
        state_dir / "acp_pool",
        client_factory=lambda _key: client,
        fail_closed_on_quarantined_key=True,
    )
    guard = AcpContractGuard(
        pool=pool,
        state_dir=state_dir,
        repo_root=ws,
        native_allowlist=("agy",),
        single_agent_pilot=False,
        secret_scanner=lambda _text: False,
    )
    dispatcher = WarmAcpDispatcher(state_dir=state_dir, workspace=ws, repo_root=ws, pool=pool, guard=guard)
    gw, token = _make_gateway_with_dispatcher(tmp_path, dispatcher, grace_s=0.15)

    def _fake_kill(p: int, ct: float) -> bool:
        kills.append((int(p), float(ct)))
        live.discard((int(p), int(ct)))
        return True

    monkeypatch.setattr("agent_mesh.task_service.snapshot_process_tree", lambda _p: list(live))
    monkeypatch.setattr("agent_mesh.a2a_mk4_gateway.kill_verified_process_tree", _fake_kill)
    monkeypatch.setattr(
        "agent_mesh.a2a_mk4_gateway.is_same_live_process",
        lambda p, ct: (int(p), int(ct)) in live,
    )

    try:
        resp = _send_async_acp(gw, token, "acp-unresponsive-cancel")
        assert resp["result"]["status"]["state"] == "submitted"
        assert entered.wait(timeout=3.0)

        active = gw.task_service.get_task("acp-unresponsive-cancel")
        assert active is not None
        assert active["pid"] == pid
        assert active["create_time"] == ctime
        assert active["pid"] > 0 and active["create_time"] > 0

        cancel_resp = _cancel_rpc(gw, token, "acp-unresponsive-cancel")
        cancel_rec = cancel_resp["result"]
        assert saw_cancel.is_set()
        assert kills == [(pid, float(ctime))]
        assert cancel_rec["stop_confirmed"] is True
        assert cancel_rec["status"]["state"] == "canceled"
        assert cancel_rec["outcome"] == "canceled"

        # Let the worker settle afterwards; _finish_acp_result must not overwrite canceled with cancel_unconfirmed.
        release_worker.set()
        assert _wait_until(lambda: "acp-unresponsive-cancel" not in gw._cancel_events, timeout_s=3.0)
        final_rec = gw.task_service.get_task("acp-unresponsive-cancel")
        assert final_rec is not None
        assert final_rec["stop_confirmed"] is True
        assert final_rec["status"]["state"] == "canceled"
        assert final_rec["outcome"] == "canceled"
    finally:
        release_worker.set()
        dispatcher.shutdown(grace_s=0.5)


def test_async_acp_cooperative_cancel_settles_cleanly_without_kill(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pid, ctime = 44777, 133888777666555444
    kills: list[tuple[int, float]] = []
    entered = threading.Event()

    def _on_prompt(_client: _FakeAcpClient, _prompt: str, cancel_event: threading.Event | None) -> dict[str, Any]:
        entered.set()
        assert cancel_event is not None
        assert cancel_event.wait(timeout=3.0)
        return {
            "turn_id": "turn_1",
            "session_id": "sess_fake_1",
            "stop_reason": "cancelled",
            "result": {"stopReason": "cancelled"},
            "response_text": "",
        }

    client = _FakeAcpClient(pid=pid, create_time=ctime, on_prompt=_on_prompt)
    ws = tmp_path / "ws"
    ws.mkdir()
    state_dir = tmp_path / "state"
    pool = AcpSessionPool(
        state_dir / "acp_pool",
        client_factory=lambda _key: client,
        fail_closed_on_quarantined_key=True,
    )
    guard = AcpContractGuard(
        pool=pool,
        state_dir=state_dir,
        repo_root=ws,
        native_allowlist=("agy",),
        single_agent_pilot=False,
        secret_scanner=lambda _text: False,
    )
    dispatcher = WarmAcpDispatcher(state_dir=state_dir, workspace=ws, repo_root=ws, pool=pool, guard=guard)
    gw, token = _make_gateway_with_dispatcher(tmp_path, dispatcher, grace_s=1.5)

    monkeypatch.setattr(
        "agent_mesh.a2a_mk4_gateway.kill_verified_process_tree",
        lambda p, ct: kills.append((int(p), float(ct))) or False,
    )

    try:
        resp = _send_async_acp(gw, token, "acp-coop-cancel")
        assert resp["result"]["status"]["state"] == "submitted"
        assert entered.wait(timeout=3.0)

        cancel_resp = _cancel_rpc(gw, token, "acp-coop-cancel")
        cancel_rec = cancel_resp["result"]
        assert cancel_rec["status"]["state"] == "canceled"
        assert cancel_rec["outcome"] == "canceled"
        assert cancel_rec["stop_confirmed"] is True
        assert cancel_rec["cleanup_state"] == "session_open"
        assert kills == []
        assert _wait_until(lambda: "acp-coop-cancel" not in gw._cancel_events, timeout_s=3.0)
    finally:
        dispatcher.shutdown(grace_s=0.5)


@pytest.mark.parametrize("retire", [False, True])
def test_guard_skips_prompt_when_cancel_event_is_already_set(tmp_path: Path, retire: bool) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    state_dir = tmp_path / "state"
    client = _FakeAcpClient(
        on_prompt=lambda *_args: pytest.fail("client.prompt must not be called when pre-cancelled")
    )
    pool = AcpSessionPool(
        state_dir / "acp_pool",
        client_factory=lambda _key: client,
        fail_closed_on_quarantined_key=True,
    )
    guard = AcpContractGuard(
        pool=pool,
        state_dir=state_dir,
        repo_root=ws,
        native_allowlist=("agy",),
        single_agent_pilot=False,
        secret_scanner=lambda _text: False,
    )
    published: list[tuple[int, int]] = []
    cancel_ev = threading.Event()
    cancel_ev.set()
    req = AcpTurnRequest(
        agent="agy_acp",
        operation="start",
        prompt="do not send",
        pool_key=_make_pool_key(ws),
        workspace=ws,
        idempotency_key="pre-cancel-1",
        correlation_id="pre-cancel-1",
        retire_on_cancel=retire,
        cancel_event=cancel_ev,
    )
    try:
        res = guard.execute_turn(req, on_process_started=lambda p, ct: published.append((p, ct)))
        assert client.prompt_calls == 0
        assert res.ok is False
        assert res.stop_reason == "cancelled"
        assert res.stop_confirmed is True
        assert res.cleanup_state == ("verified" if retire else "NOT_APPLICABLE")
        assert res.complete_tree is retire
        assert published == [(client.server.child_pid, client.server.child_create_time)]
    finally:
        guard.shutdown(grace_s=0.5)


def test_acp_client_prompt_marks_dead_process_after_cancel_as_cancelled(tmp_path: Path) -> None:
    methods: list[str] = []
    inspect_calls = 0

    class _DyingGuardian:
        def submit_frame(self, _op_id: str, _turn_id: str, frame: dict[str, Any]) -> dict[str, str]:
            methods.append(frame["method"])
            return {"status": "ok"}

        def read_frames(self, *_args: Any, **_kwargs: Any) -> dict[str, Any]:
            return {"status": "ok", "frames": []}

        def inspect(self) -> dict[str, Any]:
            nonlocal inspect_calls
            inspect_calls += 1
            return {"active_processes": 0 if "session/cancel" in methods else 1}

        def complete_turn(self, _turn_id: str) -> None:
            return None

    profile = AgentProfile(id="mock_cli", transport="acp_stdio", executable="python", argv=["python"])
    client = AcpClient(profile=profile, run_dir=tmp_path)
    client.session_id = "sess_mock"
    client.guardian_client = _DyingGuardian()
    cancel_ev = threading.Event()
    cancel_ev.set()

    receipt = client.prompt("die on cancel", turn_budget_s=2.0, cancel_event=cancel_ev, persist_receipt=False)

    assert methods == ["session/prompt", "session/cancel"]
    assert receipt["stop_reason"] == "cancelled"
    assert client.active_turn_id is None


def test_dispatcher_skips_on_process_started_for_custom_write_turn(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    wt = ws / ".worktrees" / "T_demo"
    wt.mkdir(parents=True)
    state_dir = tmp_path / "state"
    seen: list[AcpTurnRequest] = []

    def _custom_write_turn(req: AcpTurnRequest) -> AcpTurnResult:
        seen.append(req)
        return AcpTurnResult(
            ok=True,
            agent=req.agent,
            operation=req.operation,
            session_id="sess_w1",
            turn_id="turn_w1",
            stop_reason="end_turn",
            reply_text="done",
            stop_confirmed=True,
        )

    dispatcher = WarmAcpDispatcher(
        state_dir=state_dir,
        workspace=ws,
        repo_root=ws,
        write_turn=_custom_write_turn,
    )
    try:
        ev = threading.Event()
        out = dispatcher.dispatch_request(
            {
                "task_id": "custom-write-1",
                "profile_id": "codex_acp",
                "prompt": "edit safely",
                "read_only": False,
                "cwd": str(wt),
                "cancel_event": ev,
                "on_process_started": lambda _p, _ct: None,
            }
        )
        assert out["status"] == "ok"
        assert len(seen) == 1
        assert seen[0].cancel_event is ev
    finally:
        dispatcher.shutdown(grace_s=0.5)


def test_cooperative_cancel_sets_cancel_requested_and_persists_complete_tree(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    state_dir = tmp_path / "state"
    entered = threading.Event()

    def _on_prompt(_client: _FakeAcpClient, _prompt: str, cancel_event: threading.Event | None) -> dict[str, Any]:
        entered.set()
        assert cancel_event is not None and cancel_event.wait(timeout=3.0)
        return {
            "turn_id": "turn_1",
            "session_id": "sess_fake_1",
            "stop_reason": "cancelled",
            "result": {"stopReason": "cancelled"},
            "response_text": "",
        }

    client = _FakeAcpClient(pid=44888, create_time=133888777666555444, on_prompt=_on_prompt)
    pool = AcpSessionPool(state_dir / "acp_pool", client_factory=lambda _key: client, fail_closed_on_quarantined_key=True)
    guard = AcpContractGuard(
        pool=pool, state_dir=state_dir, repo_root=ws, native_allowlist=("agy",),
        single_agent_pilot=False, secret_scanner=lambda _text: False,
    )
    dispatcher = WarmAcpDispatcher(state_dir=state_dir, workspace=ws, repo_root=ws, pool=pool, guard=guard)
    gw, token = _make_gateway_with_dispatcher(tmp_path, dispatcher, grace_s=1.5)
    try:
        resp = _send_async_acp(gw, token, "acp-coop-req-flag")
        assert resp["result"]["status"]["state"] == "submitted"
        assert entered.wait(timeout=3.0)
        cancel_resp = _cancel_rpc(gw, token, "acp-coop-req-flag")
        rec = cancel_resp["result"]
        assert rec["cancel_requested"] is True
        assert rec["stop_confirmed"] is True
        assert rec["status"]["state"] == "canceled"
        assert rec["stop_source"] in {"cooperative_cancel", "cooperative_cancel_session_open"}
        # Repeat cancel is idempotent and does not alter verified stop
        cancel_resp2 = _cancel_rpc(gw, token, "acp-coop-req-flag")
        assert cancel_resp2["result"]["status"]["state"] == "canceled"
        assert cancel_resp2["result"]["cancel_requested"] is True
        assert cancel_resp2["result"]["stop_confirmed"] is True
        assert _wait_until(lambda: "acp-coop-req-flag" not in gw._cancel_events, timeout_s=3.0)
    finally:
        dispatcher.shutdown(grace_s=0.5)


def test_cancel_before_start_and_unconfirmed_stop_never_verified(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    state_dir = tmp_path / "state"
    gw = MK4A2AGateway(_DummySupervisor(), repo_root=ws, state_dir=state_dir)
    # Cancel before start
    gw._book.register_queued("pre-start-1", "owner-1")
    rec_pre = gw.task_service.cancel_task("pre-start-1", caller="owner-1")
    assert rec_pre["status"]["state"] == "canceled"
    assert rec_pre["cancel_requested"] is True
    assert rec_pre["stop_confirmed"] is True
    assert rec_pre["cleanup_state"] == "verified"
    assert rec_pre["complete_tree"] is True
    assert rec_pre["stop_source"] == "canceled_before_start"

    # Unconfirmed stop after start (no process identity published) MUST stay unverified
    gw._book.register_queued("unconf-1", "owner-1")
    gw._book.claim_execution("unconf-1")
    rec_unconf = gw.task_service.cancel_task("unconf-1", caller="owner-1")
    assert rec_unconf["status"]["state"] == "cancel_unconfirmed"
    assert rec_unconf["stop_confirmed"] is False
    assert rec_unconf["cleanup_state"] == "unknown"
    assert rec_unconf["complete_tree"] is False
    assert rec_unconf["stop_source"] == "cancel_unconfirmed"


def test_execute_acp_session_skill_never_overwrites_unconfirmed_turn_on_unrelated_evict(
    tmp_path: Path,
) -> None:
    """M2 + M3: unrelated idle slot eviction must never flip a failed/unconfirmed turn to verified."""
    repo = tmp_path / "repo"
    wt = repo / ".worktrees" / "T_m2"
    wt.mkdir(parents=True)
    state_dir = tmp_path / "state"
    gw = MK4A2AGateway(_DummySupervisor(), repo_root=repo, state_dir=state_dir)

    class _FakePool:
        def evict_workspace_detailed(self, _cwd: Path) -> dict[str, Any]:
            # Simulates evicting an unrelated idle slot in the same worktree.
            return {
                "evicted_count": 1,
                "closed_count": 1,
                "quarantined_count": 0,
                "active_remaining": 0,
                "all_closed": True,
            }

    class _FakeDispatcher:
        def __init__(self) -> None:
            self.pool = _FakePool()

        def __call__(self, _req: dict[str, Any]) -> dict[str, Any]:
            return {
                "status": "error",
                "exitCode": 1,
                "output": "turn failed close",
                "stop_reason": "cancel_unconfirmed",
                "stop_confirmed": False,
                "complete_tree": False,
                "cleanup_state": "unknown",
                "execution": {
                    "complete_tree": False,
                    "cleanup_state": "unknown",
                    "stop_confirmed": False,
                },
            }

    gw.acp_dispatcher = _FakeDispatcher()
    res = gw.execute_acp_session_skill({
        "_task_id": "acp-m2-test",
        "profile_id": "codex_acp",
        "prompt": "test",
        "read_only": True,
        "release_after_turn": True,
        "worktree_path": str(wt),
    })
    ex = res["execution"]
    assert ex["complete_tree"] is False
    assert ex["cleanup_state"] == "unknown"
    assert ex["stop_confirmed"] is False
    assert ex["reason"] == "cancel_unconfirmed"
    assert ex["outcome"] == "canceled"
    assert ex["session_released"] is False


def test_execute_acp_session_skill_read_only_release_cancel_unconfirmed(tmp_path: Path) -> None:
    """M3: read_only=True with release_after_turn=True enforces cancel_unconfirmed fail-closed."""
    repo = tmp_path / "repo"
    wt = repo / ".worktrees" / "T_m3"
    wt.mkdir(parents=True)
    state_dir = tmp_path / "state"
    gw = MK4A2AGateway(_DummySupervisor(), repo_root=repo, state_dir=state_dir)

    gw.acp_dispatcher = lambda _req: {
        "status": "error",
        "exitCode": 1,
        "output": "unconfirmed",
        "stop_reason": "cancel_unconfirmed",
        "cleanup_state": "unverified",
        "complete_tree": False,
    }
    res = gw.execute_acp_session_skill({
        "_task_id": "acp-m3-test",
        "profile_id": "codex_acp",
        "prompt": "test",
        "read_only": True,
        "release_after_turn": True,
        "worktree_path": str(wt),
    })
    ex = res["execution"]
    assert ex["stop_confirmed"] is False
    assert ex["complete_tree"] is False
    assert ex["cleanup_state"] == "unknown"
    assert ex["reason"] == "cancel_unconfirmed"
    assert ex["outcome"] == "canceled"


@pytest.mark.parametrize(
    "raw_resp,expected_cleanup",
    [
        (
            {
                "status": "canceled",
                "exitCode": 1,
                "output": "canceled",
                "stop_reason": "cancelled",
                "execution": {"complete_tree": False, "cleanup_state": "session_open"},
            },
            "unknown",
        ),
        (
            {
                "status": "error",
                "exitCode": 1,
                "output": "err",
                "stop_reason": "unknown",
                "execution": {"cleanup_state": "UNKNOWN"},
            },
            "unknown",
        ),
        (
            {
                "status": "error",
                "exitCode": 1,
                "output": "quar",
                "stop_reason": "cancelled",
                "execution": {"cleanup_state": "QUARANTINED"},
            },
            "quarantined",
        ),
    ],
)
def test_execute_acp_session_skill_blocks_unrelated_evict_overwrite_on_case_and_canceled(
    tmp_path: Path, raw_resp: dict[str, Any], expected_cleanup: str
) -> None:
    """Unrelated idle eviction must not flip canceled/UNKNOWN/QUARANTINED turns to verified."""
    repo = tmp_path / "repo"
    wt = repo / ".worktrees" / "T_m2_extra"
    wt.mkdir(parents=True)
    gw = MK4A2AGateway(_DummySupervisor(), repo_root=repo, state_dir=tmp_path / "state")

    class _FakePool:
        def evict_workspace_detailed(self, _cwd: Path) -> dict[str, Any]:
            return {
                "evicted_count": 1,
                "closed_count": 1,
                "quarantined_count": 0,
                "active_remaining": 0,
                "all_closed": True,
            }

    class _FakeDisp:
        pool = _FakePool()

        def __call__(self, _req: dict[str, Any]) -> dict[str, Any]:
            return dict(raw_resp)

    gw.acp_dispatcher = _FakeDisp()
    res = gw.execute_acp_session_skill({
        "_task_id": "acp-m2-extra",
        "profile_id": "codex_acp",
        "prompt": "test",
        "read_only": True,
        "release_after_turn": True,
        "worktree_path": str(wt),
    })
    ex = res["execution"]
    assert ex["complete_tree"] is False
    assert ex["cleanup_state"] == expected_cleanup
    assert ex["stop_confirmed"] is False
    assert ex["session_released"] is False


def test_execute_acp_session_skill_handles_zero_evict_with_quarantined_count(tmp_path: Path) -> None:
    """If evict_workspace_detailed reports quarantined_count>0 with evicted_count==0, fail closed."""
    repo = tmp_path / "repo"
    wt = repo / ".worktrees" / "T_m2_q0"
    wt.mkdir(parents=True)
    gw = MK4A2AGateway(_DummySupervisor(), repo_root=repo, state_dir=tmp_path / "state")

    class _FakePool:
        def evict_workspace_detailed(self, _cwd: Path) -> dict[str, Any]:
            return {
                "evicted_count": 0,
                "closed_count": 0,
                "quarantined_count": 1,
                "active_remaining": 0,
                "all_closed": False,
            }

    class _FakeDisp:
        pool = _FakePool()

        def __call__(self, _req: dict[str, Any]) -> dict[str, Any]:
            return {
                "status": "canceled",
                "exitCode": 1,
                "output": "canceled",
                "stop_reason": "cancelled",
                "stop_confirmed": True,
                "complete_tree": True,
                "cleanup_state": "verified",
            }

    gw.acp_dispatcher = _FakeDisp()
    res = gw.execute_acp_session_skill({
        "_task_id": "acp-m2-q0",
        "profile_id": "codex_acp",
        "prompt": "test",
        "read_only": True,
        "release_after_turn": True,
        "worktree_path": str(wt),
    })
    ex = res["execution"]
    assert ex["complete_tree"] is False
    assert ex["cleanup_state"] == "quarantined"
    assert ex["stop_confirmed"] is False
    assert ex["session_released"] is False


@pytest.mark.parametrize("verified", [True, False])
def test_guard_preserves_retired_tree_verified_on_timeout(tmp_path: Path, verified: bool) -> None:
    """M5: retire_on_cancel=True preserves retired_tree_verified when stop_reason=='timeout'."""
    ws = tmp_path / "ws"
    ws.mkdir()
    state_dir = tmp_path / "state"

    class _TimeoutClient(_FakeAcpClient):
        def close(self) -> dict[str, Any]:
            super().close()
            return {"cleanup_state": "verified" if verified else "unknown", "complete_tree": verified}

    client = _TimeoutClient(
        on_prompt=lambda *_args: {
            "turn_id": "turn_t",
            "session_id": "sess_fake_1",
            "stop_reason": "timeout",
            "result": {"stopReason": "timeout"},
            "response_text": "",
        }
    )
    pool = AcpSessionPool(
        state_dir / "acp_pool",
        client_factory=lambda _key: client,
        fail_closed_on_quarantined_key=True,
    )
    guard = AcpContractGuard(
        pool=pool,
        state_dir=state_dir,
        repo_root=ws,
        native_allowlist=("agy",),
        single_agent_pilot=False,
        secret_scanner=lambda _text: False,
    )
    req = AcpTurnRequest(
        agent="agy_acp",
        operation="start",
        prompt="timeout test",
        pool_key=_make_pool_key(ws),
        workspace=ws,
        idempotency_key="timeout-1",
        correlation_id="timeout-1",
        retire_on_cancel=True,
    )
    try:
        res = guard.execute_turn(req)
        assert res.ok is False
        assert res.stop_reason == "timeout"
        assert res.complete_tree is verified
        assert res.stop_confirmed is verified
        assert res.cleanup_state == ("verified" if verified else "unknown")
    finally:
        guard.shutdown(grace_s=0.5)


def test_guard_snapshots_cancel_event_inside_pool_acquire(tmp_path: Path) -> None:
    """M5: a cancel event raised AFTER pool.acquire() exits does not flip a completed turn."""
    ws = tmp_path / "ws"
    ws.mkdir()
    state_dir = tmp_path / "state"
    cancel_ev = threading.Event()
    client = _FakeAcpClient(
        on_prompt=lambda *_args: {
            "turn_id": "turn_snap",
            "session_id": "sess_fake_1",
            "stop_reason": "end_turn",
            "result": {"stopReason": "end_turn"},
            "response_text": "All checks completed cleanly.",
        }
    )
    pool = AcpSessionPool(
        state_dir / "acp_pool",
        client_factory=lambda _key: client,
        fail_closed_on_quarantined_key=True,
    )
    orig_acquire = pool.acquire

    from contextlib import contextmanager

    @contextmanager
    def acquire_then_cancel(*args: Any, **kwargs: Any):
        with orig_acquire(*args, **kwargs) as c:
            yield c
        cancel_ev.set()

    pool.acquire = acquire_then_cancel  # type: ignore[method-assign]
    guard = AcpContractGuard(
        pool=pool,
        state_dir=state_dir,
        repo_root=ws,
        native_allowlist=("agy",),
        single_agent_pilot=False,
        secret_scanner=lambda _text: False,
    )
    req = AcpTurnRequest(
        agent="agy_acp",
        operation="start",
        prompt="snapshot test",
        pool_key=_make_pool_key(ws),
        workspace=ws,
        idempotency_key="snap-1",
        correlation_id="snap-1",
        cancel_event=cancel_ev,
    )
    try:
        res = guard.execute_turn(req)
        assert res.ok is True
        assert res.stop_reason == "end_turn"
    finally:
        guard.shutdown(grace_s=0.5)
