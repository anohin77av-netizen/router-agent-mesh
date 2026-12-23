"""Wave -1 regression tests for denied-tool preamble abort detection in AcpContractGuard."""
from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

from agent_mesh.acp_contract_guard import AcpContractGuard, AcpTurnRequest
from agent_mesh.session_pool import AcpSessionPool, SessionPoolKey


class _ScriptedQwenClient:
    _initialized = True
    session_id = None
    last_session_modes = None
    active_mode = None

    def __init__(self, receipt: dict[str, Any]) -> None:
        self._receipt = receipt

    def initialize(self, timeout_s: float = 15.0) -> None:
        return

    def start(self) -> None:
        return

    def new_session(self, **kwargs: Any) -> None:
        self.session_id = "sid-1"

    def prompt(self, prompt: str, **kwargs: Any) -> dict[str, Any]:
        return dict(self._receipt)

    def close(self) -> dict[str, Any]:
        return {"cleanup_state": "verified", "complete_tree": True}


def _run_turn(tmp_path: Path, receipt: dict[str, Any]):
    pool = AcpSessionPool(
        state_dir=tmp_path,
        client_factory=lambda key: _ScriptedQwenClient(receipt),
        fail_closed_on_quarantined_key=True,
    )
    guard = AcpContractGuard(
        pool=pool,
        state_dir=tmp_path,
        repo_root=tmp_path,
        native_allowlist=["qwen"],
        supported_operations={"qwen": frozenset({"start", "resume"})},
    )
    key = SessionPoolKey(
        owner_key="o",
        role="worker",
        profile_id="qwen",
        profile_revision="v1",
        canonical_workspace=str(tmp_path),
        model_config_digest="c",
        policy_digest="ro",
    )
    req = AcpTurnRequest(
        agent="qwen",
        operation="start",
        prompt="Audit repo",
        pool_key=key,
        workspace=tmp_path,
        idempotency_key="idem-qwen",
        correlation_id="corr-qwen",
        deadline_s=30,
        cancel_event=threading.Event(),
    )
    return guard.execute_turn(req)


def test_denied_tool_short_preamble_marked_failed(tmp_path: Path) -> None:
    receipt = {
        "turn_id": "t1",
        "session_id": "sid-1",
        "stopReason": "end_turn",
        "response_text": "I'll audit the target repo read-only. Starting by mapping the layout and reading the named files.",
        "client_callbacks": [
            {
                "method": "session/request_permission",
                "tool_name": "run_shell_command",
                "outcome": "denied",
                "error_code": None,
            }
        ],
    }
    res = _run_turn(tmp_path, receipt)
    assert res.ok is False
    assert res.stop_reason == "tool_denied_incomplete"


def test_clean_short_reply_without_denials_stays_ok(tmp_path: Path) -> None:
    receipt = {
        "turn_id": "t2",
        "session_id": "sid-1",
        "stopReason": "end_turn",
        "response_text": '{"ok": true}',
        "client_callbacks": [],
    }
    res = _run_turn(tmp_path, receipt)
    assert res.ok is True
    assert res.stop_reason == "end_turn"
