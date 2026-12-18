"""Real AcpContractGuard watchdog and the path from a stall to the forum, with a scripted client."""

import threading
import time

import pytest

from agent_mesh import acp_activity
from agent_mesh.acp_contract_guard import AcpContractGuard, AcpStallError, AcpTurnRequest, TurnWatchdogConfig
from agent_mesh.acp_pipeline_orchestrator import _heartbeat_kwargs
from agent_mesh.forum_transport import TaskTerminalFailureError, Transport
from agent_mesh.run_lease import STALL
from agent_mesh.session_pool import AcpSessionPool, SessionPoolKey


class ScriptedClient:
    _initialized = True
    session_id = None
    last_session_modes = None
    active_mode = None

    def __init__(self, script):
        self.script = script

    def initialize(self, timeout_s=15.0):
        pass

    def start(self):
        pass

    def new_session(self, **kwargs):
        self.session_id = "sess-1"

    def prompt(self, prompt, *, session_id=None, turn_budget_s=None, on_update=None, cancel_event=None, **kwargs):
        for delay, kind in self.script:
            end = time.monotonic() + delay
            while time.monotonic() < end:
                if cancel_event is not None and cancel_event.is_set():
                    return {"stopReason": "cancelled", "response_text": "", "updates_count": 0}
                time.sleep(0.02)
            on_update({"update": {"sessionUpdate": kind, "content": {"text": "x"}}})
        return {"stopReason": "end_turn", "response_text": "done", "session_id": "sess-1",
                "updates_count": len(self.script)}

    def close(self):
        return {"cleanup_state": "verified", "complete_tree": True}


def turn(tmp_path, script, watchdog):
    pool = AcpSessionPool(state_dir=tmp_path, client_factory=lambda key: ScriptedClient(script),
                          fail_closed_on_quarantined_key=True)
    guard = AcpContractGuard(pool=pool, state_dir=tmp_path, repo_root=tmp_path, native_allowlist=["codex"],
                             supported_operations={"codex": frozenset({"start", "resume"})})
    key = SessionPoolKey(owner_key="o", role="worker", profile_id="codex", profile_revision="v1",
                         canonical_workspace=str(tmp_path), model_config_digest="c", policy_digest="ro")
    request = AcpTurnRequest(agent="codex", operation="start", prompt="hi", pool_key=key, workspace=tmp_path,
                             idempotency_key="k", correlation_id="c1", deadline_s=30, watchdog=watchdog,
                             cancel_event=threading.Event())
    beats = []
    try:
        return guard.execute_turn(request, on_heartbeat=beats.append), beats, None
    except AcpStallError as exc:
        return None, beats, exc


SLOW = [(0.1, "agent_message_chunk"), (1.6, "agent_message_chunk")]


def test_fixed_limit_kills_a_slow_but_working_agent(tmp_path):
    watchdog = TurnWatchdogConfig(ttft_timeout_s=1.0, idle_timeout_s=1.0, poll_interval_s=0.1)
    result, beats, error = turn(tmp_path, SLOW, watchdog)
    assert result is None and "STOP_STALL_IDLE" in str(error)
    assert STALL.search(str(error))


def test_wider_limit_lets_the_same_agent_finish_and_reports_gap(tmp_path):
    watchdog = TurnWatchdogConfig(ttft_timeout_s=3.0, idle_timeout_s=3.0, poll_interval_s=0.1)
    result, beats, error = turn(tmp_path, SLOW, watchdog)
    assert error is None and result.ok
    assert beats and beats[-1]["events"] >= 1 and beats[-1]["first_token_s"] is not None
    assert max(b["max_gap_s"] for b in beats) >= 1.0


def test_heartbeat_sink_feeds_registry_and_skips_executors_without_support():
    kwargs = _heartbeat_kwargs(lambda req, on_heartbeat=None: None, "run-hb")
    kwargs["on_heartbeat"]({"first_token_s": 1.5, "idle_s": 0.2, "max_gap_s": 4.0, "events": 3,
                            "reason": "STOP_LOOP", "started_at": 1.0})
    seen = acp_activity.get("run-hb")
    assert seen["max_gap_s"] == 4.0 and seen["reason"] == "STOP_LOOP" and "started_at" not in seen
    assert _heartbeat_kwargs(lambda req: None, "run-x") == {}


def test_forum_sees_the_stall_reason_from_the_task_record():
    record = {"status": {"state": "failed"}, "error_cause": "STOP_STALL_IDLE"}
    with pytest.raises(TaskTerminalFailureError) as caught:
        Transport.__new__(Transport)._acp_result("codex", "forum-" + "a" * 32, record, None)
    assert STALL.search(str(caught.value)).group(0) == "STOP_STALL_IDLE"
    with pytest.raises(TaskTerminalFailureError, match="task failed"):
        Transport.__new__(Transport)._acp_result("codex", "j", {"status": {"state": "failed"}}, None)
