"""Identical keepalives: historical default, strict mode, and the bounded grace window."""

import time

import pytest
from test_run_lease_guard import ScriptedClient, turn

from agent_mesh.acp_contract_guard import TurnTelemetryTracker, TurnWatchdogConfig
from agent_mesh.run_lease import Lease

START = {"sessionUpdate": "agent_message_chunk", "content": {"text": "start"}}
BEAT = {"sessionUpdate": "tool_call_update", "toolCallId": "read-1", "status": "in_progress"}


def run(config, beats, check_at, *, kind=BEAT):
    clock = [0.0]
    tracker = TurnTelemetryTracker(config, clock=lambda: clock[0])
    clock[0] = 1.0
    tracker.record_update(START)
    for clock[0] in beats:
        tracker.record_update(dict(kind))
    clock[0] = check_at
    return tracker.check_breach(check_at)


def every(step, end):
    return [float(t) for t in range(1, end + 1, step)]


def test_default_keeps_counting_keepalives_like_before():
    assert run(TurnWatchdogConfig(), every(30, 300), 300) is None
    assert run(TurnWatchdogConfig(), every(30, 300), 360) == "STOP_STALL_IDLE"
    assert run(TurnWatchdogConfig(keepalive_grace_s=None), every(30, 300), 300) is None


def test_strict_mode_treats_identical_keepalives_as_stuck():
    assert run(TurnWatchdogConfig(keepalive_grace_s=0.0), every(20, 61), 61) == "STOP_STALL_IDLE"


def test_grace_holds_the_turn_for_a_bounded_time():
    config = TurnWatchdogConfig(idle_timeout_s=45, keepalive_grace_s=120)
    assert run(config, every(20, 160), 161) is None
    assert run(config, every(20, 180), 181) == "STOP_STALL_IDLE"


def test_grace_ends_when_keepalives_stop():
    config = TurnWatchdogConfig(idle_timeout_s=45, keepalive_grace_s=300)
    assert run(config, every(20, 100), 120) is None
    assert run(config, every(20, 100), 130) == "STOP_STALL_IDLE"


def test_real_progress_restarts_the_grace_window():
    config = TurnWatchdogConfig(idle_timeout_s=45, keepalive_grace_s=60)
    clock = [1.0]
    tracker = TurnTelemetryTracker(config, clock=lambda: clock[0])
    tracker.record_update(START)
    for now in (20, 40, 60, 80):
        clock[0] = float(now)
        tracker.record_update(dict(BEAT))
    clock[0] = 90.0
    tracker.record_update({**BEAT, "rawOutput": "page 2"})
    for now in (110, 130, 150):
        clock[0] = float(now)
        tracker.record_update({**BEAT, "rawOutput": "page 2"})
    assert tracker.check_breach(150.0) is None
    # Control: the same keepalives without the real progress at 90 s are already stuck.
    assert run(config, every(20, 150), 150) == "STOP_STALL_IDLE"


def test_repeated_text_never_gets_grace():
    status = {"sessionUpdate": "agent_thought_chunk", "content": {"text": "still reading files"}}
    for grace in (None, 0.0, 100.0):
        config = TurnWatchdogConfig(suppress_repeated_status=True, keepalive_grace_s=grace)
        assert run(config, every(20, 61), 61, kind=status) == "STOP_STALL_IDLE"
    # Without suppression, repeated text still counts as progress, as before.
    assert run(TurnWatchdogConfig(), every(20, 61), 61, kind=status) is None


def test_tool_keepalives_hold_but_chatter_does_not():
    config = TurnWatchdogConfig(idle_timeout_s=45, suppress_repeated_status=True, keepalive_grace_s=300)
    assert run(config, every(20, 200), 200) is None


@pytest.mark.parametrize("bad", [-1, float("nan"), float("inf"), 3601, True, "5"])
def test_invalid_grace_is_rejected(bad):
    with pytest.raises(ValueError):
        TurnWatchdogConfig(keepalive_grace_s=bad)


def test_lease_sends_a_bounded_grace_to_the_watchdog():
    import sqlite3

    from agent_mesh.run_lease import SCHEMA

    db = sqlite3.connect(":memory:")
    db.executescript(SCHEMA)
    assert Lease(mode="adaptive").limits(db, "p", "codex")["watchdog"]["keepalive_grace_s"] == 300.0
    assert Lease.from_config({"mode": "adaptive", "keepalive_grace_s": 0}).keepalive_grace == 0.0
    for bad in (-1, 601, True, float("nan")):
        with pytest.raises(ValueError):
            Lease(mode="adaptive", keepalive_grace_s=bad)


class KeepaliveClient(ScriptedClient):
    """Says one thing, then sends the same keepalive until `seconds` have passed."""

    def __init__(self, seconds):
        super().__init__([])
        self.seconds = seconds

    def prompt(self, prompt, *, on_update=None, cancel_event=None, **kwargs):
        on_update({"update": START})
        end = time.monotonic() + self.seconds
        while time.monotonic() < end:
            if cancel_event is not None and cancel_event.is_set():
                return {"stopReason": "cancelled", "response_text": "", "updates_count": 0}
            time.sleep(0.25)
            on_update({"update": BEAT})
        return {"stopReason": "end_turn", "response_text": "done", "session_id": "sess-1", "updates_count": 1}


@pytest.mark.parametrize("grace,stalled", [(None, False), (0.0, True), (10.0, False)])
def test_real_guard_with_keepalive_only_agent(tmp_path, monkeypatch, grace, stalled):
    import test_run_lease_guard as helper

    monkeypatch.setattr(helper, "ScriptedClient", lambda script: KeepaliveClient(2.6))
    watchdog = TurnWatchdogConfig(ttft_timeout_s=3.0, idle_timeout_s=1.0, poll_interval_s=0.1,
                                  keepalive_grace_s=grace)
    result, beats, error = turn(tmp_path, [], watchdog)
    assert (error is not None) is stalled
    if stalled:
        assert "STOP_STALL_IDLE" in str(error)
    else:
        assert result.ok
