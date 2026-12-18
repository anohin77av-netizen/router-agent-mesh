import pytest

from agent_mesh.acp_contract_guard import TurnTelemetryTracker, TurnWatchdogConfig
from agent_mesh.run_lease import Lease
from test_keepalive_grace import BEAT, START, every, run


def test_preexisting_short_cap():
    lease = Lease(mode="adaptive", hard_cap_s=180, ttft_s=[30, 90], idle_s=[45, 120])
    assert lease.keepalive_grace <= 180


@pytest.mark.parametrize(
    "event",
    [
        {"sessionUpdate": "plan", "entries": []},
        {**BEAT, "status": "completed"},
        {**BEAT, "status": "failed"},
    ],
)
def test_no_grace_for_inactive_events(event):
    config = TurnWatchdogConfig(keepalive_grace_s=120)
    assert run(config, every(20, 120), 120, kind=event) == "STOP_STALL_IDLE"


@pytest.mark.parametrize("anonymous", [True, False])
def test_bounded_even_with_clock_noise(anonymous):
    clock = [0]
    t = TurnTelemetryTracker(TurnWatchdogConfig(keepalive_grace_s=60), clock=lambda: clock[0])
    t.record_update(START)
    for clock[0] in range(1, 122, 20):
        event = dict(BEAT, timestamp=clock[0])
        if anonymous:
            del event["toolCallId"]
        t.record_update(event)
    assert t.check_breach(121) == "STOP_STALL_IDLE"


def test_text_setting_independent_of_machine_compatibility():
    config = TurnWatchdogConfig(suppress_repeated_status=True, keepalive_grace_s=None)
    assert run(config, every(20, 120), 120) is None


def test_absolute_boundary():
    config = TurnWatchdogConfig(idle_timeout_s=90, keepalive_grace_s=300)
    assert run(config, every(30, 391), 391) is None
    assert run(config, every(30, 391), 391.01) == "STOP_STALL_IDLE"


def test_heartbeat_does_not_replace_first_token():
    t = TurnTelemetryTracker(TurnWatchdogConfig(keepalive_grace_s=300), clock=lambda: 0)
    t.record_update(BEAT)
    t.record_update(BEAT)
    assert t.check_breach(36) == "STOP_STALL_TTFT"
