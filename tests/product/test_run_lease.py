import sqlite3
import time

import pytest
from test_forum_dispatcher import dispatch as dispatch  # noqa: F401
from test_stage_kit_runtime_wiring import rpc

from agent_mesh import acp_activity
from agent_mesh.acp_contract_guard import TurnTelemetryTracker, TurnWatchdogConfig
from agent_mesh.forum_dispatcher import Dispatcher
from agent_mesh.forum_transport import TaskTerminalFailureError, Transport
from agent_mesh.run_lease import SCHEMA, Lease


class Clock:
    now = 100.0

    def __call__(self):
        return self.now


def update(kind="agent_message_chunk", text="x", **extra):
    return {"update": {"sessionUpdate": kind, "content": {"text": text}, **extra}}


def test_tracker_measures_gaps_without_changing_breach():
    clock = Clock()
    tracker = TurnTelemetryTracker(TurnWatchdogConfig(), clock=clock)
    clock.now += 5
    tracker.record_update(update())
    clock.now += 40
    tracker.record_update(update(text="y"))
    clock.now += 7
    snap = tracker.snapshot(clock())
    assert snap == {"first_token_s": 5.0, "idle_s": 7.0, "max_gap_s": 40.0, "events": 2}
    assert tracker.check_breach(clock()) is None
    clock.now += 40
    assert tracker.check_breach(clock()) == "STOP_STALL_IDLE"


def test_activity_registry_keeps_numbers_only():
    acp_activity.update("run-1", {"first_token_s": 2.0, "max_gap_s": "secret", "events": 3,
                                  "reason": "anything", "prompt": "do not keep"})
    got = acp_activity.get("run-1")
    assert got["first_token_s"] == 2.0 and got["events"] == 3
    assert got["max_gap_s"] is None and got["reason"] is None and "prompt" not in got
    got["events"] = 99
    assert acp_activity.get("run-1")["events"] == 3
    assert acp_activity.get("missing") is None


@pytest.fixture
def db():
    conn = sqlite3.connect(":memory:")
    conn.executescript(SCHEMA)
    return conn


def add(db, agent, outcome, stall=None, first=1.0, gap=10.0, n=0):
    db.execute("INSERT INTO forum_run_activity VALUES(?,?,?,?,?,?,?,?,?,?)",
               (f"r{db.execute('SELECT count(*) FROM forum_run_activity').fetchone()[0]}", "p", agent,
                time.time() + db.execute("SELECT count(*) FROM forum_run_activity").fetchone()[0],
                outcome, stall, first, gap, 5, 30.0))


def test_limits_start_at_floor_then_follow_history(db):
    lease = Lease(mode="adaptive")
    base = lease.limits(db, "p", "codex")
    assert base["basis"] == "floor" and base["watchdog"]["idle_timeout_s"] == 90.0
    for _ in range(5):
        add(db, "codex", "delivered", first=40.0, gap=100.0)
    grown = lease.limits(db, "p", "codex")
    assert grown["basis"] == "history"
    assert grown["watchdog"]["idle_timeout_s"] == 300.0
    assert grown["watchdog"]["ttft_timeout_s"] == 120.0
    assert grown["deadline_s"] == 600.0
    assert lease.limits(db, "p", "grok")["basis"] == "floor"


def test_stalls_relax_limits_up_to_caps(db):
    lease = Lease(mode="adaptive")
    add(db, "codex", "rejected", stall="STOP_STALL_IDLE", first=None, gap=None)
    assert lease.limits(db, "p", "codex")["watchdog"]["idle_timeout_s"] == 180.0
    for _ in range(4):
        add(db, "codex", "rejected", stall="STOP_STALL_IDLE", first=None, gap=None)
    assert lease.limits(db, "p", "codex")["watchdog"]["idle_timeout_s"] == 600.0
    add(db, "codex", "rejected", stall="STOP_LOOP", first=None, gap=None)
    assert lease.limits(db, "p", "codex")["watchdog"]["max_repeat_tool_calls"] == 5


def test_failed_runs_do_not_shrink_limits(db):
    lease = Lease(mode="adaptive")
    for _ in range(6):
        add(db, "codex", "uncertain", first=1.0, gap=1.0)
    assert lease.limits(db, "p", "codex")["basis"] == "floor"


@pytest.mark.parametrize("bad", [
    {"mode": "on"}, {"hard_cap_s": 10}, {"hard_cap_s": 4000}, {"idle_s": [100, 50]},
    {"idle_s": [90, 900]}, {"margin": 0.5}, {"min_samples": 1}, {"max_repeat_tool_calls": 3},
    {"unknown": 1}, {"relax": float("nan")}, {"mode": "adaptive", "ttft_s": [60, 700]},
])
def test_lease_config_is_validated(bad):
    with pytest.raises(ValueError):
        Lease.from_config(bad)


class Armed:
    def __init__(self, inner, activity):
        self.inner, self.activity, self.armed = inner, activity, []
        self.calls = inner.calls

    def set_lease(self, params):
        self.armed.append(params)

    def take_activity(self):
        return self.activity

    def run(self, *args):
        return self.inner.run(*args)


def lease_dispatch(dispatch, mode, activity=None):  # noqa: F811
    transport = Armed(dispatch.op.transport, activity)
    dispatch.op.transport = transport
    return Dispatcher(dispatch.op, "work", lease=Lease(mode=mode)), transport


def rows(d):
    with d.op.db() as db:
        return db.execute("SELECT agent,outcome,stall,first_token_s,max_gap_s,events FROM forum_run_activity").fetchall()


def test_adaptive_arms_limits_and_records_activity(dispatch):  # noqa: F811
    d, transport = lease_dispatch(dispatch, "adaptive", {"first_token_s": 3.0, "max_gap_s": 12.0, "events": 7})
    assert d.tick()["action"] == "result"
    assert transport.armed[0]["watchdog"]["idle_timeout_s"] == 90.0
    assert [tuple(r) for r in rows(d)] == [("codex", "delivered", None, 3.0, 12.0, 7)]


def test_shadow_records_but_never_arms(dispatch):  # noqa: F811
    d, transport = lease_dispatch(dispatch, "shadow", {"first_token_s": 1.0, "max_gap_s": 2.0, "events": 1})
    d.tick()
    assert transport.armed == [] and len(rows(d)) == 1


def test_off_has_no_table_and_no_calls(dispatch):  # noqa: F811
    d, transport = lease_dispatch(dispatch, "off")
    d.tick()
    assert transport.armed == []
    with d.op.db() as db:
        assert not db.execute("SELECT 1 FROM sqlite_master WHERE name='forum_run_activity'").fetchone()


def test_stall_failure_is_recorded_and_widens_next_run(dispatch):  # noqa: F811
    d, transport = lease_dispatch(dispatch, "adaptive")
    dispatch.op.transport.inner.failure = TaskTerminalFailureError("failed", "STOP_STALL_IDLE")
    assert d.tick()["state"] == "rejected"
    assert [tuple(r)[:3] for r in rows(d)] == [("codex", "rejected", "STOP_STALL_IDLE")]
    with d.op.db() as db:
        assert d.lease.limits(db, d.op.project, "codex")["watchdog"]["idle_timeout_s"] == 180.0


def test_lease_failure_never_blocks_dispatch(dispatch):  # noqa: F811
    d, transport = lease_dispatch(dispatch, "adaptive")

    def broken(*_):
        raise sqlite3.OperationalError("locked")

    d.lease.limits = broken
    assert d.tick()["action"] == "result" and transport.armed == []


def fake_transport(monkeypatch, replies):
    seen = []
    transport = Transport.__new__(Transport)
    transport.save = lambda *a, **k: None
    transport._acp_result = lambda name, task, r, session: (_ for _ in ()).throw(TaskTerminalFailureError("failed"))

    def rpc_stub(method, params, task, timeout=30):
        seen.append((method, params, timeout))
        return replies.pop(0)

    transport.rpc = rpc_stub
    monkeypatch.setattr("agent_mesh.forum_transport.time.sleep", lambda _: None)
    return transport, seen


def test_transport_applies_lease_once_and_keeps_last_activity(monkeypatch):
    replies = [
        {"status": {"state": "submitted"}},
        {"status": {"state": "working"}, "activity": {"events": 2}},
        {"status": {"state": "failed"}, "activity": {"events": 5}},
    ]
    transport, seen = fake_transport(monkeypatch, replies)
    transport.set_lease({"deadline_s": 600.0, "watchdog": {"idle_timeout_s": 120.0}})
    with pytest.raises(TaskTerminalFailureError):
        transport.run("codex", "forum-" + "a" * 32, "prompt")
    data = seen[0][1]["data"]
    assert data["deadline_s"] == 600.0 and data["watchdog"] == {"idle_timeout_s": 120.0}
    assert transport.take_activity() == {"events": 5} and transport.take_activity() is None
    replies[:] = [{"status": {"state": "failed"}}]
    with pytest.raises(TaskTerminalFailureError):
        transport.run("codex", "forum-" + "b" * 32, "prompt")
    assert seen[-1][1]["data"]["deadline_s"] == 120 and "watchdog" not in seen[-1][1]["data"]


def test_gateway_shows_activity_on_tasks_get(gateway, monkeypatch):
    monkeypatch.setattr(gateway._book, "get", lambda tid: {"id": tid, "status": {"state": "working"}})
    acp_activity.update("t-1", {"events": 4, "idle_s": 1.5})
    reply = rpc(gateway, "tasks/get", {"id": "t-1"})
    assert reply["result"]["activity"]["events"] == 4
    reply = rpc(gateway, "tasks/get", {"id": "t-2"})
    assert "activity" not in reply["result"]
