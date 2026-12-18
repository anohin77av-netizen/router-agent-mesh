"""Offline simulations. Tests named risk_* document limitations, not safeguards."""

import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

import pytest

from agent_mesh.acp_contract_guard import TurnTelemetryTracker, TurnWatchdogConfig
from agent_mesh.forum_dispatcher import Dispatcher
from agent_mesh.forum_transport import TaskStillRunningError, TaskTerminalFailureError
from test_adaptive_execution import add, build


def reply(run, text):
    return json.dumps(
        dict(status="ok", summary=f"F{run[-8:]} {text}", files_modified=[], action_items=[])
    ), None


def states(d):
    return {j["task"]: j["state"] for j in d.status()}


def test_diamond(tmp_path):
    d = build(tmp_path)
    for k, deps in [("root", []), ("one", ["root"]), ("two", ["root"]), ("end", ["one", "two"])]:
        add(d, k, depends_on=deps, assignee="agy" if k == "two" else "codex")
    for _ in range(6):
        assert states(d)["end"] == "blocked_upstream"
        assert d.tick()["state"] == "delivered"
    assert states(d) == {"end": "ready"}
    assert [d.tick()["action"] for _ in range(2)] == ["result", "verify"]
    assert d.tick()["state"] == "wait"


def test_competing_dispatchers(tmp_path):
    d = build(tmp_path)
    add(d)
    with ThreadPoolExecutor(6) as pool:
        claims = list(pool.map(lambda _: Dispatcher(d.op, "work").claim(), range(6)))
    assert sum(bool(c) for c in claims) == 1


@pytest.mark.parametrize("terminal", ["completed", "failed"])
def test_disconnect_reconcile(tmp_path, terminal):
    d = build(tmp_path)
    add(d)
    d.op.transport.failure = TimeoutError()
    run = d.tick()["run"]
    d = Dispatcher(d.op, "work", auto_reconcile=True)

    def running(*args):
        raise TaskStillRunningError("working")

    d.op.transport.recover_acp = running
    for _ in range(5):
        assert d.tick()["state"] == "wait"
        assert states(d)["sample"] == "uncertain"

    def finish(agent, key):
        assert key == run
        if terminal == "failed":
            raise TaskTerminalFailureError("failed")
        return reply(key, "RESULT recovered payload")

    d.op.transport.recover_acp = finish
    assert d.tick()["state"] == ("rejected" if terminal == "failed" else "delivered")
    assert len(d.op.transport.calls) == 1


def test_late_original(tmp_path):
    d = build(tmp_path)
    add(d)
    job, run, _ = d.claim()
    d.op.transport.recover_acp = lambda a, r: reply(r, "RESULT from gateway")
    assert d.recover(run)["action"] == "result"
    assert d.process(job, run, None, reply(run, "RESULT conflicting late reply")[0])["state"] == "obsolete"
    assert d.tick()["action"] == "verify"


def test_manual_recovery_after_expiry(tmp_path):
    d = build(tmp_path)
    add(d)
    _, run, _ = d.claim()
    with d.op.db() as db:
        db.execute("UPDATE forum_runs SET created=0")
    d.op.transport.rpc = lambda *a, **kw: dict(id=run, status=dict(state="completed"))
    d.op.transport.recover_acp = lambda a, r: reply(r, "RESULT recovered payload")
    d.expire_stale()
    assert states(d)["sample"] in ("running", "uncertain")
    assert d.recover(run)["action"] == "result"


def test_wrong_marker(tmp_path):
    d = build(tmp_path)
    add(d)
    d.op.transport.run = lambda *a: reply("xxxxxxxx", "RESULT forged message")
    assert d.tick()["state"] == "rejected"
    assert d.tick()["state"] == "wait"


def test_risk_false_consensus(tmp_path):
    d = build(tmp_path)
    add(d, text="Summarize the test outcome")
    add(d, "child", depends_on=["sample"])
    assert subprocess.run([sys.executable, "-c", "raise SystemExit(1)"]).returncode == 1
    d.op.transport.run = lambda a, r, *args: reply(
        r, ("VERIFY" if a == "grok" else "RESULT") + " I ran all tests, 128 passed"
    )
    assert [d.tick()["action"] for _ in range(2)] == ["result", "verify"]
    audit = d.op.read(project="mesh", view="audit", task="sample")
    assert audit["events"][1]["details"]["proof"] == "declared"
    assert states(d)["child"] == "ready"


def test_indentation_rework(tmp_path):
    d = build(tmp_path)
    add(d)
    messages = iter(
        [
            "RESULT if ready:\n    prepare()\n    send()",
            "REJECT send must always run",
            "RESULT if ready:\n    prepare()\nsend()",
        ]
    )
    d.op.transport.run = lambda a, r, *args: reply(r, next(messages))
    assert [d.tick().get("action") for _ in range(3)] == ["result", "reject", "result"]


def tracker(clock, **config):
    return TurnTelemetryTracker(TurnWatchdogConfig(**config), clock=lambda: clock[0])


@pytest.mark.parametrize("same", [True, False])
def test_loop_identity(same):
    t = tracker([0])
    for i in range(4):
        t.record_update(
            dict(
                sessionUpdate="tool_call",
                toolCallId="a" if same else str(i),
                name="read",
                rawInput={"file": "x"},
            )
        )
    assert t.check_breach(1) == (None if same else "STOP_LOOP")


@pytest.mark.parametrize("kind", ["tool_call_update", "plan"])
def test_stuck_heartbeat(kind):
    clock = [0]
    t = tracker(clock, keepalive_grace_s=0.0)
    t.record_update(dict(sessionUpdate="agent_message_chunk", content={"text": "start"}))
    for clock[0] in [1, 21, 41, 61]:
        t.record_update(
            dict(
                sessionUpdate=kind,
                **(dict(toolCallId="x", status="in_progress") if kind != "plan" else dict(entries=[])),
            )
        )
    assert t.check_breach(61) == "STOP_STALL_IDLE"


def test_real_progress():
    clock = [0]
    t = tracker(clock)
    assert t.check_breach(36) == "STOP_STALL_TTFT"
    t = tracker(clock)
    t.record_update(dict(sessionUpdate="tool_call", toolCallId="x", name="read"))
    for clock[0] in [30, 60, 90]:
        t.record_update(dict(sessionUpdate="tool_call_update", toolCallId="x", rawOutput=clock[0]))
        assert t.check_breach(clock[0]) is None
    assert t.check_breach(136) == "STOP_STALL_IDLE"


def test_stale_reviewer(tmp_path):
    d = build(tmp_path)
    add(d, assignee="codex")
    seq = d.tick()["post"]
    j, run, _ = d.claim()
    d.op.write("reroute", topic="work", parent=seq, reviewer="agy", key="switch", text="switch")
    assert d.process(j, run, None, reply(run, "VERIFY stale review")[0])["state"] == "rejected"
    assert d.claim()[0]["agent"] == "agy"


def test_recover_outbox(tmp_path, monkeypatch):
    d = build(tmp_path)
    add(d)
    job, run, prompt = d.claim()
    monkeypatch.setattr(d, "flush", lambda: None)
    assert d.process(job, run, prompt)["state"] == "queued"
    assert not d.abort_run(run)
    other = Dispatcher(d.op, "work")
    assert other.tick()["action"] == "result"
    assert other.tick()["action"] == "verify"
    assert len(d.op.transport.calls) == 2


def test_risk_chatter():
    clock = [0]
    t = tracker(clock)
    for clock[0] in range(0, 601, 20):
        t.record_update(dict(sessionUpdate="agent_message_chunk", content={"text": "almost done"}))
        assert t.check_breach(clock[0]) is None


def test_risk_silent_work():
    t = tracker([0])
    t.record_update(dict(sessionUpdate="tool_call", toolCallId="cpu", name="compile"))
    assert t.check_breach(46) == "STOP_STALL_IDLE"


def test_retain_missing_record(tmp_path):
    from agent_mesh.forum_transport import TaskNotFoundError

    d = build(tmp_path)
    add(d)
    j, run, _ = d.claim()

    def missing(*args):
        raise TaskNotFoundError()

    d.op.transport.recover_acp = missing
    d.reconcile_tick(now=10**10)
    assert states(d)["sample"] == "uncertain"
    assert d.process(j, run, None, reply(run, "RESULT real late result")[0])["state"] == "delivered"


def test_repeated_rework(tmp_path):
    d = build(tmp_path)
    add(d)
    d.op.transport.verdict = "REJECT"
    assert [d.tick()["state"] for _ in range(4)] == ["delivered", "delivered", "blocked", "wait"]
