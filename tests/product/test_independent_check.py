import json
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from agent_mesh import forum
from agent_mesh.acp_contract_guard import TurnTelemetryTracker, TurnWatchdogConfig
from agent_mesh.forum_evidence import check_result
from agent_mesh.forum_transport import Transport
from agent_mesh.run_lease import Lease
from test_adaptive_execution import add, build
from test_resilience_lab import states, reply
from test_run_lease import lease_dispatch, rows


def protected(tmp_path, source):
    d = build(tmp_path)
    script = tmp_path / "trusted.py"
    script.write_text(source, encoding="utf-8")
    check_result(d, "sample", script, register=True)
    add(d)
    add(d, "child", depends_on=["sample"])
    return d, script


def test_false_claim_direct_verify_and_dependency(tmp_path):
    d, script = protected(tmp_path, "raise SystemExit(1)")
    d.op.transport.run = lambda a, r, *args: reply(r, "RESULT I ran 128 tests, all passed")
    post = d.tick()["post"]
    assert d.tick()["state"] == "wait"
    audit = d.op.read(project="mesh", view="audit", task="sample")
    with pytest.raises(ValueError, match="independent_check_required"):
        forum.call(
            d.op.board,
            d.op.roles["grok"],
            dict(
                project="mesh",
                topic="work",
                parent=post,
                action="verify",
                sha256=audit["sha256"],
                key="bypass",
                text="I confirm the claim",
            ),
            True,
        )
    assert check_result(d, "sample", script)["exit_code"] == 1
    assert states(d) == {"sample": "independent_check_required", "child": "blocked_upstream"}
    script.write_text("raise SystemExit(0)")
    with pytest.raises(ValueError, match="changed"):
        check_result(d, "sample", script)


def test_passing_check_then_review(tmp_path):
    d, script = protected(
        tmp_path,
        """import json,sys
data=json.load(sys.stdin)
sys.exit(0 if data['text']=='detailed text for testing' else 1)
""",
    )
    d.tick()
    assert check_result(d, "sample", script)["passed"]
    assert states(d)["child"] == "blocked_upstream"
    assert d.tick()["action"] == "verify"
    assert states(d) == {"child": "ready"}


def test_result_changes_during_check(tmp_path, monkeypatch):
    d, script = protected(tmp_path, "raise SystemExit(0)")
    d.tick()

    def change(*a, **kw):
        with d.op.db() as db:
            db.execute("UPDATE forum_tasks SET state='reject' WHERE task='sample'")
        return type("Response", (), {"returncode": 0})

    monkeypatch.setattr("agent_mesh.forum_evidence.subprocess.run", change)
    with pytest.raises(ValueError):
        check_result(d, "sample", script)
    with d.op.db() as db:
        assert db.execute("SELECT passed FROM forum_checks").fetchone()[0] is None


def test_no_credit_for_invalid_envelope(tmp_path):
    d = build(tmp_path)
    add(d)
    d, _ = lease_dispatch(d, "adaptive", {"events": 8})
    d.op.transport.inner.run = lambda *a: (json.dumps({}), None)
    assert d.tick()["state"] == "rejected"
    assert rows(d)[0]["outcome"] == "rejected"


def test_repeated_message_vs_silent_work(tmp_path):
    d = build(tmp_path)
    lease = Lease(mode="adaptive")
    from agent_mesh.run_lease import SCHEMA

    with d.op.db() as db:
        db.executescript(SCHEMA)
        wd = TurnWatchdogConfig(**lease.limits(db, "mesh", "codex")["watchdog"])
    now = [0]
    t = TurnTelemetryTracker(wd, clock=lambda: now[0])
    for now[0] in range(0, 100, 20):
        t.record_update(dict(sessionUpdate="agent_message_chunk", content={"text": "almost done"}))
    assert t.check_breach(91) == "STOP_STALL_IDLE"
    t.record_update(dict(sessionUpdate="tool_call", name="compile", toolCallId="job"))
    assert t.check_breach(140) is None


def test_shared_transport_threads():
    t = Transport.__new__(Transport)
    t.save = lambda *a: None
    barrier = Barrier(2)

    def rpc(method, params, *args):
        return dict(status=dict(state="completed"), activity={"events": params["data"]["deadline_s"]})

    t.rpc = rpc
    t._acp_result = lambda *args: None

    def run(i):
        t.set_lease({"deadline_s": i, "watchdog": {}})
        barrier.wait(timeout=5)
        t.run("codex", str(i), "test")
        barrier.wait(timeout=5)
        return t.take_activity()["events"]

    with ThreadPoolExecutor(2) as pool:
        assert list(pool.map(run, [300, 600])) == [300, 600]
