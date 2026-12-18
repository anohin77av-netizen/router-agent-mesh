import json
import time

import pytest

from test_forum_dispatcher import dispatch as dispatch
from test_stage_kit_runtime_wiring import assignment, rpc, TARGET
from agent_mesh import forum
from agent_mesh.forum_dispatcher import Dispatcher
from agent_mesh.forum_transport import Transport, TaskStillRunningError, TaskTerminalFailureError
from agent_mesh.stage_kit_board import StageKitBoard, StageKitPolicy, StageKitTransitionError


@pytest.fixture
def policy(tmp_path):
    return StageKitPolicy(
        StageKitBoard(tmp_path / "kits.db"),
        {"read": ["code.list"], "verify": []},
        governed_prefixes=["code."],
        max_grantable={"read": [TARGET]},
    )


def test_ttl_and_rev(policy):
    p = policy
    p.assign("a", "t", "read", session_id="s", expected_rev=0)
    grant = p.request_capability("a", "t", "s", TARGET, "check", ttl_s=600)
    assert 0 < grant["expires_at"] - time.time() <= 300
    assert p.is_allowed("a", TARGET, task_id="t", session_id="s")
    assert not p.is_allowed("a", TARGET, task_id="t", session_id="s", now=grant["expires_at"])
    assert not p.is_allowed("a", TARGET, task_id="t", session_id="other")
    assert p.board.history(agent_id="a")["events"][-1]["previous_result"].startswith("grant ")
    assert p.assign("a", "t", "off", session_id="s", expected_rev=1)["assignment"]["rev"] == 2
    assert not p.board.active_grants("a", "t", "s", 1)
    p.assign("a", "t", "read", session_id="s", expected_rev=2)
    assert not p.is_allowed("a", TARGET, task_id="t", session_id="s")


@pytest.mark.parametrize("cap,ttl", [("fs.write", 5), (TARGET, 0), (TARGET, float("nan")), (TARGET, True)])
def test_bad_grant(policy, cap, ttl):
    policy.assign("a", "t", "read", session_id="s")
    with pytest.raises(StageKitTransitionError):
        policy.request_capability("a", "t", "s", cap, "why", ttl_s=ttl)
    assert not policy.board.active_grants("a", "t", "s", 1)


def test_gateway_self_only(gateway, policy):
    gateway.contract_hook.stage_kit_policy = policy
    args = assignment()
    assert "result" in rpc(gateway, "mesh.stage_kit.assign", args)
    ctx = dict(stage_task_id="job", session_id="root")

    def visible():
        return TARGET in {
            t["canonical_id"] for t in rpc(gateway, "mesh.catalog_index", ctx, "worker")["result"]["items"]
        }

    assert not visible()
    grant = dict(task_id="job", session_id="root", capability=TARGET, reason="validate")
    assert "error" in rpc(gateway, "mesh.stage_kit.request", dict(grant, actor="fake"), "worker")
    assert "error" in rpc(gateway, "mesh.stage_kit.request", grant, "worker", root_conversation_id="other")
    assert "result" in rpc(gateway, "mesh.stage_kit.request", grant, "worker")
    assert visible()


@pytest.mark.parametrize(
    "state",
    [
        "submitted",
        "working",
        "running",
        "input-required",
        "failed",
        "canceled",
        "cancelled",
        "expired",
        "rejected",
    ],
)
def test_acp_state(state):
    exc = (
        TaskStillRunningError
        if state in ("submitted", "working", "running", "input-required")
        else TaskTerminalFailureError
    )
    with pytest.raises(exc):
        Transport.__new__(Transport)._acp_result("codex", "job", dict(status=dict(state=state)), None)


def staged(d, p):
    return Dispatcher(
        d.op,
        "work",
        stage_kit_policy=p,
        auto_reconcile=True,
        stage_kits=dict(assign="read", reject="read", result="verify"),
    )


def test_busy(dispatch, policy):
    policy.assign("codex", "other", "read", session_id="busy")
    d = staged(dispatch, policy)
    assert d.tick()["state"] == "not_sent"
    assert policy.board.current("codex").session_id == "busy"
    assert not d.op.transport.calls and d.op.snapshot("work")["used"] == 0


@pytest.mark.parametrize("mode", ["normal", "recover", "terminal"])
def test_session(dispatch, policy, mode):
    d = staged(dispatch, policy)
    original = d.op.transport.run

    def run(agent, key, prompt, session):
        assert policy.board.current(agent).session_id == key
        with d.op.db() as db:
            db.execute("BEGIN IMMEDIATE")
        return original(agent, key, prompt, session)

    d.op.transport.run = run
    if mode == "normal":
        assert d.tick()["action"] == "result"
    else:
        d.op.transport.failure = TimeoutError()
        event = d.tick()
        assert event["state"] == "uncertain"
        assert policy.board.current("codex").kit == "read"

        def recover(agent, key):
            assert key == event["run"]
            with d.op.db() as db:
                db.execute("BEGIN IMMEDIATE")
            if mode == "terminal":
                raise TaskTerminalFailureError("failed")
            return json.dumps(
                dict(
                    status="ok",
                    summary=f"F{key[-8:]} RESULT recovered response",
                    files_modified=[],
                    action_items=[],
                )
            ), None

        d.op.transport.recover_acp = lambda *a: (_ for _ in ()).throw(TaskStillRunningError("working"))
        assert d.tick()["state"] == "wait"
        assert policy.board.current("codex").kit == "read"
        d.op.transport.recover_acp = recover
        assert d.tick()["state"] == ("rejected" if mode == "terminal" else "delivered")
    assert len(d.op.transport.calls) == 1
    assert policy.board.current("codex").kit == "off"


def test_remote_stage(dispatch, gateway):
    op = dispatch.op

    def call(method, args, run):
        return rpc(gateway, method, args)["result"]

    op.transport.rpc = call
    d = Dispatcher(op, "work", stage_kits={"assign": "read"})
    assert d.tick()["action"] == "result"
    assert gateway.contract_hook.stage_kit_policy.board.current("codex").kit == "off"


def test_dag(dispatch):
    op = dispatch.op
    with op.db() as db:
        seq = db.execute("SELECT decision FROM forum_topics").fetchone()[0]

    def add(key, dep):
        return op.write(
            "assign",
            topic="work",
            parent=seq,
            key=key,
            task=key,
            resource=key,
            assignee="codex",
            reviewer="grok",
            text="next",
            depends_on=[dep],
        )

    for dep in ["missing", "b"]:
        with pytest.raises(ValueError):
            add("b", dep)
    parent = add("b", "doc")["seq"]
    assert dispatch.status()[1]["state"] == "blocked_upstream"
    with pytest.raises(ValueError, match="blocked_upstream"):
        forum.call(
            op.board,
            op.roles["codex"],
            dict(
                project="mesh",
                topic="work",
                action="result",
                text="early",
                parent=parent,
                sha256="0" * 64,
                key="early",
            ),
            True,
        )
    assert dispatch.tick()["task"] == "doc"
    assert dispatch.tick()["action"] == "verify"
    assert dispatch.tick()["task"] == "b"


def test_stale_completed_wins_over_expiry(dispatch, policy):
    d = staged(dispatch, policy)
    d.op.transport.failure = TimeoutError()
    d.tick()
    with d.op.db() as db:
        db.execute("UPDATE forum_runs SET finished=1")
    d.op.transport.recover_acp = lambda agent, key: (
        json.dumps(
            dict(status="ok", summary=f"F{key[-8:]} RESULT restored text", files_modified=[], action_items=[])
        ),
        None,
    )
    assert d.tick()["action"] == "result"
    assert len(d.op.transport.calls) == 1


def test_new_assignment_not_released(dispatch, policy, caplog):
    d = staged(dispatch, policy)
    old = d.op.transport.run

    def changed(agent, key, prompt, session):
        policy.assign(agent, "doc", "verify", session_id="manual", expected_rev=1)
        return old(agent, key, prompt, session)

    d.op.transport.run = changed
    assert d.tick()["action"] == "result"
    assert policy.board.current("codex").session_id == "manual"
    assert "REVISION_CONFLICT" in caplog.text


def test_expired_slot(dispatch, policy):
    policy.assign("codex", "other", "read", session_id="old", now=1)
    assert staged(dispatch, policy).tick()["action"] == "result"
    assert policy.board.current("codex").rev == 3


def test_unknown_stage_prevents_send(dispatch):
    d = Dispatcher(dispatch.op, "work", stage_kits={"assign": "read"})
    d.op.transport.rpc = lambda method, args, key: dict(rev=0, epoch=1, current=None)
    assert d.tick()["state"] == "not_sent"
    assert not d.op.transport.calls


def test_grant_rejected_after_epoch_change(policy):
    policy.assign("a", "t", "read", session_id="s")
    policy.request_capability("a", "t", "s", TARGET, "check")
    policy.current_epoch = lambda: 2
    assert not policy.is_allowed("a", TARGET, task_id="t", session_id="s")
    with pytest.raises(StageKitTransitionError):
        policy.request_capability("a", "t", "s", TARGET, "again")
