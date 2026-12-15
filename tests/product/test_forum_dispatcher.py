import json
from concurrent.futures import ThreadPoolExecutor

import pytest

from agent_mesh.forum_dispatcher import Dispatcher, digest
from agent_mesh.forum_operator import Operator
from agent_mesh.forum_transport import PreSendError


class Fake:
    def __init__(self):
        self.calls = []
        self.failure = None
        self.verdict = "VERIFY"
        self.hook = None

    def run(self, name, task, prompt, session):
        self.calls.append((name, task, prompt))
        if self.failure:
            raise self.failure
        if self.hook:
            self.hook()
        verb = self.verdict if name == "grok" else "RESULT"
        return json.dumps(dict(status="ok", summary=f"F{task[-8:]} {verb} detailed text for testing",
                               files_modified=[], action_items=[])), None


@pytest.fixture
def dispatch(tmp_path):
    op = Operator(tmp_path / "state", tmp_path, "mesh", {"codex": ["text"], "grok": ["text"]}, Fake())
    op.open("work", "Title", 30000, ["text"])
    p = op.write("proposal", topic="work", key="proposal", text="proposal")
    d = op.write("decision", topic="work", parent=p["seq"], key="decision", text="approved")
    op.write("assign", topic="work", parent=d["seq"], key="assign", text="write an example",
             task="doc", resource="doc", assignee="codex", reviewer="grok")
    return Dispatcher(op, "work")


def test_addressed_and_durable(dispatch):
    op = dispatch.op
    with op.db() as db:
        db.execute("DELETE FROM inbox_messages")
    assert dispatch.tick()["action"] == "result"
    assert Dispatcher(op, "work").tick()["action"] == "verify"
    assert dispatch.tick()["state"] == "wait"
    assert [c[0] for c in op.transport.calls] == ["codex", "grok"]
    assert "detailed text" in op.transport.calls[1][2]
    audit = op.read(project="mesh", view="audit", task="doc")
    assert audit["sha256"] == digest("detailed text for testing")
    assert audit["state"] == "verify"


def test_reject_twice(dispatch):
    dispatch.op.transport.verdict = "REJECT"
    assert [dispatch.tick()["action"] for _ in range(4)] == ["result", "reject"] * 2
    assert dispatch.status()[0]["state"] == "escalate"
    assert dispatch.tick()["state"] == "wait"


@pytest.mark.parametrize("error,state", [(TimeoutError(), "uncertain"), (PreSendError(), "not_sent")])
def test_failure(dispatch, error, state):
    dispatch.op.transport.failure = error
    assert dispatch.tick()["state"] == state
    assert dispatch.tick()["state"] == "wait"
    assert len(dispatch.op.transport.calls) == 1


def test_competing_and_crash(dispatch):
    with ThreadPoolExecutor(2) as pool:
        claims = list(pool.map(lambda x: Dispatcher(dispatch.op, "work").claim(), range(2)))
    assert sum(bool(c) for c in claims) == 1
    assert Dispatcher(dispatch.op, "work").tick()["state"] == "wait"
    assert dispatch.op.list_uncertain()[0]["state"] == "running"


def test_reroute_during_run(dispatch):
    op = dispatch.op
    parent = dispatch.status()[0]["seq"]
    op.transport.hook = lambda: op.write("reroute", topic="work", parent=parent, reviewer="grok",
                                         key="change", text="new review")
    assert dispatch.tick()["state"] == "rejected"
    assert op.read(view="audit", project="mesh", task="doc")["state"] == "assign"
    op.transport.hook = None
    assert dispatch.tick()["action"] == "result"


def test_budget(dispatch):
    with dispatch.op.db() as db:
        db.execute("UPDATE forum_limits SET cap=1")
    assert dispatch.tick()["state"] == "wait"
    assert dispatch.status()[0]["state"] == "budget"
    assert not dispatch.op.transport.calls


def test_invalid_verdict(dispatch):
    dispatch.tick()
    dispatch.op.transport.verdict = "RESULT"
    assert dispatch.tick()["state"] == "rejected"
    assert dispatch.tick()["state"] == "wait"


def test_recover_saved_response(dispatch, monkeypatch):
    original = dispatch.flush
    calls = iter([None])

    def crash():
        if next(calls, "crash") == "crash":
            raise SystemExit
        return original()

    monkeypatch.setattr(dispatch, "flush", crash)
    with pytest.raises(SystemExit):
        dispatch.tick()
    assert Dispatcher(dispatch.op, "work").tick()["action"] == "result"
    assert len(dispatch.op.transport.calls) == 1


def test_manual_external_hash(dispatch):
    from agent_mesh import forum
    op = dispatch.op
    forum.call(op.board, op.roles["codex"], dict(action="result", project="mesh", topic="work",
               key="external", parent=dispatch.status()[0]["seq"], text="see file", sha256="a"*64), True)
    assert dispatch.tick()["state"] == "wait"
    assert dispatch.status()[0]["state"] == "external_artifact"
    assert not op.transport.calls


def test_acp_lookup_only(dispatch, tmp_path, monkeypatch):
    from types import SimpleNamespace
    from agent_mesh.forum_transport import Transport
    op = dispatch.op
    op.transport.failure = TimeoutError()
    run = dispatch.tick()["run"]
    calls = []
    artifact = tmp_path / "response"
    artifact.write_bytes(b"hello")
    data = dict(profile_id="codex_acp", artifact_uri=artifact.as_uri(), artifact_sha256=digest("hello"),
                summary=json.dumps(dict(status="ok", files_modified=[], action_items=[],
                                        summary=f"F{run[-8:]} RESULT recovered response")))
    transport = Transport.__new__(Transport)
    transport.config = SimpleNamespace(state_dir=tmp_path)
    transport.folder = tmp_path

    def rpc(method, args, task):
        calls.append(method)
        return dict(id=run, status=dict(state="completed"), artifacts=[dict(parts=[dict(data=data)])])

    monkeypatch.setattr(transport, "rpc", rpc)
    op.transport = transport
    assert dispatch.recover(run)["action"] == "result"
    with pytest.raises(ValueError):
        dispatch.recover(run)
    assert calls == ["tasks/get"]
