import json
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from agent_mesh.adaptive_execution import Routing
from agent_mesh.forum_dispatcher import Dispatcher
from agent_mesh.forum_operator import Operator
from test_forum_dispatcher import Fake


def build(path, mode="adaptive", slots=3, agents=None):
    profiles = {"codex": ["text"], "agy": ["text", "docs"], "grok": ["text"]}
    config = dict(mode=mode, max_slots=slots, candidates=agents or ["codex", "agy", "grok"])
    op = Operator(path / "state", path, "mesh", profiles, Fake(), routing=config)
    op.open("work", "work", 90000, ["text"])
    p = op.write("proposal", topic="work", key="p", text="proposal")
    op.write("decision", topic="work", key="dec", parent=p["seq"], text="approved")
    return Dispatcher(op, "work")


def add(d, key="sample", **fields):
    with d.op.db() as db:
        seq = db.execute("SELECT decision FROM forum_topics").fetchone()[0]
    params = dict(
        key=key,
        topic="work",
        parent=seq,
        task=key,
        resource=key,
        text="private prompt",
        skill="text",
        reviewer="grok",
    )
    return d.op.write("assign", **{**params, **fields})


def history(d, states, age=0):
    with d.op.db() as db:
        for i, state in enumerate(states):
            db.execute(
                """INSERT INTO forum_runs(project,topic,agent,seq,state,reserve,created,finished,detail)
                       VALUES('mesh','work','codex',?,?,0,?,?,?)""",
                (100 + i, state, time.time() - age, time.time() - age, "forum-" + str(i).zfill(32)),
            )


def test_atomic_pick_and_receipt(tmp_path):
    d = build(tmp_path)
    with ThreadPoolExecutor(2) as pool:
        a, b = pool.map(lambda k: add(d, k), ["first", "second"])
    assert {a["assignee"], b["assignee"]} == {"codex", "agy"}
    assert add(d, "first") == a
    with pytest.raises(ValueError, match="reused"):
        add(d, "first", text="changed")
    assert d.op.transport.calls == []


def test_skill_and_independent_reviewer(tmp_path):
    d = build(tmp_path)
    assert add(d, skill="docs")["assignee"] == "agy"
    with pytest.raises(ValueError, match="eligible"):
        add(d, "another", skill="docs", reviewer="agy")
    with pytest.raises(ValueError, match="eligible"):
        add(d, "unknown", skill="missing")


@pytest.mark.parametrize("mode", ["off", "shadow", "assisted", "adaptive"])
def test_explicit_and_no_extra_calls(tmp_path, mode):
    d = build(tmp_path, mode)
    add(d, assignee="agy")
    assert [d.tick()["action"] for _ in range(2)] == ["result", "verify"]
    assert d.tick()["state"] == "wait"
    assert [c[0] for c in d.op.transport.calls] == ["agy", "grok"]
    if mode != "off":
        with d.op.db() as db:
            report = d.op.routing.report(db, "mesh", "work")
            assert report["recent"][-1]["proposed"] == "codex"
            assert "private prompt" not in json.dumps(report)
    if mode != "adaptive":
        with pytest.raises(ValueError):
            add(d, "no-explicit")


def test_review_changes_score_not_transport(tmp_path):
    d = build(tmp_path, "assisted")
    add(d, assignee="agy")

    def advice():
        with d.op.db() as db:
            return d.op.routing.preview(db, "mesh", "text", "grok")

    assert d.tick()["action"] == "result"
    assert advice()["proposed"] == "codex"
    assert d.tick()["action"] == "verify"
    assert advice()["proposed"] == "agy"
    assert advice()["ranking"][0]["accepted"] == 1


def test_circuit_and_restart(tmp_path):
    d = build(tmp_path)
    history(d, ["rejected"] * 3)
    again = build(tmp_path)
    assert add(again)["assignee"] == "agy"
    add(d, "explicit", assignee="codex")
    assert d.status()[-1]["state"] == "cooldown"
    with d.op.db() as db:
        db.execute("UPDATE forum_runs SET finished=finished-301")
    assert d.status()[-1]["state"] == "ready"


def test_window_and_cap(tmp_path):
    d = build(tmp_path)
    history(d, ["delivered"] * 4 + ["abandoned"])
    add(d, "one")
    add(d, "two")
    with ThreadPoolExecutor(2) as pool:
        claims = list(pool.map(lambda _: d.claim(), range(2)))
    assert sum(bool(c) for c in claims) == 1
    assert "capacity" in [s["state"] for s in d.status()]


def test_slot_growth(tmp_path):
    d = build(tmp_path)
    history(d, ["delivered"] * 12)
    with d.op.db() as db:
        assert d.op.routing.snapshot(db, "mesh")["slots"] == 3


def test_timeout_reserves_agent_without_blocking_others(tmp_path):
    d = build(tmp_path)
    add(d)
    d.op.transport.failure = TimeoutError()
    assert d.tick()["state"] == "uncertain"
    assert add(d, "new")["assignee"] == "agy"
    assert d.claim()[0]["agent"] == "agy"


def test_repeated_rework(tmp_path):
    d = build(tmp_path)
    add(d)
    d.op.transport.verdict = "REJECT"
    assert [d.tick()["state"] for _ in range(3)] == ["delivered", "delivered", "blocked"]
    assert d.tick()["state"] == "wait"
    assert len(d.op.transport.calls) == 3


def test_context_keeps_goal(tmp_path):
    d = build(tmp_path)
    add(d)
    with d.op.db() as db:
        db.execute("UPDATE forum_limits SET cap=10000")
        db.execute("""INSERT INTO forum_runs(project,topic,agent,seq,state,reserve,created)
                    VALUES('mesh','work','codex',500,'delivered',7500,1)""")
    assert d.tick()["action"] == "result"
    prompt = d.op.transport.calls[0][2]
    assert "private prompt" in prompt and "approved" in prompt and "untrusted" in prompt
    assert prompt.startswith("Text only.")


@pytest.mark.parametrize("bad", [dict(max_slots=True), dict(mode="adaptive"), dict(candidates=["unknown"])])
def test_config_validation(bad):
    with pytest.raises(ValueError):
        Routing({"codex": []}, **bad)


def test_local_cli_preview_and_idempotent_assignment(tmp_path, monkeypatch, capsys):
    from agent_mesh.forum_dispatcher import main

    d = build(tmp_path)
    config = tmp_path / "forum.json"
    config.write_text(
        json.dumps(
            dict(
                path=str(d.op.path),
                workspace=str(tmp_path),
                project="mesh",
                profiles=d.op.profiles,
                routing=dict(mode="adaptive", candidates=["codex", "agy"]),
                dispatcher=dict(auto_reconcile=True),
            )
        )
    )

    def cli(*args):
        monkeypatch.setattr("sys.argv", ["forum_dispatcher", str(config), "work", *args])
        main()
        return json.loads(capsys.readouterr().out)

    assert cli("--shadow", "--advice")["mode"] == "shadow"
    assert cli("--recommend", "docs", "grok")["proposed"] == "agy"
    assert cli() == []
    with d.op.db() as db:
        seq = db.execute("SELECT decision FROM forum_topics").fetchone()[0]
    job = tmp_path / "assign.json"
    job.write_text(
        json.dumps(
            dict(
                key="cli", task="cli", resource="doc", text="check", parent=seq, skill="text", reviewer="grok"
            )
        )
    )
    first = cli("--assign", str(job))
    assert first["assignee"] == "codex" and first == cli("--assign", str(job))
    assert len(cli()) == 1


def test_shadow_identical_prompts_and_calls(tmp_path):
    logs = []
    for mode in ("off", "shadow", "assisted", "adaptive"):
        d = build(tmp_path / mode, mode)
        add(d, assignee="codex")
        assert d.tick()["action"] == "result"
        assert d.tick()["action"] == "verify"
        for _ in range(10):
            assert d.tick()["state"] == "wait"
        logs.append([(a, p.replace(k[-8:], "marker")) for a, k, p in d.op.transport.calls])
    assert len(logs[0]) == 2 and all(log == logs[0] for log in logs)


def test_assignment_pool_respects_allowed_candidates(tmp_path):
    d = build(tmp_path, agents=["agy"])
    assert add(d)["assignee"] == "agy"
    assert d.claim()[0]["agent"] == "agy"
    with pytest.raises(ValueError, match="eligible"):
        add(d, "blocked")
