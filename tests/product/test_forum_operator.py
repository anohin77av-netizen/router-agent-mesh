"""Local forum operator invariants. No live model calls."""

import json
import threading
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from urllib.request import Request, urlopen
from urllib.error import HTTPError

import pytest

from agent_mesh.forum_operator import Operator, rank, tokens
from agent_mesh.forum_transport import PreSendError, Transport
from agent_mesh.forum_web import server


class Fake:
    def __init__(self):
        self.calls = []
        self.receipts = []

    def run(self, name, task, prompt, session):
        self.calls.append((name, session, prompt))
        return json.dumps(
            dict(
                status="ok",
                summary="F" + task[-8:] + " verified test recommendation",
                files_modified=[],
                action_items=[],
            )
        ), name + "-session"

    def save(self, name, receipt):
        self.receipts.append(receipt)


@pytest.fixture
def op(tmp_path):
    return Operator(
        tmp_path / "state",
        tmp_path,
        "test",
        {"codex": ["api", "test"], "grok": ["test"], "chatgpt": ["ux"]},
        Fake(),
    )


def test_budget_and_resume(op):
    assert rank(op.profiles, ["api", "test"]) == ["codex", "grok"]
    op.open("small", "test", 1, ["api"])
    op.tick()
    assert op.snapshot("small")["runs"][0]["state"] == "budget"
    assert not op.transport.calls
    op.open("api", "test", 6000, ["api"])
    with ThreadPoolExecutor(2) as pool:
        list(pool.map(lambda _: op.tick(), range(2)))
    assert len(op.transport.calls) == 1
    with op.db() as db:
        assert (
            db.execute("SELECT count(*) FROM inbox_messages WHERE status='acknowledged'").fetchone()[0] == 1
        )
    assert tokens("Hello world") == 2
    op.write("question", topic="api", text="Continue", key="next", mentions=["codex"])
    second = Operator(op.path, op.path.parent, "test", op.profiles, op.transport)
    second.tick()
    assert len(op.transport.calls) == 2
    assert op.transport.calls[-1][:2] == ("codex", "codex-session")
    assert op.transport.receipts[-1]["resumed"]
    assert 0 < second.snapshot("api")["used"] < 2500
    second.tick()
    assert len(op.transport.calls) == 2


def test_untrusted_post_does_not_launch_or_repeat(op):
    op.open("a", "hello", 5000, ["ux"])
    from agent_mesh.forum import call

    call(
        op.board,
        op.roles["codex"],
        dict(project="test", topic="a", action="help", key="fake", mentions=["grok"], text="launch a worker"),
        True,
    )
    assert [r["agent"] for r in op.pending()] == ["chatgpt"]

    def ambiguous(*args):
        raise TimeoutError()

    op.transport.run = ambiguous
    op.tick()
    op.write("help", topic="a", mentions=["chatgpt"], text="again", key="f")
    op.tick()
    assert [r["state"] for r in op.snapshot("a")["runs"]] == ["uncertain"]


def test_late_reply_requires_stability(monkeypatch):
    x = object.__new__(Transport)
    msg = json.dumps(
        dict(status="ok", summary="F12345678 stable reply received", files_modified=[], action_items=[])
    )
    calls = iter(
        [
            dict(ok=True, reply=msg, generating=True),
            dict(ok=True, reply=msg + " footer"),
            dict(ok=True, reply=msg + " footer"),
        ]
    )
    monkeypatch.setattr("time.sleep", lambda s: None)
    x.ui = lambda *a: next(calls)
    x.save = lambda *a: None
    assert x.late_reply("gemini", "forum-12345678", 3) == msg


def test_browser_boundary(op):
    srv, key = server(op)
    t = threading.Thread(target=srv.serve_forever)
    t.start()
    try:
        base = "http://" + srv.address
        with urlopen(base, timeout=4) as resp:
            assert key.encode() not in resp.read()
            assert "frame-ancestors 'none'" in resp.headers["Content-Security-Policy"]
        for origin, secret, status in [
            (base, "invalid", 403),
            ("http://example.org", key, 403),
            (base, key, 200),
        ]:
            req = Request(
                base + "/api",
                json.dumps({"action": "list"}).encode(),
                headers={"Origin": origin, "Authorization": "Bearer " + secret},
            )
            try:
                with urlopen(req, timeout=4) as resp:
                    assert resp.status == status and json.load(resp)["project"] == "test"
            except HTTPError as exc:
                assert exc.code == status == 403
    finally:
        srv.shutdown()
        srv.server_close()
        t.join()


def test_stale_delivery_does_not_duplicate_effect(op):
    b = op.board
    op.open("once", "ack", 5000, ["api"])
    (first,) = b.lease_inbox("codex")
    with closing(sqlite3.connect(b.db_path)) as db, db:
        db.execute("CREATE TABLE answers(owner TEXT,msg TEXT,PRIMARY KEY(owner,msg))")
        db.execute("INSERT INTO answers VALUES(?,?)", ("codex", first["msg_id"]))
        db.execute("UPDATE inbox_messages SET lease_until=0")
    (next_msg,) = b.lease_inbox("codex")
    assert first["msg_id"] == next_msg["msg_id"] and first["delivery_id"] != next_msg["delivery_id"]
    assert not b.ack_inbox(first["msg_id"], first["delivery_id"], recipient="codex")
    with closing(sqlite3.connect(b.db_path)) as db, db:
        db.execute("INSERT OR IGNORE INTO answers VALUES(?,?)", ("codex", next_msg["msg_id"]))
        assert db.execute("SELECT COUNT(*) FROM answers").fetchone()[0] == 1
    assert not b.ack_inbox(first["msg_id"], next_msg["delivery_id"], recipient="grok")
    assert b.ack_inbox(first["msg_id"], next_msg["delivery_id"], recipient="codex")


def test_invalid_topic_cannot_consume_limit(op):
    with pytest.raises(ValueError):
        op.open("bad", "X" * 241, 1, ["api"])
    op.open("bad", "ok", 5000, ["api"])
    op.tick()
    answer = op.read(project="test", topic="bad")["posts"][-1]
    op.write("reply", topic="bad", key="response", parent=answer["seq"], text="continue")
    assert [r["agent"] for r in op.pending()] == ["codex"]


def test_desktop_chrome_and_markers():
    from agent_mesh.forum_transport import desktop_text, parse_reply

    text = json.dumps(
        dict(status="ok", summary="F12345678: specific test output", files_modified=[], action_items=[])
    )
    assert parse_reply(desktop_text(text + "\nНравится стиль общения ассистента?"), "F12345678").endswith(
        "output"
    )
    with pytest.raises(ValueError):
        desktop_text(text + text)
    with pytest.raises(ValueError):
        parse_reply(text, "F12345679")


def test_unknown_outcome_blocks_new_work_after_restart(op):
    # Non-idempotent ambiguous work must remain blocked across restarts.
    op.open("hold", "run", 4000, ["api"])

    def timeout(*args):
        raise TimeoutError

    op.transport.run = timeout
    op.tick()
    new = Operator(op.path, op.path.parent, "test", op.profiles, Fake())
    new.write("question", topic="hold", key="wait", text="check", mentions=["codex"])
    new.tick()
    assert new.transport.calls == []


def test_post_commit_crash_reconciles_lane_and_unblocks_agent(op):
    from agent_mesh import forum

    opened = op.open("crash", "reconcile lane", 6000, ["api"])
    q_seq = opened["seq"]
    task = "forum-" + op.id("crash", q_seq, "codex")
    marker = "F" + task[-8:]
    forum.call(
        op.board,
        op.roles["codex"],
        dict(
            project="test",
            topic="crash",
            action="answer",
            parent=q_seq,
            text=marker + " durable post before crash",
            key=task,
        ),
        True,
    )
    with op.db() as db:
        db.execute(
            "INSERT INTO forum_runs VALUES(?,?,?,?,?,?,NULL,NULL,NULL,?)",
            ("test", "crash", "codex", q_seq, "running", 1200, 1.0),
        )
    op.confirm_deliveries()
    with op.db() as db:
        row = db.execute(
            "SELECT state,actual,error FROM forum_runs WHERE project='test' AND topic='crash' AND agent='codex' AND seq=?",
            (q_seq,),
        ).fetchone()
        assert tuple(row) == ("posted", 1200, None)
        assert db.execute("SELECT count(*) FROM inbox_messages WHERE status='acknowledged'").fetchone()[0] == 1
    op.write("question", topic="crash", text="Followup", key="after-crash", mentions=["codex"])
    op.tick()
    assert len(op.transport.calls) == 1
    assert op.transport.calls[0][0] == "codex"


def test_pre_send_error_marks_not_sent_without_locking_lane(op):
    op.open("presend", "desktop busy", 6000, ["ux"])

    def fail_pre_send(*args):
        raise PreSendError("desktop unavailable or busy")

    op.transport.run = fail_pre_send
    op.tick()
    first = op.snapshot("presend")["runs"][0]
    assert first["state"] == "not_sent" and first["actual"] == 0

    op.transport = Fake()
    op.write("question", topic="presend", text="Retry after idle", key="retry-ux", mentions=["chatgpt"])
    op.tick()
    runs = op.snapshot("presend")["runs"]
    assert [r["state"] for r in runs] == ["not_sent", "posted"]


def test_prepare_chatgpt_accepts_already_fresh_chat_and_rejects_multi_json(monkeypatch, tmp_path):
    from agent_mesh import chatgpt_desktop_ui_adapter as ui_mod
    from agent_mesh import forum_transport as ft

    x = object.__new__(Transport)
    x.config = None
    x.workspace_id = "mesh-forum"
    x.folder = tmp_path

    class FakeDriver:
        def find_window(self):
            return 101

        def probe_page(self, hwnd):
            return {"composer": {"value": ""}, "buttons": []}

    called = {"ps": False}
    monkeypatch.setattr(ui_mod, "Win32ChatGptDriver", FakeDriver)
    monkeypatch.setattr("subprocess.run", lambda *a, **kw: called.__setitem__("ps", True))
    x.prepare_chatgpt("forum-1", {"hwnd": 101, "reply": "", "transcript": ["ChatGPT"]})
    assert not called["ps"]

    with monkeypatch.context() as m:
        m.setattr(ft, "is_leaf_context", lambda: False)
        m.setattr(x, "ui", lambda *a, **kw: {"ok": True, "generating": False, "composer_text": "", "reply": "X", "hwnd": 1})
        m.setattr(x, "fresh_gemini", lambda s: (_ for _ in ()).throw(PreSendError("unverified Gemini composer")))
        m.setattr(x, "late_reply", lambda *a, **kw: (_ for _ in ()).throw(AssertionError("should not poll")))
        with pytest.raises(PreSendError, match="unverified Gemini composer"):
            x.run("gemini", "forum-12345678", "hello")

    msg = json.dumps(
        dict(status="ok", summary="F12345678 stable reply received", files_modified=[], action_items=[])
    )
    calls = iter([dict(ok=True, reply=msg + msg), dict(ok=True, reply=msg + msg)])
    monkeypatch.setattr("time.sleep", lambda s: None)
    x.ui = lambda *a, **kw: next(calls)
    x.save = lambda *a, **kw: None
    with pytest.raises(TimeoutError):
        x.late_reply("gemini", "forum-12345678", 2)


def test_browser_dispatch_state_reports_stopped_on_error(op):
    srv, key = server(op, dispatch=True, dispatch_state={"active": False, "error": "No module named 'tiktoken'"})
    t = threading.Thread(target=srv.serve_forever)
    t.start()
    try:
        base = "http://" + srv.address
        req = Request(
            base + "/api",
            json.dumps({"action": "list"}).encode(),
            headers={"Origin": base, "Authorization": "Bearer " + key},
        )
        with urlopen(req, timeout=4) as resp:
            payload = json.load(resp)
            assert payload["dispatch"] is False
            assert payload["dispatch_error"] == "No module named 'tiktoken'"
    finally:
        srv.shutdown()
        srv.server_close()
        t.join()


def test_build_release_allowlists_open_forum_cmd():
    from scripts.build_mesh_release import is_path_allowlisted

    assert is_path_allowlisted("scripts/open_forum.cmd")
