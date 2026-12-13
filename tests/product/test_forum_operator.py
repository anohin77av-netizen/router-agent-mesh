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


@pytest.mark.needs_tiktoken_encoding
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


@pytest.mark.needs_tiktoken_encoding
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


@pytest.mark.needs_tiktoken_encoding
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


@pytest.mark.needs_tiktoken_encoding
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


@pytest.mark.needs_tiktoken_encoding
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
            "INSERT INTO forum_runs(project,topic,agent,seq,state,reserve,actual,session,error,created) VALUES(?,?,?,?,?,?,NULL,NULL,NULL,?)",
            ("test", "crash", "codex", q_seq, "running", 1200, 1.0),
        )
    op.confirm_deliveries()
    with op.db() as db:
        row = db.execute(
            "SELECT state,actual,error FROM forum_runs WHERE project='test' AND topic='crash' AND agent='codex' AND seq=?",
            (q_seq,),
        ).fetchone()
        assert tuple(row) == ("posted", 1200, None)
        assert (
            db.execute("SELECT count(*) FROM inbox_messages WHERE status='acknowledged'").fetchone()[0] == 1
        )
    op.write("question", topic="crash", text="Followup", key="after-crash", mentions=["codex"])
    op.tick()
    assert len(op.transport.calls) == 1
    assert op.transport.calls[0][0] == "codex"


@pytest.mark.needs_tiktoken_encoding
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
        import sys

        m.setattr(sys, "platform", "win32")
        m.setattr(ft, "is_leaf_context", lambda: False)
        m.setattr(
            x,
            "ui",
            lambda *a, **kw: {"ok": True, "generating": False, "composer_text": "", "reply": "X", "hwnd": 1},
        )
        m.setattr(
            x, "fresh_gemini", lambda s: (_ for _ in ()).throw(PreSendError("unverified Gemini composer"))
        )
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
    srv, key = server(
        op, dispatch=True, dispatch_state={"active": False, "error": "No module named 'tiktoken'"}
    )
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


@pytest.mark.needs_tiktoken_encoding
def test_dsh_presend_catalog_errors_raise_presend_error_without_locking_lane(tmp_path, monkeypatch):
    from agent_mesh import forum_transport as ft

    class MissingBridge:
        def __init__(self, *a, **kw):
            pass

        def handle_frame(self, frame):
            return {"result": {"content": [{"text": json.dumps({"count": 0})}]}}

    monkeypatch.setattr(ft, "RouterBusMcpStdioBridge", MissingBridge)
    tr = Transport(tmp_path, tmp_path / "runs")
    with pytest.raises(PreSendError, match="missing DSH route"):
        tr.dsh("forum-1", "hello")

    class MissingDshEnum:
        def __init__(self, *a, **kw):
            pass

        def handle_frame(self, frame):
            name = frame["params"]["name"]
            if name == "mesh_catalog_index":
                payload = {"count": 1}
            else:
                payload = {"input_schema": {"properties": {"agent": {"enum": ["codex"]}}}}
            return {"result": {"content": [{"text": json.dumps(payload)}]}}

    monkeypatch.setattr(ft, "RouterBusMcpStdioBridge", MissingDshEnum)
    with pytest.raises(PreSendError, match="DSH unavailable"):
        tr.dsh("forum-2", "hello")

    monkeypatch.setattr(ft, "RouterBusMcpStdioBridge", MissingBridge)
    op_dsh = Operator(tmp_path / "state", tmp_path, "dsh-test", {"dsh": ["api"]}, tr)
    op_dsh.open("d1", "dsh presend", 6000, ["api"])
    op_dsh.tick()
    assert op_dsh.snapshot("d1")["runs"][0]["state"] == "not_sent"
    assert op_dsh.snapshot("d1")["runs"][0]["actual"] == 0

    op_dsh.transport = Fake()
    op_dsh.write("question", topic="d1", text="Retry DSH", key="retry-dsh", mentions=["dsh"])
    op_dsh.tick()
    assert [r["state"] for r in op_dsh.snapshot("d1")["runs"]] == ["not_sent", "posted"]


@pytest.mark.needs_tiktoken_encoding
def test_configurable_prompt_style_and_claude_and_dsh_acp_opt_in(tmp_path, monkeypatch):
    from agent_mesh.forum_transport import ACP, PROFILES, uses_acp

    assert "claude" in ACP and "claude" in PROFILES
    assert uses_acp("claude") is True
    assert uses_acp("dsh") is False
    monkeypatch.setenv("MESH_FORUM_DSH_ACP", "1")
    assert uses_acp("dsh") is True
    monkeypatch.delenv("MESH_FORUM_DSH_ACP")

    long_summary = "x " * 340
    assert len(long_summary) > 650

    class LongFake(Fake):
        def run(self, name, task, prompt, session):
            self.calls.append((name, session, prompt))
            return json.dumps(
                dict(
                    status="ok",
                    summary="F" + task[-8:] + " " + long_summary.strip(),
                    files_modified=[],
                    action_items=[],
                )
            ), name + "-session"

    custom = Operator(
        tmp_path / "state",
        tmp_path,
        "styled",
        {"claude": ["api"]},
        LongFake(),
        prompt_style={
            "language": "Russian",
            "max_words": 80,
            "instruction": "Focus on edge cases.",
            "max_reply_tokens": 1536,
            "max_reply_chars": 6000,
        },
    )
    custom.open("s1", "custom style", 6000, ["api"])
    custom.tick()
    run_row = custom.snapshot("s1")["runs"][0]
    assert run_row["state"] == "posted"
    sent_prompt = custom.transport.calls[0][2]
    assert "Focus on edge cases." in sent_prompt
    assert "at most 80 Russian words." in sent_prompt

    with pytest.raises(ValueError, match="invalid prompt_style"):
        Operator(
            tmp_path / "bad", tmp_path, "bad", {"claude": ["api"]}, Fake(), prompt_style={"max_words": 0}
        )


@pytest.mark.needs_tiktoken_encoding
def test_uncertain_list_and_explicit_operator_resolve_unblocks_lane(op):
    op.open("stuck", "stuck run", 6000, ["api"])

    def timeout(*args):
        raise TimeoutError()

    op.transport.run = timeout
    op.tick()
    uncertain = op.list_uncertain()
    assert len(uncertain) == 1 and uncertain[0]["agent"] == "codex" and uncertain[0]["state"] == "uncertain"

    resolved = op.resolve_run("stuck", "codex", uncertain[0]["seq"], outcome="not_sent")
    assert resolved["state"] == "not_sent"
    assert op.list_uncertain() == []
    assert op.snapshot("stuck")["runs"][0]["actual"] == 0

    op.transport = Fake()
    op.write("question", topic="stuck", text="After clear", key="after-clear", mentions=["codex"])
    op.tick()
    assert [r["state"] for r in op.snapshot("stuck")["runs"]] == ["not_sent", "posted"]
    with pytest.raises(ValueError, match="no uncertain or running"):
        op.resolve_run("stuck", "codex", uncertain[0]["seq"], outcome="not_sent")


@pytest.mark.needs_tiktoken_encoding
def test_retry_run_requeues_not_sent_and_rejected_and_web_api_actions(op):
    from agent_mesh import forum

    opened = op.open("retryme", "retryable", 6000, ["api"])
    q_seq = opened["seq"]

    def fail_pre(*args):
        raise PreSendError("busy")

    op.transport.run = fail_pre
    op.tick()
    assert op.snapshot("retryme")["runs"][0]["state"] == "not_sent"
    assert op.retry_run("retryme", "codex", q_seq)["retried"] is True
    assert op.snapshot("retryme")["runs"] == []

    op.transport = Fake()
    op.tick()
    assert op.snapshot("retryme")["runs"][0]["state"] == "posted"
    with pytest.raises(ValueError, match="reply already committed"):
        op.retry_run("retryme", "codex", q_seq)

    def bad_json(*args):
        return "not json", None

    rej = op.write("question", topic="retryme", text="Reject then retry", key="rej-q", mentions=["codex"])
    op.transport.run = bad_json
    op.tick()
    assert op.snapshot("retryme")["runs"][-1]["state"] == "rejected"
    assert op.retry_run("retryme", "codex", rej["seq"])["retried"] is True
    op.transport = Fake()
    op.tick()
    assert op.snapshot("retryme")["runs"][-1]["state"] == "posted"

    srv, key = server(op)
    t = threading.Thread(target=srv.serve_forever)
    t.start()
    try:
        base = "http://" + srv.address

        def post(body):
            req = Request(
                base + "/api",
                json.dumps(body).encode(),
                headers={"Origin": base, "Authorization": "Bearer " + key},
            )
            with urlopen(req, timeout=4) as resp:
                return json.load(resp)

        opened_b = post(
            {
                "action": "open",
                "topic": "blind-ui",
                "title": "Blind test",
                "cap": 5000,
                "skills": ["api"],
                "blind": True,
            }
        )
        assert op.read(project="test", topic="blind-ui")["topic"]["state"] == "blind"
        prop = forum.call(
            op.board,
            op.roles["codex"],
            {
                "project": "test",
                "topic": "blind-ui",
                "action": "proposal",
                "text": "Use idempotency key",
                "key": "p1",
            },
            True,
        )
        post({"action": "reveal", "topic": "blind-ui", "text": "Reveal", "key": "rev-1"})
        assert op.read(project="test", topic="blind-ui")["topic"]["state"] == "open"
        dec = post(
            {
                "action": "decision",
                "topic": "blind-ui",
                "parent": prop["seq"],
                "text": "Approved",
                "key": "dec-1",
            }
        )
        asg = post(
            {
                "action": "assign",
                "topic": "blind-ui",
                "parent": dec["seq"],
                "task": "t1",
                "assignee": "codex",
                "resource": "src/retry.py",
                "text": "Implement",
                "key": "asg-1",
            }
        )
        digest = "a" * 64
        res = forum.call(
            op.board,
            op.roles["codex"],
            {
                "project": "test",
                "topic": "blind-ui",
                "action": "result",
                "parent": asg["seq"],
                "sha256": digest,
                "text": "Done",
                "key": "res-1",
            },
            True,
        )
        post(
            {
                "action": "verify",
                "topic": "blind-ui",
                "parent": res["seq"],
                "sha256": digest,
                "text": "Verified",
                "key": "ver-1",
            }
        )
        post(
            {
                "action": "close",
                "topic": "blind-ui",
                "parent": opened_b["seq"],
                "text": "Closed",
                "key": "cls-1",
            }
        )
        assert op.read(project="test", topic="blind-ui")["topic"]["state"] == "closed"
    finally:
        srv.shutdown()
        srv.server_close()
        t.join()


@pytest.mark.needs_tiktoken_encoding
def test_operator_deliver_packs_thread_context_and_enforces_prompt_cap(op):
    op.prompt_style["context_tokens"] = 256
    op.open("ctx", "review", 5000, ["api"])
    op.tick()
    prompt = op.transport.calls[0][2]
    assert tokens(prompt) <= 376 and all(
        k in prompt for k in ("open_objections", "active_tasks", "recent_posts")
    )


@pytest.mark.needs_tiktoken_encoding
def test_operator_deliver_triggers_budget_state_with_context_overhead(op):
    op.open("ctx", "review", op.prompt_style["max_reply_tokens"] + 100, ["api"])
    op.tick()
    run = op.snapshot("ctx")["runs"][0]
    assert not op.transport.calls and run["state"] == "budget" and run["actual"] == 0


def test_transport_rpc_maps_session_expired_to_session_expired_error(tmp_path, monkeypatch):
    from agent_mesh.forum_transport import RouterBusMcpStdioBridge, SessionExpiredError

    tr = Transport(tmp_path, tmp_path)
    for err, cls in [
        ({"code": -32002}, SessionExpiredError),
        ({"message": "session not found"}, SessionExpiredError),
        ({"code": -1, "data": {"sessionId": "dummy"}}, RuntimeError),
    ]:
        monkeypatch.setattr(
            RouterBusMcpStdioBridge, "_forward_rpc", lambda *a, **kw: (False, {"error": err}, None)
        )
        with pytest.raises(cls) as e:
            tr.rpc("tasks/get", {}, "test")
        assert type(e.value) is cls


def expired_run(op, policy="auto_refresh", fail=False):
    from agent_mesh.forum_transport import SessionExpiredError

    op.session_policy = policy
    op.open("ctx", "review", 10000, ["api"])
    op.tick()
    op.write("question", topic="ctx", text="more", key="next", mentions=["codex"])
    calls = []
    original_transport = op.transport.run

    def invoke(name, task, prompt, session):
        calls.append(session)
        if session or fail:
            raise SessionExpiredError()
        return original_transport(name, task, prompt, session)

    op.transport.run = invoke
    op.tick()
    return calls, op.snapshot("ctx")["runs"][-1]


@pytest.mark.needs_tiktoken_encoding
def test_acp_auto_refresh_retries_once_with_none_session_and_records_flag(op):
    calls, r = expired_run(op)
    assert calls == ["codex-session", None] and r["state"] == "posted" and r["session_refreshed"] == 1
    assert op.transport.receipts[-1]["session_refreshed"] and "session" not in r


@pytest.mark.needs_tiktoken_encoding
def test_acp_auto_refresh_stops_after_single_retry_on_double_failure(op):
    calls, r = expired_run(op, fail=True)
    assert calls == ["codex-session", None] and r["state"] == "uncertain" and not r["has_session"]


@pytest.mark.needs_tiktoken_encoding
def test_acp_strict_policy_rejects_expired_session_without_retry(op):
    calls, r = expired_run(op, "strict")
    assert calls == ["codex-session"] and r["state"] == "uncertain" and not r["has_session"]


@pytest.mark.needs_tiktoken_encoding
def test_reset_session_clears_stored_sessions_without_losing_posts(op):
    op.open("ctx", "review", 10000, ["api"])
    op.tick()
    used = op.snapshot("ctx")["used"]
    assert op.reset_session("ctx", "codex")["cleared_runs"] == 1
    assert op.snapshot("ctx")["used"] == used
    op.write("question", topic="ctx", text="more", key="next", mentions=["codex"])
    op.tick()
    assert op.transport.calls[-1][1] is None and "verified test recommendation" in op.transport.calls[-1][2]


@pytest.mark.needs_tiktoken_encoding
def test_forum_runs_schema_migration_and_positional_insert_safety(op):
    with op.db() as db:
        db.execute("ALTER TABLE forum_runs DROP COLUMN session_refreshed")
    op = Operator(op.path, op.path.parent, "test", op.profiles, op.transport)
    for key, cap, state in [("small", 1, "budget"), ("big", 5000, "posted")]:
        op.open(key, "review", cap, ["api"])
        op.tick()
        assert op.snapshot(key)["runs"][0]["state"] == state


@pytest.mark.needs_tiktoken_encoding
def test_desktop_health_fails_fast_on_non_win32_without_powershell(op, monkeypatch):
    import sys
    import subprocess

    tr = Transport(op.path.parent, op.path)
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: pytest.fail("launched process"))
    with pytest.raises(PreSendError):
        tr.desktop_health("chatgpt")
    op.transport = tr
    op.open("ui", "test", 5000, ["ux"])
    op.tick()
    assert op.snapshot("ui")["runs"][0]["state"] == "not_sent"


def request_for(op, action=None, path="/api", **args):
    srv, key = server(op, dispatch_state={"active": False, "error": "paused"})
    thread = threading.Thread(target=srv.serve_forever, args=(0.01,))
    thread.start()
    try:
        origin = "http://" + srv.address
        req = Request(
            origin + path,
            data=json.dumps(dict(action=action, **args)).encode() if action else None,
            headers={"Authorization": "Bearer " + key, "Origin": origin, "Content-Type": "application/json"},
        )
        with urlopen(req, timeout=4) as r:
            assert r.status == 200
            return json.load(r) if action else (r.read().decode(), r.headers["Content-Security-Policy"])
    finally:
        srv.shutdown()
        thread.join()
        srv.server_close()


def test_web_ui_defaults_to_english_i18n_and_preserves_csp(op):
    html, csp = request_for(op, path="/")
    js = request_for(op, path="/app.js")[0]
    css = request_for(op, path="/style.css")[0]
    assert 'lang="en"' in html and "I18N" in js and "ru" in js and "forumLang" in js
    assert csp and "<script>" not in html and "https://" not in html + js + css


@pytest.mark.needs_tiktoken_encoding
def test_web_api_read_exposes_tasks_objections_and_session_fingerprint(op):
    op.open("one", "test", 6000, ["api"])
    op.tick()
    d = request_for(op, "read", topic="one")
    r = d["meter"]["runs"][0]
    assert r["has_session"] and len(r["session_fingerprint"]) == 12
    assert "tasks" in d and "objections" in d and "codex-session" not in str(d)


@pytest.mark.needs_tiktoken_encoding
def test_web_api_reset_session_and_dispatch_error_payload(op):
    op.open("one", "test", 6000, ["api"])
    op.tick()
    assert request_for(op, "reset_session", topic="one", agent="codex")["cleared_runs"] == 1
    assert request_for(op, "list")["dispatch_error"] == "paused"


def test_web_ui_assets_contain_tasks_objection_chips_and_alert_hooks(op):
    html = request_for(op, path="/")[0]
    js = request_for(op, path="/app.js")[0]
    assert all(k in html and k in js for k in ("tasks", "dispatchAlert", "objections"))
    assert all(
        k in js for k in ("data-seq", "Verify", "Reject", "reset_session", "verified.json", "t.latest", "t.sha256")
    )


@pytest.mark.needs_tiktoken_encoding
def test_operator_cli_reset_session_command(op, tmp_path):
    import subprocess
    import sys

    op.open("one", "test", 6000, ["api"])
    op.tick()
    cfg = tmp_path / "cfg.json"
    cfg.write_text(
        json.dumps(dict(path=str(op.path), workspace=str(tmp_path), project=op.project, profiles=op.profiles))
    )
    r = subprocess.run(
        [sys.executable, "-m", "agent_mesh.forum_operator", str(cfg), "--reset-session", "one", "codex"],
        capture_output=True,
        check=True,
    )
    assert json.loads(r.stdout)["reset"]


# --- v10.1: latency, sanitized detail, offline tokenizer -------------------

import sys  # noqa: E402

from agent_mesh import forum_operator as fo  # noqa: E402
from agent_mesh.forum_transport import failure_reason, with_reason  # noqa: E402


@pytest.fixture
def offline_tok(monkeypatch):
    monkeypatch.setitem(sys.modules, "tiktoken", None)
    fo._reset_encoder_cache()
    yield
    fo._reset_encoder_cache()


class Failing(Fake):
    def __init__(self, exc):
        super().__init__()
        self.exc = exc

    def run(self, name, task, prompt, session):
        raise self.exc


def _op(tmp_path, transport):
    return Operator(tmp_path / "state", tmp_path, "test", {"codex": ["api"]}, transport)


def test_offline_tokenizer_fallback_is_deterministic(offline_tok):
    assert fo.tokenizer_mode() == "offline_approx"
    assert tokens("") == 0
    assert tokens("abc") == 1 and tokens("abcd") == 2
    assert tokens("я") == 1


def test_offline_snapshot_reports_mode(tmp_path, offline_tok):
    op = _op(tmp_path, Fake())
    op.open("t", "title", 100000, ["api"])
    snap = op.snapshot("t")
    assert snap["tokenizer_mode"] == "offline_approx" and snap["unit"] == "offline_approx"


def test_encoder_cache_resets_after_patch():
    fo._reset_encoder_cache()
    assert fo.tokenizer_mode() in ("tiktoken", "offline_approx")


def test_legacy_db_migrates_idempotently(tmp_path, offline_tok):
    db_path = tmp_path / "state" / "message_board.sqlite3"
    db_path.parent.mkdir(parents=True)
    with closing(sqlite3.connect(db_path)) as db:
        db.execute(
            "CREATE TABLE forum_runs(project TEXT,topic TEXT,agent TEXT,seq INTEGER,state TEXT,"
            "reserve INTEGER,actual INTEGER,session TEXT,error TEXT,created REAL,"
            "PRIMARY KEY(project,topic,agent,seq))"
        )
        db.commit()
    _op(tmp_path, Fake())
    _op(tmp_path, Fake())
    with closing(sqlite3.connect(db_path)) as db:
        fo.migrate_runs(db)
        cols = [r[1] for r in db.execute("PRAGMA table_info(forum_runs)")]
    assert len(cols) == len(set(cols))
    assert {"session_refreshed", "finished", "latency_s", "detail"} <= set(cols)


def test_success_records_latency(tmp_path, offline_tok):
    op = _op(tmp_path, Fake())
    op.open("t", "title", 100000, ["api"])
    op.tick()
    (run,) = op.snapshot("t")["runs"]
    assert run["state"] == "posted" and run["finished"] and run["latency_s"] >= 0
    assert run["detail"] is None


@pytest.mark.parametrize(
    "exc,state,error",
    [
        (RuntimeError("task rejected: Bearer abc.def token=s3cr3t at #deadbeef01"), "uncertain", "RuntimeError"),
        (RuntimeError("provider failed: needs_escalation secret: hunter2"), "uncertain", "RuntimeError"),
        (PreSendError("DSH unavailable password=pw1 Authorization: Basic Zm9v"), "not_sent", "PreSendError"),
    ],
)
def test_failure_records_sanitized_detail(tmp_path, offline_tok, exc, state, error):
    op = _op(tmp_path, Failing(exc))
    op.open("t", "title", 100000, ["api"])
    op.tick()
    (run,) = op.snapshot("t")["runs"]
    assert run["state"] == state and run["error"] == error and run["latency_s"] >= 0
    for leak in ("abc.def", "s3cr3t", "deadbeef01", "hunter2", "pw1", "Zm9v"):
        assert leak not in run["detail"]
    assert "[redacted]" in run["detail"]


def test_resolve_run_preserves_latency_and_records_detail(tmp_path, offline_tok):
    op = _op(tmp_path, Failing(RuntimeError("boom")))
    op.open("t", "title", 100000, ["api"])
    op.tick()
    before = op.snapshot("t")["runs"][0]["latency_s"]
    op.resolve_run("t", "codex", 1, "rejected")
    run = op.snapshot("t")["runs"][0]
    assert run["state"] == "rejected" and run["latency_s"] == before
    assert "rejected" in run["detail"] and run["finished"]


def test_sanitize_detail_strips_controls_and_truncates():
    out = fo.sanitize_detail("a​\x07b\n\tc  api_key='zz' " + "x" * 400, limit=40)
    assert out.startswith("ab c api_key=")
    assert len(out) <= 40 and "zz" not in out and "[redacted]" in out


def test_transport_reason_keeps_prefix():
    r = {"status": {"state": "rejected", "message": {"parts": [{"text": "policy token=abc"}]}}}
    msg = with_reason("task rejected", failure_reason(r))
    assert msg.startswith("task rejected: policy") and "abc" not in msg
    env = {"status": "needs_escalation", "summary": "needs human", "action_items": ["x"]}
    assert with_reason("provider failed", failure_reason(env)) == "provider failed: needs human"
    assert with_reason("DSH rejected", failure_reason({})) == "DSH rejected"


def test_sanitize_detail_preserves_seq_refs_and_redacts_hex_or_long_digits():
    assert fo.sanitize_detail("see #12345678 and #42") == "see #12345678 and #42"
    out = fo.sanitize_detail("leak #deadbeef1234 and #" + "1" * 16)
    assert out == "leak #[redacted] and #[redacted]"


def test_sanitize_detail_redacts_quoted_and_delimited_tokens():
    assert fo.sanitize_detail('Authorization: "rawtoken"') == "Authorization: [redacted]"
    assert fo.sanitize_detail("Bearer abc%2fdef:ghi") == "Bearer [redacted]"
    assert fo.sanitize_detail(r'"api_key":"ab\"cd-rest"') == '"api_key":[redacted]'


def test_failure_reason_handles_dict_status_without_message():
    assert (
        failure_reason({"status": {"state": "needs_escalation"}, "summary": "scope unclear"})
        == "scope unclear"
    )
    assert failure_reason({"status": {"state": "needs_escalation"}}) == "needs_escalation"
    assert (
        failure_reason({"status": {"state": "needs_escalation"}, "action_items": ["ask owner"]})
        == "ask owner"
    )
    assert failure_reason({"status": {"state": "completed"}, "summary": "done"}) == ""


def test_deliver_preserves_session_and_metrics_when_confirm_deliveries_races(tmp_path, offline_tok):
    op = _op(tmp_path / "race", Fake())
    op.open("race", "race test", 10000, ["api"])
    raced = []
    orig_save = op.transport.save

    def racing_save(name, receipt):
        orig_save(name, receipt)
        if name.endswith("-receipt"):
            op.confirm_deliveries()
            with op.db() as db:
                row = db.execute(
                    "SELECT state,session,finished,latency_s FROM forum_runs "
                    "WHERE project='test' AND topic='race' AND agent='codex' AND seq=1"
                ).fetchone()
            raced.append(tuple(row))

    op.transport.save = racing_save
    op.tick()
    assert raced == [("posted", None, None, None)]
    (run,) = op.snapshot("race")["runs"]
    assert run["state"] == "posted" and run["has_session"] is True
    assert 0 < run["actual"] < run["reserve"]
    assert run["finished"] is not None and run["latency_s"] >= 0
    with op.db() as db:
        assert (
            db.execute(
                "SELECT session FROM forum_runs WHERE project='test' AND topic='race' AND agent='codex' AND seq=1"
            ).fetchone()[0]
            == "codex-session"
        )
    op.write("question", topic="race", text="Followup", key="race-next", mentions=["codex"])
    op.tick()
    assert op.transport.calls[-1][:2] == ("codex", "codex-session")

    for outcome in ("not_sent", "rejected"):
        op_res = _op(tmp_path / outcome, Fake())
        op_res.open("t", "resolve race", 10000, ["api"])

        def resolve_mid_run(name, task, prompt, session, _op=op_res, _out=outcome):
            _op.resolve_run("t", "codex", 1, outcome=_out)
            raise RuntimeError("late failure")

        op_res.transport.run = resolve_mid_run
        op_res.tick()
        (res_run,) = op_res.snapshot("t")["runs"]
        assert res_run["state"] == outcome and res_run["error"] == "operator_cleared_" + outcome
        assert not res_run["has_session"]
