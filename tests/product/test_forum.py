"""Loopback /mcp checks using real credentials generated only for each test."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, closing
import json
import os
import shutil
from pathlib import Path
import secrets
import sqlite3
import threading
import uuid
from urllib.request import Request, urlopen
from urllib.error import HTTPError

import pytest
from agent_mesh.a2a_mk4_gateway import create_a2a_http_server
from agent_mesh.bus_config import ScopedTokenRegistry
from agent_mesh.codex_message_board_mcp import CodexMessageBoard


class Idle:
    def health_snapshot(self):
        return {"state": "READY"}


class Bus:
    def __init__(self, path):
        self.path = path / "state"
        self.path.mkdir()
        (path / "repo").mkdir()
        self.reg = ScopedTokenRegistry.generate_fresh(self.path / "gateway_tokens.json")
        self.creds = {}
        for name in ["lead", "writer", "critic", "other", "reader"]:
            role = {"lead": "operator", "reader": "observer"}.get(name, "worker")
            self.creds[name] = secrets.token_urlsafe(32)
            self.reg.add_token(role, self.creds[name], owner_id=name)

    @contextmanager
    def online(self):
        folder = os.getenv("MESH_FORUM_TEST_CATALOG")
        if folder:
            target = self.path.parent / "repo" / "config"
            target.mkdir(exist_ok=True)
            for name in ("wp3_capability_catalog.json", "wp3_policy_overlay.json"):
                shutil.copyfile(Path(folder) / name, target / name)
        with pytest.MonkeyPatch.context() as settings:
            if folder:
                settings.setenv("CAPABILITY_CATALOG_PATH", "config/wp3_capability_catalog.json")
            with self.serve(bool(folder)) as b:
                yield b

    @contextmanager
    def serve(self, modular):
        srv = create_a2a_http_server(
            Idle(),
            repo_root=self.path.parent / "repo",
            state_dir=self.path,
            token_registry=self.reg,
            port=0,
            modular_mcp_tools=modular,
        )
        self.url = f"http://127.0.0.1:{srv.server_port}/mcp"
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            yield self
        finally:
            srv.shutdown()
            t.join(5)
            srv.server_close()

    def rpc(self, user, method, **params):
        body = json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=params)).encode()
        headers = {
            "Content-Type": "application/json",
            "Authorization": "Bearer " + self.creds.get(user, "invalid"),
        }
        try:
            with urlopen(Request(self.url, body, headers), timeout=10) as r:
                reply = json.load(r)
        except HTTPError as exc:
            with exc:
                if exc.code in (401, 403):
                    raise Denied("access denied") from None
                raise
        if "error" in reply:
            raise Denied(reply["error"]["message"])
        result = reply["result"]
        if result.get("isError"):
            raise Denied(result["content"][0]["text"])
        return result

    def tool(self, user, name, **a):
        r = self.rpc(user, "tools/call", name=name, arguments=a)
        return r.get("structuredContent") or json.loads(r["content"][0]["text"])

    def read(self, user="lead", **a):
        return self.tool(user, "forum_read", project="demo", topic="api", **a)

    def send(self, user, action, **a):
        a.setdefault("key", uuid.uuid4().hex)
        if action != "create":
            a.setdefault("topic", "api")
        if action not in ("subscribe", "unsubscribe", "seen", "create"):
            a.setdefault("text", action)
        return self.tool(user, "forum_write", action=action, project="demo", **a)

    def start(self, **kw):
        self.send("lead", "create", members=["writer", "critic", "reader"])
        self.send("lead", "open", **kw)


class Denied(Exception):
    pass


def test_nine_stdio_workers(tmp_path):
    """Nine independent bridge subprocesses. No LLM required."""
    import subprocess
    import sys

    bus = Bus(tmp_path)
    workers = [f"client-{i}" for i in range(9)]
    for name in workers:
        credential = secrets.token_urlsafe(32)
        bus.reg.add_token("worker", credential, owner_id=name)
        (bus.path / f"{name}.token").write_text(credential)
        bus.creds[name] = credential
    with bus.online() as b:
        b.send("lead", "create", members=workers)
        b.send("lead", "open", text="API contract", mentions=workers, blind=True)

        def propose(name):
            args = dict(
                project="demo", topic="api", action="proposal", key="first", text="Предложение " + name
            )
            frames = [
                dict(jsonrpc="2.0", id=1, method="tools/list", params={}),
                dict(
                    jsonrpc="2.0", id=2, method="tools/call", params=dict(name="forum_write", arguments=args)
                ),
            ]
            p = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-m",
                    "agent_mesh.router_bus_mcp_bridge",
                    "--board-only",
                    "--role",
                    "worker",
                    "--workspace",
                    str(tmp_path / "repo"),
                    "--state-dir",
                    str(bus.path),
                    "--gateway-url",
                    b.url.removesuffix("/mcp"),
                    "--token-file",
                    str(bus.path / f"{name}.token"),
                ],
                input="".join(json.dumps(f) + "\n" for f in frames),
                timeout=30,
                capture_output=True,
                encoding="utf-8",
                check=True,
            )
            out = {r["id"]: r["result"] for r in map(json.loads, p.stdout.splitlines())}
            names = {t["name"] for t in out[1]["tools"]}
            assert {"forum_read", "forum_write"} <= names and "mesh_invoke" not in names
            assert not out[2]["isError"]
            return json.loads(out[2]["content"][0]["text"])["seq"]

        with ThreadPoolExecutor(4) as pool:
            seqs = list(pool.map(propose, workers))
        assert len(set(seqs)) == 9
        for worker in workers:
            posts = b.read(worker)["posts"]
            assert [r["author"] for r in posts] == ["lead", worker]
            (msg,) = b.tool(worker, "inbox_lease")["messages"]
            assert json.loads(msg["summary"])["kind"] == "open"
            assert b.tool(worker, "inbox_ack", msg_id=msg["msg_id"], delivery_id=msg["delivery_id"])[
                "acknowledged"
            ]
        b.send("lead", "reveal")
        assert {p["author"] for p in b.read(kind="proposal")["posts"]} == set(workers)
        b.send(workers[0], "help", mentions=[workers[1]])
        agenda = b.tool(workers[1], "forum_read", project="demo")["agenda"]
        assert agenda["mentions"][-1]["author"] == workers[0]


def test_forum_workflow(tmp_path):
    bus = Bus(tmp_path)
    with bus.online() as b:
        for actor in ("lead", "reader"):
            names = {t["name"] for t in b.rpc(actor, "tools/list")["tools"]}
            assert "forum_read" in names
            assert ("forum_write" in names) == (actor == "lead")
        b.start(blind=True)
        b.send("critic", "subscribe")
        p = b.send("writer", "proposal", text="Use versioned interface")["seq"]
        assert len(b.read("critic")["posts"]) == 1
        assert len(b.read()["posts"]) == 1
        with pytest.raises(Denied):
            b.send("writer", "proposal")
        b.send("lead", "reveal")
        assert b.read("critic", query="versioned")["posts"][0]["seq"] == p
        o = b.send("critic", "objection", parent=p)["seq"]
        with pytest.raises(Denied):
            b.send("lead", "decision", parent=p)
        with pytest.raises(Denied):
            b.send("writer", "resolve", parent=o)
        b.send("critic", "resolve", parent=o)
        d = b.send("lead", "decision", parent=p)["seq"]
        job = b.send("lead", "assign", parent=d, task="job", resource="src", assignee="writer")["seq"]
        with pytest.raises(Denied):
            b.send("lead", "assign", parent=d, task="second", resource="src/test", assignee="critic")
        if os.name == "nt":
            with pytest.raises(Denied):
                b.send("lead", "assign", parent=d, task="second", resource="SRC/test", assignee="critic")
    with bus.online() as b:
        assert b.read()["tasks"][0]["latest"] == job
        assert b.tool("writer", "forum_read", project="demo")["agenda"]["tasks"][0]["next"] == "execute"
        r = b.send("writer", "result", parent=job, sha256="a" * 64)["seq"]
        assert b.tool("critic", "forum_read", project="demo")["agenda"]["tasks"][0]["next"] == "review"
        for who, digest in [("writer", "a"), ("critic", "b")]:
            with pytest.raises(Denied):
                b.send(who, "verify", parent=r, sha256=digest * 64)
        with pytest.raises(Denied):
            b.send("lead", "close")
        redo = b.send("critic", "reject", parent=r, sha256="a" * 64)["seq"]
        r = b.send("writer", "result", parent=redo, sha256="b" * 64)["seq"]
        b.send("critic", "verify", parent=r, sha256="b" * 64)
        end = b.send("lead", "close")["seq"]
        b.send("writer", "seen", parent=end)
        assert b.tool("writer", "forum_read", project="demo")["topics"][0]["unread"] == 0
        assert b.read("reader")["topic"]["state"] == "closed"
        with pytest.raises(Denied):
            b.send("writer", "help")


def test_forum_permissions_and_retries(tmp_path):
    with Bus(tmp_path).online() as b:
        b.start(budget=2)
        for actor in ("other", "anonymous"):
            with pytest.raises(Denied):
                b.read(actor)
        for actor, args in [
            ("reader", {}),
            ("writer", {"sender": "lead"}),
            ("writer", {"mentions": ["other"]}),
        ]:
            with pytest.raises(Denied):
                b.send(actor, "reply", parent=1, **args)
        b.send("critic", "subscribe")

        def submit(_):
            return b.send("writer", "help", mentions=["critic"], key="retry")

        with ThreadPoolExecutor(4) as pool:
            replies = list(pool.map(submit, range(4)))
        assert all(r == replies[0] for r in replies) and replies[0]["notifications"] == 1
        with pytest.raises(Denied):
            b.send("writer", "answer", parent=1, key="retry")
        b.send("lead", "open", topic="other")
        with pytest.raises(Denied):
            b.send("critic", "reply", parent=1, topic="other")
        b.send("critic", "reply", parent=replies[0]["seq"])
        with pytest.raises(Denied):
            b.send("writer", "help")
        assert len(b.read()["posts"]) == 3
        assert b.read(limit=1)["more"]
        assert len(b.read(after=1)["posts"]) == 2


def test_forum_transaction_and_lease(tmp_path):
    with Bus(tmp_path).online() as b:
        b.start()
        dbpath = next(tmp_path.rglob("message_board.sqlite3"))
        with closing(sqlite3.connect(dbpath)) as conn:
            conn.execute("""CREATE TRIGGER broken BEFORE INSERT ON inbox_messages
                            BEGIN SELECT RAISE(ABORT,'offline'); END""")
            with pytest.raises((Denied, HTTPError)):
                b.send("writer", "help", mentions=["critic"], key="msg")
            assert len(b.read()["posts"]) == 1
            conn.execute("DROP TRIGGER broken")
            seq = b.send("writer", "help", mentions=["critic"], key="msg")["seq"]
            board = CodexMessageBoard(db_path=dbpath)
            (old,) = board.lease_inbox("critic")
            assert json.loads(old["summary"])["seq"] == seq
            with conn:
                conn.execute("UPDATE inbox_messages SET lease_until=0")
            board = CodexMessageBoard(db_path=dbpath)
            (new,) = board.lease_inbox("critic")
            assert not board.ack_inbox(old["msg_id"], old["delivery_id"], recipient="critic")
            assert board.ack_inbox(new["msg_id"], new["delivery_id"], recipient="critic")


def test_assign_resource_normalizes_posix_and_windows_paths_and_overlaps(tmp_path):
    from agent_mesh.forum_operator import Operator

    op = Operator(tmp_path, tmp_path, "demo", {"codex": ["api"]}, object())
    op.open("one", "Review", 5000, ["api"])

    def write(kind, key, **kw):
        return op.write(kind, topic="one", text=key, key=key, **kw)["seq"]

    d = write("decision", "approve", parent=write("proposal", "plan"))

    def assign(k, res):
        write("assign", k, task=k, assignee="codex", resource=res, parent=d)

    assign("first", "src/app.py")
    assign("second", r"src\sub\b.py")
    with op.db() as db:
        assert (
            db.execute("SELECT resource FROM forum_tasks WHERE task='second'").fetchone()[0] == "src/sub/b.py"
        )
    for i, path in enumerate(["src", "../x", r"C:\x", "//unc/x", "src//a.py"]):
        with pytest.raises(ValueError):
            assign("bad" + str(i), path)
