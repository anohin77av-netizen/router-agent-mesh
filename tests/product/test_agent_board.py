import hashlib
from itertools import count
from types import SimpleNamespace

import pytest

from agent_mesh.a2a_mk4_gateway import MK4A2AGateway
from agent_mesh.bus_config import ScopedTokenRegistry
from agent_mesh.codex_message_board_mcp import CodexMessageBoard
from agent_mesh.router_bus_mcp import RouterBusMcpServer
from agent_mesh.transport_result import QwenTransportResult


@pytest.fixture
def project(tmp_path):
    reg = ScopedTokenRegistry({"observer": "guest"})
    for role, actor in (("operator", "lead"), ("worker", "writer"), ("reviewer", "critic"), ("worker", "peer")):
        reg.add_token(role, actor, owner_id=actor)
    provider = SimpleNamespace(execute=lambda *a, **k: QwenTransportResult(
        0, b"verified", b"", dict(outcome="completed", complete_tree=True, cleanup_state="verified")))
    gateway = MK4A2AGateway(provider, token_registry=reg, repo_root=tmp_path,
                            state_dir=tmp_path / "state", allow_custom_argv=True)
    bus = RouterBusMcpServer(board=CodexMessageBoard(tmp_path / "board.sqlite3"), token_registry=reg,
                             gateway_dispatch_fn=gateway.handle_jsonrpc, bearer_token="", modular_mcp_tools=False)
    keys = count()

    def call(actor, name, **args):
        return bus.call_tool(name, args, meta={"authorization": "Bearer " + actor})

    def post(actor, action, **args):
        args.setdefault("key", "k" + str(next(keys)))
        if action != "create":
            args.setdefault("topic", "test")
            args.setdefault("text", action)
        return call(actor, "forum_write", project="mesh", action=action, **args)

    def read(actor, view="my_work", **args):
        return call(actor, "forum_read", project="mesh", view=view, **args)

    post("lead", "create", members=["writer", "critic", "peer"])
    post("lead", "open")
    p = post("writer", "proposal")
    d = post("lead", "decision", parent=p["seq"])
    a = post("lead", "assign", parent=d["seq"], task="fix", resource="src", assignee="writer")
    assert a["reviewer"] == "critic"
    return post, read, a["seq"], gateway


def test_single_review_audit_and_receipt(project):
    post, read, parent, gateway = project
    assert read("writer")["tasks"][0]["parent"] == parent
    digest = hashlib.sha256(b"verified").hexdigest()
    args = dict(parent=parent, sha256=digest, key="result1")
    with pytest.raises(ValueError):
        post("writer", "result", **args, run_id="missing")
    result = post("writer", "result", **args)
    assert post("writer", "result", **args) == result
    assert read("peer")["tasks"] == read("lead")["tasks"] == []
    job, = read("critic")["tasks"]
    assert job["proof"] == "declared" and job["actions"] == ["verify", "reject"]
    for who in ("writer", "peer", "lead"):
        with pytest.raises(ValueError):
            post(who, "verify", parent=result["seq"], sha256=digest)
    with pytest.raises(PermissionError):
        post("critic", "question")
    with pytest.raises(ValueError):
        post("critic", "verify", parent=result["seq"], sha256="0"*64)
    post("critic", "verify", parent=result["seq"], sha256=digest)
    assert read("critic")["next"] == "wait"
    assert read("lead", "status")["accepted"] == 1
    with pytest.raises(PermissionError):
        read("peer", "audit", task="fix")
    gateway.handle_jsonrpc({"method": "tasks/send", "id": 1, "params": {"id": "run1",
        "data": {"skill": "exec_argv", "argv": ["fake"]}}}, authorization="Bearer lead")
    audit = read("lead", "audit", task="fix", run_id="run1")
    assert audit["gateway_match"] and not read("lead", "audit", task="fix", run_id="missing")["gateway_match"]
    assert [p["author"] for p in audit["events"]] == ["lead", "writer", "critic"]


def test_pause_and_reroute(project):
    post, read, parent, _ = project
    for ch in "ab":
        res = post("writer", "result", sha256=ch*64, parent=parent)
        parent = post("critic", "reject", parent=res["seq"], sha256=ch*64)["seq"]
    assert read("lead")["next"] == "escalate" and not read("writer")["tasks"]
    with pytest.raises(ValueError):
        post("writer", "result", sha256="c"*64, parent=parent)
    post("lead", "reroute", reviewer="peer", parent=parent)
    res = post("writer", "result", sha256="c"*64, parent=parent)
    assert read("peer")["next"] == "review"
    post("peer", "verify", sha256="c"*64, parent=res["seq"])


def test_quiet_threads(project):
    post, read, _, _ = project
    question = post("writer", "question", text="What?", mentions=["peer"])["seq"]
    assert read("peer")["next"] == "read_mentions"
    with pytest.raises(ValueError, match="duplicate"):
        post("writer", "question", text=" WHAT? ")
    latest = post("peer", "answer", parent=question)["seq"]
    assert read("peer")["next"] == "wait"
    with pytest.raises(ValueError, match="already answered"):
        post("peer", "reply", parent=question, text="again")
    for actor in ("writer", "peer", "writer"):
        latest = post(actor, "reply", parent=latest)["seq"]
    with pytest.raises(ValueError, match="chain closed"):
        post("peer", "reply", parent=latest)


def test_worker_retries_do_not_flood(tmp_path):
    board = CodexMessageBoard(tmp_path / "quiet.sqlite3")
    bus = RouterBusMcpServer(board=board, bearer_token="w", token_registry=ScopedTokenRegistry({"worker": "w"}))
    for name, args in [("board_post", dict(channel="code")), ("inbox_send", dict(recipient="lead"))]:
        first = bus.call_tool(name, dict(summary="same", **args))
        again = bus.call_tool(name, dict(summary="same", **args))
        assert again["duplicate"] and again["msg_id"] == first["msg_id"]
        assert bus.call_tool(name, dict(summary="new", **args))["msg_id"] != first["msg_id"]
