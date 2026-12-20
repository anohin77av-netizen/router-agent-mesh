import os
from types import SimpleNamespace as NS
from unittest.mock import Mock

import pytest

from agent_mesh import windows_sandbox_boundary as w
from agent_mesh.a2a_mk4_gateway import MK4A2AGateway
from agent_mesh.bus_config import ScopedTokenRegistry
from agent_mesh.codex_message_board_mcp import CodexMessageBoard
from agent_mesh.delegation_context import pack_delegation
from agent_mesh.execution import ExecutionManager
from agent_mesh.forum_dispatcher import Dispatcher
from agent_mesh.forum_operator import Operator
from agent_mesh.gateway_contract_hook import GatewayContractHook
from agent_mesh.process_control import UnsupportedPlatformError
from agent_mesh.router_bus_mcp import RouterBusMcpServer
from agent_mesh.token_budget import estimate_tokens


@pytest.fixture
def gateway(tmp_path):
    reg = ScopedTokenRegistry({"operator": "unit-op", "reviewer": "unit-review"})
    return MK4A2AGateway(None, repo_root=tmp_path, state_dir=tmp_path / "state", token_registry=reg)


@pytest.mark.parametrize("method", ["mesh.invoke", "mesh/invoke", "tools/call"])
def test_modular_finally(gateway, method):
    hook = Mock(spec=["catalog", "modular_adapters_enabled", "before_dispatch", "dispatch_capability", "after_dispatch"])
    hook.modular_adapters_enabled = True
    hook.catalog.resolve.return_value = NS(name_mapping=NS(canonical_id="test.read"), exposure="eager")
    hook.before_dispatch.return_value = NS(catalog_matched=True, replayed_task=False)
    hook.dispatch_capability.return_value = dict(execution=dict(cleanup_state="not_applicable"))
    hook.after_dispatch.return_value = None
    gateway.contract_hook = hook
    params = dict(id="test-modular", name="test.read", canonical_id="test.read", arguments={})
    reply = gateway.handle_jsonrpc(dict(id=1, method=method, params=params), authorization="Bearer unit-op")
    assert "result" in reply, reply
    hook.after_dispatch.assert_called_once()


def test_owners_and_wildcard(gateway):
    reg = gateway.token_registry
    reg.add_token("reviewer", "extra-review", owner_id="critic")
    reg.add_token("worker", "extra-write", owner_id="writer")
    assert gateway._collides_with_non_worker_owner(reg.authenticate("unit-review").owner_id)
    assert gateway._collides_with_non_worker_owner("critic")
    assert not gateway._collides_with_non_worker_owner("writer")
    reg.scopes_by_role["worker"] = {"*"}
    assert reg.forum_roles()["writer"] == "worker"
    hook = NS(_policy_snapshot=NS(catalog=NS(records=[]), modular_adapters_enabled=False),
              default_allowed_modules=None, _role_default_scopes={})
    tools = GatewayContractHook.get_exposed_tools_for_context(hook, None, "operator", principal_scopes=["*"])
    assert {"tasks_wait_any", "board_summary"} <= {t["name"] for t in tools}


@pytest.mark.parametrize("kind", [set, frozenset])
def test_modules(tmp_path, kind):
    bus = RouterBusMcpServer(board=CodexMessageBoard(tmp_path / "db"), bearer_token="op",
                             token_registry=ScopedTokenRegistry({"operator": "op"}), modular_mcp_tools=True)
    bus._transport_fn = lambda rpc: {"result": {"tools": []}}
    result = bus.handle_rpc(dict(id=1, method="tools/list", params=dict(allowed_modules=kind(["board","tasks"]))),
                            authorization="Bearer op")
    assert {"board_summary", "forum_read", "tasks_wait_any"} <= {t["name"] for t in result["result"]["tools"]}


@pytest.fixture
def dispatcher(tmp_path):
    op = Operator(tmp_path / "state", tmp_path, "mesh", {"codex": ["x"], "grok": ["x"], "agy": ["x"]}, Mock())
    op.open("work", "Title", 30000, ["x"])
    p = op.write("proposal", topic="work", key="prop", text="proposal")
    d = op.write("decision", topic="work", parent=p["seq"], key="dec", text="ok")
    op.write("assign", topic="work", parent=d["seq"], key="job", text="write",
             task="doc", resource="doc", assignee="codex", reviewer="grok")
    return Dispatcher(op, "work")


@pytest.mark.parametrize("state", ["running", "uncertain"])
def test_stale(dispatcher, state):
    d = dispatcher
    j, run, _ = d.claim()
    with d.op.db() as db:
        db.execute("UPDATE forum_runs SET created=0,state=?", (state,))
    d.op.write("reroute", topic="work", parent=j["seq"], reviewer="grok", key="r", text="retry")
    d.op.transport.rpc.return_value = dict(id=run, status={"state":"running"})
    assert not d.claim()
    d.op.transport.rpc.return_value = dict(id=run, status={"state":"failed"})
    assert d.claim()[1] != run
    with d.op.db() as db:
        assert tuple(db.execute("SELECT state,error FROM forum_runs WHERE detail=?", (run,)).fetchone()) == (
            "abandoned", "stale_timeout")


def test_abort_and_counters(dispatcher):
    d = dispatcher
    _, run, _ = d.claim()
    assert d.abort_run(run) and not d.abort_run(run)
    with d.op.db() as db:
        db.execute("UPDATE forum_routes SET rejects=2")
    status = d.op.read(project="mesh", view="status")
    assert status["escalated"] == status["rework"] == 0


@pytest.mark.parametrize("args", [["codex","-s","danger-full-access"], ["agy"], ["agy","--","--sandbox"],
    ["claude","--accept-edits"], ["claude","--permission-mode=acceptEdits"],
    ["claude","--permission-mode","dontAsk"], ["claude","--permission-mode","bypassPermissions"]])
def test_flags(tmp_path, args):
    with pytest.raises(w.BoundaryViolationError):
        w.validate_windows_argv(args, w.WindowsSandboxPolicy(tmp_path, role="operator"))


def test_env_and_stdout(tmp_path):
    policy = w.WindowsSandboxPolicy(tmp_path, role="operator")
    w.validate_windows_argv(["agy", "--sandbox"], policy)
    _, drop = w.build_sanitized_windows_env(policy, extra_env={"PYTHONUTF8": "1"})
    assert w.PROXY_ENV_KEYS <= set(drop)
    with pytest.raises(w.BoundaryViolationError):
        w.build_sanitized_windows_env(policy, extra_env={"PYTHONUTF8": "0"})
    meta = dict(complete_tree=True, cleanup_state="verified")
    assert w.classify_windows_outcome(exit_code=0, stdout="blocked by sandbox", execution_meta=meta).ok
    assert not w.classify_windows_outcome(exit_code=0, stderr="sandbox_auto_denied", execution_meta=meta).ok
    if os.name == "posix":
        with pytest.raises(UnsupportedPlatformError):
            ExecutionManager(tmp_path, workspace=tmp_path).execute(["echo"], cwd=tmp_path, deadline_s=5, sandbox_policy=policy)


def test_summary():
    summary = "Щ" * 768
    record = dict(id="src", owner_key="u", status=dict(state="completed"), cancel_requested=False,
                  artifacts=[dict(name="mk4_bus_artifact", parts=[dict(kind="data", data=dict(summary=summary))])])
    args = dict(owner="u", can_read=True, lookup=lambda _: record)
    data = dict(prompt="Сохрани всё задание", context_level="L0_compact", context_tokens=None, context_pack_uri=None)
    assert pack_delegation(data, **args)["prompt"].endswith(data["prompt"])
    data.update(context_pack_uri="mesh://tasks/src/summary", context_tokens=300)
    text = pack_delegation(data, **args)["prompt"]
    assert data["prompt"] in text and "Щ" in text and estimate_tokens(text) <= 300
    with pytest.raises(ValueError):
        pack_delegation(dict(data, prompt="я"*5000), **args)


def test_changed_reviewer_not_blocked(dispatcher):
    d = dispatcher
    from agent_mesh import forum
    seq = d.status()[0]["seq"]
    from agent_mesh.forum_dispatcher import digest
    result = forum.call(d.op.board, d.op.roles["codex"], dict(project="mesh", topic="work", action="result",
                        text="review this", parent=seq, sha256=digest("review this"), key="post"), True)
    old, _, _ = d.claim()
    assert old["agent"] == "grok"
    d.op.write("reroute", topic="work", parent=result["seq"], reviewer="agy", key="switch", text="switch")
    assert d.claim()[0]["agent"] == "agy"


def test_missing_acp_vs_unavailable(dispatcher):
    from agent_mesh.forum_transport import TaskNotFoundError
    d = dispatcher
    _, run, _ = d.claim()
    with d.op.db() as db:
        db.execute("UPDATE forum_runs SET created=0")
    d.op.transport.rpc.side_effect = TimeoutError()
    d.expire_stale()
    assert d.status()[0]["state"] == "running"
    d.op.transport.rpc.side_effect = TaskNotFoundError()
    d.expire_stale()
    assert d.status()[0]["state"] == "uncertain"
    assert d.diagnostics()["missing_gateway_record"] == 1
    assert not d.claim()
    assert d.abort_run(run) and not d.abort_run(run)


def test_star_summary_gateway(tmp_path):
    reg = ScopedTokenRegistry({"operator": "unit-op"})
    reg.scopes_by_role["operator"] = {"*"}
    seen = []

    def dispatch(request):
        seen.append(request)
        return dict(output="source note", complete_tree=True, cleanup_state="verified")

    gw = MK4A2AGateway(None, repo_root=tmp_path, state_dir=tmp_path / "state", token_registry=reg,
                       acp_dispatcher=dispatch)
    for task, uri in [("source", None), ("next", "mesh://tasks/source/summary")]:
        data = dict(skill="delegate_acp_session", profile_id="agy_acp", prompt="review", context_level="L0_compact",
                    context_pack_uri=uri, context_tokens=None)
        reply = gw.handle_jsonrpc(dict(id=1, method="message/send", params=dict(id=task, data=data)),
                                  authorization="Bearer unit-op")
        assert "result" in reply, reply
    assert "source note" in seen[-1]["prompt"]
