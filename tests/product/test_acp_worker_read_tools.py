"""Tests for read-only router code search tools forwarded to ACP workers."""
from __future__ import annotations

import json
import threading
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from agent_mesh.acp_contract_guard import (
    AcpContractGuard,
    AcpPolicyViolationError,
    AcpTurnRequest,
)
from agent_mesh.adapters.stateless_adapter import _bind_worktree_read_args
from agent_mesh.bus_config import ScopedTokenRegistry
from agent_mesh.gateway.acp_dispatch_mixin import AcpDispatchMixin
from agent_mesh.gateway.constants import _ACP_BOARD_MCP_TOOLS, _ACP_READ_MCP_TOOLS
from agent_mesh.hooks.contract_models import ContractHookRejection
from agent_mesh.router_bus_mcp import _ACP_WORKER_READ_TOOLS
from agent_mesh.router_bus_mcp_bridge import RouterBusMcpStdioBridge
from agent_mesh.session_pool import SessionPoolKey


def _make_bridge(response_payload: dict | None = None, **options):
    cfg = SimpleNamespace(
        gateway_url="http://127.0.0.1:4940",
        read_token=lambda: "worker-tok-placeholder",
        hop_token=None,
        workspace=None,
        role="worker",
        leaf=True,
    )
    default_body = json.dumps(response_payload or {"jsonrpc": "2.0", "id": 1, "result": {}}).encode("utf-8")
    post = Mock(return_value=(200, default_body))
    return RouterBusMcpStdioBridge(runtime_config=cfg, http_post=post, **options), post


def test_bridge_read_tools_filters_list_and_blocks_disallowed_calls():
    tools_resp = {
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "count": 6,
            "tools": [
                {"name": "code_slicer"},
                {"name": "router_ast_search"},
                {"name": "universal_code_search"},
                {"name": "acp_dispatch"},
                {"name": "code_test_runner"},
                {"name": "board_read"},
            ],
        },
    }
    bridge, post = _make_bridge(tools_resp, read_tools=True, mcp_view="minimal")
    listed = bridge.handle_frame({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    names = [t["name"] for t in listed["result"]["tools"]]
    assert set(names) == _ACP_WORKER_READ_TOOLS
    assert listed["result"]["count"] == len(_ACP_WORKER_READ_TOOLS)

    # Disallowed tools are blocked locally without forwarding to gateway
    for forbidden in ("acp_dispatch", "code_test_runner", "vscode_write_and_open", "board_read"):
        post.reset_mock()
        res = bridge.handle_frame({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": forbidden, "arguments": {}},
        })
        assert res["result"]["isError"] is True
        assert post.call_count == 0

    # Allowed read tool forwards cleanly
    post.reset_mock()
    ok_res = bridge.handle_frame({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {"name": "code_slicer", "arguments": {"path": "a.py"}},
    })
    assert "error" not in ok_res
    assert post.call_count == 1


def test_bridge_board_only_plus_read_tools_union():
    tools_resp = {
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "count": 5,
            "tools": [
                {"name": "board_read"},
                {"name": "code_slicer"},
                {"name": "router_ast_search"},
                {"name": "universal_code_search"},
                {"name": "code_test_runner"},
            ],
        },
    }
    bridge, post = _make_bridge(tools_resp, board_only=True, read_tools=True)
    listed = bridge.handle_frame({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    names = {t["name"] for t in listed["result"]["tools"]}
    assert names == {"board_read", "code_slicer", "router_ast_search", "universal_code_search"}
    assert "code_test_runner" not in names

    # Disallowed tool still blocked
    res = bridge.handle_frame({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {"name": "code_test_runner", "arguments": {}},
    })
    assert res["result"]["isError"] is True
    assert post.call_count == 1  # only tools/list hit the mocked HTTP poster


def test_bridge_offline_list_respects_read_tools_only():
    cfg = SimpleNamespace(
        gateway_url="http://127.0.0.1:4940",
        read_token=lambda: "",
        hop_token=None,
        role="worker",
    )
    bridge = RouterBusMcpStdioBridge(
        runtime_config=cfg,
        http_post=Mock(side_effect=OSError("down")),
        read_tools=True,
    )
    out = bridge.handle_frame({"jsonrpc": "2.0", "id": 5, "method": "tools/list"})
    # RouterBusMcpServer.TOOLS has no read-only broker tools, so offline list must NOT leak board/task tools
    assert out["result"]["tools"] == []


def test_acp_contract_guard_allows_read_tools_and_rejects_disallowed(tmp_path: Path):
    ws = tmp_path / "wt"
    ws.mkdir()
    pool_key = SessionPoolKey(
        owner_key="owner",
        role="worker",
        profile_id="codex_acp",
        profile_revision="1",
        canonical_workspace=str(ws.resolve()),
        model_config_digest="m",
        policy_digest="pol",
    )
    pool = SimpleNamespace(
        _lock=threading.Lock(),
        _owned_clients={},
        fail_closed_on_quarantined_key=True,
        client_factory=Mock(),
        state_dir=tmp_path / "state",
    )
    guard = AcpContractGuard(
        pool=pool,
        state_dir=tmp_path / "state",
        secret_scanner=lambda _blob: False,
    )
    guard.validate_delivery_request = Mock(return_value=("codex_acp", "start"))

    class _StopAfterAllowlist:
        def __enter__(self):
            raise RuntimeError("REACHED_ACQUIRE")
        def __exit__(self, *args):
            return False

    guard.pool.acquire = Mock(return_value=_StopAfterAllowlist())

    # Allowed union passes allowlist gate and reaches pool.acquire
    req_ok = AcpTurnRequest(
        agent="codex_acp",
        operation="start",
        prompt="hi",
        workspace=ws,
        pool_key=pool_key,
        idempotency_key="idem-ok",
        correlation_id="corr-ok",
        allowed_mcp_tools=tuple(_ACP_READ_MCP_TOOLS) + tuple(_ACP_BOARD_MCP_TOOLS),
    )
    with pytest.raises(RuntimeError, match="REACHED_ACQUIRE"):
        guard.execute_turn(req_ok)

    # Disallowed tool fails closed with MCP_TOOL_NOT_ALLOWED
    for bad in ("code_test_runner", "acp_dispatch", "vscode_write_and_open"):
        req_bad = AcpTurnRequest(
            agent="codex_acp",
            operation="start",
            prompt="hi",
            workspace=ws,
            pool_key=pool_key,
            idempotency_key=f"idem-{bad}",
            correlation_id=f"corr-{bad}",
            allowed_mcp_tools=(bad,),
        )
        with pytest.raises(AcpPolicyViolationError, match="MCP_TOOL_NOT_ALLOWED"):
            guard.execute_turn(req_bad)


class _DummyGateway(AcpDispatchMixin):
    def __init__(self, repo_root: Path, state_dir: Path):
        self.repo_root = repo_root
        self.state_dir = state_dir
        self.gateway_url = "http://127.0.0.1:4940"
        self.token_registry = ScopedTokenRegistry({"operator": "op-secret-value-1234567890"})
        self._acp_worker_tokens_lock = threading.Lock()
        self._acp_worker_tokens = {}
        self.captured_requests = []

    def _allowed_workspace_roots(self, explicit_env_only: bool = False):
        return (self.repo_root.resolve(),)

    def _validate_cwd(self, raw_cwd: str) -> Path:
        return Path(raw_cwd).resolve()

    def _resolve_acp_dispatcher(self):
        def _dispatch(req):
            self.captured_requests.append(req)
            return {"status": "ok", "output": "done", "exitCode": 0}
        return _dispatch

    def _acp_artifact_path(self, task_id: str) -> Path:
        return self.state_dir / "acp_out" / f"{task_id}.md"


def test_acp_dispatch_mixin_wires_read_tools_with_worktree_and_token_file(tmp_path: Path):
    repo = tmp_path / "repo"
    wt = repo / ".worktrees" / "T_read"
    wt.mkdir(parents=True)
    state = tmp_path / "state"
    state.mkdir()

    gw = _DummyGateway(repo, state)
    gw.execute_acp_session_skill({
        "task_id": "t-read-1",
        "profile_id": "codex_acp",
        "prompt": "inspect code",
        "read_only": False,
        "worktree_path": str(wt),
        "read_tools_mcp": True,
    })
    assert len(gw.captured_requests) == 1
    req = gw.captured_requests[0]
    assert req["read_tools_mcp"] is True
    assert "board_mcp" not in req
    assert req["allowed_mcp_tools"] == _ACP_READ_MCP_TOOLS
    servers = req["mcp_servers"]
    assert len(servers) == 1
    srv = servers[0]
    assert srv["name"] == "router-bus-read"
    args = srv["args"]
    assert args[args.index("--workspace") + 1] == str(repo)
    assert args[args.index("--worktree-path") + 1] == str(wt.resolve())
    assert "--read-tools" in args
    assert args[args.index("--mcp-view") + 1] == "full"
    assert "--board-only" not in args
    tok_path = Path(args[args.index("--token-file") + 1])
    assert tok_path.is_file()
    tok_value = tok_path.read_text(encoding="utf-8").strip()
    assert tok_value and tok_value not in json.dumps(srv)


def test_bind_worktree_read_args_router_ast_search(tmp_path: Path):
    wt = tmp_path / "repo" / ".worktrees" / "T_ast"
    wt.mkdir(parents=True)
    target = wt / "mod.py"
    target.write_text("def foo(): pass\n", encoding="utf-8")

    plan = SimpleNamespace(worktree_path=str(wt))
    bound = _bind_worktree_read_args("router_ast_search", plan, {"path": "mod.py", "query": "overview"})
    assert "workspace" not in bound
    assert Path(bound["path"]).resolve() == target.resolve()

    with pytest.raises(ContractHookRejection) as exc_info:
        _bind_worktree_read_args("router_ast_search", plan, {"path": "../../outside.py", "query": "overview"})
    assert exc_info.value.code == "WORKTREE_SCOPE_VIOLATION"


def test_bridge_worktree_path_injects_meta_without_changing_workspace_binding(tmp_path: Path):
    wt = tmp_path / "repo" / ".worktrees" / "T_wt"
    wt.mkdir(parents=True)
    bridge, post = _make_bridge(read_tools=True, worktree_path=wt)
    bridge.handle_frame({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {"name": "code_slicer", "arguments": {"path": "a.py"}},
    })
    assert post.call_count == 1
    sent_body = json.loads(post.call_args[0][2].decode("utf-8"))
    meta = sent_body["params"]["_meta"]
    assert meta["worktree_path"] == str(wt.resolve())
    assert meta["workspace_id"] == "T_wt"


def test_bridge_allowlist_reflects_post_init_flag_mutations():
    bridge, _post = _make_bridge()
    assert bridge._worker_tool_allowlist is None

    bridge.board_only = True
    assert bridge._worker_tool_allowlist is not None
    assert "board_read" in bridge._worker_tool_allowlist
    assert "code_slicer" not in bridge._worker_tool_allowlist

    bridge.read_tools = True
    assert bridge._worker_tool_allowlist is not None
    assert "board_read" in bridge._worker_tool_allowlist
    assert _ACP_WORKER_READ_TOOLS <= bridge._worker_tool_allowlist

    bridge.board_only = False
    assert bridge._worker_tool_allowlist == _ACP_WORKER_READ_TOOLS

    bridge.read_tools = False
    assert bridge._worker_tool_allowlist is None


def test_acp_dispatch_batch_inherits_defaults_without_broadcasting_session_id(monkeypatch):
    from agent_mesh.router_bus_mcp import RouterBusMcpServer

    monkeypatch.setenv("MESH_MCP_VIEW", "full")
    captured = []

    def fake_post(payload, **kwargs):
        captured.append(payload["params"]["message"]["parts"][0]["data"])
        return {"jsonrpc": "2.0", "result": {"id": "fixture", "status": {"state": "submitted"}}}

    server = RouterBusMcpServer(board=Mock(), bearer_token="", modular_mcp_tools=True)
    monkeypatch.setattr(server, "_post_gateway", fake_post)
    monkeypatch.setattr(server, "_check_recursion_guard", lambda **kw: 1)

    server.handle_rpc({
        "method": "tools/call",
        "params": {
            "name": "acp_dispatch",
            "arguments": {
                "wait": False,
                "mode": "async",
                "worktree_path": r"C:\shared\wt",
                "reasoning_effort": "medium",
                "deadline_s": 300,
                "board_mcp": True,
                "fallback_profiles": ["claude_acp"],
                "session_id": "should-not-broadcast",
                "tasks": [
                    {"profile_id": "grok_acp", "prompt": "inherit all"},
                    {
                        "profile_id": "grok_acp",
                        "prompt": "override wt",
                        "worktree_path": r"C:\override\wt",
                        "reasoning_effort": "low",
                        "session_id": "item-session",
                    },
                ],
            },
        },
    })

    assert len(captured) == 2
    first, second = captured
    assert first["worktree_path"] == r"C:\shared\wt"
    assert first["reasoning_effort"] == "medium"
    assert first["deadline_s"] == 300
    assert first["board_mcp"] is True
    assert first["fallback_profiles"] == ["claude_acp"]
    assert "session_id" not in first

    assert second["worktree_path"] == r"C:\override\wt"
    assert second["reasoning_effort"] == "low"
    assert second["deadline_s"] == 300
    assert second["board_mcp"] is True
    assert second["session_id"] == "item-session"


def test_grok_acp_client_injects_leaf_and_mcp_isolation_env(tmp_path: Path, monkeypatch):
    from agent_mesh import acp_client as acp_client_mod
    from agent_mesh.agent_profiles import AgentProfile

    captured_env = {}

    class _FakeServer:
        def __init__(self, *, env, **kwargs):
            captured_env.update(env)
            self.ipc_port = 12345
            self.ipc_token = "tok"

        def start(self):
            pass

    class _FakeGuardianClient:
        def __init__(self, **kwargs):
            pass

        def claim_controller(self, **kwargs):
            pass

    monkeypatch.setattr(acp_client_mod, "GuardianControlServer", _FakeServer)
    monkeypatch.setattr(acp_client_mod, "GuardianControlClient", _FakeGuardianClient)
    monkeypatch.setenv("GROK_SUBAGENTS", "1")
    monkeypatch.setenv("grok_claude_mcps_enabled", "true")
    monkeypatch.setenv("GROK_CURSOR_MCPS_ENABLED", "true")
    monkeypatch.setenv("GROK_MANAGED_MCPS_ENABLED", "true")

    profile = AgentProfile(
        id="grok_acp",
        transport="acp_stdio",
        executable="grok",
        argv=["grok", "agent", "--no-leader", "stdio"],
    )
    client = acp_client_mod.AcpClient(
        profile=profile,
        run_dir=tmp_path / "run",
        workspace=tmp_path,
    )
    client.start()

    assert captured_env["GROK_SUBAGENTS"] == "0"
    assert captured_env["GROK_CLAUDE_MCPS_ENABLED"] == "false"
    assert captured_env["GROK_CURSOR_MCPS_ENABLED"] == "false"
    assert captured_env["GROK_MANAGED_MCPS_ENABLED"] == "false"
    assert "grok_claude_mcps_enabled" not in captured_env


@pytest.mark.parametrize("with_mcp", [True, False])
def test_acp_contract_guard_sets_grok_session_meta_rules(tmp_path: Path, with_mcp: bool):
    ws = tmp_path / "wt"
    ws.mkdir()
    pool_key = SessionPoolKey(
        owner_key="owner",
        role="worker",
        profile_id="grok_acp",
        profile_revision="1",
        canonical_workspace=str(ws.resolve()),
        model_config_digest="m",
        policy_digest="pol",
    )
    pool = SimpleNamespace(
        _lock=threading.Lock(),
        _owned_clients={},
        fail_closed_on_quarantined_key=True,
        client_factory=Mock(),
        state_dir=tmp_path / "state",
    )
    guard = AcpContractGuard(
        pool=pool,
        state_dir=tmp_path / "state",
        secret_scanner=lambda _blob: False,
    )
    guard.validate_delivery_request = Mock(return_value=("grok_acp", "start"))

    captured_meta = {}

    class _FakeClient:
        _initialized = True
        session_id = None
        active_mode = None
        tools = None

        def new_session(self, cwd=None, timeout_s=15.0, **kwargs):
            captured_meta.update(kwargs.get("session_meta") or {})
            raise RuntimeError("STOP_AFTER_NEW_SESSION")

    class _FakeCtx:
        def __enter__(self):
            return _FakeClient()

        def __exit__(self, *args):
            return False

    guard.pool.acquire = Mock(return_value=_FakeCtx())
    servers = ({"name": "router-bus-read", "command": "python", "args": []},) if with_mcp else ()
    tools = tuple(_ACP_READ_MCP_TOOLS) if with_mcp else ()
    req = AcpTurnRequest(
        agent="grok_acp",
        operation="start",
        prompt="hi",
        workspace=ws,
        pool_key=pool_key,
        idempotency_key=f"idem-grok-{with_mcp}",
        correlation_id=f"corr-grok-{with_mcp}",
        read_only=True,
        mcp_servers=servers,
        allowed_mcp_tools=tools,
    )
    with pytest.raises(RuntimeError, match="STOP_AFTER_NEW_SESSION"):
        guard.execute_turn(req)

    rules = captured_meta.get("rules", "")
    if with_mcp:
        assert "router-bus-read" in rules
        assert "ONLY these MCP servers" in rules
    else:
        assert "Do not call any MCP servers" in rules
