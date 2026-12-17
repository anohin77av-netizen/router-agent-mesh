"""Public runtime boundaries for stage policies."""

from pathlib import Path
from types import SimpleNamespace
from zipfile import ZipFile

import pytest
from test_stage2_discovery_and_eager import _sample_catalog

from agent_mesh.a2a_mk4_gateway import owner_key_for_token
from agent_mesh.adapters.stateless_adapter import dispatch_metadata
from agent_mesh.gateway_contract_hook import ContractHookRejection
from agent_mesh.stage_kit_board import load_stage_kit_policy_from_env
from scripts.build_mesh_release import FORBIDDEN_WHEEL_SUBSTRINGS, build_wheel_and_sdist


TARGET = "code.ast.search"


def test_dispatch_metadata():
    plan = SimpleNamespace(stage_agent_id="   ", caller=" worker ", root_conversation_id="root", correlation_id="corr",
                           attempt_id="attempt", gateway_task_id="task", canonical_id=TARGET)
    assert dispatch_metadata(plan, {"agent_id": "fake", "owner_id": "spoof", "caller": "spoof", "extra": 1}) == {
        "agent_id": "worker", "extra": 1, "antigravity.google/root_conversation_id": "root",
        "correlation_id": "corr", "attempt_id": "attempt", "task_id": "task", "canonical_id": TARGET,
    }
    plan.caller = ""
    spoof = dict(agent_id="fake", owner_id="fake", caller="fake")
    assert not spoof.keys() & dispatch_metadata(plan, spoof).keys()


def rpc(gateway, method, params, role="operator", **kwargs):
    return gateway.handle_jsonrpc(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
        authorization="Bearer " + role, **kwargs,
    )


def assignment():
    return dict(agent_id=owner_key_for_token("worker"), task_id="job", session_id="root", kit="read", expected_rev=0)


@pytest.mark.parametrize("separator", [".", "/"])
def test_controls(gateway, separator):
    for action, params in [
        ("assign", assignment()), ("get", {"agent_id": assignment()["agent_id"]}),
        ("history", {}), ("advise", {"used_tokens": 10, "budget_tokens": 100}),
    ]:
        method = separator.join(("mesh", "stage_kit", action))
        for role, hop in [("worker", None), ("operator", gateway.issue_hop()), ("unknown", None)]:
            denied = rpc(gateway, method, {**params, "principal_role": "operator", "hop_depth": 0},
                         role, hop_token=hop)
            assert denied["error"]["code"] == -32002
        result = rpc(gateway, method, {**params, **({"actor": "spoofed"} if action == "assign" else {})})["result"]
        if action == "assign":
            assert result["assignment"]["kit"] == "read"
        elif action == "get":
            assert result["kit"] == "read"
        elif action == "history":
            assert result["events"][0]["actor"] == owner_key_for_token("operator")
        else:
            assert result["action"] == "continue"
    assert rpc(gateway, "mesh.stage_kit.advise", {"used_tokens": 0, "budget_tokens": 0})["error"]["code"] == -32602


def test_discovery(gateway):
    rpc(gateway, "mesh.stage_kit.assign", assignment())["result"]
    for role, root, visible in [
        ("worker", "root", True), ("worker", "wrong", False), ("operator", "root", False),
    ]:
        params = {"canonical_id": TARGET, "session_id": "wrong", "include_meta_tools": False,
                  "metadata": {"board_task_id": " job ", "agent_id": assignment()["agent_id"]}}
        for name, key in [("catalog_index", "items"), ("exposed_tools", "tools")]:
            result = rpc(gateway, "mesh." + name, params, role, root_conversation_id=root)["result"]
            assert (TARGET in {item["canonical_id"] for item in result[key]}) == visible
        schema = rpc(gateway, "mesh.capability_schema", params, role, root_conversation_id=root)
        if visible:
            assert schema["result"]["canonical_id"] == TARGET
        else:
            assert schema["error"]["code"] == -32002


def test_invoke_identity(gateway, monkeypatch):
    seen = {}

    def capture(**kwargs):
        seen.update(kwargs)
        raise ContractHookRejection(-32002, "STOP", "stop before execution")

    monkeypatch.setattr(gateway.contract_hook, "before_dispatch", capture)
    context = {"stage_task_id": "job", "session_id": "root", "board_task_id": "board"}
    params = {"canonical_id": TARGET, "arguments": {"query": "overview"}, "caller": "fake",
              "metadata": {**context, "caller": "fake", "agent_id": "fake"}}
    assert rpc(gateway, "mesh.invoke", params, "worker")["error"]["code"] == -32002
    assert seen["caller"] == owner_key_for_token("worker")
    assert seen["metadata"] == context


def test_environment(tmp_path, monkeypatch):
    for suffix in ("ENABLED", "BOARD", "PATH"):
        monkeypatch.delenv("MESH_STAGE_KITS_" + suffix, raising=False)
    assert load_stage_kit_policy_from_env() is None
    monkeypatch.setenv("MESH_STAGE_KITS_ENABLED", " YES ")
    with pytest.raises(ValueError, match="MESH_STAGE_KITS_BOARD"):
        load_stage_kit_policy_from_env()
    monkeypatch.setenv("MESH_STAGE_KITS_BOARD", str(tmp_path / "board.db"))
    with pytest.raises(ValueError, match="MESH_STAGE_KITS_PATH"):
        load_stage_kit_policy_from_env()
    path = tmp_path / "kits.json"
    monkeypatch.setenv("MESH_STAGE_KITS_PATH", str(path))
    for invalid in ('[]', '{"read":1}', '{"read":[1]}', '{"off":["x"]}'):
        path.write_text(invalid, encoding="utf-8")
        with pytest.raises(ValueError):
            load_stage_kit_policy_from_env()
    path.write_text('{"read":["x"]}', encoding="utf-8")
    monkeypatch.setenv("MESH_STAGE_KITS_MODULES", " one, two, ")
    monkeypatch.setenv("MESH_STAGE_KITS_PREFIXES", " x., y.")
    monkeypatch.setenv("MESH_STAGE_KITS_EXEMPT_AGENTS", " admin, ")
    policy = load_stage_kit_policy_from_env()
    assert policy.kits == {"off": set(), "read": {"x"}}
    assert policy.governed_modules == {"one", "two"}
    assert policy.governed_prefixes == ("x.", "y.")
    assert policy.exempt_agents == {"admin"}


def test_pkg02(tmp_path):
    wheel, _ = build_wheel_and_sdist(Path(__file__).resolve().parents[2], tmp_path, no_isolation=True)
    with ZipFile(wheel) as archive:
        for name in archive.namelist():
            assert not any(word in name.lower() for word in FORBIDDEN_WHEEL_SUBSTRINGS)
        source = archive.read("agent_mesh/stage_kit_board.py").lower()
        assert b"cad" not in source and b"kompas" not in source


def test_server_wires_extension_clients(tmp_path, monkeypatch):
    import sys
    from types import ModuleType

    from agent_mesh.a2a_mk4_gateway import create_a2a_http_server

    def module(name, parent=None):
        obj = ModuleType(name)
        monkeypatch.setitem(sys.modules, name, obj)
        if parent is not None:
            setattr(parent, name.split(".")[-1], obj)
        return obj

    root = module("router_mesh_extensions")
    prefix = "router_mesh_extensions.adapters"
    adapters = module(prefix, root)
    client = module(prefix + ".mcp_http_client", adapters)
    module(prefix + ".registry", adapters).AdapterRegistry = object
    module(prefix + ".two_step_adapter", adapters).TwoStepProposeConfirmAdapter = object
    policy = SimpleNamespace(governed_modules={"code_read"})
    module(prefix + ".stage_kit_bridge", adapters).load_stage_kit_policy_from_env = lambda: policy
    resolver = object()
    paths = []
    clients = []

    def load(path):
        paths.append(path)
        return resolver

    class ClientsCreated(Exception):
        pass

    class Client:
        def __init__(self, provider, state_dir, *, token_resolver=None, **options):
            clients.append(token_resolver)
            if len(clients) == 2:
                raise ClientsCreated

    client.McpHttpClient = Client
    client.load_token_resolver_from_file = load
    monkeypatch.setenv("MESH_STAGE_KITS_ENABLED", "true")
    monkeypatch.setenv("ROUTER_SHARED_MCP_TOKEN_FILE", str(tmp_path / "unused"))
    hook = SimpleNamespace(catalog=_sample_catalog())
    repo = tmp_path / "repo"
    repo.mkdir()
    policy.governed_modules = set()
    with pytest.raises(ValueError, match="empty governed scope"):
        create_a2a_http_server(None, repo_root=repo, state_dir=tmp_path / "state", contract_hook=hook)
    hook.stage_kit_policy = None
    policy.governed_modules = {"code_read"}
    with pytest.raises(ClientsCreated):
        create_a2a_http_server(None, repo_root=repo, state_dir=tmp_path / "state", contract_hook=hook)
    assert hook.stage_kit_policy is policy
    assert paths == [tmp_path / "unused"]
    assert clients == [resolver, resolver]


def test_mcp_list_and_call_preserve_context(gateway, monkeypatch):
    from agent_mesh.router_bus_mcp import RouterBusMcpServer

    gateway.token_registry.add_token("worker", "named-test-worker", owner_id="worker-01")
    params = {**assignment(), "agent_id": "worker-01"}
    rpc(gateway, "mesh.stage_kit.assign", params)["result"]
    server = RouterBusMcpServer(
        token_registry=gateway.token_registry, require_auth=True, modular_mcp_tools=True,
        board=object(), gateway_dispatch_fn=gateway.handle_jsonrpc,
    )

    def visible(meta, root=None, token="named-test-worker"):
        reply = server.handle_rpc(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list",
             "params": {"_meta": meta, "allowed_modules": ["code_read"]}},
            authorization="Bearer " + token, root_conversation_id=root,
        )
        return TARGET in {item.get("canonical_id") for item in reply["result"]["tools"]}

    assert visible({"stage_task_id": "job", "session_id": "root"})
    assert visible({"board_task_id": "job", "session_id": "wrong"}, "root")
    assert not visible({"stage_task_id": "other", "session_id": "root"})
    assert not visible({"stage_task_id": "job", "session_id": "root"}, "wrong")
    assert not visible({"stage_task_id": "job", "session_id": "root"}, token="worker")
    assert not visible({})
    captured = {}

    def capture(**kwargs):
        captured.update(kwargs)
        raise ContractHookRejection(-32002, "STOP", "stop before execution")

    monkeypatch.setattr(gateway.contract_hook, "before_dispatch", capture)
    server.handle_rpc(
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": {"_meta": {"stage_task_id": "job", "root_conversation_id": "wrong"},
                    "name": "mesh_invoke",
                    "arguments": {"canonical_id": TARGET, "arguments": {"query": "overview"}}}},
        authorization="Bearer named-test-worker", root_conversation_id="root",
    )
    assert captured["root_conversation_id"] == "root"
    assert captured["metadata"]["stage_task_id"] == "job"
    rpc(gateway, "mesh.stage_kit.assign", {**params, "kit": "off", "expected_rev": 1})["result"]
    assert not visible({"stage_task_id": "job", "session_id": "root"})


def test_scoped_pack_directory(tmp_path, monkeypatch):
    folder = tmp_path / "kits"
    folder.mkdir()
    (folder / "a.json").write_text('{"combined":{"include":["read","review"]}}', encoding="utf-8")
    (folder / "b.json").write_text('{"read":["a"],"review":["b","a"]}', encoding="utf-8-sig")
    for suffix in ("MODULES", "PREFIXES", "EXEMPT_AGENTS"):
        monkeypatch.delenv("MESH_STAGE_KITS_" + suffix, raising=False)
    monkeypatch.setenv("MESH_STAGE_KITS_ENABLED", "true")
    monkeypatch.setenv("MESH_STAGE_KITS_BOARD", str(tmp_path / "test.db"))
    monkeypatch.setenv("MESH_STAGE_KITS_PATH", str(folder))
    with pytest.raises(ValueError, match="MESH_STAGE_KITS_MODULES"):
        load_stage_kit_policy_from_env()
    monkeypatch.setenv("MESH_STAGE_KITS_MODULES", "code_read")
    policy = load_stage_kit_policy_from_env()
    assert policy.kits["combined"] == {"a", "b"}
    policy.assign("w", "task", "combined", expected_rev=0)
    assert policy.is_allowed("w", "b", module="code_read", task_id="task")
    assert not policy.is_allowed("w", "c", module="code_read", task_id="task")


@pytest.mark.parametrize("bad", [
    '{"a":{"include":["a"]}}', '{"a":{"include":["x"]}}', '{"a":["x"],"a":["y"]}',
    '{"x":[" "]}', '{"x":{"include":["off"]}}', '{"x":{"include":["a"],"extra":1}}',
    '{"a":{"include":["b"]},"b":{"include":["a"]}}',
])
def test_bad_kit_rejected(tmp_path, bad):
    from agent_mesh.stage_kit_board import load_kit_definitions

    (tmp_path / "sets.json").write_text(bad, encoding="utf-8")
    with pytest.raises(ValueError):
        load_kit_definitions(tmp_path)


def test_off_does_not_close_another_task(gateway):
    rpc(gateway, "mesh.stage_kit.assign", assignment())["result"]
    bad = {**assignment(), "task_id": "other", "kit": "off", "expected_rev": 1}
    assert rpc(gateway, "mesh.stage_kit.assign", bad)["error"]["code"] == -32002


def test_stdio_defaults_are_scoped_and_non_privileged(monkeypatch, tmp_path):
    from agent_mesh.router_bus_mcp_bridge import RouterBusMcpStdioBridge
    from agent_mesh.runtime_config import RuntimeConfig

    (tmp_path / "repo").mkdir()
    (tmp_path / "state").mkdir()
    bridge = RouterBusMcpStdioBridge(runtime_config=RuntimeConfig(
        workspace=tmp_path / "repo", state_dir=tmp_path / "state", role="worker", leaf=True,
    ))
    monkeypatch.setenv("MESH_STAGE_TASK_ID", "stage-a")
    monkeypatch.setenv("MESH_STAGE_SESSION_ID", "session-a")
    frame = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    assert bridge._inject_session_context(frame)["params"]["_meta"] == {
        "stage_task_id": "stage-a", "session_id": "session-a",
    }
    assert "params" not in frame
    frame.update(method="tools/call", params={"_meta": {"board_task_id": "stage-b", "session_id": "other"}})
    meta = bridge._inject_session_context(frame)["params"]["_meta"]
    assert meta["board_task_id"] == "stage-b" and meta["session_id"] == "other"
    assert not {"stage_task_id", "scopes", "role", "owner_id", "agent_id"} & meta.keys()
