"""Public runtime boundaries for stage policies."""

from pathlib import Path
from types import SimpleNamespace
from zipfile import ZipFile

import pytest
from test_stage2_discovery_and_eager import _sample_catalog

from agent_mesh.a2a_mk4_gateway import MK4A2AGateway, owner_key_for_token
from agent_mesh.adapters.stateless_adapter import dispatch_metadata
from agent_mesh.bus_config import ScopedTokenRegistry
from agent_mesh.gateway_contract_hook import ContractHookRejection, GatewayContractHook
from agent_mesh.stage_kit_board import StageKitBoard, StageKitPolicy, load_stage_kit_policy_from_env
from scripts.build_mesh_release import FORBIDDEN_WHEEL_SUBSTRINGS, build_wheel_and_sdist


TARGET = "code.ast.search"


@pytest.fixture
def gateway(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    policy = StageKitPolicy(StageKitBoard(tmp_path / "board.db"), {"read": [TARGET]},
                            governed_prefixes=["code."])
    monkeypatch.setattr("agent_mesh.gateway_contract_hook.load_capability_catalog",
                        lambda *args, **kwargs: _sample_catalog())
    hook = GatewayContractHook.from_runtime(
        repo_root=repo, state_dir=tmp_path / "state", stage_kit_policy=policy,
        reconcile_on_startup=False,
    )
    assert hook.stage_kit_policy is policy
    hook.modular_adapters_enabled = True
    return MK4A2AGateway(
        None, repo_root=repo, state_dir=tmp_path / "state", contract_hook=hook,
        token_registry=ScopedTokenRegistry({"operator": "operator", "worker": "worker"}),
    )


def test_dispatch_metadata():
    plan = SimpleNamespace(caller=" worker ", root_conversation_id="root", correlation_id="corr",
                           attempt_id="attempt", gateway_task_id="task", canonical_id=TARGET)
    assert dispatch_metadata(plan, {"agent_id": "fake", "owner_id": "spoof", "caller": "spoof", "extra": 1}) == {
        "agent_id": "worker", "extra": 1, "antigravity.google/root_conversation_id": "root",
        "correlation_id": "corr", "attempt_id": "attempt", "task_id": "task", "canonical_id": TARGET,
    }


def rpc(gateway, method, params, role="operator", **kwargs):
    return gateway.handle_jsonrpc(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
        authorization="Bearer " + role, **kwargs,
    )


def assignment():
    return dict(agent_id=owner_key_for_token("worker"), task_id="job", session_id="root", kit="read")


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
    policy = object()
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
    with pytest.raises(ClientsCreated):
        create_a2a_http_server(None, repo_root=repo, state_dir=tmp_path / "state", contract_hook=hook)
    assert hook.stage_kit_policy is policy
    assert paths == [tmp_path / "unused"]
    assert clients == [resolver, resolver]
