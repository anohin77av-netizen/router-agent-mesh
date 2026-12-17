"""Regression tests for StageKit enforcement gaps."""

import pytest
from test_stage_kit_runtime_wiring import TARGET, assignment, rpc

from agent_mesh.a2a_mk4_gateway import owner_key_for_token
from agent_mesh.router_bus_mcp import RouterBusMcpServer
from agent_mesh.stage_kit_board import StageKitBoard, StageKitPolicy, stage_kits_enabled


def send(gw, part, metadata, role="operator"):
    message = {"role": "user", "parts": [{"kind": "data", "data": part}]}
    return rpc(gw, "message/send", {"id": "m1", "message": message, "metadata": metadata},
               role=role, root_conversation_id="root")


@pytest.mark.parametrize("skill", [
    "delegate_cli_agent", "isolated_worktree_task", "exec_argv", "delegate_acp_session", None,
])
def test_capability_cannot_launder_process_skill(gateway, monkeypatch, skill):
    ran = []
    for name in ("delegate_cli_skill", "isolated_worktree_skill", "execute_argv_skill",
                 "execute_acp_session_skill"):
        monkeypatch.setattr(gateway, name, lambda p: ran.append(p))
    rpc(gateway, "mesh.stage_kit.assign", {**assignment(), "agent_id": owner_key_for_token("operator")})
    part = {"capability": TARGET, "arguments": {"query": "q"}, "argv": ["x"]}
    if skill:
        part["skill"] = skill
    meta = {"stage_task_id": "job", "session_id": "root"}
    if skill == "delegate_acp_session":  # its normalizer rejects extra payload keys
        part = {"skill": skill, "profile_id": "qwen_acp", "prompt": "p"}
        meta["capability"] = TARGET
    reply = send(gateway, part, meta)
    assert reply["error"]["message"] == "CAPABILITY_SKILL_MISMATCH", reply
    assert not ran


def test_uncatalogued_operation_is_denied(gateway, monkeypatch):
    ran = []
    monkeypatch.setattr(gateway, "execute_argv_skill", lambda p: ran.append(p))
    reply = send(gateway, {"skill": "exec_argv", "argv": ["x"]}, {}, role="worker")
    assert reply["error"]["code"] == -32002
    assert not ran


def test_changed_kit_revokes_assignment(tmp_path):
    board = StageKitBoard(tmp_path / "b.db")
    old = StageKitPolicy(board, {"read": ["code.a"]}, governed_prefixes=["code."])
    old.assign("w", "t", "read")
    assert old.is_allowed("w", "code.a", task_id="t")
    new = StageKitPolicy(board, {"read": ["code.a", "code.b"]}, governed_prefixes=["code."])
    assert not new.is_allowed("w", "code.a", task_id="t")
    assert not new.is_allowed("w", "code.b", task_id="t")
    new.assign("w", "t", "read")
    assert new.is_allowed("w", "code.b", task_id="t")


@pytest.mark.parametrize("value", ["on", "trye", "2"])
def test_unknown_enable_value_fails(monkeypatch, value):
    monkeypatch.setenv("MESH_STAGE_KITS_ENABLED", value)
    with pytest.raises(ValueError):
        stage_kits_enabled()


@pytest.mark.parametrize("meta", [
    {"root_conversation_id": "кириллица"}, {"root_conversation_id": 5},
    {"stage_task_id": "a\x00b"}, {"session_id": "x" * 257},
])
def test_tools_list_rejects_bad_context(gateway, meta):
    server = RouterBusMcpServer(token_registry=gateway.token_registry, require_auth=True,
                                modular_mcp_tools=True, board=object(),
                                gateway_dispatch_fn=gateway.handle_jsonrpc)
    reply = server.handle_rpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list",
                               "params": {"_meta": meta}}, authorization="Bearer worker")
    assert reply["error"]["code"] == -32602


@pytest.mark.parametrize("skill", [None, "", "   ", " exec_argv ", 123, [], {}])
def test_bad_process_descriptor(gateway, monkeypatch, skill):
    monkeypatch.setattr(gateway, "execute_argv_skill", lambda p: pytest.fail("unexpected launch"))
    reply = send(gateway, {"skill": skill, "capability": None}, {"capability": TARGET})
    assert reply["error"]["code"] == -32602


@pytest.mark.parametrize("exempt", [None, set(), {"different"}])
def test_uncatalogued_operation_no_exemption(gateway, monkeypatch, exempt):
    gateway.contract_hook.stage_kit_policy.exempt_agents = exempt
    monkeypatch.setattr(gateway, "execute_argv_skill", lambda p: pytest.fail("unexpected launch"))
    assert send(gateway, {"skill": "exec_argv"}, {}, role="worker")["error"]["code"] == -32002


@pytest.mark.parametrize("method", ["tools/list", "tools/call"])
@pytest.mark.parametrize("bad", ["кириллица", 1, [], "abc\x7f", "a\x01", "x"*257])
def test_strict_header_values(gateway, method, bad):
    server = RouterBusMcpServer(token_registry=gateway.token_registry, require_auth=True,
                                modular_mcp_tools=True, board=object(),
                                gateway_dispatch_fn=gateway.handle_jsonrpc)
    reply = server.handle_rpc({"jsonrpc": "2.0", "id": 1, "method": method,
                               "params": {"name": "mesh_catalog_index", "_meta": {"root_conversation_id": bad}}},
                              authorization="Bearer worker")
    assert reply["error"]["code"] == -32602


def test_empty_list_metadata_falls_back(gateway):
    rpc(gateway, "mesh.stage_kit.assign", assignment())["result"]
    server = RouterBusMcpServer(token_registry=gateway.token_registry, require_auth=True,
                                modular_mcp_tools=True, board=object(),
                                gateway_dispatch_fn=gateway.handle_jsonrpc)
    params = {"stage_task_id": "job", "_meta": {"stage_task_id": "   ", "root_conversation_id": "root"}}
    reply = server.handle_rpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": params},
                              authorization="Bearer worker", root_conversation_id=" ")
    assert TARGET in {r.get("canonical_id") for r in reply["result"]["tools"]}


@pytest.mark.parametrize("method", ["tools/list", "tools/call"])
@pytest.mark.parametrize("params", [None, {}, {"_meta": {}}, {"_meta": {"stage_task_id": "  ", "session_id": None}}])
def test_stdio_defaults(tmp_path, monkeypatch, method, params):
    from agent_mesh.router_bus_mcp_bridge import RouterBusMcpStdioBridge
    from types import SimpleNamespace
    monkeypatch.setenv("MESH_STAGE_TASK_ID", "task")
    monkeypatch.setenv("MESH_STAGE_SESSION_ID", "session")
    bridge = RouterBusMcpStdioBridge(runtime_config=SimpleNamespace(gateway_url="http://localhost", workspace=tmp_path))
    result = bridge._inject_session_context({"method": method, "params": params})
    meta = result["params"]["_meta"]
    assert meta["stage_task_id"] == "task" and meta["session_id"] == "session"


@pytest.mark.parametrize("field", ["task_id", "session_id"])
@pytest.mark.parametrize("bad", ["a\0b", "a\x7fb", "a"*257])
def test_assignment_binding_limits(tmp_path, field, bad):
    from agent_mesh.stage_kit_board import StageKitTransitionError
    policy = StageKitPolicy(StageKitBoard(tmp_path/"s.db"), {"read": ["t"]})
    with pytest.raises(StageKitTransitionError, match="Invalid"):
        policy.assign(**{**assignment(), field: bad})


def test_stage_snapshot_and_single_read(gateway, monkeypatch):
    rpc(gateway, "mesh.stage_kit.assign", assignment())["result"]
    board = gateway.contract_hook.stage_kit_policy.board
    original = board._connect
    reads = []

    def counted():
        reads.append(1)
        return original()

    monkeypatch.setattr(board, "_connect", counted)
    query = {"metadata": {"stage_task_id": "job", "session_id": "root"}}
    result = rpc(gateway, "mesh.catalog_index", query, "worker")["result"]
    assert TARGET in {item["canonical_id"] for item in result["items"]}
    assert len(reads) == 1
    with original() as db:
        db.execute("DELETE FROM stage_kit_digests")
    db.close()
    result = rpc(gateway, "mesh.catalog_index", query, "worker")["result"]
    assert TARGET not in {item["canonical_id"] for item in result["items"]}


def test_session_and_rev(gateway):
    bad = assignment()
    bad.pop("expected_rev")
    assert rpc(gateway, "mesh.stage_kit.assign", bad)["error"]["code"] == -32602
    rpc(gateway, "mesh.stage_kit.assign", assignment())["result"]
    for field in ("task_id", "session_id"):
        bad = {**assignment(), "expected_rev": 1, "kit": "off", field: "another"}
        assert "OFF_BINDING_MISMATCH" in str(rpc(gateway, "mesh.stage_kit.assign", bad)["error"])


def test_invalid_mapping_and_artifact(tmp_path):
    from agent_mesh.stage_kit_board import StageKitTransitionError
    board = StageKitBoard(tmp_path/"s.db")
    with pytest.raises(StageKitTransitionError):
        board.assign("a","t","read",valid_kits=["read"])
    outside = tmp_path/"private"
    outside.write_bytes(b"file")
    board.artifact_root.mkdir()
    empty = board.artifact_root/"empty"
    empty.touch()
    for path in (empty, board.artifact_root, outside):
        with pytest.raises(StageKitTransitionError):
            board.assign("a","t","read",valid_kits={"read":["x"]},
                         verify_artifact_exists=True, artifact_ref=str(path))
    assert not board.history()["events"]


def test_exclusive_lease(tmp_path):
    from agent_mesh.stage_kit_board import BoardLease
    path = tmp_path/"sets.db"
    lock = BoardLease(path)
    try:
        with pytest.raises(OSError):
            BoardLease(path)
    finally:
        lock.close()
    BoardLease(path).close()


def test_worker_environment():
    from agent_mesh.guardian import worker_env
    assert worker_env({"Path": "test", "router_v6_shared_mcp_token": "x", "MESH_TOKEN_FILE": "key",
                       "ROUTER_SHARED_MCP_TOKEN_FILE": "file", "ROUTER_SHARED_MCP_STATE_DIR": "dir",
                       "MESH_STAGE_KITS_BOARD": "db"}) == {"Path": "test"}
    keep = {"ROUTER_COMPLIANCE_MODE": "strict", "ROUTER_EXECUTION_CONTRACT": "contract"}
    assert worker_env({**keep, "MESH_STATE_DIR": "state", "SMART_ROUTER_CONTRACT_FILE": "path"}) == keep


@pytest.mark.parametrize("skill", ["exec_argv", "delegate_cli_agent"])
def test_root_legacy(gateway, skill):
    from agent_mesh.gateway_contract_hook import ContractHookRejection
    hook = gateway.contract_hook
    hook.stage_kit_policy.exempt_agents = set()
    args = dict(task_id="legacy-call", payload={"skill": skill}, metadata={}, caller="agent",
                scopes=(), request_sha256="a"*64, canonical_payload_bytes=64)
    for role, depth in [("worker", 0), ("operator", 1)]:
        with pytest.raises(ContractHookRejection) as err:
            hook.before_dispatch(**args, role=role, hop_depth=depth)
        assert err.value.code == "STAGE_KIT_DENIED"
        assert err.value.rpc_code == -32002
    ctx = hook.before_dispatch(**args, role="operator", hop_depth=0)
    hook.abort_pre_dispatch(ctx)


def test_unverified_artifact_boundary(tmp_path):
    from agent_mesh.stage_kit_board import StageKitTransitionError
    board = StageKitBoard(tmp_path/"s.db")
    for ref in (42, "", " ", "\0", "../escape", r"..\escape", r"\\host\share", "//host/share",
                "C:private", r"C:\Windows\System32", str(tmp_path/"private")):
        with pytest.raises(StageKitTransitionError):
            board.assign("a", "t", "read", valid_kits={"read": ["x"]}, artifact_ref=ref)
    board.assign("a", "t", "read", valid_kits={"read": ["x"]}, artifact_ref="pending.txt")


def test_operator_role_exemption_honors_root_hop_only(gateway):
    from agent_mesh.gateway_contract_hook import ContractHookRejection

    hook = gateway.contract_hook
    hook.stage_kit_policy.exempt_agents = frozenset({"operator"})

    # Root operator (unnamed token resolved to owner hash) sees TARGET in discovery & passes dispatch.
    cat_op = rpc(gateway, "mesh.catalog_index", {}, "operator")["result"]
    assert TARGET in {item["canonical_id"] for item in cat_op["items"]}
    exp_op = rpc(gateway, "mesh.exposed_tools", {"include_meta_tools": False}, "operator")["result"]
    assert TARGET in {t["canonical_id"] for t in exp_op["tools"]}
    dispatch_args = dict(
        task_id="op-exempt",
        payload={"capability": TARGET, "arguments": {"query": "q"}},
        metadata={},
        caller=owner_key_for_token("operator"),
        scopes=("code:read",),
        request_sha256="b" * 64,
        canonical_payload_bytes=64,
    )
    ctx = hook.before_dispatch(**dispatch_args, role="operator", hop_depth=0)
    hook.abort_pre_dispatch(ctx)

    # Worker without assignment stays filtered and denied.
    cat_w = rpc(gateway, "mesh.catalog_index", {}, "worker")["result"]
    assert TARGET not in {item["canonical_id"] for item in cat_w["items"]}
    with pytest.raises(ContractHookRejection) as w_err:
        hook.before_dispatch(**dispatch_args, role="worker", hop_depth=0)
    assert w_err.value.code == "STAGE_KIT_DENIED"

    # Leaf hop_depth=1 operator MUST NOT inherit root exemption.
    cat_leaf = rpc(gateway, "mesh.catalog_index", {}, "operator", hop_token=gateway.issue_hop())["result"]
    assert TARGET not in {item["canonical_id"] for item in cat_leaf["items"]}
    with pytest.raises(ContractHookRejection) as leaf_err:
        hook.before_dispatch(**dispatch_args, role="operator", hop_depth=1)
    assert leaf_err.value.code == "STAGE_KIT_DENIED"

    # Empty exempt_agents restores default fail-closed even for root operator.
    hook.stage_kit_policy.exempt_agents = frozenset()
    with pytest.raises(ContractHookRejection) as closed_err:
        hook.before_dispatch(**dispatch_args, role="operator", hop_depth=0)
    assert closed_err.value.code == "STAGE_KIT_DENIED"
