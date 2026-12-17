"""Stage assignment, discovery and reservation lifecycle checks."""

import sqlite3
from pathlib import Path

import pytest
from test_stage2_discovery_and_eager import _sample_catalog

from agent_mesh import stage_kit_board
from agent_mesh.authority_bridge import InMemoryV7AuthorityStore, MeshV7AuthorityBridge
from agent_mesh.contracts.execution_contracts import AuthorityMode
from agent_mesh.gateway_contract_hook import ContractHookRejection, GatewayContractHook
from agent_mesh.stage_kit_board import (
    StageBudgetAdvisor, StageKitBoard, StageKitPolicy, StageKitTransitionError,
)
from agent_mesh.storage.ledger_init import ExecutionLedgerStore
from scripts.build_mesh_release import FORBIDDEN_WHEEL_SUBSTRINGS


@pytest.fixture
def policy(tmp_path):
    return StageKitPolicy(
        StageKitBoard(tmp_path / "board.db", default_ttl_s=10),
        {"verify": ["code.tests.run"], "read": ["code.ast.search"], "off": ["code.ast.search"]},
        governed_modules=["code_read"], governed_prefixes=["code."], exempt_agents=["admin"],
    )


def test_transitions(policy):
    board = policy.board
    first = policy.assign("a", "t", "read", now=10, expected_rev=0, session_id="s")
    assert first["tools_list_refresh_required"] is True
    assert first["assignment"]["rev"] == first["event_id"] == 1
    assert board.current("a", now=11, task_id="other") is None
    assert board.current("a", now=11, session_id="other") is None
    assert not policy.is_allowed("a", "alias", canonical_id="code.ast.search", task_id="t", now=11)
    assert not policy.is_allowed("a", "alias", canonical_id="code.ast.search", session_id="s", now=11)
    assert policy.is_allowed("a", "alias", canonical_id="code.ast.search", task_id="t", session_id="s", now=11)
    assert not policy.is_allowed("a", "code.other", task_id="t", session_id="s", now=11)
    for rev, code in [(0, "REVISION_CONFLICT"), (1, "TASK_SWITCH_REQUIRES_OFF")]:
        with pytest.raises(StageKitTransitionError) as err:
            policy.assign("a", "next", "read", now=12, expected_rev=rev)
        assert err.value.code == code
    policy.assign("a", "", "off", session_id="s", expected_rev=1, now=13, previous_result="done")
    current = board.current("a", now=14)
    assert (current.task_id, current.kit, current.rev) == ("t", "off", 2)
    assert not policy.is_allowed("a", "code.ast.search", task_id="t", now=14)
    policy.assign("a", "next", "read", now=15)
    assert StageKitBoard(board.db_path).current("a", now=16).created_at == 10
    assert board.current("a", now=25) is None
    assert not policy.is_allowed("a", "code.ast.search", task_id="next", now=25)
    policy.assign("a", "new", "read", expected_rev=3, now=25)
    page = board.history(agent_id="a", limit=0)
    assert page["next_cursor"] == 1
    page = board.history(task_id="t", since_event_id=page["next_cursor"])
    assert [e["previous_result"] for e in page["events"]] == ["done"]
    assert board.history(since_event_id=2, task_id="t") == {"events": [], "next_cursor": 2}
    assert [e["rev"] for e in board.history()["events"]] == [1, 2, 3, 4]


def test_policy_scope(policy):
    for aid in [None, "", "unknown"]:
        assert not policy.is_allowed(aid, "alias", module="code_read")
        assert policy.is_allowed(aid, "public")
    assert policy.is_allowed(" admin ", "code.other")


@pytest.mark.parametrize("changes", [
    {"ttl_s": 0}, {"ttl_s": float("inf")}, {"ttl_s": float("nan")},
    {"agent_id": " "}, {"agent_id": "a\0"}, {"agent_id": "a"*257},
    {"task_id": ""}, {"kit": "unknown"}, {"authority_epoch": True},
    {"authority_epoch": 0}, {"previous_result": 1}, {"previous_result": "x"*4097},
    {"artifact_ref": "../file"}, {"artifact_ref": ""}, {"artifact_ref": "x\0"},
])
def test_invalid(policy, changes):
    with pytest.raises(StageKitTransitionError) as err:
        policy.assign(**dict(agent_id="a", task_id="t", kit="read") | changes)
    assert err.value.code == "INVALID_ASSIGNMENT"
    assert not policy.board.history()["events"]


def test_artifact(policy, tmp_path):
    file = tmp_path / "artifacts" / "result.txt"
    file.parent.mkdir()
    args = dict(artifact_ref=str(file), verify_artifact_exists=True)
    with pytest.raises(StageKitTransitionError) as err:
        policy.assign("a", "t", "read", **args)
    assert err.value.code == "ARTIFACT_NOT_FOUND"
    file.write_text("result", encoding="utf-8")
    policy.assign("a", "t", "read", **args)
    assert policy.board.history()["events"][0]["artifact_ref"] == str(file)


def test_atomic_rollback(policy):
    with sqlite3.connect(policy.board.db_path) as db:
        db.execute("""CREATE TRIGGER reject_event BEFORE INSERT ON stage_events
                      BEGIN SELECT RAISE(ABORT, 'event failed'); END""")
    db.close()
    with pytest.raises(sqlite3.IntegrityError):
        policy.assign("a", "t", "read")
    assert policy.board.current("a") is None


def test_budget():
    for used, action in [(64, "continue"), (65, "compact"), (85, "subagent")]:
        assert StageBudgetAdvisor.advise(used_tokens=used, budget_tokens=100)["action"] == action
    result = GatewayContractHook.advise_stage_budget(
        used_tokens=1, budget_tokens=3, turns=9, max_turns=10,
    )
    assert result["action"] == "subagent"
    assert (result["utilization"], result["token_utilization"]) == (0.9, 0.3333)
    assert result["handoff_fields"] == ["previous_result", "artifact_ref"]
    for used, budget, ratio in [(-1, 1, .6), (0, 0, .6), (0, 1, .85), (0, 1, 0)]:
        with pytest.raises(ValueError):
            StageBudgetAdvisor.advise(used_tokens=used, budget_tokens=budget, compact_ratio=ratio)


@pytest.fixture
def hook(policy, tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    from agent_mesh.contracts.capability_catalog import EffectClass
    catalog = _sample_catalog()
    catalog = catalog.model_copy(update={"records": tuple(
        rec.model_copy(update={"effect": EffectClass.EXECUTE})
        if rec.name_mapping.canonical_id == "code.tests.run" else rec for rec in catalog.records
    )})
    hook = GatewayContractHook(
        catalog=catalog, stage_kit_policy=policy,
        authority_bridge=MeshV7AuthorityBridge(
            mode=AuthorityMode.SHADOW, v7_client=InMemoryV7AuthorityStore(),
        ),
        ledger=ExecutionLedgerStore(state_dir=tmp_path / "state", repo_root=repo, auto_init=True),
        reconcile_on_startup=False,
    )
    hook.modular_adapters_enabled = True
    return hook


def dispatch(hook, task="call-1", *, caller="a", metadata=None):
    return hook.before_dispatch(
        task_id=task, payload={"capability": "code.ast.search", "arguments": {"query": "overview"}},
        metadata=metadata if metadata is not None else {"stage_task_id": "t"},
        root_conversation_id="s",
        role="worker", caller=caller, hop_depth=0, scopes=(),
        request_sha256="a"*64, canonical_payload_bytes=64,
    )


def test_access(hook):
    target = "code.ast.search"
    args = dict(agent_id="a", task_id="t", kit="read", session_id="s")
    for role, depth in [("worker", 0), ("operator", 1)]:
        with pytest.raises(ContractHookRejection) as err:
            hook.assign_stage_kit(principal_role=role, hop_depth=depth, **args)
        assert err.value.code == "STAGE_KIT_OPERATOR_ONLY"
    for call in [lambda: hook.capability_schema(target, principal_role="worker", agent_id="a"),
                 lambda: dispatch(hook)]:
        with pytest.raises(ContractHookRejection) as err:
            call()
        assert err.value.code == "STAGE_KIT_DENIED"

    def check(agent, session, expected):
        context = dict(agent_id=agent, principal_role="worker", task_id="t", session_id=session)
        tools = hook.get_exposed_tools_for_context(None, include_meta_tools=False, **context)
        index = hook.catalog_index(include_schemas=True, **context)
        for items in (tools, index["items"]):
            assert (target in {item["canonical_id"] for item in items}) == expected
        if expected:
            assert hook.capability_schema(target, **context)["canonical_id"] == target

    check(None, "s", True)
    check("a", "s", False)
    hook.assign_stage_kit(principal_role="orchestrator", **args)
    check("a", "s", True)
    check("a", "wrong", False)
    assert hook.get_stage_kit(agent_id="a", principal_role="operator")["kit"] == "read"
    assert hook.stage_kit_history(agent_id="a", principal_role="operator")["next_cursor"] == 1
    with pytest.raises(ContractHookRejection) as err:
        dispatch(
            hook,
            "call-spoof",
            caller="b",
            metadata={"agent_id": "admin", "owner_id": "admin", "stage_task_id": "t"},
        )
    assert err.value.code == "STAGE_KIT_DENIED"
    for role, depth in [(None, 0), ("worker", 0), ("operator", 1)]:
        kw = {} if role is None else {"principal_role": role}
        for getter in (hook.get_stage_kit, hook.stage_kit_history):
            with pytest.raises(ContractHookRejection) as err:
                getter(agent_id="a", hop_depth=depth, **kw)
            assert err.value.code == "STAGE_KIT_OPERATOR_ONLY"


@pytest.mark.parametrize("fail", [False, True])
def test_reservations(hook, fail, monkeypatch):
    args = dict(principal_role="operator", agent_id="a", task_id="t", session_id="s")
    hook.assign_stage_kit(kit="read", **args)
    ctx = dispatch(hook)
    other = dispatch(hook, "call-2")
    hook.abort_pre_dispatch(other)
    assert hook.has_active_calls("a") and hook.has_active_calls("a", "s")
    assert not hook.has_active_calls("a", "other")
    with pytest.raises(ContractHookRejection) as err:
        hook.assign_stage_kit(kit="off", **args)
    assert err.value.code == "ACTIVE_CALLS_IN_FLIGHT"
    with pytest.raises(ContractHookRejection) as err:
        hook.assign_stage_kit(
            principal_role="operator", agent_id="a", task_id="t", kit="off", session_id="other",
        )
    assert err.value.code == "ACTIVE_CALLS_IN_FLIGHT"
    if fail:
        def broken(*args, **kwargs):
            raise RuntimeError("ledger failure")

        monkeypatch.setattr(hook.ledger, "get_attempt", broken)
        with pytest.raises(RuntimeError, match="ledger failure"):
            hook.after_dispatch(ctx, gateway_record={}, result_data={})
    else:
        hook.after_dispatch(ctx, gateway_record={}, result_data={})
    assert not hook.has_active_calls("a")
    hook.assign_stage_kit(kit="off", **args)


def test_pkg02_module_path():
    path = Path(stage_kit_board.__file__).relative_to(Path(__file__).resolve().parents[2])
    assert not any(word in path.as_posix().lower() for word in FORBIDDEN_WHEEL_SUBSTRINGS)


def test_trusted_epoch_revokes_access(hook):
    args = dict(principal_role="operator", agent_id="a", task_id="t", session_id="s", kit="read")
    hook.assign_stage_kit(**args)
    ctx = dispatch(hook)
    hook.abort_pre_dispatch(ctx)
    source = hook.policy_snapshot().v7_client
    source.bump_epoch(hook.default_workspace_id)
    with pytest.raises(ContractHookRejection) as err:
        dispatch(hook, "call-revoked", metadata={"stage_task_id": "t", "authority_epoch": 1})
    assert err.value.code == "STAGE_KIT_DENIED"
    with pytest.raises(ContractHookRejection) as err:
        hook.assign_stage_kit(**args)
    assert err.value.code == "STAGE_EPOCH_MISMATCH"
    hook.assign_stage_kit(**args, authority_epoch=2)
    hook.abort_pre_dispatch(dispatch(hook, "call-new-epoch"))


def test_execute_follows_fresh_assignment(hook):
    snap = hook.policy_snapshot()
    assert snap.catalog.resolve("code.tests.run").effect.value == "execute"
    snap.v7_client.bump_epoch(hook.default_workspace_id)
    hook.assign_stage_kit(principal_role="operator", agent_id="a", task_id="t", session_id="s",
                          kit="verify", authority_epoch=2)
    meta = {"stage_task_id": "t", "worktree_path": str(hook.ledger.repo_root)}
    args = dict(payload={"capability": "code.tests.run", "arguments": {"path": "tests/a.py"}},
                root_conversation_id="s", role="operator", caller="a", hop_depth=0, scopes=(),
                request_sha256="a"*64, canonical_payload_bytes=64, modular_call=True)
    with pytest.raises(ContractHookRejection) as err:
        hook.before_dispatch(**args, task_id="stale-call", metadata={**meta, "authority_epoch": 1})
    assert err.value.code == "STAGE_EPOCH_MISMATCH"
    ctx = hook.before_dispatch(**args, task_id="fresh-call", metadata=meta)
    assert ctx.authority_epoch == 2
    hook.abort_pre_dispatch(ctx)
