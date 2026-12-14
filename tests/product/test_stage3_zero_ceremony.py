"""Stage 3 (Measure 4) tests: validator cache, 1-line Example + typo hints, session context injection."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from agent_mesh.authority_bridge import InMemoryV7AuthorityStore, MeshV7AuthorityBridge
from agent_mesh.contracts.capability_catalog import (
    BackendKind,
    BackendSpec,
    CapabilityCatalog,
    CapabilityRecord,
    EffectClass,
    EvidenceProfile,
    FallbackPolicy,
    FallbackSpec,
    LimitSpec,
    NameMapping,
    ParityMode,
    ParitySpec,
    PrincipalScopeSpec,
    ResourceClass,
    SessionMode,
    SessionModeSpec,
)
from agent_mesh.contracts.execution_contracts import AuthorityMode
from agent_mesh.gateway_contract_hook import ContractHookRejection, GatewayContractHook
from agent_mesh.hooks.contract_discovery import (
    build_compact_example,
    clear_validator_cache,
    inject_workspace_argument,
    validate_modular_arguments,
)
from agent_mesh.router_bus_mcp_bridge import RouterBusMcpStdioBridge
from agent_mesh.runtime_config import RuntimeConfig
from agent_mesh.storage.ledger_init import ExecutionLedgerStore


def _make_record(
    canonical_id: str,
    mcp_name: str,
    *,
    input_schema: dict[str, Any],
    effect: EffectClass = EffectClass.READ_ONLY,
) -> CapabilityRecord:
    return CapabilityRecord(
        name_mapping=NameMapping(
            canonical_id=canonical_id,
            v6_mcp_name=mcp_name,
            v7_capability_name=mcp_name,
        ),
        schema_version="1.0.0",
        capability_owner="router_v6_tool_broker",
        description=f"Capability {canonical_id}",
        module="code_verify",
        exposure="eager",
        backend=BackendSpec(
            kind=BackendKind.HTTP_MCP_STATELESS,
            endpoint_ref=f"http://127.0.0.1:8766/mcp#{mcp_name}",
            stateless=True,
        ),
        principal_scope=PrincipalScopeSpec(
            allowed_roles=("operator", "orchestrator", "worker", "observer"),
            required_scopes=(),
            leaf_allowed=True,
        ),
        effect=effect,
        resource_class=ResourceClass.CPU_LIGHT,
        session_modes=SessionModeSpec(
            supported=(SessionMode.STATELESS_RPC,),
            default=SessionMode.STATELESS_RPC,
        ),
        limits=LimitSpec(
            default_timeout_s=30.0,
            max_timeout_s=60.0,
            max_payload_bytes=1048576,
            max_concurrency=4,
        ),
        fallback=FallbackSpec(policy=FallbackPolicy.NONE_FAIL_CLOSED),
        evidence_profile=EvidenceProfile(profile_id="ev_stateless_read_v1"),
        parity_v6_v7=ParitySpec(mode=ParityMode.PROXY_PASSTHROUGH, v7_route=f"v7://{mcp_name}"),
        input_schema=input_schema,
        output_schema={
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
        },
    )


def test_build_compact_example_is_single_line_valid_json() -> None:
    schema = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": False,
        "required": ["path", "action", "line"],
        "properties": {
            "path": {"type": "string"},
            "action": {"type": "string", "enum": ["definition", "references", "hover"]},
            "line": {"type": "integer", "minimum": 1},
        },
    }
    ex = build_compact_example(schema)
    assert "\n" not in ex
    assert '"path":"path/to/file.py"' in ex
    assert '"action":"definition"' in ex
    assert '"line":1' in ex


def test_validate_modular_arguments_emits_example_and_typo_hint() -> None:
    clear_validator_cache()
    cap = _make_record(
        "code.tests.run",
        "code_test_runner",
        input_schema={
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "additionalProperties": False,
            "required": ["path"],
            "properties": {
                "path": {"type": "string"},
                "filter": {"type": "string"},
                "workspace": {"type": "string"},
            },
        },
    )
    with pytest.raises(ContractHookRejection) as exc_info:
        validate_modular_arguments(cap, {"paths": "tests/test_x.py"})
    msg = exc_info.value.message
    assert exc_info.value.code == "INPUT_SCHEMA_INVALID"
    assert "Did you mean: 'paths'->'path'?" in msg
    assert 'Example: {"path":"path/to/file.py"}' in msg


def test_validator_cache_reuses_draft202012_instance() -> None:
    clear_validator_cache()
    cap = _make_record(
        "code.ast.search",
        "router_ast_search",
        input_schema={
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "additionalProperties": False,
            "required": ["query"],
            "properties": {"query": {"type": "string"}},
        },
    )
    import jsonschema

    with patch.object(
        jsonschema, "Draft202012Validator", wraps=jsonschema.Draft202012Validator
    ) as spy:
        validate_modular_arguments(cap, {"query": "a"})
        validate_modular_arguments(cap, {"query": "b"})
        validate_modular_arguments(cap, {"query": "c"})
        assert spy.call_count == 1


def test_inject_workspace_argument_respects_explicit_and_schema() -> None:
    cap_with_ws = _make_record(
        "code.tests.run",
        "code_test_runner",
        input_schema={
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "additionalProperties": False,
            "required": ["path"],
            "properties": {"path": {"type": "string"}, "workspace": {"type": "string"}},
        },
    )
    cap_no_ws = _make_record(
        "code.ast.search",
        "router_ast_search",
        input_schema={
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "additionalProperties": False,
            "required": ["query"],
            "properties": {"query": {"type": "string"}},
        },
    )
    injected = inject_workspace_argument(cap_with_ws, {"path": "tests/a.py"}, worktree_path="C:/repo/.worktrees/T1")
    assert injected["workspace"] == "C:/repo/.worktrees/T1"

    preserved = inject_workspace_argument(
        cap_with_ws,
        {"path": "tests/a.py", "workspace": "C:/custom"},
        worktree_path="C:/repo/.worktrees/T1",
    )
    assert preserved["workspace"] == "C:/custom"

    unchanged = inject_workspace_argument(cap_no_ws, {"query": "x"}, worktree_path="C:/repo/.worktrees/T1")
    assert "workspace" not in unchanged


def test_bridge_context_injection_no_privilege_escalation_for_worker(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    wt = repo / ".worktrees" / "T_123"
    wt.mkdir(parents=True)
    state = tmp_path / "state"
    state.mkdir()

    # Worker on repo root must NOT get root worktree_path injected
    worker_root_cfg = RuntimeConfig(workspace=repo, state_dir=state, role="worker", leaf=True)
    bridge_root = RouterBusMcpStdioBridge(runtime_config=worker_root_cfg)
    frame = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "code_test_runner", "arguments": {"path": "tests/a.py"}},
    }
    enriched_root = bridge_root._inject_session_context(frame)
    meta_root = enriched_root["params"]["_meta"]
    assert "worktree_path" not in meta_root
    assert "role" not in meta_root
    assert "scopes" not in meta_root
    assert "permit_id" not in meta_root
    assert "authority_epoch" not in meta_root
    assert meta_root["correlation_id"].startswith("bridge-")

    # Worker inside isolated .worktrees/T_123 DOES get worktree_path injected
    worker_wt_cfg = RuntimeConfig(workspace=wt, state_dir=state, role="worker", leaf=True)
    bridge_wt = RouterBusMcpStdioBridge(runtime_config=worker_wt_cfg)
    enriched_wt = bridge_wt._inject_session_context(frame)
    assert enriched_wt["params"]["_meta"]["worktree_path"] == str(wt.resolve())


def test_gateway_hook_auto_resolves_epoch_for_readonly_only(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    state = tmp_path / "state"
    state.mkdir()
    store = InMemoryV7AuthorityStore()
    store.bump_epoch("default")  # epoch -> 2
    cat = CapabilityCatalog(
        catalog_version="3.0.0",
        records=(
            _make_record(
                "code.tests.run",
                "code_test_runner",
                input_schema={
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["path"],
                    "properties": {"path": {"type": "string"}, "workspace": {"type": "string"}},
                },
            ),
        ),
    )
    ledger = ExecutionLedgerStore(state_dir=state, repo_root=repo, auto_init=True)
    bridge = MeshV7AuthorityBridge(mode=AuthorityMode.ENFORCE, v7_client=store)
    hook = GatewayContractHook(
        catalog=cat,
        authority_bridge=bridge,
        ledger=ledger,
        reconcile_on_startup=False,
    )
    hook.modular_adapters_enabled = True
    payload: dict[str, Any] = {"capability": "code.tests.run", "arguments": {"path": "tests/a.py"}}
    ctx = hook.before_dispatch(
        task_id="task-ro-epoch-01",
        payload=payload,
        metadata={"worktree_path": str(repo)},
        request_sha256="e" * 64,
        canonical_payload_bytes=64,
        role="operator",
        scopes=(),
        caller="op-1",
        hop_depth=0,
        modular_call=True,
    )
    assert ctx.authority_epoch == 2
    assert payload["arguments"]["workspace"] == str(repo.resolve())
