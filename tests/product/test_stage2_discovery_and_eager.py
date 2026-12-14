"""Stage 2 (Measure 3) tests: mesh_catalog_index(include_schemas=True) and direct eager dispatch."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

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
from agent_mesh.authority_bridge import InMemoryV7AuthorityStore, MeshV7AuthorityBridge
from agent_mesh.gateway_contract_hook import ContractHookRejection, GatewayContractHook
from agent_mesh.hooks.contract_builders import MAX_INLINE_SCHEMA_ITEMS, _build_meta_tools
from agent_mesh.hooks.contract_discovery import catalog_index
from agent_mesh.storage.ledger_init import ExecutionLedgerStore


def _make_record(
    canonical_id: str,
    mcp_name: str,
    *,
    module: str = "code_read",
    exposure: str = "on_demand",
    leaf_allowed: bool = True,
    input_schema: dict[str, Any] | None = None,
) -> CapabilityRecord:
    return CapabilityRecord(
        name_mapping=NameMapping(
            canonical_id=canonical_id,
            v6_mcp_name=mcp_name,
            v7_capability_name=mcp_name,
        ),
        schema_version="1.0.0",
        capability_owner="router_v6_tool_broker",
        description=f"Test capability {canonical_id}",
        module=module,  # type: ignore[arg-type]
        exposure=exposure,  # type: ignore[arg-type]
        backend=BackendSpec(
            kind=BackendKind.HTTP_MCP_STATELESS,
            endpoint_ref=f"http://127.0.0.1:8766/mcp#{mcp_name}",
            stateless=True,
        ),
        principal_scope=PrincipalScopeSpec(
            allowed_roles=("operator", "orchestrator", "worker", "observer"),
            required_scopes=(),
            leaf_allowed=leaf_allowed,
        ),
        effect=EffectClass.READ_ONLY,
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
        input_schema=input_schema
        or {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "additionalProperties": False,
            "required": ["query"],
            "properties": {"query": {"type": "string"}},
        },
        output_schema={
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
        },
    )


def _sample_catalog() -> CapabilityCatalog:
    return CapabilityCatalog(
        catalog_version="3.0.0",
        records=(
            _make_record("code.ast.search", "router_ast_search", module="code_read", exposure="eager"),
            _make_record(
                "code.tests.run",
                "code_test_runner",
                module="code_verify",
                exposure="eager",
                input_schema={
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["path"],
                    "properties": {
                        "path": {"type": "string"},
                        "workspace": {"type": "string"},
                    },
                },
            ),
            _make_record(
                "code.anomaly.check",
                "code_anomaly_check",
                module="code_verify",
                exposure="on_demand",
            ),
            _make_record(
                "code.sandbox.exec",
                "code_sandbox_exec",
                module="data_sql_web",
                exposure="on_demand",
            ),
            _make_record(
                "data.sql.query",
                "sql_query",
                module="data_sql_web",
                exposure="on_demand",
            ),
            _make_record(
                "data.web.fetch",
                "web_fetch",
                module="data_sql_web",
                exposure="on_demand",
                leaf_allowed=False,
            ),
        ),
    )


def _make_hook(tmp_path: Path, catalog: CapabilityCatalog) -> GatewayContractHook:
    repo = tmp_path / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    state = tmp_path / "state"
    state.mkdir(parents=True, exist_ok=True)
    ledger = ExecutionLedgerStore(state_dir=state, repo_root=repo, auto_init=True)
    bridge = MeshV7AuthorityBridge(mode=AuthorityMode.SHADOW, v7_client=InMemoryV7AuthorityStore())
    hook = GatewayContractHook(
        catalog=catalog,
        authority_bridge=bridge,
        ledger=ledger,
        reconcile_on_startup=False,
    )
    hook.modular_adapters_enabled = True
    return hook


def test_meta_tool_schema_declares_include_schemas() -> None:
    meta = {t["name"]: t for t in _build_meta_tools(include_invoke=True)}
    props = meta["mesh_catalog_index"]["inputSchema"]["properties"]
    assert "include_schemas" in props
    assert props["include_schemas"]["type"] == "boolean"
    assert props["include_schemas"]["default"] is False


def test_catalog_index_include_schemas_inline_when_at_most_3() -> None:
    cat = _sample_catalog()
    res = catalog_index(
        catalog=cat,
        principal_role="worker",
        module="code_verify",
        include_schemas=True,
    )
    assert res["count"] == 2
    assert res["schemas_included"] is True
    for item in res["items"]:
        assert "input_schema" in item
        assert "schema_digest" in item
        assert "limits" in item


def test_catalog_index_include_schemas_omitted_when_over_limit() -> None:
    cat = _sample_catalog()
    res = catalog_index(
        catalog=cat,
        principal_role="worker",
        include_schemas=True,
    )
    assert res["count"] > MAX_INLINE_SCHEMA_ITEMS
    assert res["schemas_included"] is False
    assert "schemas_omitted_reason" in res
    assert all("input_schema" not in item for item in res["items"])


def test_catalog_index_default_omits_schemas_backward_compat() -> None:
    cat = _sample_catalog()
    res = catalog_index(
        catalog=cat,
        principal_role="worker",
        module="code_verify",
    )
    assert "schemas_included" not in res
    assert all("input_schema" not in item for item in res["items"])


def test_catalog_index_rejects_non_bool_include_schemas() -> None:
    cat = _sample_catalog()
    with pytest.raises(ContractHookRejection) as exc_info:
        catalog_index(
            catalog=cat,
            principal_role="worker",
            include_schemas="true",  # type: ignore[arg-type]
        )
    assert exc_info.value.rpc_code == -32602
    assert exc_info.value.code == "INVALID_INCLUDE_SCHEMAS"


def test_direct_eager_call_bypasses_use_mesh_invoke_and_validates_schema(tmp_path: Path) -> None:
    hook = _make_hook(tmp_path, _sample_catalog())
    ctx = hook.before_dispatch(
        task_id="task-eager-ok-01",
        payload={"capability": "code.ast.search", "arguments": {"query": "overview"}},
        metadata={},
        request_sha256="a" * 64,
        canonical_payload_bytes=64,
        role="worker",
        scopes=(),
        caller="worker-1",
        hop_depth=0,
        modular_call=False,
    )
    assert ctx.canonical_id == "code.ast.search"

    # Invalid arguments still fail closed with INPUT_SCHEMA_INVALID
    with pytest.raises(ContractHookRejection) as exc_info:
        hook.before_dispatch(
            task_id="task-eager-bad-02",
            payload={"capability": "code.ast.search", "arguments": {"unknown_key": 1}},
            metadata={},
            request_sha256="b" * 64,
            canonical_payload_bytes=64,
            role="worker",
            scopes=(),
            caller="worker-1",
            hop_depth=0,
            modular_call=False,
        )
    assert exc_info.value.code == "INPUT_SCHEMA_INVALID"


def test_direct_eager_test_runner_still_enforces_worktree_required(tmp_path: Path) -> None:
    hook = _make_hook(tmp_path, _sample_catalog())
    with pytest.raises(ContractHookRejection) as exc_info:
        hook.before_dispatch(
            task_id="task-eager-wt-03",
            payload={"capability": "code.tests.run", "arguments": {"path": "tests/test_a.py"}},
            metadata={},
            request_sha256="c" * 64,
            canonical_payload_bytes=64,
            role="worker",
            scopes=(),
            caller="worker-1",
            hop_depth=0,
            modular_call=False,
        )
    assert exc_info.value.code == "WORKTREE_REQUIRED"


def test_direct_on_demand_call_still_requires_mesh_invoke(tmp_path: Path) -> None:
    hook = _make_hook(tmp_path, _sample_catalog())
    with pytest.raises(ContractHookRejection) as exc_info:
        hook.before_dispatch(
            task_id="task-ondemand-04",
            payload={"capability": "code.sandbox.exec", "arguments": {"query": "x"}},
            metadata={},
            request_sha256="d" * 64,
            canonical_payload_bytes=64,
            role="worker",
            scopes=(),
            caller="worker-1",
            hop_depth=0,
            modular_call=False,
        )
    assert exc_info.value.rpc_code == -32602
    assert exc_info.value.code == "USE_MESH_INVOKE"
