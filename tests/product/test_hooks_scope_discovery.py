"""Unit tests for extracted contract_scope and contract_discovery modules (PR B1)."""

from __future__ import annotations

import ast
import inspect
import os
from pathlib import Path
import subprocess
import sys

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent_mesh.authority_bridge import MeshV7AuthorityBridge  # noqa: E402
from agent_mesh.contracts.capability_catalog import (  # noqa: E402
    BackendKind,
    BackendSpec,
    CapabilityCatalog,
    CapabilityExposure,
    CapabilityModule,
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
from agent_mesh.contracts.catalog_loader import compute_catalog_digest  # noqa: E402
from agent_mesh.contracts.execution_contracts import AuthorityMode  # noqa: E402
from agent_mesh.gateway_contract_hook import GatewayContractHook  # noqa: E402
from agent_mesh.hooks.contract_discovery import (  # noqa: E402
    capability_schema,
    catalog_index,
    dispatch_capability_handler,
    get_exposed_tools_for_context,
    validate_modular_arguments,
)
from agent_mesh.hooks.contract_models import (  # noqa: E402
    BREAK_GLASS_CANCEL_REASON,
    ContractDispatchContext,
    ContractHookRejection,
    _PolicyRuntimeSnapshot,
)
from agent_mesh.hooks.contract_scope import (  # noqa: E402
    can_access_operator_tool,
    effective_scopes,
    enforce_exposure_and_modules,
)
from agent_mesh.storage.ledger_init import ExecutionLedgerStore  # noqa: E402


def _make_record(
    canonical_id: str,
    *,
    module: CapabilityModule = "code_read",
    exposure: CapabilityExposure = "eager",
    effect: EffectClass = EffectClass.READ_ONLY,
    allowed_roles: tuple[str, ...] = ("operator", "worker"),
    required_scopes: tuple[str, ...] = (),
    leaf_allowed: bool = True,
    description: str = "Deterministic test capability record.",
) -> CapabilityRecord:
    return CapabilityRecord(
        name_mapping=NameMapping(
            canonical_id=canonical_id,
            v6_mcp_name=canonical_id.replace(".", "_"),
            v7_capability_name=canonical_id,
        ),
        schema_version="1.0.0",
        capability_owner="test_suite",
        description=description,
        module=module,
        exposure=exposure,
        backend=BackendSpec(
            kind=(
                BackendKind.DISABLED_STUB
                if effect == EffectClass.DISABLED
                else BackendKind.HTTP_MCP_STATELESS
            ),
            endpoint_ref=f"http://127.0.0.1:4940/a2a/v1#{canonical_id}",
            plane="test_plane",
            stateless=True,
        ),
        principal_scope=PrincipalScopeSpec(
            allowed_roles=allowed_roles,
            required_scopes=required_scopes,
            leaf_allowed=leaf_allowed,
            requires_permit=False,
            two_step_required=False,
            workspace_scoped=True,
        ),
        effect=effect,
        resource_class=ResourceClass.CPU_LIGHT,
        session_modes=SessionModeSpec(
            supported=(SessionMode.STATELESS_RPC,),
            default=SessionMode.STATELESS_RPC,
        ),
        limits=LimitSpec(
            default_timeout_s=5.0,
            max_timeout_s=15.0,
            max_payload_bytes=4096,
            max_concurrency=2,
        ),
        fallback=FallbackSpec(policy=FallbackPolicy.NONE_FAIL_CLOSED),
        evidence_profile=EvidenceProfile(
            profile_id="ev_test_v1",
            require_cleanup_proof=False,
        ),
        parity_v6_v7=ParitySpec(mode=ParityMode.NATIVE_PARITY),
        input_schema={
            "type": "object",
            "additionalProperties": False,
            "required": ["path"],
            "properties": {
                "path": {"type": "string", "minLength": 1},
            },
        },
        output_schema={
            "type": "object",
            "additionalProperties": False,
            "properties": {"ok": {"type": "boolean"}},
        },
    )


def _make_catalog() -> CapabilityCatalog:
    return CapabilityCatalog(
        catalog_version="1.0.0",
        records=(
            _make_record(
                "code.read.alpha",
                module="code_read",
                exposure="eager",
                effect=EffectClass.READ_ONLY,
                allowed_roles=("operator", "worker"),
                required_scopes=("repo:read",),
                leaf_allowed=True,
                description="Search repository code alpha entries.",
            ),
            _make_record(
                "code.verify.beta",
                module="code_verify",
                exposure="on_demand",
                effect=EffectClass.STAGED_PREVIEW,
                allowed_roles=("operator", "worker"),
                required_scopes=(),
                leaf_allowed=False,
                description="Verify project beta invariants.",
            ),
            _make_record(
                "ops.desktop.gamma",
                module="ops_desktop",
                exposure="operator_only",
                effect=EffectClass.READ_ONLY,
                allowed_roles=("operator", "orchestrator"),
                required_scopes=(),
                leaf_allowed=False,
                description="Inspect desktop gamma state.",
            ),
            _make_record(
                "ops.internal.delta",
                module="ops_desktop",
                exposure="pipeline_only",
                effect=EffectClass.READ_ONLY,
                allowed_roles=("operator",),
                required_scopes=(),
                leaf_allowed=False,
                description="Internal pipeline delta runner.",
            ),
        ),
    )


def test_pure_scope_and_exposure_enforcement() -> None:
    defaults = {"operator": ("repo:read", "ops:admin"), "worker": ("repo:read",)}
    assert effective_scopes("operator", ["custom:one"], role_default_scopes=defaults, hop_depth=0) == (
        "custom:one",
        "ops:admin",
        "repo:read",
    )
    assert effective_scopes("operator", ["custom:one"], role_default_scopes=defaults, hop_depth=1) == (
        "custom:one",
    )

    op_cap = _make_record(
        "ops.desktop.control",
        module="ops_desktop",
        exposure="operator_only",
        allowed_roles=("operator", "orchestrator"),
        leaf_allowed=False,
    )
    assert can_access_operator_tool(op_cap, "operator", 0, modular_adapters_enabled=False) is True
    assert can_access_operator_tool(op_cap, "operator", 1, modular_adapters_enabled=True) is False
    assert can_access_operator_tool(op_cap, "orchestrator", 0, modular_adapters_enabled=False) is False
    assert can_access_operator_tool(op_cap, "orchestrator", 0, modular_adapters_enabled=True) is True
    assert can_access_operator_tool(op_cap, "worker", 0, modular_adapters_enabled=True) is False

    with pytest.raises(ContractHookRejection) as exc_op:
        enforce_exposure_and_modules(
            op_cap,
            principal_role="worker",
            hop_depth=0,
            allowed_modules=("ops_desktop",),
            modular_adapters_enabled=True,
        )
    assert exc_op.value.rpc_code == -32002
    assert exc_op.value.code == "EXPOSURE_OPERATOR_ONLY"

    pipe_cap = _make_record("ops.internal.step", module="ops_desktop", exposure="pipeline_only")
    with pytest.raises(ContractHookRejection) as exc_pipe:
        enforce_exposure_and_modules(
            pipe_cap,
            principal_role="worker",
            hop_depth=0,
            allowed_modules=("ops_desktop",),
            modular_adapters_enabled=False,
        )
    assert exc_pipe.value.code == "EXPOSURE_PIPELINE_ONLY"

    with pytest.raises(ContractHookRejection) as exc_mod:
        enforce_exposure_and_modules(
            _make_record("code.read.sample", module="code_read", exposure="eager"),
            principal_role="operator",
            hop_depth=0,
            allowed_modules=("code_verify",),
            modular_adapters_enabled=False,
        )
    assert exc_mod.value.code == "MODULE_FORBIDDEN"


def test_dispatch_capability_signature_invariant_and_delegation(tmp_path: Path) -> None:
    sig = inspect.signature(GatewayContractHook.dispatch_capability)
    assert "_snapshot" in sig.parameters
    snap_param = sig.parameters["_snapshot"]
    assert snap_param.kind is inspect.Parameter.KEYWORD_ONLY
    assert snap_param.default is None

    catalog = _make_catalog()
    rec = catalog.resolve("code.read.alpha")
    ctx = ContractDispatchContext(
        gateway_task_id="gw_1",
        ledger_task_id="tsk_1",
        attempt_id="att_1",
        attempt_seq=1,
        workspace_id="ws_1",
        idempotency_key="idem_1",
        correlation_id="corr_1",
        requested_name="code.read.alpha",
        canonical_id="code.read.alpha",
        schema_digest=rec.schema_digest or "",
        input_digest="a" * 64,
        catalog_matched=True,
        capability=rec,
        authority_decision=None,
        authority_epoch=1,
        authority_mode=AuthorityMode.SHADOW,
        replayed_task=False,
    )

    direct = dispatch_capability_handler(
        {"code.read.alpha": lambda payload, _ctx: {"echo": payload["path"]}},
        ctx,
        {"path": "README.md"},
    )
    assert direct["echo"] == "README.md"
    assert direct["exitCode"] == 0
    assert direct["execution"]["cleanup_state"] == "not_applicable"

    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    ledger = ExecutionLedgerStore(state_dir=tmp_path / "state", repo_root=repo_root, auto_init=True)
    bridge = MeshV7AuthorityBridge(mode=AuthorityMode.SHADOW)
    hook = GatewayContractHook(
        catalog=catalog,
        authority_bridge=bridge,
        ledger=ledger,
        reconcile_on_startup=False,
        capability_handlers={"code.read.alpha": lambda payload, _ctx: {"source": "live", "p": payload["path"]}},
    )
    assert hook.dispatch_capability(ctx, {"path": "a.py"})["source"] == "live"

    custom_snap = _PolicyRuntimeSnapshot(
        catalog=catalog,
        catalog_digest=compute_catalog_digest(catalog),
        mode=AuthorityMode.SHADOW,
        enforce_capabilities=None,
        v7_client=None,
        handlers={"code.read.alpha": lambda payload, _ctx: {"source": "snap", "p": payload["path"]}},
    )
    assert hook.dispatch_capability(ctx, {"path": "b.py"}, _snapshot=custom_snap)["source"] == "snap"


def test_break_glass_audit_delegation(tmp_path: Path) -> None:
    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    ledger = ExecutionLedgerStore(state_dir=tmp_path / "state", repo_root=repo_root, auto_init=True)
    bridge = MeshV7AuthorityBridge(mode=AuthorityMode.SHADOW)
    hook = GatewayContractHook(
        catalog=_make_catalog(),
        authority_bridge=bridge,
        ledger=ledger,
        reconcile_on_startup=False,
        allow_break_glass_cancel=True,
    )

    assert hook.health_snapshot()["break_glass_cancels_total"] == 0
    hook._record_break_glass_audit(
        task_id="tsk_bg_01",
        from_state="IN_PROGRESS",
        to_state="CANCELED",
        actor="break_glass:operator:alice",
        authority_epoch=3,
        correlation_id="corr_bg_01",
    )
    assert hook._break_glass_cancels_total == 1
    assert hook.health_snapshot()["break_glass_cancels_total"] == 1

    with ledger._read_conn() as conn:
        rows = conn.execute(
            """
            SELECT entity_type, entity_id, from_state, to_state,
                   reason_code, actor, authority_epoch, correlation_id
            FROM state_transitions
            WHERE entity_id = ?
            """,
            ("tsk_bg_01",),
        ).fetchall()

    assert len(rows) == 1
    row = dict(rows[0])
    assert row == {
        "entity_type": "task",
        "entity_id": "tsk_bg_01",
        "from_state": "IN_PROGRESS",
        "to_state": "CANCELED",
        "reason_code": BREAK_GLASS_CANCEL_REASON,
        "actor": "break_glass:operator:alice",
        "authority_epoch": 3,
        "correlation_id": "corr_bg_01",
    }


def test_discovery_filtering_by_module_query_effect_and_hop_depth() -> None:
    catalog = _make_catalog()

    exposed_worker_no_scope = get_exposed_tools_for_context(
        catalog=catalog,
        allowed_modules=None,
        principal_role="worker",
        principal_scopes=(),
        hop_depth=1,
        include_meta_tools=False,
    )
    assert exposed_worker_no_scope == []

    exposed_orch_mod = get_exposed_tools_for_context(
        catalog=catalog,
        allowed_modules=None,
        principal_role="orchestrator",
        principal_scopes=(),
        hop_depth=0,
        include_meta_tools=True,
        modular_adapters_enabled=True,
    )
    assert [t["canonical_id"] for t in exposed_orch_mod] == [
        "ops.desktop.gamma",
        "mesh.catalog_index",
        "mesh.capability_schema",
        "mesh.invoke",
    ]

    idx_verify = catalog_index(
        catalog=catalog,
        principal_role="operator",
        principal_scopes=("repo:read",),
        hop_depth=0,
        module="code_verify",
        query="beta",
        effect="staged_preview",
    )
    assert idx_verify["count"] == 1
    assert [item["canonical_id"] for item in idx_verify["items"]] == ["code.verify.beta"]

    idx_leaf = catalog_index(
        catalog=catalog,
        principal_role="worker",
        principal_scopes=("repo:read",),
        hop_depth=1,
    )
    assert [item["canonical_id"] for item in idx_leaf["items"]] == ["code.read.alpha"]

    schema = capability_schema(
        "code.verify.beta",
        catalog=catalog,
        principal_role="operator",
        hop_depth=0,
    )
    assert schema["canonical_id"] == "code.verify.beta"
    assert schema["module"] == "code_verify"

    with pytest.raises(ContractHookRejection) as exc_leaf:
        capability_schema(
            "code.verify.beta",
            catalog=catalog,
            principal_role="worker",
            hop_depth=1,
        )
    assert exc_leaf.value.code == "MK4_LEAF_FORBIDDEN"


def test_leaf_isolation_and_validate_modular_arguments_parity(tmp_path: Path) -> None:
    cap = _make_record("code.read.validate")

    validate_modular_arguments(cap, {"path": "agent_mesh/hooks/contract_scope.py"})
    GatewayContractHook.validate_modular_arguments(
        cap, {"path": "agent_mesh/hooks/contract_scope.py"}
    )

    for invalid in ({"unexpected": "x"}, {"path": "ok", "_approval": True}):
        with pytest.raises(ContractHookRejection) as exc_leaf:
            validate_modular_arguments(cap, invalid)
        with pytest.raises(ContractHookRejection) as exc_hook:
            GatewayContractHook.validate_modular_arguments(cap, invalid)
        assert exc_leaf.value.rpc_code == exc_hook.value.rpc_code == -32602
        assert exc_leaf.value.code == exc_hook.value.code == "INPUT_SCHEMA_INVALID"
        assert exc_leaf.value.message == exc_hook.value.message

    for rel in ("agent_mesh/hooks/contract_scope.py", "agent_mesh/hooks/contract_discovery.py"):
        tree = ast.parse((PROJECT_ROOT / rel).read_text(encoding="utf-8"), filename=rel)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert "gateway_contract_hook" not in alias.name
                    assert alias.name != "agent_mesh.hooks"
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                assert "gateway_contract_hook" not in mod
                assert not (node.level == 0 and mod == "agent_mesh.hooks")
                assert not (node.level == 1 and mod == "")

    env = dict(os.environ, PYTHONPATH=str(PROJECT_ROOT))
    script = (
        "import sys; "
        "import agent_mesh.hooks.contract_scope; "
        "import agent_mesh.hooks.contract_discovery; "
        "assert 'agent_mesh.gateway_contract_hook' not in sys.modules"
    )
    subprocess.run(
        [sys.executable, "-B", "-c", script],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
