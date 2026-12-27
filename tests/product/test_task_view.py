import json

import pytest

from agent_mesh.contracts.capability_catalog import CapabilityCatalog, CatalogConflictError
from agent_mesh.hooks.contract_discovery import catalog_index
from agent_mesh.hooks.contract_models import ContractHookRejection
from agent_mesh.mcp_view import bridge_response, selected_tools
from test_stage2_discovery_and_eager import _sample_catalog, _make_hook
from test_wave1_orchestrator_ergonomics import _operator_bus, MK4A2AGateway, ScopedTokenRegistry


def test_task_filters():
    kwargs = dict(catalog=_sample_catalog(), principal_role="operator")
    result = catalog_index(**kwargs, task_kind="search", include_schemas=True)
    assert [r["canonical_id"] for r in result["items"]] == ["code.ast.search"]
    assert "input_schema" in result["items"][0]
    assert catalog_index(**kwargs, task_kind="search", allowed_modules=["code_verify"])["count"] == 0
    assert catalog_index(**kwargs, task_kind="search", query="absent")["count"] == 0
    for kind in ("typo", [], ""):
        with pytest.raises(ContractHookRejection):
            catalog_index(**kwargs, task_kind=kind)


def test_wrong_alias():
    obj = _sample_catalog().model_dump(mode="json")
    mapping = obj["records"][0]["name_mapping"]
    obj["records"][0].pop("schema_digest")
    mapping.update(canonical_id="workspace.fact.probe", aliases=["probe_fact"])
    with pytest.raises(CatalogConflictError):
        CapabilityCatalog.model_validate(obj)


def test_task_gateway(tmp_path):
    gw = MK4A2AGateway(None, repo_root=tmp_path, state_dir=tmp_path / "state",
                       token_registry=ScopedTokenRegistry({"operator": "op"}))
    gw.contract_hook = _make_hook(tmp_path, _sample_catalog())
    bus = _operator_bus(tmp_path, gw, view="task")

    def rpc(method, **params):
        return bus.handle_rpc(dict(jsonrpc="2.0", id=11, method=method, params=params),
                              authorization="Bearer op")

    listing = rpc("tools/list")
    names = {t["name"] for t in listing["result"]["tools"]}
    assert {"inbox_send", "board_summary", "tasks_wait_any", "mesh_invoke"} <= names
    assert not names.intersection({"router_ast_search", "code_test_runner"})
    assert bridge_response("tools/list", listing, "task", set()) == listing
    result = rpc("tools/call", name="mesh_catalog_index", arguments={"task_kind": "test"})
    assert [r["canonical_id"] for r in json.loads(result["result"]["content"][0]["text"])["items"]] == [
        "code.tests.run"
    ]
    assert selected_tools({"a": {"name": "a"}}, set(), view="task") == []  # Explicit profiles also constrain legacy listings.
