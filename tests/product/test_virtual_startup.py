"""Integration with a local WP3 checkout, without a manually bound registry."""

import json
import os
import threading
from http.client import HTTPConnection
from pathlib import Path

import pytest

from agent_mesh.a2a_mk4_gateway import create_a2a_http_server
from agent_mesh.bus_config import ScopedTokenRegistry
from agent_mesh.gateway_contract_hook import GatewayContractHook


@pytest.mark.parametrize("version", ["3.0.0", "3.0.1"])
def test_virtual_startup(tmp_path, monkeypatch, version):
    source = os.environ.get("TEST_WP3_CATALOG")
    if not source:
        pytest.skip("Set TEST_WP3_CATALOG to the updated WP3 catalog")
    data = json.loads(Path(source).read_text(encoding="utf-8"))
    assert data["catalog_version"] == "3.0.1"
    data["catalog_version"] = version
    (tmp_path / "work").mkdir()
    path = tmp_path / "work" / "catalog.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    repo = tmp_path / "work"
    from agent_mesh.contracts.catalog_loader import BUNDLED_SCHEMA_PATH

    state = tmp_path / "state"
    monkeypatch.setenv("MESH_MCP_VIEW", "virtual")
    for key in ["MESH_MCP_PIN", "ROUTER_SHARED_MCP_TOKEN_FILE", "ROUTER_BUS_HOP"]:
        monkeypatch.delenv(key, raising=False)
    hook = GatewayContractHook.from_runtime(
        repo_root=repo, state_dir=state, catalog_path=path, schema_path=BUNDLED_SCHEMA_PATH
    )
    assert not hook.modular_adapters_enabled
    server = create_a2a_http_server(
        object(),
        port=0,
        repo_root=repo,
        state_dir=state,
        token_registry=ScopedTokenRegistry({"operator": "test-op"}),
        contract_hook=hook,
        modular_mcp_tools=True,
        shared_mcp_health_probe=lambda: {"state": "READY"},
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        assert hook.modular_adapters_enabled
        con = HTTPConnection("127.0.0.1", server.server_port, timeout=5)
        try:
            con.request(
                "POST",
                "/mcp",
                json.dumps(dict(jsonrpc="2.0", id=1, method="tools/list", params={})),
                {"Content-Type": "application/json", "Authorization": "Bearer test-op"},
            )
            result = json.loads(con.getresponse().read())
            names = [t["name"] for t in result["result"]["tools"]]
            assert sorted(names) == ["mesh_capability_schema", "mesh_catalog_index", "mesh_invoke"]
            monkeypatch.setattr("agent_mesh.gateway.capability_health._read",
                                lambda: {"code.ai_sdk.search": "INDEX_CHECK_REQUIRED"})
            con.request(
                "POST", "/mcp",
                json.dumps(dict(jsonrpc="2.0", id=2, method="tools/call",
                                params={"name": "mesh_catalog_index", "arguments": {
                                    "query": "code.ai_sdk.search", "include_health": True}})),
                {"Content-Type": "application/json", "Authorization": "Bearer test-op"},
            )
            metadata = json.loads(con.getresponse().read())
            assert "INDEX_CHECK_REQUIRED" in json.dumps(metadata), metadata
        finally:
            con.close()
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()
