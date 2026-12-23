import pytest

from agent_mesh.gateway import capability_health as health
from agent_mesh.gateway.jsonrpc_router import JsonRpcRouterMixin


class Hook:
    def catalog_index(self, **kw):
        return {"items": [{"canonical_id": "code.anomaly.gpu_check"}, {"canonical_id": "other"}]}


def call(**params):
    obj = type("Mock", (), {"contract_hook": Hook(), "_stage_discovery_context": lambda *a: {}})()
    return JsonRpcRouterMixin._rpc_catalog_index(
        obj, req_id=1, params=params, role="worker", scopes=(), caller="app", hop_depth=0
    )


def test_hints_are_optional_filtered_and_bounded(monkeypatch):
    def read():
        return {"code.anomaly.gpu_check": "CUDA_UNVERIFIED", "secret": "JEDI_MISSING", "other": "secret"}

    monkeypatch.setattr(health, "_read", read)
    assert call()["result"] == Hook().catalog_index()
    result = call(include_health=True)["result"]
    assert result["items"][0]["hint"] == "CUDA_UNVERIFIED"
    assert "secret" not in repr(result)
    assert call(include_health="yes")["error"]["code"] == -32602


@pytest.mark.parametrize("port", ["0", "bogus", "65536"])
def test_probe_failure_changes_no_authority(monkeypatch, port):
    monkeypatch.setenv("ROUTER_SHARED_MCP_PORT", port)
    result = call(include_health=True)["result"]
    assert result["health_source"] == "unknown"
    assert result["items"] == Hook().catalog_index()["items"]
