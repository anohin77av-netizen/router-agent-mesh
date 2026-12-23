"""Model a registry replacement offline. No live credentials are accessed."""
import json

from agent_mesh.bus_config import ScopedTokenRegistry, _token_owner_key
from agent_mesh.codex_message_board_mcp import CodexMessageBoard
from agent_mesh.router_bus_mcp import RouterBusMcpServer


def test_reload_preserves_permissions(tmp_path, monkeypatch):
    for key in ("MESH_ROLE", "MESH_LEAF", "ROUTER_BUS_HOP", "ROUTER_V6_DELEGATION_DEPTH"):
        monkeypatch.delenv(key, raising=False)
    roles = ("operator", "worker", "reviewer", "observer")
    scopes = {r: sorted(ScopedTokenRegistry.DEFAULT_SCOPES[r]) for r in roles}
    scopes["worker"] = ["board:read"]
    path = tmp_path / "registry.json"

    def load(version):
        keys = {r: f"fixture-{version}-{r}" for r in roles}
        payload = dict(tokens=keys, scopes=scopes, owners={_token_owner_key(k): r for r, k in keys.items()},
                       extra_tokens=[dict(token="fixture-extra", role="worker", owner_id="extra")])
        path.write_text(json.dumps(payload))
        reg = ScopedTokenRegistry.load_from_disk(path)
        bus = RouterBusMcpServer(board=CodexMessageBoard(tmp_path / "board.sqlite3"), token_registry=reg,
                                 require_auth=True, bearer_token="", modular_mcp_tools=False)
        return bus, keys

    def listing(bus, key):
        return bus.handle_rpc(dict(id=1, method="tools/list", params={}), authorization="Bearer " + key)

    first, old = load(1)
    second, new = load(2)
    for role in roles:
        prior = listing(first, old[role])["result"]["tools"]
        assert prior and listing(second, new[role])["result"]["tools"] == prior
        assert listing(second, old[role])["error"]["code"] == -32001
        principal = second.token_registry.authenticate(new[role])
        assert principal.owner_id == role and principal.scopes == frozenset(scopes[role])
    assert second.token_registry.authenticate("fixture-extra").owner_id == "extra"
