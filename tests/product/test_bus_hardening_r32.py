"""Tests for Bus Hardening R3.2 (loopback proxy bypass, widened catalog search, version bump)."""

from __future__ import annotations

import argparse
import json
import threading
import tomllib
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest

import agent_mesh
from agent_mesh import cli, virtual_tools
from agent_mesh.acp_a2a_bridge import AcpToA2ABridge
from agent_mesh.codex_message_board_mcp import CodexMessageBoard
from agent_mesh.contracts.capability_catalog import (
    BackendKind,
    BackendSpec,
    CapabilityCatalog,
    CapabilityRecord,
    EffectClass,
    EvidenceProfile,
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
from agent_mesh.hooks.contract_builders import _build_meta_tools
from agent_mesh.hooks.contract_discovery import catalog_index
from agent_mesh.http_loopback import is_loopback_url, open_loopback_safe
from agent_mesh.mcp_stdio_base import KeepAliveHttpPoster
from agent_mesh.qwen_shell_transport import _EphemeralTransport
from agent_mesh.router_bus_mcp import RouterBusMcpServer

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _start_recording_server(
    response_body: dict[str, Any],
) -> tuple[HTTPServer, threading.Thread, list[dict[str, Any]]]:
    recorded: list[dict[str, Any]] = []

    class _Handler(BaseHTTPRequestHandler):
        def _handle(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            recorded.append(
                {
                    "method": self.command,
                    "path": self.path,
                    "authorization": self.headers.get("Authorization"),
                    "body": raw,
                }
            )
            payload = json.dumps(response_body).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_GET(self) -> None:
            self._handle()

        def do_POST(self) -> None:
            self._handle()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, recorded


def _stop_server(server: HTTPServer, thread: threading.Thread) -> None:
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)


def _cap_record(
    canonical_id: str,
    *,
    module: str = "cad_kompas",
    description: str,
    allowed_roles: tuple[str, ...] = ("operator",),
    required_scopes: tuple[str, ...] = ("cad:read",),
    leaf_allowed: bool = True,
    exposure: str = "eager",
) -> CapabilityRecord:
    return CapabilityRecord(
        name_mapping=NameMapping(
            canonical_id=canonical_id,
            v6_mcp_name=canonical_id.replace(".", "_"),
        ),
        schema_version="1.0.0",
        capability_owner="test_owner",
        description=description,
        module=module,  # type: ignore[arg-type]
        exposure=exposure,  # type: ignore[arg-type]
        backend=BackendSpec(kind=BackendKind.HTTP_MCP_STATELESS, endpoint_ref="local://test"),
        principal_scope=PrincipalScopeSpec(
            allowed_roles=allowed_roles,
            required_scopes=required_scopes,
            leaf_allowed=leaf_allowed,
        ),
        effect=EffectClass.READ_ONLY,
        resource_class=ResourceClass.CPU_LIGHT,
        session_modes=SessionModeSpec(
            supported=(SessionMode.STATELESS_RPC,),
            default=SessionMode.STATELESS_RPC,
        ),
        limits=LimitSpec(
            default_timeout_s=5.0,
            max_timeout_s=10.0,
            max_payload_bytes=4096,
            max_concurrency=1,
        ),
        fallback=FallbackSpec(),
        evidence_profile=EvidenceProfile(profile_id="ev_r32_test"),
        parity_v6_v7=ParitySpec(mode=ParityMode.NATIVE_PARITY),
        input_schema={"type": "object", "properties": {}},
        output_schema={"type": "object", "properties": {}},
    )


def _build_cad_catalog() -> CapabilityCatalog:
    return CapabilityCatalog(
        catalog_version="1.0.0",
        records=(
            _cap_record("cad.kompas.search", description="Search Kompas CAD files"),
            _cap_record("cad.kompas.snapshot", description="Capture Kompas CAD snapshot"),
            _cap_record("cad.kompas.assembly_tree", description="Read Kompas assembly tree"),
            _cap_record(
                "cad.kompas.script_architect_scaffold",
                description="Generate script_architect scaffold plan",
                required_scopes=("cad:read",),
                leaf_allowed=True,
            ),
            _cap_record(
                "cad.kompas.script_architect_live",
                description="Execute script_architect live build",
                required_scopes=("cad:write",),
                leaf_allowed=False,
            ),
            _cap_record(
                "code.universal.search",
                module="code_read",
                description="Search repository source code",
                required_scopes=("code:read",),
                leaf_allowed=True,
            ),
        ),
    )


# ---------------------------------------------------------------------------
# R3.2-M2: Loopback proxy bypass (Bearer-token leak prevention)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("http://localhost:4940/", True),
        ("http://localhost.:4940/", True),
        ("http://LOCALHOST.:4940/a2a/v1", True),
        ("http://LOCALHOST:4940/a2a/v1", True),
        ("http://127.0.0.1:4940/", True),
        ("http://127.0.0.2:8080/health", True),
        ("http://[::1]:4940/", True),
        ("http://[::ffff:127.0.0.1]:4940/", True),
        ("https://[::1]/mcp", True),
        ("http://[::ffff:10.0.0.1]:4940/", False),
        ("http://example.com:4940/", False),
        ("https://10.0.0.5:4940/", False),
        ("http://192.168.1.10:4940/", False),
        ("http://0.0.0.0:4940/", False),
        ("http://127.0.0.1.evil.test:4940/", False),
        ("http://[not-an-ip]:4940/", False),
        ("http://[::1", False),
        ("", False),
    ],
)
def test_is_loopback_url(url: str, expected: bool):
    assert is_loopback_url(url) is expected


def test_loopback_clients_bypass_ambient_proxy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    proxy_srv, proxy_thr, proxy_hits = _start_recording_server({"error": "proxy_should_not_be_hit"})
    gw_srv, gw_thr, gw_hits = _start_recording_server({"jsonrpc": "2.0", "id": "1", "result": {"ok": True}})
    try:
        proxy_url = f"http://127.0.0.1:{proxy_srv.server_port}"
        gw_url = f"http://127.0.0.1:{gw_srv.server_port}"
        monkeypatch.setenv("HTTP_PROXY", proxy_url)
        monkeypatch.setenv("http_proxy", proxy_url)
        monkeypatch.delenv("NO_PROXY", raising=False)
        monkeypatch.delenv("no_proxy", raising=False)
        monkeypatch.delenv("ROUTER_BUS_HOP", raising=False)

        # 1. router_bus_mcp.RouterBusMcpServer._post_gateway
        board = CodexMessageBoard(storage_path=tmp_path / "board.sqlite3")
        mcp_srv = RouterBusMcpServer(gateway_url=gw_url, bearer_token="tok-mcp-loopback", board=board)
        resp_mcp = mcp_srv._post_gateway({"jsonrpc": "2.0", "id": "1", "method": "ping"})
        assert resp_mcp["result"]["ok"] is True

        # 2. acp_a2a_bridge.AcpToA2ABridge._forward_to_a2a
        bridge = AcpToA2ABridge(a2a_url=gw_url, authorization="Bearer tok-acp-loopback")
        resp_acp = bridge._forward_to_a2a({"prompt": "hi", "deadline_s": 5}, "acp-1")
        assert resp_acp["result"]["ok"] is True

        # 3. qwen_shell_transport._EphemeralTransport._http_json
        transport = _EphemeralTransport(tmp_path, port=gw_srv.server_port)
        status, resp_qwen = transport._http_json("POST", "/session", {"cwd": str(tmp_path)})
        assert status == 200
        assert resp_qwen["result"]["ok"] is True

        # 4. cli._chatgpt_http_call
        ws = tmp_path / "ws"
        ws.mkdir()
        state_dir = tmp_path / "state"
        cred_dir = state_dir / "credentials"
        cred_dir.mkdir(parents=True)
        (cred_dir / "operator.token").write_text("tok-cli-loopback", encoding="utf-8")
        args = argparse.Namespace(workspace=str(ws), state_dir=str(state_dir), gateway_url=gw_url)
        cli_status, resp_cli = cli._chatgpt_http_call(args, "POST", "/chatgpt/test", {"ping": True})
        assert cli_status == 200
        assert resp_cli["result"]["ok"] is True

        assert proxy_hits == [], f"Ambient proxy leaked loopback requests: {proxy_hits}"
        auth_headers = [hit["authorization"] for hit in gw_hits]
        assert auth_headers == [
            "Bearer tok-mcp-loopback",
            "Bearer tok-acp-loopback",
            f"Bearer {transport._token}",
            "Bearer tok-cli-loopback",
        ]
    finally:
        _stop_server(proxy_srv, proxy_thr)
        _stop_server(gw_srv, gw_thr)


def test_open_loopback_safe_and_mcp_stdio_fallback_routing(monkeypatch: pytest.MonkeyPatch):
    captured: list[tuple[str, str]] = []

    class _FakeResp:
        status = 200

        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *exc: Any) -> bool:
            return False

        def read(self) -> bytes:
            return b'{"ok":true}'

    class _FakeOpener:
        def open(self, req: Any, timeout: float | None = None) -> _FakeResp:
            url = req.full_url if hasattr(req, "full_url") else str(req)
            captured.append(("no_proxy_opener", url))
            return _FakeResp()

    def _fake_proxy_handler(proxies: dict[str, str]) -> dict[str, str]:
        assert proxies == {}
        return proxies

    def _fake_build_opener(*handlers: Any) -> _FakeOpener:
        assert handlers and handlers[0] == {}
        has_no_redirect = any(isinstance(h, urllib.request.HTTPRedirectHandler) for h in handlers[1:])
        captured.append(("opener_no_redirect" if has_no_redirect else "opener_default", ""))
        return _FakeOpener()

    def _fake_urlopen(req: Any, timeout: float | None = None) -> _FakeResp:
        url = req.full_url if hasattr(req, "full_url") else str(req)
        captured.append(("urlopen", url))
        return _FakeResp()

    monkeypatch.setattr("urllib.request.ProxyHandler", _fake_proxy_handler)
    monkeypatch.setattr("urllib.request.build_opener", _fake_build_opener)
    monkeypatch.setattr("urllib.request.urlopen", _fake_urlopen)

    poster = KeepAliveHttpPoster()
    status, raw = poster("https://127.0.0.1:4940/mcp", {"Authorization": "Bearer secret"}, b"{}", 5.0)
    assert status == 200
    assert raw == b'{"ok":true}'

    status2, _ = poster("https://example.com/mcp", {}, b"{}", 5.0)
    assert status2 == 200

    with open_loopback_safe("https://[::1]:4940/mcp", timeout=5.0):
        pass

    assert captured == [
        ("opener_no_redirect", ""),
        ("no_proxy_opener", "https://127.0.0.1:4940/mcp"),
        ("urlopen", "https://example.com/mcp"),
        ("opener_default", ""),
        ("no_proxy_opener", "https://[::1]:4940/mcp"),
    ]


def test_open_loopback_safe_refuses_redirect_with_authorization():
    target_srv, target_thr, target_hits = _start_recording_server({"leaked": True})
    target_url = f"http://127.0.0.1:{target_srv.server_port}/stolen"

    class _RedirectHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(302)
            self.send_header("Location", target_url)
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    redir_srv = HTTPServer(("127.0.0.1", 0), _RedirectHandler)
    redir_thr = threading.Thread(target=redir_srv.serve_forever, daemon=True)
    redir_thr.start()
    try:
        req = urllib.request.Request(
            f"http://127.0.0.1:{redir_srv.server_port}/start",
            headers={"Authorization": "Bearer do-not-leak"},
            method="GET",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            open_loopback_safe(req, timeout=5.0)
        assert exc_info.value.code == 302
        assert target_hits == []
    finally:
        _stop_server(redir_srv, redir_thr)
        _stop_server(target_srv, target_thr)


# ---------------------------------------------------------------------------
# R3.2-M3: mesh_catalog_index widened search fallback
# ---------------------------------------------------------------------------


def test_catalog_index_widens_on_task_kind_plus_query_miss():
    cat = _build_cad_catalog()
    res = catalog_index(
        catalog=cat,
        task_kind="cad",
        query="script_architect",
        principal_role="operator",
        principal_scopes=("cad:read", "cad:write"),
    )
    ids = [item["canonical_id"] for item in res["items"]]
    assert ids == [
        "cad.kompas.script_architect_scaffold",
        "cad.kompas.script_architect_live",
    ]
    assert res["widened_search"] is True
    assert res["widened_from_task_kind"] == "cad"


def test_catalog_index_widened_search_still_enforces_filters():
    cat = _build_cad_catalog()

    # Restricted allowed_modules
    res_mod = catalog_index(
        catalog=cat,
        task_kind="cad",
        query="script_architect",
        allowed_modules=("code_read",),
        principal_role="operator",
        principal_scopes=("cad:read", "cad:write"),
    )
    assert res_mod["count"] == 0
    assert res_mod["items"] == []
    assert "widened_search" not in res_mod

    # Restricted principal_scopes
    res_scope = catalog_index(
        catalog=cat,
        task_kind="cad",
        query="script_architect",
        principal_role="operator",
        principal_scopes=("code:read",),
    )
    assert res_scope["count"] == 0
    assert res_scope["items"] == []
    assert "widened_search" not in res_scope

    # Leaf hop_depth > 0 blocks leaf_allowed=False capability
    res_leaf = catalog_index(
        catalog=cat,
        task_kind="cad",
        query="script_architect_live",
        principal_role="operator",
        principal_scopes=("cad:read", "cad:write"),
        hop_depth=1,
    )
    assert res_leaf["count"] == 0
    assert res_leaf["items"] == []
    assert "widened_search" not in res_leaf


def test_catalog_index_task_kind_without_query_does_not_widen():
    cat = _build_cad_catalog()
    for q in (None, "   "):
        res = catalog_index(
            catalog=cat,
            task_kind="cad",
            query=q,
            principal_role="operator",
            principal_scopes=("cad:read", "cad:write"),
        )
        assert [item["canonical_id"] for item in res["items"]] == [
            "cad.kompas.search",
            "cad.kompas.snapshot",
            "cad.kompas.assembly_tree",
        ]
        assert "widened_search" not in res
        assert "widened_from_task_kind" not in res


def test_catalog_index_tool_descriptions_document_widened_search():
    meta_tools = _build_meta_tools(include_invoke=True)
    idx_tool = next(t for t in meta_tools if t["name"] == "mesh_catalog_index")
    assert "widened_search=true" in idx_tool["description"]

    projected = virtual_tools.project(
        {"jsonrpc": "2.0", "id": 1, "result": {"tools": meta_tools}},
        pins=set(),
    )
    proj_idx = next(t for t in projected["result"]["tools"] if t["name"] == "mesh_catalog_index")
    assert "widened_search=true" in proj_idx["description"]


# ---------------------------------------------------------------------------
# R3.2-M4: Version bump parity (0.4.12)
# ---------------------------------------------------------------------------


def test_version_bump_0_4_12():
    assert agent_mesh.__version__ == "0.4.12"
    pyproject = tomllib.loads((PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] == agent_mesh.__version__
