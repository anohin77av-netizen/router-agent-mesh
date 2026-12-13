"""Tests for Track W4: GUI / CLI / Gateway HTTP driver lifecycle integration."""

from __future__ import annotations

from http.client import HTTPConnection
import json
from pathlib import Path
import threading
from typing import Any
import urllib.error
import urllib.request

import pytest

from agent_mesh.a2a_mk4_gateway import MK4A2AGateway, create_a2a_http_server
from agent_mesh.bus_config import ScopedTokenRegistry
from agent_mesh.cli import main as cli_main
from agent_mesh.gui_server import MeshGuiServerHandle
from agent_mesh.runtime_config import RuntimeConfig


def _gui_request(
    handle: MeshGuiServerHandle,
    path: str,
    payload: dict[str, Any] | None = None,
    *,
    method: str | None = None,
    cookie: str = "",
    csrf: str = "",
    origin: bool = True,
) -> tuple[int, dict[str, str], dict[str, Any]]:
    headers = {"Content-Type": "application/json"}
    if cookie:
        headers["Cookie"] = cookie
    if csrf:
        headers["X-Mesh-CSRF"] = csrf
    if origin:
        headers["Origin"] = handle.base_url.rstrip("/")
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        handle.base_url.rstrip("/") + path,
        data=data,
        headers=headers,
        method=method or ("POST" if data is not None else "GET"),
    )
    try:
        res = urllib.request.urlopen(req)
    except urllib.error.HTTPError as exc:
        res = exc
    with res:
        return res.code, dict(res.headers), json.load(res)


def _login(handle: MeshGuiServerHandle, *, role: str, token: str) -> tuple[str, str]:
    path = "/gui/operator/session" if role == "operator" else "/gui/session"
    code, headers, body = _gui_request(handle, path, {"token": token})
    assert code == 200, body
    return headers["Set-Cookie"].split(";", 1)[0], str(body.get("csrf") or "")


def test_gui_api_drivers_auth_and_sanitization(tmp_path: Path) -> None:
    import agent_mesh.drivers  # noqa: F401
    from agent_mesh.drivers.registry import DriverManifestRegistry

    ws = tmp_path / "workspace"
    ws.mkdir()
    st = tmp_path / "state"
    st.mkdir()

    obs_token = "synthetic-observer-drivers-token-123"
    obs_file = tmp_path / "observer.token"
    obs_file.write_text(obs_token, encoding="utf-8")

    registry = DriverManifestRegistry(state_dir=st)
    registry.save_last_scan(
        {
            "classification": "compatible",
            "secret_token": "CANARY_DRIVER_SECRET_999",
            "note": f"Bearer {obs_token}",
            "nested": {"api_key": "synthetic-api-key-123456"},
        }
    )

    handle = MeshGuiServerHandle(workspace=ws, state_dir=st, token_file=obs_file)
    handle.start_in_background()
    try:
        code, _, unauth = _gui_request(handle, "/gui/api/drivers")
        assert code == 401
        assert unauth["error"] == "UNAUTHORIZED"

        obs_cookie, _ = _login(handle, role="observer", token=obs_token)
        code, _, snap = _gui_request(handle, "/gui/api/drivers", cookie=obs_cookie)
        assert code == 200
        assert snap["schema_version"] == 1
        assert snap["cli_count"] >= 1
        assert isinstance(snap["effective_cli_versions"], dict)
        assert snap["last_scan"]["classification"] == "compatible"
        assert snap["last_scan"]["secret_token"] == "<redacted>"
        assert snap["last_scan"]["nested"]["api_key"] == "<redacted>"

        dumped = json.dumps(snap)
        assert obs_token not in dumped
        assert "CANARY_DRIVER_SECRET_999" not in dumped
        assert "synthetic-api-key-123456" not in dumped

        # Read-only invariant: POST to /gui/api/drivers is rejected.
        post_code, _, _ = _gui_request(
            handle, "/gui/api/drivers", payload={}, method="POST", cookie=obs_cookie
        )
        assert post_code == 405
    finally:
        handle.close()


def test_operator_drivers_prepare_commit_and_security(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import agent_mesh.drivers as drivers_pkg
    from agent_mesh.drivers.registry import DriverManifestRegistry

    ws = tmp_path / "workspace"
    ws.mkdir()
    st = tmp_path / "state"
    st.mkdir()
    obs_token = "synthetic-observer-op-drivers-123"
    op_token = "synthetic-operator-op-drivers-456"
    obs_file = tmp_path / "observer.token"
    op_file = tmp_path / "operator.token"
    obs_file.write_text(obs_token, encoding="utf-8")
    op_file.write_text(op_token, encoding="utf-8")

    scan_calls: list[dict[str, Any]] = []
    apply_calls: list[dict[str, Any]] = []
    rollback_calls: list[dict[str, Any]] = []

    def fake_scan(registry: Any, **kwargs: Any) -> dict[str, Any]:
        scan_calls.append({"registry": registry, **kwargs})
        return {
            "classification": "new_features",
            "staged_path": str(st / "drivers.staged.json"),
            "bearer_token": "should-be-redacted",
        }

    def fake_apply(registry: Any, **kwargs: Any) -> dict[str, Any]:
        apply_calls.append({"registry": registry, **kwargs})
        return {"applied": True, "rolled_back": False}

    def fake_rollback(registry: Any, **kwargs: Any) -> dict[str, Any]:
        rollback_calls.append({"registry": registry, **kwargs})
        return {"rolled_back": True}

    monkeypatch.setattr(drivers_pkg, "scan_drivers", fake_scan, raising=False)
    monkeypatch.setattr(drivers_pkg, "apply_staged_drivers", fake_apply, raising=False)
    monkeypatch.setattr(drivers_pkg, "rollback_drivers", fake_rollback, raising=False)

    handle = MeshGuiServerHandle(
        workspace=ws,
        state_dir=st,
        token_file=obs_file,
        enable_operator=True,
        operator_token_file=op_file,
        operator_profiles={},
    )
    handle.start_in_background()
    try:
        obs_cookie, _ = _login(handle, role="observer", token=obs_token)
        op_cookie, op_csrf = _login(handle, role="operator", token=op_token)

        # Observer cannot prepare driver operator actions.
        code, _, _ = _gui_request(
            handle,
            "/gui/operator/prepare",
            {"action": "drivers_scan", "request_id": "obs-scan", "payload": {}},
            cookie=obs_cookie,
            csrf="forged",
        )
        assert code == 403

        # Missing CSRF / Origin fail closed.
        code, _, _ = _gui_request(
            handle,
            "/gui/operator/prepare",
            {"action": "drivers_scan", "request_id": "no-csrf", "payload": {}},
            cookie=op_cookie,
        )
        assert code == 403
        code, _, _ = _gui_request(
            handle,
            "/gui/operator/prepare",
            {"action": "drivers_scan", "request_id": "no-origin", "payload": {}},
            cookie=op_cookie,
            csrf=op_csrf,
            origin=False,
        )
        assert code == 403

        # Arbitrary shell/path/unknown payload keys are rejected with 400.
        for action, bad_payload in (
            ("drivers_scan", {"cmd": "whoami"}),
            ("drivers_scan", {"no_acp": "not-a-bool"}),
            ("drivers_apply", {"path": "/etc/passwd"}),
            ("drivers_rollback", {"argv": ["sh"]}),
        ):
            code, _, _ = _gui_request(
                handle,
                "/gui/operator/prepare",
                {"action": action, "request_id": f"bad-{action}", "payload": bad_payload},
                cookie=op_cookie,
                csrf=op_csrf,
            )
            assert code == 400

        # drivers_scan prepare -> commit + idempotent replay.
        scan_env = {"action": "drivers_scan", "request_id": "req-scan-1", "payload": {"no_acp": True}}
        code, _, prep_scan = _gui_request(
            handle, "/gui/operator/prepare", scan_env, cookie=op_cookie, csrf=op_csrf
        )
        assert code == 200
        scan_commit = {**scan_env, "confirmation": prep_scan["confirmation"]}
        code, _, res_scan = _gui_request(
            handle, "/gui/operator/commit", scan_commit, cookie=op_cookie, csrf=op_csrf
        )
        assert code == 200
        assert res_scan["classification"] == "new_features"
        assert res_scan["bearer_token"] == "<redacted>"
        assert len(scan_calls) == 1
        assert isinstance(scan_calls[0]["registry"], DriverManifestRegistry)
        assert scan_calls[0]["workspace"] == ws.resolve()
        assert scan_calls[0]["state_dir"] == st.resolve()
        assert scan_calls[0]["probe_acp"] is False
        assert scan_calls[0]["probe_a2a"] is False

        # Idempotent replay does not re-execute scan_drivers.
        code, _, replay = _gui_request(
            handle, "/gui/operator/commit", scan_commit, cookie=op_cookie, csrf=op_csrf
        )
        assert code == 200 and replay == res_scan
        assert len(scan_calls) == 1

        # Stale context binding on drivers_apply rejects commit if staged manifest changed.
        staged_file = st / "drivers.staged.json"
        staged_file.write_text(
            json.dumps({"cli_profiles": {"codex": {"tested_version": "0.178.0"}}}), "utf-8"
        )
        apply_stale = {"action": "drivers_apply", "request_id": "req-apply-stale", "payload": {}}
        code, _, prep_stale = _gui_request(
            handle, "/gui/operator/prepare", apply_stale, cookie=op_cookie, csrf=op_csrf
        )
        assert code == 200
        staged_file.write_text(
            json.dumps({"cli_profiles": {"codex": {"tested_version": "0.179.0"}}}), "utf-8"
        )
        code, _, _ = _gui_request(
            handle,
            "/gui/operator/commit",
            {**apply_stale, "confirmation": prep_stale["confirmation"]},
            cookie=op_cookie,
            csrf=op_csrf,
        )
        assert code == 403
        assert len(apply_calls) == 0

        # drivers_apply prepare -> commit.
        apply_env = {"action": "drivers_apply", "request_id": "req-apply-1", "payload": {}}
        code, _, prep_apply = _gui_request(
            handle, "/gui/operator/prepare", apply_env, cookie=op_cookie, csrf=op_csrf
        )
        assert code == 200
        code, _, res_apply = _gui_request(
            handle,
            "/gui/operator/commit",
            {**apply_env, "confirmation": prep_apply["confirmation"]},
            cookie=op_cookie,
            csrf=op_csrf,
        )
        assert code == 200
        assert res_apply["applied"] is True
        assert len(apply_calls) == 1
        assert apply_calls[0]["verify"] is True
        assert apply_calls[0]["reload_http"] is False

        # drivers_rollback prepare -> commit.
        rb_env = {"action": "drivers_rollback", "request_id": "req-rb-1", "payload": {}}
        code, _, prep_rb = _gui_request(
            handle, "/gui/operator/prepare", rb_env, cookie=op_cookie, csrf=op_csrf
        )
        assert code == 200
        code, _, res_rb = _gui_request(
            handle,
            "/gui/operator/commit",
            {**rb_env, "confirmation": prep_rb["confirmation"]},
            cookie=op_cookie,
            csrf=op_csrf,
        )
        assert code == 200
        assert res_rb["rolled_back"] is True
        assert len(rollback_calls) == 1
        assert rollback_calls[0]["reload_http"] is False
    finally:
        handle.close()


def test_http_reload_policy_reload_drivers(tmp_path: Path) -> None:
    import agent_mesh.drivers  # noqa: F401
    from agent_mesh.drivers.registry import DriverManifestRegistry

    ws = tmp_path / "workspace"
    ws.mkdir()
    st = tmp_path / "state"
    st.mkdir()

    reg = ScopedTokenRegistry(
        tokens_by_role={
            "operator": "op-reload-drivers-tok-123",
            "worker": "wk-reload-drivers-tok-456",
            "observer": "obs-reload-drivers-tok-789",
        }
    )

    class _NoExecSupervisor:
        def health_snapshot(self) -> dict[str, Any]:
            return {"state": "READY"}

    srv = create_a2a_http_server(
        _NoExecSupervisor(),
        repo_root=ws,
        state_dir=st,
        token_registry=reg,
        port=0,
        modular_mcp_tools=False,
    )
    gw_port = int(srv.server_address[1])
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()

    def _post_reload(
        payload: dict[str, Any],
        *,
        token: str | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        raw = json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json", "Content-Length": str(len(raw))}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if extra_headers:
            headers.update(extra_headers)
        conn = HTTPConnection("127.0.0.1", gw_port, timeout=5)
        try:
            conn.request("POST", "/internal/governance/reload-policy", body=raw, headers=headers)
            resp = conn.getresponse()
            return resp.status, json.loads(resp.read().decode("utf-8"))
        finally:
            conn.close()

    try:
        # 401 / 403 auth checks.
        assert _post_reload({"reload_drivers": True})[0] == 401
        assert _post_reload({"reload_drivers": True}, token="invalid-token")[0] == 401
        assert _post_reload({"reload_drivers": True}, token=reg.tokens_by_role["worker"])[0] == 403
        assert _post_reload({"reload_drivers": True}, token=reg.tokens_by_role["observer"])[0] == 403
        leaf_hop = srv.gateway.issue_hop(1)  # type: ignore[attr-defined]
        assert (
            _post_reload(
                {"reload_drivers": True},
                token=reg.tokens_by_role["operator"],
                extra_headers={"X-Router-Bus-Hop": leaf_hop},
            )[0]
            == 403
        )

        # Validation & 503 when contract_hook is absent.
        assert _post_reload({"reload_drivers": "yes"}, token=reg.tokens_by_role["operator"])[0] == 400
        assert _post_reload({}, token=reg.tokens_by_role["operator"])[0] == 503
        assert (
            _post_reload(
                {"reload_drivers": True, "authority_mode": "enforce"},
                token=reg.tokens_by_role["operator"],
            )[0]
            == 503
        )

        # 200 success when only reload_drivers=True without contract_hook.
        code, body = _post_reload({"reload_drivers": True}, token=reg.tokens_by_role["operator"])
        assert code == 200
        assert body["drivers_reloaded"] is True
        assert body["drivers"] == DriverManifestRegistry(state_dir=st).status_snapshot()
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=5)

    # With contract_hook present: empty payload preserves 4-key response; reload_drivers=True extends it.
    class _StubHook:
        def reload_policy(self, **_kwargs: Any) -> dict[str, Any]:
            return {
                "previous_authority_mode": "shadow",
                "authority_mode": "enforce",
                "enforce_count": 42,
                "catalog_digest": "sha256:stub",
            }

    gw = MK4A2AGateway(
        _NoExecSupervisor(),
        repo_root=ws,
        state_dir=st,
        token_registry=reg,
        contract_hook=_StubHook(),
    )
    auth_hdr = {"Authorization": f"Bearer {reg.tokens_by_role['operator']}"}
    st_policy, _, raw_policy = gw.handle_reload_policy_http(
        "POST", "/internal/governance/reload-policy", auth_hdr, b"{}"
    )
    assert st_policy == 200
    assert json.loads(raw_policy.decode("utf-8")) == {
        "previous_authority_mode": "shadow",
        "authority_mode": "enforce",
        "enforce_count": 42,
        "catalog_digest": "sha256:stub",
    }

    st_both, _, raw_both = gw.handle_reload_policy_http(
        "POST",
        "/internal/governance/reload-policy",
        auth_hdr,
        json.dumps({"reload_drivers": True}).encode("utf-8"),
    )
    assert st_both == 200
    parsed_both = json.loads(raw_both.decode("utf-8"))
    assert parsed_both["authority_mode"] == "enforce"
    assert parsed_both["drivers_reloaded"] is True
    assert parsed_both["drivers"]["schema_version"] == 1


def test_cli_drivers_subcommands(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import agent_mesh.drivers as drivers_pkg
    from agent_mesh.drivers.registry import DriverManifestRegistry

    ws = tmp_path / "workspace"
    ws.mkdir()
    st = tmp_path / "state"
    st.mkdir()

    reg = RuntimeConfig(workspace=ws, state_dir=st).initialize_credentials()
    op_token = reg.get_token_for_role("operator")

    # 1. status --json (real DriverManifestRegistry)
    rc = cli_main(["--workspace", str(ws), "--state-dir", str(st), "drivers", "status", "--json"])
    assert rc == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out) == DriverManifestRegistry(state_dir=st).status_snapshot()
    assert op_token not in captured.out and op_token not in captured.err

    # 2. scan / apply / rollback
    seen: dict[str, Any] = {}

    def fake_scan(registry: Any, **kwargs: Any) -> dict[str, Any]:
        seen["scan"] = {"registry": registry, **kwargs}
        return {"classification": "compatible", "ok": True}

    def fake_apply(registry: Any, **kwargs: Any) -> dict[str, Any]:
        seen["apply"] = {"registry": registry, **kwargs}
        return {"applied": True, "echo_secret": kwargs.get("operator_token")}

    def fake_rollback(registry: Any, **kwargs: Any) -> dict[str, Any]:
        seen["rollback"] = {"registry": registry, **kwargs}
        return {"rolled_back": True, "echo_secret": kwargs.get("operator_token")}

    monkeypatch.setattr(drivers_pkg, "scan_drivers", fake_scan, raising=False)
    monkeypatch.setattr(drivers_pkg, "apply_staged_drivers", fake_apply, raising=False)
    monkeypatch.setattr(drivers_pkg, "rollback_drivers", fake_rollback, raising=False)

    rc_scan = cli_main(
        [
            "--workspace",
            str(ws),
            "--state-dir",
            str(st),
            "drivers",
            "scan",
            "--gateway-url",
            "http://127.0.0.1:4940",
            "--no-acp",
            "--no-a2a",
            "--no-propose",
            "--save-golden",
            "--json",
        ]
    )
    assert rc_scan == 0
    out_scan = capsys.readouterr()
    assert json.loads(out_scan.out)["classification"] == "compatible"
    assert seen["scan"]["probe_acp"] is False
    assert seen["scan"]["probe_a2a"] is False
    assert seen["scan"]["propose"] is False
    assert seen["scan"]["save_golden"] is True
    assert seen["scan"]["gateway_url"] == "http://127.0.0.1:4940"
    assert op_token not in out_scan.out and op_token not in out_scan.err

    rc_apply = cli_main(
        [
            "--workspace",
            str(ws),
            "--state-dir",
            str(st),
            "drivers",
            "apply",
            "--gateway-url",
            "http://127.0.0.1:4940",
            "--no-verify",
            "--no-reload",
            "--json",
        ]
    )
    assert rc_apply == 0
    out_apply = capsys.readouterr()
    assert json.loads(out_apply.out)["applied"] is True
    assert seen["apply"]["verify"] is False
    assert seen["apply"]["reload_http"] is False
    assert seen["apply"]["gateway_url"] == "http://127.0.0.1:4940"
    assert seen["apply"]["operator_token"] == op_token
    assert op_token not in out_apply.out and op_token not in out_apply.err

    rc_rb = cli_main(
        [
            "--workspace",
            str(ws),
            "--state-dir",
            str(st),
            "drivers",
            "rollback",
            "--gateway-url",
            "http://127.0.0.1:4940",
            "--no-reload",
            "--json",
        ]
    )
    assert rc_rb == 0
    out_rb = capsys.readouterr()
    assert json.loads(out_rb.out)["rolled_back"] is True
    assert seen["rollback"]["reload_http"] is False
    assert seen["rollback"]["gateway_url"] == "http://127.0.0.1:4940"
    assert seen["rollback"]["operator_token"] == op_token
    assert op_token not in out_rb.out and op_token not in out_rb.err

    assert cli_main(["--workspace", str(ws), "--state-dir", str(st), "drivers"]) == 2
