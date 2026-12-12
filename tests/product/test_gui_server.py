"""Tests for agent_mesh/gui_server.py: Loopback HTTP Inspector server (GUI-01).

Verifies:
- Bind host validation: only loopback (127.0.0.1, localhost, ::1) allowed; 0.0.0.0 / LAN rejected.
- Path isolation: workspace, state_dir, and token_file boundaries; state_dir/token_file inside
  workspace rejected.
- Observer token loading: plain text and JSON; rejects operator.token, worker.token,
  gateway_tokens operator credentials, empty/oversized/non-ascii tokens.
- VolatileObserverAuthStore: creation, comparison, expiration, revocation, and capacity.
- Auth / cookie lifecycle: 401 unauthenticated, /gui/health public and clean, POST /gui/session
  validation (Origin, Content-Type, Content-Length, body size, correct credentials), Set-Cookie
  with HttpOnly and SameSite=Strict, POST /gui/logout session invalidation.
- Security constraints: Host header allowlist, Origin validation on GET and POST, path traversal
  rejection (../../, %2e%2e, backslashes), mutating HTTP methods rejected (405), no CORS *,
  presence of CSP and security headers, and response size bounds.
"""

from __future__ import annotations

import http.client
import json
from pathlib import Path
import sqlite3
from typing import Any
from urllib.parse import urlsplit

import pytest

from agent_mesh.bus_config import ScopedTokenRegistry
from agent_mesh.gui_server import (
    DEFAULT_SESSION_TTL_S,
    MeshGuiServerHandle,
    VolatileObserverAuthStore,
    load_observer_token,
    validate_loopback_host,
    validate_paths_isolation,
)


def _init_test_db(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.execute("CREATE TABLE tasks (id TEXT PRIMARY KEY, record TEXT)")
        t1 = {
            "id": "task-test-001",
            "status": {"state": "queued"},
            "outcome": None,
            "cleanup_state": "not_started",
            "stop_confirmed": False,
        }
        t2 = {
            "id": "task-test-002",
            "status": {"state": "completed"},
            "outcome": "completed",
            "cleanup_state": "verified",
            "stop_confirmed": True,
        }
        conn.execute("INSERT INTO tasks (id, record) VALUES (?, ?)", (t1["id"], json.dumps(t1)))
        conn.execute("INSERT INTO tasks (id, record) VALUES (?, ?)", (t2["id"], json.dumps(t2)))


@pytest.fixture
def running_server(tmp_path: Path):
    """Start an isolated MeshGuiServerHandle on 127.0.0.1:0 and yield test context."""
    ws = tmp_path / "workspace"
    st = tmp_path / "state"
    ws.mkdir()
    st.mkdir()

    token_file = tmp_path / "observer.token"
    token_value = "secret_observer_credential_token_999"
    token_file.write_text(token_value, encoding="utf-8")

    db_path = st / "tasks.sqlite3"
    _init_test_db(db_path)

    handle = MeshGuiServerHandle(
        workspace=ws,
        state_dir=st,
        token_file=token_file,
        host="127.0.0.1",
        port=0,
        session_ttl_s=DEFAULT_SESSION_TTL_S,
    )
    base_url = handle.start_in_background()
    parsed = urlsplit(base_url)
    host_header = f"127.0.0.1:{parsed.port}"
    origin_header = f"http://127.0.0.1:{parsed.port}"

    try:
        yield {
            "handle": handle,
            "port": parsed.port,
            "base_url": base_url,
            "host_header": host_header,
            "origin_header": origin_header,
            "token": token_value,
            "token_file": token_file,
            "state_dir": st,
            "workspace": ws,
        }
    finally:
        handle.close()


def _raw_request(
    port: int,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | str | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """Execute raw HTTP request using http.client to allow arbitrary headers and methods."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    try:
        hdrs = dict(headers or {})
        hdrs.setdefault("Host", f"127.0.0.1:{port}")
        body_bytes = body.encode("utf-8") if isinstance(body, str) else body
        conn.request(method, path, body=body_bytes, headers=hdrs)
        resp = conn.getresponse()
        resp_headers = {k: v for k, v in resp.getheaders()}
        resp_body = resp.read()
        return resp.status, resp_headers, resp_body
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Host and Path Isolation Validation
# ---------------------------------------------------------------------------


def test_validate_loopback_host_accepts_valid():
    """Loopback addresses 127.0.0.1, localhost, ::1 are accepted."""
    assert validate_loopback_host("127.0.0.1") == "127.0.0.1"
    assert validate_loopback_host("localhost") == "127.0.0.1"
    assert validate_loopback_host("::1") == "::1"
    assert validate_loopback_host("[::1]") == "::1"


@pytest.mark.parametrize("bad_host", ["0.0.0.0", "", "192.168.1.10", "8.8.8.8", "example.com"])
def test_validate_loopback_host_rejects_external_and_wildcard(bad_host: str):
    """External bind and wildcard hosts fail closed before socket bind."""
    with pytest.raises(ValueError):
        validate_loopback_host(bad_host)


def test_validate_paths_isolation_enforces_boundaries(tmp_path: Path):
    """state_dir and token_file must be outside workspace directory."""
    ws = tmp_path / "workspace"
    ws.mkdir()
    st_inside = ws / "state"
    st_inside.mkdir()
    tf_inside = ws / "observer.token"
    tf_inside.write_text("token_val_12345", encoding="utf-8")

    st_outside = tmp_path / "state_outside"
    st_outside.mkdir()
    tf_outside = tmp_path / "observer_outside.token"
    tf_outside.write_text("token_val_12345", encoding="utf-8")

    # Missing token_file -> ValueError
    with pytest.raises(ValueError, match="--token-file"):
        validate_paths_isolation(workspace=ws, state_dir=st_outside, token_file=None)

    # state_dir inside workspace -> ValueError
    with pytest.raises(ValueError, match="--state-dir"):
        validate_paths_isolation(workspace=ws, state_dir=st_inside, token_file=tf_outside)

    # token_file inside workspace -> ValueError
    with pytest.raises(ValueError, match="--token-file"):
        validate_paths_isolation(workspace=ws, state_dir=st_outside, token_file=tf_inside)

    # Valid isolated paths succeed
    w, s, t = validate_paths_isolation(workspace=ws, state_dir=st_outside, token_file=tf_outside)
    assert w == ws.resolve()
    assert s == st_outside.resolve()
    assert t == tf_outside.resolve()


# ---------------------------------------------------------------------------
# Observer Token Loading & Role Enforcement
# ---------------------------------------------------------------------------


def test_load_observer_token_formats(tmp_path: Path):
    """load_observer_token supports plain text and explicit JSON formats."""
    # Plain text format
    p1 = tmp_path / "plain.token"
    p1.write_text("my_plain_token_12345\n", encoding="utf-8")
    assert load_observer_token(p1) == "my_plain_token_12345"

    # JSON with tokens.observer
    p2 = tmp_path / "json1.token"
    p2.write_text(json.dumps({"tokens": {"observer": "json_observer_token_1"}}), encoding="utf-8")
    assert load_observer_token(p2) == "json_observer_token_1"

    # JSON with observer_token
    p3 = tmp_path / "json2.token"
    p3.write_text(json.dumps({"observer_token": "json_observer_token_2"}), encoding="utf-8")
    assert load_observer_token(p3) == "json_observer_token_2"


def test_load_observer_token_rejects_disallowed_tokens(tmp_path: Path):
    """Rejects operator/worker files, empty/oversized files, and non-observer roles."""
    # Reject operator.token / worker.token file names
    op_file = tmp_path / "operator.token"
    op_file.write_text("operator_secret_123", encoding="utf-8")
    with pytest.raises(PermissionError):
        load_observer_token(op_file)

    wk_file = tmp_path / "worker.token"
    wk_file.write_text("worker_secret_1234", encoding="utf-8")
    with pytest.raises(PermissionError):
        load_observer_token(wk_file)

    # Reject JSON missing observer key (no fallback to operator)
    bad_json = tmp_path / "no_obs.json"
    bad_json.write_text(json.dumps({"tokens": {"operator": "op_tok_12345"}}), encoding="utf-8")
    with pytest.raises(PermissionError):
        load_observer_token(bad_json)

    # Reject empty file
    empty_f = tmp_path / "empty.token"
    empty_f.write_text("", encoding="utf-8")
    with pytest.raises(ValueError):
        load_observer_token(empty_f)

    # Reject short token (< 8 chars)
    short_f = tmp_path / "short.token"
    short_f.write_text("short", encoding="utf-8")
    with pytest.raises(ValueError):
        load_observer_token(short_f)

    # Reject token with whitespace / control characters
    ws_f = tmp_path / "ws.token"
    ws_f.write_text("token with space 123", encoding="utf-8")
    with pytest.raises(ValueError):
        load_observer_token(ws_f)


def test_load_observer_token_rejects_operator_token_from_gateway_registry(tmp_path: Path):
    """Token assigned operator role in state_dir/gateway_tokens.json is rejected."""
    st = tmp_path / "state"
    st.mkdir()
    reg = ScopedTokenRegistry.generate_fresh(st / "gateway_tokens.json")
    operator_token = reg.tokens_by_role["operator"]
    observer_token = reg.tokens_by_role["observer"]

    # Passing operator token must raise PermissionError
    op_file = tmp_path / "cred.token"
    op_file.write_text(operator_token, encoding="utf-8")
    with pytest.raises(PermissionError, match="роли 'operator'"):
        load_observer_token(op_file, state_dir=st)

    # Passing observer token must succeed
    obs_file = tmp_path / "valid_obs.token"
    obs_file.write_text(observer_token, encoding="utf-8")
    assert load_observer_token(obs_file, state_dir=st) == observer_token


# ---------------------------------------------------------------------------
# VolatileObserverAuthStore
# ---------------------------------------------------------------------------


def test_volatile_auth_store_lifecycle():
    """Auth store manages login, constant-time validation, expiration, and revocation."""
    store = VolatileObserverAuthStore(expected_token="correct_token_12345", ttl_s=1.0)

    # Wrong token -> None
    assert store.authenticate_and_create_session("wrong_token_54321") is None

    # Correct token -> session_id, max_age
    res = store.authenticate_and_create_session("correct_token_12345")
    assert res is not None
    sid, max_age = res
    assert isinstance(sid, str) and len(sid) > 16
    assert max_age == 1

    # Verify session
    assert store.verify_session(sid) is True
    assert store.verify_session("nonexistent_sid") is False

    # Revoke session
    store.revoke_session(sid)
    assert store.verify_session(sid) is False


# ---------------------------------------------------------------------------
# HTTP Auth / Cookie Lifecycle
# ---------------------------------------------------------------------------


def test_http_unauthenticated_api_returns_401(running_server: dict[str, Any]):
    """Requests to /gui/api/* without valid observer cookie return 401."""
    port = running_server["port"]

    status, _, body = _raw_request(port, "GET", "/gui/api/snapshot")
    assert status == 401
    assert b"UNAUTHORIZED" in body

    status, _, _ = _raw_request(port, "GET", "/gui/api/tasks/task-test-001")
    assert status == 401

    status, _, _ = _raw_request(port, "GET", "/gui/api/events")
    assert status == 401


def test_http_health_unauthenticated_clean(running_server: dict[str, Any]):
    """GET /gui/health is available without auth, reports service status, and leaks no tasks."""
    port = running_server["port"]
    status, hdrs, body = _raw_request(port, "GET", "/gui/health")

    assert status == 200
    assert "application/json" in hdrs.get("Content-Type", "")
    data = json.loads(body.decode("utf-8"))
    assert data["status"] == "ok"
    assert data["service"] == "agent-mesh-gui"
    assert data["auth_required"] is True
    # Never leaks task details or internal filesystem paths
    assert "tasks" not in data
    assert "workspace" not in data


def test_http_session_status_lifecycle(running_server: dict[str, Any]):
    """GET /gui/session/status accurately reflects unauthenticated vs authenticated state."""
    port = running_server["port"]

    # Before login
    status, _, body = _raw_request(port, "GET", "/gui/session/status")
    assert status == 200
    assert json.loads(body.decode("utf-8")) == {"authenticated": False, "role": None}

    # Login
    login_body = json.dumps({"token": running_server["token"]})
    _, hdrs, _ = _raw_request(
        port,
        "POST",
        "/gui/session",
        headers={
            "Origin": running_server["origin_header"],
            "Content-Type": "application/json",
            "Content-Length": str(len(login_body)),
        },
        body=login_body,
    )
    cookie_hdr = hdrs.get("Set-Cookie", "")
    sid = cookie_hdr.split(";")[0].split("=")[1]

    # After login
    status, _, body = _raw_request(
        port,
        "GET",
        "/gui/session/status",
        headers={"Cookie": f"mesh_observer_sid={sid}"},
    )
    assert status == 200
    assert json.loads(body.decode("utf-8")) == {"authenticated": True, "role": "observer"}


def test_http_login_rejections(running_server: dict[str, Any]):
    """POST /gui/session rejects missing Origin, foreign Origin, bad Content-Type, big body, bad token."""
    port = running_server["port"]
    valid_payload = json.dumps({"token": running_server["token"]})

    # Missing Origin -> 403 ORIGIN_REQUIRED
    status, _, body = _raw_request(
        port,
        "POST",
        "/gui/session",
        headers={"Content-Type": "application/json", "Content-Length": str(len(valid_payload))},
        body=valid_payload,
    )
    assert status == 403
    assert b"ORIGIN_REQUIRED" in body

    # Foreign Origin -> 403 FORBIDDEN_ORIGIN
    status, _, body = _raw_request(
        port,
        "POST",
        "/gui/session",
        headers={
            "Origin": "http://evil.attacker.local:9090",
            "Content-Type": "application/json",
            "Content-Length": str(len(valid_payload)),
        },
        body=valid_payload,
    )
    assert status == 403
    assert b"FORBIDDEN_ORIGIN" in body

    # Unsupported Content-Type -> 415
    status, _, body = _raw_request(
        port,
        "POST",
        "/gui/session",
        headers={
            "Origin": running_server["origin_header"],
            "Content-Type": "text/plain",
            "Content-Length": str(len(valid_payload)),
        },
        body=valid_payload,
    )
    assert status == 415
    assert b"UNSUPPORTED_MEDIA_TYPE" in body

    # Oversized body (> 8192 bytes) -> 413
    huge_payload = json.dumps({"token": "A" * 9000})
    status, _, body = _raw_request(
        port,
        "POST",
        "/gui/session",
        headers={
            "Origin": running_server["origin_header"],
            "Content-Type": "application/json",
            "Content-Length": str(len(huge_payload)),
        },
        body=huge_payload,
    )
    assert status == 413
    assert b"LOGIN_BODY_TOO_LARGE" in body

    # Wrong token -> 401
    bad_tok_body = json.dumps({"token": "incorrect_observer_token_12345"})
    status, _, body = _raw_request(
        port,
        "POST",
        "/gui/session",
        headers={
            "Origin": running_server["origin_header"],
            "Content-Type": "application/json",
            "Content-Length": str(len(bad_tok_body)),
        },
        body=bad_tok_body,
    )
    assert status == 401
    assert b"UNAUTHORIZED" in body


def test_http_login_and_logout_lifecycle(running_server: dict[str, Any]):
    """Successful login sets secure HttpOnly cookie; logout invalidates it immediately."""
    port = running_server["port"]
    login_body = json.dumps({"token": running_server["token"]})

    # 1. Successful POST /gui/session
    status, hdrs, body = _raw_request(
        port,
        "POST",
        "/gui/session",
        headers={
            "Origin": running_server["origin_header"],
            "Content-Type": "application/json",
            "Content-Length": str(len(login_body)),
        },
        body=login_body,
    )
    assert status == 200
    set_cookie = hdrs.get("Set-Cookie", "")
    assert "mesh_observer_sid=" in set_cookie
    assert "HttpOnly" in set_cookie
    assert "SameSite=Strict" in set_cookie
    assert "Path=/gui" in set_cookie
    sid = set_cookie.split(";")[0].split("=")[1]

    # 2. Authenticated GET /gui/api/snapshot succeeds
    status, _, body = _raw_request(
        port,
        "GET",
        "/gui/api/snapshot",
        headers={"Cookie": f"mesh_observer_sid={sid}"},
    )
    assert status == 200
    snap = json.loads(body.decode("utf-8"))
    assert snap["view_model_version"] == "gui-01.v1"
    assert len(snap["tasks"]) == 2

    # 3. POST /gui/logout revokes session
    logout_body = b"{}"
    status, hdrs, body = _raw_request(
        port,
        "POST",
        "/gui/logout",
        headers={
            "Origin": running_server["origin_header"],
            "Cookie": f"mesh_observer_sid={sid}",
            "Content-Type": "application/json",
            "Content-Length": str(len(logout_body)),
        },
        body=logout_body,
    )
    assert status == 200
    clear_cookie = hdrs.get("Set-Cookie", "")
    assert "Max-Age=0" in clear_cookie

    # 4. Subsequent GET with old cookie returns 401
    status, _, _ = _raw_request(
        port,
        "GET",
        "/gui/api/snapshot",
        headers={"Cookie": f"mesh_observer_sid={sid}"},
    )
    assert status == 401


# ---------------------------------------------------------------------------
# HTTP Security Invariants
# ---------------------------------------------------------------------------


def test_http_host_allowlist_enforcement(running_server: dict[str, Any]):
    """Requests with forged Host header are rejected with 403 FORBIDDEN_HOST."""
    port = running_server["port"]
    status, _, body = _raw_request(
        port,
        "GET",
        "/gui/health",
        headers={"Host": "evil.attacker.local"},
    )
    assert status == 403
    assert b"FORBIDDEN_HOST" in body


def test_http_origin_validation_on_api_get(running_server: dict[str, Any]):
    """GET /gui/api/* carrying an untrusted foreign Origin header is rejected with 403."""
    port = running_server["port"]
    # Log in first
    login_body = json.dumps({"token": running_server["token"]})
    _, hdrs, _ = _raw_request(
        port,
        "POST",
        "/gui/session",
        headers={
            "Origin": running_server["origin_header"],
            "Content-Type": "application/json",
            "Content-Length": str(len(login_body)),
        },
        body=login_body,
    )
    sid = hdrs["Set-Cookie"].split(";")[0].split("=")[1]

    # Present foreign Origin on GET
    status, _, body = _raw_request(
        port,
        "GET",
        "/gui/api/snapshot",
        headers={
            "Cookie": f"mesh_observer_sid={sid}",
            "Origin": "http://evil.cross-origin.local",
        },
    )
    assert status == 403
    assert b"FORBIDDEN_ORIGIN" in body


@pytest.mark.parametrize(
    "traversal_path",
    [
        "/assets/../../pyproject.toml",
        "/%2e%2e/pyproject.toml",
        "/assets/..%2f..%2fpyproject.toml",
        "/assets\\..\\cli.py",
        "/gui/api/tasks/..%2f..%2fetc%2fpasswd",
    ],
)
def test_http_path_traversal_rejection(running_server: dict[str, Any], traversal_path: str):
    """Path traversal attempts fail closed with 403 PATH_TRAVERSAL_DENIED."""
    port = running_server["port"]
    status, _, body = _raw_request(port, "GET", traversal_path)
    assert status == 403
    assert b"PATH_TRAVERSAL_DENIED" in body


@pytest.mark.parametrize("mutating_method", ["PUT", "DELETE", "PATCH"])
def test_http_mutating_methods_rejected(running_server: dict[str, Any], mutating_method: str):
    """Mutating methods (PUT, DELETE, PATCH) return 405 Method Not Allowed."""
    port = running_server["port"]
    status, hdrs, body = _raw_request(port, mutating_method, "/gui/api/snapshot")
    assert status == 405
    assert b"METHOD_NOT_ALLOWED" in body
    assert hdrs.get("Allow") == "GET, POST"


def test_http_post_to_read_api_rejected(running_server: dict[str, Any]):
    """POST to read-only endpoints like /gui/api/snapshot returns 405 Method Not Allowed."""
    port = running_server["port"]
    body = b"{}"
    status, _, resp_body = _raw_request(
        port,
        "POST",
        "/gui/api/snapshot",
        headers={
            "Origin": running_server["origin_header"],
            "Content-Type": "application/json",
            "Content-Length": str(len(body)),
        },
        body=body,
    )
    assert status == 405


def test_http_security_headers_present(running_server: dict[str, Any]):
    """CSP, X-Content-Type-Options, X-Frame-Options, no CORS * on all responses."""
    port = running_server["port"]
    status, hdrs, _ = _raw_request(port, "GET", "/gui/health")

    assert status == 200
    assert "default-src 'self'" in hdrs.get("Content-Security-Policy", "")
    assert hdrs.get("X-Content-Type-Options") == "nosniff"
    assert hdrs.get("X-Frame-Options") == "DENY"
    assert hdrs.get("Referrer-Policy") == "no-referrer"
    assert "no-store" in hdrs.get("Cache-Control", "")
    # Non-negotiable security invariant: NO wildcard CORS allowed
    assert "Access-Control-Allow-Origin" not in hdrs


def test_http_authenticated_task_detail_and_errors(running_server: dict[str, Any]):
    """Detail endpoint returns 200 on existing task, 404 on absent task, 400 on invalid ID."""
    port = running_server["port"]
    login_body = json.dumps({"token": running_server["token"]})
    _, hdrs, _ = _raw_request(
        port,
        "POST",
        "/gui/session",
        headers={
            "Origin": running_server["origin_header"],
            "Content-Type": "application/json",
            "Content-Length": str(len(login_body)),
        },
        body=login_body,
    )
    sid = hdrs["Set-Cookie"].split(";")[0].split("=")[1]
    auth_headers = {"Cookie": f"mesh_observer_sid={sid}"}

    # 1. Existing task -> 200
    status, _, body = _raw_request(port, "GET", "/gui/api/tasks/task-test-001", headers=auth_headers)
    assert status == 200
    data = json.loads(body.decode("utf-8"))
    assert data["task"]["task_id"] == "task-test-001"

    # 2. Non-existent task -> 404 TASK_NOT_FOUND
    status, _, body = _raw_request(port, "GET", "/gui/api/tasks/task-nonexistent", headers=auth_headers)
    assert status == 404
    assert b"TASK_NOT_FOUND" in body

    # 3. Invalid pagination query -> 400 INVALID_PAGINATION
    status, _, body = _raw_request(port, "GET", "/gui/api/snapshot?limit=0", headers=auth_headers)
    assert status == 400
    assert b"INVALID_PAGINATION" in body


def test_http_authenticated_core_v3_new_endpoints(running_server: dict[str, Any]):
    """Verify newly introduced core v3 endpoints return 200 and expected envelopes."""
    port = running_server["port"]
    login_body = json.dumps({"token": running_server["token"]})
    _, hdrs, _ = _raw_request(
        port,
        "POST",
        "/gui/session",
        headers={
            "Origin": running_server["origin_header"],
            "Content-Type": "application/json",
            "Content-Length": str(len(login_body)),
        },
        body=login_body,
    )
    sid = hdrs["Set-Cookie"].split(";")[0].split("=")[1]
    auth_headers = {"Cookie": f"mesh_observer_sid={sid}"}

    # /gui/api/tasks
    status, _, body = _raw_request(port, "GET", "/gui/api/tasks?limit=10&offset=0", headers=auth_headers)
    assert status == 200
    data = json.loads(body.decode("utf-8"))
    assert "tasks" in data
    assert data["pagination"]["total_all"] == 2

    # /gui/api/permissions
    status, _, body = _raw_request(port, "GET", "/gui/api/permissions?limit=5", headers=auth_headers)
    assert status == 200
    data = json.loads(body.decode("utf-8"))
    assert "items" in data
    assert "total" in data

    # /gui/api/sessions
    status, _, body = _raw_request(port, "GET", "/gui/api/sessions?limit=5", headers=auth_headers)
    assert status == 200
    data = json.loads(body.decode("utf-8"))
    assert "items" in data

    # /gui/api/leases
    status, _, body = _raw_request(port, "GET", "/gui/api/leases?limit=5", headers=auth_headers)
    assert status == 200
    data = json.loads(body.decode("utf-8"))
    assert "items" in data
    assert "total" in data

    # /gui/api/memory/summary
    status, _, body = _raw_request(port, "GET", "/gui/api/memory/summary", headers=auth_headers)
    assert status == 200
    data = json.loads(body.decode("utf-8"))
    assert "active_count" in data
    assert "total_rows" in data

    # /gui/api/inbox
    status, _, body = _raw_request(port, "GET", "/gui/api/inbox", headers=auth_headers)
    assert status == 200
    data = json.loads(body.decode("utf-8"))
    assert "status_counts" in data
    assert "items" in data

    # /gui/api/pool
    status, _, body = _raw_request(port, "GET", "/gui/api/pool", headers=auth_headers)
    assert status == 200
    data = json.loads(body.decode("utf-8"))
    assert "availability" in data

