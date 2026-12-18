"""Tests for Wave 3 Auto-Board Projector, GUI Board/Forum/StageKit/Worktree APIs, and GUI-02 board_post."""

from __future__ import annotations

import http.client
import json
from urllib.parse import urlsplit

from agent_mesh.a2a_mk4_gateway import MK4A2AGateway
from agent_mesh.board_projector import project_board_event
from agent_mesh.bus_config import ScopedTokenRegistry
from agent_mesh.codex_message_board_mcp import CodexMessageBoard
from agent_mesh.gui_server import DEFAULT_SESSION_TTL_S, MeshGuiServerHandle
from agent_mesh.operator_service import GuiOperatorService
from agent_mesh.stage_kit_board import StageKitBoard


def _req(host: str, port: int, method: str, path: str, body: dict | None = None, headers: dict | None = None):
    conn = http.client.HTTPConnection(host, port, timeout=5)
    hdrs = {"Host": f"{host}:{port}", "Origin": f"http://{host}:{port}", **(headers or {})}
    raw = None
    if body is not None:
        raw = json.dumps(body).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
        hdrs["Content-Length"] = str(len(raw))
    conn.request(method, path, body=raw, headers=hdrs)
    resp = conn.getresponse()
    data = resp.read().decode("utf-8")
    return resp.status, dict(resp.getheaders()), (json.loads(data) if data else {})


def test_board_projector_redacts_and_gui_reads_board_forum_stage_worktrees(tmp_path):
    ws = tmp_path / "workspace"
    st = tmp_path / "state"
    ws.mkdir()
    st.mkdir()
    (ws / ".worktrees" / "T_demo").mkdir(parents=True)

    canary = "sk-" + "wave3canaryvalue123456"
    ok = project_board_event(
        st,
        channel="desktop:author",
        sender="desktop:qwen",
        role="worker",
        summary=f"[qwen->worktree] staged mod.py key={canary}",
        tags=["desktop", "qwen"],
    )
    assert ok is True

    sk = StageKitBoard(st / "stage_kits.sqlite3")
    sk.assign("codex_acp", "t1", "verify_cli", valid_kits={"verify_cli": ["code.tests.run"]}, expected_rev=0, actor="op")

    obs_tok = "obs-wave3-credential-value"
    op_tok = "op-wave3-credential-value"
    obs_file = tmp_path / "observer.token"
    op_file = tmp_path / "operator.token"
    obs_file.write_text(obs_tok, encoding="utf-8")
    op_file.write_text(op_tok, encoding="utf-8")

    svc = GuiOperatorService(workspace=ws, state_dir=st, profiles={})
    handle = MeshGuiServerHandle(
        workspace=ws,
        state_dir=st,
        token_file=obs_file,
        host="127.0.0.1",
        port=0,
        session_ttl_s=DEFAULT_SESSION_TTL_S,
        enable_operator=True,
        operator_token_file=op_file,
        operator_service=svc,
    )
    url = handle.start_in_background()
    parsed = urlsplit(url)
    host, port = parsed.hostname or "127.0.0.1", parsed.port or 80

    try:
        st_l, hdrs, _ = _req(host, port, "POST", "/gui/operator/session", {"token": op_tok})
        assert st_l == 200
        cookie = hdrs.get("Set-Cookie") or hdrs.get("set-cookie")
        cookie_kv = cookie.split(";", 1)[0]

        st_status, _, status_body = _req(host, port, "GET", "/gui/operator/status", headers={"Cookie": cookie_kv})
        assert st_status == 200 and status_body["authenticated"] is True
        csrf = status_body["csrf"]

        st_b, _, board = _req(host, port, "GET", "/gui/api/board", headers={"Cookie": cookie_kv})
        assert st_b == 200 and board["availability"] == "available"
        assert "wave3canaryvalue" not in board["items"][0]["summary"]

        st_s, _, kits = _req(host, port, "GET", "/gui/api/stage-kits", headers={"Cookie": cookie_kv})
        assert st_s == 200 and kits["assignments"][0]["kit"] == "verify_cli"

        st_f, _, forum = _req(host, port, "GET", "/gui/api/forum", headers={"Cookie": cookie_kv})
        assert st_f == 200 and forum["supported"] is True

        st_w, _, wts = _req(host, port, "GET", "/gui/api/worktrees", headers={"Cookie": cookie_kv})
        assert st_w == 200 and wts["worktrees"][0]["name"] == "T_demo"

        prep_st, _, prep = _req(
            host,
            port,
            "POST",
            "/gui/operator/prepare",
            {"request_id": "req-dir-1", "action": "board_post", "payload": {"summary": "Focus on edge cases"}},
            headers={"Cookie": cookie_kv, "X-Mesh-CSRF": csrf},
        )
        assert prep_st == 200
        comm_st, _, comm = _req(
            host,
            port,
            "POST",
            "/gui/operator/commit",
            {
                "request_id": "req-dir-1",
                "action": "board_post",
                "payload": {"summary": "Focus on edge cases"},
                "confirmation": prep["confirmation"],
            },
            headers={"Cookie": cookie_kv, "X-Mesh-CSRF": csrf},
        )
        assert comm_st == 200 and comm["channel"] == "user:directives"

        _, _, board2 = _req(host, port, "GET", "/gui/api/board?channel=user:directives", headers={"Cookie": cookie_kv})
        assert len(board2["items"]) == 1 and board2["items"][0]["summary"] == "Focus on edge cases"
    finally:
        handle.close()


def test_acp_gateway_projects_board_event(tmp_path):
    st = tmp_path / "state"
    reg = ScopedTokenRegistry({"operator": "op-tok"})
    gw = MK4A2AGateway(None, repo_root=tmp_path, state_dir=st, token_registry=reg)
    gw.acp_dispatcher = lambda req: {"status": "ok", "output": "passed all checks", "exitCode": 0}
    resp = gw.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "message/send",
            "params": {
                "id": "task-proj-1",
                "message": {"role": "user", "parts": [{"kind": "data", "data": {"skill": "delegate_acp_session", "profile_id": "codex_acp", "prompt": "verify"}}]},
            },
        },
        authorization="Bearer op-tok",
    )
    assert resp["result"]["status"]["state"] == "completed"
    msgs = CodexMessageBoard(st / "message_board.sqlite3").read(channel="cli:verify")
    assert len(msgs) == 1 and "[codex_acp] completed" in msgs[0]["summary"]
