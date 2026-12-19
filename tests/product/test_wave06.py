"""Regression targets for router-agent-mesh 267a18d. Run from repository root with python -m pytest."""

import json

import pytest

from agent_mesh.a2a_mk4_gateway import MK4A2AGateway
from agent_mesh.bus_config import ScopedTokenRegistry
from agent_mesh.codex_message_board_mcp import CodexMessageBoard
from agent_mesh.router_bus_mcp import RouterBusMcpServer


def test_reviewer_reports_failure(tmp_path):
    gw = MK4A2AGateway(
        None,
        repo_root=tmp_path,
        state_dir=tmp_path / "state",
        token_registry=ScopedTokenRegistry({"operator": "op"}),
    )
    rejection = dict(
        status="ok", verdict="fail", defects=[{"id": "D1", "severity": "HIGH"}], summary="reject"
    )
    gw.acp_dispatcher = lambda req: dict(status="ok", output=json.dumps(rejection), exitCode=0)
    out = gw.execute_pipeline_run_skill(
        dict(
            pipeline="acp_feedback_review",
            profiles=["qwen_acp", "claude_acp"],
            prompt="Audit",
            cwd=str(tmp_path),
        )
    )
    assert len(out["defects"]) == 2 and not out["approved"]
    assert out["verdict"] != "pass"


def send(tmp_path, result):
    requests = []

    def post(rpc):
        requests.append(rpc)
        return {"jsonrpc": "2.0", "id": rpc["id"], "result": result}

    bus = RouterBusMcpServer(
        board=CodexMessageBoard(tmp_path / "board.db"),
        token_registry=ScopedTokenRegistry({"operator": "op"}),
        require_auth=True,
        transport_fn=post,
        modular_mcp_tools=True,
    )
    bus._view = "orchestrator"
    resp = bus.handle_rpc(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "mesh_batch_invoke",
                "arguments": {"calls": [{"canonical_id": "code.ast.search", "arguments": {"query": "test"}}]},
            },
        },
        authorization="Bearer op",
    )
    assert requests[0]["method"] == "mesh.invoke"
    return json.loads(resp["result"]["content"][0]["text"])


def test_failed_task_in_batch(tmp_path):
    out = send(tmp_path, dict(id="demo", status={"state": "failed"}))
    assert out["ok_count"] == 0 and out["error_count"] == 1


def test_one_copy_in_batch(tmp_path):
    data = {"value": "UNIQUE_TEST_MARKER"}
    out = send(
        tmp_path,
        dict(
            id="demo",
            status={"state": "completed"},
            tool_result=data,
            artifacts=[{"name": "mk4_bus_artifact", "parts": [{"kind": "data", "data": data}]}],
        ),
    )
    assert json.dumps(out).count("UNIQUE_TEST_MARKER") == 1


@pytest.mark.parametrize(
    "second, verdict",
    [
        ('{"status":"ok","verdict":"pass","defects":[]}', "pass"),
        ('{"status":"ok","verdict":"changes_requested","defects":[]}', "changes_requested"),
        ('{"status":"ok","verdict":"pass","defects":[{"id":"D1"}]}', "changes_requested"),
        ('{"status":"ok","verdict":"fail","verdict":"pass","defects":[]}', "changes_requested"),
        ('{"status":"ok","verdict":"pass"}', "changes_requested"),
        ("timeout", "changes_requested"),
        ("", "changes_requested"),
        (json.dumps(dict(status="ok", summary="x" * 4000, verdict="fail", defects=[{"id": "A"}])), "fail"),
    ],
)
def test_review_consensus(tmp_path, second, verdict):
    gw = MK4A2AGateway(
        None,
        repo_root=tmp_path,
        state_dir=tmp_path / "state",
        token_registry=ScopedTokenRegistry({"operator": "op"}),
    )

    def dispatch(req):
        if req["profile_id"] == "claude_acp":
            if second == "timeout":
                raise TimeoutError()
            return dict(output=second, exitCode=0)
        return dict(output=json.dumps(dict(status="ok", verdict="pass", defects=[])), exitCode=0)

    gw.acp_dispatcher = dispatch
    result = gw.execute_pipeline_run_skill(
        dict(
            pipeline="acp_feedback_review",
            profiles=["codex_acp", "claude_acp"],
            prompt="audit",
            cwd=str(tmp_path),
        )
    )
    assert result["verdict"] == verdict
    assert result["approved"] is (verdict == "pass")
    assert result["summary"].startswith("verdict=" + verdict)


def test_mixed_and_prevalidation(tmp_path):
    answers = iter(
        [
            {"result": {"status": {"state": "completed"}}},
            {"result": {"status": {"state": "failed"}}},
            {"result": {"status": {"state": "working"}}},
            {"error": {"code": -1}},
            None,
            {"result": {"status": {"state": "completed"}, "tool_result": {"exitCode": 1}}},
        ]
    )
    seen = []

    def transport(rpc):
        seen.append(rpc)
        value = next(answers)
        if value is None:
            raise TimeoutError()
        return value

    bus = RouterBusMcpServer(
        board=CodexMessageBoard(tmp_path / "board.db"),
        token_registry=ScopedTokenRegistry({"operator": "op"}),
        require_auth=True,
        transport_fn=transport,
        modular_mcp_tools=True,
    )

    def run(calls):
        return bus.handle_rpc(
            {
                "method": "tools/call",
                "id": 1,
                "params": {"name": "mesh_batch_invoke", "arguments": {"calls": calls}},
            },
            authorization="Bearer op",
        )["result"]

    valid = {"canonical_id": "code.ast.search", "arguments": {}}
    assert run([valid, {}])["isError"] and not seen
    out = json.loads(run([valid] * 6)["content"][0]["text"])
    assert [out[k + "_count"] for k in ("ok", "error", "pending", "unknown")] == [1, 3, 1, 1]
    assert len(seen) == 6 and len(out["results"]) == 6


def test_nested_bridge():
    from agent_mesh.mcp_view import bridge_response, success

    value = {"value": "UNIQUE_TEST_MARKER"}
    task = dict(
        tool_result=value,
        artifacts=[
            dict(name="mk4_bus_artifact", parts=[dict(kind="data", data={"tool_result": value, "extra": 2})])
        ],
    )
    batch = {"ok_count": 1, "results": [{"result": {"pending_ids": [], "tasks": [{"result": task}]}}]}
    full = {"result": success(batch, "full")}
    for view in ["worker", "reviewer", "minimal", "orchestrator", "agent", "structured"]:
        result = bridge_response("tools/call", full, view, set())["result"]
        data = (
            result["structuredContent"] if view == "structured" else json.loads(result["content"][0]["text"])
        )
        nested = data["results"][0]["result"]["tasks"][0]["result"]
        assert nested["artifacts"][0]["parts"][0]["data"] == {
            "tool_result": {"$ref": "#/results/0/result/tasks/0/result/tool_result"},
            "extra": 2,
        }
        assert json.dumps(result).count("UNIQUE_TEST_MARKER") == 1
    assert json.dumps(full).count("UNIQUE_TEST_MARKER") == 4


def test_profile_subsets(tmp_path):
    from test_wave1_orchestrator_ergonomics import _operator_bus
    from test_stage2_discovery_and_eager import _make_hook, _sample_catalog
    from agent_mesh.mcp_view import bridge_response

    gw = MK4A2AGateway(
        None,
        repo_root=tmp_path,
        state_dir=tmp_path / "state",
        token_registry=ScopedTokenRegistry({"operator": "op"}),
    )
    gw.contract_hook = _make_hook(tmp_path, _sample_catalog())

    def listing(view):
        return _operator_bus(tmp_path, gw, view=view).handle_rpc(
            {"method": "tools/list", "id": 1, "params": {}}, authorization="Bearer op"
        )

    full = listing("full")
    for mode, count in [("full", 21), ("minimal", 5), ("worker", 8), ("reviewer", 8), ("orchestrator", 15)]:
        tools = listing(mode)["result"]["tools"]
        print(mode, len(tools), len(json.dumps(tools, ensure_ascii=False, separators=(",", ":")).encode()))
        assert (
            len(tools) == count
            and tools == bridge_response("tools/list", full, mode, set())["result"]["tools"]
        )
    pinned = bridge_response("tools/list", full, "minimal", {"code.ast.search", "absent"})["result"]
    assert pinned["count"] == 6 and "router_ast_search" in {x["name"] for x in pinned["tools"]}


def test_profile_validation_before_first_dispatch(tmp_path):
    gw = MK4A2AGateway(
        None,
        repo_root=tmp_path,
        state_dir=tmp_path / "state",
        token_registry=ScopedTokenRegistry({"operator": "op"}),
    )
    calls = []
    gw.acp_dispatcher = lambda req: calls.append(req)
    for profiles in [[], ["qwen_acp", "qwen_acp"], ["qwen_acp", "unknown"]]:
        with pytest.raises(ValueError):
            gw.execute_pipeline_run_skill(
                dict(pipeline="acp_feedback_review", profiles=profiles, prompt="audit", cwd=str(tmp_path))
            )
    assert not calls


def test_reviewer_does_not_gain_operator_rights(tmp_path):
    from test_wave1_orchestrator_ergonomics import _operator_bus
    from test_stage2_discovery_and_eager import _make_hook, _sample_catalog

    gw = MK4A2AGateway(
        None,
        repo_root=tmp_path,
        state_dir=tmp_path / "state",
        token_registry=ScopedTokenRegistry({"reviewer": "rv", "operator": "op"}),
    )
    gw.contract_hook = _make_hook(tmp_path, _sample_catalog())
    bus = _operator_bus(tmp_path, gw, view="orchestrator")
    bus._pins = {"mesh_batch_invoke", "acp_dispatch"}
    resp = bus.handle_rpc({"method": "tools/list", "id": 1, "params": {}}, authorization="Bearer rv")
    names = {item["name"] for item in resp["result"]["tools"]}
    assert "board_summary" in names
    assert not names & {"mesh_batch_invoke", "acp_dispatch", "mesh_pipeline_run", "cancel_task"}


def test_acp_turn_failed_includes_timeout_and_telemetry_diagnostics(tmp_path):
    from types import SimpleNamespace
    from agent_mesh.acp_pipeline_orchestrator import WarmAcpDispatcher

    fake_result = SimpleNamespace(
        ok=False,
        session_id="sess-timeout-1",
        stop_reason="error",
        elapsed_s=179.8,
        updates_count=56,
        tool_call_errors=[{"title": "Bash", "error": "SECRET_SENTINEL_12345"}],
    )
    fake_guard = SimpleNamespace(execute_turn=lambda req, **kw: fake_result)
    disp = WarmAcpDispatcher(guard=fake_guard, workspace=tmp_path, state_dir=tmp_path / "state")
    with pytest.raises(RuntimeError) as exc_info:
        disp.dispatch(
            task_id="diag-timeout-1",
            prompt="review",
            profile="claude_acp",
            read_only=True,
            fallback_profiles=[],
            deadline_s=180.0,
        )
    msg = str(exc_info.value)
    assert msg.startswith("ACP turn failed (error) [")
    assert "elapsed=179.8s/180s" in msg
    assert "updates=56" in msg
    assert "near_deadline" in msg
    assert "tool_errors=1" in msg
    assert "SECRET_SENTINEL_12345" not in msg


def test_acp_artifact_path_concurrent_mkdir_race(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    errors = []
    for i in range(100):
        state_dir = tmp_path / f"state_{i}"
        gw = MK4A2AGateway(
            None,
            repo_root=tmp_path,
            state_dir=state_dir,
            token_registry=ScopedTokenRegistry({"operator": "op"}),
        )

        def _make_one(task_id: str):
            out = gw._acp_artifact_path(task_id)
            out.parent.mkdir(parents=True, exist_ok=True)
            return out

        with ThreadPoolExecutor(max_workers=2) as pool:
            try:
                paths = list(pool.map(_make_one, ["pipe-1234567890ab-codex_acp", "pipe-1234567890ab-claude_acp"]))
            except Exception as exc:
                errors.append((i, repr(exc)))
                continue
        expected_base = (state_dir / "artifacts" / "tasks").resolve()
        for p in paths:
            assert p.resolve().is_relative_to(expected_base)
    assert errors == []


def test_acp_artifact_path_rejects_symlink_escape(tmp_path):
    from agent_mesh.qwen_shell_transport import QwenTransportError

    outside = tmp_path / "outside"
    outside.mkdir()
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    link = state_dir / "artifacts"
    try:
        link.symlink_to(outside, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"symlinks unavailable: {exc}")

    gw = MK4A2AGateway(
        None,
        repo_root=tmp_path,
        state_dir=state_dir,
        token_registry=ScopedTokenRegistry({"operator": "op"}),
    )
    with pytest.raises(QwenTransportError, match="artifact path escapes the state directory"):
        gw._acp_artifact_path("pipe-escape-1")
