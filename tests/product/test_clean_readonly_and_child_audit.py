"""Tests for clean read-only ACP mode, child tool audit JSONL, and capability canonical_id telemetry."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import Any

from agent_mesh.acp_client import AcpClient
from agent_mesh.acp_contract_guard import AcpContractGuard
from agent_mesh.acp_pipeline_orchestrator import WarmAcpDispatcher
from agent_mesh.agent_profiles import get_profile_by_id
from agent_mesh.guardian import worker_env
from agent_mesh.session_pool import AcpSessionPool
from agent_mesh.worker_telemetry import WorkerRun


def test_worker_env_preserves_clean_readonly_marker() -> None:
    filtered = worker_env(
        {
            "ROUTER_ACP_CLEAN_READONLY": "1",
            "ROUTER_SECRET_SHOULD_STRIP": "nope",
            "PATH": "C:\\Windows",
        }
    )
    assert filtered.get("ROUTER_ACP_CLEAN_READONLY") == "1"
    assert "ROUTER_SECRET_SHOULD_STRIP" not in filtered
    assert filtered.get("PATH") == "C:\\Windows"


class _CleanAuditClient:
    _initialized = True
    last_session_modes: Any = None
    active_mode: Any = None

    def __init__(self, key: Any) -> None:
        self.key = key
        self.session_id: str | None = None
        self.audit_bound: dict[str, Any] | None = None
        self.cleared = False

    def start(self) -> None:
        pass

    def initialize(self, **kwargs: Any) -> None:
        pass

    def set_turn_audit_context(
        self,
        *,
        task_id: str | None = None,
        correlation_id: str | None = None,
        audit_log_path: Path | None = None,
    ) -> None:
        self.audit_bound = {
            "task_id": task_id,
            "correlation_id": correlation_id,
            "audit_log_path": audit_log_path,
        }

    def clear_turn_audit_context(self) -> None:
        self.cleared = True

    def new_session(self, **kwargs: Any) -> None:
        self.session_id = "sid-clean-01"

    def close(self) -> dict[str, Any]:
        return {"cleanup_state": "verified", "complete_tree": True}

    def prompt(self, prompt: str, *, on_update: Any = None, **kwargs: Any) -> dict[str, Any]:
        if on_update is not None:
            on_update({"update": {"sessionUpdate": "agent_message_chunk", "content": {"text": "ok"}}})
        return {
            "stopReason": "end_turn",
            "response_text": "ok",
            "session_id": self.session_id,
            "updates_count": 1,
        }


def test_warm_dispatcher_sets_clean_policy_and_touches_audit_log(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    state = tmp_path / "state"
    created: list[_CleanAuditClient] = []

    def factory(key: Any) -> _CleanAuditClient:
        c = _CleanAuditClient(key)
        created.append(c)
        return c

    pool = AcpSessionPool(
        state_dir=state / "pool",
        client_factory=factory,
        fail_closed_on_quarantined_key=True,
    )
    guard = AcpContractGuard(
        pool=pool,
        state_dir=state,
        repo_root=ws,
        native_allowlist=["codex_acp"],
        single_agent_pilot=False,
        supported_operations={"codex_acp": frozenset({"start"})},
    )
    dispatcher = WarmAcpDispatcher(state_dir=state, workspace=ws, guard=guard)
    try:
        out = dispatcher.dispatch(
            task_id="clean-audit-1",
            prompt="ping",
            profile="codex_acp",
            read_only=True,
            fallback_profiles=[],
        )
        assert out["status"] == "ok"
        assert "clean=1" in created[0].key.policy_digest.split(":")
        audit_file = state / "acp_child_tool_audit.jsonl"
        assert audit_file.is_file()
        assert created[0].audit_bound is not None
        assert created[0].audit_bound["task_id"] == "clean-audit-1"
        assert created[0].cleared is True
    finally:
        dispatcher.shutdown()


def test_child_tool_audit_log_format_matches_pool_probe_governance(tmp_path: Path) -> None:
    audit_path = tmp_path / "acp_child_tool_audit.jsonl"
    client = AcpClient(
        profile=get_profile_by_id("qwen_acp"),
        run_dir=tmp_path / "run",
        workspace=tmp_path,
        clean_read_only=True,
    )
    client.set_turn_audit_context(
        task_id="probe-match-1",
        correlation_id="probe-match-1",
        audit_log_path=audit_path,
    )
    client._record_client_callback(
        {
            "id": 7,
            "method": "session/request_permission",
            "params": {"toolCall": {"_meta": {"toolName": "read_file"}}},
        },
        {"jsonrpc": "2.0", "id": 7, "result": {"outcome": {"outcome": "selected", "optionId": "reject_once"}}},
    )
    client.clear_turn_audit_context()

    rows = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(rows) == 1
    row = rows[0]
    assert row["task_id"] == "probe-match-1"
    assert row["correlation_id"] == "probe-match-1"
    assert row["profile_id"] == "qwen_acp"
    assert row["tool_name"] == "read_file"
    assert row["decision"] == "deny"

    probe_path = Path(r"C:\Users\Virpl\Claude\Projects\1\Mesh-CLI-Pool-Tests\pool_probe.py")
    if probe_path.is_file():
        spec = importlib.util.spec_from_file_location("pool_probe_check", probe_path)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        class _Log:
            def event(self, *_a: Any, **_kw: Any) -> None:
                pass

        assert mod.governance(audit_path, {"probe-other"}, _Log()) == "NO_LINKED_EVENTS"
        assert mod.governance(audit_path, {"probe-match-1"}, _Log()) == "REVIEW_EXTERNAL_EVENTS"


def test_worker_telemetry_records_capability_canonical_id(tmp_path: Path) -> None:
    run = WorkerRun(agents=frozenset())
    run.finish(
        tmp_path,
        "task-cap-1",
        {"skill": "code.universal.search", "capability": "code.universal.search"},
        "raw",
        {"status": {"state": "completed"}, "outcome": "completed", "cli_exit": 0},
        {"status": "ok"},
        None,
        modular=True,
    )
    lines = (tmp_path / "bus_worker_runs.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    row = json.loads(lines[0])
    assert row["worker"] == "capability"
    assert row["extra"]["canonical_id"] == "code.universal.search"
