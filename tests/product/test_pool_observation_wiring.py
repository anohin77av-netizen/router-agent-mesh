"""Verify WarmAcpDispatcher publishes live pool observations via PoolObservationPublisher."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agent_mesh.acp_contract_guard import AcpContractGuard
from agent_mesh.acp_pipeline_orchestrator import WarmAcpDispatcher
from agent_mesh.observer_runtime import PoolObservationReader
from agent_mesh.session_pool import AcpSessionPool


class _FakeClient:
    _initialized = True
    session_id: str | None = None
    last_session_modes: Any = None
    active_mode: Any = None

    def __init__(self, key: Any) -> None:
        self.key = key

    def start(self) -> None:
        pass

    def initialize(self, **kwargs: Any) -> None:
        pass

    def new_session(self, **kwargs: Any) -> None:
        self.session_id = "sid-obs-01"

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


def test_warm_dispatcher_publishes_live_pool_snapshot_and_finalizes_on_shutdown(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    state = tmp_path / "state"
    pool = AcpSessionPool(
        state_dir=state / "pool",
        client_factory=_FakeClient,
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
        assert dispatcher.pool_publisher is not None
        out = dispatcher.dispatch(
            task_id="obs-wiring-01",
            prompt="hello",
            profile="codex_acp",
            read_only=True,
            fallback_profiles=[],
        )
        assert out["status"] == "ok"
        obs = PoolObservationReader.read_latest_pool(state)
        assert obs["availability"] == "available"
        assert obs["slot_count"] >= 1
        assert len(obs["slots"]) >= 1
        target_file = dispatcher.pool_publisher.target_file
    finally:
        dispatcher.shutdown()

    final_payload = json.loads(target_file.read_text(encoding="utf-8"))
    assert final_payload["is_final"] is True
    assert final_payload["status"] == "shutdown"
