"""Regression tests for P0 warm ACP session isolation and P1 session_open ledger acceptance."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from agent_mesh.acp_contract_guard import AcpContractGuard
from agent_mesh.acp_pipeline_orchestrator import WarmAcpDispatcher
from agent_mesh.authority_bridge import MeshV7AuthorityBridge
from agent_mesh.contracts.capability_catalog import CapabilityCatalog
from agent_mesh.contracts.execution_contracts import AuthorityMode
from agent_mesh.gateway_contract_hook import GatewayContractHook
from agent_mesh.session_pool import AcpSessionPool
from agent_mesh.storage.ledger_init import ExecutionLedgerStore
from tests.product.test_hooks_scope_discovery import _make_catalog


class _TrackingWarmClient:
    instances: list[_TrackingWarmClient] = []
    _initialized = True
    last_session_modes: Any = None
    active_mode: Any = None

    def __init__(self, key: Any) -> None:
        self.key = key
        self.session_id: str | None = None
        self.new_session_calls = 0
        self.load_session_calls = 0
        self.resume_session_calls = 0
        self.history: list[str] = []
        self.instances.append(self)

    def start(self) -> None:
        pass

    def initialize(self, **kwargs: Any) -> None:
        pass

    def supports_session_operation(self, op: str, timeout_s: float = 5.0) -> bool:
        return op in {"resume", "load"}

    def new_session(self, **kwargs: Any) -> None:
        self.new_session_calls += 1
        self.session_id = f"sid-{self.new_session_calls}"
        self.history = []

    def resume_session(self, session_id: str, **kwargs: Any) -> None:
        self.resume_session_calls += 1
        self.session_id = session_id

    def load_session(self, session_id: str, **kwargs: Any) -> None:
        self.load_session_calls += 1
        self.session_id = session_id

    def close(self) -> dict[str, Any]:
        return {"cleanup_state": "verified", "complete_tree": True}

    def prompt(self, prompt: str, *, on_update: Any = None, **kwargs: Any) -> dict[str, Any]:
        self.history.append(prompt)
        reply = f"{self.session_id}:count={len(self.history)}"
        if on_update is not None:
            on_update({"update": {"sessionUpdate": "agent_message_chunk", "content": {"text": reply}}})
        return {
            "stopReason": "end_turn",
            "response_text": reply,
            "session_id": self.session_id,
            "updates_count": 1,
        }


def test_p0_independent_start_creates_fresh_session_on_warm_client(tmp_path: Path) -> None:
    _TrackingWarmClient.instances.clear()
    ws = tmp_path / "ws"
    ws.mkdir()
    state = tmp_path / "state"
    pool = AcpSessionPool(
        state_dir=state / "pool",
        client_factory=_TrackingWarmClient,
        fail_closed_on_quarantined_key=True,
    )
    guard = AcpContractGuard(
        pool=pool,
        state_dir=state,
        repo_root=ws,
        native_allowlist=["qwen_acp"],
        single_agent_pilot=False,
        supported_operations={"qwen_acp": frozenset({"start", "resume"})},
    )
    dispatcher = WarmAcpDispatcher(state_dir=state, workspace=ws, guard=guard)
    try:
        out1 = dispatcher.dispatch(
            task_id="iso-start-1",
            prompt="remember SECRET-1",
            profile="qwen_acp",
            read_only=True,
            operation="start",
            fallback_profiles=[],
        )
        out2 = dispatcher.dispatch(
            task_id="iso-start-2",
            prompt="what was SECRET?",
            profile="qwen_acp",
            read_only=True,
            operation="start",
            fallback_profiles=[],
        )
        sid1 = out1["data"]["session_id"]
        sid2 = out2["data"]["session_id"]
        assert len(_TrackingWarmClient.instances) == 1
        client = _TrackingWarmClient.instances[0]
        assert client.new_session_calls == 2
        assert sid1 != sid2
        assert (state / "artifacts" / "tasks" / "iso-start-2" / "raw_output.md").read_text(
            encoding="utf-8"
        ) == f"{sid2}:count=1"

        out3 = dispatcher.dispatch(
            task_id="iso-resume-3",
            prompt="continue",
            profile="qwen_acp",
            read_only=True,
            operation="resume",
            session_id=sid2,
            fallback_profiles=[],
        )
        assert out3["data"]["session_id"] == sid2
        assert client.new_session_calls == 2
        assert (state / "artifacts" / "tasks" / "iso-resume-3" / "raw_output.md").read_text(
            encoding="utf-8"
        ) == f"{sid2}:count=2"
    finally:
        dispatcher.shutdown()


def _run_hook_case(
    tmp_path: Path,
    *,
    task_id: str,
    skill: str,
    exit_code: int,
    cleanup_state: str = "session_open",
    cancel_requested: bool = False,
) -> str:
    repo = tmp_path / f"repo_{task_id}"
    repo.mkdir()
    ledger = ExecutionLedgerStore(state_dir=tmp_path / f"state_{task_id}", repo_root=repo, auto_init=True)
    hook = GatewayContractHook(
        catalog=_make_catalog(),
        authority_bridge=MeshV7AuthorityBridge(mode=AuthorityMode.SHADOW),
        ledger=ledger,
        reconcile_on_startup=False,
    )
    payload = {"skill": skill, "prompt": "hi"}
    digest = hashlib.sha256(task_id.encode("utf-8")).hexdigest()
    ctx = hook.before_dispatch(
        task_id=task_id,
        payload=payload,
        metadata={},
        request_sha256=digest,
        canonical_payload_bytes=len(task_id),
        role="operator",
        scopes=["read"],
        caller="test",
        hop_depth=0,
    )
    res = hook.after_dispatch(
        ctx,
        gateway_record={"cancel_requested": cancel_requested, "outcome": "completed" if exit_code == 0 else "failed"},
        result_data={
            "exitCode": exit_code,
            "status": "ok" if exit_code == 0 else "error",
            "execution": {"complete_tree": False, "cleanup_state": cleanup_state, "outcome": "completed"},
        },
        error=None,
    )
    assert res is not None
    return res.task_state


def test_p1_warm_acp_session_open_accepted_while_errors_remain_guarded(tmp_path: Path) -> None:
    assert _run_hook_case(tmp_path, task_id="acp-ok", skill="delegate_acp_session", exit_code=0) == "ACCEPTED"
    assert _run_hook_case(tmp_path, task_id="pipe-ok", skill="mesh_pipeline_run", exit_code=0) == "ACCEPTED"
    assert (
        _run_hook_case(tmp_path, task_id="acp-cancel", skill="delegate_acp_session", exit_code=0, cancel_requested=True)
        == "STOP_UNKNOWN_HOLD"
    )
    assert _run_hook_case(tmp_path, task_id="acp-err", skill="delegate_acp_session", exit_code=1) == "FAILED"
    assert (
        _run_hook_case(tmp_path, task_id="non-acp", skill="delegate_cli_agent", exit_code=0) == "QUARANTINED"
    )
