"""The gateway must preserve provider evidence and its durable attempt identity."""
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

from agent_mesh.a2a_mk4_gateway import MK4A2AGateway
from agent_mesh.transport_result import QwenTransportResult


class EvidenceProvider:
    def __init__(self, execution):
        self.execution = execution
        self.attempt = None

    def execute(self, argv, *, cwd, deadline_s, attempt=None):
        self.attempt = attempt
        return QwenTransportResult(0, b"ok", b"", self.execution)


def send(gateway, tmp_path):
    token = gateway.token_registry.get_token_for_role("operator")
    return gateway.handle_jsonrpc(
        {"jsonrpc": "2.0", "id": 1, "method": "tasks/send", "params": {
            "id": "evidence-task", "data": {
                "skill": "exec_argv", "argv": ["python", "--version"], "cwd": str(tmp_path)
            }
        }}, authorization=f"Bearer {token}"
    )["result"]


def test_gateway_forwards_the_exact_durable_attempt(tmp_path: Path):
    provider = EvidenceProvider({"complete_tree": True, "cleanup_state": "verified", "outcome": "completed", "marker": "retained"})
    gateway = MK4A2AGateway(provider, repo_root=tmp_path, state_dir=tmp_path / "state", allow_custom_argv=True)
    task = send(gateway, tmp_path)
    assert provider.attempt is not None
    assert provider.attempt == task["attempt"]
    assert task["artifacts"][0]["parts"][0]["data"]["execution"]["marker"] == "retained"
    assert task["cleanup_state"] == "verified"


@pytest.mark.parametrize("cancel_after_delegate", [False, True])
def test_isolated_phases_share_parent_context(tmp_path, monkeypatch, cancel_after_delegate):
    calls = []

    class Provider:
        def execute(self, argv, **kwargs):
            calls.append(kwargs)
            kwargs["on_started"](99999999, 1)
            if len(calls) == 1 and cancel_after_delegate:
                kwargs["cancel_event"].set()
            return QwenTransportResult(0, b"ok", b"", {
                "complete_tree": True, "cleanup_state": "verified",
                "outcome": "completed", "phase": len(calls),
            })

    gateway = MK4A2AGateway(
        Provider(), repo_root=tmp_path, state_dir=tmp_path / "state", allow_custom_argv=True,
    )
    monkeypatch.setattr(gateway.worktree_mgr, "create_task_worktree", lambda **kw: SimpleNamespace(path=tmp_path))
    monkeypatch.setattr(gateway.worktree_mgr, "capture_diff_artifact", lambda wt: {})
    token = gateway.token_registry.get_token_for_role("operator")
    reply = gateway.handle_jsonrpc(
        {"jsonrpc": "2.0", "id": 1, "method": "tasks/send", "params": {
            "id": "isolated-task", "data": {
                "skill": "isolated_worktree_task", "agent": "qwen", "prompt": "test",
                "verify_argv": ["python", "--version"],
            },
        }},
        authorization=f"Bearer {token}",
    )

    assert len(calls) == (1 if cancel_after_delegate else 2)
    for call in calls:
        assert call["cancel_event"] is calls[0]["cancel_event"]
        assert "ROUTER_BUS_HOP" in call["extra_env"]
        assert "ROUTER_BUS_HOP" in call["drop_env"]
    assert reply["result"]["attempt"] == calls[0]["attempt"]
    if not cancel_after_delegate:
        assert calls[0]["attempt"]["nonce"] != calls[1]["attempt"]["nonce"]
        assert reply["result"]["outcome"] == "completed"
        execution = reply["result"]["artifacts"][0]["parts"][0]["data"]["execution"]
        assert execution["phase"] == 2
    assert not gateway._cancel_events
    assert not gateway._stop_locks
    assert not gateway._verification_attempts


@pytest.mark.parametrize("kill_succeeds", [True, False])
def test_cancel_during_isolated_verify_argv(tmp_path, monkeypatch, kill_succeeds):
    phase_two = (4243, 2)
    live = {phase_two}
    kills = []
    canceled = []
    verified = {"outcome": "completed", "complete_tree": True, "cleanup_state": "verified"}

    def kill(pid, create_time):
        identity = (pid, create_time)
        kills.append(identity)
        if kill_succeeds:
            live.remove(identity)
        return kill_succeeds

    class Provider:
        def execute(self, argv, *, on_started, **kwargs):
            if argv != ["python", "--version"]:
                on_started(4242, 1)
                return QwenTransportResult(0, b"ok", b"", verified)
            on_started(*phase_two)
            canceled.append(rpc("tasks/cancel"))
            assert kwargs["cancel_event"].is_set()
            return QwenTransportResult(1, b"", b"", {})

    gateway = MK4A2AGateway(
        Provider(), repo_root=tmp_path, state_dir=tmp_path / "state", allow_custom_argv=True,
    )
    monkeypatch.setattr(gateway.worktree_mgr, "create_task_worktree", lambda **kw: SimpleNamespace(path=tmp_path))
    monkeypatch.setattr(gateway.worktree_mgr, "capture_diff_artifact", lambda wt: {})
    monkeypatch.setattr("agent_mesh.a2a_mk4_gateway.snapshot_process_tree", lambda pid: list(live))
    monkeypatch.setattr("agent_mesh.a2a_mk4_gateway.kill_verified_process_tree", kill)
    monkeypatch.setattr("agent_mesh.a2a_mk4_gateway.is_same_live_process", lambda pid, ct: (pid, ct) in live)
    manager = gateway.task_service.execution_manager
    collect = manager.collect
    requested = []
    request_cancel = manager.request_cancel

    def track_cancel(attempt):
        requested.append(attempt)
        request_cancel(attempt)

    def collect_with_phase_one_proof(attempt, **kwargs):
        if attempt not in gateway._verification_attempts.values():
            return QwenTransportResult(0, b"", b"", verified)
        return collect(attempt, **kwargs)

    monkeypatch.setattr(manager, "request_cancel", track_cancel)
    monkeypatch.setattr(manager, "collect", collect_with_phase_one_proof)
    token = gateway.token_registry.get_token_for_role("operator")

    def rpc(method, **params):
        return gateway.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": 1, "method": method, "params": {"id": "isolated-task", **params}},
            authorization=f"Bearer {token}",
        )["result"]

    task = rpc("tasks/send", data={
        "skill": "isolated_worktree_task", "agent": "qwen", "prompt": "test",
        "verify_argv": ["python", "--version"],
    })
    late_cancel = rpc("tasks/cancel")
    assert kills == [phase_two]
    assert bool(live) is not kill_succeeds
    assert len(requested) == 1
    assert requested[0]["nonce"] != task["attempt"]["nonce"]
    for record in (canceled[0], task, late_cancel):
        assert record["stop_confirmed"] is kill_succeeds
        assert record["cleanup_state"] == ("verified" if kill_succeeds else "unknown")
        assert record["status"]["state"] == ("canceled" if kill_succeeds else "cancel_unconfirmed")


@pytest.mark.parametrize("execution", [{}, {"complete_tree": False, "cleanup_state": "unknown", "outcome": "failed", "reason": "observer denied"}])
def test_gateway_cannot_turn_missing_or_unknown_proof_into_verified(tmp_path: Path, execution):
    provider = EvidenceProvider(execution)
    gateway = MK4A2AGateway(provider, repo_root=tmp_path, state_dir=tmp_path / "state", allow_custom_argv=True)
    task = send(gateway, tmp_path)
    assert task["cleanup_state"] == "unknown"
    assert task["stop_confirmed"] is False
    assert task["status"]["state"] == "failed"
    actual = task["artifacts"][0]["parts"][0]["data"]["execution"]
    if execution:
        assert actual == execution
    else:
        assert actual["complete_tree"] is False


@pytest.mark.windows_only
def test_live_gateway_attempt_and_guardian_evidence_have_one_identity(tmp_path: Path):
    from agent_mesh.execution import ExecutionManager

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    state_dir = tmp_path / "state"
    manager = ExecutionManager(state_dir, workspace=workspace)
    gateway = MK4A2AGateway(manager, repo_root=workspace, state_dir=state_dir, allow_custom_argv=True)
    token = gateway.token_registry.get_token_for_role("operator")
    response = gateway.handle_jsonrpc(
        {"jsonrpc": "2.0", "id": 2, "method": "tasks/send", "params": {
            "id": "live-identity", "data": {
                "skill": "exec_argv", "argv": [sys.executable, "-c", "print('identity-ok')"],
                "cwd": str(workspace), "deadline_s": 10,
            }
        }}, authorization=f"Bearer {token}",
    )
    task = response["result"]
    artifact = task["artifacts"][0]["parts"][0]["data"]
    assert artifact["stdout"].strip() == "identity-ok"
    assert artifact["execution"]["nonce"] == task["attempt"]["nonce"]
    assert artifact["execution"]["run_dir"] == task["attempt"]["run_dir"]
    assert task["status"]["state"] == "completed"
    assert task["cleanup_state"] == "verified"
    assert artifact["execution"]["complete_tree"] is True


