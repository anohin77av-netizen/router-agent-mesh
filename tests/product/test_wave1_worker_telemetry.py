import json
from threading import Event
from types import SimpleNamespace

import pytest

from agent_mesh import unified_telemetry as metrics
from agent_mesh.a2a_mk4_gateway import MK4A2AGateway
from agent_mesh.bus_config import ScopedTokenRegistry
from agent_mesh.transport_result import QwenTransportResult


@pytest.fixture
def gateway(tmp_path):
    return MK4A2AGateway(None, repo_root=tmp_path, state_dir=tmp_path / "state", allow_custom_argv=True,
                         token_registry=ScopedTokenRegistry({"operator": "unit-test"}))


def send(gateway, task="private-task", **options):
    payload = dict(skill="delegate_acp_session", profile_id="agy_acp", prompt="private prompt")
    payload.update(options)
    rpc = dict(id=1, method="tasks/send", params=dict(id=task, data=payload))
    return gateway.handle_jsonrpc(rpc, authorization="Bearer unit-test")


def rows(gateway):
    text = (gateway.state_dir / "bus_worker_runs.jsonl").read_text(encoding="utf-8")
    assert "private" not in text and "unit-test" not in text
    return [json.loads(line) for line in text.splitlines()]


@pytest.mark.parametrize("out,expected", [
    ({"output": "private output"}, "ok"), ({"exitCode": 1}, "error"),
    ({"exitCode": 124}, "timeout"), ({"status": "timed_out"}, "timeout"),
    (TimeoutError("private reason"), "timeout"), (RuntimeError("private reason"), "error"),
])
def test_one_terminal_row(gateway, out, expected):
    def dispatch(request):
        if isinstance(out, Exception):
            raise out
        return out

    gateway.acp_dispatcher = dispatch
    send(gateway)
    send(gateway)
    send(gateway, task="rejected", profile_id="invalid")
    row, = rows(gateway)
    assert row["status"] == expected and row["worker"] == "agy_acp"
    assert row["latency_s"] >= 0 and row["input_tokens_est"] > 0
    assert row["extra"]["started_at"] <= row["ts"]


def test_async_replay(gateway, monkeypatch):
    done, release = Event(), Event()
    original = metrics.record_bus_worker_run

    def write(**kwargs):
        original(**kwargs)
        done.set()

    monkeypatch.setattr(metrics, "record_bus_worker_run", write)
    gateway.acp_dispatcher = lambda req: (release.wait(5), {"output": "done"})[1]
    try:
        assert send(gateway, mode="async")["result"]["status"]["state"] == "submitted"
        assert not done.is_set()
    finally:
        release.set()
    assert done.wait(10)
    send(gateway, mode="async")
    row, = rows(gateway)
    assert row["mode"] == "async" and row["status"] == "ok"


def test_failed_writer_preserves_result(gateway, monkeypatch):
    def broken(**kwargs):
        raise RuntimeError("metrics offline")

    monkeypatch.setattr(metrics, "record_bus_worker_run", broken)
    gateway.acp_dispatcher = lambda req: {"output": "ok"}
    assert send(gateway)["result"]["outcome"] == "completed"


def test_worktree_verification_is_one_run(gateway, tmp_path, monkeypatch):
    calls = []

    def execute(argv, **kwargs):
        calls.append(argv)
        return QwenTransportResult(0, b"ok", b"", dict(outcome="completed", complete_tree=True, cleanup_state="verified"))

    gateway.supervisor = SimpleNamespace(execute=execute)
    monkeypatch.setattr(gateway.worktree_mgr, "create_task_worktree", lambda **kw: SimpleNamespace(path=tmp_path))
    monkeypatch.setattr(gateway.worktree_mgr, "capture_diff_artifact", lambda wt: {})
    send(gateway, skill="isolated_worktree_task", agent="qwen", verify_argv=["python", "--version"])
    row, = rows(gateway)
    assert len(calls) == 2 and row["worker"] == "qwen" and row["status"] == "ok"


def test_cancellation_precedes_timeout(gateway):
    def cancel(request):
        gateway._book.request_cancel(request["task_id"])
        return dict(exitCode=124, complete_tree=True, cleanup_state="verified")

    gateway.acp_dispatcher = cancel
    send(gateway)
    row, = rows(gateway)
    assert (row["status"], row["failure_kind"]) == ("error", "canceled")
