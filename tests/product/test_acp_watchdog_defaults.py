"""Tests for ACP watchdog 420-620s per-profile defaults and router_bus_mcp forwarding."""

from __future__ import annotations

from unittest.mock import Mock

from agent_mesh.acp_contract_guard import AcpTurnResult, TurnWatchdogConfig
from agent_mesh.acp_pipeline_orchestrator import (
    DEFAULT_ACP_WATCHDOG_BY_PROFILE,
    WarmAcpDispatcher,
    resolve_default_acp_watchdog,
)
from agent_mesh.router_bus_mcp import RouterBusMcpServer


def test_default_acp_watchdog_by_profile_in_range(monkeypatch):
    monkeypatch.delenv("ACP_WATCHDOG_IDLE_TIMEOUT_S", raising=False)
    for prof in ("codex_acp", "agy_acp", "grok_acp", "claude_acp", "qwen_acp"):
        cfg = resolve_default_acp_watchdog(prof)
        assert 420.0 <= cfg.idle_timeout_s <= 620.0
        assert cfg == DEFAULT_ACP_WATCHDOG_BY_PROFILE[prof]

    # Env override is clamped to [420, 620]
    monkeypatch.setenv("ACP_WATCHDOG_IDLE_TIMEOUT_S", "999")
    assert resolve_default_acp_watchdog("codex_acp").idle_timeout_s == 620.0
    monkeypatch.setenv("ACP_WATCHDOG_IDLE_TIMEOUT_S", "100")
    assert resolve_default_acp_watchdog("codex_acp").idle_timeout_s == 420.0
    monkeypatch.setenv("ACP_WATCHDOG_IDLE_TIMEOUT_S", "510")
    assert resolve_default_acp_watchdog("codex_acp").idle_timeout_s == 510.0


def test_dispatcher_applies_profile_default_and_honors_override(tmp_path, monkeypatch):
    monkeypatch.delenv("ACP_WATCHDOG_IDLE_TIMEOUT_S", raising=False)
    seen: list[TurnWatchdogConfig] = []

    class _FakeGuard:
        pool = None

        def execute_turn(self, req):
            seen.append(req.watchdog)
            return AcpTurnResult(
                ok=True,
                agent=req.agent,
                operation=req.operation,
                turn_id=req.correlation_id,
                session_id="s1",
                reply_text="ok",
                stop_reason="end_turn",
                elapsed_s=0.1,
                updates_count=1,
            )

        def shutdown(self, grace_s=5.0):
            return {}

    disp = WarmAcpDispatcher(state_dir=tmp_path / "state", workspace=tmp_path, guard=_FakeGuard())
    assert disp.watchdog is None

    disp.dispatch(task_id="t1", prompt="hi", profile="codex_acp", read_only=True)
    disp.dispatch(task_id="t2", prompt="hi", profile="qwen_acp", read_only=True)
    explicit = TurnWatchdogConfig(ttft_timeout_s=30.0, idle_timeout_s=450.0)
    disp.dispatch(task_id="t3", prompt="hi", profile="codex_acp", read_only=True, watchdog=explicit)

    assert seen[0].idle_timeout_s == 600.0
    assert seen[1].idle_timeout_s == 420.0
    assert seen[2] is explicit


def test_router_bus_mcp_forwards_idle_timeout_and_watchdog(monkeypatch):
    monkeypatch.setenv("MESH_MCP_VIEW", "full")
    captured: list[dict] = []

    def fake_post(payload, **kwargs):
        captured.append(payload)
        return {"jsonrpc": "2.0", "result": {"id": "t-wd", "status": {"state": "submitted"}}}

    server = RouterBusMcpServer(board=Mock(), bearer_token="", modular_mcp_tools=True)
    monkeypatch.setattr(server, "_post_gateway", fake_post)
    monkeypatch.setattr(server, "_check_recursion_guard", lambda **kw: 1)

    server.handle_rpc(
        {
            "method": "tools/call",
            "params": {
                "name": "acp_dispatch",
                "arguments": {
                    "profile_id": "codex_acp",
                    "prompt": "check",
                    "mode": "async",
                    "wait": False,
                    "idle_timeout_s": 540,
                    "ttft_timeout_s": 120,
                    "watchdog": {"keepalive_grace_s": 90},
                },
            },
        }
    )
    assert len(captured) == 1
    data = captured[0]["params"]["message"]["parts"][0]["data"]
    assert data["watchdog"] == {"keepalive_grace_s": 90, "idle_timeout_s": 540.0, "ttft_timeout_s": 120.0}


def test_tracker_prolongs_on_reading_extend_even_with_suppress_repeated_status():
    from agent_mesh.acp_contract_guard import TurnTelemetryTracker

    now = [0.0]
    cfg = TurnWatchdogConfig(ttft_timeout_s=30.0, idle_timeout_s=30.0, suppress_repeated_status=True)
    tracker = TurnTelemetryTracker(cfg, clock=lambda: now[0])

    msg = {"update": {"sessionUpdate": "agent_message_chunk", "content": {"text": "still reading files"}}}
    ext = {"update": {"sessionUpdate": "agent_message_chunk", "content": {"text": "[READING_EXTEND] reading ui/rule_wizard.py"}}}

    tracker.record_update(msg)
    t1 = tracker.last_progress_at
    now[0] = 10.0
    tracker.record_update(msg)
    assert tracker.last_progress_at == t1  # suppressed duplicate chatter

    now[0] = 20.0
    tracker.record_update(ext)
    assert tracker.last_progress_at == 20.0
    now[0] = 40.0
    tracker.record_update(ext)
    assert tracker.last_progress_at == 40.0  # reading-extend bypasses duplicate suppression
    assert tracker.check_breach(65.0) is None


def test_acp_client_prompt_prolongs_deadline_on_active_updates(tmp_path):
    import time
    from agent_mesh.acp_client import AcpClient
    from agent_mesh.agent_profiles import AgentProfile

    class _StreamingGuardian:
        def __init__(self):
            self.seq = 0
            self.req_id = None
            self.start = None
            self.submitted_budgets = []
            self.sent_final = False
            self.sent_steps = 0

        def submit_frame(self, op_id, turn_id, frame, turn_budget_s=None):
            self.submitted_budgets.append(turn_budget_s)
            if frame.get("method") == "session/prompt":
                self.req_id = frame["id"]
                self.start = time.monotonic()
            return {"status": "ok"}

        def read_frames(self, stream, from_seq=0, max_frames=50):
            if self.req_id is None:
                return {"status": "ok", "frames": []}
            elapsed = time.monotonic() - self.start
            frames = []
            # Send progress updates at 0.05s, 0.12s, 0.20s — past initial 0.15s budget!
            if self.sent_steps < 3 and elapsed >= 0.05 * (self.sent_steps + 1):
                self.sent_steps += 1
                self.seq += 1
                frames.append({
                    "seq": self.seq,
                    "frame": {
                        "jsonrpc": "2.0",
                        "method": "session/update",
                        "params": {
                            "sessionId": "s-prolong",
                            "update": {
                                "sessionUpdate": "agent_message_chunk",
                                "content": {"text": f"chunk-{self.sent_steps}"},
                            },
                        },
                    },
                })
            if not self.sent_final and elapsed >= 0.24:
                self.sent_final = True
                self.seq += 1
                frames.append({
                    "seq": self.seq,
                    "frame": {
                        "jsonrpc": "2.0",
                        "id": self.req_id,
                        "result": {"stopReason": "end_turn"},
                    },
                })
            return {"status": "ok", "frames": frames}

        def inspect(self):
            return {"active_processes": 1, "session_state": "active"}

        def complete_turn(self, turn_id):
            return {"status": "ok"}

    prof = AgentProfile(id="codex_acp", transport="acp_stdio", executable="echo", argv=[])
    client = AcpClient(prof, run_dir=tmp_path, workspace=tmp_path, turn_budget_s=0.15)
    client.guardian_client = _StreamingGuardian()
    client.session_id = "s-prolong"
    client._initialized = True

    receipt = client.prompt(
        "write code",
        turn_budget_s=0.15,
        prolong_step_s=0.2,
        max_budget_s=1.0,
        persist_receipt=False,
    )
    assert receipt["stop_reason"] == "end_turn"
    assert receipt["elapsed_s"] >= 0.22
    assert receipt["prolongations"] >= 1
    assert "chunk-3" in receipt["response_text"]

