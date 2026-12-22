"""Tests verifying agy_acp defaults to Gemini Helium (gemini-helium-high)."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

from agent_mesh.acp_client import AcpClient
from agent_mesh.acp_contract_guard import (
    DEFAULT_AGY_ACP_MODEL,
    AcpContractGuard,
    AcpTurnRequest,
    _resolve_default_acp_model,
)
from agent_mesh.agent_profiles import AgentProfile
from agent_mesh.session_pool import AcpSessionPool, SessionPoolKey


def test_resolve_default_acp_model() -> None:
    assert _resolve_default_acp_model("agy_acp", {}) == DEFAULT_AGY_ACP_MODEL == "gemini-helium-high"
    assert _resolve_default_acp_model("agy", {}) == "gemini-helium-high"
    assert _resolve_default_acp_model("codex_acp", {}) is None
    assert _resolve_default_acp_model("claude_acp", {}) is None
    assert _resolve_default_acp_model("agy_acp", {"ROUTER_AGY_ACP_DEFAULT_MODEL": "off"}) is None
    assert _resolve_default_acp_model("agy_acp", {"ROUTER_AGY_ACP_DEFAULT_MODEL": "none"}) is None
    assert _resolve_default_acp_model("agy_acp", {"ROUTER_AGY_ACP_DEFAULT_MODEL": "default"}) is None
    assert (
        _resolve_default_acp_model(
            "agy_acp", {"ROUTER_AGY_ACP_DEFAULT_MODEL": "gemini-4-carbon-high"}
        )
        == "gemini-4-carbon-high"
    )


def test_acp_client_set_model_updates_current_model_id() -> None:
    profile = AgentProfile(
        id="agy_acp",
        transport="acp_stdio",
        executable="agy",
        argv=["agy", "acp", "--sandbox", "--stdio"],
        workspace_policy={"allow_write": False, "read_only": True},
        observed_capabilities={},
    )
    client = object.__new__(AcpClient)
    client.profile = profile
    client.session_id = "sess-1"
    client.last_session_models = {
        "currentModelId": "gemini-4-neon-high",
        "availableModels": [
            {"modelId": "gemini-4-neon-high"},
            {"modelId": "gemini-helium-high"},
        ],
    }
    client.last_session_config_options = []
    client._call_acp = MagicMock(return_value={})  # type: ignore[method-assign]

    res = client.set_model("gemini-helium-high", session_id="sess-1", timeout_s=5.0)
    assert res == {}
    assert client.last_session_models["currentModelId"] == "gemini-helium-high"
    client._call_acp.assert_called_once_with(
        "session/set_model",
        {"sessionId": "sess-1", "modelId": "gemini-helium-high"},
        timeout_s=5.0,
    )


class _FakeAgyClient:
    def __init__(self, current_model: str, available: list[str]) -> None:
        self.profile = AgentProfile(
            id="agy_acp",
            transport="acp_stdio",
            executable="agy",
            argv=["agy", "acp", "--sandbox", "--stdio"],
            workspace_policy={"allow_write": False, "read_only": True},
            observed_capabilities={},
        )
        self.session_id = "sid-agy"
        self.active_mode: str | None = None
        self.last_session_modes = None
        self.last_session_models: dict[str, Any] = {
            "currentModelId": current_model,
            "availableModels": [{"modelId": m} for m in available],
        }
        self.last_session_config_options: list[dict[str, Any]] = []
        self._available = list(available)
        self.set_model_calls: list[tuple[str, str | None]] = []
        self.client_tools = None
        self.last_prompt_events: list[dict[str, Any]] = []

    def _collect_available_models(self) -> list[str]:
        return list(self._available)

    def start(self) -> None:
        pass

    def close(self) -> None:
        pass

    def is_alive(self) -> bool:
        return True

    def initialize(self, **kw: Any) -> dict[str, Any]:
        return {"protocolVersion": 1, "agentCapabilities": {"loadSession": True}}

    def new_session(self, **kw: Any) -> dict[str, Any]:
        return {"sessionId": self.session_id, "models": self.last_session_models}

    def set_model(
        self, model_id: str, session_id: str | None = None, timeout_s: float = 15.0
    ) -> dict[str, Any]:
        self.set_model_calls.append((model_id, session_id))
        self.last_session_models["currentModelId"] = model_id
        return {}

    def prompt(self, prompt_text: str, **kw: Any) -> dict[str, Any]:
        return {
            "stopReason": "end_turn",
            "response_text": "ok",
            "session_id": self.session_id,
            "updates_count": 1,
        }


def test_contract_guard_sets_gemini_helium_by_default_for_agy(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()

    def run_case(
        label: str,
        *,
        current_model: str,
        available: list[str],
        explicit_model: str | None = None,
    ) -> list[tuple[str, str | None]]:
        state = tmp_path / f"state_{label}"
        fake_client = _FakeAgyClient(current_model, available)
        pool = AcpSessionPool(
            state_dir=state / "pool",
            client_factory=lambda _key: fake_client,
            fail_closed_on_quarantined_key=True,
        )
        guard = AcpContractGuard(
            pool=pool,
            state_dir=state,
            repo_root=ws,
            native_allowlist=["agy"],
            single_agent_pilot=False,
            supported_operations={"agy": frozenset({"start"}), "agy_acp": frozenset({"start"})},
        )
        key = SessionPoolKey(
            owner_key="owner-1",
            role="reviewer",
            profile_id="agy_acp",
            profile_revision="rev1",
            canonical_workspace=str(ws),
            model_config_digest="m1",
            policy_digest="ro",
        )
        req = AcpTurnRequest(
            agent="agy_acp",
            operation="start",
            prompt="Say ok",
            pool_key=key,
            workspace=ws,
            idempotency_key=f"idem-{label}",
            correlation_id=f"corr-{label}",
            read_only=True,
            model_id=explicit_model,
            deadline_s=30.0,
        )
        try:
            guard.execute_turn(req)
        finally:
            pool.shutdown()
        return fake_client.set_model_calls

    assert run_case(
        "default_switch",
        current_model="gemini-4-neon-high",
        available=["gemini-4-neon-high", "gemini-helium-high"],
    ) == [("gemini-helium-high", "sid-agy")]

    assert run_case(
        "already_helium",
        current_model="gemini-helium-high",
        available=["gemini-4-neon-high", "gemini-helium-high"],
    ) == []

    assert run_case(
        "explicit_override",
        current_model="gemini-4-neon-high",
        available=["gemini-4-neon-high", "gemini-helium-high", "gemini-4-carbon-high"],
        explicit_model="gemini-4-carbon-high",
    ) == [("gemini-4-carbon-high", "sid-agy")]

    assert run_case(
        "helium_unavailable_skips",
        current_model="gemini-4-neon-high",
        available=["gemini-4-neon-high"],
    ) == []
