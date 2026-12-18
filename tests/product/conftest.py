"""Shared pytest configuration for tests/product."""

from __future__ import annotations

import os

import pytest

_TIKTOKEN_SKIP_REASON: str | None | bool = False  # False = not probed yet


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers",
        "windows_only: needs Windows (Job objects, process handles, case-insensitive paths); "
        "skipped on other platforms",
    )
    config.addinivalue_line(
        "markers",
        "needs_tiktoken_encoding: needs the tiktoken cl100k_base encoding, which tiktoken "
        "downloads on first use; skipped when the download fails with a network error",
    )


def _tiktoken_skip_reason() -> str | None:
    global _TIKTOKEN_SKIP_REASON
    if _TIKTOKEN_SKIP_REASON is False:
        try:
            import tiktoken

            tiktoken.get_encoding("cl100k_base")
            _TIKTOKEN_SKIP_REASON = None
        except (OSError, ImportError) as exc:
            _TIKTOKEN_SKIP_REASON = f"tiktoken cl100k_base encoding unavailable offline ({type(exc).__name__})"
    return _TIKTOKEN_SKIP_REASON


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    for item in items:
        if os.name != "nt" and item.get_closest_marker("windows_only") is not None:
            item.add_marker(pytest.mark.skip(reason="requires Windows"))
        if item.get_closest_marker("needs_tiktoken_encoding") is not None:
            reason = _tiktoken_skip_reason()
            if reason:
                item.add_marker(pytest.mark.skip(reason=reason))


@pytest.fixture
def gateway(tmp_path, monkeypatch):
    from test_stage2_discovery_and_eager import _sample_catalog
    from agent_mesh.a2a_mk4_gateway import MK4A2AGateway
    from agent_mesh.bus_config import ScopedTokenRegistry
    from agent_mesh.gateway_contract_hook import GatewayContractHook
    from agent_mesh.stage_kit_board import StageKitBoard, StageKitPolicy

    TARGET = "code.ast.search"
    repo = tmp_path / "repo"
    repo.mkdir()
    policy = StageKitPolicy(StageKitBoard(tmp_path / "board.db"), {"read": [TARGET]},
                            governed_prefixes=["code."])
    monkeypatch.setattr("agent_mesh.gateway_contract_hook.load_capability_catalog",
                        lambda *args, **kwargs: _sample_catalog())
    hook = GatewayContractHook.from_runtime(
        repo_root=repo, state_dir=tmp_path / "state", stage_kit_policy=policy,
        reconcile_on_startup=False,
    )
    assert hook.stage_kit_policy is policy
    hook.modular_adapters_enabled = True
    return MK4A2AGateway(
        None, repo_root=repo, state_dir=tmp_path / "state", contract_hook=hook,
        token_registry=ScopedTokenRegistry({"operator": "operator", "worker": "worker"}),
    )
