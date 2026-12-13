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
        except OSError as exc:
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
