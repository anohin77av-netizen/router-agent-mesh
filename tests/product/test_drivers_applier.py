"""Staged driver apply, verification, and rollback without a real registry module."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from agent_mesh.drivers.applier import apply_staged_drivers, rollback_drivers, verify_staged_drivers


def _profile(executable: str = "codex", version: str = "0.1.0") -> dict[str, Any]:
    return {
        "id": "codex",
        "executable": executable,
        "version_args": ["--version"],
        "required_flags": ["--json"],
        "optional_flags": [],
        "tested_version": version,
    }


def _manifest(executable: str = "codex", version: str = "0.1.0") -> dict[str, Any]:
    return {
        "schema_version": 1,
        "cli_profiles": {"codex": _profile(executable, version)},
        "acp_protocol": {"supported_protocol_versions": [1]},
        "a2a_protocol": {"supported_versions": ["0.3", "1.0"]},
    }


class _FakeRegistry:
    """In-memory stand-in compatible with DriverManifestRegistry."""

    def __init__(self, effective: dict[str, Any], staged: dict[str, Any] | None) -> None:
        self.effective = copy.deepcopy(effective)
        self.staged = copy.deepcopy(staged) if staged is not None else None
        self.override: dict[str, Any] = {}
        self.rollback: dict[str, Any] | None = None
        self.apply_calls = 0
        self.rollback_calls = 0

    def load_effective(self) -> dict[str, Any]:
        return copy.deepcopy(self.effective)

    def load_staged(self) -> dict[str, Any] | None:
        return copy.deepcopy(self.staged) if self.staged is not None else None

    def apply_staged_atomic(self) -> dict[str, Any]:
        if self.staged is None:
            raise FileNotFoundError("No staged driver manifest")
        self.rollback = copy.deepcopy(self.override)
        self.override = copy.deepcopy(self.staged)
        self.staged = None
        self.apply_calls += 1
        return copy.deepcopy(self.override)

    def rollback_atomic(self) -> dict[str, Any]:
        self.rollback_calls += 1
        if self.rollback is None:
            raise FileNotFoundError("No rollback driver manifest")
        self.override = copy.deepcopy(self.rollback)
        self.rollback = None
        return copy.deepcopy(self.override)

    def status_snapshot(self) -> dict[str, Any]:
        return {
            "schema_version": self.effective.get("schema_version"),
            "has_override": bool(self.override),
            "has_staged": self.staged is not None,
            "has_rollback": self.rollback is not None,
        }


def _ok_runner(argv: list[str], timeout: float) -> tuple[int, str, str]:
    assert argv[-1] == "--version"
    assert timeout > 0
    return 0, "codex 9.9.9", ""


def _ok_health(_url: str) -> tuple[int, dict[str, Any]]:
    return 200, {"state": "READY"}


def _paths(tmp_path: Path) -> tuple[Path, Path]:
    workspace = tmp_path / "workspace"
    state_dir = tmp_path / "state"
    workspace.mkdir()
    state_dir.mkdir()
    return workspace, state_dir


def test_missing_staged_fails_closed(tmp_path: Path) -> None:
    registry = _FakeRegistry(_manifest(), None)
    workspace, state_dir = _paths(tmp_path)
    verified = verify_staged_drivers(registry, workspace=workspace, state_dir=state_dir)
    assert verified["ok"] is False
    assert "staged driver manifest is missing" in verified["errors"]

    def _unexpected(*_args: Any, **_kwargs: Any) -> tuple[int, dict[str, Any]]:
        raise AssertionError("reload must not run when staged is missing")

    applied = apply_staged_drivers(
        registry,
        workspace=workspace,
        state_dir=state_dir,
        gateway_url="http://127.0.0.1:9",
        reload_poster=_unexpected,
    )
    assert applied["applied"] is False
    assert applied["rolled_back"] is False
    assert applied["reload"] is None
    assert applied["error"]
    assert registry.apply_calls == 0
    assert registry.rollback is None
    assert registry.staged is None
    assert applied["status"]["has_staged"] is False


def test_a2a_wire_smoke_covers_0_3_and_1_0(tmp_path: Path) -> None:
    staged = {"a2a_protocol": {"supported_versions": ["0.3", "1.0"]}}
    registry = _FakeRegistry(_manifest(executable="mesh-missing-cli"), staged)
    workspace, state_dir = _paths(tmp_path)
    verified = verify_staged_drivers(registry, workspace=workspace, state_dir=state_dir)
    assert verified["ok"] is True
    states = {
        (check["version"], check["state"])
        for check in verified["checks"]
        if str(check["name"]).startswith("a2a_")
    }
    assert ("0.3", "running") in states
    assert ("0.3", "completed") in states
    assert ("1.0", "TASK_STATE_WORKING") in states
    assert ("1.0", "TASK_STATE_COMPLETED") in states
    assert all(check["ok"] for check in verified["checks"] if str(check["name"]).startswith("a2a_"))


def test_verification_failure_does_not_apply(tmp_path: Path) -> None:
    staged = {"cli_profiles": {"codex": _profile("mesh-test-cli", "9.9.9")}}
    registry = _FakeRegistry(_manifest(), staged)
    workspace, state_dir = _paths(tmp_path)
    calls: list[list[str]] = []

    def _fail_runner(argv: list[str], timeout: float) -> tuple[int, str, str]:
        calls.append(argv)
        assert timeout > 0
        return 1, "", "version probe failed"

    def _unexpected_reload(*_args: Any) -> tuple[int, dict[str, Any]]:
        raise AssertionError("reload must not run")

    applied = apply_staged_drivers(
        registry,
        workspace=workspace,
        state_dir=state_dir,
        command_runner=_fail_runner,
        health_checker=_ok_health,
        gateway_url="http://127.0.0.1:9",
        operator_token="super-secret",
        reload_poster=_unexpected_reload,
    )
    assert calls and calls[0][-1] == "--version"
    assert applied["applied"] is False
    assert applied["rolled_back"] is False
    assert applied["reload"] is None
    assert applied["verification"]["ok"] is False
    assert any("--version failed" in error for error in applied["verification"]["errors"])
    assert "super-secret" not in json.dumps(applied)
    assert registry.apply_calls == 0
    assert registry.staged is not None
    assert registry.rollback is None
    assert registry.override == {}


def test_successful_apply_creates_rollback_and_clears_staged(tmp_path: Path) -> None:
    staged = {"cli_profiles": {"codex": _profile("mesh-test-cli", "9.9.9")}}
    registry = _FakeRegistry(_manifest(), staged)
    workspace, state_dir = _paths(tmp_path)
    seen: dict[str, Any] = {}

    def _poster(url: str, token: str | None, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        seen["url"] = url
        seen["token"] = token
        seen["payload"] = payload
        return 200, {"reloaded": True}

    applied = apply_staged_drivers(
        registry,
        workspace=workspace,
        state_dir=state_dir,
        command_runner=_ok_runner,
        health_checker=_ok_health,
        gateway_url="http://127.0.0.1:4940/",
        operator_token="super-secret",
        reload_poster=_poster,
    )
    assert applied["applied"] is True
    assert applied["rolled_back"] is False
    assert applied["error"] is None
    assert applied["verification"]["ok"] is True
    assert applied["reload"]["status"] == 200
    assert applied["reload"]["skipped"] is False
    assert seen["payload"] == {"reload_drivers": True}
    assert seen["url"] == "http://127.0.0.1:4940/internal/governance/reload-policy"
    assert seen["token"] == "super-secret"
    assert "super-secret" not in json.dumps(applied)
    assert registry.staged is None
    assert registry.rollback == {}
    assert registry.apply_calls == 1
    assert applied["status"]["has_staged"] is False
    assert applied["status"]["has_rollback"] is True


@pytest.mark.parametrize("status", [400, 500])
def test_reload_http_error_rolls_back(tmp_path: Path, status: int) -> None:
    staged = {"cli_profiles": {"codex": _profile("mesh-test-cli", "9.9.9")}}
    registry = _FakeRegistry(_manifest(), staged)
    registry.override = {"kept": True}
    workspace, state_dir = _paths(tmp_path)

    def _poster(url: str, token: str | None, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        assert url.endswith("/internal/governance/reload-policy")
        assert payload == {"reload_drivers": True}
        assert token == "super-secret"
        return status, {"error": "rejected"}

    applied = apply_staged_drivers(
        registry,
        workspace=workspace,
        state_dir=state_dir,
        command_runner=_ok_runner,
        health_checker=_ok_health,
        gateway_url="http://127.0.0.1:4940",
        operator_token="super-secret",
        reload_poster=_poster,
    )
    assert applied["applied"] is False
    assert applied["rolled_back"] is True
    assert applied["reload"]["status"] == status
    assert "super-secret" not in json.dumps(applied)
    assert registry.staged is None
    assert registry.rollback is None
    assert registry.override == {"kept": True}
    assert registry.rollback_calls == 1
    assert applied["status"]["has_rollback"] is False


def test_reload_503_and_unreachable_skip(tmp_path: Path) -> None:
    workspace, state_dir = _paths(tmp_path)

    def _unavailable(url: str, token: str | None, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        assert payload == {"reload_drivers": True}
        assert token is None
        assert url.endswith("/internal/governance/reload-policy")
        return 503, {"error": "governance_reload_unavailable"}

    unavailable_registry = _FakeRegistry(
        _manifest(),
        {"cli_profiles": {"codex": _profile("mesh-test-cli", "9.9.9")}},
    )
    unavailable = apply_staged_drivers(
        unavailable_registry,
        workspace=workspace,
        state_dir=state_dir,
        command_runner=_ok_runner,
        health_checker=_ok_health,
        gateway_url="http://127.0.0.1:4940",
        reload_poster=_unavailable,
    )
    assert unavailable["applied"] is True
    assert unavailable["rolled_back"] is False
    assert unavailable["error"] is None
    assert unavailable["reload"]["skipped"] is True
    assert unavailable["reload"]["reason"] == "governance_reload_unavailable"
    assert unavailable_registry.rollback == {}
    assert unavailable_registry.rollback_calls == 0

    def _refused(url: str, token: str | None, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        del url, token, payload
        raise ConnectionRefusedError("connection refused")

    refused_registry = _FakeRegistry(
        _manifest(),
        {"cli_profiles": {"codex": _profile("mesh-test-cli", "9.9.9")}},
    )
    refused = apply_staged_drivers(
        refused_registry,
        workspace=workspace,
        state_dir=state_dir,
        command_runner=_ok_runner,
        health_checker=_ok_health,
        gateway_url="http://127.0.0.1:9",
        reload_poster=_refused,
    )
    assert refused["applied"] is True
    assert refused["rolled_back"] is False
    assert refused["reload"]["skipped"] is True
    assert refused["reload"]["reason"] == "connection_refused"
    assert refused_registry.rollback_calls == 0
    assert refused_registry.staged is None


def test_explicit_rollback_drivers() -> None:
    registry = _FakeRegistry(_manifest(), None)
    registry.override = {"cli_profiles": {"codex": _profile()}}
    registry.rollback = {}
    seen: dict[str, Any] = {}

    def _poster(url: str, token: str | None, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        seen["url"] = url
        seen["token"] = token
        seen["payload"] = payload
        return 200, {"reloaded": True}

    rolled = rollback_drivers(
        registry,
        gateway_url="http://127.0.0.1:4940",
        operator_token="super-secret",
        reload_poster=_poster,
    )
    assert rolled["rolled_back"] is True
    assert rolled["reload"]["status"] == 200
    assert rolled["reload"]["body"]["reloaded"] is True
    assert seen["payload"] == {"reload_drivers": True}
    assert seen["url"].endswith("/internal/governance/reload-policy")
    assert "super-secret" not in json.dumps(rolled)
    assert registry.override == {}
    assert registry.rollback is None
    assert rolled["status"]["has_rollback"] is False

    missing = rollback_drivers(registry, reload_http=False)
    assert missing["rolled_back"] is False
    assert missing["reload"] is None
    assert registry.rollback_calls == 2


def test_rollback_drivers_surfaces_reload_http_error_and_unsafe_runner_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import agent_mesh.drivers.scanner as scanner_mod
    from agent_mesh.drivers.applier import _default_command_runner

    def _raise_unsafe(_argv: list[str], _timeout: float, **_kwargs: Any) -> tuple[int, str, str]:
        raise ValueError("Unsafe batch invocation")

    monkeypatch.setattr(scanner_mod, "_run", _raise_unsafe)
    rc, _out, err = _default_command_runner(["cmd_test.cmd", "arg&calc"], 5.0, None)
    assert rc == 126
    assert "Unsafe batch invocation" in err

    registry = _FakeRegistry(_manifest(), None)
    registry.override = {"cli_profiles": {"codex": _profile()}}
    registry.rollback = {}
    rolled = rollback_drivers(
        registry,
        gateway_url="http://127.0.0.1:4940",
        operator_token="super-secret",
        reload_poster=lambda *_args: (500, {"error": "boom"}),
    )
    assert rolled["rolled_back"] is True
    assert rolled["reload"]["ok"] is False
    assert "HTTP 500" in rolled["error"]
    assert "super-secret" not in json.dumps(rolled)
