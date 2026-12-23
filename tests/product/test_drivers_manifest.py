"""Tests for agent_mesh.drivers bundled manifest, validation, deep merge, and atomic lifecycle."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from agent_mesh.drivers import (
    BUNDLED_MANIFEST_PATH,
    DriverManifestRegistry,
    deep_merge_manifest,
    validate_manifest,
)
from scripts.build_mesh_release import REQUIRED_WHEEL_MODULES, is_path_allowlisted


def test_bundled_manifest_loads_and_validates(tmp_path: Path) -> None:
    assert BUNDLED_MANIFEST_PATH.is_file()
    registry = DriverManifestRegistry(state_dir=tmp_path)
    base = registry.load_base()
    assert validate_manifest(base) == []

    effective = registry.load_effective()
    assert effective == base
    assert effective["schema_version"] == 1

    expected_clis = {"agy", "codex", "grok", "qwen", "dsh", "claude"}
    profiles = effective["cli_profiles"]
    assert set(profiles.keys()) == expected_clis

    required_keys = {
        "id",
        "executable",
        "version_args",
        "help_args",
        "subcommand_help_args",
        "tested_version",
        "required_flags",
        "optional_flags",
        "read_only_flags",
        "write_flags",
        "trace_format",
        "default_model",
        "acp_args",
    }
    for cli_key, profile in profiles.items():
        assert set(profile.keys()) == required_keys
        assert profile["id"] == cli_key
        assert profile["executable"] == cli_key

    assert profiles["agy"]["tested_version"] == "1.6.3"
    assert profiles["agy"]["default_model"] == "gemini-helium-high"
    assert profiles["agy"]["acp_args"] == ["acp", "--sandbox", "--stdio"]
    assert profiles["agy"]["trace_format"] == "agy_stream_json"

    assert profiles["codex"]["tested_version"] == "0.180.0"
    assert profiles["codex"]["subcommand_help_args"] == [["exec", "--help"]]
    assert profiles["codex"]["read_only_flags"] == ["-s", "read-only"]
    assert profiles["codex"]["write_flags"] == ["-s", "workspace-write"]
    assert profiles["codex"]["default_model"] is None

    assert profiles["grok"]["tested_version"] == "1.0.119"
    assert "--fork" in profiles["grok"]["optional_flags"]
    assert profiles["grok"]["default_model"] == "grok-4.7"
    assert profiles["grok"]["acp_args"] == ["agent", "--no-leader", "stdio"]

    assert profiles["qwen"]["tested_version"] == "0.31.0"
    assert profiles["qwen"]["acp_args"] == ["--acp"]
    assert profiles["qwen"]["trace_format"] == "qwen_acp"

    assert profiles["dsh"]["tested_version"] == "0.3.0-rc.4"
    assert profiles["dsh"]["read_only_flags"] == ["headless"]
    assert profiles["dsh"]["write_flags"] == ["headless"]
    assert profiles["dsh"]["trace_format"] == "dsh_text"

    assert profiles["claude"]["tested_version"] == "2.1.357"
    assert profiles["claude"]["read_only_flags"] == ["--permission-mode", "plan"]
    assert profiles["claude"]["write_flags"] == ["--permission-mode", "acceptEdits"]
    assert profiles["claude"]["trace_format"] == "claude_stream_json"

    acp = effective["acp_protocol"]
    assert acp["supported_protocol_versions"] == [1]
    assert acp["known_session_capabilities"] == [
        "list",
        "load",
        "resume",
        "fork",
        "close",
        "additionalDirectories",
        "delete",
        "options",
        "status",
        "systemPrompt",
        "title",
    ]
    assert set(acp["agents"].keys()) == {"agy_acp", "codex_acp", "grok_acp", "qwen_acp", "claude_acp"}
    for agent_cfg in acp["agents"].values():
        assert agent_cfg["required_capabilities"] == ["load", "resume"]

    a2a = effective["a2a_protocol"]
    assert a2a["supported_versions"] == ["0.3", "1.0"]
    assert a2a["methods_by_version"] == {
        "0.3": ["message/send", "tasks/get", "tasks/cancel"],
        "1.0": ["SendMessage", "GetTask", "CancelTask"],
    }


def test_deep_merge_manifest_semantics() -> None:
    base = {
        "schema_version": 1,
        "cli_profiles": {
            "qwen": {
                "id": "qwen",
                "executable": "qwen",
                "tested_version": "0.29.9",
                "required_flags": ["--approval-mode"],
                "optional_flags": ["--acp", "--max-subagent-depth"],
            }
        },
        "a2a_protocol": {"supported_versions": ["0.3", "1.0"]},
    }
    override = {
        "cli_profiles": {
            "qwen": {
                "tested_version": "0.30.0",
                "optional_flags": ["--acp"],
            }
        }
    }
    base_before = copy.deepcopy(base)
    override_before = copy.deepcopy(override)

    merged = deep_merge_manifest(base, override)
    assert merged["cli_profiles"]["qwen"]["id"] == "qwen"
    assert merged["cli_profiles"]["qwen"]["tested_version"] == "0.30.0"
    assert merged["cli_profiles"]["qwen"]["optional_flags"] == ["--acp"]
    assert merged["cli_profiles"]["qwen"]["required_flags"] == ["--approval-mode"]
    assert merged["a2a_protocol"] == {"supported_versions": ["0.3", "1.0"]}

    merged["cli_profiles"]["qwen"]["required_flags"].append("--mutated")
    assert base == base_before
    assert override == override_before


def test_validate_manifest_catches_bad_schema_and_missing_keys(tmp_path: Path) -> None:
    assert validate_manifest(["not", "a", "dict"]) == ["manifest must be a JSON object"]  # type: ignore[arg-type]

    base = DriverManifestRegistry(state_dir=tmp_path).load_base()

    bad_schema = copy.deepcopy(base)
    bad_schema["schema_version"] = 2
    assert any("schema_version" in err for err in validate_manifest(bad_schema))

    bool_schema = copy.deepcopy(base)
    bool_schema["schema_version"] = True
    assert any("schema_version" in err for err in validate_manifest(bool_schema))

    empty_profiles = copy.deepcopy(base)
    empty_profiles["cli_profiles"] = {}
    assert any("cli_profiles" in err for err in validate_manifest(empty_profiles))

    missing_profile_fields = copy.deepcopy(base)
    del missing_profile_fields["cli_profiles"]["agy"]["executable"]
    missing_profile_fields["cli_profiles"]["codex"]["required_flags"] = "not-a-list"
    missing_profile_fields["cli_profiles"]["grok"]["id"] = ""
    errs = validate_manifest(missing_profile_fields)
    assert any("cli_profiles.agy.executable" in err for err in errs)
    assert any("cli_profiles.codex.required_flags" in err for err in errs)
    assert any("cli_profiles.grok.id" in err for err in errs)

    bad_protocols = copy.deepcopy(base)
    bad_protocols["acp_protocol"]["supported_protocol_versions"] = []
    bad_protocols["acp_protocol"]["agents"]["agy_acp"]["known_session_capabilities"] = "x"
    bad_protocols["acp_protocol"]["agents"]["codex_acp"]["known_session_capabilities"] = [""]
    bad_protocols["a2a_protocol"]["supported_versions"] = []
    proto_errs = validate_manifest(bad_protocols)
    assert any("acp_protocol.supported_protocol_versions" in err for err in proto_errs)
    assert any("acp_protocol.agents.agy_acp.known_session_capabilities" in err for err in proto_errs)
    assert any("acp_protocol.agents.codex_acp.known_session_capabilities" in err for err in proto_errs)
    assert any("a2a_protocol.supported_versions" in err for err in proto_errs)


def test_save_staged_rejects_invalid_overrides(tmp_path: Path) -> None:
    registry = DriverManifestRegistry(state_dir=tmp_path)

    with pytest.raises(ValueError, match="schema_version"):
        registry.save_staged({"schema_version": 99})
    assert not registry.staged_path.exists()

    with pytest.raises(ValueError, match="executable"):
        registry.save_staged({"cli_profiles": {"agy": {"executable": ""}}})
    assert not registry.staged_path.exists()

    with pytest.raises(ValueError, match="required_flags"):
        registry.save_staged({"cli_profiles": {"claude": {"required_flags": "--output-format"}}})
    assert not registry.staged_path.exists()

    with pytest.raises(ValueError, match="JSON object"):
        registry.save_staged(["invalid"])  # type: ignore[arg-type]
    assert not registry.staged_path.exists()


def test_apply_staged_and_rollback_atomic_lifecycle_and_status_snapshot(tmp_path: Path) -> None:
    registry = DriverManifestRegistry(state_dir=tmp_path)

    initial_status = registry.status_snapshot()
    assert initial_status["schema_version"] == 1
    assert initial_status["has_override"] is False
    assert initial_status["has_staged"] is False
    assert initial_status["has_rollback"] is False
    assert initial_status["cli_count"] == 6
    assert initial_status["supported_a2a_versions"] == ["0.3", "1.0"]
    assert initial_status["supported_acp_versions"] == [1]
    assert initial_status["last_scan"] is None
    assert initial_status["effective_cli_versions"]["qwen"] == "0.31.0"

    with pytest.raises(FileNotFoundError):
        registry.apply_staged_atomic()
    with pytest.raises(FileNotFoundError):
        registry.rollback_atomic()

    v1_override = {"cli_profiles": {"qwen": {"tested_version": "0.30.0"}}}
    staged_file = registry.save_staged(v1_override)
    assert staged_file == registry.staged_path
    assert registry.load_staged() == v1_override
    assert registry.status_snapshot()["has_staged"] is True
    assert registry.status_snapshot()["has_override"] is False
    assert registry.status_snapshot()["effective_cli_versions"]["qwen"] == "0.31.0"

    applied_v1 = registry.apply_staged_atomic()
    assert applied_v1["cli_profiles"]["qwen"]["tested_version"] == "0.30.0"
    assert not registry.staged_path.exists()
    assert registry.override_path.is_file()
    assert registry.load_rollback() == {}
    snap_v1 = registry.status_snapshot()
    assert snap_v1["has_override"] is True
    assert snap_v1["has_staged"] is False
    assert snap_v1["has_rollback"] is True
    assert snap_v1["effective_cli_versions"]["qwen"] == "0.30.0"

    # Rollback to clean state (no override file)
    rolled_back_clean = registry.rollback_atomic()
    assert rolled_back_clean["cli_profiles"]["qwen"]["tested_version"] == "0.31.0"
    assert not registry.override_path.exists()
    assert not registry.rollback_path.exists()
    assert registry.status_snapshot()["has_override"] is False
    assert registry.status_snapshot()["has_rollback"] is False

    # Two-stage upgrade followed by rollback to v1 override
    registry.save_staged(v1_override)
    registry.apply_staged_atomic()
    v2_override = {"cli_profiles": {"qwen": {"tested_version": "0.31.0"}}}
    registry.save_staged(v2_override)
    applied_v2 = registry.apply_staged_atomic()
    assert applied_v2["cli_profiles"]["qwen"]["tested_version"] == "0.31.0"
    assert registry.load_rollback() == v1_override

    restored_v1 = registry.rollback_atomic()
    assert restored_v1["cli_profiles"]["qwen"]["tested_version"] == "0.30.0"
    assert registry.load_override() == v1_override
    assert not registry.rollback_path.exists()

    # Corrupted staged file fails before touching override/rollback
    registry.staged_path.write_text(json.dumps({"schema_version": 999}), encoding="utf-8")
    with pytest.raises(ValueError, match="schema_version"):
        registry.apply_staged_atomic()
    assert registry.load_override() == v1_override
    assert not registry.rollback_path.exists()
    registry.staged_path.unlink()

    # Scan report persistence & status_snapshot inclusion
    scan_report = {"scanned_at": "2026-12-13T05:00:00Z", "detected": {"qwen": "0.30.0"}}
    scan_path = registry.save_last_scan(scan_report)
    assert scan_path == registry.last_scan_path
    assert registry.load_last_scan() == scan_report
    assert registry.status_snapshot()["last_scan"] == scan_report


def test_default_state_dir_respects_mesh_state_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    custom_state = tmp_path / "mesh_state"
    monkeypatch.setenv("MESH_STATE_DIR", str(custom_state))
    registry = DriverManifestRegistry()
    assert registry.state_dir == custom_state.resolve()


def test_packaging_allowlists_cover_drivers_package() -> None:
    for rel in (
        "agent_mesh/drivers/__init__.py",
        "agent_mesh/drivers/manifest.json",
        "agent_mesh/drivers/registry.py",
        "agent_mesh/drivers/scanner.py",
        "agent_mesh/drivers/applier.py",
    ):
        assert rel in REQUIRED_WHEEL_MODULES
        assert is_path_allowlisted(rel)


def test_sequential_incremental_overrides_preserve_prior_cli_entries(tmp_path: Path) -> None:
    registry = DriverManifestRegistry(state_dir=tmp_path)
    registry.save_staged({"cli_profiles": {"qwen": {"tested_version": "0.30.0"}}})
    registry.apply_staged_atomic()

    registry.save_staged({"cli_profiles": {"codex": {"tested_version": "0.180.1"}}})
    applied = registry.apply_staged_atomic()
    assert applied["cli_profiles"]["qwen"]["tested_version"] == "0.30.0"
    assert applied["cli_profiles"]["codex"]["tested_version"] == "0.180.1"

    override = registry.load_override()
    assert override["cli_profiles"]["qwen"]["tested_version"] == "0.30.0"
    assert override["cli_profiles"]["codex"]["tested_version"] == "0.180.1"

    rolled = registry.rollback_atomic()
    assert rolled["cli_profiles"]["qwen"]["tested_version"] == "0.30.0"
    assert rolled["cli_profiles"]["codex"]["tested_version"] == "0.180.0"


def test_codex_exec_argv_has_no_subagents_and_acp_args_exclude_it(tmp_path: Path) -> None:
    from agent_mesh.agent_profiles import build_native_acp_profile, build_writable_worker_profile
    from agent_mesh.gateway.constants import AGENT_ARGV_TEMPLATES
    from agent_mesh.handoff.models import WRITE_LEAF_TEMPLATES

    registry = DriverManifestRegistry(state_dir=tmp_path)
    profiles = registry.load_base()["cli_profiles"]
    assert "--no-subagents" in profiles["codex"]["optional_flags"]
    for profile in profiles.values():
        assert "--no-subagents" not in profile["acp_args"]

    worker_argv = build_writable_worker_profile("codex").argv
    assert "exec" in worker_argv
    assert "--no-subagents" in worker_argv

    gateway_argv = AGENT_ARGV_TEMPLATES["codex"]
    assert "exec" in gateway_argv
    assert "--no-subagents" in gateway_argv

    write_leaf_argv = WRITE_LEAF_TEMPLATES["codex"]
    assert "exec" in write_leaf_argv
    assert "--no-subagents" in write_leaf_argv

    assert "--no-subagents" not in build_native_acp_profile("codex_acp").argv
    assert "--no-subagents" not in build_native_acp_profile("claude_acp").argv
