"""Driver manifest loading, validation, deep merging, and atomic state lifecycle."""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import tempfile
from typing import Any

from agent_mesh.workspace_runtime import resolve_runtime_paths

BUNDLED_MANIFEST_PATH: Path = Path(__file__).resolve().with_name("manifest.json")


def _default_state_dir() -> Path:
    try:
        return resolve_runtime_paths(allow_missing_workspace=True).state_dir
    except Exception:
        override = os.environ.get("MESH_STATE_DIR") or os.environ.get("ROUTER_V6_STATE_DIR")
        if override:
            return Path(override).expanduser().resolve()
        if os.name == "nt":
            local = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
            return (Path(local) / "router_agent_mesh").resolve()
        xdg = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
        return (Path(xdg) / "router_agent_mesh").resolve()


def _is_str_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def validate_manifest(data: dict[str, Any]) -> list[str]:
    """Validate a driver manifest dictionary and return human-readable error strings."""
    if not isinstance(data, dict):
        return ["manifest must be a JSON object"]

    errors: list[str] = []

    schema_version = data.get("schema_version")
    if isinstance(schema_version, bool) or not isinstance(schema_version, int) or schema_version != 1:
        errors.append(f"schema_version must be integer 1, got {schema_version!r}")

    cli_profiles = data.get("cli_profiles")
    if not isinstance(cli_profiles, dict) or not cli_profiles:
        errors.append("cli_profiles must be a non-empty object")
    else:
        for key, profile in cli_profiles.items():
            if not isinstance(key, str) or not key.strip():
                errors.append(f"cli_profiles key must be a non-empty string, got {key!r}")
                continue
            if not isinstance(profile, dict):
                errors.append(f"cli_profiles.{key} must be an object")
                continue

            pid = profile.get("id")
            if not isinstance(pid, str) or not pid.strip():
                errors.append(f"cli_profiles.{key}.id must be a non-empty string")

            exe = profile.get("executable")
            if not isinstance(exe, str) or not exe.strip():
                errors.append(f"cli_profiles.{key}.executable must be a non-empty string")

            for req_list in ("required_flags", "optional_flags"):
                if not _is_str_list(profile.get(req_list)):
                    errors.append(f"cli_profiles.{key}.{req_list} must be a list of strings")

            for opt_list in ("version_args", "help_args", "read_only_flags", "write_flags", "acp_args"):
                if opt_list in profile and not _is_str_list(profile[opt_list]):
                    errors.append(f"cli_profiles.{key}.{opt_list} must be a list of strings")

            if "subcommand_help_args" in profile:
                sub_help = profile["subcommand_help_args"]
                if not isinstance(sub_help, list) or not all(_is_str_list(entry) for entry in sub_help):
                    errors.append(
                        f"cli_profiles.{key}.subcommand_help_args must be a list of string lists"
                    )

            for nullable_str in ("tested_version", "default_model"):
                if nullable_str in profile and profile[nullable_str] is not None:
                    val = profile[nullable_str]
                    if not isinstance(val, str) or not val.strip():
                        errors.append(
                            f"cli_profiles.{key}.{nullable_str} must be a non-empty string or null"
                        )

            if "trace_format" in profile and profile["trace_format"] is not None:
                tf = profile["trace_format"]
                if not isinstance(tf, str) or not tf.strip():
                    errors.append(f"cli_profiles.{key}.trace_format must be a non-empty string")

    acp_protocol = data.get("acp_protocol")
    if not isinstance(acp_protocol, dict):
        errors.append("acp_protocol must be an object")
    else:
        acp_versions = acp_protocol.get("supported_protocol_versions")
        if (
            not isinstance(acp_versions, list)
            or not acp_versions
            or any(isinstance(v, bool) or not isinstance(v, int) or v <= 0 for v in acp_versions)
        ):
            errors.append(
                "acp_protocol.supported_protocol_versions must be a non-empty list of positive integers"
            )
        if "known_session_capabilities" in acp_protocol:
            caps = acp_protocol["known_session_capabilities"]
            if not isinstance(caps, list) or not all(isinstance(c, str) and c.strip() for c in caps):
                errors.append(
                    "acp_protocol.known_session_capabilities must be a list of non-empty strings"
                )
        if "agents" in acp_protocol:
            agents = acp_protocol["agents"]
            if not isinstance(agents, dict):
                errors.append("acp_protocol.agents must be an object")
            else:
                for agent_key, agent_cfg in agents.items():
                    if not isinstance(agent_cfg, dict):
                        errors.append(f"acp_protocol.agents.{agent_key} must be an object")
                        continue
                    cli_id = agent_cfg.get("cli_id")
                    if not isinstance(cli_id, str) or not cli_id.strip():
                        errors.append(
                            f"acp_protocol.agents.{agent_key}.cli_id must be a non-empty string"
                        )
                    if "required_capabilities" in agent_cfg and not _is_str_list(
                        agent_cfg["required_capabilities"]
                    ):
                        errors.append(
                            f"acp_protocol.agents.{agent_key}.required_capabilities must be a list of strings"
                        )
                    if "known_session_capabilities" in agent_cfg:
                        caps = agent_cfg["known_session_capabilities"]
                        if not isinstance(caps, list) or not all(
                            isinstance(c, str) and c.strip() for c in caps
                        ):
                            errors.append(
                                f"acp_protocol.agents.{agent_key}.known_session_capabilities must be a list of non-empty strings"
                            )

    a2a_protocol = data.get("a2a_protocol")
    if not isinstance(a2a_protocol, dict):
        errors.append("a2a_protocol must be an object")
    else:
        a2a_versions = a2a_protocol.get("supported_versions")
        if (
            not isinstance(a2a_versions, list)
            or not a2a_versions
            or any(not isinstance(v, str) or not v.strip() for v in a2a_versions)
        ):
            errors.append("a2a_protocol.supported_versions must be a non-empty list of non-empty strings")
        if "methods_by_version" in a2a_protocol:
            mbv = a2a_protocol["methods_by_version"]
            if not isinstance(mbv, dict):
                errors.append("a2a_protocol.methods_by_version must be an object")
            else:
                for ver_key, methods in mbv.items():
                    if not _is_str_list(methods):
                        errors.append(
                            f"a2a_protocol.methods_by_version.{ver_key} must be a list of strings"
                        )

    return errors


def deep_merge_manifest(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """Deep-merge manifest dictionaries without mutating inputs; lists/scalars replace cleanly."""
    merged = copy.deepcopy(base)
    for key, value in override.items():
        if key in merged and isinstance(merged[key], dict) and isinstance(value, dict):
            merged[key] = deep_merge_manifest(merged[key], value)
        else:
            merged[key] = copy.deepcopy(value)
    return merged


def _load_json_dict(path: Path, *, label: str) -> dict[str, Any]:
    raw = path.read_text(encoding="utf-8")
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise ValueError(f"{label} at {path} must be a JSON object")
    return parsed


def _atomic_write_json(path: Path, data: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return path


class DriverManifestRegistry:
    """Manage bundled driver manifest, state overrides, staged updates, and rollbacks."""

    def __init__(
        self,
        state_dir: Path | None = None,
        base_manifest_path: Path | None = None,
    ) -> None:
        self.state_dir = (
            Path(state_dir).expanduser().resolve() if state_dir is not None else _default_state_dir()
        )
        self.base_manifest_path = (
            Path(base_manifest_path).expanduser().resolve()
            if base_manifest_path is not None
            else BUNDLED_MANIFEST_PATH
        )

    @property
    def override_path(self) -> Path:
        return self.state_dir / "drivers.override.json"

    @property
    def staged_path(self) -> Path:
        return self.state_dir / "drivers.staged.json"

    @property
    def rollback_path(self) -> Path:
        return self.state_dir / "drivers.rollback.json"

    @property
    def last_scan_path(self) -> Path:
        return self.state_dir / "drivers.last_scan.json"

    def load_base(self) -> dict[str, Any]:
        return _load_json_dict(self.base_manifest_path, label="base driver manifest")

    def load_override(self) -> dict[str, Any]:
        if not self.override_path.exists():
            return {}
        return _load_json_dict(self.override_path, label="driver override manifest")

    def load_effective(self) -> dict[str, Any]:
        base = self.load_base()
        override = self.load_override()
        merged = deep_merge_manifest(base, override) if override else base
        errors = validate_manifest(merged)
        if errors:
            raise ValueError(f"Invalid effective driver manifest: {'; '.join(errors)}")
        return merged

    def load_staged(self) -> dict[str, Any] | None:
        if not self.staged_path.exists():
            return None
        return _load_json_dict(self.staged_path, label="staged driver manifest")

    def load_rollback(self) -> dict[str, Any] | None:
        if not self.rollback_path.exists():
            return None
        return _load_json_dict(self.rollback_path, label="rollback driver manifest")

    def load_last_scan(self) -> dict[str, Any] | None:
        if not self.last_scan_path.exists():
            return None
        return _load_json_dict(self.last_scan_path, label="last driver scan report")

    def save_staged(self, data: dict[str, Any]) -> Path:
        if not isinstance(data, dict):
            raise ValueError("staged driver manifest must be a JSON object")
        merged = deep_merge_manifest(self.load_effective(), data)
        errors = validate_manifest(merged)
        if errors:
            raise ValueError(f"Invalid staged driver manifest: {'; '.join(errors)}")
        return _atomic_write_json(self.staged_path, data)

    def save_last_scan(self, report: dict[str, Any]) -> Path:
        if not isinstance(report, dict):
            raise ValueError("driver scan report must be a JSON object")
        return _atomic_write_json(self.last_scan_path, report)

    def apply_staged_atomic(self) -> dict[str, Any]:
        if not self.staged_path.exists():
            raise FileNotFoundError(f"No staged driver manifest at {self.staged_path}")
        staged = _load_json_dict(self.staged_path, label="staged driver manifest")
        previous_override = self.load_override()
        merged_override = (
            deep_merge_manifest(previous_override, staged) if previous_override else staged
        )
        merged = deep_merge_manifest(self.load_base(), merged_override)
        errors = validate_manifest(merged)
        if errors:
            raise ValueError(f"Invalid staged driver manifest: {'; '.join(errors)}")

        _atomic_write_json(self.rollback_path, previous_override)
        _atomic_write_json(self.override_path, merged_override)
        self.staged_path.unlink(missing_ok=True)
        return merged

    def rollback_atomic(self) -> dict[str, Any]:
        if not self.rollback_path.exists():
            raise FileNotFoundError(f"No rollback driver manifest at {self.rollback_path}")
        rollback_data = _load_json_dict(self.rollback_path, label="rollback driver manifest")
        merged = deep_merge_manifest(self.load_base(), rollback_data) if rollback_data else self.load_base()
        errors = validate_manifest(merged)
        if errors:
            raise ValueError(f"Invalid rollback driver manifest: {'; '.join(errors)}")

        if rollback_data:
            _atomic_write_json(self.override_path, rollback_data)
        else:
            self.override_path.unlink(missing_ok=True)
        self.rollback_path.unlink(missing_ok=True)
        return self.load_effective()

    def status_snapshot(self) -> dict[str, Any]:
        effective = self.load_effective()
        cli_profiles = effective["cli_profiles"]
        effective_cli_versions = {
            str(profile.get("id") or key): profile.get("tested_version")
            for key, profile in cli_profiles.items()
        }
        return {
            "schema_version": effective["schema_version"],
            "has_override": self.override_path.is_file(),
            "has_staged": self.staged_path.is_file(),
            "has_rollback": self.rollback_path.is_file(),
            "cli_count": len(cli_profiles),
            "supported_a2a_versions": list(effective["a2a_protocol"]["supported_versions"]),
            "supported_acp_versions": list(effective["acp_protocol"]["supported_protocol_versions"]),
            "last_scan": self.load_last_scan(),
            "effective_cli_versions": effective_cli_versions,
        }
