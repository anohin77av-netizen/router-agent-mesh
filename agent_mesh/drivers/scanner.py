"""Read-only driver discovery. Persist structured observations, never raw probe output."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

if TYPE_CHECKING:
    from .registry import DriverManifestRegistry

_VERSION = re.compile(r"\b\d+\.\d+\.\d+(?:[-+._a-zA-Z0-9]+)?\b")
_FLAG = re.compile(r"(?<![\w-])--[a-zA-Z0-9][\w-]*", re.ASCII)


def extract_cli_flags(help_text: str) -> list[str]:
    return sorted(set(_FLAG.findall(help_text)))


def _resolve_windows_binary(name: str) -> str | None:
    if name == "agy":
        try:
            from agent_mesh.agent_profiles import resolve_agy_executable

            resolved = resolve_agy_executable()
            if Path(resolved).is_file():
                return resolved
        except Exception:
            pass
    suffixes = [""] if Path(name).suffix else [".exe", ".cmd", ".ps1"]
    return next((p for ext in suffixes if (p := shutil.which(name + ext))), None)


def _run(argv: list[str], timeout: float, *, cwd: Path | None = None) -> tuple[int, str, str]:
    if os.name == "nt":
        name, *args = argv
        binary = _resolve_windows_binary(name)
        if not binary:
            raise FileNotFoundError(name)
        suffix = Path(binary).suffix.lower()
        argv = [binary, *args]
        if suffix in {".cmd", ".bat"}:
            if any(re.search(r'[&|<>^%!()"\r\n]', arg) for arg in args) or re.search(r'[%!"\r\n]', binary):
                raise ValueError("Unsafe batch invocation")
            argv = [str(Path(os.environ["SystemRoot"]) / "System32/cmd.exe"), "/d", "/v:off", "/c", *argv]
        elif suffix == ".ps1":
            shell_exe = shutil.which("pwsh") or shutil.which("powershell") or "powershell.exe"
            argv = [shell_exe, "-NoProfile", "-NonInteractive", "-File", *argv]
        elif suffix != ".exe":
            raise ValueError("Unsupported executable")
    try:
        result = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
            encoding="utf-8",
            errors="replace",
            cwd=str(cwd) if cwd is not None else None,
        )
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout if isinstance(exc.stdout, str) else ""
        stderr = exc.stderr if isinstance(exc.stderr, str) else ""
        return 124, stdout, stderr or "command timed out"
    return int(result.returncode), result.stdout or "", result.stderr or ""


def _cli(name, profile, run, *, resolve_paths: bool = False):
    command = profile.get("command") or profile.get("binary") or profile.get("executable") or name
    prefix = [command] if isinstance(command, str) else list(command)
    resolved_path = _resolve_windows_binary(prefix[0]) if (resolve_paths and os.name == "nt") else shutil.which(prefix[0])
    key = next(
        (k for k in ("version", "known_version", "tested_version", "last_seen_version") if k in profile),
        "version",
    )
    tested_version = profile.get(key)
    version_args = profile.get("version_args", ["--version"])
    try:
        code, stdout, stderr = run(prefix + version_args, 10)
    except FileNotFoundError:
        return {
            "classification": "missing",
            "status": "missing",
            "executable": prefix[0],
            "resolved_path": resolved_path,
            "tested_version": tested_version,
            "observed_version": None,
            "missing_required_flags": [],
            "new_flags": [],
            "observed_flags_count": 0,
        }, {}
    except Exception:
        return {
            "classification": "breaking",
            "status": "breaking",
            "failure": "version",
            "executable": prefix[0],
            "resolved_path": resolved_path,
            "tested_version": tested_version,
        }, {}
    match = _VERSION.search(stdout + "\n" + stderr)
    if code or not match:
        return {
            "classification": "breaking",
            "status": "breaking",
            "failure": "version",
            "executable": prefix[0],
            "resolved_path": resolved_path,
            "tested_version": tested_version,
        }, {}
    version = match.group()
    flags = set()
    extra = profile.get("subcommand_help_args", [])
    if isinstance(extra, dict):
        extra = extra.values()
    for args in [profile.get("help_args", ["--help"]), *extra]:
        try:
            code, stdout, stderr = run(prefix + args, 10)
            if code:
                return {
                    "classification": "breaking",
                    "status": "breaking",
                    "failure": "help",
                    "executable": prefix[0],
                    "resolved_path": resolved_path,
                    "tested_version": tested_version,
                    "observed_version": version,
                }, {}
            flags.update(extract_cli_flags(stdout + "\n" + stderr))
        except Exception:
            return {
                "classification": "breaking",
                "status": "breaking",
                "failure": "help",
                "executable": prefix[0],
                "resolved_path": resolved_path,
                "tested_version": tested_version,
                "observed_version": version,
            }, {}

    required = set(profile.get("required_flags", []))
    optional = set(profile.get("optional_flags", []))
    missing = sorted(required - flags)
    added = sorted(flags - required - optional)
    delta = {}
    if not missing:
        if version != tested_version:
            delta[key] = version
        if added:
            delta["optional_flags"] = sorted(optional.union(added))
    classification = "breaking" if missing else "new_features" if delta else "compatible"
    return {
        "classification": classification,
        "status": classification,
        "executable": prefix[0],
        "resolved_path": resolved_path,
        "tested_version": tested_version,
        "observed_version": version,
        "version": version,
        "missing_required_flags": missing,
        "new_flags": added,
        "observed_flags_count": len(flags),
    }, delta


def _probe_acp(name, config, workspace, state_dir):
    from agent_mesh.acp_client import AcpClient
    from agent_mesh.agent_profiles import build_native_acp_profile

    profile = build_native_acp_profile(config.get("agent_id", name))
    exe = profile.executable
    is_node_script = (
        len(profile.argv) >= 2
        and Path(profile.executable).name.lower().startswith("node")
        and profile.argv[1].endswith(".js")
    )
    if is_node_script:
        if not Path(profile.argv[1]).is_file() and not _resolve_windows_binary(exe):
            raise FileNotFoundError(profile.argv[1])
    elif not Path(exe).is_file() and not _resolve_windows_binary(exe):
        raise FileNotFoundError(exe)

    client = AcpClient(
        profile, state_dir / "driver_probes" / profile.id, workspace=workspace, allow_fs_read=False
    )
    try:
        return client.initialize(timeout_s=10)
    finally:
        client.close()


def _acp(config, observation):
    version = observation.get("protocol_version", observation.get("protocolVersion"))
    supported = config.get("supported_protocol_versions", [1])
    agent = observation.get("agentCapabilities")
    if not isinstance(agent, dict):
        agent = observation
    raw_caps = agent.get("sessionCapabilities")
    if not isinstance(raw_caps, dict):
        raw_caps = agent.get("session_capabilities")
    caps = raw_caps if isinstance(raw_caps, dict) else {}

    supported_caps = {k for k, v in caps.items() if v not in (False, None)}
    if agent.get("loadSession") is True or agent.get("load_session") is True:
        supported_caps.add("load")

    missing = sorted(k for k in config.get("required_capabilities", []) if k not in supported_caps)
    known = set(config.get("known_session_capabilities", []))
    obs_cap_names = sorted(supported_caps)
    new_caps = sorted(supported_caps - known) if known else []
    valid = str(version) in map(str, supported) and not missing and observation.get("ok", True)
    classification = "breaking" if not valid else ("new_features" if new_caps else "compatible")
    return {
        "classification": classification,
        "status": classification,
        "protocol_version": version,
        "observed_capabilities": obs_cap_names,
        "missing_capabilities": missing,
        "new_capabilities": new_caps,
    }


def _fetch_card(url):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url, timeout=10) as response:
        return json.loads(response.read(1024 * 1024))


def _a2a(config, card):
    version = card.get("protocolVersion", card.get("protocol_version", card.get("version")))
    supported = (
        config.get("supported_protocol_versions")
        or config.get("supported_versions")
        or [config.get("protocol_version", "1.0")]
    )
    interfaces = card.get("supportedInterfaces", card.get("supported_interfaces", []))
    bindings = {i.get("protocolBinding") if isinstance(i, dict) else i for i in interfaces}
    required = config.get("required_interfaces", config.get("supported_interfaces", ["JSONRPC"]))
    valid = (
        str(version) in map(str, supported)
        and bool(bindings - {None, ""})
        and all((i.get("protocolBinding") if isinstance(i, dict) else i) in bindings for i in required)
        and ("version" not in config or config["version"] == card.get("version"))
        and card.get("ok", True)
    )
    classification = "compatible" if valid else "breaking"
    return {
        "classification": classification,
        "status": classification,
        "supported_versions": list(supported),
        "observed_card_version": str(version) if version is not None else None,
        "error": None if valid else "agent_card_mismatch",
    }


def scan_drivers(
    registry: Any,
    *,
    workspace: Path,
    state_dir: Path,
    gateway_url: str | None = None,
    propose: bool = True,
    probe_acp: bool = True,
    probe_a2a: bool = True,
    save_golden: bool = False,
    golden_dir: Path | None = None,
    command_runner: Callable[[list[str], float], tuple[int, str, str]] | None = None,
    acp_prober: Callable[[str, dict[str, Any], Path, Path], dict[str, Any]] | None = None,
    a2a_prober: Callable[[str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    source: DriverManifestRegistry = registry
    manifest = source.load_effective()
    now = datetime.now(timezone.utc)
    report: dict[str, Any] = {
        "scanned_at": now.isoformat(),
        "classification": "compatible",
        "cli": {},
        "acp": {},
        "a2a": {},
        "staged_path": None,
        "golden_capture_path": None,
        "breaking_items": [],
        "new_feature_items": [],
    }

    def record(label, result):
        status = result["classification"]
        if status == "breaking":
            report["breaking_items"].append(label)
            report["classification"] = status
        elif status == "new_features":
            report["new_feature_items"].append(label)
            if report["classification"] == "compatible":
                report["classification"] = status
        return result

    updates = {}
    acp_updates: dict[str, Any] = {}
    for name, profile in manifest["cli_profiles"].items():
        result, delta = _cli(name, profile, command_runner or _run, resolve_paths=(command_runner is None))
        report["cli"][name] = record(f"cli:{name}", result)
        if delta:
            updates[name] = delta

    if probe_acp:
        protocol = manifest.get("acp_protocol", {})
        for name, config in protocol.get("agents", {}).items():
            try:
                observation = (acp_prober or _probe_acp)(name, config, workspace, state_dir)
                result = _acp({**protocol, **config}, observation)
                if result["classification"] != "breaking" and result["new_capabilities"]:
                    known = set(
                        config.get("known_session_capabilities")
                        or protocol.get("known_session_capabilities")
                        or []
                    )
                    acp_updates[name] = {
                        "known_session_capabilities": sorted(
                            known | set(result["observed_capabilities"])
                        )
                    }
            except FileNotFoundError:
                result = {"classification": "missing", "status": "missing"}
            except Exception:
                result = {"classification": "breaking", "status": "breaking", "failure": "initialize"}
            report["acp"][name] = record(f"acp:{name}", result)

    if probe_a2a and gateway_url:
        try:
            card = (a2a_prober or _fetch_card)(gateway_url.rstrip("/") + "/.well-known/agent-card.json")
            result = _a2a(manifest.get("a2a_protocol", {}), card)
        except Exception:
            result = {
                "classification": "breaking",
                "status": "breaking",
                "error": "agent_card",
                "failure": "agent_card",
            }
        report["a2a"] = record("a2a", result)

    staged_payload: dict[str, Any] = {}
    if updates:
        staged_payload["cli_profiles"] = updates
    if acp_updates:
        staged_payload["acp_protocol"] = {"agents": acp_updates}
    if propose and staged_payload:
        report["staged_path"] = str(source.save_staged(staged_payload))
    if save_golden or report["breaking_items"]:
        folder = golden_dir or state_dir / "driver_updates" / now.strftime("%Y%m%dT%H%M%S%fZ")
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / "golden_capture.json"
        report["golden_capture_path"] = str(path)
        payload = json.dumps(report, indent=2) + "\n"
        fd, temp_path = tempfile.mkstemp(prefix=".golden_capture.", suffix=".tmp", dir=folder)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp_path, path)
        finally:
            if os.path.exists(temp_path):
                os.unlink(temp_path)
    source.save_last_scan(report)
    return report
