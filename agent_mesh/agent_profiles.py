"""Agent Profiles and Capability Registry for Agent Mesh.

Manages strict configuration profiles for external CLI agents (Cursor, Codex, Grok, Agy, Qwen, DSH):
- Defines transport mode ("acp_stdio", "headless_json", "shell_transport").
- Validates executable, argv, integer protocolVersion: 1.
- Enforces MK4 boundaries (no recursive multi-hop delegation).
- Stores workspace policy, budgets, permissions policy, and observed capabilities.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
import json
import os
from pathlib import Path
import re
import shutil
import sys
from typing import Any


ALLOWED_TRANSPORTS = {"acp_stdio", "headless_json", "shell_transport"}


@dataclass
class AgentProfile:
    id: str
    transport: str
    executable: str
    argv: list[str]
    protocol_version: int = 1
    adapter_info: dict[str, Any] | None = None
    workspace_policy: dict[str, Any] = field(default_factory=lambda: {"allow_write": True, "read_only": False})
    env_allowlist: list[str] = field(default_factory=lambda: ["PATH", "SYSTEMROOT", "TEMP", "TMP", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "PYTHONPATH"])
    budgets: dict[str, Any] = field(default_factory=lambda: {"max_turn_budget_s": 120.0, "reconnect_grace_s": 15.0})
    permissions_policy: dict[str, Any] = field(default_factory=lambda: {"auto_approve": []})
    observed_capabilities: dict[str, Any] = field(default_factory=dict)
    env_overrides: dict[str, str] = field(default_factory=dict)
    system_prompt_override: str | None = None

    def __post_init__(self) -> None:
        if self.transport not in ALLOWED_TRANSPORTS:
            raise ValueError(f"Invalid transport: {self.transport!r}; allowed: {ALLOWED_TRANSPORTS}")
        if not isinstance(self.protocol_version, int) or self.protocol_version != 1:
            raise ValueError(f"protocol_version must be integer 1, got {self.protocol_version!r}")
        if not isinstance(self.argv, list) or not all(isinstance(x, str) for x in self.argv):
            raise ValueError("argv must be a list of strings")
        if not isinstance(self.env_overrides, dict) or not all(
            isinstance(key, str) and isinstance(value, str)
            for key, value in self.env_overrides.items()
        ):
            raise ValueError("env_overrides must be a dict of strings")
        if self.system_prompt_override is not None and not isinstance(self.system_prompt_override, str):
            raise ValueError("system_prompt_override must be a string or None")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AgentProfile:
        d = dict(data)
        raw_env_overrides = d.get("env_overrides", {})
        env_overrides = dict(raw_env_overrides) if isinstance(raw_env_overrides, dict) else raw_env_overrides
        return cls(
            id=str(d["id"]),
            transport=str(d.get("transport", "acp_stdio")),
            executable=str(d.get("executable", d["id"])),
            argv=list(d.get("argv", [d.get("executable", d["id"])])),
            protocol_version=int(d.get("protocol_version", 1)),
            adapter_info=d.get("adapter_info"),
            workspace_policy=dict(d.get("workspace_policy", {"allow_write": True, "read_only": False})),
            env_allowlist=list(d.get("env_allowlist", ["PATH", "SYSTEMROOT", "TEMP", "TMP", "USERPROFILE", "LOCALAPPDATA", "APPDATA"])),
            budgets=dict(d.get("budgets", {"max_turn_budget_s": 120.0, "reconnect_grace_s": 15.0})),
            permissions_policy=dict(d.get("permissions_policy", {"auto_approve": []})),
            observed_capabilities=dict(d.get("observed_capabilities", {})),
            env_overrides=env_overrides,
            system_prompt_override=d.get("system_prompt_override"),
        )


_NPM_ENTRY = re.compile(
    r'"(?:%~?dp0%?|\$\{?basedir\}?)[\\/]*(node_modules[\\/][^"]+?\.(?:js|exe))"',
    re.IGNORECASE,
)


def _npm_shim_entry(shim: Path) -> Path | None:
    try:
        content = shim.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    match = _NPM_ENTRY.search(content)
    if match is None:
        return None
    return (shim.parent / match.group(1).replace("\\", "/")).resolve()


def resolve_agy_executable(explicit_bin: str | None = None) -> str:
    """Resolve `agy.exe` on Windows even when minimal service PATH omits `%LOCALAPPDATA%\\agy\\bin`."""
    if explicit_bin:
        raw = explicit_bin.strip()
        if Path(raw).is_file():
            return str(Path(raw).resolve())
    found = shutil.which("agy") or shutil.which("agy.exe")
    if found:
        return found
    local_app = os.environ.get("LOCALAPPDATA", "")
    if local_app:
        candidate = Path(local_app) / "agy" / "bin" / "agy.exe"
        if candidate.is_file():
            return str(candidate)
    return explicit_bin or "agy"


def resolve_claude_cli_command(claude_bin: str | None = None) -> tuple[str, list[str]]:
    """Resolve `claude` executable bypassing Windows npm `.cmd` quoting issues."""
    raw = claude_bin or shutil.which("claude") or shutil.which("claude.cmd") or "claude"
    bin_path = Path(raw)
    if bin_path.suffix.lower() in {".cmd", ".bat"} and bin_path.is_file():
        entry = _npm_shim_entry(bin_path)
        if entry is not None and entry.is_file() and entry.suffix.lower() == ".exe":
            resolved = str(entry)
            return resolved, [resolved]
    return raw, [raw]


def resolve_codex_cli_command(codex_bin: str | None = None) -> tuple[str, list[str]]:
    """Resolve `codex` executable (unwrapping npm `.cmd` -> `[node.exe, codex.js]`)."""
    return resolve_npm_acp_command(
        "codex", "@openai/codex/bin/codex.js", explicit_bin=codex_bin
    )


def resolve_npm_acp_command(
    cmd_name: str,
    fallback_rel_js: str,
    *,
    extra_args: tuple[str, ...] = (),
    explicit_bin: str | None = None,
) -> tuple[str, list[str]]:
    """Resolve an ACP executable, bypassing npm's Windows shell shims."""
    if explicit_bin is None:
        raw_bin = (
            shutil.which(cmd_name)
            or shutil.which(f"{cmd_name}.cmd")
            or shutil.which(f"{cmd_name}.CMD")
            or shutil.which(f"{cmd_name}.exe")
            or shutil.which(f"{cmd_name}.bat")
            or shutil.which(f"{cmd_name}.ps1")
            or cmd_name
        )
    else:
        raw_bin = explicit_bin.strip() or cmd_name
        if not Path(raw_bin).exists():
            raw_bin = shutil.which(raw_bin) or raw_bin

    bin_path = Path(raw_bin)
    suffix = bin_path.suffix.lower()
    cmd_sibling = bin_path.with_suffix(".cmd")
    if not cmd_sibling.is_file():
        cmd_sibling = bin_path.with_suffix(".CMD")
    if suffix not in {".cmd", ".bat", ".ps1"} and (suffix or not cmd_sibling.is_file()):
        return raw_bin, [raw_bin, *extra_args]

    # Windows CreateProcess needs node.exe rather than an alias or a shell shim.
    local_node = bin_path.parent / "node.exe"
    if local_node.is_file():
        node_path = local_node
    else:
        discovered_node = shutil.which("node.exe") or shutil.which("node")
        node_path = Path(discovered_node) if discovered_node else local_node
        if os.name == "nt" and node_path.suffix.lower() != ".exe":
            node_path = local_node

    parsed_entry = _npm_shim_entry(bin_path) if suffix else None
    if suffix in {"", ".ps1"} and (parsed_entry is None or not parsed_entry.is_file()):
        parsed_entry = _npm_shim_entry(cmd_sibling) or parsed_entry
    canonical_entry = (bin_path.parent / "node_modules" / fallback_rel_js).resolve()
    if parsed_entry is not None and parsed_entry.is_file():
        entry_js = parsed_entry
    elif canonical_entry.is_file() or parsed_entry is None:
        entry_js = canonical_entry
    else:
        entry_js = parsed_entry

    node_exe = str(node_path.resolve())
    return node_exe, [node_exe, str(entry_js), *extra_args]


def resolve_qwen_acp_command(qwen_bin: str | None = None) -> tuple[str, list[str]]:
    """Resolve Qwen ACP stdio command."""
    return resolve_npm_acp_command(
        "qwen", "@qwen-code/qwen-code/cli-entry.js", extra_args=("--acp",), explicit_bin=qwen_bin
    )


def resolve_codex_acp_command(codex_bin: str | None = None) -> tuple[str, list[str]]:
    """Resolve the native Codex ACP adapter."""
    return resolve_npm_acp_command(
        "codex-acp", "@agentclientprotocol/codex-acp/dist/index.js", explicit_bin=codex_bin
    )


def resolve_claude_acp_command(claude_bin: str | None = None) -> tuple[str, list[str]]:
    """Resolve the native Claude Agent ACP adapter."""
    return resolve_npm_acp_command(
        "claude-agent-acp", "@agentclientprotocol/claude-agent-acp/dist/index.js", explicit_bin=claude_bin
    )


def resolve_qwen_cli_command(qwen_bin: str | None = None) -> tuple[str, list[str]]:
    """Resolve Qwen headless CLI command bypassing Windows npm `.cmd` / `.ps1` shims."""
    return resolve_npm_acp_command(
        "qwen", "@qwen-code/qwen-code/cli-entry.js", explicit_bin=qwen_bin
    )


_CMD_METACHARS = frozenset('&|<>^%!"\r\n')


def avoid_batch_shim(argv: list[str]) -> list[str]:
    """cmd.exe re-reads the arguments of a .cmd/.bat launcher, so a prompt could become a command.

    Ordinary arguments keep the launcher. Arguments with cmd metacharacters go through the .ps1
    sibling that npm and cursor-agent install next to it; without one the launch is refused."""
    if not argv:
        return argv
    launcher = Path(argv[0])
    if launcher.suffix.lower() not in {".cmd", ".bat"} or not any(_CMD_METACHARS & set(a) for a in argv[1:]):
        return argv
    script = launcher.with_suffix(".ps1")
    if not script.is_file():
        raise ValueError(f"arguments cannot be passed safely to {launcher.name}: no {script.name} next to it")
    ps = shutil.which("powershell.exe") or shutil.which("powershell") or "powershell.exe"
    return [ps, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script), *argv[1:]]


def resolve_cursor_cli_command(cursor_bin: str | None = None) -> tuple[str, list[str]]:
    """Resolve `cursor-agent` avoiding Windows PowerShell ExecutionPolicy failures on `.ps1` shims."""
    if cursor_bin:
        raw = cursor_bin.strip()
        p = Path(raw)
        if p.is_file():
            if p.suffix.lower() == ".ps1":
                cmd_sib = p.with_suffix(".cmd")
                if cmd_sib.is_file():
                    return str(cmd_sib), [str(cmd_sib)]
                ps = shutil.which("powershell.exe") or shutil.which("powershell") or "powershell.exe"
                return ps, [ps, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(p)]
            return str(p), [str(p)]
    for name in ("cursor-agent.cmd", "cursor-agent.exe", "cursor-agent", "cursor.cmd", "cursor"):
        found = shutil.which(name)
        if not found:
            continue
        p = Path(found)
        if p.suffix.lower() == ".ps1":
            cmd_sib = p.with_suffix(".cmd")
            if cmd_sib.is_file():
                return str(cmd_sib), [str(cmd_sib)]
            ps = shutil.which("powershell.exe") or shutil.which("powershell") or "powershell.exe"
            return ps, [ps, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(p)]
        return str(p), [str(p)]
    local_app = os.environ.get("LOCALAPPDATA", "")
    if local_app:
        candidate = Path(local_app) / "cursor-agent" / "cursor-agent.cmd"
        if candidate.is_file():
            return str(candidate), [str(candidate)]
    fallback = cursor_bin or "cursor-agent"
    return fallback, [fallback]


def build_native_acp_profile(agent_id: str, *, process_per_session: bool = False) -> AgentProfile:
    """Build a read-only native ACP v1 profile."""
    from .session_modes import PROFILE_SESSION_CAPABILITIES

    norm_id = str(agent_id or "").strip().lower()
    if norm_id in {"agy", "agy_acp"}:
        agy_bin = resolve_agy_executable()
        agy_argv = [agy_bin, "acp", "--sandbox", "--stdio"]
        if process_per_session:
            agy_argv.append("--process-per-session")
        return AgentProfile(
            id="agy_acp",
            transport="acp_stdio",
            executable=agy_bin,
            argv=agy_argv,
            workspace_policy={"allow_write": False, "read_only": True},
            observed_capabilities={
                "acp_v1": True,
                "native_acp": True,
                "native_conversation_continuation": True,
                "session_list": True,
                "session_load": True,
                "session_resume": True,
                "session_fork": True,
                "session_close": True,
                "mcp_http": True,
                "auto_review": True,
                "system_prompt_append": True,
                "session_capabilities": dict(PROFILE_SESSION_CAPABILITIES["agy_acp"]),
            },
        )
    if norm_id in {"grok", "grok_acp"}:
        grok_bin = shutil.which("grok") or "grok"
        return AgentProfile(
            id="grok_acp",
            transport="acp_stdio",
            executable=grok_bin,
            argv=[grok_bin, "agent", "--no-leader", "stdio"],
            workspace_policy={"allow_write": False, "read_only": True},
            observed_capabilities={
                "acp_v1": True,
                "native_acp": True,
                "native_conversation_continuation": True,
                "session_list": True,
                "session_load": True,
                "session_resume": True,
                "session_fork": False,
                "session_close": True,
                "mcp_http": True,
                "mcp_sse": True,
                "default_model": "grok-4.7",
                "reasoning_effort": True,
                "x_ai_hooks": True,
                "session_capabilities": dict(PROFILE_SESSION_CAPABILITIES["grok_acp"]),
            },
        )
    if norm_id in {"qwen", "qwen_acp"}:
        node_exe, base_qwen_argv = resolve_qwen_acp_command()
        policy_flags = ["--approval-mode", "plan", "--max-subagent-depth", "1"]
        if base_qwen_argv and base_qwen_argv[-1] == "--acp":
            qwen_argv = [*base_qwen_argv[:-1], *policy_flags, "--acp"]
        else:
            qwen_argv = [*base_qwen_argv, *policy_flags]
        return AgentProfile(
            id="qwen_acp",
            transport="acp_stdio",
            executable=node_exe,
            argv=qwen_argv,
            workspace_policy={"allow_write": False, "read_only": True},
            permissions_policy={"auto_approve": [], "use_structured_evaluator": True},
            observed_capabilities={
                "acp_v1": True,
                "native_acp": True,
                "native_conversation_continuation": True,
                "session_list": True,
                "session_load": True,
                "session_resume": True,
                "session_fork": False,
                "session_close": False,
                "mcp_http": True,
                "mcp_sse": True,
                "reasoning_effort": True,
                "approval_mode_plan": True,
                "max_subagent_depth": 1,
                "session_capabilities": dict(PROFILE_SESSION_CAPABILITIES["qwen_acp"]),
            },
        )
    if norm_id in {"codex_acp", "claude_acp"}:
        is_codex = norm_id == "codex_acp"
        resolver = resolve_codex_acp_command if is_codex else resolve_claude_acp_command
        executable, argv = resolver()
        obs_caps: dict[str, Any] = {
            "acp_v1": True,
            "native_acp": True,
            "native_conversation_continuation": True,
            "session_fork": True,
            "mcp_http": True,
            "mcp_acp": True,
            "session_capabilities": dict(PROFILE_SESSION_CAPABILITIES[norm_id]),
        }
        if not is_codex:
            obs_caps["mcp_sse"] = True
        return AgentProfile(
            id=norm_id,
            transport="acp_stdio",
            executable=executable,
            argv=argv,
            workspace_policy={"allow_write": False, "read_only": True},
            env_overrides={"INITIAL_AGENT_MODE": "read-only"} if is_codex else {},
            observed_capabilities=obs_caps,
        )
    raise ValueError(f"Unsupported native ACP agent: {agent_id!r}")


def build_writable_acp_profile(agent_id: str, *, process_per_session: bool = False) -> AgentProfile:
    """Build a writable native ACP v1 profile for isolated .worktrees/<task> execution."""
    base = build_native_acp_profile(agent_id, process_per_session=process_per_session)
    argv = list(base.argv)
    env_overrides = dict(base.env_overrides)
    obs_caps = dict(base.observed_capabilities)

    if base.id == "qwen_acp":
        updated_argv: list[str] = []
        skip_next = False
        for idx, arg in enumerate(argv):
            if skip_next:
                skip_next = False
                continue
            if arg == "--approval-mode" and idx + 1 < len(argv) and argv[idx + 1] == "plan":
                updated_argv.extend(["--approval-mode", "default"])
                skip_next = True
            elif arg == "--approval-mode=plan":
                updated_argv.append("--approval-mode=default")
            else:
                updated_argv.append(arg)
        argv = updated_argv
        obs_caps.pop("approval_mode_plan", None)
    elif base.id == "agy_acp":
        updated_argv = []
        skip_next = False
        for idx, arg in enumerate(argv):
            if skip_next:
                skip_next = False
                continue
            if arg == "--mode" and idx + 1 < len(argv) and argv[idx + 1] == "plan":
                skip_next = True
                continue
            if arg == "--mode=plan":
                continue
            updated_argv.append(arg)
        argv = updated_argv
    elif base.id == "codex_acp":
        env_overrides["INITIAL_AGENT_MODE"] = "workspace-write"

    return AgentProfile(
        id=base.id,
        transport=base.transport,
        executable=base.executable,
        argv=argv,
        protocol_version=base.protocol_version,
        adapter_info=dict(base.adapter_info) if base.adapter_info is not None else None,
        workspace_policy={"allow_write": True, "read_only": False},
        env_allowlist=list(base.env_allowlist),
        budgets=dict(base.budgets),
        permissions_policy=dict(base.permissions_policy),
        observed_capabilities=obs_caps,
        env_overrides=env_overrides,
        system_prompt_override=base.system_prompt_override,
    )


def get_default_profiles() -> dict[str, AgentProfile]:
    """Returns builtin profiles discovered during P0 environment survey."""
    from .session_modes import PROFILE_SESSION_CAPABILITIES

    profiles: dict[str, AgentProfile] = {}

    # Cursor
    cursor_bin, _cursor_argv = resolve_cursor_cli_command()
    adapter_script = str((Path(__file__).resolve().parent / "acp_headless_adapter.py").resolve())
    profiles["cursor"] = AgentProfile(
        id="cursor",
        transport="acp_stdio",
        executable=sys.executable,
        argv=[sys.executable, adapter_script, "--agent", "cursor"],
        adapter_info={"wrapper": "headless_wrapper", "target_cli": cursor_bin,
                      "cli_timeout_s": 90.0, "trust_workspace": False},
        workspace_policy={"allow_write": False, "read_only": True},
        observed_capabilities={"acp_v1": True, "emulated_acp": True, "native_acp": False,
                               "native_conversation_continuation": False,
                               "permission_callbacks": False, "fs_tools": False, "terminal": False,
                               "session_capabilities": dict(PROFILE_SESSION_CAPABILITIES["cursor"])},
    )

    # Codex
    codex_bin = shutil.which("codex") or "codex"
    profiles["codex"] = AgentProfile(
        id="codex",
        transport="acp_stdio",
        executable=sys.executable,
        argv=[sys.executable, adapter_script, "--agent", "codex"],
        adapter_info={"wrapper": "codex_acp_adapter", "target_cli": codex_bin,
                      "cli_timeout_s": 90.0, "trust_workspace": False},
        workspace_policy={"allow_write": False, "read_only": True},
        observed_capabilities={"acp_v1": True, "emulated_acp": True, "native_acp": False,
                               "native_conversation_continuation": False,
                               "permission_callbacks": False, "fs_tools": False, "terminal": False,
                               "session_capabilities": dict(PROFILE_SESSION_CAPABILITIES["codex"])},
    )

    # Grok
    grok_bin = shutil.which("grok") or "grok"
    profiles["grok"] = AgentProfile(
        id="grok",
        transport="headless_json",
        executable=grok_bin,
        argv=[
            grok_bin,
            "--tools",
            "read_file,grep,list_dir",
            "--max-turns",
            "5",
            "--disable-web-search",
            "--no-subagents",
            "--no-memory",
            "--reasoning-effort",
            "medium",
        ],
        workspace_policy={"allow_write": False, "read_only": True},
        observed_capabilities={"acp_v1": False, "headless_json": True, "native_acp": False,
                               "native_conversation_continuation": False, "permission_callbacks": False,
                               "session_capabilities": dict(PROFILE_SESSION_CAPABILITIES["grok"])},
    )

    # Agy
    profiles["agy"] = AgentProfile(
        id="agy",
        transport="headless_json",
        executable="agy",
        argv=["agy", "--mode", "plan", "--sandbox"],
        workspace_policy={"allow_write": False, "read_only": True},
        observed_capabilities={"acp_v1": False, "headless_json": True, "native_acp": False,
                               "native_conversation_continuation": False, "permission_callbacks": False,
                               "session_capabilities": dict(PROFILE_SESSION_CAPABILITIES["agy"])},
    )

    # Qwen (legacy shell_transport entry preserved for session_capabilities compat)
    qwen_bin = shutil.which("qwen") or "qwen"
    profiles["qwen"] = AgentProfile(
        id="qwen",
        transport="shell_transport",
        executable=qwen_bin,
        argv=[qwen_bin, "serve", "--enable-session-shell"],
        observed_capabilities={"acp_v1": False, "shell_transport": True, "native_acp": False,
                               "model_free_tool_provider": True, "permission_callbacks": False,
                               "session_capabilities": dict(PROFILE_SESSION_CAPABILITIES["qwen_shell"])},
    )

    # Qwen shell tool-provider profile (preserved untouched for QwenServeSupervisor)
    profiles["qwen_shell"] = AgentProfile(
        id="qwen_shell",
        transport="shell_transport",
        executable=qwen_bin,
        argv=[qwen_bin, "serve", "--enable-session-shell"],
        observed_capabilities={"acp_v1": False, "shell_transport": True, "native_acp": False,
                               "model_free_tool_provider": True, "permission_callbacks": False,
                               "session_capabilities": dict(PROFILE_SESSION_CAPABILITIES["qwen_shell"])},
    )

    # Native ACP v1 profiles
    profiles["agy_acp"] = build_native_acp_profile("agy")
    profiles["grok_acp"] = build_native_acp_profile("grok")
    profiles["qwen_acp"] = build_native_acp_profile("qwen")
    profiles["codex_acp"] = build_native_acp_profile("codex_acp")
    profiles["claude_acp"] = build_native_acp_profile("claude_acp")

    # DSH
    repo_dsh = Path(__file__).resolve().parent.parent / "scripts" / "dsh_headless.py"
    dsh_argv = [sys.executable, str(repo_dsh)] if repo_dsh.exists() else [sys.executable, "-m", "agent_mesh.dsh_headless"]
    profiles["dsh"] = AgentProfile(
        id="dsh",
        transport="headless_json",
        executable=sys.executable,
        argv=dsh_argv,
        workspace_policy={"allow_write": False, "read_only": True},
        observed_capabilities={"acp_v1": False, "headless_json": True, "native_acp": False,
                               "native_conversation_continuation": False, "permission_callbacks": False,
                               "session_capabilities": dict(PROFILE_SESSION_CAPABILITIES["dsh"])},
    )

    return profiles


def build_writable_worker_profile(
    agent_id: str,
    *,
    add_dirs: Sequence[str] = (),
) -> AgentProfile:
    """Build a writable headless worker profile without mutating read-only defaults."""
    from .session_modes import PROFILE_SESSION_CAPABILITIES

    norm_id = str(agent_id or "").strip().lower()
    add_dir_args: list[str] = []
    for directory in add_dirs:
        clean_dir = str(directory).strip() if directory is not None else ""
        if clean_dir:
            add_dir_args.extend(["--add-dir", clean_dir])

    if norm_id == "dsh":
        repo_dsh = Path(__file__).resolve().parent.parent / "scripts" / "dsh_headless.py"
        if repo_dsh.exists():
            executable = sys.executable
            base_argv = [sys.executable, str(repo_dsh)]
        else:
            dsh_bin = shutil.which("dsh") or "dsh"
            executable = dsh_bin
            base_argv = [dsh_bin, "--profile", "headless"]
        argv = [*base_argv, "--permission-mode", "workspace-write", "--json", *add_dir_args]
    elif norm_id == "codex":
        codex_bin = shutil.which("codex") or "codex"
        executable = codex_bin
        argv = [codex_bin, "exec", "-s", "workspace-write", "--no-subagents", "--json", "--skip-git-repo-check", *add_dir_args]
    elif norm_id == "grok":
        grok_bin = shutil.which("grok") or "grok"
        executable = grok_bin
        argv = [
            grok_bin,
            "--max-turns",
            "35",
            "--reasoning-effort",
            "medium",
            "--output-format",
            "streaming-json",
            "--disable-web-search",
            "--no-subagents",
            "--no-memory",
        ]
    elif norm_id == "claude":
        claude_bin = shutil.which("claude") or "claude"
        executable = claude_bin
        argv = [claude_bin, "-p", "--output-format", "json", "--permission-mode", "acceptEdits", *add_dir_args]
    elif norm_id == "qwen":
        qwen_bin = shutil.which("qwen") or "qwen"
        executable = qwen_bin
        argv = [
            qwen_bin,
            "--approval-mode",
            "auto-edit",
            "--output-format",
            "json",
            "--max-subagent-depth",
            "1",
            "--max-wall-time",
            "300s",
            "--max-tool-calls",
            "60",
        ]
    elif norm_id == "agy":
        agy_bin = shutil.which("agy") or "agy"
        executable = agy_bin
        argv = [agy_bin, "--mode", "accept-edits", "--sandbox", "--output-format", "stream-json"]
    else:
        raise ValueError(f"Unsupported writable worker agent: {agent_id!r}")

    observed_capabilities: dict[str, Any] = {
        "acp_v1": False,
        "headless_json": True,
        "native_acp": False,
        "native_conversation_continuation": False,
        "permission_callbacks": False,
        "writable_worker": True,
    }
    if norm_id in PROFILE_SESSION_CAPABILITIES:
        observed_capabilities["session_capabilities"] = dict(PROFILE_SESSION_CAPABILITIES[norm_id])

    return AgentProfile(
        id=f"{norm_id}_worker",
        transport="headless_json",
        executable=executable,
        argv=argv,
        workspace_policy={"allow_write": True, "read_only": False},
        observed_capabilities=observed_capabilities,
    )


class AgentProfileRegistry:
    """Registry loading and caching agent profiles."""

    def __init__(self, config_path: Path | None = None) -> None:
        self.config_path = config_path
        self._profiles: dict[str, AgentProfile] = get_default_profiles()
        if self.config_path and Path(self.config_path).exists():
            self.load_from_file(Path(self.config_path))

    def load_from_file(self, path: Path) -> None:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                for p_id, p_data in data.items():
                    if isinstance(p_data, dict):
                        p_data.setdefault("id", p_id)
                        self._profiles[p_id] = AgentProfile.from_dict(p_data)
        except Exception:
            pass

    def get(self, agent_id: str) -> AgentProfile | None:
        return self._profiles.get(agent_id)

    def list_profiles(self) -> list[AgentProfile]:
        return list(self._profiles.values())

    def register(self, profile: AgentProfile) -> None:
        self._profiles[profile.id] = profile


def get_profile_by_id(profile_id: str) -> AgentProfile:
    registry = AgentProfileRegistry()
    prof = registry.get(profile_id)
    if prof is None:
        raise KeyError(f"Agent profile '{profile_id}' not found in registry")
    return prof
