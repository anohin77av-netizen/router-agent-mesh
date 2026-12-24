"""Standalone CLI entrypoint for Router Agent Mesh (`agent-mesh`).

Provides subcommands for initialization, environment diagnostics, gateway serving,
task tracking, cancellation, reconciliation, and direct command execution.
"""

from __future__ import annotations

from agent_mesh import __version__
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from typing import Any

from agent_mesh.events import redact_secrets
from agent_mesh.runtime_config import RuntimeConfig
from agent_mesh.workspace_runtime import RuntimePaths, resolve_runtime_paths, require_initialized


def default_state_dir() -> Path:
    return resolve_runtime_paths().state_dir


def _runtime_paths(args, *, initializing=False) -> RuntimePaths:
    return resolve_runtime_paths(workspace=getattr(args, "workspace", None),
                                 state_dir=getattr(args, "state_dir", None),
                                 allow_missing_workspace=initializing)


def cmd_init(args: argparse.Namespace) -> int:
    paths = _runtime_paths(args, initializing=True)
    workspace, state_dir = paths.workspace, paths.state_dir
    gateway_url = getattr(args, "gateway_url", None) or "http://127.0.0.1:4940"
    force = bool(getattr(args, "force", False))

    workspace.mkdir(parents=True, exist_ok=True)

    try:
        cfg = RuntimeConfig(
            workspace=workspace,
            state_dir=state_dir,
            gateway_url=gateway_url,
            role="operator",
        )
        cfg.initialize_credentials(overwrite=force)
        from agent_mesh.task_store import TaskBook
        TaskBook(state_dir / "tasks.sqlite3")
    except Exception as exc:
        print(f"Initialization error: {exc}", file=sys.stderr)
        return 1

    print("Router Agent Mesh initialized successfully:")
    print(f"  Workspace:      {workspace}")
    print(f"  State dir:      {state_dir}")
    print(f"  Gateway URL:    {gateway_url}")
    print(f"  Registry:       {cfg.registry_path}")
    print(f"  Credentials:    {state_dir / 'credentials'} [operator, worker, observer]")
    print("  Security (MK7): Token values are redacted; inspect only private token files.")
    return 0


def _resolve_port(explicit: int | None, env_names: str | tuple[str, ...], default: int) -> int:
    if explicit is not None:
        return int(explicit)
    names = (env_names,) if isinstance(env_names, str) else env_names
    for env_name in names:
        raw = os.environ.get(env_name, "").strip()
        if raw:
            try:
                return int(raw)
            except ValueError:
                continue
    return default


def _probe_loopback_json(url: str, timeout_s: float = 1.5) -> tuple[int, dict]:
    import urllib.error
    import urllib.request

    req = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            raw = resp.read(65536).decode("utf-8", errors="replace")
            data = json.loads(raw) if raw.strip() else {}
            if not isinstance(data, dict):
                data = {}
            return int(resp.status), data
    except urllib.error.HTTPError as exc:
        raw = exc.read(4096).decode("utf-8", errors="replace")
        try:
            data = json.loads(raw) if raw.strip() else {}
            if not isinstance(data, dict):
                data = {}
        except Exception:
            data = {"error": raw.strip()}
        return int(exc.code), data


def _contains_bearer(value: object) -> bool:
    if isinstance(value, str):
        return re.search(r"bearer\s+", value, re.IGNORECASE) is not None
    if isinstance(value, dict):
        return any(_contains_bearer(key) or _contains_bearer(item) for key, item in value.items())
    if isinstance(value, list):
        return any(_contains_bearer(item) for item in value)
    return False


def _resolve_default_mcp_config_path() -> Path:
    gemini_dir = Path.home() / ".gemini"
    canonical = gemini_dir / "config" / "mcp_config.json"
    legacy = gemini_dir / "antigravity" / "mcp_config.json"
    return canonical if canonical.exists() or not legacy.exists() else legacy


def _check_stdio_bridge(name: str, entry: Any, module: str) -> tuple[str, str]:
    if not isinstance(entry, dict):
        return "fail", f"{name} entry must be an object"
    headers = entry.get("headers")
    env = entry.get("env")
    if (headers is not None and not isinstance(headers, dict)) or (
        env is not None and not isinstance(env, dict)
    ):
        return "fail", f"{name} headers and environment must be objects"
    headers = headers or {}
    env = env or {}
    if any(key.casefold() == "authorization" for key in headers):
        return "fail", f"{name} contains an Authorization header"
    if _contains_bearer(entry):
        return "fail", f"{name} contains a bearer credential"
    for key, value in env.items():
        if redact_secrets(value) != value or (
            redact_secrets({key: value}) != {key: value}
            and value not in ("", None)
            and not (isinstance(value, str) and re.fullmatch(r"\$\{(?:env:)?\w+\}|%\w+%", value))
        ):
            return "fail", f"{name} contains a plaintext environment credential"
    if "url" in entry or "httpUrl" in entry:
        return "fail", f"{name} must use the stdio bridge"
    args = entry.get("args")
    if (isinstance(entry.get("command"), str) and entry["command"].strip()
            and isinstance(args, list) and module in args):
        return "ok", f"{name} uses the token-free stdio bridge"
    return "fail", f"{name} stdio bridge command or arguments missing"


def _check_router_bus_config(config: dict[str, Any]) -> tuple[str, str]:
    servers = config.get("mcpServers", {})
    if not isinstance(servers, dict):
        return "fail", "mcpServers must be an object"
    checked = []
    for name, module in (
        ("router-bus", "agent_mesh.router_bus_mcp_bridge"),
        ("gemini-mesh", "agent_mesh.gemini_mcp_bridge"),
    ):
        if name in servers:
            status, detail = _check_stdio_bridge(name, servers[name], module)
            if status == "fail":
                return status, detail
            checked.append(name)
    if "router-bus" not in servers:
        return "warn", "router-bus entry absent"
    return "ok", f"Token-free stdio bridges: {', '.join(checked)}"


# WP3 catalog after CAD Pilot W2: 43 records, 6 of them pipeline_only.
_CATALOG_TOTAL = 43
_CATALOG_EXPOSED = 37


def _catalog_ids_unique(records: list[Any]) -> bool:
    """True when every record is a dict with a unique, non-empty canonical id."""
    seen: set[str] = set()
    for record in records:
        if not isinstance(record, dict):
            return False
        mapping = record.get("name_mapping")
        if not isinstance(mapping, dict):
            return False
        canonical_id = mapping.get("canonical_id")
        if not isinstance(canonical_id, str) or not canonical_id.strip() or canonical_id in seen:
            return False
        seen.add(canonical_id)
    return True


def _check_catalog(config: dict[str, Any]) -> tuple[str, str]:
    records = config.get("records", [])
    if not isinstance(records, list):
        observed = (0, 0)
        identity_ok = False
    else:
        exposed = sum(
            isinstance(record, dict) and record.get("exposure") != "pipeline_only"
            for record in records
        )
        observed = (len(records), exposed)
        identity_ok = _catalog_ids_unique(records)
    expected = f"{_CATALOG_TOTAL}/{_CATALOG_EXPOSED}"
    if observed == (_CATALOG_TOTAL, _CATALOG_EXPOSED) and identity_ok:
        return "ok", f"{expected} total/exposed"
    suffix = "; duplicate/empty canonical_id" if not identity_ok else ""
    return "fail", f"{observed[0]}/{observed[1]} total/exposed (expected {expected}{suffix})"


def _check_grok_settings(config: dict[str, Any]) -> tuple[str, str]:
    permissions = config.get("permissions", {})
    count = sum(
        "powershell(" in rule.casefold()
        for mode in ("allow", "ask", "deny")
        for rule in permissions.get(mode, [])
    )
    return ("fail" if count else "ok", f"{count} PowerShell permission rules")


def _check_agy_plugins(workspace: Path) -> tuple[str, str]:
    """Validate local .agents/plugins entries with `agy plugin validate --strict --json`."""
    plugins_root = workspace / ".agents" / "plugins"
    if not plugins_root.is_dir():
        return "info", "No local plugins found under .agents/plugins"
    plugin_dirs = sorted(
        pdir
        for pdir in plugins_root.iterdir()
        if pdir.is_dir() and (pdir / "plugin.json").is_file()
    )
    if not plugin_dirs:
        return "info", "No local plugins found under .agents/plugins"

    agy_bin = shutil.which("agy") or shutil.which("agy.cmd")
    if agy_bin is None:
        return "info", "agy CLI not found (plugin validation skipped)"

    failed: list[str] = []
    for pdir in plugin_dirs:
        try:
            proc = subprocess.run(
                [agy_bin, "plugin", "validate", str(pdir), "--strict", "--json"],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=10,
                check=False,
            )
            payload = json.loads(proc.stdout or "")
        except (OSError, subprocess.SubprocessError, ValueError):
            failed.append(pdir.name)
            continue
        findings = payload.get("findings") if isinstance(payload, dict) else None
        if (
            proc.returncode != 0
            or not isinstance(payload, dict)
            or not isinstance(findings, list)
            or findings
        ):
            failed.append(pdir.name)

    if not failed:
        return "ok", (
            f"{len(plugin_dirs)}/{len(plugin_dirs)} plugins valid "
            "(agy plugin validate --strict)"
        )
    return "fail", f"Invalid local plugins: {', '.join(redact_secrets(name) for name in failed)}"


def cmd_doctor(args: argparse.Namespace) -> int:
    paths = _runtime_paths(args)
    workspace, state_dir = paths.workspace, paths.state_dir
    json_output = getattr(args, "json", False)
    offline = bool(getattr(args, "offline", False))
    checks: list[dict[str, str]] = []

    def report(line: str) -> None:
        if not json_output:
            print(redact_secrets(line))
        status = "info"
        content = line.strip()
        if content.startswith("["):
            marker, _, content = content.partition("] ")
            status = marker[1:].lower()
        name, _, detail = content.partition(": ")
        if detail:
            checks.append({"name": name, "status": status, "detail": redact_secrets(detail)})

    if not json_output:
        print("Router Agent Mesh Environment Doctor")
        print("====================================")

    # 1. Python version >= 3.11
    py_ver = sys.version_info
    py_ok = (py_ver.major, py_ver.minor) >= (3, 11)
    if py_ok:
        report(f"[OK] Python version: {sys.version.split()[0]} (>= 3.11 requirement met)")
    else:
        report(f"[FAIL] Python version: {sys.version.split()[0]} (requires >= 3.11)")

    # 2. Windows OS Job containment support
    if os.name == "nt":
        try:
            import ctypes
            k32 = ctypes.windll.kernel32
            has_job_api = hasattr(k32, "CreateJobObjectW") and hasattr(k32, "AssignProcessToJobObject")
            if has_job_api:
                report("[OK] Windows OS Job containment: Supported (kernel32 Job Object API available)")
            else:
                report("[FAIL] Windows OS Job containment: kernel32 Job Object API missing")
        except Exception as exc:
            report(f"[FAIL] Windows OS Job containment check error: {type(exc).__name__ if json_output else exc}")
    else:
        report(f"[WARN] OS: {sys.platform} - Windows Job containment backend not supported on non-Windows")

    # 3. Git availability
    git_bin = shutil.which("git")
    if git_bin:
        try:
            from .safe_git import git_binary, git_env
            proc = subprocess.run([git_binary(), "--version"], env=git_env(), stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5)
            git_ver = proc.stdout.strip() if proc.returncode == 0 else "unknown version"
            if json_output:
                git_ver = "version command completed" if proc.returncode == 0 else "unknown version"
            report(f"[OK] Git CLI: Available ({git_ver} at {git_bin})")
        except Exception:
            report(f"[OK] Git CLI: Found at {git_bin}")
    else:
        report("[WARN] Git CLI: Not found in PATH (required for isolated worktrees)")

    # 4. Qwen CLI availability (Do NOT run model requests)
    qwen_bin = shutil.which("qwen") or shutil.which("qwen.cmd") or shutil.which("qwen.exe")
    if qwen_bin:
        report(f"[OK] Qwen CLI: Found at {qwen_bin} (optional provider; model requests not invoked)")
    else:
        report("[INFO] Qwen CLI: Not found in PATH (optional; direct provider is available)")

    # 5. Config paths and permissions
    report("\nPaths and Permissions:")
    report(f"  Workspace: {workspace} ({'exists' if workspace.exists() else 'missing'})")
    report(f"  State dir: {state_dir} ({'exists' if state_dir.exists() else 'missing'})")

    reg_path = state_dir / "gateway_tokens.json"
    if reg_path.exists():
        report(f"  Token registry: Present ({reg_path}) [tokens redacted MK7]")
    else:
        report(f"  Token registry: Not initialized at {reg_path} (run 'agent-mesh init')")

    creds_dir = state_dir / "credentials"
    if creds_dir.exists():
        roles_found = [p.stem for p in creds_dir.glob("*.token")]
        roles = "" if json_output else f" ({', '.join(sorted(roles_found))})"
        report(f"  Credentials: Found {len(roles_found)} role token(s){roles}")
    else:
        report("  Credentials directory: Not created yet")

    if getattr(args, "offline", False):
        report("\nBackend Services: skipped (--offline)")
    else:
        report("\nBackend Services:")

        # 6. Shared MCP (8766 or ROUTER_SHARED_MCP_PORT / --shared-mcp-port)
        mcp_port = _resolve_port(getattr(args, "shared_mcp_port", None), "ROUTER_SHARED_MCP_PORT", 8766)
        try:
            status_code, data = _probe_loopback_json(f"http://127.0.0.1:{mcp_port}/healthz", timeout_s=1.5)
            if status_code == 200:
                state_val = str(data.get("state") or data.get("status") or "").strip().lower()
                pid_val = data.get("pid")
                pid_part = f" (pid={pid_val})" if pid_val is not None and (not json_output or isinstance(pid_val, int)) else ""
                if state_val == "warming":
                    report(f"[WARN] Shared MCP (127.0.0.1:{mcp_port}): WARMING{pid_part}")
                else:
                    report(f"[OK] Shared MCP (127.0.0.1:{mcp_port}): READY{pid_part}")
            else:
                report(f"[FAIL] Shared MCP (127.0.0.1:{mcp_port}): DOWN (HTTP {status_code})")
        except Exception as exc:
            report(f"[FAIL] Shared MCP (127.0.0.1:{mcp_port}): DOWN ({type(exc).__name__ if json_output else exc})")

        # 7. Resource Broker (8767 or discovery)
        broker_port_default = _resolve_port(None, "RESOURCE_BROKER_PORT", 8767)
        try:
            from tool_broker.resource_broker.client import broker_client_enabled, find_live_broker
        except ImportError:
            report(f"[INFO] Resource Broker (127.0.0.1:{broker_port_default}): SKIPPED (tool_broker not installed)")
        else:
            router_disc = os.environ.get("ROUTER_BROKER_DISCOVERY_PATH", "").strip()
            had_disc_env = "RESOURCE_BROKER_DISCOVERY_PATH" in os.environ
            prev_disc_env = os.environ.get("RESOURCE_BROKER_DISCOVERY_PATH")
            if router_disc:
                os.environ["RESOURCE_BROKER_DISCOVERY_PATH"] = router_disc
            broker_err = "not running or discovery unavailable"
            try:
                enabled = broker_client_enabled()
            except Exception:
                enabled = False
            try:
                broker_info = find_live_broker()
            except Exception as exc:
                broker_info = None
                broker_err = type(exc).__name__ if json_output else str(exc)
            finally:
                if router_disc:
                    if had_disc_env and prev_disc_env is not None:
                        os.environ["RESOURCE_BROKER_DISCOVERY_PATH"] = prev_disc_env
                    else:
                        os.environ.pop("RESOURCE_BROKER_DISCOVERY_PATH", None)
            if broker_info is not None:
                b_port = broker_info.get("port", broker_port_default)
                if json_output and not isinstance(b_port, int):
                    b_port = broker_port_default
                b_pid = broker_info.get("pid")
                pid_part = f" (pid={b_pid})" if b_pid is not None and (not json_output or isinstance(b_pid, int)) else ""
                report(f"[OK] Resource Broker (127.0.0.1:{b_port}): READY{pid_part}")
            elif enabled:
                report(f"[FAIL] Resource Broker (127.0.0.1:{broker_port_default}): DOWN ({broker_err})")
            else:
                report(f"[WARN] Resource Broker (127.0.0.1:{broker_port_default}): DOWN (disabled; {broker_err})")

        # 8. Agent Mesh Gateway (4940 or AGENT_MESH_PORT / ROUTER_AGENT_MESH_PORT / --gateway-port / --port)
        explicit_gw_port = getattr(args, "gateway_port", None)
        if explicit_gw_port is None:
            explicit_gw_port = getattr(args, "port", None)
        gw_port = _resolve_port(explicit_gw_port, ("AGENT_MESH_PORT", "ROUTER_AGENT_MESH_PORT"), 4940)
        try:
            status_code, data = _probe_loopback_json(f"http://127.0.0.1:{gw_port}/health", timeout_s=1.5)
            if status_code == 200:
                raw_state = data.get("state")
                state_str = str(raw_state).strip() if raw_state is not None else ""
                state_upper = state_str.upper()
                if state_upper in {"READY", "WARMING"}:
                    report(f"[OK] Agent Mesh Gateway (127.0.0.1:{gw_port}): {state_upper}")
                elif state_upper == "DEGRADED":
                    report(f"[WARN] Agent Mesh Gateway (127.0.0.1:{gw_port}): DEGRADED")
                elif state_upper in {"DOWN", "ERROR", "FAILED", "UNHEALTHY"}:
                    report(f"[FAIL] Agent Mesh Gateway (127.0.0.1:{gw_port}): DOWN (state={state_str})")
                else:
                    fallback_state = "OK" if json_output else state_str or str(data.get("status") or "OK")
                    report(f"[OK] Agent Mesh Gateway (127.0.0.1:{gw_port}): {fallback_state}")
            else:
                detail = "request failed" if json_output else str(data.get("error") or data.get("state") or data.get("status") or f"HTTP {status_code}")
                report(f"[FAIL] Agent Mesh Gateway (127.0.0.1:{gw_port}): DOWN (HTTP {status_code}: {detail})")
        except Exception as exc:
            report(f"[FAIL] Agent Mesh Gateway (127.0.0.1:{gw_port}): DOWN ({type(exc).__name__ if json_output else exc})")

    mcp_config = getattr(args, "mcp_config", None)
    config_path = Path(mcp_config) if mcp_config is not None else _resolve_default_mcp_config_path()
    for name, path, inspect in (
        ("MCP Config (router-bus token-free)", config_path, _check_router_bus_config),
        ("Capability Catalog Parity", workspace / "config/wp3_capability_catalog.json", _check_catalog),
        ("Grok Settings Compatibility", workspace / ".claude/settings.json", _check_grok_settings),
    ):
        try:
            config = json.loads(path.read_text(encoding="utf-8-sig"))
            status, detail = inspect(config)
        except FileNotFoundError:
            status, detail = "info", "File not found"
        except (OSError, ValueError, TypeError, AttributeError):
            status, detail = "fail", "Unable to read or validate configuration"
        report(f"[{status.upper()}] {name}: {detail}")

    grok_home = Path.home() / ".grok" / "bin" / "grok.exe"
    for name, candidates in (
        ("agy", ("agy", "agy.cmd")),
        ("codex", ("codex.cmd", "codex")),
        ("grok", ("grok",)),
        ("dsh", ("dsh", "dsh.cmd")),
        ("qwen", ()),
    ):
        found = qwen_bin if name == "qwen" else any(shutil.which(binary) for binary in candidates)
        if name == "grok":
            found = found or grok_home.is_file()
        report(f"[OK] Active CLI {name}: Found" if found else f"[INFO] Active CLI {name}: Not found")

    plugin_status, plugin_detail = _check_agy_plugins(workspace)
    report(f"[{plugin_status.upper()}] Local Agent Plugins: {plugin_detail}")

    summary = {status: sum(check["status"] == status for check in checks)
               for status in ("ok", "warn", "fail", "info")}
    all_ok = summary["fail"] == 0
    if json_output:
        print(json.dumps({"ok": all_ok, "offline": offline, "checks": checks, "summary": summary},
                         ensure_ascii=False, indent=2))
    else:
        print("\nResult: " + ("Environment healthy" if all_ok else "Configuration or environment issues detected"))
    return 0 if all_ok else 1


def cmd_telemetry(args: argparse.Namespace) -> int:
    from agent_mesh.unified_telemetry import collect_unified_telemetry, render_unified_telemetry

    paths = _runtime_paths(args)
    snapshot = collect_unified_telemetry(
        paths.state_dir, workspace=paths.workspace,
        tool_audit_db=args.tool_audit_db, hook_events_path=args.hook_events,
    )
    print(json.dumps(snapshot, ensure_ascii=False, indent=2) if args.json
          else render_unified_telemetry(snapshot))
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    from .launch_policy import check_launch, pin_roots
    pin_roots()
    paths = _runtime_paths(args)
    check_launch(paths=(paths.workspace, paths.state_dir))
    workspace, state_dir = paths.workspace, paths.state_dir
    provider = getattr(args, "provider", "direct") or "direct"
    host = getattr(args, "host", "127.0.0.1") or "127.0.0.1"
    port = int(getattr(args, "port", 4940) or 4940)

    reg_path = state_dir / "gateway_tokens.json"
    if not reg_path.exists():
        print(f"Error: Token registry not found at {reg_path}. Run 'agent-mesh init' first.", file=sys.stderr)
        return 1

    from agent_mesh.bus_config import ScopedTokenRegistry, write_private_file
    token_registry = ScopedTokenRegistry.load_from_disk(reg_path, create=False)
    ensure_role = getattr(token_registry, "ensure_role_token", None)
    if callable(ensure_role):
        chatgpt_token = ensure_role("chatgpt_web", reg_path)
        if isinstance(chatgpt_token, str) and chatgpt_token:
            write_private_file(state_dir / "credentials" / "chatgpt_web.token", chatgpt_token)
    shared_token = os.environ.pop("ROUTER_V6_SHARED_MCP_TOKEN", "")

    def _file_shared_token() -> str:
        # In-process, lazy read of the local shared MCP token (never printed or logged).
        try:
            from pathlib import Path as _Path
            from shared_mcp_auth import TokenStore, default_state_dir

            explicit_tok = os.environ.get("ROUTER_SHARED_MCP_TOKEN_FILE", "").strip()
            explicit_dir = os.environ.get("ROUTER_SHARED_MCP_STATE_DIR", "").strip()
            if explicit_tok:
                tok_file = _Path(explicit_tok)
            elif explicit_dir:
                tok_file = _Path(explicit_dir) / "tokens.json"
            else:
                tok_file = default_state_dir() / "tokens.json"
            tokens = TokenStore(tok_file).load()
        except Exception:
            return ""
        for agent_id in ("antigravity", "dsh", "agy"):
            if tokens.get(agent_id):
                return tokens[agent_id]
        return next(iter(tokens.values()), "")

    from agent_mesh.execution import ExecutionManager
    if provider == "direct":
        manager = ExecutionManager(state_dir=state_dir, workspace=workspace, provider="direct")
    elif provider == "qwen":
        from agent_mesh.qwen_serve_supervisor import QwenServeSupervisor
        qwen_sup = QwenServeSupervisor(workspace=workspace, state_path=state_dir / "qwen_supervisor.json")
        manager = ExecutionManager(state_dir=state_dir, workspace=workspace, provider="qwen", supervisor=qwen_sup)
    else:
        print(f"Error: Invalid provider '{provider}'. Choose 'direct' or 'qwen'.", file=sys.stderr)
        return 1

    from agent_mesh.a2a_mk4_gateway import serve_a2a_gateway
    print(f"Starting A2A Gateway ({provider} provider) on {host}:{port}...")
    serve_a2a_gateway(
        supervisor=manager, host=host, port=port, token_registry=token_registry,
        repo_root=workspace, state_dir=state_dir,
        shared_token_provider=(lambda: shared_token) if shared_token else _file_shared_token,
    )
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    paths = _runtime_paths(args)
    workspace, state_dir = paths.workspace, paths.state_dir
    from agent_mesh.task_service import TaskService

    service = TaskService(state_dir=state_dir, workspace=workspace)
    task_id = getattr(args, "task_id", None)
    if task_id:
        task = service.get_task(task_id)
        if task and (task.get("status") if isinstance(task.get("status"), dict) else {}).get("state") == "queued":
            service.expire_stale_queued_tasks()
            task = service.get_task(task_id)
        if not task:
            print(f"Task '{task_id}' not found.", file=sys.stderr)
            return 1
        print(f"Task: {task['id']}")
        print(f"  Owner:          {task.get('owner_key', 'unknown')}")
        print(f"  State:          {task.get('status', {}).get('state', 'unknown')}")
        print(f"  Outcome:        {task.get('outcome', 'none')}")
        print(f"  CLI Exit:       {task.get('cli_exit')}")
        print(f"  Stop Confirmed: {task.get('stop_confirmed', False)}")
        print(f"  Cleanup State:  {task.get('cleanup_state', 'unknown')}")
        print(f"  Cancel Req:     {task.get('cancel_requested', False)}")
        if task.get("error_cause"):
            print(f"  Error Cause:    {task.get('error_cause')}")
        if task.get("attempt"):
            print(f"  Attempt Nonce:  {task['attempt'].get('nonce')}")
        return 0

    tasks = service.all_tasks()
    if getattr(args, "active", False):
        terminal_states = {"completed", "failed", "canceled", "cancelled", "expired", "rejected"}
        tasks = [
            t
            for t in tasks
            if str((t.get("status") if isinstance(t.get("status"), dict) else {}).get("state", "")).lower()
            not in terminal_states
        ]
        if not tasks:
            print("No active tasks found in TaskBook.")
            return 0
    elif not tasks:
        print("No tasks found in TaskBook.")
        return 0

    print(f"{'TASK ID':<36} {'STATE':<18} {'OUTCOME':<12} {'STOP CONFIRMED':<15} {'OWNER'}")
    print("-" * 95)
    for t in tasks:
        tid = t.get("id", "")
        st = t.get("status", {}).get("state", "unknown")
        out = str(t.get("outcome") or "-")
        sc = str(bool(t.get("stop_confirmed", False)))
        owner = str(t.get("owner_key", ""))[:16]
        print(f"{tid:<36} {st:<18} {out:<12} {sc:<15} {owner}")
    return 0


def cmd_cancel(args: argparse.Namespace) -> int:
    paths = _runtime_paths(args)
    workspace, state_dir = paths.workspace, paths.state_dir
    from agent_mesh.task_service import TaskService

    service = TaskService(state_dir=state_dir, workspace=workspace)
    task_id = args.task_id
    task = service.get_task(task_id)
    if not task:
        print(f"Task '{task_id}' not found.", file=sys.stderr)
        return 1

    rec = service.cancel_task(task_id)
    if rec.get("stop_confirmed"):
        print(f"Task '{task_id}' canceled successfully (stop confirmed).")
    elif rec.get("cancel_requested"):
        print(f"Task '{task_id}' cancellation requested (state: {rec.get('status', {}).get('state')}).")
    return 0


def cmd_reconcile(args: argparse.Namespace) -> int:
    paths = _runtime_paths(args)
    workspace, state_dir = paths.workspace, paths.state_dir
    from agent_mesh.task_service import TaskService

    service = TaskService(state_dir=state_dir, workspace=workspace)
    task_id = args.task_id
    task = service.get_task(task_id)
    if not task:
        print(f"Task '{task_id}' not found.", file=sys.stderr)
        return 1

    wait_s = float(getattr(args, "wait_s", 0.0) or 0.0)
    reconciled = service.reconcile_task(task_id, wait_s=wait_s)

    print(f"Reconciliation result for task '{task_id}':")
    print(f"  State:          {reconciled.get('status', {}).get('state')}")
    print(f"  Outcome:        {reconciled.get('outcome')}")
    print(f"  Cleanup State:  {reconciled.get('cleanup_state')}")
    print(f"  Stop Confirmed: {reconciled.get('stop_confirmed')}")
    print(f"  CLI Exit:       {reconciled.get('cli_exit')}")
    if reconciled.get("error_cause"):
        print(f"  Reason:         {reconciled.get('error_cause')}")
    return 0


def cmd_exec(args: argparse.Namespace) -> int:
    import json
    import secrets
    from agent_mesh.workspace_runtime import execute_registered
    paths = _runtime_paths(args)
    cwd = Path(args.cwd).expanduser().resolve() if getattr(args, "cwd", None) else paths.workspace
    deadline_s = float(getattr(args, "deadline", 120.0) or 120.0)
    provider = getattr(args, "provider", "direct") or "direct"

    argv = list(getattr(args, "command", []))
    if argv and argv[0] == "--":
        argv = argv[1:]
    if not argv:
        print("Error: No command specified to execute.", file=sys.stderr)
        return 2

    task_id = getattr(args, "task_id", None) or "cli-" + secrets.token_hex(12)
    res, task = execute_registered(paths, argv=argv, cwd=cwd, task_id=task_id,
                                   owner=getattr(args, "owner", "cli"),
                                   deadline_s=deadline_s, provider=provider, isolated=getattr(args, "isolated", False))
    if getattr(args, "json", False):
        print(json.dumps({"task_id": task_id, "state_dir": str(paths.state_dir),
                          "workspace": str(paths.workspace), "exit_code": res.exit_code,
                          "outcome": task.get("outcome"), "cleanup_state": task.get("cleanup_state"),
                          "stop_confirmed": task.get("stop_confirmed")}, ensure_ascii=False))
        return res.exit_code
    print(f"Registered task: {task_id} (state-dir: {paths.state_dir})", file=sys.stderr)
    if res.stdout_bytes:
        sys.stdout.buffer.write(res.stdout_bytes)
        sys.stdout.buffer.flush()
    if res.stderr_bytes:
        sys.stderr.buffer.write(res.stderr_bytes)
        sys.stderr.buffer.flush()
    elif res.exit_code != 0:
        execution = res.execution or {}
        reason = execution.get("transport_error") or execution.get("reason")
        if reason:
            print(f"Error: execution failed: {reason}", file=sys.stderr)
    return res.exit_code


def cmd_top(args: argparse.Namespace) -> int:
    paths = _runtime_paths(args)
    workspace, state_dir = paths.workspace, paths.state_dir
    once = bool(getattr(args, "once", False))
    as_json = bool(getattr(args, "json", False))
    interval = float(getattr(args, "interval", 2.0) or 2.0)

    from agent_mesh.dashboard import run_top_loop
    return run_top_loop(
        state_dir=state_dir,
        workspace=workspace,
        interval_s=interval,
        once=once,
        as_json=as_json,
    )


def cmd_gui(args: argparse.Namespace) -> int:
    paths = _runtime_paths(args)
    if args.subcommand == "inspector" or getattr(args, "enable_operator", False):
        require_initialized(paths)
    workspace, state_dir = paths.workspace, paths.state_dir
    token_file_arg = getattr(args, "token_file", None)
    if not token_file_arg and args.subcommand == "inspector":
        token_file_arg = paths.state_dir / "credentials/observer.token"
    if not token_file_arg:
        print(
            "Error: --token-file is required for 'agent-mesh gui' (no fallback to operator/global credentials).",
            file=sys.stderr,
        )
        return 2
    token_file = Path(token_file_arg).expanduser().resolve()
    host = str(getattr(args, "host", "127.0.0.1") or "127.0.0.1")
    port = int(getattr(args, "port", 0))
    session_ttl_s = float(getattr(args, "session_ttl_s", 1800.0) or 1800.0)

    from agent_mesh.gui_server import serve_mesh_gui
    operator_options = {}
    if getattr(args, "enable_operator", False):
        import json
        if not getattr(args, "operator_token_file", None) or not getattr(args, "operator_profiles_file", None):
            raise ValueError("operator mode requires separate --operator-token-file and --operator-profiles-file")
        operator_options = {"enable_operator": True,
                            "operator_token_file": Path(args.operator_token_file).expanduser().resolve(),
                            "operator_profiles": json.loads(Path(args.operator_profiles_file).read_text(encoding="utf-8"))}
    elif getattr(args, "operator_token_file", None) or getattr(args, "operator_profiles_file", None):
        raise ValueError("operator configuration requires explicit --enable-operator")
    print(f"Inspector runtime: {state_dir}; workspace: {workspace}", flush=True)
    return serve_mesh_gui(
        workspace=workspace,
        state_dir=state_dir,
        token_file=token_file,
        host=host,
        port=port,
        session_ttl_s=session_ttl_s,
        **operator_options,
    )


def cmd_agents(args: argparse.Namespace) -> int:
    action = getattr(args, "agents_subcommand", None)
    if action == "list":
        import json
        from agent_mesh.agent_profiles import AgentProfileRegistry
        registry = AgentProfileRegistry(config_path=_runtime_paths(args).workspace / "configs/agent_mesh_agents.json")
        values = [p.to_dict() for p in registry.list_profiles()]
        print(json.dumps(values, ensure_ascii=False, indent=2))
        return 0
    if action == "probe":
        return cmd_agents_probe(args)
    print("Error: Unknown agents action. Choose 'probe'.", file=sys.stderr)
    return 1


def cmd_agents_probe(args: argparse.Namespace) -> int:
    paths = _runtime_paths(args)
    workspace, state_dir = paths.workspace, paths.state_dir
    agent_id = args.agent

    from agent_mesh.agent_profiles import AgentProfileRegistry
    registry = AgentProfileRegistry(config_path=workspace / "configs" / "agent_mesh_agents.json")
    profile = registry.get(agent_id)
    if not profile:
        print(f"Error: Unknown agent '{agent_id}'.", file=sys.stderr)
        return 1

    print(f"Probing agent '{agent_id}' (transport={profile.transport})...")
    print(f"  Executable: {profile.executable}")
    print(f"  Argv:       {profile.argv}")

    bin_path = shutil.which(profile.executable)
    if not bin_path:
        print(f"  [FAIL] Executable not found in PATH: {profile.executable}")
        return 2

    print(f"  [OK] Resolved binary: {bin_path}")

    if profile.transport == "acp_stdio":
        from agent_mesh.acp_client import AcpClient
        probe_run_dir = state_dir / "probe" / agent_id
        client = AcpClient(profile, run_dir=probe_run_dir, workspace=workspace)
        try:
            client.initialize(timeout_s=15.0)
            print("  [OK] ACP Handshake Succeeded (protocolVersion: 1)")
            print(f"  Server Info: {client.server_info}")
            print(f"  Capabilities: {client.server_capabilities}")
            return 0
        except Exception as exc:
            print(f"  [WARN] ACP probe handshake failed: {exc}")
            return 1
        finally:
            client.close()

    print(f"  [OK] Agent '{agent_id}' configured for transport {profile.transport}.")
    return 0


def cmd_acp(args: argparse.Namespace) -> int:
    action = getattr(args, "acp_subcommand", None)
    if action == "run":
        return cmd_acp_run(args)
    if action == "doctor":
        return cmd_acp_doctor(args)
    print("Error: Unknown acp action. Choose 'run' or 'doctor'.", file=sys.stderr)
    return 1


def cmd_acp_run(args: argparse.Namespace) -> int:
    import dataclasses
    import json
    import secrets
    import time
    paths = _runtime_paths(args)
    workspace, state_dir = paths.workspace, paths.state_dir
    agent_id = args.agent
    prompt_file = Path(args.prompt_file).resolve()
    if not prompt_file.exists():
        print(f"Error: Prompt file not found: {prompt_file}", file=sys.stderr)
        return 1
    prompt_text = prompt_file.read_text(encoding="utf-8")

    from agent_mesh.agent_profiles import AgentProfileRegistry
    registry = AgentProfileRegistry(config_path=workspace / "configs" / "agent_mesh_agents.json")
    profile = registry.get(agent_id)
    if not profile:
        print(f"Error: Unknown agent '{agent_id}'.", file=sys.stderr)
        return 1
    sys_prompt_override = getattr(args, "system_prompt_override", None)
    if isinstance(sys_prompt_override, str) and sys_prompt_override.strip():
        profile = dataclasses.replace(profile, system_prompt_override=sys_prompt_override)

    from agent_mesh.acp_client import AcpClient, AcpClientError
    budget_s = float(getattr(args, "budget_s", 90.0) or 90.0)
    if profile.transport != "acp_stdio":
        raise ValueError(f"profile {agent_id} does not provide ACP transport; use its configured headless route")
    run_dir = state_dir / "acp_runs" / agent_id / f"run_{time.strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(3)}"
    client = AcpClient(profile, run_dir=run_dir, workspace=workspace, turn_budget_s=budget_s)

    try:
        client.initialize()
        if args.session_id:
            if client.supports_session_operation("resume"):
                client.resume_session(args.session_id, cwd=workspace)
            elif client.supports_session_operation("load"):
                client.load_session(args.session_id, cwd=workspace)
            else:
                raise AcpClientError(
                    f"ACP agent '{agent_id}' advertises neither session/resume nor session/load"
                )
        else:
            client.new_session(cwd=workspace)
        receipt = client.prompt(prompt_text)
        print(json.dumps(receipt, indent=2))
        return 0 if receipt.get("stop_reason") == "end_turn" else 1
    except Exception as exc:
        print(f"ACP run error: {exc}", file=sys.stderr)
        return 1
    finally:
        client.close()


def cmd_acp_doctor(args: argparse.Namespace) -> int:
    workspace = _runtime_paths(args).workspace
    agent_id = args.agent

    from agent_mesh.agent_profiles import AgentProfileRegistry
    registry = AgentProfileRegistry(config_path=workspace / "configs" / "agent_mesh_agents.json")
    profile = registry.get(agent_id)
    if not profile:
        print(f"Error: Unknown agent '{agent_id}'.", file=sys.stderr)
        return 1

    print(f"ACP Doctor Inspection for '{agent_id}':")
    print(f"  Transport:        {profile.transport}")
    print(f"  Protocol Version: {profile.protocol_version}")
    bin_path = shutil.which(profile.executable)
    print(f"  Binary:           {bin_path or 'NOT FOUND'}")
    print(f"  Argv:             {profile.argv}")
    print(f"  Budgets:          {profile.budgets}")
    print(f"  Workspace Policy: {profile.workspace_policy}")
    return 0 if bin_path else 2


def _load_driver_symbol(name: str, submodule: str) -> Any:
    import importlib

    pkg = importlib.import_module("agent_mesh.drivers")
    attr = getattr(pkg, name, None)
    if attr is not None:
        return attr
    mod = importlib.import_module(f"agent_mesh.drivers.{submodule}")
    return getattr(mod, name)


def _call_driver_fn(fn: Any, registry: Any, kwargs: dict[str, Any]) -> Any:
    import inspect

    sig = inspect.signature(fn)
    params = sig.parameters
    has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    if has_var_kw:
        return fn(registry, **kwargs)
    filtered: dict[str, Any] = {}
    for key, val in kwargs.items():
        if key == "operator_token":
            for cand in ("operator_token", "bearer_token", "token", "gateway_token"):
                if cand in params:
                    filtered[cand] = val
                    break
        elif key in params:
            filtered[key] = val
    return fn(registry, **filtered)


def _print_drivers_human(action: str, data: Any) -> None:
    if not isinstance(data, dict):
        print(str(data))
        return
    if action == "status":
        print(f"Driver Manifest Status (schema_version={data.get('schema_version')})")
        print(
            f"  Override: {data.get('has_override', False)} | "
            f"Staged: {data.get('has_staged', False)} | "
            f"Rollback: {data.get('has_rollback', False)}"
        )
        a2a_versions = ", ".join(str(v) for v in data.get("supported_a2a_versions") or [])
        acp_versions = ", ".join(str(v) for v in data.get("supported_acp_versions") or [])
        print(f"  A2A versions: {a2a_versions}")
        print(f"  ACP versions: {acp_versions}")
        versions = data.get("effective_cli_versions")
        if isinstance(versions, dict):
            print("  CLI drivers:")
            for cid, ver in sorted(versions.items()):
                print(f"    - {cid}: {ver or 'unknown'}")
        last_scan = data.get("last_scan")
        if isinstance(last_scan, dict):
            cls = last_scan.get("classification") or last_scan.get("status") or "unknown"
            print(f"  Last scan: {cls}")
        return
    print(json.dumps(data, ensure_ascii=False, indent=2, default=str))


def cmd_drivers(args: argparse.Namespace) -> int:
    action = getattr(args, "drivers_subcommand", None)
    if action not in {"status", "scan", "apply", "rollback"}:
        print(
            "Error: Unknown drivers action. Choose 'status', 'scan', 'apply', or 'rollback'.",
            file=sys.stderr,
        )
        return 2

    operator_token: str | None = None
    try:
        from agent_mesh.runtime_config import is_leaf_context, validate_gateway_url

        if is_leaf_context() and action != "status":
            raise PermissionError("Mutating drivers commands are forbidden in leaf context")

        paths = _runtime_paths(args)
        as_json = bool(getattr(args, "json", False))
        gateway_url = getattr(args, "gateway_url", None)
        if isinstance(gateway_url, str):
            gateway_url = gateway_url.strip() or None

        if gateway_url:
            gateway_url = validate_gateway_url(gateway_url)
            reg_path = paths.state_dir / "gateway_tokens.json"
            if reg_path.is_file():
                from agent_mesh.bus_config import ScopedTokenRegistry

                token_reg = ScopedTokenRegistry.load_from_disk(reg_path, create=False)
                try:
                    operator_token = token_reg.get_token_for_role("operator")
                except KeyError:
                    operator_token = None

        DriverManifestRegistry = _load_driver_symbol("DriverManifestRegistry", "registry")
        registry = DriverManifestRegistry(state_dir=paths.state_dir)

        if action == "status":
            result = registry.status_snapshot()
        elif action == "scan":
            scan_drivers = _load_driver_symbol("scan_drivers", "scanner")
            scan_kwargs: dict[str, Any] = {
                "workspace": paths.workspace,
                "state_dir": paths.state_dir,
                "probe_acp": not bool(getattr(args, "no_acp", False)),
                "probe_a2a": not bool(getattr(args, "no_a2a", False)),
                "propose": bool(getattr(args, "propose", True)),
                "save_golden": bool(getattr(args, "save_golden", False)),
            }
            if gateway_url is not None:
                scan_kwargs["gateway_url"] = gateway_url
            if operator_token is not None:
                scan_kwargs["operator_token"] = operator_token
            result = _call_driver_fn(scan_drivers, registry, scan_kwargs)
        elif action == "apply":
            apply_staged_drivers = _load_driver_symbol("apply_staged_drivers", "applier")
            apply_kwargs: dict[str, Any] = {
                "workspace": paths.workspace,
                "state_dir": paths.state_dir,
                "verify": not bool(getattr(args, "no_verify", False)),
                "reload_http": not bool(getattr(args, "no_reload", False)),
            }
            if gateway_url is not None:
                apply_kwargs["gateway_url"] = gateway_url
            if operator_token is not None:
                apply_kwargs["operator_token"] = operator_token
            result = _call_driver_fn(apply_staged_drivers, registry, apply_kwargs)
        else:
            rollback_drivers = _load_driver_symbol("rollback_drivers", "applier")
            rollback_kwargs: dict[str, Any] = {
                "reload_http": not bool(getattr(args, "no_reload", False)),
            }
            if gateway_url is not None:
                rollback_kwargs["gateway_url"] = gateway_url
            if operator_token is not None:
                rollback_kwargs["operator_token"] = operator_token
            result = _call_driver_fn(rollback_drivers, registry, rollback_kwargs)
    except Exception as exc:
        err_msg = redact_secrets(str(exc))
        if operator_token and operator_token in err_msg:
            err_msg = err_msg.replace(operator_token, "<redacted>")
        print(f"Error: {err_msg}", file=sys.stderr)
        return 1

    def _scrub_token(val: Any) -> Any:
        cleaned = redact_secrets(val)
        if operator_token:
            if isinstance(cleaned, str):
                return cleaned.replace(operator_token, "<redacted>")
            if isinstance(cleaned, dict):
                return {_scrub_token(k): _scrub_token(v) for k, v in cleaned.items()}
            if isinstance(cleaned, list):
                return [_scrub_token(v) for v in cleaned]
            if isinstance(cleaned, tuple):
                return tuple(_scrub_token(v) for v in cleaned)
        return cleaned

    safe_result = _scrub_token(result)
    if as_json:
        print(json.dumps(safe_result, ensure_ascii=False, indent=2, default=str))
    else:
        _print_drivers_human(action, safe_result)

    if isinstance(safe_result, dict):
        if safe_result.get("ok") is False:
            return 1
        if action == "apply" and safe_result.get("applied") is False:
            return 1
        if action == "rollback" and (safe_result.get("rolled_back") is False or bool(safe_result.get("error"))):
            return 1
    return 0


def cmd_codex_turn_status(args: argparse.Namespace) -> int:
    from agent_mesh.codex_app_server import read_codex_turn

    token = os.environ.get(args.remote_auth_token_env, "") if args.remote_auth_token_env else None
    report = read_codex_turn(args.endpoint, args.thread_id, args.turn_id, bearer_token=token)
    print(json.dumps(report, ensure_ascii=False))
    return 0 if report["observation"] == "observed" else 2


def _chatgpt_http_call(
    args: argparse.Namespace,
    method: str,
    route: str,
    payload: dict | None = None,
) -> tuple[int, dict]:
    import urllib.error
    import urllib.request

    from agent_mesh.http_loopback import open_loopback_safe

    paths = _runtime_paths(args)
    cfg = RuntimeConfig(
        workspace=paths.workspace,
        state_dir=paths.state_dir,
        gateway_url=getattr(args, "gateway_url", None) or "http://127.0.0.1:4940",
        role="operator",
    )
    token = cfg.read_token()
    url = f"{cfg.gateway_url}{route}"
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
    headers = {"Authorization": f"Bearer {token}"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with open_loopback_safe(req, timeout=15) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            return int(resp.status), body
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw)
        except Exception:
            body = {"error": raw}
        return int(exc.code), body


def cmd_chatgpt_token_init(args: argparse.Namespace) -> int:
    from agent_mesh.bus_config import ScopedTokenRegistry, write_private_file

    paths = _runtime_paths(args)
    reg_path = paths.state_dir / "gateway_tokens.json"
    reg = ScopedTokenRegistry.load_from_disk(reg_path, create=False)
    tok = reg.ensure_role_token("chatgpt_web", reg_path)
    cred_path = paths.state_dir / "credentials" / "chatgpt_web.token"
    write_private_file(cred_path, tok)
    print(json.dumps({
        "ok": True,
        "role": "chatgpt_web",
        "scopes": sorted(reg.scopes_by_role.get("chatgpt_web", ())),
        "credential_file": str(cred_path),
        "token_redacted": True,
    }, ensure_ascii=False))
    return 0


def cmd_grant_mcp_write(args: argparse.Namespace) -> int:
    from agent_mesh.bus_config import ScopedTokenRegistry, write_private_file
    from agent_mesh.runtime_config import _credential_init_lock, is_leaf_context

    if is_leaf_context():
        print("Error: leaf/worker/observer context cannot grant operator MCP write scope.", file=sys.stderr)
        return 1

    paths = _runtime_paths(args)
    reg_path = paths.state_dir / "gateway_tokens.json"
    if not reg_path.is_file():
        print(f"Error: Token registry not found at {reg_path}. Run 'agent-mesh init' first.", file=sys.stderr)
        return 1

    try:
        with _credential_init_lock(paths.state_dir / ".credentials.lock"):
            reg = ScopedTokenRegistry.load_from_disk(reg_path, create=False)
            if "operator" not in reg.tokens_by_role:
                print("Error: operator role is missing from token registry.", file=sys.stderr)
                return 1
            op_scopes = reg.scopes_by_role.setdefault("operator", set())
            default_op_scopes = ScopedTokenRegistry.DEFAULT_SCOPES["operator"]
            target_scopes = (
                {"mcp:read", "mcp:stage", "mcp:execute", "mcp:approve_write"}
                if default_op_scopes.issubset(op_scopes)
                else {"mcp:approve_write"}
            )
            already_present = target_scopes.issubset(op_scopes)
            if not already_present:
                op_scopes.update(target_scopes)
                save_fn = getattr(reg, "save_to_disk", None)
                if callable(save_fn):
                    save_fn(reg_path)
                else:
                    existing_raw: dict[str, Any] = {}
                    loaded = json.loads(reg_path.read_text(encoding="utf-8"))
                    if isinstance(loaded, dict):
                        existing_raw = loaded
                    payload: dict[str, Any] = {
                        "version": str(existing_raw.get("version") or "1.2.0"),
                        "tokens": dict(reg.tokens_by_role),
                        "scopes": {k: sorted(v) for k, v in reg.scopes_by_role.items()},
                    }
                    if isinstance(existing_raw.get("owners"), dict) and existing_raw["owners"]:
                        payload["owners"] = existing_raw["owners"]
                    if isinstance(existing_raw.get("extra_tokens"), list) and existing_raw["extra_tokens"]:
                        payload["extra_tokens"] = existing_raw["extra_tokens"]
                    write_private_file(reg_path, json.dumps(payload, indent=2))
    except Exception as exc:
        print(f"Error: {redact_secrets(str(exc))}", file=sys.stderr)
        return 1

    print(json.dumps({
        "ok": True,
        "role": "operator",
        "scope": "mcp:approve_write",
        "already_present": already_present,
    }, ensure_ascii=False))
    return 0


def cmd_chatgpt_create(args: argparse.Namespace) -> int:
    excerpts = []
    for item in getattr(args, "excerpt", None) or []:
        excerpts.append(item)
    for path_str in getattr(args, "excerpt_file", None) or []:
        p = Path(path_str)
        excerpts.append({"label": p.name, "content": p.read_text(encoding="utf-8")})
    prompt_text = Path(args.prompt_file).read_text(encoding="utf-8") if getattr(args, "prompt_file", None) else args.prompt
    payload: dict = {"workspace_id": args.workspace_id, "prompt": prompt_text, "excerpts": excerpts}
    if getattr(args, "task_id", None):
        payload["task_id"] = args.task_id
    status, body = _chatgpt_http_call(args, "POST", "/api/chatgpt/tasks", payload)
    print(json.dumps({"http_status": status, **body}, ensure_ascii=False, indent=2))
    return 0 if status == 202 else 1


def cmd_chatgpt_get(args: argparse.Namespace) -> int:
    status, body = _chatgpt_http_call(args, "GET", f"/api/chatgpt/tasks/{args.task_id}")
    print(json.dumps({"http_status": status, **body}, ensure_ascii=False, indent=2))
    return 0 if status == 200 else 1


def cmd_chatgpt_submit_manual(args: argparse.Namespace) -> int:
    raw_text = Path(args.result_file).read_text(encoding="utf-8") if getattr(args, "result_file", None) else args.result
    payload: dict = {"task_id": args.task_id, "result": raw_text}
    if getattr(args, "observed_model", None):
        payload["observed_model"] = args.observed_model
    status, body = _chatgpt_http_call(args, "POST", "/api/chatgpt/tasks/manual", payload)
    print(json.dumps({"http_status": status, **body}, ensure_ascii=False, indent=2))
    return 0 if status == 200 else 1


def cmd_forum_demo(args):
    from .forum_demo import run_demo

    run_demo(state_dir=getattr(args, "state_dir", None), port=args.port,
             open_browser=not args.no_browser, duration_s=args.duration_s)
    return 0


def cmd_forum(args):
    from .forum_operator import Operator
    from .forum_export import write_bundle
    from .forum_web import serve

    action = args.forum_action
    if action == "demo":
        return cmd_forum_demo(args)
    op = Operator(**json.loads(Path(args.config).read_text(encoding="utf-8-sig")))
    if action == "serve":
        if args.dispatch:
            from .launch_policy import check_launch, pin_roots
            pin_roots()
            check_launch()
        serve(op, args.dispatch, port=args.port)
        return 0
    if action == "export":
        write_bundle(op, args.topic, args.output)
        return 0
    if action == "pending":
        result = op.pending()
    elif action == "uncertain":
        result = op.list_uncertain()
    elif action == "resolve-run":
        result = op.resolve_run(args.topic, args.agent, args.seq, outcome=args.outcome)
    else:
        result = op.reset_session(args.topic, args.agent)
    print(json.dumps(result))
    return 0


def add_forum_parser(subparsers, common):
    forum = subparsers.add_parser("forum", parents=[common], help="Offline demo and local forum operator")
    actions = forum.add_subparsers(dest="forum_action", required=True)
    for name in ("demo", "serve", "pending", "uncertain", "resolve-run", "reset-session", "export"):
        cmd = actions.add_parser(name, parents=[common])
        if name != "demo":
            cmd.add_argument("config")
        if name in ("serve", "demo"):
            cmd.add_argument("--port", type=int, default=0)
        if name == "demo":
            cmd.add_argument("--no-browser", action="store_true")
            cmd.add_argument("--duration-s", type=float)
        if name == "serve":
            cmd.add_argument("--dispatch", action="store_true")
        if name in ("resolve-run", "reset-session", "export"):
            cmd.add_argument("topic")
        if name in ("resolve-run", "reset-session"):
            cmd.add_argument("agent")
        if name == "resolve-run":
            cmd.add_argument("seq", type=int)
            cmd.add_argument("--outcome", choices=("not_sent", "rejected"), default="not_sent")
        if name == "export":
            cmd.add_argument("--output", required=True)


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--workspace", default=argparse.SUPPRESS, help="Execution workspace directory (must exist)")
    common.add_argument("--state-dir", default=argparse.SUPPRESS, help="Runtime state directory (must be outside workspace)")

    parser = argparse.ArgumentParser(
        prog="agent-mesh",
        description="Router Agent Mesh CLI — local authenticated agent orchestration with process lifecycle evidence.",
        parents=[common],
    )
    parser.add_argument("--version", action="version", version=f"router-agent-mesh {__version__}")

    subparsers = parser.add_subparsers(dest="subcommand", metavar="<command>")

    add_forum_parser(subparsers, common)

    # init
    p_init = subparsers.add_parser("init", parents=[common], help="Initialize runtime directories and credentials.")
    p_init.add_argument("--gateway-url", default="http://127.0.0.1:4940", help="Gateway URL (default: http://127.0.0.1:4940)")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing credentials if already initialized")

    # doctor
    p_doctor = subparsers.add_parser("doctor", parents=[common], help="Inspect runtime environment and binary dependencies.")
    p_doctor.add_argument("--offline", action="store_true", help="Skip live backend HTTP checks")
    p_doctor.add_argument("--json", action="store_true", help="Output doctor checks in structured JSON format")
    p_doctor.add_argument(
        "--mcp-config",
        default=None,
        help="Optional path to Antigravity mcp_config.json to inspect for MK7 token-free router-bus config",
    )
    p_doctor.add_argument(
        "--shared-mcp-port",
        type=int,
        default=None,
        help="Shared MCP loopback port (default: ROUTER_SHARED_MCP_PORT or 8766)",
    )
    p_doctor.add_argument(
        "--gateway-port",
        "--port",
        dest="gateway_port",
        type=int,
        default=None,
        help="Agent Mesh Gateway loopback port (default: AGENT_MESH_PORT or 4940)",
    )

    p_telemetry = subparsers.add_parser(
        "telemetry", parents=[common],
        help="Collect unified read-only telemetry across Router MCP, Gateway, Hooks, and Bridges.",
    )
    p_telemetry.add_argument("--json", action="store_true")
    p_telemetry.add_argument("--tool-audit-db", default=None)
    p_telemetry.add_argument("--hook-events", default=None)

    # serve
    p_serve = subparsers.add_parser("serve", parents=[common], help="Start the A2A Gateway server.")
    p_serve.add_argument("--provider", choices=["direct", "qwen"], default="direct", help="Execution provider (direct or qwen)")
    p_serve.add_argument("--host", default="127.0.0.1", help="Listener host (default: 127.0.0.1)")
    p_serve.add_argument("--port", type=int, default=4940, help="Listener port (default: 4940)")

    # status
    p_status = subparsers.add_parser("status", parents=[common], help="Inspect task status or list tasks.")
    p_status.add_argument("task_id", nargs="?", default=None, help="Optional task ID to inspect")
    p_status.add_argument("--active", action="store_true", help="Show only active (non-terminal) tasks")

    # cancel
    p_cancel = subparsers.add_parser("cancel", parents=[common], help="Request cancellation of a task.")
    p_cancel.add_argument("task_id", help="Task ID to cancel")

    # reconcile
    p_reconcile = subparsers.add_parser("reconcile", parents=[common], help="Inspect and reconcile an attempt or quarantined task.")
    p_reconcile.add_argument("task_id", help="Task ID to reconcile")
    p_reconcile.add_argument("--wait-s", type=float, default=0.0, help="Wait time in seconds for process settlement")

    p_codex_status = subparsers.add_parser(
        "codex-turn-status", help="Read one identified turn from an existing local Codex App Server."
    )
    p_codex_status.add_argument("--endpoint", required=True, help="Explicit loopback WebSocket URL")
    p_codex_status.add_argument("--thread-id", required=True)
    p_codex_status.add_argument("--turn-id", required=True)
    p_codex_status.add_argument("--remote-auth-token-env", metavar="NAME", help="Read the bearer token from NAME")

    p_gpt_init = subparsers.add_parser("chatgpt-token-init", parents=[common], help="Provision dedicated chatgpt_web credential (MK7 safe).")
    p_gpt_init.add_argument("--gateway-url", default="http://127.0.0.1:4940")

    subparsers.add_parser(
        "grant-mcp-write",
        parents=[common],
        help="Explicitly grant mcp:approve_write scope to the operator role.",
    )

    p_gpt_create = subparsers.add_parser("chatgpt-create", parents=[common], help="Queue a consultation task for chatgpt_web (202 Accepted).")
    p_gpt_create.add_argument("--gateway-url", default="http://127.0.0.1:4940")
    p_gpt_create.add_argument("--workspace-id", default="router_v6")
    p_gpt_create.add_argument("--task-id", default=None)
    p_gpt_create.add_argument("--prompt", default="")
    p_gpt_create.add_argument("--prompt-file", default=None)
    p_gpt_create.add_argument("--excerpt", action="append", default=[])
    p_gpt_create.add_argument("--excerpt-file", action="append", default=[])

    p_gpt_get = subparsers.add_parser("chatgpt-get", parents=[common], help="Fetch chatgpt_web consultation result by task_id.")
    p_gpt_get.add_argument("--gateway-url", default="http://127.0.0.1:4940")
    p_gpt_get.add_argument("task_id")

    p_gpt_manual = subparsers.add_parser("chatgpt-submit-manual", parents=[common], help="Submit manual ChatGPT reply under the assigned task_id.")
    p_gpt_manual.add_argument("--gateway-url", default="http://127.0.0.1:4940")
    p_gpt_manual.add_argument("--task-id", required=True)
    p_gpt_manual.add_argument("--result", default="")
    p_gpt_manual.add_argument("--result-file", default=None)
    p_gpt_manual.add_argument("--observed-model", default=None)

    # exec
    p_exec = subparsers.add_parser("exec", parents=[common], help="Direct execution helper within workspace.")
    p_exec.add_argument("--cwd", help="Working directory for command (must be within workspace)")
    p_exec.add_argument("--deadline", type=float, default=120.0, help="Execution budget deadline in seconds")
    p_exec.add_argument("--provider", choices=["direct", "qwen"], default="direct", help="Execution provider")
    p_exec.add_argument("--isolated", action="store_true", help="Linux direct, empty temporary workspace")
    p_exec.add_argument("--task-id", help="Unique registered task ID (generated if omitted)")
    p_exec.add_argument("--owner", default="cli", help="Task owner label")
    p_exec.add_argument("--json", action="store_true", help="Print result metadata instead of raw child output")
    p_exec.add_argument("command", nargs=argparse.REMAINDER, help="Command and arguments to execute")
    p_run = subparsers.add_parser("run", parents=[common], help="Execute a registered task in the selected runtime.")
    p_run.add_argument("--cwd")
    p_run.add_argument("--isolated", action="store_true", help="Linux direct, empty temporary workspace")
    p_run.add_argument("--task-id")
    p_run.add_argument("--owner", default="cli")
    p_run.add_argument("--deadline", type=float, default=120.0)
    p_run.add_argument("--provider", choices=["direct", "qwen"], default="direct")
    p_run.add_argument("--json", action="store_true")
    p_run.add_argument("command", nargs=argparse.REMAINDER)

    # top
    p_top = subparsers.add_parser("top", parents=[common], help="Real-time or snapshot monitoring of tasks and kernel jobs.")
    p_top.add_argument("--once", action="store_true", help="Capture single snapshot and exit")
    p_top.add_argument("--json", action="store_true", help="Output snapshot in structured JSON format")
    p_top.add_argument("--interval", type=float, default=2.0, help="Refresh interval in seconds (default: 2.0)")

    # agents
    p_agents = subparsers.add_parser("agents", parents=[common], help="Manage and probe external CLI agents.")
    p_agents_sub = p_agents.add_subparsers(dest="agents_subcommand", metavar="<action>")
    p_agents_sub.add_parser("list", parents=[common], help="Print configured transport/capability matrix (configuration is not live attestation).")
    p_agents_probe = p_agents_sub.add_parser("probe", parents=[common], help="Probe an external agent's capabilities.")
    p_agents_probe.add_argument("--agent", required=True, help="Agent profile ID (e.g. codex, grok, agy, qwen, dsh)")
    p_agents_probe.add_argument("--transport", default="acp_stdio", help="Target transport to test (default: acp_stdio)")

    # acp
    p_acp = subparsers.add_parser("acp", parents=[common], help="Run and inspect interactive ACP agent sessions.")
    p_acp_sub = p_acp.add_subparsers(dest="acp_subcommand", metavar="<action>")
    p_acp_run = p_acp_sub.add_parser("run", parents=[common], help="Run an ACP session turn from prompt file.")
    p_acp_run.add_argument("--agent", required=True, help="Agent profile ID")
    p_acp_run.add_argument("--prompt-file", required=True, help="Path to file containing prompt text")
    p_acp_run.add_argument("--session-id", default=None, help="Optional existing session ID to continue")
    p_acp_run.add_argument("--budget-s", type=float, default=90.0, help="Turn budget deadline in seconds (default: 90.0)")
    p_acp_run.add_argument(
        "--system-prompt-override",
        default=None,
        help="Optional systemPrompt override text for ACP session",
    )

    p_acp_doctor = p_acp_sub.add_parser("doctor", parents=[common], help="Check ACP environment and dependencies for an agent.")
    p_acp_doctor.add_argument("--agent", required=True, help="Agent profile ID")

    # drivers
    p_drivers = subparsers.add_parser(
        "drivers",
        parents=[common],
        help="Inspect, scan, apply, and roll back CLI/protocol driver manifests.",
    )
    p_drivers_sub = p_drivers.add_subparsers(dest="drivers_subcommand", metavar="<action>")

    p_drivers_status = p_drivers_sub.add_parser(
        "status", parents=[common], help="Show current driver manifest status.",
    )
    p_drivers_status.add_argument("--json", action="store_true", help="Output status in JSON format.")

    p_drivers_scan = p_drivers_sub.add_parser(
        "scan", parents=[common], help="Scan installed CLIs and protocols for driver changes.",
    )
    p_drivers_scan.add_argument("--gateway-url", default=None, help="Gateway URL for A2A protocol probing.")
    p_drivers_scan.add_argument("--no-acp", action="store_true", help="Skip ACP handshake probing.")
    p_drivers_scan.add_argument("--no-a2a", action="store_true", help="Skip A2A HTTP probing.")
    p_drivers_scan.add_argument(
        "--propose",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Stage proposed manifest override when compatible updates are detected.",
    )
    p_drivers_scan.add_argument(
        "--save-golden", action="store_true", help="Save golden protocol probes/snapshots.",
    )
    p_drivers_scan.add_argument("--json", action="store_true", help="Output scan report in JSON format.")

    p_drivers_apply = p_drivers_sub.add_parser(
        "apply", parents=[common], help="Verify and atomically apply staged driver manifest.",
    )
    p_drivers_apply.add_argument("--gateway-url", default=None, help="Gateway URL for policy hot-reload.")
    p_drivers_apply.add_argument("--no-verify", action="store_true", help="Skip pre-apply verification.")
    p_drivers_apply.add_argument("--no-reload", action="store_true", help="Skip HTTP hot-reload.")
    p_drivers_apply.add_argument("--json", action="store_true", help="Output apply result in JSON format.")

    p_drivers_rollback = p_drivers_sub.add_parser(
        "rollback", parents=[common], help="Roll back driver manifest to the previous override.",
    )
    p_drivers_rollback.add_argument(
        "--gateway-url", default=None, help="Gateway URL for policy hot-reload.",
    )
    p_drivers_rollback.add_argument("--no-reload", action="store_true", help="Skip HTTP hot-reload.")
    p_drivers_rollback.add_argument("--json", action="store_true", help="Output rollback result in JSON.")

    # gui
    p_gui = subparsers.add_parser("gui", parents=[common], help="Start the local read-only web Inspector (GUI-01).")
    p_gui.add_argument("--token-file", required=True, help="Explicit observer token file (required; no operator fallback)")
    p_gui.add_argument("--host", default="127.0.0.1", help="Loopback listener host (default: 127.0.0.1)")
    p_gui.add_argument("--port", type=int, default=0, help="Listener port (default: 0 for ephemeral port)")
    p_gui.add_argument("--session-ttl-s", type=float, default=1800.0, help="Observer cookie session TTL in seconds (default: 1800)")

    for gui_parser in [p_gui, subparsers.add_parser("inspector", parents=[common], help="Inspect the initialized selected runtime using observer credentials.")]:
        gui_parser.add_argument("--enable-operator", action="store_true", help="Explicit GUI-02 opt-in; observer remains default")
        gui_parser.add_argument("--operator-token-file", help="Separate operator credential file")
        gui_parser.add_argument("--operator-profiles-file", help="Trusted local JSON profile-to-fixed-argv mapping")
        if gui_parser is not p_gui:
            gui_parser.add_argument("--token-file")
            gui_parser.add_argument("--host", default="127.0.0.1")
            gui_parser.add_argument("--port", type=int, default=0)
            gui_parser.add_argument("--session-ttl-s", type=float, default=1800.0)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 0

    if not hasattr(args, "workspace"):
        args.workspace = None
    if not hasattr(args, "state_dir"):
        args.state_dir = None

    if not args.subcommand:
        parser.print_help()
        return 0

    handlers = {
        "forum": cmd_forum,
        "init": cmd_init,
        "doctor": cmd_doctor,
        "telemetry": cmd_telemetry,
        "serve": cmd_serve,
        "status": cmd_status,
        "cancel": cmd_cancel,
        "reconcile": cmd_reconcile,
        "codex-turn-status": cmd_codex_turn_status,
        "chatgpt-token-init": cmd_chatgpt_token_init,
        "grant-mcp-write": cmd_grant_mcp_write,
        "chatgpt-create": cmd_chatgpt_create,
        "chatgpt-get": cmd_chatgpt_get,
        "chatgpt-submit-manual": cmd_chatgpt_submit_manual,
        "exec": cmd_exec,
        "run": cmd_exec,
        "inspector": cmd_gui,
        "top": cmd_top,
        "agents": cmd_agents,
        "acp": cmd_acp,
        "drivers": cmd_drivers,
        "gui": cmd_gui,
    }
    handler = handlers.get(args.subcommand)
    if not handler:
        parser.print_help()
        return 1
    try:
        return handler(args)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
