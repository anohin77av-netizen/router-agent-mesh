"""Verify the installed Agent Mesh core, outside the checkout, using a real local gateway."""

from __future__ import annotations

import importlib
import importlib.metadata
import json
import os
from pathlib import Path
import pkgutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request


def main():
    if sys.prefix == sys.base_prefix or not sys.flags.isolated:
        raise RuntimeError("Run with a clean venv's python -I")
    import agent_mesh

    root = Path(sys.prefix).resolve()
    if not Path(agent_mesh.__file__).resolve().is_relative_to(root):
        raise RuntimeError("agent_mesh imported from outside verification venv")
    dist = importlib.metadata.distribution("router-agent-mesh")
    scripts = {e.name: e for e in dist.entry_points if e.group == "console_scripts"}
    required = {"agent-mesh", "agent-mesh-mcp", "agent-mesh-acp"}
    if not required <= scripts.keys():
        raise RuntimeError("Missing console scripts")
    failures = {}
    modules = list(pkgutil.walk_packages(agent_mesh.__path__, "agent_mesh."))
    for mod in modules:
        try:
            importlib.import_module(mod.name)
        except ImportError as exc:
            failures[mod.name] = exc.name
    if failures:
        raise RuntimeError(f"Unresolved imports: {failures}")
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(
            ("PYTHON", "AGENT_MESH", "ROUTER_", "GEMINI_MESH", "CAPABILITY_", "AUTHORITY_", "MODULAR_MCP")
        )
    }
    with tempfile.TemporaryDirectory(prefix="mesh-verify-") as tmp:
        base = Path(tmp)
        workspace = base / "workspace"
        state = base / "state"
        workspace.mkdir()
        opts = dict(cwd=tmp, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)

        def run(*cmd):
            subprocess.run(cmd, **opts, check=True, timeout=45)

        for name in sorted(required):
            scripts[name].load()
            run(Path(sys.executable).with_name(name + (".exe" if os.name == "nt" else "")), "--help")
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        url = f"http://127.0.0.1:{port}"
        args = ["--workspace", str(workspace), "--state-dir", str(state)]
        cli = [sys.executable, "-I", "-m", "agent_mesh"]
        run(*cli, "init", *args, "--gateway-url", url)
        proc = subprocess.Popen([*cli, "serve", *args, "--port", str(port)], **opts)
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            deadline = time.monotonic() + 35
            last_error: str | None = None
            while proc.poll() is None and time.monotonic() < deadline:
                try:
                    with opener.open(url + "/health", timeout=3) as response:
                        health = json.load(response)
                    if health.get("state") == "READY":
                        break
                    last_error = f"state={health.get('state')!r}"
                except urllib.error.HTTPError as exc:
                    detail = exc.read(300).decode("utf-8", errors="replace")
                    last_error = f"HTTP {exc.code}: {detail}"
                except OSError as exc:
                    last_error = repr(exc)
                time.sleep(0.25)
            else:
                raise RuntimeError(f"Gateway did not reach READY (exit={proc.poll()}, last_error={last_error})")
            shared_mcp_state = (health.get("backends") or {}).get("shared_mcp", {}).get("state")
            if shared_mcp_state != "SKIPPED":
                raise RuntimeError(f"Standalone gateway probed shared_mcp unexpectedly: {shared_mcp_state!r}")
            run(*cli, "doctor", *args, "--offline", "--json", "--mcp-config", str(workspace / "mcp.json"))
            from agent_mesh.router_bus_mcp_bridge import RouterBusMcpStdioBridge
            from agent_mesh.runtime_config import RuntimeConfig

            config = RuntimeConfig(workspace=workspace, state_dir=state, gateway_url=url, role="operator")
            bridge = RouterBusMcpStdioBridge(runtime_config=config, call_timeout_s=8)

            def call(name, **kwargs):
                frame = bridge.handle_frame(
                    {
                        "jsonrpc": "2.0",
                        "id": name,
                        "method": "tools/call",
                        "params": {"name": name, "arguments": kwargs},
                    }
                )
                if not frame or "error" in frame or frame["result"].get("isError"):
                    raise RuntimeError(f"Local MCP call failed: {name}")
                return json.loads(frame["result"]["content"][0]["text"])

            task_id = "verify-installed-dependencies"
            outcome = json.loads(
                subprocess.check_output(
                    [
                        *cli,
                        "run",
                        *args,
                        "--json",
                        "--task-id",
                        task_id,
                        "--deadline",
                        "45",
                        "--",
                        sys.executable,
                        "-I",
                        "-m",
                        "pip",
                        "check",
                    ],
                    cwd=tmp,
                    env=env,
                    stdin=subprocess.DEVNULL,
                    timeout=60,
                )
            )
            if (
                outcome["task_id"] != task_id
                or outcome["exit_code"] != 0
                or outcome["outcome"] != "completed"
                or outcome["cleanup_state"] != "verified"
                or outcome["stop_confirmed"] is not True
            ):
                raise RuntimeError("Dependency check or process cleanup was not confirmed")
            run(*cli, "status", *args, task_id)
            message = (
                f"Installed {dist.metadata['Name']} {dist.version}, {len(modules)} modules, gateway READY"
            )
            posted = call("board_post", channel="release", summary=message)
            if not any(
                row["msg_id"] == posted["msg_id"] and row["summary"] == message
                for row in call("board_read", channel="release")["messages"]
            ):
                raise RuntimeError("Board readback failed")
            sent = call("inbox_send", recipient="release", summary=message)
            delivery = next(
                row
                for row in call("inbox_lease", recipient="release")["messages"]
                if row["msg_id"] == sent["msg_id"] and row["summary"] == message
            )
            ack = call(
                "inbox_ack", recipient="release", msg_id=sent["msg_id"], delivery_id=delivery["delivery_id"]
            )
            if not ack["acknowledged"] or ack["delivery_id"] != delivery["delivery_id"]:
                raise RuntimeError("Inbox acknowledgement missing")
            from agent_mesh.contracts.catalog_loader import BUNDLED_SCHEMA_PATH, DEFAULT_SCHEMA_PATH
            from agent_mesh.storage import SQLiteV7AuthorityClient
            if not BUNDLED_SCHEMA_PATH.is_file() or not DEFAULT_SCHEMA_PATH.is_file():
                raise RuntimeError(f"Bundled schema missing: {BUNDLED_SCHEMA_PATH}")

            ledger_state = base / "ledger_state"
            authority_client = SQLiteV7AuthorityClient(
                state_dir=ledger_state, repo_root=workspace, auto_init=False
            )
            applied_migrations = authority_client.initialize()
            if (
                "0001_initial_execution_ledger" not in applied_migrations
                or "0002_authority_epochs" not in applied_migrations
            ):
                raise RuntimeError(f"Expected storage migrations missing: {applied_migrations}")
            if proc.poll() is not None:
                raise RuntimeError("Local gateway exited during verification")
            print(
                json.dumps(
                    dict(
                        version=dist.version,
                        imports=len(modules),
                        scripts=sorted(required),
                        health=health["state"],
                        shared_mcp=shared_mcp_state,
                        offline_doctor=0,
                        python=sys.version.split()[0],
                        pip_check=outcome["exit_code"],
                        cleanup=outcome["cleanup_state"],
                        stop_confirmed=outcome["stop_confirmed"],
                        board=True,
                        inbox_ack=True,
                        bundled_schema=BUNDLED_SCHEMA_PATH.name,
                        ledger_migrations=applied_migrations,
                    )
                )
            )
        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.wait(timeout=12)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)


if __name__ == "__main__":
    main()
