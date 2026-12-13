"""Gateway-owned connection to the existing Router MCP test runner."""

from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path
import subprocess


async def dispatch_router_test(tool, arguments, *, request_id, token_provider):
    """Call only the typed runner, using a host credential and a fixed endpoint."""
    if tool != "code_test_runner":
        raise ValueError("unsupported Router verification tool")
    token = token_provider()
    if not isinstance(token, str) or not token:
        raise PermissionError("Router MCP test credential is unavailable")

    import httpx
    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client
    from mcp.types import Implementation

    headers = {"Authorization": f"Bearer {token}"}
    client_info = Implementation(name="agent-mesh-test-runner", version="0.2.0")
    async with asyncio.timeout(135):
        async with httpx.AsyncClient(headers=headers, timeout=140, trust_env=False) as client:
            async with streamable_http_client("http://127.0.0.1:8766/mcp", http_client=client) as streams:
                async with ClientSession(streams[0], streams[1], client_info=client_info) as session:
                    await session.initialize()
                    catalog = await session.list_tools()
                    registered = next((entry for entry in catalog.tools if entry.name == tool), None)
                    properties = registered.inputSchema.get("properties", {}) if registered is not None else {}
                    if "workspace" not in properties:
                        return {"status": "error", "error_code": "ROUTER_RUNNER_WORKSPACE_UNSUPPORTED"}
                    result = await session.call_tool(tool, arguments, meta={"requestId": request_id})
    if result.isError:
        return {"status": "error"}
    if result.structuredContent is not None:
        return result.structuredContent
    if len(result.content) == 1 and result.content[0].type == "text":
        return json.loads(result.content[0].text)
    return {"status": "error"}


def _observe_workspace(workspace: Path) -> str:
    from router_shared.code_anomaly_gpu.snapshot import repository_tree_digest

    head = subprocess.run(
        ["git", "-c", "core.fsmonitor=false", "rev-parse", "--verify", "HEAD"],
        cwd=workspace, capture_output=True, check=True, timeout=5,
    ).stdout.strip()
    return hashlib.sha256(head + b"\0" + repository_tree_digest(workspace).encode("ascii")).hexdigest()


async def observe_router_test_workspace(workspace: Path) -> str:
    return await asyncio.to_thread(_observe_workspace, workspace)
