"""Gateway-owned connection to the existing Router MCP test runner."""

from __future__ import annotations

from agent_mesh.safe_git import git_command, git_env

import asyncio
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess

from . import __version__ as _MESH_VERSION

DEFAULT_ROUTER_MCP_URL: str = "http://127.0.0.1:8766/mcp"
_DIGEST_SKIP_DIRS: frozenset[str] = frozenset(
    {".git", ".worktrees", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".venv", "venv", "node_modules"}
)


def resolve_router_mcp_url(endpoint_url: str | None = None) -> str:
    """Resolve Router MCP endpoint from explicit arg, ROUTER_MCP_URL env, or loopback default."""
    raw = (endpoint_url or os.environ.get("ROUTER_MCP_URL") or DEFAULT_ROUTER_MCP_URL).strip()
    return raw or DEFAULT_ROUTER_MCP_URL


def repository_tree_digest(workspace: Path) -> str:
    """Pure-stdlib cross-platform SHA-256 digest of regular files inside workspace.

    Replaces the external ``router_shared.code_anomaly_gpu.snapshot`` import so
    the standalone ``agent_mesh`` wheel works cleanly on Linux and Windows.
    """
    root = Path(workspace).resolve(strict=True)
    hasher = hashlib.sha256()
    for cur_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in _DIGEST_SKIP_DIRS)
        base = Path(cur_root)
        for fname in sorted(files):
            fpath = base / fname
            try:
                st = fpath.lstat()
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                continue
            rel = fpath.relative_to(root).as_posix()
            hasher.update(rel.encode("utf-8"))
            hasher.update(b"\0")
            try:
                with fpath.open("rb") as fh:
                    while chunk := fh.read(65536):
                        hasher.update(chunk)
            except OSError:
                continue
            hasher.update(b"\0")
    return hasher.hexdigest()


async def dispatch_router_test(tool, arguments, *, request_id, token_provider, endpoint_url: str | None = None):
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
    client_info = Implementation(name="agent-mesh-test-runner", version=_MESH_VERSION)
    target_url = resolve_router_mcp_url(endpoint_url)
    async with asyncio.timeout(135):
        async with httpx.AsyncClient(headers=headers, timeout=140, trust_env=False) as client:
            async with streamable_http_client(target_url, http_client=client) as streams:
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
    head = subprocess.run(
        git_command(workspace, "rev-parse", "--verify", "HEAD"),
        env=git_env(), stdin=subprocess.DEVNULL,
        cwd=workspace, capture_output=True, check=True, timeout=5,
    ).stdout.strip()
    return hashlib.sha256(head + b"\0" + repository_tree_digest(workspace).encode("ascii")).hexdigest()


async def observe_router_test_workspace(workspace: Path) -> str:
    return await asyncio.to_thread(_observe_workspace, workspace)
