"""Optional Shared MCP hints. No authority, credentials or runtime imports."""
from __future__ import annotations

import http.client
import json
import os
from typing import Any

_CODES = frozenset({
    "RUFF_MISSING", "JEDI_MISSING", "TORCH_MISSING", "CUDA_UNVERIFIED",
    "CPU_FORCED", "LIVE_CHECK_REQUIRED", "INDEX_CHECK_REQUIRED",
    "NUMPY_MISSING", "SQLGLOT_MISSING", "WORKTREE_REQUIRED", "UNVERIFIED",
})


def _read() -> dict[str, Any]:
    # Never follow redirects, forward tokens, use proxies or accept a caller URL.
    if os.environ.get("ROUTER_SHARED_MCP_HEALTH_URL", "").strip():
        return {}
    port = int(os.environ.get("ROUTER_SHARED_MCP_PORT") or "8766")
    if not 1 <= port <= 65535:
        return {}
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=0.6)
    try:
        conn.request("GET", "/healthz?capabilities=1")
        response = conn.getresponse()
        if response.status != 200:
            return {}
        raw = response.read(16385)
        if len(raw) > 16384:
            return {}
        obj = json.loads(raw)
        if isinstance(obj, dict) and obj.get("build_id") == "R3.0":
            hints = obj.get("capability_hints")
            if isinstance(hints, dict):
                return hints
        return {}
    finally:
        conn.close()


def annotate(result: dict[str, Any]) -> None:
    items = result.get("items")
    if not isinstance(items, list) or not items:
        return
    try:
        hints = _read()
    except (OSError, ValueError, RecursionError, http.client.HTTPException):
        hints = {}
    result["health_source"] = "shared_mcp_hints" if hints else "unknown"
    for item in items:
        code = hints.get(item.get("canonical_id"))
        if isinstance(code, str) and code in _CODES:
            item["hint"] = code
