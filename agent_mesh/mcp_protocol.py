"""MCP JSON-RPC protocol version constants and negotiation helper."""

from __future__ import annotations

from typing import Any

SUPPORTED_MCP_PROTOCOL_VERSIONS: tuple[str, ...] = (
    "2024-11-05",
    "2025-03-26",
    "2025-06-18",
)
LATEST_MCP_PROTOCOL_VERSION: str = "2025-06-18"
MCP_PROTOCOL_VERSION: str = LATEST_MCP_PROTOCOL_VERSION

__all__ = [
    "LATEST_MCP_PROTOCOL_VERSION",
    "MCP_PROTOCOL_VERSION",
    "SUPPORTED_MCP_PROTOCOL_VERSIONS",
    "negotiate_mcp_protocol_version",
]


def negotiate_mcp_protocol_version(requested: Any = None) -> str:
    """Return the requested MCP protocol version if supported, else the latest supported version."""
    if isinstance(requested, str):
        candidate = requested.strip()
        if candidate in SUPPORTED_MCP_PROTOCOL_VERSIONS:
            return candidate
    return LATEST_MCP_PROTOCOL_VERSION
