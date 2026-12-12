"""Adapters for existing in-process HTTP/RPC applications."""
from __future__ import annotations

import json
import os

from agent_mesh.events import redact_secrets
from .contracts import McpAppModule, RouteSpec


def http_module(name, app, routes, **metadata):
    return McpAppModule(name=name, routes=list(routes), handler=app.handle_http,
                        delivery_failed=getattr(app, "on_delivery_failed", None),
                        shutdown_fn=getattr(app, "shutdown", None), **metadata)


def rpc_module(name, dispatch, routes, **metadata):
    def handler(method, path, headers, body):
        frame = None
        try:
            frame = json.loads(body)
            if not isinstance(frame, dict):
                response = {"jsonrpc": "2.0", "id": None,
                            "error": {"code": -32600, "message": "Invalid Request"}}
            elif "id" not in frame and isinstance(frame.get("method"), str):
                # A notification cannot register/execute a task without a response.
                return 204, {}, b""
            else:
                response = dispatch(
                    frame, authorization=headers.get("Authorization", ""),
                    hop_token=headers.get("X-Router-Bus-Hop"),
                    root_conversation_id=headers.get("X-Root-Conversation-Id"),
                    tool_call_id=headers.get("X-Tool-Call-Id"))
        except (ValueError, UnicodeError):
            response = {"jsonrpc": "2.0", "id": None,
                        "error": {"code": -32700, "message": "Parse error"}}
        except Exception:
            response = {"jsonrpc": "2.0", "id": frame.get("id") if isinstance(frame, dict) else None,
                        "error": {"code": -32603, "message": "Internal error"}}
        if response is None or (isinstance(frame, dict) and "id" not in frame and "method" in frame):
            return 204, {}, b""
        return 200, {"Content-Type": "application/json"}, json.dumps(redact_secrets(response)).encode("utf-8")
    return McpAppModule(name=name, routes=list(routes), handler=handler, **metadata)


def load_optional_modules(registry, context, *, shared_token_provider=None, include_pipe=False):
    """Register lazy integrations without probing backends or reading credential files."""
    from .http_proxy import HttpProxyModule
    provider = shared_token_provider or (lambda: os.environ.get("ROUTER_V6_SHARED_MCP_TOKEN", ""))
    proxy = HttpProxyModule(context=context, token_provider=provider)
    registry.register(proxy)
    modules = [proxy]
    if include_pipe:
        try:
            from router_mesh_extensions.registry.kompas_pipe_plugin import KompasPipePlugin
        except ModuleNotFoundError:
            from .kompas_pipe_plugin import KompasPipePlugin
        pipe = KompasPipePlugin(context=context)
        registry.register(pipe)
        modules.append(pipe)
    return modules


__all__ = ["RouteSpec", "http_module", "rpc_module", "load_optional_modules"]
