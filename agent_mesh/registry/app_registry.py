"""Validated route/tool ownership and a single HTTP dispatch path."""
from __future__ import annotations

import json
import re
import threading
from typing import Any

from .contracts import HttpResponse, RouteSpec

_TOOL_NAME = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")


class AppRegistry:
    def __init__(self, context=None) -> None:
        self.context = context
        self.modules: list[Any] = []
        self._routes: dict[tuple[str, str], tuple[Any, RouteSpec]] = {}
        self._tools: dict[str, Any] = {}
        self._lock = threading.RLock()
        self._closed = False

    @staticmethod
    def _declared_tools(module) -> list[dict]:
        if hasattr(module, "TOOLS") or hasattr(module, "tools"):
            return list(getattr(module, "TOOLS", getattr(module, "tools", [])))
        list_fn = getattr(module, "list_tools", None)
        if getattr(module, "transport", "inproc") != "http_proxy" and callable(list_fn):
            return list(list_fn())
        return []

    def register(self, module) -> None:
        with self._lock:
            if self._closed or module in self.modules:
                raise ValueError("application is closed or already registered")
            pending = {}
            for route in module.routes:
                key = (route.method, route.path)
                for existing_method, existing_path in (*self._routes, *pending):
                    if existing_method != route.method:
                        continue
                    if (existing_path == route.path or
                            (existing_path.endswith("*") and route.path.startswith(existing_path[:-1])) or
                            (route.path.endswith("*") and existing_path.startswith(route.path[:-1]))):
                        raise ValueError(f"route collision: {route.method} {route.path}")
                pending[key] = (module, route)
            tools = self._declared_tools(module)
            names = set()
            for tool in tools:
                name = tool.get("name", "")
                if not isinstance(name, str) or not _TOOL_NAME.fullmatch(name) or name in names or name in self._tools:
                    raise ValueError(f"invalid or conflicting tool name: {name}")
                names.add(name)
            self._routes.update(pending)
            self._tools.update({name: module for name in names})
            self.modules.append(module)
            if hasattr(module, "app_registry"):
                module.app_registry = self

    def resolve(self, method: str, path: str):
        method, path = method.upper(), path.split("?", 1)[0]
        with self._lock:
            exact = self._routes.get((method, path))
            if exact is not None:
                return exact
            for (route_method, route_path), resolved in self._routes.items():
                if route_method == method and route_path.endswith("*") and path.startswith(route_path[:-1]):
                    return resolved
            return None

    def dispatch(self, method: str, path: str, headers: dict[str, str], body: bytes = b"") -> HttpResponse:
        resolved = self.resolve(method, path)
        if resolved is None:
            return 404, {}, b""
        module, route = resolved
        if len(body) > route.max_body_bytes:
            return 413, {}, b""
        if method == "POST" and getattr(module, "handle_notification_204", False):
            try:
                frame = json.loads(body)
            except (ValueError, UnicodeError):
                frame = None
            if isinstance(frame, dict) and "id" not in frame and isinstance(frame.get("method"), str):
                return 204, {}, b""
        response = module.handle_http(method, path, headers, body)
        if response[0] == 204:
            return 204, response[1], b""
        return response

    def delivery_failed(self, method: str, path: str, status: int, body: bytes) -> None:
        resolved = self.resolve(method, path)
        callback = getattr(resolved[0], "on_delivery_failed", None) if resolved else None
        if callable(callback):
            try:
                callback(path.split("?", 1)[0], status, body)
            except Exception:
                return

    @staticmethod
    def _allowed(module, principal) -> bool:
        if principal is None:
            return True
        scopes = set(getattr(principal, "scopes", ()))
        # Legacy credentials grant capabilities through their exact registry role.
        # Customized/restricted scope sets never inherit that compatibility grant.
        from agent_mesh.bus_config import ScopedTokenRegistry
        role = getattr(principal, "role", "")
        if scopes == ScopedTokenRegistry.DEFAULT_SCOPES.get(role):
            scopes.add("mcp:read")
            if role == "operator":
                scopes.update({"mcp:stage", "mcp:execute"})
        required = set(getattr(module, "required_scopes", ()))
        if "*" not in scopes and not required.issubset(scopes):
            return False
        audience = getattr(module, "audience", None)
        if audience:
            audiences = getattr(principal, "audiences", ())
            actual = getattr(principal, "audience", None)
            if actual != audience and audience not in audiences and f"audience:{audience}" not in scopes:
                return False
        return True

    def list_tools(self, principal=None, exclude_module=None) -> list[dict]:
        with self._lock:
            candidates = [
                module for module in sorted(self.modules, key=lambda item: getattr(item, "sort_index", 0))
                if module is not exclude_module and self._allowed(module, principal)
            ]
        collected = []
        for module in candidates:
            try:
                list_fn = getattr(module, "list_tools", None)
                declared = list_fn() if callable(list_fn) else self._declared_tools(module)
            except Exception:
                declared = []
            collected.append((module, declared))
        with self._lock:
            owners = {
                k: v for k, v in self._tools.items()
                if any(v is m for m in self.modules) and not any(v is c for c in candidates)
            }
            tools = []
            seen = set()
            for module, declared in collected:
                for tool in declared:
                    name = tool.get("name", "") if isinstance(tool, dict) else ""
                    if (
                        not isinstance(name, str)
                        or not _TOOL_NAME.fullmatch(name)
                        or name in seen
                        or (name in owners and owners[name] is not module)
                    ):
                        raise ValueError(f"invalid or conflicting tool name: {name}")
                    owners[name] = module
                    seen.add(name)
                    tools.append(tool)
            self._tools = owners
            return tools

    def call_tool(self, name: str, args: dict, principal=None):
        with self._lock:
            module = self._tools.get(name)
        if module is None:
            self.list_tools(principal=principal)
        with self._lock:
            module = self._tools.get(name)
            if module is None:
                raise KeyError("unknown application tool")
            if not self._allowed(module, principal):
                raise PermissionError("application scope or audience denied")
        return module.call_tool(name, args, principal=principal)

    def shutdown(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            modules = list(reversed(self.modules))
        errors = []
        for module in modules:
            callback = getattr(module, "shutdown", None)
            if callable(callback):
                try:
                    callback()
                except Exception as exc:
                    errors.append(type(exc).__name__)
        if errors:
            raise RuntimeError("application shutdown failed: " + ", ".join(errors))
