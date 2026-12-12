"""Small transport-neutral contracts for applications on the mesh gateway."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Literal

HttpResponse = tuple[int, dict[str, str], bytes]


@dataclass(frozen=True)
class RouteSpec:
    method: str
    path: str
    max_body_bytes: int = 10 * 1024 * 1024

    def __post_init__(self) -> None:
        if self.method not in {"GET", "POST", "OPTIONS"} or not self.path.startswith("/"):
            raise ValueError("invalid application route")
        if type(self.max_body_bytes) is not int or self.max_body_bytes < 0:
            raise ValueError("invalid route body limit")


@dataclass
class McpAppModule:
    name: str
    routes: list[RouteSpec] = field(default_factory=list)
    handler: Callable[..., HttpResponse] | None = None
    tools: list[dict[str, Any]] = field(default_factory=list)
    transport: Literal["inproc", "http_proxy", "pipe_ndjson", "uia", "cdp"] = "inproc"
    lifecycle: Literal["eager", "lazy"] = "lazy"
    idle_ttl_s: float = 60.0
    resource_lock: str | None = None
    tool_namespace: str = ""
    audience: str | None = None
    required_scopes: frozenset[str] = field(default_factory=frozenset)
    sort_index: int = 0
    handle_notification_204: bool = True
    healthcheck: Callable[[], Any] | None = None
    delivery_failed: Callable[[str, int, bytes], None] | None = None
    shutdown_fn: Callable[[], None] | None = None

    def handle_http(self, method: str, path: str, headers: dict[str, str], body: bytes) -> HttpResponse:
        if self.handler is None:
            return 404, {}, b""
        return self.handler(method, path, headers, body)

    def list_tools(self) -> list[dict[str, Any]]:
        return list(self.tools)

    def on_delivery_failed(self, route: str, status: int, resp_body: bytes) -> None:
        if self.delivery_failed is not None:
            self.delivery_failed(route, status, resp_body)

    def shutdown(self) -> None:
        if self.shutdown_fn is not None:
            self.shutdown_fn()
