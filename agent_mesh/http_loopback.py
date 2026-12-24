"""Loopback-safe HTTP opening helpers that bypass ambient HTTP proxies for local targets."""

from __future__ import annotations

import ipaddress
from typing import Any
import urllib.error
import urllib.parse
import urllib.request


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects so Bearer tokens on loopback never follow to another host."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"Refusing redirect on loopback request with Authorization header: {msg}",
            headers,
            fp,
        )


def _has_authorization_header(req: Any) -> bool:
    if not hasattr(req, "header_items"):
        return False
    return any(str(key).lower() == "authorization" for key, _ in req.header_items())


def is_loopback_url(url: str) -> bool:
    """Return True iff *url* targets localhost, 127.0.0.0/8, ::1, or IPv4-mapped loopback."""
    try:
        hostname = urllib.parse.urlsplit(str(url)).hostname
    except ValueError:
        return False
    if not hostname:
        return False
    host = hostname.strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if host.rstrip(".").lower() == "localhost":
        return True
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return addr.is_loopback


def open_loopback_safe(req: Any, timeout: float | None = None) -> Any:
    """Open *req*, disabling ambient proxies (and redirects with Authorization) for loopback."""
    url = req.full_url if hasattr(req, "full_url") else str(req)
    if is_loopback_url(url):
        handlers: list[Any] = [urllib.request.ProxyHandler({})]
        if _has_authorization_header(req):
            handlers.append(_NoRedirectHandler())
        opener = urllib.request.build_opener(*handlers)
        if timeout is None:
            return opener.open(req)
        return opener.open(req, timeout=timeout)
    if timeout is None:
        return urllib.request.urlopen(req)
    return urllib.request.urlopen(req, timeout=timeout)


__all__ = ["is_loopback_url", "open_loopback_safe"]
