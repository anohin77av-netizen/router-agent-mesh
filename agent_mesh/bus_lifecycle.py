"""Server-side task book: authz, hop depth, and a sticky canceled state.

Client ``current_depth``, environment, and request JSON do not grant a hop.
A hop counts only when this process signed it.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from .bus_config import _has_scope
from .task_store import TaskBook as TaskBook


def owner_key_for_token(token: str) -> str:
    """Public owner id. Not the bearer token."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()[:32]


def sign_hop(secret: bytes, depth: int) -> str:
    payload = str(int(depth)).encode("ascii")
    mac = hmac.new(secret, payload, hashlib.sha256).hexdigest()
    return f"{int(depth)}.{mac}"


def verify_hop(secret: bytes, token: str | None) -> int | None:
    """Return the signed depth, or None when the token is absent or forged."""
    if not token or "." not in token:
        return None
    depth_text, mac = token.split(".", 1)
    if not depth_text.isdigit():
        return None
    expected = hmac.new(secret, depth_text.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(mac, expected):
        return None
    return int(depth_text)


@dataclass(frozen=True)
class AccessDecision:
    allowed: bool
    reason: str = ""


def authorize(
    *,
    role: str | None,
    scopes: frozenset[str] | set[str] | None,
    max_depth: int,
    method: str,
    hop_depth: int | None,
    task_owner: str | None,
    caller_owner: str | None,
) -> AccessDecision:
    """Decide from the authenticated principal and a verified hop only."""
    if role is None or not scopes or caller_owner is None:
        return AccessDecision(False, "authentication required")
    if method in {"message/send", "tasks/send"}:
        if not _has_scope(scopes, "task:send") or max_depth < 1:
            return AccessDecision(False, "delegation is not allowed for this credential")
        if hop_depth is not None and hop_depth >= 1:
            return AccessDecision(False, "delegation depth is exhausted")
        return AccessDecision(True)
    if method == "tasks/get":
        if not _has_scope(scopes, "task:get"):
            return AccessDecision(False, "task:get is not allowed for this credential")
        if task_owner is None:
            return AccessDecision(True)
        if task_owner != caller_owner:
            return AccessDecision(False, "task owner mismatch")
        return AccessDecision(True)
    if method == "tasks/cancel":
        if not _has_scope(scopes, "task:cancel"):
            return AccessDecision(False, "task:cancel is not allowed for this credential")
        if task_owner is None:
            return AccessDecision(True)
        if task_owner != caller_owner:
            return AccessDecision(False, "task owner mismatch")
        return AccessDecision(True)
    return AccessDecision(False, "method is not allowed")
