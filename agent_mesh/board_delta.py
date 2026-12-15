"""Bounded revisions of the visible board window, including expiry and eviction."""

from collections import OrderedDict
from hashlib import sha256
import json
from threading import Lock
from typing import Any


def _digest(value: object) -> str:
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class BoardRevisions:
    """Store fingerprints, never message bodies. Unknown cursors require a full refresh."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._cache: OrderedDict[tuple[str, str], dict[str, Any]] = OrderedDict()

    def render(self, snapshot: dict[str, Any], *, owner: str, role: str, limit: int,
               since: str | None) -> dict[str, Any]:
        scope = _digest([owner, role, snapshot["channel"], limit])
        tables = (("recent_posts", "seq", "removed_post_seqs"),
                  ("open_claims", "task_id", "removed_claim_ids"))
        state: dict[str, Any] = {
            key: {row[pk]: _digest(row) for row in snapshot[key]} for key, pk, _ in tables
        }
        channels = snapshot["active_posts_by_channel"]
        state["channels"] = dict(channels)
        state["inbox"] = _digest(snapshot["inbox_queue"])
        revision = _digest([scope, state])
        with self._lock:
            previous = self._cache.get((scope, since)) if since else None
            self._cache[scope, revision] = state
            self._cache.move_to_end((scope, revision))
            if len(self._cache) > 64:
                self._cache.popitem(last=False)

        if previous is None:
            return {**snapshot, "revision": revision, "reset": since is not None}

        changes: dict[str, Any] = {}
        for key, pk, removed in tables:
            old, new = previous[key], state[key]
            if new != old:
                rows = [r for r in snapshot[key] if old.get(r[pk]) != new[r[pk]]]
                if rows:
                    changes[key] = rows
                if missing := old.keys() - new.keys():
                    changes[removed] = sorted(missing)
        old_counts = previous["channels"]
        if old_counts != channels:
            changes["active_posts_by_channel"] = {
                k: channels.get(k, 0) for k in sorted(old_counts.keys() | channels.keys())
                if old_counts.get(k) != channels.get(k)
            }
        if previous["inbox"] != state["inbox"]:
            changes["inbox_queue"] = snapshot["inbox_queue"]
        return {"revision": revision, "changes": changes, "untrusted_data": True,
                "untrusted_data_notice": snapshot["untrusted_data_notice"]}
