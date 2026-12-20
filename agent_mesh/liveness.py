"""One interpretation of inactivity. Only a turn with measured progress may breach."""
from __future__ import annotations

import hashlib
import logging
import time
from dataclasses import dataclass
from typing import Literal

StallReason = Literal["STOP_STALL_TTFT", "STOP_STALL_IDLE", "STOP_LOOP"]
State = Literal["running", "quiet", "suspect", "stalled", "unconfirmed"]


@dataclass(frozen=True)
class Observation:
    state: State
    reason: str
    breach: StallReason | None = None

    def log(self, source: str, run: str = "") -> None:
        ref = hashlib.sha256(run.encode("utf-8", "replace")).hexdigest()[:16] if run else "-"
        logging.getLogger(__name__).info("liveness ts=%.3f source=%s run_ref=%s state=%s reason=%s",
                                         time.time(), source, ref, self.state, self.reason)


def observe(age: float, limit: float, *, first: bool = False, held: bool = False,
            repeated: bool = False, gateway: bool = False, missing: bool = False, unknown: bool = False) -> Observation:
    if missing:
        return Observation("unconfirmed", "missing_gateway_record")
    if unknown:
        return Observation("unconfirmed", "awaiting_confirmation")
    if gateway and age >= limit:
        return Observation("suspect", "reconcile_due")
    if not gateway and age > limit and not held:
        reason: StallReason = "STOP_STALL_TTFT" if first else "STOP_STALL_IDLE"
        return Observation("stalled", reason, reason)
    if repeated:
        return Observation("stalled", "STOP_LOOP", "STOP_LOOP")
    if age > limit:
        return Observation("suspect", "keepalive_grace")
    if age >= limit * 0.75:
        return Observation("quiet", "awaiting_update")
    return Observation("running", "within_budget")
