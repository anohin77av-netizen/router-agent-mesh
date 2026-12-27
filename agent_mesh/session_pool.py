"""Single-Flight AcpSessionPool with Turn Queue and State-Aware Eviction.

Provides:
- Composite key isolation: owner_key, role, profile_id, revision, workspace, config digest.
- Single-flight slot reservation before spawn: prevents concurrent spawn storms.
- Serialized turn queue per session: strictly one active turn at a time.
- State-aware idle eviction: BUSY and WAITING_PERMISSION slots are never evicted.
- Clean process group teardown with verified Windows Job accounting.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
from enum import Enum
import hashlib
import math
from pathlib import Path
import secrets
import threading
import time
from typing import Any, Callable, Generator


def _is_pooled_client_alive(client: Any, *, timeout_s: float | None = None) -> bool:
    if client is None:
        return False
    # Read instance dict first when available so unconfigured test doubles
    # without an explicit guardian_client do not synthesize attributes on getattr.
    if hasattr(client, "__dict__"):
        guardian = vars(client).get("guardian_client")
    else:
        guardian = getattr(client, "guardian_client", None)
    if guardian is None:
        return True
    inspect_fn = getattr(guardian, "inspect", None)
    if not callable(inspect_fn):
        return True
    try:
        if timeout_s is not None:
            try:
                info = inspect_fn(timeout_s=timeout_s)
            except TypeError:
                info = inspect_fn()
        else:
            info = inspect_fn()
    except Exception:
        return False
    if not isinstance(info, dict):
        return False
    if info.get("status") == "error" or info.get("quarantined") is True:
        return False
    if info.get("session_state") in {"closed", "quarantined"}:
        return False
    if info.get("active_processes") == 0:
        return False
    return True


class PooledSessionState(str, Enum):
    STARTING = "STARTING"
    IDLE = "IDLE"
    CHECKING = "CHECKING"
    BUSY = "BUSY"
    WAITING_PERMISSION = "WAITING_PERMISSION"
    DRAINING = "DRAINING"
    DEAD = "DEAD"
    QUARANTINED = "QUARANTINED"


class ClientOwnershipState(str, Enum):
    STARTING = "STARTING"
    ACTIVE = "ACTIVE"
    CLOSING = "CLOSING"
    QUARANTINED = "QUARANTINED"
    CLOSED = "CLOSED"


@dataclass
class OwnedClientRecord:
    record_id: str
    slot: PooledSessionSlot
    client: Any
    state: ClientOwnershipState = ClientOwnershipState.STARTING
    done_event: threading.Event = field(default_factory=threading.Event)
    last_error: str | None = None
    factory_pending: bool = False
    close_receipt: dict[str, Any] | None = None


@dataclass(frozen=True)
class SessionPoolKey:
    owner_key: str
    role: str
    profile_id: str
    profile_revision: str
    canonical_workspace: str
    model_config_digest: str
    policy_digest: str


class BackpressureError(Exception):
    """Raised when the session turn queue exceeds capacity."""


class UnconfirmedTurnError(Exception):
    """Signal that a pooled client must be closed before another turn."""

    tree_verified: bool = False


@dataclass
class PooledSessionSlot:
    key: SessionPoolKey
    state: PooledSessionState = PooledSessionState.STARTING
    client: Any = None
    ownership_record: OwnedClientRecord | None = None
    start_event: threading.Event = field(default_factory=threading.Event)
    start_error: Exception | None = None
    turn_lock: threading.Lock = field(default_factory=threading.Lock)
    queue_size: int = 0
    created_at: float = field(default_factory=time.time)
    last_idle_at: float = field(default_factory=time.time)
    require_empty_tree: bool = False


class AcpSessionPool:
    """Manages warm, supervised ACP agent sessions with single-flight spawn."""

    def __init__(
        self,
        state_dir: str | Path,
        *,
        client_factory: Callable[[SessionPoolKey], Any] | None = None,
        idle_timeout_s: float = 300.0,
        max_queue_size: int = 20,
        idle_reaper_interval_s: float | None = None,
        fail_closed_on_quarantined_key: bool = False,
    ) -> None:
        self.state_dir = Path(state_dir).resolve()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.client_factory = client_factory
        self.idle_timeout_s = idle_timeout_s
        self.max_queue_size = max_queue_size
        self.idle_reaper_interval_s = idle_reaper_interval_s
        self.fail_closed_on_quarantined_key = bool(fail_closed_on_quarantined_key)
        self.instance_id = f"pool_{secrets.token_hex(6)}"

        self._slots: dict[SessionPoolKey, PooledSessionSlot] = {}
        self._lock = threading.RLock()
        self._closed = False
        self._owned_clients: dict[str, OwnedClientRecord] = {}
        self._unclosed: list[tuple[PooledSessionSlot, Any]] = []
        self._close_receipts: list[dict[str, Any]] = []
        self._reaper_stop = threading.Event()
        self._reaper: threading.Thread | None = None
        if idle_reaper_interval_s is not None and idle_reaper_interval_s > 0:
            self._reaper = threading.Thread(
                target=self._idle_reaper_loop,
                name="acp-session-idle-reaper",
                daemon=True,
            )
            self._reaper.start()

    def _sync_unclosed_locked(self) -> None:
        self._unclosed = [
            (rec.slot, rec.client)
            for rec in self._owned_clients.values()
            if rec.state != ClientOwnershipState.CLOSED
        ]

    def _register_starting_client(self, slot: PooledSessionSlot, client: Any = None) -> OwnedClientRecord:
        with self._lock:
            rec = slot.ownership_record
            if rec is None:
                rec = OwnedClientRecord(
                    record_id=f"own_{secrets.token_hex(6)}",
                    slot=slot,
                    client=client,
                    state=ClientOwnershipState.STARTING,
                    factory_pending=(client is None),
                )
                slot.ownership_record = rec
                self._owned_clients[rec.record_id] = rec
            else:
                if client is not None:
                    rec.client = client
                    rec.factory_pending = False
            if client is not None:
                slot.client = client
            self._sync_unclosed_locked()
            return rec

    def _begin_close_locked(self, rec: OwnedClientRecord) -> bool:
        if rec.state in (ClientOwnershipState.CLOSING, ClientOwnershipState.CLOSED):
            return False
        rec.state = ClientOwnershipState.CLOSING
        rec.done_event.clear()
        self._sync_unclosed_locked()
        return True

    def _record_close_receipt_locked(
        self,
        rec: OwnedClientRecord,
        *,
        verified: bool,
        receipt: dict[str, Any] | None = None,
        error: str | None = None,
    ) -> None:
        raw_cleanup = receipt.get("cleanup_state") if isinstance(receipt, dict) else None
        entry: dict[str, Any] = {
            "record_id": rec.record_id,
            "profile_id": rec.slot.key.profile_id,
            "role": rec.slot.key.role,
            "state": rec.state.value,
            "cleanup_state": "verified" if verified else str(raw_cleanup or "unknown").lower(),
            "complete_tree": bool(verified),
            "stop_confirmed": bool(verified),
            "error": error,
            "closed_at": time.time(),
        }
        rec.close_receipt = entry
        self._close_receipts.append(entry)
        if len(self._close_receipts) > 512:
            del self._close_receipts[:-512]

    def _execute_close(self, rec: OwnedClientRecord) -> bool:
        """Close an owned client whose record is already in CLOSING state."""
        with self._lock:
            client = rec.client
            factory_pending = rec.factory_pending
        if client is None:
            if factory_pending:
                with self._lock:
                    rec.state = ClientOwnershipState.QUARANTINED
                    rec.last_error = "client factory still running during close"
                    rec.slot.state = PooledSessionState.QUARANTINED
                    self._sync_unclosed_locked()
                    self._record_close_receipt_locked(rec, verified=False, error=rec.last_error)
                    rec.done_event.set()
                return False
            with self._lock:
                rec.state = ClientOwnershipState.CLOSED
                self._owned_clients.pop(rec.record_id, None)
                self._sync_unclosed_locked()
                self._record_close_receipt_locked(rec, verified=True)
                rec.done_event.set()
            return True
        receipt: Any = None
        try:
            receipt = client.close()
            # The close protocol requires positive evidence for every client,
            # including injected factories. No exception/None is not tree proof.
            if not isinstance(receipt, dict) or not (
                str(receipt.get("cleanup_state") or "").lower() == "verified"
                and receipt.get("complete_tree") is True
                and receipt.get("stop_confirmed", True) is True
                and (receipt.get("active_processes") is None and not rec.slot.require_empty_tree
                     or type(receipt.get("active_processes")) is int and receipt["active_processes"] == 0)
            ):
                raise RuntimeError("client cleanup is not positively verified")
            with self._lock:
                rec.state = ClientOwnershipState.CLOSED
                self._owned_clients.pop(rec.record_id, None)
                self._sync_unclosed_locked()
                self._record_close_receipt_locked(rec, verified=True, receipt=receipt)
                rec.done_event.set()
            return True
        except Exception as exc:
            with self._lock:
                rec.state = ClientOwnershipState.QUARANTINED
                rec.last_error = f"{type(exc).__name__}: {exc}"
                rec.slot.state = PooledSessionState.QUARANTINED
                self._sync_unclosed_locked()
                self._record_close_receipt_locked(
                    rec,
                    verified=False,
                    receipt=receipt if isinstance(receipt, dict) else None,
                    error=rec.last_error,
                )
                rec.done_event.set()
            return False

    def _close_orphaned_client(self, rec: OwnedClientRecord, client: Any) -> None:
        """Close a client that appeared after shutdown already finished its record."""
        with self._lock:
            rec.client = client
            rec.factory_pending = False
            rec.slot.client = client
            if rec.state == ClientOwnershipState.CLOSED:
                rec.state = ClientOwnershipState.ACTIVE
                self._owned_clients[rec.record_id] = rec
                self._sync_unclosed_locked()
            should_close = self._begin_close_locked(rec)
        if should_close:
            self._execute_close(rec)
        else:
            rec.done_event.set()

    def _note_start_finished(self, rec: OwnedClientRecord | None) -> None:
        if rec is not None:
            rec.done_event.set()

    def _idle_reaper_loop(self) -> None:
        interval = float(self.idle_reaper_interval_s or 0.0)
        while not self._reaper_stop.wait(interval):
            if self._closed:
                return
            try:
                self.evict_idle()
            except Exception:
                continue

    def _stop_idle_reaper(self, deadline: float) -> None:
        self._reaper_stop.set()
        reaper = self._reaper
        if reaper is not None and reaper.is_alive() and reaper is not threading.current_thread():
            reaper.join(timeout=max(0.0, deadline - time.monotonic()))

    def observer_snapshot(self) -> dict[str, Any]:
        """Capture an immutable allowlisted read-only snapshot of slots under lock.

        Telemetry only: a snapshot never grants admission or slot ownership
        (only ``acquire()`` under ``_lock`` and ``turn_lock`` owns a turn).
        """
        with self._lock:
            slots_data = []
            for key, slot in self._slots.items():
                owner_label = hashlib.sha256(key.owner_key.encode("utf-8")).hexdigest()[:8]
                turn_lock_busy = slot.turn_lock.locked()
                in_use = bool(
                    slot.state in (
                        PooledSessionState.STARTING,
                        PooledSessionState.CHECKING,
                        PooledSessionState.BUSY,
                        PooledSessionState.WAITING_PERMISSION,
                    )
                    or slot.queue_size > 0
                    or turn_lock_busy
                )
                slots_data.append({
                    "profile_id": key.profile_id,
                    "role": key.role,
                    "owner_label": owner_label,
                    "state": slot.state.value,
                    "queue_size": slot.queue_size,
                    "turn_lock_busy": turn_lock_busy,
                    "in_use": in_use,
                    "created_at": slot.created_at,
                    "last_idle_at": slot.last_idle_at,
                    "current_task_id": None,
                    "current_turn_id": None,
                })
            return {
                "instance_id": self.instance_id,
                "slot_count": len(slots_data),
                "slots": slots_data,
            }

    def cleanup_receipts(self) -> list[dict[str, Any]]:
        """Return a copy of recorded close/cleanup receipts."""
        with self._lock:
            return [dict(item) for item in self._close_receipts]

    def get_slot(self, key: SessionPoolKey) -> PooledSessionSlot | None:
        with self._lock:
            return self._slots.get(key)

    @contextmanager
    def acquire(self, key: SessionPoolKey, timeout_s: float = 60.0) -> Generator[Any, None, None]:
        if not math.isfinite(timeout_s):
            raise ValueError("Session acquisition timeout must be finite")
        deadline = time.monotonic() + timeout_s
        while True:
            slot: PooledSessionSlot
            rec: OwnedClientRecord | None = None
            should_start = False
            queue_held = False

            with self._lock:
                if self._closed:
                    raise RuntimeError("Session pool is shut down")
                if any(
                    r.slot.key == key and r.state == ClientOwnershipState.CLOSING
                    for r in self._owned_clients.values()
                ):
                    raise RuntimeError(f"Session key is closing: {key}")
                if self.fail_closed_on_quarantined_key and any(
                    r.slot.key == key and r.state == ClientOwnershipState.QUARANTINED
                    for r in self._owned_clients.values()
                ):
                    raise RuntimeError(
                        f"Session key is quarantined after unverified cleanup (STOP_UNKNOWN): {key}"
                    )
                # A profile/owner change must not bypass a pending writer teardown.
                if "rw" in key.policy_digest.split(":") and any(
                    r.state in (ClientOwnershipState.CLOSING, ClientOwnershipState.QUARANTINED)
                    and "rw" in r.slot.key.policy_digest.split(":")
                    and Path(r.slot.key.canonical_workspace) == Path(key.canonical_workspace)
                    for r in self._owned_clients.values()
                ):
                    raise RuntimeError("STOP_UNKNOWN: writer workspace is quarantined")
                existing = self._slots.get(key)
                if existing is None or existing.state in (PooledSessionState.DEAD, PooledSessionState.QUARANTINED, PooledSessionState.DRAINING):
                    if time.monotonic() >= deadline:
                        raise TimeoutError("Session acquisition deadline expired")
                    slot = PooledSessionSlot(
                        key=key,
                        state=PooledSessionState.STARTING,
                        created_at=time.time(),
                        last_idle_at=time.time(),
                    )
                    self._slots[key] = slot
                    rec = OwnedClientRecord(
                        record_id=f"own_{secrets.token_hex(6)}",
                        slot=slot,
                        client=None,
                        state=ClientOwnershipState.STARTING,
                        factory_pending=True,
                    )
                    slot.ownership_record = rec
                    self._owned_clients[rec.record_id] = rec
                    self._sync_unclosed_locked()
                    should_start = True
                else:
                    slot = existing

                if slot.queue_size >= self.max_queue_size:
                    raise BackpressureError(
                        f"Turn queue limit ({self.max_queue_size}) exceeded for session key: {key}"
                    )
                slot.queue_size += 1
                queue_held = True

            if should_start:
                rec = slot.ownership_record
                try:
                    if self.client_factory is None:
                        from .acp_client import AcpClient
                        from .agent_profiles import get_profile_by_id

                        profile = get_profile_by_id(key.profile_id)
                        client = AcpClient(
                            profile=profile,
                            run_dir=self.state_dir / f"sess_{int(time.time()*1000)}_{secrets.token_hex(4)}",
                            workspace=Path(key.canonical_workspace),
                            allow_fs_read=("fs=0" not in (key.policy_digest or "").split(":")),
                        )
                    else:
                        client = self.client_factory(key)

                    rec = self._register_starting_client(slot, client)

                    should_close_early = False
                    was_closed_early = False
                    with self._lock:
                        can_start = (not self._closed) and self._slots.get(key) is slot \
                            and slot.state == PooledSessionState.STARTING \
                            and (rec is None or rec.state == ClientOwnershipState.STARTING)
                        if not can_start and rec is not None:
                            should_close_early = self._begin_close_locked(rec)
                            was_closed_early = (not should_close_early) and (
                                rec.state == ClientOwnershipState.CLOSED
                            )

                    if not can_start:
                        if rec is not None and should_close_early:
                            self._execute_close(rec)
                        elif rec is not None and was_closed_early and client is not None:
                            self._close_orphaned_client(rec, client)
                        else:
                            self._note_start_finished(rec)
                        raise RuntimeError("Session pool is shut down" if self._closed else "Session slot was evicted during start")

                    if time.monotonic() >= deadline:
                        raise TimeoutError("Session acquisition deadline expired before client start")
                    client.start()
                    should_close = False
                    was_closed_during_start = False
                    with self._lock:
                        still_owned = (not self._closed) and self._slots.get(key) is slot \
                            and slot.state == PooledSessionState.STARTING \
                            and (rec is None or rec.state == ClientOwnershipState.STARTING)
                        if still_owned:
                            if time.monotonic() >= deadline:
                                raise TimeoutError("Session acquisition deadline expired during client start")
                            slot.state = PooledSessionState.IDLE
                            slot.last_idle_at = time.time()
                            if rec is not None:
                                rec.state = ClientOwnershipState.ACTIVE
                                rec.done_event.set()
                            self._sync_unclosed_locked()
                        else:
                            if rec is not None:
                                should_close = self._begin_close_locked(rec)
                                was_closed_during_start = (not should_close) and (
                                    rec.state == ClientOwnershipState.CLOSED
                                )
                    if not still_owned:
                        if rec is not None and should_close:
                            self._execute_close(rec)
                        elif rec is not None and was_closed_during_start:
                            self._close_orphaned_client(rec, client)
                        else:
                            self._note_start_finished(rec)
                        raise RuntimeError("Session pool is shut down" if self._closed else "Session slot was evicted during start")
                    slot.start_event.set()
                except BaseException as ex:
                    should_close_ex = False
                    with self._lock:
                        slot.state = PooledSessionState.DEAD
                        slot.start_error = (
                            ex if isinstance(ex, Exception) else RuntimeError(f"{type(ex).__name__}: {ex}")
                        )
                        if queue_held:
                            slot.queue_size = max(0, slot.queue_size - 1)
                            queue_held = False
                        if self._slots.get(key) is slot:
                            del self._slots[key]
                        if rec is not None:
                            rec.factory_pending = False
                            if rec.state == ClientOwnershipState.STARTING or (
                                rec.state == ClientOwnershipState.QUARANTINED and rec.client is None
                            ):
                                should_close_ex = self._begin_close_locked(rec)
                    if rec is not None and should_close_ex:
                        self._execute_close(rec)
                    else:
                        self._note_start_finished(rec)
                    slot.start_event.set()
                    raise
            else:
                remaining = max(0.0, deadline - time.monotonic())
                if not slot.start_event.wait(timeout=remaining):
                    with self._lock:
                        if queue_held:
                            slot.queue_size = max(0, slot.queue_size - 1)
                            queue_held = False
                    raise TimeoutError(f"Timed out waiting for session slot start: {key}")

                should_retry_before_lock = False
                with self._lock:
                    if slot.start_error is not None:
                        if queue_held:
                            slot.queue_size = max(0, slot.queue_size - 1)
                            queue_held = False
                        raise RuntimeError(f"Session slot failed during start: {slot.start_error}")
                    if self._closed or slot.state in (
                        PooledSessionState.QUARANTINED,
                        PooledSessionState.DRAINING,
                    ):
                        if queue_held:
                            slot.queue_size = max(0, slot.queue_size - 1)
                            queue_held = False
                        raise RuntimeError(
                            "Session pool is shut down"
                            if self._closed
                            else f"Session slot is in invalid state: {slot.state}"
                        )
                    if slot.state == PooledSessionState.DEAD:
                        rec_check = slot.ownership_record
                        is_evicted = self._slots.get(key) is not slot
                        if is_evicted and rec_check is not None and rec_check.state == ClientOwnershipState.CLOSED:
                            if queue_held:
                                slot.queue_size = max(0, slot.queue_size - 1)
                                queue_held = False
                            if time.monotonic() >= deadline:
                                raise TimeoutError("Session acquisition deadline expired")
                            should_retry_before_lock = True
                        elif not (is_evicted and rec_check is not None and rec_check.state == ClientOwnershipState.CLOSING):
                            if queue_held:
                                slot.queue_size = max(0, slot.queue_size - 1)
                                queue_held = False
                            if rec_check is not None and rec_check.state == ClientOwnershipState.QUARANTINED:
                                raise RuntimeError(
                                    f"Session slot is in invalid state: {PooledSessionState.QUARANTINED}"
                                )
                            raise RuntimeError(f"Session slot is in invalid state: {slot.state}")
                if should_retry_before_lock:
                    continue

            # Acquire turn queue execution lock for this session
            remaining = max(0.0, deadline - time.monotonic())
            acquired = remaining > 0.0 and slot.turn_lock.acquire(timeout=remaining)
            if not acquired:
                with self._lock:
                    if queue_held:
                        slot.queue_size = max(0, slot.queue_size - 1)
                        queue_held = False
                        slot.last_idle_at = time.time()
                raise TimeoutError(f"Timed out waiting for turn turn_lock on session: {key}")

            entered_turn = False
            unresolved_turn = False
            evicted_dead_slot = False
            try:
                rec_closing: OwnedClientRecord | None = None
                with self._lock:
                    if (
                        not self._closed
                        and not should_start
                        and slot.state == PooledSessionState.DEAD
                        and self._slots.get(key) is not slot
                        and slot.ownership_record is not None
                        and slot.ownership_record.state == ClientOwnershipState.CLOSING
                    ):
                        rec_closing = slot.ownership_record
                if rec_closing is not None:
                    rem_close = max(0.0, deadline - time.monotonic())
                    if rem_close <= 0.0 or not rec_closing.done_event.wait(timeout=rem_close):
                        raise TimeoutError("Session acquisition deadline expired while waiting for retired slot close")
                with self._lock:
                    if time.monotonic() >= deadline:
                        if queue_held:
                            slot.queue_size = max(0, slot.queue_size - 1)
                            queue_held = False
                        raise TimeoutError("Session acquisition deadline expired before entering turn")
                    # The prior owner may have failed while we waited on turn_lock.
                    # No prompt has been dispatched for this waiter. The finally
                    # block releases its queue entry and lock before re-selection.
                    if (
                        not self._closed
                        and not should_start
                        and slot.state == PooledSessionState.DEAD
                        and self._slots.get(key) is not slot
                        and slot.ownership_record is not None
                        and slot.ownership_record.state == ClientOwnershipState.CLOSED
                    ):
                        continue
                    if self._closed or slot.state in (
                        PooledSessionState.DEAD,
                        PooledSessionState.QUARANTINED,
                        PooledSessionState.DRAINING,
                    ):
                        if queue_held:
                            slot.queue_size = max(0, slot.queue_size - 1)
                            queue_held = False
                        rec_err = slot.ownership_record
                        eff_state = (
                            PooledSessionState.QUARANTINED
                            if (
                                slot.state == PooledSessionState.DEAD
                                and rec_err is not None
                                and rec_err.state == ClientOwnershipState.QUARANTINED
                            )
                            else slot.state
                        )
                        raise RuntimeError(
                            "Session pool is shut down"
                            if self._closed
                            else f"Session slot is no longer active: {eff_state}"
                        )
                    check_liveness = (not should_start and slot.state == PooledSessionState.IDLE)
                    client_to_check = slot.client
                    if check_liveness:
                        slot.state = PooledSessionState.CHECKING
                    else:
                        slot.state = PooledSessionState.BUSY
                        if queue_held:
                            slot.queue_size = max(0, slot.queue_size - 1)
                            queue_held = False
                        entered_turn = True

                if check_liveness:
                    inspect_timeout = min(2.0, max(0.05, deadline - time.monotonic()))
                    if _is_pooled_client_alive(client_to_check, timeout_s=inspect_timeout):
                        with self._lock:
                            if time.monotonic() >= deadline:
                                if queue_held:
                                    slot.queue_size = max(0, slot.queue_size - 1)
                                    queue_held = False
                                raise TimeoutError("Session acquisition deadline expired before entering turn")
                            if self._closed or slot.state in (
                                PooledSessionState.DEAD,
                                PooledSessionState.QUARANTINED,
                                PooledSessionState.DRAINING,
                            ):
                                if queue_held:
                                    slot.queue_size = max(0, slot.queue_size - 1)
                                    queue_held = False
                                raise RuntimeError(
                                    "Session pool is shut down"
                                    if self._closed
                                    else f"Session slot is no longer active: {slot.state}"
                                )
                            slot.state = PooledSessionState.BUSY
                            if queue_held:
                                slot.queue_size = max(0, slot.queue_size - 1)
                                queue_held = False
                            entered_turn = True
                    else:
                        should_close_dead = False
                        rec_dead: OwnedClientRecord | None = None
                        with self._lock:
                            if self._closed or slot.state in (
                                PooledSessionState.DEAD,
                                PooledSessionState.QUARANTINED,
                                PooledSessionState.DRAINING,
                            ):
                                if queue_held:
                                    slot.queue_size = max(0, slot.queue_size - 1)
                                    queue_held = False
                                raise RuntimeError(
                                    "Session pool is shut down"
                                    if self._closed
                                    else f"Session slot is no longer active: {slot.state}"
                                )
                            slot.state = PooledSessionState.DRAINING
                            if queue_held:
                                slot.queue_size = max(0, slot.queue_size - 1)
                                queue_held = False
                            if self._slots.get(key) is slot:
                                del self._slots[key]
                            rec_dead = slot.ownership_record
                            if rec_dead is not None:
                                should_close_dead = self._begin_close_locked(rec_dead)
                        if rec_dead is not None and should_close_dead:
                            closed_ok = self._execute_close(rec_dead)
                            with self._lock:
                                slot.state = PooledSessionState.DEAD if closed_ok else PooledSessionState.QUARANTINED
                        elif rec_dead is None:
                            closed_ok = self._close_client(slot, slot.client)
                            with self._lock:
                                slot.state = PooledSessionState.DEAD if closed_ok else PooledSessionState.QUARANTINED
                        evicted_dead_slot = True

                if not evicted_dead_slot:
                    yield slot.client
                    if isinstance(getattr(slot.client, "active_turn_id", None), str):
                        unresolved_turn = True
                        raise UnconfirmedTurnError()
            except BaseException as turn_error:
                if not entered_turn:
                    raise
                should_close_turn = False
                rec_turn: OwnedClientRecord | None = None
                with self._lock:
                    slot.state = PooledSessionState.DEAD
                    if self._slots.get(key) is slot:
                        del self._slots[key]
                    slot.require_empty_tree = "rw" in slot.key.policy_digest.split(":")
                    rec_turn = slot.ownership_record
                    if rec_turn is not None:
                        should_close_turn = self._begin_close_locked(rec_turn)
                # The failed turn's client is marked CLOSING before releasing _lock, then closed outside _lock.
                verified = False
                if rec_turn is not None and should_close_turn:
                    verified = self._execute_close(rec_turn)
                elif rec_turn is None:
                    verified = self._close_client(slot, slot.client)
                if not verified:
                    with self._lock:
                        slot.state = PooledSessionState.QUARANTINED
                if isinstance(turn_error, UnconfirmedTurnError):
                    turn_error.tree_verified = verified
                if not unresolved_turn:
                    raise
            finally:
                if entered_turn:
                    with self._lock:
                        if slot.state in (
                            PooledSessionState.BUSY,
                            PooledSessionState.WAITING_PERMISSION,
                        ):
                            if self._closed:
                                slot.state = PooledSessionState.DRAINING
                            else:
                                slot.state = PooledSessionState.IDLE
                                slot.last_idle_at = time.time()
                else:
                    with self._lock:
                        if queue_held:
                            slot.queue_size = max(0, slot.queue_size - 1)
                            queue_held = False
                        if slot.state == PooledSessionState.CHECKING:
                            if self._closed:
                                slot.state = PooledSessionState.DRAINING
                            else:
                                slot.state = PooledSessionState.IDLE
                                slot.last_idle_at = time.time()
                slot.turn_lock.release()

            if evicted_dead_slot:
                continue
            return

    def evict_idle(self, now: float | None = None) -> list[SessionPoolKey]:
        cur_time = now if now is not None else time.time()
        return self._evict_matching(lambda slot: cur_time - slot.last_idle_at >= self.idle_timeout_s)

    def evict_workspace(self, workspace_path: str | Path) -> int:
        return int(self.evict_workspace_detailed(workspace_path)["evicted_count"])

    def evict_workspace_detailed(self, workspace_path: str | Path) -> dict[str, Any]:
        root = Path(workspace_path).resolve()

        def matches(slot: PooledSessionSlot) -> bool:
            try:
                return Path(slot.key.canonical_workspace).resolve().is_relative_to(root)
            except (OSError, RuntimeError, ValueError):
                return False

        evicted_keys: list[SessionPoolKey] = []
        records_to_close: list[tuple[PooledSessionSlot, OwnedClientRecord]] = []
        seen_record_ids: set[str] = set()
        active_remaining = 0
        quarantined_count = 0

        with self._lock:
            for key, slot in list(self._slots.items()):
                if not matches(slot):
                    continue
                if slot.ownership_record is not None:
                    seen_record_ids.add(slot.ownership_record.record_id)
                if slot.state == PooledSessionState.QUARANTINED or (
                    slot.ownership_record is not None
                    and slot.ownership_record.state == ClientOwnershipState.QUARANTINED
                ):
                    quarantined_count += 1
                    continue
                if slot.state != PooledSessionState.IDLE or slot.queue_size > 0 or slot.turn_lock.locked():
                    active_remaining += 1
                    continue
                slot.state = PooledSessionState.DRAINING
                del self._slots[key]
                evicted_keys.append(key)
                rec = slot.ownership_record
                if rec is not None and self._begin_close_locked(rec):
                    records_to_close.append((slot, rec))

        closed_count = 0
        for slot, rec in records_to_close:
            closed_ok = self._execute_close(rec)
            with self._lock:
                if closed_ok:
                    slot.state = PooledSessionState.DEAD
                    closed_count += 1
                else:
                    slot.state = PooledSessionState.QUARANTINED
                    quarantined_count += 1

        with self._lock:
            for rec in self._owned_clients.values():
                if rec.record_id in seen_record_ids:
                    continue
                if not matches(rec.slot):
                    continue
                if rec.state == ClientOwnershipState.QUARANTINED:
                    quarantined_count += 1
                elif rec.state in (ClientOwnershipState.CLOSING, ClientOwnershipState.STARTING):
                    active_remaining += 1

        evicted_count = len(evicted_keys)
        all_closed = (
            quarantined_count == 0
            and active_remaining == 0
            and closed_count == len(records_to_close)
        )
        return {
            "evicted_count": evicted_count,
            "closed_count": closed_count,
            "quarantined_count": quarantined_count,
            "active_remaining": active_remaining,
            "all_closed": all_closed,
        }

    def _evict_matching(self, matches: Callable[[PooledSessionSlot], bool]) -> list[SessionPoolKey]:
        evicted_keys: list[SessionPoolKey] = []
        records_to_close: list[tuple[PooledSessionSlot, OwnedClientRecord]] = []

        with self._lock:
            for key, slot in list(self._slots.items()):
                # Strictly protect non-IDLE sessions and slots with queued/active turns
                if slot.state != PooledSessionState.IDLE or slot.queue_size > 0 or slot.turn_lock.locked():
                    continue
                if matches(slot):
                    slot.state = PooledSessionState.DRAINING
                    del self._slots[key]
                    evicted_keys.append(key)
                    rec = slot.ownership_record
                    if rec is not None and self._begin_close_locked(rec):
                        records_to_close.append((slot, rec))

        for slot, rec in records_to_close:
            closed_ok = self._execute_close(rec)
            with self._lock:
                slot.state = PooledSessionState.DEAD if closed_ok else PooledSessionState.QUARANTINED

        return evicted_keys

    def _close_client(self, slot: PooledSessionSlot, client: Any) -> bool:
        """Close a client we own. A failed close stays tracked so shutdown() can retry/report it."""
        rec: OwnedClientRecord | None = None
        should_close = False
        with self._lock:
            rec = slot.ownership_record
            if rec is None:
                rec = OwnedClientRecord(
                    record_id=f"own_{secrets.token_hex(6)}",
                    slot=slot,
                    client=client,
                    state=ClientOwnershipState.CLOSING,
                )
                slot.ownership_record = rec
                self._owned_clients[rec.record_id] = rec
                self._sync_unclosed_locked()
                should_close = True
            else:
                should_close = self._begin_close_locked(rec)
        if should_close and rec is not None:
            return self._execute_close(rec)
        with self._lock:
            return rec is not None and rec.state == ClientOwnershipState.CLOSED

    def shutdown(self, grace_s: float = 5.0) -> dict[str, Any]:
        grace = max(0.0, float(grace_s))
        deadline = time.monotonic() + grace
        deferred: list[tuple[str, OwnedClientRecord]] = []
        inflight_record_ids: set[str] = set()
        held_turn_locks: list[threading.Lock] = []
        held_lock_ids: set[int] = set()
        with self._lock:
            self._closed = True
            for s in list(self._slots.values()):
                if s.state not in (PooledSessionState.BUSY, PooledSessionState.WAITING_PERMISSION):
                    s.state = PooledSessionState.DRAINING
                if s.ownership_record is None and s.client is not None:
                    rec = OwnedClientRecord(
                        record_id=f"own_{secrets.token_hex(6)}",
                        slot=s,
                        client=s.client,
                        state=ClientOwnershipState.ACTIVE,
                    )
                    s.ownership_record = rec
                    self._owned_clients[rec.record_id] = rec
            self._slots.clear()

            for rec in list(self._owned_clients.values()):
                if rec.state == ClientOwnershipState.STARTING:
                    deferred.append(("starting", rec))
                    inflight_record_ids.add(rec.record_id)
                elif rec.state == ClientOwnershipState.CLOSING:
                    deferred.append(("closing", rec))
                    inflight_record_ids.add(rec.record_id)
                elif (
                    rec.slot.state in (
                        PooledSessionState.CHECKING,
                        PooledSessionState.BUSY,
                        PooledSessionState.WAITING_PERMISSION,
                    )
                    or rec.slot.turn_lock.locked()
                    or rec.slot.queue_size > 0
                ):
                    deferred.append(("busy", rec))

        self._stop_idle_reaper(deadline)

        def close_record(rec: OwnedClientRecord) -> None:
            if self._execute_close(rec):
                with self._lock:
                    rec.slot.state = PooledSessionState.DEAD

        try:
            for reason, rec in deferred:
                if reason == "starting":
                    # The acquiring thread owns the in-flight start: when its factory/start
                    # returns it observes self._closed, closes the client itself and raises
                    # "Session pool is shut down". Blocking here would deadlock shutdown
                    # against that very thread (and turn its clean refusal into a spurious
                    # start/close failure), so the record is reported as unclosed instead.
                    continue
                if reason == "closing":
                    # Another thread is already closing this client. Give it up to grace_s to
                    # finish so a verified tree can be reported, but never close it a second
                    # time within this same call: the retry belongs to the next shutdown().
                    remaining = max(0.0, deadline - time.monotonic())
                    rec.done_event.wait(timeout=remaining)
                    continue
                with self._lock:
                    busy = reason == "busy" or rec.slot.state in (
                        PooledSessionState.CHECKING,
                        PooledSessionState.BUSY,
                        PooledSessionState.WAITING_PERMISSION,
                    )
                    needs_lock = busy or rec.slot.turn_lock.locked() or rec.slot.queue_size > 0
                lock_id = id(rec.slot.turn_lock)
                if needs_lock and lock_id not in held_lock_ids:
                    rem_lock = max(0.0, deadline - time.monotonic())
                    acquired = (
                        rec.slot.turn_lock.acquire(timeout=rem_lock)
                        if rem_lock > 0.0
                        else rec.slot.turn_lock.acquire(blocking=False)
                    )
                    if acquired:
                        held_turn_locks.append(rec.slot.turn_lock)
                        held_lock_ids.add(lock_id)
                    else:
                        inflight_record_ids.add(rec.record_id)

            to_close_now: list[OwnedClientRecord] = []
            with self._lock:
                for rec in list(self._owned_clients.values()):
                    if (
                        rec.state == ClientOwnershipState.STARTING
                        and rec.factory_pending
                        and rec.client is None
                    ):
                        # The factory never produced a client, so there is nothing to close,
                        # but the ownership reservation must be recorded as unverified.
                        rec.state = ClientOwnershipState.QUARANTINED
                        rec.last_error = "shutdown while client_factory was still starting"
                        rec.slot.state = PooledSessionState.QUARANTINED
                        self._record_close_receipt_locked(rec, verified=False, error=rec.last_error)
                        continue
                    if rec.record_id in inflight_record_ids:
                        # Start/close owned by another thread; it settles the record itself.
                        continue
                    if rec.state in (
                        ClientOwnershipState.ACTIVE,
                        ClientOwnershipState.QUARANTINED,
                        ClientOwnershipState.STARTING,
                    ):
                        to_close_now.append(rec)

            closed_count = 0
            for rec in to_close_now:
                with self._lock:
                    if time.monotonic() >= deadline:
                        break
                    if not self._begin_close_locked(rec):
                        continue
                    rec.slot.state = PooledSessionState.DRAINING
                # close() has no timeout argument. Keep ownership in CLOSING while
                # the worker finishes, even when shutdown's wait budget runs out.
                threading.Thread(target=close_record, args=(rec,), daemon=True).start()
                finished_in_time = rec.done_event.wait(timeout=max(0.0, deadline - time.monotonic()))
                with self._lock:
                    if rec.state == ClientOwnershipState.CLOSED:
                        closed_count += 1
                if not finished_in_time:
                    break
        finally:
            for turn_lock in held_turn_locks:
                turn_lock.release()

        with self._lock:
            self._sync_unclosed_locked()
            unclosed_count = sum(
                1 for r in self._owned_clients.values() if r.state != ClientOwnershipState.CLOSED
            )
            quarantined_count = sum(
                1 for r in self._owned_clients.values() if r.state == ClientOwnershipState.QUARANTINED
            )

        return {
            "closed_sessions_count": closed_count,
            "unclosed_sessions_count": unclosed_count,
            "quarantined_sessions_count": quarantined_count,
            "cleanup_state": "verified" if unclosed_count == 0 else "unknown",
            "complete_tree": unclosed_count == 0,
            "stop_confirmed": unclosed_count == 0,
        }
