"""Tests for Package W2: Single-Flight AcpSessionPool (I03) and Path Ancestor Guard (I04)."""

from __future__ import annotations

from pathlib import Path
import threading
import time

import pytest

from agent_mesh.acp_client_tools import AcpClientTools
from agent_mesh.session_pool import (
    AcpSessionPool,
    PooledSessionState,
    SessionPoolKey,
)


class MockAcpClient:
    def __init__(self, key: SessionPoolKey, spawn_tracker: list[SessionPoolKey]):
        self.key = key
        self.spawn_tracker = spawn_tracker
        self.started = False
        self.closed = False
        self.child_pid = 12345
        self.child_create_time = 67890

    def start(self):
        time.sleep(0.05)
        self.spawn_tracker.append(self.key)
        self.started = True

    def close(self):
        self.closed = True
        return {"cleanup_state": "verified", "complete_tree": True}


@pytest.mark.parametrize("verified", [True, False])
def test_queued_turn_after_failed_owner(tmp_path: Path, verified: bool):
    from concurrent.futures import ThreadPoolExecutor

    spawns = []

    class Client(MockAcpClient):
        def close(self):
            super().close()
            return {"cleanup_state": "verified" if verified else "unknown", "complete_tree": verified}

    pool = AcpSessionPool(state_dir=tmp_path, client_factory=lambda k: Client(k, spawns))
    key = SessionPoolKey("owner", "worker", "codex_acp", "v1", str(tmp_path), "cfg", "ro")
    turns = []

    def waiter():
        with pool.acquire(key, timeout_s=5) as client:
            turns.append(client)

    try:
        with ThreadPoolExecutor(max_workers=1) as executor:
            with pytest.raises(ValueError, match="owner canceled"):
                with pool.acquire(key) as first:
                    old = pool._slots[key]
                    queued = executor.submit(waiter)
                    limit = time.monotonic() + 3
                    while not old.queue_size and time.monotonic() < limit:
                        time.sleep(0.005)
                    assert old.queue_size == 1
                    raise ValueError("owner canceled")
            if verified:
                queued.result(timeout=6)
                assert len(turns) == 1 and turns[0] is not first
            else:
                with pytest.raises(RuntimeError, match="QUARANTINED"):
                    queued.result(timeout=6)
                assert not turns
            assert first.closed and old.queue_size == 0 and not old.turn_lock.locked()
    finally:
        pool.shutdown()


def test_session_pool_single_flight_concurrent_acquire(tmp_path: Path):
    spawns: list[SessionPoolKey] = []
    pool = AcpSessionPool(
        state_dir=tmp_path,
        client_factory=lambda key: MockAcpClient(key, spawns),
        idle_timeout_s=60.0,
        max_queue_size=25,
    )

    key = SessionPoolKey(
        owner_key="owner_1",
        role="worker",
        profile_id="cursor",
        profile_revision="v1",
        canonical_workspace=str(tmp_path / "ws1"),
        model_config_digest="cfg1",
        policy_digest="pol1",
    )

    results = []
    barrier = threading.Barrier(20)

    def worker_acquire():
        barrier.wait()
        with pool.acquire(key) as session:
            time.sleep(0.01)
            results.append(session.child_pid)

    threads = [threading.Thread(target=worker_acquire) for _ in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5.0)

    # All 20 threads succeeded
    assert len(results) == 20
    # Process spawned exactly once!
    assert len(spawns) == 1
    assert spawns[0] == key


def test_session_pool_different_keys_isolated(tmp_path: Path):
    spawns: list[SessionPoolKey] = []
    pool = AcpSessionPool(
        state_dir=tmp_path,
        client_factory=lambda key: MockAcpClient(key, spawns),
    )

    key1 = SessionPoolKey(
        owner_key="owner_1",
        role="worker",
        profile_id="cursor",
        profile_revision="v1",
        canonical_workspace=str(tmp_path / "ws1"),
        model_config_digest="cfg1",
        policy_digest="pol1",
    )
    key2 = SessionPoolKey(
        owner_key="owner_2",  # Different owner
        role="worker",
        profile_id="cursor",
        profile_revision="v1",
        canonical_workspace=str(tmp_path / "ws1"),
        model_config_digest="cfg1",
        policy_digest="pol1",
    )

    with pool.acquire(key1):
        pass
    with pool.acquire(key2):
        pass

    assert len(spawns) == 2


def test_session_pool_idle_eviction_spares_busy(tmp_path: Path):
    spawns: list[SessionPoolKey] = []
    pool = AcpSessionPool(
        state_dir=tmp_path,
        client_factory=lambda key: MockAcpClient(key, spawns),
        idle_timeout_s=0.1,
    )

    key = SessionPoolKey(
        owner_key="owner_1",
        role="worker",
        profile_id="cursor",
        profile_revision="v1",
        canonical_workspace=str(tmp_path / "ws1"),
        model_config_digest="cfg1",
        policy_digest="pol1",
    )

    with pool.acquire(key):
        # Inside context, slot is BUSY
        slot = pool.get_slot(key)
        assert slot is not None
        assert slot.state == PooledSessionState.BUSY

        # Evict while busy must NOT evict
        evicted = pool.evict_idle(now=time.time() + 100.0)
        assert len(evicted) == 0
        assert pool.get_slot(key) is not None

    # Outside context, slot is IDLE
    slot = pool.get_slot(key)
    assert slot.state == PooledSessionState.IDLE

    # Now advance time past idle timeout -> evict
    evicted = pool.evict_idle(now=time.time() + 100.0)
    assert key in evicted
    assert pool.get_slot(key) is None


def test_ancestor_symlink_guard(tmp_path: Path):
    ws = tmp_path / "safe_ws"
    ws.mkdir()
    outside = tmp_path / "outside_dir"
    outside.mkdir()

    tools = AcpClientTools(workspace=ws)

    # 1. Normal safe path
    safe_target = tools._resolve_safe_path("subdir/file.txt")
    assert safe_target == ws / "subdir" / "file.txt"

    # 2. Path escaping workspace via relative traversal
    with pytest.raises(PermissionError, match="outside workspace"):
        tools._resolve_safe_path("../outside_dir/escaped.txt")


def test_session_pool_checking_state_and_turn_lock_during_inspection(tmp_path: Path):
    from concurrent.futures import ThreadPoolExecutor

    started = threading.Event()
    release = threading.Event()

    class InspectableClient:
        def __init__(self, key: SessionPoolKey):
            self.key = key
            self.guardian_client = self

        def start(self):
            pass

        def close(self):
            return {"cleanup_state": "verified", "complete_tree": True}

        def inspect(self, **kwargs):
            started.set()
            assert release.wait(5.0)
            return {"status": "ok", "active_processes": 1}

    pool = AcpSessionPool(
        state_dir=tmp_path,
        client_factory=InspectableClient,
        idle_timeout_s=0.05,
    )
    key = SessionPoolKey(
        owner_key="owner_check",
        role="worker",
        profile_id="codex_acp",
        profile_revision="v1",
        canonical_workspace=str(tmp_path / "ws"),
        model_config_digest="cfg",
        policy_digest="pol",
    )

    def run_turn() -> bool:
        with pool.acquire(key, timeout_s=6.0):
            return True

    try:
        assert run_turn() is True
        with ThreadPoolExecutor(max_workers=2) as ex:
            try:
                fut_a = ex.submit(run_turn)
                assert started.wait(2.0)
                fut_b = ex.submit(run_turn)
                deadline = time.monotonic() + 2.0
                entry = None
                while time.monotonic() < deadline:
                    entry = pool.observer_snapshot()["slots"][0]
                    if entry["queue_size"] == 2:
                        break
                    time.sleep(0.005)
                assert entry is not None
                assert entry["state"] == "CHECKING"
                assert entry["queue_size"] == 2
                assert entry["turn_lock_busy"] is True
                assert entry["in_use"] is True
                assert pool.evict_idle(now=time.time() + 1000.0) == []
                assert not fut_a.done() and not fut_b.done()
            finally:
                release.set()
            assert fut_a.result() and fut_b.result()

        settled = pool.observer_snapshot()["slots"][0]
        assert settled["state"] == "IDLE"
        assert settled["queue_size"] == 0
        assert settled["turn_lock_busy"] is False
        assert settled["in_use"] is False
    finally:
        pool.shutdown()


def test_session_pool_checking_deadline_expiry_restores_idle(tmp_path: Path):
    started = threading.Event()
    release = threading.Event()
    hold_inspect = True

    class SlowInspectClient:
        def __init__(self, key: SessionPoolKey):
            self.key = key
            self.guardian_client = self

        def start(self):
            pass

        def close(self):
            return {"cleanup_state": "verified", "complete_tree": True}

        def inspect(self, **kwargs):
            if hold_inspect:
                started.set()
                release.wait(5.0)
            return {"status": "ok", "active_processes": 1}

    pool = AcpSessionPool(state_dir=tmp_path, client_factory=SlowInspectClient)
    key = SessionPoolKey(
        owner_key="owner_timeout",
        role="worker",
        profile_id="codex_acp",
        profile_revision="v1",
        canonical_workspace=str(tmp_path / "ws"),
        model_config_digest="cfg",
        policy_digest="pol",
    )

    try:
        hold_inspect = False
        with pool.acquire(key, timeout_s=2.0):
            pass

        hold_inspect = True
        timer = threading.Timer(0.3, release.set)
        timer.start()
        try:
            with pytest.raises(TimeoutError):
                with pool.acquire(key, timeout_s=0.15):
                    pass
        finally:
            release.set()
            timer.cancel()

        settled = pool.observer_snapshot()["slots"][0]
        assert settled["state"] == "IDLE"
        assert settled["queue_size"] == 0
        assert settled["turn_lock_busy"] is False
        assert settled["in_use"] is False

        hold_inspect = False
        with pool.acquire(key, timeout_s=2.0):
            pass
    finally:
        pool.shutdown()


def test_session_pool_checking_shutdown_waits_for_inspect(tmp_path: Path):
    started = threading.Event()
    release = threading.Event()
    events: list[str] = []

    class ShutdownInspectClient:
        def __init__(self, key: SessionPoolKey):
            self.key = key
            self.guardian_client = self
            self.inspect_calls = 0

        def start(self):
            pass

        def close(self):
            events.append("close")
            return {"cleanup_state": "verified", "complete_tree": True}

        def inspect(self, **kwargs):
            self.inspect_calls += 1
            if self.inspect_calls >= 1:
                events.append("inspect_start")
                started.set()
                assert release.wait(5.0)
                events.append("inspect_end")
            return {"status": "ok", "active_processes": 1}

    pool = AcpSessionPool(state_dir=tmp_path, client_factory=ShutdownInspectClient)
    key = SessionPoolKey(
        owner_key="owner_shut",
        role="worker",
        profile_id="codex_acp",
        profile_revision="v1",
        canonical_workspace=str(tmp_path / "ws"),
        model_config_digest="cfg",
        policy_digest="pol",
    )

    with pool.acquire(key, timeout_s=2.0):
        pass

    caller_error: list[BaseException] = []
    shutdown_result: list[dict] = []

    def caller_worker():
        try:
            with pool.acquire(key, timeout_s=5.0):
                pass
        except BaseException as exc:
            caller_error.append(exc)

    def shutdown_worker():
        shutdown_result.append(pool.shutdown(grace_s=3.0))

    t_caller = threading.Thread(target=caller_worker)
    t_caller.start()
    assert started.wait(2.0)

    t_shut = threading.Thread(target=shutdown_worker)
    t_shut.start()
    shut_deadline = time.monotonic() + 2.0
    while time.monotonic() < shut_deadline:
        with pool._lock:
            if pool._closed:
                break
        time.sleep(0.005)
    with pool._lock:
        assert pool._closed is True
    assert t_shut.is_alive()
    assert "close" not in events

    release.set()
    t_caller.join(timeout=5.0)
    t_shut.join(timeout=5.0)

    assert len(caller_error) == 1
    assert isinstance(caller_error[0], RuntimeError)
    assert "Session pool is shut down" in str(caller_error[0])
    assert len(shutdown_result) == 1
    assert shutdown_result[0]["cleanup_state"] == "verified"
    assert shutdown_result[0]["unclosed_sessions_count"] == 0
    assert events == ["inspect_start", "inspect_end", "close"]


@pytest.mark.parametrize("verified", [True, False])
def test_pre_turn_lock_race_after_retired_owner(tmp_path: Path, verified: bool):
    """Waiter queued before owner retires (before reaching turn_lock) retries or sees QUARANTINED."""
    from concurrent.futures import ThreadPoolExecutor

    spawns = []
    owner_closed = threading.Event()
    waiter_queued = threading.Event()

    class ClosingClient(MockAcpClient):
        def close(self):
            super().close()
            owner_closed.set()
            return {"cleanup_state": "verified" if verified else "unknown", "complete_tree": verified}

    class GateEvent:
        """Pause waiter between start_event.wait() and the pre-turn_lock state check."""
        def __init__(self, real: threading.Event) -> None:
            self._real = real
            self._paused = False

        def set(self) -> None:
            self._real.set()

        def is_set(self) -> bool:
            return self._real.is_set()

        def wait(self, timeout: float | None = None) -> bool:
            ok = self._real.wait(timeout=timeout)
            if ok and not self._paused:
                self._paused = True
                waiter_queued.set()
                owner_closed.wait(timeout=5.0)
                time.sleep(0.05)  # Let owner complete _execute_close and release turn_lock.
            return ok

    pool = AcpSessionPool(state_dir=tmp_path, client_factory=lambda k: ClosingClient(k, spawns))
    key = SessionPoolKey("owner", "worker", "codex_acp", "v1", str(tmp_path), "cfg", "ro")
    turns = []

    def waiter():
        with pool.acquire(key, timeout_s=5) as client:
            turns.append(client)

    try:
        with ThreadPoolExecutor(max_workers=1) as executor:
            with pytest.raises(ValueError, match="owner failed"):
                with pool.acquire(key) as first:
                    old = pool._slots[key]
                    old.start_event = GateEvent(old.start_event)  # type: ignore[assignment]
                    queued = executor.submit(waiter)
                    assert waiter_queued.wait(timeout=3.0)
                    raise ValueError("owner failed")
            if verified:
                queued.result(timeout=6.0)
                assert len(turns) == 1 and turns[0] is not first
            else:
                with pytest.raises(RuntimeError, match="QUARANTINED"):
                    queued.result(timeout=6.0)
                assert not turns
            assert first.closed and old.queue_size == 0 and not old.turn_lock.locked()
    finally:
        pool.shutdown()


def test_queued_turn_waits_on_turn_lock_and_handles_chained_cancels(tmp_path: Path):
    """3 threads: owner cancels, waiter1 cancels, waiter2 succeeds on a 3rd fresh client."""
    from concurrent.futures import ThreadPoolExecutor

    spawns = []
    w1_at_lock = threading.Event()
    w2_at_lock = threading.Event()
    clients: list[MockAcpClient] = []

    def factory(k: SessionPoolKey) -> MockAcpClient:
        c = MockAcpClient(k, spawns)
        clients.append(c)
        return c

    pool = AcpSessionPool(state_dir=tmp_path, client_factory=factory)
    key = SessionPoolKey("owner", "worker", "codex_acp", "v1", str(tmp_path), "cfg", "ro")

    class TrackedLock:
        def __init__(self, real: threading.Lock, on_wait: threading.Event) -> None:
            self._real = real
            self._on_wait = on_wait

        def acquire(self, *args, **kwargs):
            self._on_wait.set()
            return self._real.acquire(*args, **kwargs)

        def release(self):
            return self._real.release()

        def locked(self):
            return self._real.locked()

    seen: list[MockAcpClient] = []
    w1_entered = threading.Event()
    w1_release = threading.Event()

    def waiter1():
        with pool.acquire(key, timeout_s=5.0) as c:
            seen.append(c)
            slot2 = pool._slots[key]
            slot2.turn_lock = TrackedLock(slot2.turn_lock, w2_at_lock)  # type: ignore[assignment]
            w1_entered.set()
            assert w1_release.wait(timeout=5.0)
            raise ValueError("waiter1 canceled")

    def waiter2():
        with pool.acquire(key, timeout_s=5.0) as c:
            seen.append(c)

    try:
        with ThreadPoolExecutor(max_workers=2) as executor:
            with pytest.raises(ValueError, match="owner canceled"):
                with pool.acquire(key) as c0:
                    slot0 = pool._slots[key]
                    slot0.turn_lock = TrackedLock(slot0.turn_lock, w1_at_lock)  # type: ignore[assignment]
                    f1 = executor.submit(waiter1)
                    assert w1_at_lock.wait(timeout=3.0)
                    time.sleep(0.02)
                    raise ValueError("owner canceled")
            assert w1_entered.wait(timeout=5.0)
            f2 = executor.submit(waiter2)
            assert w2_at_lock.wait(timeout=3.0)
            time.sleep(0.02)
            w1_release.set()
            with pytest.raises(ValueError, match="waiter1 canceled"):
                f1.result(timeout=6.0)
            f2.result(timeout=6.0)
            assert len(clients) == 3
            assert c0.closed and clients[1].closed
            assert seen[-1] is clients[2]
            assert len({id(c) for c in clients}) == 3
    finally:
        pool.shutdown()


def test_evict_workspace_detailed_reports_quarantined_owned_client(tmp_path: Path):
    """Quarantined owned client removed from _slots still prevents all_closed=True."""
    ws = tmp_path / "ws"
    ws.mkdir()

    class FailCloseClient(MockAcpClient):
        def close(self):
            self.closed = True
            return {"cleanup_state": "unknown", "complete_tree": False}

    class OkClient(MockAcpClient):
        pass

    pool = AcpSessionPool(
        state_dir=tmp_path / "state",
        client_factory=lambda k: FailCloseClient(k, []) if k.owner_key == "bad" else OkClient(k, []),
    )
    bad_key = SessionPoolKey("bad", "worker", "codex_acp", "v1", str(ws), "cfg", "ro")
    idle_key = SessionPoolKey("other", "worker", "codex_acp", "v1", str(ws), "cfg", "ro")
    try:
        with pytest.raises(ValueError, match="boom"):
            with pool.acquire(bad_key):
                raise ValueError("boom")
        with pool.acquire(idle_key):
            pass
        report = pool.evict_workspace_detailed(ws)
        assert report["evicted_count"] == 1
        assert report["quarantined_count"] >= 1
        assert report["all_closed"] is False
    finally:
        pool.shutdown()


def test_evict_workspace_detailed_counts_quarantined_slot_in_pool(tmp_path: Path) -> None:
    """In-pool QUARANTINED slot must increment quarantined_count instead of active_remaining."""
    from agent_mesh.session_pool import ClientOwnershipState, PooledSessionState

    ws = tmp_path / "ws_q_slot"
    ws.mkdir()
    pool = AcpSessionPool(
        state_dir=tmp_path / "state_q",
        client_factory=lambda k: MockAcpClient(k, []),
    )
    key = SessionPoolKey("o", "worker", "codex_acp", "v1", str(ws), "cfg", "ro")
    try:
        with pool.acquire(key):
            pass
        with pool._lock:
            slot = pool._slots[key]
            slot.state = PooledSessionState.QUARANTINED
            if slot.ownership_record is not None:
                slot.ownership_record.state = ClientOwnershipState.QUARANTINED
        report = pool.evict_workspace_detailed(ws)
        assert report["evicted_count"] == 0
        assert report["quarantined_count"] == 1
        assert report["active_remaining"] == 0
        assert report["all_closed"] is False
    finally:
        pool.shutdown()


def test_dead_slot_with_quarantined_record_reports_quarantined_error(tmp_path: Path) -> None:
    """If ownership_record is already QUARANTINED before slot.state flips, error must say QUARANTINED."""
    from agent_mesh.session_pool import ClientOwnershipState, PooledSessionState

    ws = tmp_path / "ws_q_win"
    ws.mkdir()
    pool = AcpSessionPool(
        state_dir=tmp_path / "state_qw",
        client_factory=lambda k: MockAcpClient(k, []),
    )
    key = SessionPoolKey("o", "worker", "codex_acp", "v1", str(ws), "cfg", "ro")
    try:
        # First acquire so slot exists and is started cleanly
        with pool.acquire(key):
            pass
        with pool._lock:
            slot = pool._slots[key]
            slot.turn_lock.acquire()

        waiter_exc: list[BaseException] = []

        def waiter() -> None:
            try:
                with pool.acquire(key, timeout_s=5.0):
                    pass
            except BaseException as exc:
                waiter_exc.append(exc)

        t_waiter = threading.Thread(target=waiter)
        t_waiter.start()
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            with pool._lock:
                if slot.queue_size >= 1:
                    break
            time.sleep(0.005)
        with pool._lock:
            slot.state = PooledSessionState.DEAD
            pool._slots.pop(key, None)
            if slot.ownership_record is not None:
                slot.ownership_record.state = ClientOwnershipState.QUARANTINED
        slot.turn_lock.release()
        t_waiter.join(timeout=5.0)
        assert waiter_exc and isinstance(waiter_exc[0], RuntimeError)
        assert "QUARANTINED" in str(waiter_exc[0])
    finally:
        pool.shutdown()
