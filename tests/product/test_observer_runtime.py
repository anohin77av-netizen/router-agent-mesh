"""Product tests for observer_runtime.py and owner-published pool observation (Package WP3 / Gate G09).

Tests:
1. AcpSessionPool.observer_snapshot() returns immutable allowlist snapshot under lock.
2. PoolObservationPublisher writes atomic envelope with monotonic sequence and TTL.
3. PoolObservationReader distinguishes available, unavailable, stale (TTL expired), and shutdown states.
4. I/O failure or corrupted JSON produces truthful error/unavailable without raising unhandled exceptions.
"""

from __future__ import annotations

from pathlib import Path
import time

from agent_mesh.observer_runtime import (
    PoolObservationPublisher,
    PoolObservationReader,
)
from agent_mesh.session_pool import (
    AcpSessionPool,
    PooledSessionSlot,
    PooledSessionState,
    SessionPoolKey,
)


def _make_dummy_key(profile_id: str = "codex", owner_key: str = "secret-owner-123") -> SessionPoolKey:
    return SessionPoolKey(
        owner_key=owner_key,
        role="worker",
        profile_id=profile_id,
        profile_revision="1",
        canonical_workspace="C:/workspace",
        model_config_digest="cfg123",
        policy_digest="pol123",
    )


def test_pool_observer_snapshot_immutability(tmp_path: Path):
    """AcpSessionPool.observer_snapshot returns allowlisted data, anonymized owner, no handles."""
    pool = AcpSessionPool(tmp_path)
    key = _make_dummy_key()
    slot = PooledSessionSlot(key=key, state=PooledSessionState.IDLE)
    pool._slots[key] = slot

    snap = pool.observer_snapshot()
    assert snap["instance_id"] == pool.instance_id
    assert snap["slot_count"] == 1
    slot_info = snap["slots"][0]
    assert slot_info["profile_id"] == "codex"
    assert slot_info["state"] == "IDLE"
    assert "secret-owner-123" not in slot_info["owner_label"]
    assert len(slot_info["owner_label"]) == 8
    assert slot_info["turn_lock_busy"] is False
    assert slot_info["in_use"] is False

    # IDLE with queued waiter -> in_use is True without lock held
    slot.queue_size = 1
    snap_queued = pool.observer_snapshot()["slots"][0]
    assert snap_queued["state"] == "IDLE"
    assert snap_queued["turn_lock_busy"] is False
    assert snap_queued["in_use"] is True
    slot.queue_size = 0

    # CHECKING with turn_lock held -> snapshot must not block on turn_lock
    slot.state = PooledSessionState.CHECKING
    assert slot.turn_lock.acquire(blocking=False) is True
    try:
        snap_checking = pool.observer_snapshot()["slots"][0]
        assert snap_checking["state"] == "CHECKING"
        assert snap_checking["turn_lock_busy"] is True
        assert snap_checking["in_use"] is True
    finally:
        slot.turn_lock.release()


def test_pool_observation_publisher_and_reader_lifecycle(tmp_path: Path):
    """Publisher writes atomic envelope; Reader detects fresh and stale TTL states."""
    pool = AcpSessionPool(tmp_path)
    key1 = _make_dummy_key("cursor")
    pool._slots[key1] = PooledSessionSlot(key=key1, state=PooledSessionState.BUSY)

    # 1. Before publishing -> Reader reports unavailable
    res_empty = PoolObservationReader.read_latest_pool(tmp_path)
    assert res_empty["supported"] is True
    assert res_empty["availability"] == "unavailable"

    # 2. Publish with 2.0s TTL
    publisher = PoolObservationPublisher(pool, tmp_path, ttl_s=2.0)
    published = publisher.publish_once()
    assert published is not None
    assert published["publication_sequence"] == 1
    assert published["is_final"] is False
    assert publisher.target_file.exists()

    # 3. Read fresh observation -> available
    res_fresh = PoolObservationReader.read_latest_pool(tmp_path, now=time.time())
    assert res_fresh["supported"] is True
    assert res_fresh["availability"] == "available"
    assert res_fresh["slot_count"] == 1
    assert res_fresh["slots"][0]["profile_id"] == "cursor"
    assert res_fresh["slots"][0]["state"] == "BUSY"

    # 4. Read with time past TTL -> stale
    future_time = time.time() + 5.0
    res_stale = PoolObservationReader.read_latest_pool(tmp_path, now=future_time)
    assert res_stale["availability"] == "stale"
    assert "превышен TTL" in (res_stale["reason"] or "")

    # 5. Final shutdown -> stale with shutdown note
    publisher.stop()
    res_shutdown = PoolObservationReader.read_latest_pool(tmp_path)
    assert res_shutdown["availability"] == "stale"
    assert "shutdown" in (res_shutdown["reason"] or "").lower()


def test_corrupted_pool_file_produces_error_state(tmp_path: Path):
    """Corrupted pool file yields availability='error' without crashing."""
    out_dir = tmp_path / "observer" / "pools"
    out_dir.mkdir(parents=True, exist_ok=True)
    corrupt_file = out_dir / "pool_corrupt.json"
    corrupt_file.write_text("{ broken json content ...", encoding="utf-8")

    res = PoolObservationReader.read_latest_pool(tmp_path)
    assert res["availability"] == "error"
    assert "Ошибка чтения" in (res["reason"] or "")
