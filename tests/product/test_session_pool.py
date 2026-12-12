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
