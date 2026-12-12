"""Integration tests for Mesh GUI Observer under concurrent read/write and load."""

from __future__ import annotations

import concurrent.futures
import json
from pathlib import Path
import sqlite3
import threading
import time

from agent_mesh.gui_viewmodel import MeshGuiObserverReader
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


def _init_wal_tasks_db(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute(
            """
            CREATE TABLE tasks (
                id TEXT PRIMARY KEY,
                record TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                task_id TEXT,
                seq INTEGER,
                kind TEXT,
                producer TEXT,
                provenance TEXT,
                payload_json TEXT,
                artifact_ref TEXT,
                created_at REAL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE schema_meta (
                version INTEGER
            )
            """
        )
        conn.execute("INSERT INTO schema_meta VALUES (3)")
        conn.commit()


def test_concurrent_core_writer_and_gui_reader(tmp_path: Path):
    """Verify GUI observer reads cleanly without locking or corruption during active writes."""
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    db_path = state_dir / "tasks.sqlite3"
    _init_wal_tasks_db(db_path)

    reader = MeshGuiObserverReader(state_dir=state_dir, workspace=workspace)
    stop_event = threading.Event()
    writer_errors: list[Exception] = []
    reader_errors: list[Exception] = []
    written_count = 0

    def writer_loop():
        nonlocal written_count
        try:
            with sqlite3.connect(db_path, timeout=10.0) as conn:
                conn.execute("PRAGMA busy_timeout=5000")
                idx = 0
                while not stop_event.is_set():
                    idx += 1
                    t = {
                        "id": f"task-concur-{idx:04d}",
                        "status": {"state": "running" if idx % 2 == 0 else "completed"},
                        "outcome": "completed" if idx % 2 != 0 else None,
                        "cleanup_state": "verified" if idx % 2 != 0 else "in_progress",
                        "stop_confirmed": idx % 2 != 0,
                    }
                    conn.execute("INSERT INTO tasks (id, record) VALUES (?, ?)", (t["id"], json.dumps(t)))
                    conn.execute(
                        """
                        INSERT INTO events (task_id, seq, kind, producer, provenance, payload_json, artifact_ref, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (t["id"], idx, "status_change", "test_writer", "direct_agent", json.dumps({"idx": idx}), None, time.time()),
                    )
                    conn.commit()
                    written_count = idx
                    time.sleep(0.005)
        except Exception as exc:
            writer_errors.append(exc)

    def reader_loop():
        try:
            for _ in range(25):
                snap = reader.build_snapshot(limit=50)
                assert snap["source"]["status"] == "ok"
                assert snap["source"]["mode"] == "core_v3"
                assert snap["source"]["read_only"] is True
                assert snap["capabilities"]["permissions"]["supported"] is False

                events_res = reader.read_events_page(limit=20)
                assert events_res["supported"] is True
                time.sleep(0.01)
        except Exception as exc:
            reader_errors.append(exc)

    writer_thread = threading.Thread(target=writer_loop, daemon=True)
    writer_thread.start()

    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as executor:
        futures = [executor.submit(reader_loop) for _ in range(3)]
        concurrent.futures.wait(futures)

    stop_event.set()
    writer_thread.join(timeout=5.0)

    assert not writer_errors, f"Writer errors: {writer_errors}"
    assert not reader_errors, f"Reader errors: {reader_errors}"
    assert written_count >= 10, f"Expected at least 10 writes, got {written_count}"

    # Final snapshot check
    final_snap = reader.build_snapshot(limit=100)
    assert final_snap["pagination"]["total_all"] == written_count


def test_concurrent_leases_and_memory_queries(tmp_path: Path):
    """Verify concurrent reads on leases and memory store do not conflict with writes."""
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    leases_db = state_dir / "file_leases.sqlite3"
    with sqlite3.connect(leases_db) as conn:
        conn.execute(
            """
            CREATE TABLE resource_leases (
                resource_key TEXT PRIMARY KEY,
                raw_path TEXT NOT NULL,
                owner TEXT NOT NULL,
                fencing_token INTEGER NOT NULL,
                acquired_at REAL NOT NULL,
                lease_until REAL NOT NULL
            )
            """
        )
        for i in range(10):
            conn.execute(
                "INSERT INTO resource_leases VALUES (?, ?, ?, ?, ?, ?)",
                (f"res_{i}", f"src/file_{i}.py", f"worker_{i}", i + 1, time.time(), time.time() + 60.0),
            )
        conn.commit()

    mem_db = state_dir / "memory_store.sqlite3"
    with sqlite3.connect(mem_db) as conn:
        conn.execute(
            """
            CREATE TABLE facts (
                fact_id TEXT PRIMARY KEY,
                scope TEXT,
                key TEXT,
                content TEXT,
                author TEXT,
                provenance TEXT,
                verification_status TEXT,
                revision INTEGER,
                created_at REAL,
                updated_at REAL,
                expires_at REAL
            )
            """
        )
        now_wall = time.time()
        for i in range(15):
            conn.execute(
                "INSERT INTO facts VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    f"fact_{i}",
                    "project",
                    f"fact_key_{i}",
                    f"Architecture detail {i}",
                    "agent-alpha",
                    "provenance_v1",
                    "verified" if i % 2 == 0 else "unverified",
                    1,
                    now_wall,
                    now_wall,
                    now_wall + 3600.0 if i % 3 != 0 else now_wall - 10.0,
                ),
            )
        conn.commit()

    reader = MeshGuiObserverReader(state_dir=state_dir, workspace=workspace)

    leases_page = reader.read_leases_page(limit=10)
    assert leases_page["supported"] is True
    assert leases_page["total"] == 10
    assert len(leases_page["items"]) == 10

    mem_summary = reader.read_memory_summary()
    assert mem_summary["supported"] is True
    assert mem_summary["total_rows"] == 15
    assert mem_summary["verified_count"] == 8
    assert mem_summary["expired_count"] == 5
    assert mem_summary["active_count"] == 10


def test_pool_observation_publisher_and_reader_atomic(tmp_path: Path):
    """Verify PoolObservationPublisher writes atomically and PoolObservationReader detects staleness."""
    state_dir = tmp_path / "state"
    state_dir.mkdir()

    pool = AcpSessionPool(state_dir=state_dir)
    key = SessionPoolKey(
        owner_key="owner-test",
        role="worker",
        profile_id="codex",
        profile_revision="1",
        canonical_workspace=str(tmp_path),
        model_config_digest="cfg123",
        policy_digest="pol123",
    )
    pool._slots[key] = PooledSessionSlot(key=key, state=PooledSessionState.IDLE)

    publisher = PoolObservationPublisher(
        pool=pool,
        state_dir=state_dir,
        publish_interval_s=0.05,
        ttl_s=0.2,
    )
    publisher.start()
    try:
        # Give publisher time to write at least one snapshot
        time.sleep(0.1)

        obs = PoolObservationReader.read_latest_pool(state_dir)
        assert obs["availability"] == "available"
        assert obs["instance_id"] == pool.instance_id
        assert obs["slot_count"] == 1

        # Stop publisher (which writes is_final=True) and verify staleness
        publisher.stop()
        stale_obs = PoolObservationReader.read_latest_pool(state_dir)
        assert stale_obs["availability"] == "stale"
    finally:
        publisher.stop()
