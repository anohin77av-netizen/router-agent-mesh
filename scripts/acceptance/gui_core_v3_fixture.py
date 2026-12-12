"""Production-owned fixture producers; never invoked by the read-only GUI."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sqlite3
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from agent_mesh.events import EventProvenance
from agent_mesh.file_leases import FileLeaseTable
from agent_mesh.memory_store import ProvenanceMemoryStore
from agent_mesh.observer_runtime import PoolObservationPublisher
from agent_mesh.session_pool import AcpSessionPool, SessionPoolKey
from agent_mesh.task_service import TaskService


class DeterministicClient:
    def start(self):
        pass

    def close(self):
        pass


def build_fixture(root: Path) -> dict:
    if (root / "state" / "tasks.sqlite3").exists():
        raise FileExistsError("Use a fresh fixture root; existing evidence is preserved")
    state = root / "state"
    workspace = root / "workspace"
    state.mkdir(parents=True, exist_ok=True)
    workspace.mkdir(parents=True, exist_ok=True)
    credentials = root / "credentials"
    credentials.mkdir(exist_ok=True)
    (credentials / "observer.token").write_text("OBSERVER_FIXTURE_CORE_V3", encoding="utf-8")
    service = TaskService(state, workspace)
    for task in ("v3-task-a", "v3-task-b"):
        service._book.register_queued(task, "fixture-owner")
    # Only the test producer adjusts SQLite's counter, not its schema. Subsequent
    # rows are emitted by the production event writer, exercising lossless IDs.
    with sqlite3.connect(service.db_path) as db:
        db.execute("INSERT INTO sqlite_sequence(name,seq) VALUES ('events',?)", (2**53,))
    for index in range(125):
        service.record_mesh_event(
            task_id="v3-task-a" if index % 2 == 0 else "v3-task-b",
            session_id="v3-session", turn_id=f"turn-{index % 2}",
            kind="fixture_event", producer="fixture-owner",
            provenance=list(EventProvenance)[index % 4],
            payload={"message": f"fixture-message-{index}"}, seq=index // 2 + 1,
        )
    opts = [{"optionId": "allow-once", "kind": "allow_once"}, {"optionId": "reject-once", "kind": "reject_once"}]
    pending = service.create_permission("fixture-owner", "v3-session", "pending-turn", "pending-rpc", "fs/read_text_file", opts, "v3-task-a", timeout_s=3600)
    expired = service.create_permission("fixture-owner", "v3-session", "expired-turn", "expired-rpc", "fs/write_text_file", opts, timeout_s=0.01)
    time.sleep(0.02)
    resolved = service.create_permission("fixture-owner", "v3-session", "resolved-turn", "resolved-rpc", "terminal/create", opts)
    service.resolve_permission(resolved["permission_id"], "allow-once", caller="fixture-owner")
    leases = FileLeaseTable(state / "file_leases.sqlite3")
    leases.acquire_lease(workspace / "active.py", "fixture-owner", ttl_s=3600)
    leases.acquire_lease(workspace / "expired.py", "fixture-owner", ttl_s=0.01)
    time.sleep(0.02)
    memory = ProvenanceMemoryStore(state / "memory_store.sqlite3")
    memory.put_fact("fixture", "revisioned", "version one", "fixture-owner")
    memory.put_fact("fixture", "revisioned", "version two", "fixture-owner", expected_revision=1)
    memory.put_fact("fixture", "expired", "expired content", "fixture-owner", ttl_s=-1)
    pool = AcpSessionPool(state, client_factory=lambda key: DeterministicClient())
    key = SessionPoolKey("fixture-owner", "observer", "fixture-profile", "1", str(workspace), "model", "policy")
    publisher = PoolObservationPublisher(pool, state, instance_id="fixture-owned-pool", ttl_s=3600)
    with pool.acquire(key):
        busy = publisher.publish_once()
    idle = publisher.publish_once()
    receipt = {"schema_version": 3, "producers": ["TaskService", "FileLeaseTable", "ProvenanceMemoryStore", "AcpSessionPool", "PoolObservationPublisher"], "event_count": 125, "first_event_id": str(2**53+1), "permissions": {"pending": pending["permission_id"], "expired": expired["permission_id"], "resolved": resolved["permission_id"]}, "pool_transitions": [busy, idle]}
    (root / "producer_receipt.json").write_text(json.dumps(receipt, indent=2), encoding="utf-8")
    return receipt


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    build_fixture(parser.parse_args().root)
