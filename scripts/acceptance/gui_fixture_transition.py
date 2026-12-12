"""Explicit fixture-owner transitions for real-browser source replacement tests."""
from __future__ import annotations

import argparse
import gc
import os
from pathlib import Path
import sqlite3
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from agent_mesh.observer_runtime import PoolObservationPublisher
from agent_mesh.session_pool import AcpSessionPool
from agent_mesh.task_service import TaskService


def transition(root: Path, action: str) -> None:
    state = root / "state"
    if action == "replace_database":
        replacement = root / "replacement"
        service = TaskService(replacement, root / "workspace")
        service._book.register_queued("v3-task-a", "replacement-owner")
        service.record_mesh_event(task_id="v3-task-a", kind="replacement_event", producer="replacement-owner", payload={"message": "NEW_SOURCE_MARKER"})
        del service
        gc.collect()
        conn = sqlite3.connect(replacement / "tasks.sqlite3")
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        conn.close()
        os.replace(replacement / "tasks.sqlite3", state / "tasks.sqlite3")
    elif action in {"restart_pool", "expire_pool"}:
        # A real new owner instance, not a hand-edited observation envelope.
        time.sleep(1.05)
        pool = AcpSessionPool(state)
        owner = PoolObservationPublisher(pool, state, instance_id="fixture-restarted-pool", ttl_s=3600 if action == "restart_pool" else -1)
        assert owner.publish_once() is not None
    else:
        raise ValueError(action)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    parser.add_argument("action", choices=["replace_database", "restart_pool", "expire_pool"])
    args = parser.parse_args()
    transition(args.root, args.action)
