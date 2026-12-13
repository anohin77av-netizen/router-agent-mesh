"""Tests for Package W3: SQLite Message Board (I06), Memory Store (I07), File Leases (I08)."""

from __future__ import annotations

import hashlib
from pathlib import Path
import time

import pytest

from agent_mesh.codex_message_board_mcp import CodexMessageBoard
from agent_mesh.file_leases import (
    FileLeaseTable,
    StaleFencingTokenError,
    canonical_resource_key,
)
from agent_mesh.memory_store import (
    ProvenanceMemoryStore,
    RevisionConflictError,
)


# --- I06: SQLite Message Board & Inbox Tests ---

def test_inbox_lifecycle_lease_and_ack(tmp_path: Path):
    board = CodexMessageBoard(storage_path=tmp_path / "board.sqlite3")

    # Send message to recipient bob
    msg = board.send_inbox(
        recipient="worker_bob",
        summary="Review task #42 completed",
        sender_owner="operator_alice",
        channel="reviews",
        task_id="task_42",
        ttl_s=10.0,
    )
    assert msg["status"] == "pending"
    msg_id = msg["msg_id"]

    # Bob leases inbox
    leased = board.lease_inbox(recipient="worker_bob", lease_ttl_s=5.0, limit=5)
    assert len(leased) == 1
    leased_msg = leased[0]
    assert leased_msg["msg_id"] == msg_id
    assert leased_msg["status"] == "leased"
    delivery_id = leased_msg["delivery_id"]
    assert delivery_id is not None
    assert leased_msg["delivery_count"] == 1

    # Bob acknowledges message
    acked = board.ack_inbox(msg_id, delivery_id, recipient="worker_bob")
    assert acked is True

    # After ACK, lease_inbox returns empty
    leased_again = board.lease_inbox(recipient="worker_bob")
    assert len(leased_again) == 0


def test_inbox_redelivery_on_lease_timeout(tmp_path: Path):
    board = CodexMessageBoard(storage_path=tmp_path / "board.sqlite3")

    msg = board.send_inbox(
        recipient="worker_charlie",
        summary="Work item",
        sender_owner="operator_alice",
        ttl_s=10.0,
    )
    msg_id = msg["msg_id"]

    # Lease with very short TTL
    leased = board.lease_inbox(recipient="worker_charlie", lease_ttl_s=0.05)
    assert len(leased) == 1
    assert leased[0]["delivery_count"] == 1

    # Wait for lease to expire without ACK
    time.sleep(0.1)

    # Second lease should redeliver with incremented delivery_count
    re_leased = board.lease_inbox(recipient="worker_charlie", lease_ttl_s=5.0)
    assert len(re_leased) == 1
    assert re_leased[0]["msg_id"] == msg_id
    assert re_leased[0]["delivery_count"] == 2
    assert re_leased[0]["delivery_id"] != leased[0]["delivery_id"]


# --- I07: Provenance Memory Store Tests ---

def test_memory_store_provenance_and_cas_revisions(tmp_path: Path):
    mem = ProvenanceMemoryStore(db_path=tmp_path / "memory.sqlite3")

    # Put unverified fact from agent
    f1 = mem.put_fact(
        scope="architecture",
        key="db_port",
        content="5432",
        author="agent_cursor",
        provenance="agent_reported",
    )
    assert f1["verification_status"] == "unverified"
    assert f1["revision"] == 1

    # Conflict on wrong expected_revision
    with pytest.raises(RevisionConflictError):
        mem.put_fact(
            scope="architecture",
            key="db_port",
            content="5433",
            author="agent_cursor",
            expected_revision=99,
        )

    # Create dummy artifact to verify fact
    art_file = tmp_path / "config.json"
    art_file.write_text("{\"port\": 5433}", encoding="utf-8")
    art_sha = hashlib.sha256(art_file.read_bytes()).hexdigest()

    # Successful update with verified artifact
    f2 = mem.put_fact(
        scope="architecture",
        key="db_port",
        content="5433",
        author="verifier",
        provenance="independently_verified",
        source_artifact=str(art_file),
        artifact_sha256=art_sha,
        expected_revision=1,
    )
    assert f2["verification_status"] == "verified"
    assert f2["revision"] == 2

    # Search facts
    results = mem.search_facts("5433", scope="architecture", verified_only=True)
    assert len(results) == 1
    assert results[0]["key"] == "db_port"


# --- I08: Fenced File Leases Tests ---

@pytest.mark.windows_only
def test_file_leases_canonicalization_and_fencing(tmp_path: Path):
    table = FileLeaseTable(db_path=tmp_path / "leases.sqlite3")

    f1 = tmp_path / "test_file.txt"
    f1.write_text("hello", encoding="utf-8")

    # Canonical key matching case-insensitively on Windows
    k1 = canonical_resource_key(str(f1).upper())
    k2 = canonical_resource_key(str(f1).lower())
    assert k1 == k2

    # Owner 1 acquires lease
    tok1 = table.acquire_lease(f1, owner="worker_1", ttl_s=5.0)
    assert tok1 > 0
    assert table.verify_lease_for_write(f1, owner="worker_1", fencing_token=tok1) is True

    # Owner 2 cannot acquire while active
    tok2 = table.acquire_lease(f1, owner="worker_2", ttl_s=5.0)
    assert tok2 == 0

    # Wait for lease to expire or force takeover with higher fencing token
    table.expire_leases(now=time.time() + 10.0)
    tok3 = table.acquire_lease(f1, owner="worker_2", ttl_s=5.0)
    assert tok3 > tok1

    # Stale writer with tok1 is rejected
    with pytest.raises(StaleFencingTokenError):
        table.verify_lease_for_write(f1, owner="worker_1", fencing_token=tok1)
