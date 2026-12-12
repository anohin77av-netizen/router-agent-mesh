"""Comprehensive unit and integration tests for AcpTransport and NDJSON framing (R06)."""

from __future__ import annotations

import json
import time
from typing import Any
import pytest

from agent_mesh.acp_transport import (
    AcpFramingError,
    AcpFrameTooLargeError,
    AcpTransportClosedError,
)
from tests.product.fixtures.acp_peer import DeterministicAcpPeer


def test_basic_request_response() -> None:
    peer = DeterministicAcpPeer()

    def handle_req(msg: dict[str, Any]) -> Any:
        if msg.get("method") == "ping":
            return {"pong": True}
        raise ValueError("Unknown method")

    peer.transport.on_request = handle_req
    peer.start()
    try:
        peer.inject_frame({"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {}})
        resp = peer.wait_for_response()
        assert resp is not None
        assert resp["id"] == 1
        assert resp["result"] == {"pong": True}
    finally:
        peer.close()


def test_request_with_id_zero() -> None:
    peer = DeterministicAcpPeer()

    def handle_req(msg: dict[str, Any]) -> Any:
        return "zero-ack"

    peer.transport.on_request = handle_req
    peer.start()
    try:
        # id: 0 must not be treated as None or notification
        peer.inject_frame({"jsonrpc": "2.0", "id": 0, "method": "test_zero"})
        resp = peer.wait_for_response()
        assert resp is not None
        assert resp["id"] == 0
        assert resp["result"] == "zero-ack"
    finally:
        peer.close()


def test_lsp_content_length_framing_rejected() -> None:
    peer = DeterministicAcpPeer()
    peer.start()
    try:
        # Inject LSP framing prefix
        peer.inject_raw_bytes(b"Content-Length: 25\r\n\r\n{\"method\":\"test\"}\n")
        # Allow loop to detect
        time.sleep(0.1)
        assert peer.transport._closed.is_set()
        assert isinstance(peer.transport.last_framing_error, AcpFramingError)
    finally:
        peer.close()


def test_notifications_do_not_generate_responses() -> None:
    peer = DeterministicAcpPeer()
    notifications_seen: list[dict[str, Any]] = []

    def handle_notif(msg: dict[str, Any]) -> None:
        notifications_seen.append(msg)

    peer.transport.on_notification = handle_notif
    peer.start()
    try:
        # Notification has no id
        peer.inject_frame({"jsonrpc": "2.0", "method": "session/update", "params": {"data": "stream"}})
        time.sleep(0.1)
        assert len(notifications_seen) == 1
        assert notifications_seen[0]["method"] == "session/update"
        # Transport must NOT send any response for notification
        resp = peer.wait_for_response(timeout_s=0.2)
        assert resp is None
    finally:
        peer.close()


def test_concurrent_requests_independent() -> None:
    peer = DeterministicAcpPeer()

    def handle_req(msg: dict[str, Any]) -> Any:
        delay = msg.get("params", {}).get("delay", 0.0)
        if delay > 0:
            time.sleep(delay)
        return {"val": msg.get("params", {}).get("val")}

    peer.transport.on_request = handle_req
    peer.start()
    try:
        # Send two requests: first has delay 0.08s, second has delay 0.01s
        peer.inject_frame({"jsonrpc": "2.0", "id": "req-slow", "method": "work", "params": {"delay": 0.08, "val": 1}})
        peer.inject_frame({"jsonrpc": "2.0", "id": "req-fast", "method": "work", "params": {"delay": 0.01, "val": 2}})

        r1 = peer.wait_for_response()
        r2 = peer.wait_for_response()

        assert r1 is not None and r2 is not None
        # Both requests must be answered with their exact IDs
        results_by_id = {r1["id"]: r1["result"]["val"], r2["id"]: r2["result"]["val"]}
        assert results_by_id["req-slow"] == 1
        assert results_by_id["req-fast"] == 2
    finally:
        peer.close()


def test_coalesced_and_split_chunks() -> None:
    peer = DeterministicAcpPeer()
    requests_received: list[dict[str, Any]] = []

    def handle_req(msg: dict[str, Any]) -> Any:
        requests_received.append(msg)
        return "ok"

    peer.transport.on_request = handle_req
    peer.start()
    try:
        # 1. Coalesced: two JSON lines in one byte write
        line1 = json.dumps({"jsonrpc": "2.0", "id": 101, "method": "call1"}) + "\n"
        line2 = json.dumps({"jsonrpc": "2.0", "id": 102, "method": "call2"}) + "\n"
        peer.inject_raw_bytes((line1 + line2).encode("utf-8"))

        resp1 = peer.wait_for_response()
        resp2 = peer.wait_for_response()
        assert resp1 is not None and resp2 is not None
        assert {resp1["id"], resp2["id"]} == {101, 102}

        # 2. Split chunk: send part of JSON, sleep, then send remainder + \n
        part1 = b'{"jsonrpc": "2.0", "id": 103, '
        part2 = b'"method": "call3"}\n'
        peer.inject_raw_bytes(part1)
        time.sleep(0.05)
        peer.inject_raw_bytes(part2)

        resp3 = peer.wait_for_response()
        assert resp3 is not None
        assert resp3["id"] == 103
    finally:
        peer.close()


def test_malformed_json_returns_parse_error() -> None:
    peer = DeterministicAcpPeer()
    peer.start()
    try:
        peer.inject_raw_bytes(b"{not-valid-json\n")
        resp = peer.wait_for_response()
        assert resp is not None
        assert "error" in resp
        assert resp["error"]["code"] == -32700
    finally:
        peer.close()


def test_non_dict_json_returns_invalid_request() -> None:
    peer = DeterministicAcpPeer()
    peer.start()
    try:
        peer.inject_raw_bytes(b"[1, 2, 3]\n")
        resp = peer.wait_for_response()
        assert resp is not None
        assert "error" in resp
        assert resp["error"]["code"] == -32600
    finally:
        peer.close()


def test_eof_during_pending_request_raises_closed_error() -> None:
    peer = DeterministicAcpPeer()
    peer.start()
    try:
        # Client sends request to peer via transport.send_request_async
        fut = peer.transport.send_request_async("test_remote_method", {"param": 1}, req_id="out-1")
        # Peer closes input stream (simulating EOF/disconnect)
        peer.peer_out.close()
        time.sleep(0.05)
        with pytest.raises(AcpTransportClosedError):
            fut.result(timeout=1.0)
    finally:
        peer.close()


def test_frame_size_limit_enforced() -> None:
    peer = DeterministicAcpPeer()
    peer.transport.max_frame_bytes = 1024  # small 1 KB limit for test
    peer.start()
    try:
        oversized = {"jsonrpc": "2.0", "method": "huge", "params": {"data": "x" * 2000}}
        with pytest.raises(AcpFrameTooLargeError):
            peer.transport._write_frame(oversized)
    finally:
        peer.close()
