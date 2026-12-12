"""Deterministic ACP test peer for transport and agent conformance testing.

Simulates normal ACP v1 interactions and injects protocol framing faults,
LSP Content-Length prefixes, interleaved notifications, coalesced frames, and EOF.
"""

from __future__ import annotations

import json
import queue
import threading
import time
from typing import Any

from agent_mesh.acp_transport import AcpTransport


class PipeStream:
    """Thread-safe pipe stream connecting two in-memory endpoints."""

    def __init__(self) -> None:
        self._q: queue.Queue[bytes | None] = queue.Queue()
        self._buf = bytearray()
        self._closed = False
        self._lock = threading.Lock()

    def write(self, data: bytes) -> int:
        if self._closed:
            raise BrokenPipeError("Pipe is closed")
        self._q.put(data)
        return len(data)

    def flush(self) -> None:
        pass

    def readline(self) -> bytes:
        while True:
            with self._lock:
                nl = self._buf.find(b"\n")
                if nl != -1:
                    line = bytes(self._buf[: nl + 1])
                    del self._buf[: nl + 1]
                    return line
            chunk = self._q.get()
            if chunk is None:
                # EOF
                with self._lock:
                    rem = bytes(self._buf)
                    self._buf.clear()
                    return rem
            with self._lock:
                self._buf.extend(chunk)

    def close(self) -> None:
        self._closed = True
        self._q.put(None)


class DeterministicAcpPeer:
    """Mock ACP peer controlling incoming/outgoing bytes for AcpTransport."""

    def __init__(self) -> None:
        # transport writes to peer_in, peer writes to peer_out (read by transport)
        self.peer_out = PipeStream()  # transport reads from this
        self.peer_in = PipeStream()   # transport writes to this

        self.transport = AcpTransport(in_stream=self.peer_out, out_stream=self.peer_in)
        self.received_messages: list[dict[str, Any]] = []
        self._reader_thread = threading.Thread(target=self._peer_reader, daemon=True)

    def start(self) -> None:
        self.transport.start()
        self._reader_thread.start()

    def close(self) -> None:
        self.transport.close()
        self.peer_out.close()
        self.peer_in.close()

    def inject_raw_bytes(self, data: bytes) -> None:
        """Feed arbitrary raw bytes directly into the transport input stream."""
        self.peer_out.write(data)

    def inject_frame(self, msg: dict[str, Any]) -> None:
        """Send a JSON-RPC frame ending in newline to the transport."""
        line = json.dumps(msg, ensure_ascii=False) + "\n"
        self.peer_out.write(line.encode("utf-8"))

    def send_initialize(self, req_id: int = 1) -> None:
        self.inject_frame({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "initialize",
            "params": {
                "protocolVersion": 1,
                "clientInfo": {"name": "test-peer", "version": "1.0"},
                "clientCapabilities": {"fs": True, "terminal": True},
            },
        })

    def send_request_permission(
        self,
        req_id: int,
        operation: str,
        options: list[dict[str, Any]] | None = None,
    ) -> None:
        params: dict[str, Any] = {"operation": operation}
        if options is not None:
            params["options"] = options
        self.inject_frame({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "session/request_permission",
            "params": params,
        })

    def send_session_update(self, session_id: str, content: Any) -> None:
        self.inject_frame({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": session_id,
                "content": content,
            },
        })

    def wait_for_response(self, timeout_s: float = 2.0) -> dict[str, Any] | None:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if self.received_messages:
                return self.received_messages.pop(0)
            time.sleep(0.02)
        return None

    def _peer_reader(self) -> None:
        while True:
            line = self.peer_in.readline()
            if not line:
                break
            try:
                msg = json.loads(line.decode("utf-8").strip())
                self.received_messages.append(msg)
            except Exception:
                pass
