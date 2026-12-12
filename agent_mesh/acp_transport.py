"""Bi-directional asynchronous/streaming ACP v1 JSON-RPC 2.0 Transport.

Implements strict newline-delimited JSON (NDJSON) framing over binary or text streams:
- Independent reader loop and thread-safe serialized writer.
- Explicit detection and rejection of LSP `Content-Length:` framing.
- Dispatch separation so requests/notifications do not block the reader loop.
- Pending request tracking with full support for id=0, strings, and integers.
- Strict direction and notification guarantees (no response to notifications).
- Frame size limits (default 1 MiB) and backpressure guards.
- Clean EOF teardown of all pending futures.
"""

from __future__ import annotations

from concurrent.futures import Future
import json
import queue
import sys
import threading
import time
from typing import Any, BinaryIO, Callable, TextIO


class AcpTransportError(Exception):
    """Base exception for ACP transport errors."""


class AcpFramingError(AcpTransportError):
    """Raised when incoming data violates ACP NDJSON framing (e.g. LSP Content-Length)."""


class AcpFrameTooLargeError(AcpTransportError):
    """Raised when a single incoming or outgoing frame exceeds the maximum allowed size."""


class AcpBackpressureError(AcpTransportError):
    """Raised when the incoming message queue capacity is exceeded."""


class AcpTransportClosedError(AcpTransportError):
    """Raised when an operation is attempted on a closed transport or upon EOF."""


class AcpTransport:
    """Bi-directional JSON-RPC 2.0 NDJSON transport for ACP v1."""

    def __init__(
        self,
        in_stream: BinaryIO | TextIO | None = None,
        out_stream: BinaryIO | TextIO | None = None,
        *,
        max_frame_bytes: int = 1_048_576,  # 1 MiB
        max_queue_size: int = 256,
        on_request: Callable[[dict[str, Any]], Any] | None = None,
        on_notification: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.in_stream = in_stream or sys.stdin.buffer
        self.out_stream = out_stream or sys.stdout.buffer
        self.max_frame_bytes = max_frame_bytes
        self.max_queue_size = max_queue_size
        self.on_request = on_request
        self.on_notification = on_notification

        self._pending: dict[int | str, Future] = {}
        self._pending_lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._next_id = 1
        self._closed = threading.Event()
        self._input_eof = threading.Event()
        self.last_framing_error: Exception | None = None
        self._reader_thread: threading.Thread | None = None
        self._dispatch_queue: queue.Queue[dict[str, Any] | None] = queue.Queue(maxsize=max_queue_size)
        self._dispatch_thread: threading.Thread | None = None

    def start(self) -> None:
        """Start reader and dispatcher background worker threads."""
        if self._reader_thread is not None:
            return
        self._closed.clear()
        self._reader_thread = threading.Thread(
            target=self._reader_loop, name="AcpTransportReader", daemon=True
        )
        self._dispatch_thread = threading.Thread(
            target=self._dispatcher_loop, name="AcpTransportDispatcher", daemon=True
        )
        self._dispatch_thread.start()
        self._reader_thread.start()

    def join(self, timeout_s: float | None = None) -> bool:
        """Wait for input EOF and completion of accepted incoming requests."""
        deadline = None if timeout_s is None else time.monotonic() + max(0.0, timeout_s)
        threads = (self._reader_thread, self._dispatch_thread)
        for thread in threads:
            if thread is not None and thread is not threading.current_thread():
                remaining = None if deadline is None else max(0.0, deadline - time.monotonic())
                thread.join(timeout=remaining)
        return all(thread is None or not thread.is_alive() for thread in threads)

    def close(self) -> None:
        """Close transport and cancel all pending futures."""
        if self._closed.is_set():
            return
        self._closed.set()
        # Wake dispatcher
        try:
            self._dispatch_queue.put_nowait(None)
        except queue.Full:
            pass

        # Fail all pending futures with transport closed
        with self._pending_lock:
            for fut in self._pending.values():
                if not fut.done():
                    fut.set_exception(AcpTransportClosedError("ACP transport closed"))
            self._pending.clear()

    def send_notification(self, method: str, params: dict[str, Any] | None = None) -> None:
        """Send a JSON-RPC 2.0 Notification (no id, expect no response)."""
        msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self._write_frame(msg)

    def send_response(
        self,
        req_id: Any,
        *,
        result: Any = None,
        error: dict[str, Any] | None = None,
    ) -> None:
        """Send a JSON-RPC 2.0 Response for a previously received request."""
        msg: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id}
        if error is not None:
            msg["error"] = error
        else:
            msg["result"] = result
        self._write_frame(msg)

    def send_request(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        req_id: int | str | None = None,
        timeout_s: float | None = 30.0,
    ) -> Any:
        """Send a JSON-RPC 2.0 Request and synchronously wait for response."""
        fut = self.send_request_async(method, params, req_id=req_id)
        return fut.result(timeout=timeout_s)

    def send_request_async(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        req_id: int | str | None = None,
    ) -> Future:
        """Send a JSON-RPC 2.0 Request and return a Future for the response."""
        if self._closed.is_set() or self._input_eof.is_set():
            raise AcpTransportClosedError("cannot send on closed transport or after input EOF")

        if req_id is None:
            with self._pending_lock:
                req_id = self._next_id
                self._next_id += 1

        fut: Future = Future()
        with self._pending_lock:
            self._pending[req_id] = fut

        msg: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            msg["params"] = params

        try:
            self._write_frame(msg)
        except Exception as exc:
            with self._pending_lock:
                self._pending.pop(req_id, None)
            fut.set_exception(exc)
            raise
        return fut

    def _write_frame(self, msg: dict[str, Any]) -> None:
        if self._closed.is_set():
            raise AcpTransportClosedError("cannot write to closed transport")

        raw_json = json.dumps(msg, ensure_ascii=False, separators=(",", ":"))
        payload_bytes = (raw_json + "\n").encode("utf-8")
        if len(payload_bytes) > self.max_frame_bytes:
            raise AcpFrameTooLargeError(
                f"frame length {len(payload_bytes)} exceeds maximum limit {self.max_frame_bytes}"
            )

        with self._write_lock:
            if hasattr(self.out_stream, "buffer"):
                stream = self.out_stream.buffer  # type: ignore[union-attr]
            else:
                stream = self.out_stream
            if isinstance(stream, BinaryIO) or hasattr(stream, "write") and "b" in getattr(stream, "mode", "b"):
                stream.write(payload_bytes)
            else:
                # TextIO stream
                self.out_stream.write(raw_json + "\n")  # type: ignore[arg-type]
            self.out_stream.flush()

    def _reader_loop(self) -> None:
        clean_eof = False
        try:
            stream = self.in_stream
            while not self._closed.is_set():
                if hasattr(stream, "buffer"):
                    binary_stream = stream.buffer  # type: ignore[union-attr]
                    line_bytes = binary_stream.readline()
                elif hasattr(stream, "readline"):
                    line = stream.readline()
                    line_bytes = line if isinstance(line, bytes) else line.encode("utf-8")
                else:
                    break

                if not line_bytes:
                    clean_eof = True
                    break

                # LSP Content-Length detection
                if line_bytes.lower().startswith(b"content-length:"):
                    sys.stderr.write("[acp_transport] LSP Content-Length detected; NDJSON expected.\n")
                    sys.stderr.flush()
                    raise AcpFramingError(
                        "LSP Content-Length framing is not supported in ACP v1; expected NDJSON"
                    )

                if len(line_bytes) > self.max_frame_bytes:
                    sys.stderr.write(f"[acp_transport] Received frame exceeds limit ({len(line_bytes)} bytes)\n")
                    sys.stderr.flush()
                    continue

                line_str = line_bytes.decode("utf-8", errors="replace").strip()
                if not line_str:
                    continue

                try:
                    msg = json.loads(line_str)
                except Exception as exc:
                    self._handle_parse_error(str(exc))
                    continue

                if not isinstance(msg, dict):
                    self._handle_invalid_request()
                    continue

                # Process message based on JSON-RPC classification
                if "method" in msg:
                    # Request or Notification
                    if "id" in msg and msg["id"] is not None:
                        # Request
                        self._enqueue_incoming(msg)
                    else:
                        # Notification (priority for cancel)
                        if msg.get("method") == "session/cancel":
                            self._dispatch_immediate(msg)
                        else:
                            self._enqueue_incoming(msg)
                elif "result" in msg or "error" in msg:
                    # Response resolving an outgoing request
                    req_id = msg.get("id")
                    with self._pending_lock:
                        fut = self._pending.pop(req_id, None)
                    if fut is not None and not fut.done():
                        if "error" in msg and msg["error"] is not None:
                            fut.set_exception(AcpTransportError(str(msg["error"])))
                        else:
                            fut.set_result(msg.get("result"))
                else:
                    self._handle_invalid_request()

        except AcpFramingError as exc:
            self.last_framing_error = exc
            self.close()
        except Exception as exc:
            if not self._closed.is_set():
                sys.stderr.write(f"[acp_transport] reader loop error: {exc}\n")
                sys.stderr.flush()
        finally:
            if clean_eof and not self._closed.is_set():
                # Input EOF ends outgoing reply waits, but queued incoming
                # requests still own a response on the writable output stream.
                self._input_eof.set()
                with self._pending_lock:
                    for future in self._pending.values():
                        if not future.done():
                            future.set_exception(AcpTransportClosedError("ACP input reached EOF"))
                    self._pending.clear()
                while not self._closed.is_set():
                    try:
                        self._dispatch_queue.put(None, timeout=0.1)
                        break
                    except queue.Full:
                        continue
            else:
                self.close()

    def _enqueue_incoming(self, msg: dict[str, Any]) -> None:
        try:
            self._dispatch_queue.put(msg, block=False)
        except queue.Full:
            # Backpressure guard
            req_id = msg.get("id")
            if req_id is not None:
                self.send_response(
                    req_id,
                    error={"code": -32600, "message": "Queue capacity exceeded (backpressure)"},
                )
            else:
                sys.stderr.write("[acp_transport] Dropped incoming notification due to queue overflow\n")

    def _dispatch_immediate(self, msg: dict[str, Any]) -> None:
        if self.on_notification is not None:
            try:
                self.on_notification(msg)
            except Exception as exc:
                sys.stderr.write(f"[acp_transport] Notification handler error: {exc}\n")

    def _dispatcher_loop(self) -> None:
        while not self._closed.is_set():
            try:
                msg = self._dispatch_queue.get(timeout=0.2)
            except queue.Empty:
                continue

            if msg is None:
                if self._input_eof.is_set():
                    self.close()
                break

            try:
                if "id" in msg and msg["id"] is not None:
                    # Request
                    req_id = msg["id"]
                    if self.on_request is not None:
                        try:
                            res = self.on_request(msg)
                            self.send_response(req_id, result=res)
                        except Exception as exc:
                            self.send_response(
                                req_id,
                                error={"code": -32000, "message": str(exc)},
                            )
                    else:
                        self.send_response(
                            req_id,
                            error={"code": -32601, "message": f"Method not implemented: {msg.get('method')}"},
                        )
                else:
                    # Notification
                    if self.on_notification is not None:
                        self.on_notification(msg)
            except Exception as exc:
                sys.stderr.write(f"[acp_transport] Dispatcher execution error: {exc}\n")

    def _handle_parse_error(self, details: str) -> None:
        self.send_response(None, error={"code": -32700, "message": f"Parse error: {details}"})

    def _handle_invalid_request(self) -> None:
        self.send_response(None, error={"code": -32600, "message": "Invalid Request"})
