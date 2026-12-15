"""Loopback-only forum console, per-launch browser capability."""

import json
import secrets
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def server(op, dispatch=False, dispatch_state=None, port=0):
    key = secrets.token_urlsafe(32)
    state = dispatch_state if dispatch_state is not None else {"active": bool(dispatch), "error": None}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def respond(self, status, data, mime="application/json"):
            payload = data if isinstance(data, bytes) else json.dumps(data, ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header("Content-Type", mime + "; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
            )
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(payload)

        def do_GET(self):
            if self.headers.get("Host") != self.server.address:
                return self.respond(403, {})
            files = {
                "/": ("forum.html", "text/html"),
                "/app.js": ("forum.js", "text/javascript"),
                "/style.css": ("forum.css", "text/css"),
            }
            item = files.get(self.path)
            if not item:
                return self.respond(404, {})
            self.respond(200, (Path(__file__).parent / "gui_assets" / item[0]).read_bytes(), item[1])

        def do_POST(self):
            if (
                self.path != "/api"
                or self.headers.get("Host") != self.server.address
                or self.headers.get("Origin") != "http://" + self.server.address
                or not secrets.compare_digest(
                    self.headers.get("Authorization", "").encode(), ("Bearer " + key).encode()
                )
            ):
                return self.respond(403, {})
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= 32768:
                    raise ValueError("invalid size")
                a = json.loads(self.rfile.read(size))
                if not isinstance(a, dict):
                    raise ValueError("invalid input")
                action = a.pop("action")
                if action == "status":
                    result = op.read(project=op.project, view="status")
                    result.update(project=op.project, dispatch=bool(state["active"]), dispatch_error=state["error"])
                elif action == "list":
                    result = op.read(project=op.project)
                    result.update(
                        dispatch=bool(state["active"]),
                        dispatch_error=state["error"],
                        profiles=op.profiles,
                        project=op.project,
                    )
                elif action == "read":
                    result = op.read(project=op.project, **a)
                    result["meter"] = op.snapshot(a["topic"])
                elif action == "reset_session":
                    result = op.reset_session(a["topic"], a["agent"])
                elif action == "export":
                    from .forum_export import export_topic_bundle

                    result = export_topic_bundle(op, a["topic"])
                elif action == "open":
                    result = op.open(**a)
                elif action == "retry":
                    result = op.retry_run(a["topic"], a["agent"], int(a["seq"]))
                elif action == "resolve_run":
                    result = op.resolve_run(
                        a["topic"], a["agent"], int(a["seq"]), outcome=a.get("outcome", "not_sent")
                    )
                elif action in (
                    "reply",
                    "question",
                    "help",
                    "summary",
                    "objection",
                    "resolve",
                    "proposal",
                    "decision",
                    "reveal",
                    "assign",
                    "reroute",
                    "verify",
                    "reject",
                    "close",
                    "lesson",
                ):
                    result = op.write(action, **a)
                else:
                    raise ValueError("unsupported operation")
                self.respond(200, result)
            except (TypeError, KeyError, ValueError, PermissionError) as exc:
                self.respond(400, {"error": str(exc)[:180]})
            except Exception:
                self.respond(500, {"error": "operation failed"})

    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    srv.daemon_threads = True
    srv.address = f"127.0.0.1:{srv.server_port}"
    return srv, key


def serve(op, dispatch, port=0, open_browser=True, duration_s=None):
    if duration_s is not None and not 0 < duration_s <= threading.TIMEOUT_MAX:
        raise ValueError("invalid demo duration")
    dispatch_state = {"active": bool(dispatch), "error": None}
    srv, key = server(op, dispatch, dispatch_state=dispatch_state, port=port)
    stop = threading.Event()

    def worker():
        while not stop.wait(2):
            try:
                op.tick()
                dispatch_state["error"] = None
            except ModuleNotFoundError as exc:
                dispatch_state["active"] = False
                dispatch_state["error"] = str(exc)
                print("dispatch paused", type(exc).__name__, flush=True)
                return
            except Exception as exc:
                dispatch_state["error"] = type(exc).__name__
                print("dispatch retry", type(exc).__name__, flush=True)

    if dispatch:
        threading.Thread(target=worker, daemon=True).start()
    if open_browser:
        print("Forum on http://" + srv.address, flush=True)
        threading.Timer(0.3, webbrowser.open, args=("http://" + srv.address + "/#" + key,)).start()
    else:
        print("FORUM_DEMO_URL=http://" + srv.address, flush=True)
    timer = None
    if duration_s is not None:
        timer = threading.Timer(duration_s, srv.shutdown)
        timer.start()
    try:
        srv.serve_forever()
    finally:
        if timer:
            timer.cancel()
        stop.set()
        srv.server_close()
