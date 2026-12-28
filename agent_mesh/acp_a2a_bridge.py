"""ACP (stdio JSON-RPC 2.0) to A2A Gateway Bridge for VS Code (vscode-acp / Acpira).

Allows VS Code ACP clients to connect directly to the Router v6 Multi-Agent Bus
over standard input/output and dispatch tasks to Grok, Cursor, DSH, Qwen, or MK4.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import threading
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Any
import urllib.request

from .http_loopback import open_loopback_safe
from .runtime_config import is_leaf_context

log = logging.getLogger(__name__)


class AcpToA2ABridge:
    """Minimal stdio JSON-RPC 2.0 ACP server forwarding prompts to the A2A Gateway."""

    def __init__(
        self,
        a2a_url: str = "http://127.0.0.1:4940",
        *,
        authorization: str | None = None,
        hop_token: str | None = None,
    ) -> None:
        self.a2a_url = a2a_url.rstrip("/")
        self.authorization = authorization
        self.hop_token = hop_token or os.environ.get("ROUTER_BUS_HOP")

    def _is_leaf(self) -> bool:
        if os.environ.get("ROUTER_BUS_HOP"):
            return True
        if self.hop_token is not None:
            return True
        return is_leaf_context()

    def _forward_to_a2a(self, payload: dict[str, Any], req_id: Any) -> dict[str, Any]:
        body = dict(payload)
        body.pop("current_depth", None)
        rpc_body = {
            "jsonrpc": "2.0",
            "id": req_id or "acp-1",
            "method": "message/send",
            "params": {
                "message": {
                    "role": "user",
                    "parts": [{"kind": "data", "data": body}],
                }
            },
        }
        headers = {"Content-Type": "application/json"}
        if self.authorization:
            headers["Authorization"] = self.authorization
        hop = self.hop_token or os.environ.get("ROUTER_BUS_HOP")
        if hop:
            headers["X-Router-Bus-Hop"] = hop
        from agent_mesh.bus_clocks import client_delivery_wait_s

        budget = float(body.get("deadline_s") or 30.0)
        req = urllib.request.Request(
            self.a2a_url + "/a2a/v1",
            data=json.dumps(rpc_body).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with open_loopback_safe(req, timeout=client_delivery_wait_s(budget)) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def handle_line(self, line: str) -> dict[str, Any] | None:
        line = line.strip()
        if not line:
            return None
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "Parse error"},
            }
        if not isinstance(msg, dict):
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid Request"},
            }
        req_id = msg.get("id")
        method = msg.get("method", "")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": 1,
                    "agentInfo": {
                        "name": "router-v6-acp-a2a-bridge",
                        "version": "1.0.0",
                    },
                    "capabilities": {"sessions": True, "prompts": True},
                },
            }

        if method in ("session/new", "session/create"):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"sessionId": "acp-mk4-session-main"},
            }

        if method in ("session/prompt", "prompt/send", "message/send"):
            if self._is_leaf():
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32002,
                        "message": "Leaf context refuses execution delegation",
                    },
                }
            payload = params.get("data")
            if not isinstance(payload, dict):
                agent = params.get("agent")
                if not isinstance(agent, str) or not agent:
                    return {"jsonrpc": "2.0", "id": req_id,
                            "error": {"code": -32602, "message": "An explicit agent or structured data payload is required"}}
                raw_prompt = params.get("prompt", params.get("text", ""))
                if isinstance(raw_prompt, list):
                    if not all(isinstance(block, dict) and block.get("type") == "text"
                               and isinstance(block.get("text"), str) for block in raw_prompt):
                        return {"jsonrpc": "2.0", "id": req_id,
                                "error": {"code": -32602, "message": "Legacy delegation requires text blocks"}}
                    prompt_text = "\n".join(block["text"] for block in raw_prompt)
                elif isinstance(raw_prompt, str):
                    prompt_text = raw_prompt
                else:
                    return {"jsonrpc": "2.0", "id": req_id,
                            "error": {"code": -32602, "message": "Prompt must be text or text blocks"}}
                payload = {"skill": "delegate_cli_agent", "agent": agent, "prompt": prompt_text}
            elif payload.get("skill") == "delegate_cli_agent" and not payload.get("agent"):
                return {"jsonrpc": "2.0", "id": req_id,
                        "error": {"code": -32602, "message": "An explicit agent is required"}}
            a2a_resp = self._forward_to_a2a(payload, req_id)
            if not isinstance(a2a_resp, dict):
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32000, "message": "Invalid upstream A2A response"},
                }
            if "error" in a2a_resp and a2a_resp["error"] is not None:
                err_in = a2a_resp["error"]
                if isinstance(err_in, dict):
                    err: dict[str, Any] = {
                        "code": err_in.get("code", -32000),
                        "message": str(err_in.get("message") or "Upstream A2A error"),
                    }
                    if "data" in err_in:
                        err["data"] = err_in["data"]
                else:
                    err = {"code": -32000, "message": str(err_in)}
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": err,
                }
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": a2a_resp.get("result", a2a_resp),
            }

        if method == "exec_argv" or (isinstance(params.get("data"), dict) and params.get("data", {}).get("skill") in ("exec_argv", "delegate_cli_agent")):
            if self._is_leaf():
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32002,
                        "message": "Leaf context refuses execution delegation",
                    },
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Unsupported ACP method: {method}"},
        }

    def serve_stdio(self) -> None:
        serve_stdio_stream(self, sys.stdin, sys.stdout)


def serve_stdio_stream(bridge: AcpToA2ABridge, stdin: Any, stdout: Any, *, max_workers: int = 8) -> None:
    stdout_lock = threading.Lock()
    capacity = threading.Condition()
    in_flight: set[Future] = set()

    def dispatch(line: str, req_id: Any) -> None:
        try:
            response = bridge.handle_line(line)
        except Exception:
            response = {"jsonrpc": "2.0", "id": req_id,
                        "error": {"code": -32000, "message": "Bridge request failed"}}
        if response is not None:
            with stdout_lock:
                stdout.write(json.dumps(response) + "\n")
                stdout.flush()

    def complete(future: Future) -> None:
        with capacity:
            in_flight.discard(future)
            capacity.notify()

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        for line in stdin:
            try:
                frame = json.loads(line)
            except ValueError:
                frame = None
            if not isinstance(frame, dict) or frame.get("method") == "initialize":
                dispatch(line, frame.get("id") if isinstance(frame, dict) else None)
                continue
            with capacity:
                capacity.wait_for(lambda: len(in_flight) < max_workers)
                future = pool.submit(dispatch, line, frame.get("id"))
                in_flight.add(future)
            future.add_done_callback(complete)


def main(argv: list[str] | None = None) -> None:
    if argv is None:
        argv = sys.argv[1:]
    import argparse
    from .runtime_config import add_runtime_arguments, config_from_namespace

    parser = argparse.ArgumentParser(description="Router Agent Mesh ACP Agent / A2A Bridge")
    add_runtime_arguments(parser)
    parser.add_argument("--agent-profile", help="Explicit trusted ACP-stdio profile ID from the local registry")
    parser.add_argument("--legacy-bridge", action="store_true", help="Run legacy A2A HTTP forwarding bridge")
    args, _ = parser.parse_known_args(argv)

    config = config_from_namespace(args)

    has_explicit_gateway = any(arg.startswith("--gateway-url") for arg in argv)
    if args.legacy_bridge or has_explicit_gateway:
        url = config.gateway_url
        auth = None
        hop = config.hop_token or os.environ.get("ROUTER_BUS_HOP")
        try:
            token = config.read_token()
            auth = f"Bearer {token}" if token else None
        except FileNotFoundError:
            auth = None
            log.debug("Legacy ACP-A2A bridge token file not found; continuing without Authorization header")
        except (OSError, ValueError, RuntimeError) as exc:
            auth = None
            log.warning(
                "Legacy ACP-A2A bridge failed to read gateway token (%s); continuing without Authorization header",
                type(exc).__name__,
            )
        bridge = AcpToA2ABridge(a2a_url=url, authorization=auth, hop_token=hop)
        bridge.serve_stdio()
        return

    from .task_service import TaskService
    from .acp_agent import AcpAgentServer

    task_service = TaskService(
        workspace=config.workspace,
        state_dir=config.state_dir,
    )
    server = AcpAgentServer(
        task_service=task_service,
        in_stream=sys.stdin.buffer,
        out_stream=sys.stdout.buffer,
        config=config,
        default_agent_profile=args.agent_profile,
        legacy_compat=True,
    )
    server.start()
    try:
        server.transport.join()
    except (KeyboardInterrupt, SystemExit):
        pass
    finally:
        server.close()


if __name__ == "__main__":
    main()
