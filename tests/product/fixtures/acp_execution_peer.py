"""Standalone stdlib ACP peer for actual managed-process regression tests."""
import json
import os
from pathlib import Path
import sys
import time

for line in sys.stdin:
    message = json.loads(line)
    method = message.get("method")
    request_id = message.get("id")
    if method == "initialize":
        result = {"protocolVersion": 1, "agentInfo": {"name": "deterministic-peer"}}
    elif method == "session/new":
        result = {"sessionId": "real-peer-session"}
    elif method == "session/prompt":
        blocks = message["params"]["prompt"]
        Path("peer_env.json").write_text(json.dumps({name: os.environ.get(name) for name in ("MESH_ROLE", "MESH_LEAF", "ROUTER_V6_DELEGATION_DEPTH", "MESH_TOKEN_FILE", "ROUTER_V6_GATEWAY_TOKEN", "PYTHONPATH")}), encoding="utf-8")
        Path("peer_prompt.json").write_text(json.dumps(blocks), encoding="utf-8")
        if any(block.get("text") == "block-until-cancel" for block in blocks):
            time.sleep(30)
        print(json.dumps({"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": "real-peer-session", "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "real-peer-output-7f15"}}}}), flush=True)
        result = {"stopReason": "end_turn"}
    else:
        result = {}
    if request_id is not None:
        print(json.dumps({"jsonrpc": "2.0", "id": request_id, "result": result}), flush=True)
