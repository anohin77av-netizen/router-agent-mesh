"""Example: Sending a JSON-RPC 2.0 Task to the A2A Gateway."""

import json
import urllib.request

from agent_mesh.bus_config import state_dir as get_state_dir


def send_task():
    # Read operator token from configured state directory
    token_file = get_state_dir() / "credentials" / "operator.token"
    if not token_file.exists():
        print(f"Token file not found at {token_file}. Run 'agent-mesh init' first.")
        return

    token = token_file.read_text(encoding="utf-8").strip()
    gateway_url = "http://127.0.0.1:4940/a2a/v1"

    payload = {
        "jsonrpc": "2.0",
        "id": "demo-task-1",
        "method": "message/send",
        "params": {
            "message": {
                "role": "user",
                "parts": [
                    {
                        "kind": "data",
                        "data": {
                            "skill": "exec_argv",
                            "argv": ["python", "--version"],
                            "deadline_s": 15.0,
                        },
                    }
                ],
            }
        },
    }

    req = urllib.request.Request(
        gateway_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        },
        method="POST",
    )

    print(f"Sending JSON-RPC request to {gateway_url}...")
    try:
        with urllib.request.urlopen(req, timeout=20.0) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            print("Response received:")
            print(json.dumps(data, indent=2))
    except Exception as exc:
        print(f"Request failed: {exc}")


if __name__ == "__main__":
    send_task()
