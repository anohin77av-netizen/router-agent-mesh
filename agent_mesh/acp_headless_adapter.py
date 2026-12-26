"""ACP Headless CLI Adapter (agent_mesh.acp_headless_adapter).

Implements an atomic stdio bridge conforming to ACP v1 (protocolVersion: 1)
wrapping a single leaf CLI agent inside the same WindowsJob (strictly compliant with MK4):
- initialize (returns protocolVersion: 1, agentInfo, truthful agentCapabilities)
- session/new (creates a process-local session with truthful mode list)
- session/set_mode (validates sessionId and single truthfully executed mode)
- session/resume (validates sessionId, then rejects with -32601 as unsupported)
- session/prompt (validates sessionId & blocks, streams updates, invokes leaf CLI)
"""

from __future__ import annotations

import argparse
import json
import math
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
from typing import Any

# Ensure package importable when run as standalone script
if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agent_mesh.events import redact_secrets

ADAPTER_AVAILABLE_MODES: dict[str, list[dict[str, str]]] = {
    "cursor": [{"id": "plan", "name": "Plan"}],
    "codex": [{"id": "read-only", "name": "Read-Only"}],
}


def _modes_for_agent(agent_id: str) -> list[dict[str, str]]:
    return [dict(m) for m in ADAPTER_AVAILABLE_MODES.get(agent_id, [{"id": "default", "name": "Default"}])]


def _write_rpc(payload: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(redact_secrets(payload)) + "\n")
    sys.stdout.flush()


def _write_error(req_id: Any, code: int, message: str) -> None:
    _write_rpc({"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}})


def _resolve_active_session(
    req_id: Any,
    params: dict[str, Any],
    active_sessions: dict[str, dict[str, Any]],
    fallback_session_id: str | None = None,
    *,
    require_explicit: bool = False,
) -> str | None:
    if "sessionId" in params:
        raw_sid = params["sessionId"]
        if not isinstance(raw_sid, str) or not raw_sid.strip():
            _write_error(req_id, -32602, f"Invalid params: 'sessionId' must be a non-empty string, got {raw_sid!r}")
            return None
        target_sess: Any = raw_sid
    elif require_explicit:
        _write_error(req_id, -32602, "Invalid params: missing 'sessionId'")
        return None
    else:
        target_sess = fallback_session_id
    if not isinstance(target_sess, str) or target_sess not in active_sessions:
        _write_error(req_id, -32002, f"Unknown sessionId: {target_sess!r}")
        return None
    return target_sess


def _version_sort_key(path: Path) -> tuple[tuple[int, ...], str]:
    nums = tuple(int(part) for part in re.findall(r"\d+", path.name))
    return (nums, path.name)


def _extract_prompt_text(params: dict[str, Any]) -> tuple[str | None, str | None]:
    raw_prompt = params.get("prompt")
    if isinstance(raw_prompt, list):
        if not raw_prompt:
            return None, "Invalid prompt: prompt block list must not be empty"
        parts: list[str] = []
        for idx, block in enumerate(raw_prompt):
            if not isinstance(block, dict):
                return None, f"Invalid prompt: block #{idx} must be an object"
            btype = block.get("type")
            if btype == "text":
                text_val = block.get("text")
                if not isinstance(text_val, str):
                    return None, f"Invalid prompt: text block #{idx} must contain string 'text'"
                parts.append(text_val)
            elif btype == "resource_link":
                uri = block.get("uri")
                if not isinstance(uri, str) or not uri.strip():
                    return None, f"Invalid prompt: resource_link block #{idx} must contain string 'uri'"
            else:
                return None, f"Invalid prompt: unsupported block type {btype!r}"
        joined = "\n".join(parts)
        if not joined.strip():
            return None, "Invalid prompt: headless adapter requires non-empty text content"
        return joined, None
    if isinstance(raw_prompt, str):
        if not raw_prompt.strip():
            return None, "Invalid prompt: prompt string must not be empty"
        return raw_prompt, None
    if "text" in params:
        text_val = params.get("text")
        if not isinstance(text_val, str) or not text_val.strip():
            return None, "Invalid prompt: 'text' must be a non-empty string"
        return text_val, None
    return None, "Invalid prompt: expected 'prompt' or 'text'"


def run_adapter(
    agent_id: str,
    argv_tail: list[str] | None = None,
    *,
    trust_workspace: Path | str | None = None,
    cli_timeout_s: float = 90.0,
) -> int:
    if (
        isinstance(cli_timeout_s, bool)
        or not isinstance(cli_timeout_s, (int, float))
        or not math.isfinite(cli_timeout_s)
        or cli_timeout_s <= 0
    ):
        raise ValueError("CLI timeout must be finite and positive")
    if trust_workspace is not None:
        trusted = Path(trust_workspace).expanduser().resolve()
        if agent_id != "cursor" or not trusted.is_dir() or trusted != Path.cwd().resolve():
            raise ValueError("Cursor trust requires the explicitly configured current workspace")

    initialized = False
    active_sessions: dict[str, dict[str, Any]] = {}
    session_id: str | None = None

    while True:
        line = sys.stdin.readline()
        if not line:
            break
        raw = line.strip()
        if not raw:
            continue

        try:
            msg = json.loads(raw)
        except Exception:
            _write_error(None, -32700, "Parse error")
            continue

        if not isinstance(msg, dict):
            _write_error(None, -32600, "Invalid Request: frame must be a JSON object")
            continue

        req_id = msg.get("id")
        method = msg.get("method")
        if not isinstance(method, str) or not method:
            _write_error(req_id, -32600, "Invalid Request: missing string 'method'")
            continue

        raw_params = msg.get("params")
        if raw_params is None:
            params: dict[str, Any] = {}
        elif isinstance(raw_params, dict):
            params = raw_params
        else:
            _write_error(req_id, -32602, "Invalid params: 'params' must be a JSON object")
            continue

        if method != "initialize" and not initialized:
            _write_error(req_id, -32600, "Initialize before creating or using a session")
            continue

        if method == "initialize":
            initialized = True
            _write_rpc(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": 1,
                        "agentInfo": {
                            "name": f"acp-adapter-{agent_id}",
                            "version": "1.0.0",
                        },
                        "agentCapabilities": {
                            "sessions": True,
                            "prompts": True,
                            "cancel": False,
                            "modes": False,
                            "resume": False,
                        },
                    },
                }
            )

        elif method in ("session/new", "session/create"):
            session_id = f"sess_{agent_id}_{secrets.token_hex(6)}"
            modes = _modes_for_agent(agent_id)
            def_mode = modes[0]["id"]
            active_sessions[session_id] = {
                "sessionId": session_id,
                "modeId": def_mode,
            }
            _write_rpc(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "sessionId": session_id,
                        "modes": {
                            "currentModeId": def_mode,
                            "availableModes": modes,
                        },
                    },
                }
            )

        elif method in ("session/set_mode", "session/setMode"):
            target_sess = _resolve_active_session(req_id, params, active_sessions, session_id)
            if target_sess is None:
                continue
            mode_id = params.get("modeId") or params.get("mode")
            modes = _modes_for_agent(agent_id)
            supported_ids = {m["id"] for m in modes}
            if not isinstance(mode_id, str) or mode_id not in supported_ids:
                _write_error(
                    req_id,
                    -32602,
                    f"Unsupported modeId {mode_id!r} for agent '{agent_id}'. Supported: {sorted(supported_ids)}",
                )
                continue
            active_sessions[target_sess]["modeId"] = mode_id
            _write_rpc(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"sessionId": target_sess, "modeId": mode_id},
                }
            )

        elif method == "session/resume":
            target_sess = _resolve_active_session(req_id, params, active_sessions, session_id)
            if target_sess is None:
                continue
            _write_error(
                req_id,
                -32601,
                "session/resume is not supported: headless CLI adapter does not maintain durable CLI sessions",
            )

        elif method in ("session/prompt", "prompt/send"):
            target_sess = _resolve_active_session(
                req_id, params, active_sessions, require_explicit=True
            )
            if target_sess is None:
                continue

            prompt_text, prompt_err = _extract_prompt_text(params)
            if prompt_err is not None or prompt_text is None:
                _write_error(req_id, -32602, prompt_err or "Invalid prompt")
                continue

            _write_rpc(
                {
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": target_sess,
                        "update": {
                            "sessionUpdate": "agent_message_chunk",
                            "content": f"[{agent_id}] Dispatching prompt to underlying CLI...",
                        },
                    },
                }
            )

            output = ""
            stop_reason = "end_turn"

            if agent_id == "cursor":
                cmd = None
                local_appdata = os.environ.get("LOCALAPPDATA", "")
                if local_appdata:
                    versions_dir = Path(local_appdata) / "cursor-agent" / "versions"
                    if versions_dir.exists():
                        dirs = [
                            d
                            for d in versions_dir.iterdir()
                            if d.is_dir() and (d / "node.exe").exists() and (d / "index.js").exists()
                        ]
                        if dirs:
                            latest_dir = sorted(dirs, key=_version_sort_key, reverse=True)[0]
                            cmd = [
                                str(latest_dir / "node.exe"),
                                str(latest_dir / "index.js"),
                                "-p",
                                "--mode",
                                "plan",
                                "--output-format",
                                "json",
                                prompt_text,
                            ]
                if cmd is None:
                    from agent_mesh.agent_profiles import resolve_cursor_cli_command
                    _, prefix = resolve_cursor_cli_command()
                    cmd = [*prefix, "-p", "--mode", "plan", "--output-format", "json", prompt_text]
            elif agent_id == "codex":
                from agent_mesh.agent_profiles import resolve_codex_cli_command
                _, prefix = resolve_codex_cli_command()
                cmd = [*prefix, "exec", "-s", "read-only", prompt_text]
            else:
                bin_path = shutil.which(agent_id) or agent_id
                cmd = [bin_path, prompt_text]

            if agent_id == "cursor" and trust_workspace is not None:
                # One explicit workspace opt-in, never a global trust/profile change.
                cmd.insert(-1, "--trust")

            try:
                from agent_mesh.agent_profiles import avoid_batch_shim
                cmd = avoid_batch_shim(cmd)
                proc = subprocess.run(
                    cmd,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=cli_timeout_s,
                    check=False,
                )
                exit_code = proc.returncode
                stdout_val = proc.stdout or ""
                stderr_val = proc.stderr or ""

                if exit_code != 0:
                    stop_reason = "error"
                    err_stripped = stderr_val.strip()
                    out_stripped = stdout_val.strip()
                    if out_stripped and err_stripped:
                        output = f"{out_stripped}\n{err_stripped}"
                    elif err_stripped:
                        output = err_stripped
                    elif out_stripped:
                        output = out_stripped
                    else:
                        output = f"CLI exited with return code {exit_code}"
                else:
                    output = stdout_val if stdout_val else stderr_val
                    if not output.strip():
                        stop_reason = "error"
                        output = "CLI completed with empty output"
                    else:
                        stop_reason = "end_turn"
                    if stdout_val.strip():
                        try:
                            parsed = json.loads(stdout_val.strip())
                            if isinstance(parsed, dict) and (
                                parsed.get("is_error") is True
                                or parsed.get("isError") is True
                                or parsed.get("status") in {"failed", "rejected"}
                            ):
                                stop_reason = "error"
                        except Exception:
                            pass
            except subprocess.TimeoutExpired as exc:
                exit_code = -1
                stdout_val = getattr(exc, "stdout", "") or ""
                stderr_val = getattr(exc, "stderr", "") or "Underlying CLI timed out"
                if isinstance(stdout_val, bytes):
                    stdout_val = stdout_val.decode("utf-8", errors="replace")
                if isinstance(stderr_val, bytes):
                    stderr_val = stderr_val.decode("utf-8", errors="replace")
                output = "Underlying CLI timed out"
                stop_reason = "error"
            except Exception as exc:
                exit_code = -1
                stdout_val = ""
                stderr_val = redact_secrets(str(exc))
                output = "Failed to execute underlying CLI"
                stop_reason = "error"

            _write_rpc(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "sessionId": target_sess,
                        "stopReason": stop_reason,
                        "output": output.strip(),
                        "exitCode": exit_code,
                        "stdout": stdout_val,
                        "stderr": stderr_val,
                    },
                }
            )

        else:
            _write_error(req_id, -32601, f"Method not found: {method}")

    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ACP Headless CLI Adapter")
    parser.add_argument("--agent", required=True, help="Underlying agent identifier (cursor, codex, etc.)")
    parser.add_argument(
        "--trust-workspace",
        type=Path,
        help="Explicit Cursor-only trust for this exact cwd; disabled by default",
    )
    parser.add_argument(
        "--cli-timeout-s",
        type=float,
        default=90.0,
        help="Finite positive leaf CLI timeout in seconds (default:90)",
    )
    args, unknown = parser.parse_known_args(argv)
    return run_adapter(
        args.agent,
        unknown,
        trust_workspace=args.trust_workspace,
        cli_timeout_s=args.cli_timeout_s,
    )


if __name__ == "__main__":
    sys.exit(main())
