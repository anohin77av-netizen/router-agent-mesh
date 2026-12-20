"""Bounded top-level Mesh transports. Do not call from a delegated client."""

import sys
import threading
import hashlib
import json
import os
import re
import time
from pathlib import Path
from urllib.parse import urlparse
from urllib.request import url2pathname

from .events import redact_secrets
from .router_bus_mcp_bridge import RouterBusMcpStdioBridge
from .gemini_mcp_bridge import GeminiMcpStdioBridge
from .runtime_config import RuntimeConfig, is_leaf_context

ACP = {"codex", "grok", "qwen", "agy", "claude"}
DESKTOP = {"gemini", "chatgpt"}
PROFILES = ACP | DESKTOP | {"dsh"}


def uses_acp(name):
    return name in ACP or (
        name == "dsh" and os.environ.get("MESH_FORUM_DSH_ACP", "").strip().lower() in {"1", "true", "yes"}
    )


class TaskStillRunningError(RuntimeError):
    pass


class TaskTerminalFailureError(RuntimeError):
    def __init__(self, state, detail=""):
        self.task_state = state
        super().__init__(with_reason("task " + state, detail))


class TaskNotFoundError(RuntimeError):
    """The gateway explicitly reported this task missing."""


class SessionExpiredError(RuntimeError):
    pass


def expired(error):
    if isinstance(error, list):
        return any(expired(v) for v in error)
    if isinstance(error, dict):
        return str(error.get("code")) == "-32002" or any(
            expired(error.get(k)) for k in ("message", "error", "error_cause")
        )
    if not isinstance(error, str):
        return False
    return any(
        s in str(error).lower()
        for s in ("-32002", "sessionid", "session not found", "unknown session", "invalid session")
    )


def failure_reason(*sources, limit=160):
    """Extract a short reason from A2A status.message / MK6 summary / action_items."""
    for src in sources:
        if not isinstance(src, dict):
            continue
        status = src.get("status")
        candidates = []
        dict_state = None
        if isinstance(status, dict):
            msg = status.get("message")
            if isinstance(msg, dict):
                parts = msg.get("parts") or []
                msg = " ".join(str(p.get("text", "")) for p in parts if isinstance(p, dict)) or msg.get("text")
            candidates.append(msg)
            raw_state = status.get("state")
            clean_state = raw_state.strip() if isinstance(raw_state, str) else ""
            if clean_state and clean_state not in ("ok", "success", "completed"):
                dict_state = clean_state
        non_ok = bool(dict_state) or (
            isinstance(status, str)
            and bool(status.strip())
            and status.strip() not in ("ok", "success", "completed")
        )
        if non_ok:
            candidates.append(src.get("summary"))
            items = src.get("action_items")
            if isinstance(items, list) and items:
                candidates.append("; ".join(str(v) for v in items[:3]))
        candidates.append(src.get("message"))
        err = src.get("error")
        candidates.append(err.get("message") if isinstance(err, dict) else err)
        if dict_state:
            candidates.append(dict_state)
        for c in candidates:
            if isinstance(c, str) and c.strip():
                from .forum_operator import sanitize_detail

                return sanitize_detail(c, limit)
    return ""


def with_reason(prefix, reason):
    return prefix + ": " + reason if reason else prefix


class PreSendError(RuntimeError):
    """Raised when a transport fails before transmitting any prompt to the agent."""


def desktop_text(text):
    """Strip known UI chrome only. Preserve invalid or multiple JSON objects as failures."""
    t = text.strip()
    if not t.startswith("{"):
        return t
    _, end = json.JSONDecoder().raw_decode(t)
    tail = t[end:].strip()
    if tail and tail not in {"Нравится стиль общения ассистента?", "Do you like this personality?"}:
        raise ValueError("unexpected UI trailer")
    return t[:end]


def parse_reply(text, marker, max_chars=650):
    text = text.strip()
    if text.startswith(("\x60\x60\x60json\n", "\x60\x60\x60\n")) and text.endswith("\x60\x60\x60"):
        text = text.split("\n", 1)[1][:-3].strip()
    x = json.loads(text)
    if not (
        isinstance(x, dict)
        and set(x)
        in (
            {"status", "summary", "files_modified", "action_items"},
            {"status", "summary", "files_modified", "action_items", "data"},
        )
        and x["status"] == "ok"
        and x["files_modified"] == []
        and isinstance(x["action_items"], list)
        and all(isinstance(v, str) for v in x["action_items"])
        and isinstance(x.get("data", {}), dict)
        and isinstance(x["summary"], str)
        and x["summary"].startswith((marker + " ", marker + ": "))
        and 10 < len(x["summary"][len(marker) :].strip()) <= max_chars
    ):
        raise ValueError("invalid delegated envelope or challenge")
    return x["summary"]


class Transport:
    def __init__(self, workspace, folder):
        self.config = RuntimeConfig.from_env(workspace=str(workspace), role="operator")
        raw_ws_id = os.environ.get("MESH_FORUM_WORKSPACE_ID", "").strip() or Path(workspace).resolve().name
        self.workspace_id = re.sub(r"[^A-Za-z0-9_.-]+", "-", raw_ws_id).strip("-") or "mesh-forum"
        self.folder = Path(folder)
        self.folder.mkdir(parents=True, exist_ok=True)

    def save(self, name, record):
        # Record only sanitized protocol data; never save headers or owner capabilities.
        def clean(x):
            if isinstance(x, dict):
                return {
                    k: clean(v)
                    for k, v in x.items()
                    if k not in ("owner_key", "authorization", "token", "hop_token")
                }
            if isinstance(x, list):
                return [clean(v) for v in x]
            return x

        (self.folder / (name + ".json")).write_text(
            json.dumps(redact_secrets(clean(record)), ensure_ascii=False, indent=2), encoding="utf-8"
        )

    def rpc(self, method, params, task, timeout=30):
        b = RouterBusMcpStdioBridge(runtime_config=self.config, call_timeout_s=timeout)
        b.endpoint_url = self.config.gateway_url.rstrip("/") + "/a2a/v1"
        frame = dict(jsonrpc="2.0", id=task, method=method, params=params)
        ok, r, err = b._forward_rpc(frame, timeout_s=timeout)
        label = task + "-" + method.split("/")[-1]
        previous = self.folder / (label + ".json")
        if previous.exists() and not (self.folder / (label + "-initial.json")).exists():
            self.save(label + "-initial", json.loads(previous.read_text(encoding="utf8")))
        self.save(label, dict(response=r, error=err))
        if not ok or not r or "error" in r:
            error = (r or {}).get("error") or err
            if (method == "tasks/get" and isinstance(error, dict) and error.get("code") == -32001
                    and error.get("message") == f"Task not found: {task}"):
                raise TaskNotFoundError("mesh task not found")
            if expired(error):
                raise SessionExpiredError("session expired")
            raise RuntimeError("mesh rpc rejected: provider error")
        return r["result"]

    def dsh(self, task, prompt):
        bridge = RouterBusMcpStdioBridge(runtime_config=self.config, call_timeout_s=150)

        def invoke(name, **arguments):
            frame = dict(
                jsonrpc="2.0", id=task, method="tools/call", params=dict(name=name, arguments=arguments)
            )
            r = bridge.handle_frame(frame)
            if not r or "error" in r or r["result"].get("isError"):
                raise RuntimeError("mesh bridge failed")
            return json.loads(r["result"]["content"][0]["text"])

        cid = "ops.cli.agent_bridge"
        try:
            if invoke("mesh_catalog_index", query=cid).get("count") != 1:
                raise PreSendError("missing DSH route")
            schema = invoke("mesh_capability_schema", canonical_id=cid)
            if "dsh" not in schema["input_schema"]["properties"]["agent"]["enum"]:
                raise PreSendError("DSH unavailable")
        except PreSendError:
            raise
        except Exception as exc:
            raise PreSendError(str(exc) or "DSH pre-send check failed") from exc
        result = invoke(
            "mesh_invoke", canonical_id=cid, arguments=dict(agent="dsh", task=prompt, timeout_s=100)
        )
        self.save(task + "-mesh", result)
        item = result["tool_result"]
        if (
            result["status"]["state"] != "completed"
            or item["exitCode"] != 0
            or item["status"] != "success"
            or not item["data"]["agent_run_gate"]["accepted"]
        ):
            raise RuntimeError(with_reason("DSH rejected", failure_reason(result.get("status"), item)))
        return json.dumps(
            dict(
                status="ok",
                summary=item["summary"],
                files_modified=item["files_modified"],
                action_items=item["action_items"],
            ),
            ensure_ascii=False,
        ), None

    def late_reply(self, name, task, attempts=8):
        """Read only the challenged final JSON twice; never resend an ambiguous turn."""
        last = None
        marker = "F" + task[-8:]
        for _ in range(attempts):
            state = self.ui(name, task)
            text = state.get("reply", "").lstrip()
            if state.get("ok") and not state.get("generating"):
                try:
                    value, end = json.JSONDecoder().raw_decode(text)
                    tail = text[end:].strip()
                    if tail.startswith("{"):
                        raise ValueError("multiple JSON objects")
                    candidate = text[:end]
                    parse_reply(candidate, marker)
                except (ValueError, TypeError):
                    last = None
                else:
                    if candidate == last:
                        self.save(task + "-late", {"reply": candidate})
                        return candidate
                    last = candidate
            else:
                last = None
            time.sleep(2)
        raise TimeoutError("no verified stable reply")

    def prepare_chatgpt(self, task, state):
        # The WebCatalog transport can ignore new_chat. Only use an empty
        # composer in a dedicated fresh window, never a user conversation.
        from .chatgpt_desktop_ui_adapter import Win32ChatGptDriver
        import subprocess

        driver = Win32ChatGptDriver()
        hwnd = driver.find_window()
        if not hwnd or hwnd != state.get("hwnd"):
            raise PreSendError("ChatGPT window mismatch")
        page = driver.probe_page(hwnd)

        def idle(p):
            return (
                p.get("composer")
                and not (p["composer"].get("value") or "").strip()
                and not any(
                    str(b.get("n", "")).lower().startswith(("stop generating", "остановить генерацию"))
                    for b in p.get("buttons", [])
                )
            )

        if not idle(page):
            raise PreSendError("ChatGPT not idle")
        if not (state.get("reply") or "").strip() and len(state.get("transcript", [])) <= 16:
            return
        script = """Add-Type -AssemblyName UIAutomationClient
$ErrorActionPreference='Stop'
$rootEl=[Windows.Automation.AutomationElement]::FromHandle([IntPtr]HWND_NUMBER)
$c=$rootEl.FindAll([Windows.Automation.TreeScope]::Descendants,[Windows.Automation.Condition]::TrueCondition)
$buttons=@($c|Where-Object { !$_.Current.IsOffscreen -and $_.Current.Name -match '^(Новый чат|New chat)(\\s|$)' -and $_.Current.ControlType.ProgrammaticName -match 'Button|Hyperlink'})
if($buttons.Count -ne 1){exit 2}
$buttons[0].GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke()"""
        import base64

        code = base64.b64encode(script.replace("HWND_NUMBER", str(int(hwnd))).encode("utf-16le")).decode()
        try:
            subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", code],
                capture_output=True,
                timeout=12,
                check=True,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except subprocess.SubprocessError as exc:
            raise PreSendError("ChatGPT new-chat click failed") from exc
        time.sleep(2)
        try:
            refreshed = self.ui("chatgpt", task)
        except RuntimeError as exc:
            raise PreSendError("ChatGPT refresh failed") from exc
        if (
            refreshed.get("hwnd") != hwnd
            or not idle(driver.probe_page(hwnd))
            or refreshed.get("transcript") == state.get("transcript")
            or len(refreshed.get("transcript", [])) > 16
        ):
            raise PreSendError("new ChatGPT chat not confirmed")

    def fresh_gemini(self, state):
        """Avoid a second new-chat navigation when the renderer is already idle."""
        if state.get("reply", "").strip() not in (
            "С чего начнем?",
            "С чего начнём?",
            "Where should we start?",
        ):
            return False
        import base64
        import subprocess

        script = r"""$ErrorActionPreference='Stop'
Add-Type -AssemblyName UIAutomationClient
$hw=[IntPtr]CURRENT_HWND
$u=[Windows.Automation.AutomationElement]::FromHandle($hw)
if((Get-Process -Id $u.Current.ProcessId).Name -ne 'Gemini'){exit 2}
$els=$u.FindAll([Windows.Automation.TreeScope]::Descendants,[Windows.Automation.Condition]::TrueCondition)
$edits=@($els|Where-Object {$_.Current.ControlType.ProgrammaticName -eq "ControlType.Edit" -and !$_.Current.IsOffscreen})
if($edits.Count -ne 1){exit 2}
$value=($edits[0].GetCurrentPattern([Windows.Automation.ValuePattern]::Pattern)).Current.Value.Trim()
$placeholder=$value -match '^(Спросите Gemini|Спросить Gemini|Введите запрос|Введите вопрос|Ask Gemini|Enter a prompt|С чего начнем\?|Напишите Gemini|Задайте вопрос|)$'
if(!$placeholder){exit 2}"""
        code = base64.b64encode(
            script.replace("CURRENT_HWND", str(int(state["hwnd"]))).encode("utf-16le")
        ).decode()
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", code],
            capture_output=True,
            timeout=12,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if result.returncode:
            raise PreSendError("unverified Gemini composer")
        return True

    def ui(self, name, task, prompt=None, *, new_chat=True):
        bridge = GeminiMcpStdioBridge(runtime_config=self.config, call_timeout_s=140)
        args = {"workspace_id": getattr(self, "workspace_id", "mesh-forum")}
        if prompt:
            args.update(prompt=prompt, new_chat=new_chat, reply_timeout_s=110, stable_ms=2400)
        method = ("ask" if prompt else "read") + "_desktop_" + name + "_ui"
        frame = dict(jsonrpc="2.0", id=task, method="tools/call", params=dict(name=method, arguments=args))
        r = bridge.handle_frame(frame)
        if not r or "error" in r or r["result"].get("isError"):
            self.save(task + "-error", {"error": (r or {}).get("error", "UI unavailable")})
            raise RuntimeError("desktop bridge failed")
        return json.loads(r["result"]["content"][0]["text"])

    def desktop_health(self, name):
        if sys.platform != "win32":
            raise PreSendError("desktop transport requires Windows UIA")
        try:
            state = self.ui(name, "health-" + name)
        except RuntimeError as exc:
            raise PreSendError(str(exc)) from exc
        if not state.get("ok") or state.get("generating") or state.get("composer_text", "").strip():
            raise PreSendError("desktop unavailable or busy")
        return state

    @property
    def _turn(self):
        if "_turn_data" not in self.__dict__:
            self.__dict__.setdefault("_turn_data", threading.local())
        return self._turn_data

    def set_lease(self, params):
        """Limits for the next ACP run only. Cleared at the start of every run."""
        self._turn.lease = params

    def take_activity(self):
        activity, self._turn.activity = getattr(self._turn, "activity", None), None
        return activity

    def run(self, name, task, prompt, session=None):
        from .launch_policy import check_launch
        check_launch()
        if name not in PROFILES or is_leaf_context():
            raise PermissionError("top-level operator only")
        lease, self._turn.lease, self._turn.activity = getattr(self._turn, "lease", None), None, None
        self.save(task + "-request", {"agent": name, "prompt": prompt, "resume": bool(session)})
        if name in DESKTOP:
            try:
                state = self.desktop_health(name)
            except (ValueError, KeyError, TypeError, AttributeError) as exc:
                raise PreSendError("invalid desktop health response") from exc
            if name == "chatgpt":
                self.prepare_chatgpt(task, state)
            use_new_chat = not (name == "gemini" and self.fresh_gemini(state))
            try:
                reply = self.ui(name, task, prompt, new_chat=use_new_chat)
            except RuntimeError:
                return self.late_reply(name, task), None
            text = reply.get("reply", "")
            self.save(task + "-reply", {"ok": reply.get("ok"), "reply": text})
            if not reply.get("ok") or reply.get("generating"):
                raise RuntimeError("desktop incomplete")
            try:
                content = desktop_text(text)
                parse_reply(content, "F" + task[-8:])
            except ValueError:
                return self.late_reply(name, task, attempts=25), None
            return content, None
        if name == "dsh" and not uses_acp("dsh"):
            return self.dsh(task, prompt)
        else:
            data = dict(
                skill="delegate_acp_session",
                profile_id=name + "_acp",
                mode="async",
                read_only=True,
                prompt=prompt,
                deadline_s=120,
                fallback_profiles=[],
            )
            model_override = os.environ.get(f"MESH_FORUM_{name.upper()}_MODEL", "").strip()
            if model_override:
                data["model_id"] = model_override
            if session:
                data.update(operation="resume", session_id=session)
        if lease:
            data.update(deadline_s=lease["deadline_s"], watchdog=lease["watchdog"])
        r = self.rpc("tasks/send", dict(id=task, data=data), task, 145)
        if r.get("id", task) != task:
            raise RuntimeError("unexpected task")
        if isinstance(r.get("activity"), dict):
            self._turn.activity = r["activity"]
        deadline = time.monotonic() + (lease["deadline_s"] + 30 if lease else 150)
        while r.get("status", {}).get("state") not in {
            "completed",
            "failed",
            "canceled",
            "cancel_unconfirmed", "cancelled",
            "rejected",
            "expired",
        }:
            if time.monotonic() > deadline:
                raise TimeoutError("task unresolved")
            time.sleep(2)
            r = self.rpc("tasks/get", dict(id=task), task)
            if r.get("id", task) != task:
                raise RuntimeError("unexpected task")
            if isinstance(r.get("activity"), dict):
                self._turn.activity = r["activity"]
        return self._acp_result(name, task, r, session)

    def recover_acp(self, name, task):
        """Read an existing run without sending or resuming a task."""
        if is_leaf_context() or not uses_acp(name) or not re.fullmatch(r"forum-[a-f0-9]{32}", task):
            raise PermissionError("top-level ACP recovery only")
        r = self.rpc("tasks/get", {"id": task}, task)
        if r.get("id") != task:
            raise ValueError("unexpected task")
        return self._acp_result(name, task, r, None)

    def _acp_result(self, name, task, r, session):
        if r["status"]["state"] != "completed":
            if session and expired([r["status"], r.get("error_cause"), r.get("error")]):
                raise SessionExpiredError("session expired")
            state = r["status"]["state"]
            if state in {"submitted", "working", "running", "input-required"}:
                raise TaskStillRunningError(state)
            if state in {"failed", "canceled", "cancelled", "rejected", "expired"}:
                raise TaskTerminalFailureError(state, failure_reason({"message": r.get("error_cause")}, r))
            raise RuntimeError("unconfirmed task state")
        item = r["artifacts"][0]["parts"][0]["data"]
        if item.get("exitCode", 0) != 0 or item.get("status") in (
            "error",
            "failed",
            "timeout",
            "rejected",
            "needs_escalation",
        ):
            raise RuntimeError(with_reason("provider failed", failure_reason(item)))
        if item.get("profile_id") != name + "_acp":
            raise RuntimeError("profile mismatch")
        if session and item.get("session_id") != session:
            raise SessionExpiredError("unexpected new session")
        uri = urlparse(item["artifact_uri"])
        if uri.scheme != "file" or uri.netloc:
            raise RuntimeError("unexpected artifact location")
        path = Path(url2pathname(uri.path)).resolve()
        if not path.is_relative_to(Path(self.config.state_dir).resolve()):
            raise RuntimeError("artifact outside state")
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != item["artifact_sha256"]:
            raise RuntimeError("artifact mismatch")
        self.save(task + "-artifact", {"stdout": raw.decode(), "stderr": None})
        return item["summary"], item.get("session_id")
