"""Track B UI Automation Adapter for installed Gemini Desktop (com.google.gemini.windows).

Grounded in Probes L4, L6, and L7:
- Window Class: `Chrome_WidgetWin_1`, Window Name: `Gemini`
- Document AutomationId: `RootWebArea`, Name: `<chat_title> - Google Gemini`
- Interactive desktop (`WinSta0\\Default`) required for live UIA; background/sandboxed
  sessions observe 0 desktop windows and must fail fast with `NON_INTERACTIVE_DESKTOP`.
- Single-owner input lease (`ui_input.lock`), MK7 outbound secret filter, focus-steal
  detection (`USER_INPUT_INTERRUPTED`), and single execution authority in HandoffAdapter.
"""

from __future__ import annotations

import atexit
import base64
from collections import deque
from contextlib import contextmanager
import ctypes
from dataclasses import dataclass
import hashlib
import inspect
import json
import os
from pathlib import Path
import queue
import re
import secrets
import subprocess
import tempfile
import threading
import time
from typing import Any, Iterator, Protocol

from .events import BEARER_REGEX, redact_secrets
from .handoff_adapter import HandoffAdapter, HandoffRequest

DEFAULT_CHAT_PREFIX = "[TEST-MESH]"
_SECRET_PATTERNS = (
    BEARER_REGEX,
    re.compile(r"(?i)\b(?:api[_-]?key|password|passwd|secret|private[_-]?key)\s*[:=]\s*\S+"),
    re.compile(r"(?i)\b(?:ghp|gho|AIza)[A-Za-z0-9_\-]{12,}"),
)
_FOOTER_LINE_RE = re.compile(
    r"^(?:"
    r"Gemini\s+[—-]\s+это\s+ИИ.*"
    r"|Ваша\s+конфиденциальность\s+в\s+Gemini.*"
    r"|Gemini\s+can\s+make\s+mistakes.*"
    r"|Your\s+privacy\s+&\s+Gemini.*"
    r"|Спросить\s+Gemini"
    r"|Ask\s+Gemini"
    r"|Enter\s+a\s+prompt.*"
    r"|Hydrogen(?:\s+\S+)?"
    r"|Инструменты"
    r"|Tools"
    r")$",
    re.IGNORECASE,
)
_THINKING_TOGGLE_RE = re.compile(
    r"^(?:Show\s+thinking|Показать\s+(?:ход\s+мыслей|размышления))$",
    re.IGNORECASE,
)
_RESPONSE_LABEL_RE = re.compile(
    r"^(?:Ответ\s+Gemini|Gemini(?:'s)?\s+response)$",
    re.IGNORECASE,
)
_GEMINI_REFUSAL_RE = re.compile(
    r"(?:"
    r"не\s+могу\s+(?:помочь|ответить|выполнить|сделать\s+это)"
    r"|пока\s+(?:я\s+)?не\s+(?:могу|умею)"
    r"|я\s+(?:всего\s+лишь\s+)?языковая\s+модель"
    r"|что-то\s+пошло\s+не\s+так"
    r"|i\s+(?:can't|cannot)\s+(?:help|answer|do\s+that|comply)"
    r"|i(?:'m|\s+am)\s+having\s+(?:a\s+hard\s+time|trouble)\s+fulfilling"
    r"|can\s+i\s+help\s+you\s+with\s+something\s+else"
    r"|i'm\s+just\s+a\s+language\s+model"
    r"|something\s+went\s+wrong"
    r")",
    re.IGNORECASE,
)


def _is_gemini_refusal_reply(text: str) -> bool:
    stripped = (text or "").strip()
    return 0 < len(stripped) <= 360 and bool(_GEMINI_REFUSAL_RE.search(stripped))
_GENERATING_LINE_RE = re.compile(
    r"^(?:"
    r"Gemini\s+набирает\s+ответ(?:\.{0,3}|\u2026)"
    r"|Gemini\s+is\s+typing(?:\.{0,3}|\u2026)"
    r"|Думает(?:\.{0,3}|\u2026)"
    r"|Thinking(?:\.{0,3}|\u2026)"
    r"|Остановить\s+генерацию"
    r"|Stop\s+generating"
    r"|Подключаюсь\s+к\s+сервису(?:\s+.*)?"
    r"|Connecting\s+to(?:\s+.*)?"
    r"|(?:Determining|Analyzing|Analysing|Planning|Drafting|Reviewing|Checking|Searching|Reading|Inspecting|Synthesizing|Synthesising|Evaluating|Generating|Thinking\s+about|Looking\s+at)(?:\s+(?:(?![.!?]\s)[^\n]){1,100})?(?:\.{2,3}|\u2026)"
    r"|(?:Анализирую|Определяю|Проверяю|Изучаю|Составляю|Формирую|Планирую|Размышляю)(?:\s+(?:(?![.!?]\s)[^\n]){1,100})?(?:\.{2,3}|\u2026)"
    r"|Show\s+thinking"
    r"|Показать\s+(?:ход\s+мыслей|размышления)"
    r")$",
    re.IGNORECASE,
)
_WELCOME_BANNER_RE = re.compile(
    r"^(?:"
    r"Приветствие"
    r"|Что\s+сделаем\s+дальше\?"
    r"|Быстрые\s+подсказки(?:\s+.*)?"
    r"|Quick\s+suggestions(?:\s+.*)?"
    r")$",
    re.IGNORECASE,
)
_EDIT_FIELD_RE = re.compile(
    r"^(?:"
    r"Спросить\s+Gemini"
    r"|Ask\s+Gemini"
    r"|Enter\s+a\s+prompt.*"
    r")$",
    re.IGNORECASE,
)
_SELF_CREATE_FALLBACK = time.time()


def _win32_process_create_time(pid: int) -> float | None:
    """Process creation time as Unix seconds, or None when the pid is not alive."""
    if os.name != "nt" or pid <= 0:
        return None
    from .process_control import filetime_to_unix_seconds, query_process_create_time_raw

    return filetime_to_unix_seconds(query_process_create_time_raw(pid))


def _process_create_time(pid: int) -> float | None:
    pid_i = int(pid or 0)
    if pid_i <= 0:
        return None
    observed = _win32_process_create_time(pid_i)
    if observed is not None:
        return observed
    if pid_i == os.getpid():
        return _SELF_CREATE_FALLBACK
    return None


def is_same_live_process(pid: int, create_time: float | None) -> bool:
    """True when `pid` is alive and its create_time matches (PID reuse is not a match)."""
    observed = _process_create_time(int(pid or 0))
    if observed is None:
        return False
    if create_time is None:
        return True
    try:
        expected = float(create_time)
    except (TypeError, ValueError):
        return False
    return abs(observed - expected) <= 1.0


def _lock_owner_is_live(existing: Any) -> bool:
    if not isinstance(existing, dict):
        return False
    try:
        pid = int(existing.get("pid") or 0)
    except (TypeError, ValueError):
        return False
    raw_created = existing.get("create_time")
    if raw_created is None:
        created = None
    else:
        try:
            created = float(raw_created)
        except (TypeError, ValueError):
            return False
    return is_same_live_process(pid, created)


def _is_embedded_prompt_quote(item: str, prefix: str) -> bool:
    """True when a reply node quotes the prompt start instead of being the prompt node."""
    stripped = item.strip()
    pos = stripped.find(prefix)
    return pos > 0


def _has_turn_output_after(cleaned: list[str], idx: int, prev: str) -> bool:
    for nxt in cleaned[idx + 1 :]:
        s = nxt.strip()
        if (
            s
            and s != prev
            and not _FOOTER_LINE_RE.match(s)
            and not _EDIT_FIELD_RE.match(s)
            and not _WELCOME_BANNER_RE.match(s)
        ):
            return True
    return False


def _select_start_idx(cleaned: list[str], prefix: str) -> int:
    """Pick the user-prompt node, not a later quotation of its opening."""
    chosen = -1
    for idx, raw in enumerate(cleaned):
        item = raw.strip()
        if prefix not in item or not item.startswith(prefix):
            continue
        if chosen < 0:
            chosen = idx
            continue
        prev = cleaned[chosen].strip()
        if item == prev:
            if _has_turn_output_after(cleaned, idx, prev):
                chosen = idx
            continue
        if item.startswith(prev) and len(item) > len(prev):
            continue
        if len(item) <= len(prev) + 24:
            chosen = idx
    return chosen


def _is_edit_field_text(item: str, start_marker: str, end_marker: str) -> bool:
    if _EDIT_FIELD_RE.match(item):
        return True
    for marker in (start_marker.strip(), end_marker.strip()):
        if marker and item == marker:
            return True
    return False


def _extract_reply_state(
    texts: list[str],
    *,
    start_marker: str = "",
    end_marker: str = "",
    prompt_lines: frozenset[str] | set[str] | None = None,
    has_stop: bool | None = None,
) -> tuple[str, bool]:
    """Extract (reply_text, is_generating) from RootWebArea UIA text nodes."""
    cleaned = [t.strip() for t in texts if isinstance(t, str) and t.strip()]
    if not cleaned:
        return "", False

    prefix = start_marker.strip()[:48] if start_marker else ""
    start_idx = _select_start_idx(cleaned, prefix) if prefix else -1

    matched_end = False
    if start_idx >= 0:
        tail = cleaned[start_idx + 1 :]
        if end_marker and end_marker != start_marker:
            end_prefix = end_marker.strip()[:48]
            for j, item in enumerate(tail):
                if end_prefix in item and not _is_embedded_prompt_quote(item, end_prefix):
                    tail = tail[j + 1 :]
                    matched_end = True
                    break
        if not matched_end and prompt_lines:
            stripped_prompt = {ln.strip() for ln in prompt_lines if ln and ln.strip()}
            while tail and tail[0] in stripped_prompt:
                tail = tail[1:]
    else:
        tail = list(cleaned)

    has_generating_line = any(_GENERATING_LINE_RE.match(item) for item in tail)
    has_active_generating = any(
        _GENERATING_LINE_RE.match(item) and not _THINKING_TOGGLE_RE.match(item)
        for item in tail
    )
    filtered = [
        item
        for item in tail
        if not _FOOTER_LINE_RE.match(item)
        and not _GENERATING_LINE_RE.match(item)
        and not _WELCOME_BANNER_RE.match(item)
        and not _is_edit_field_text(item, start_marker, end_marker)
    ]
    has_resp_label = any(_RESPONSE_LABEL_RE.match(item) for item in filtered)
    content_lines = [item for item in filtered if not _RESPONSE_LABEL_RE.match(item)]
    if has_resp_label and not content_lines:
        return "", True
    if (
        has_resp_label
        and len(content_lines) == 2
        and all(len(ln) <= 120 for ln in content_lines)
        and content_lines[0] == content_lines[1]
        and not _is_gemini_refusal_reply(content_lines[0])
    ):
        return "", True
    last_resp_idx = -1
    for idx, item in enumerate(filtered):
        if _RESPONSE_LABEL_RE.match(item):
            last_resp_idx = idx
    below_resp_content = (
        [item for item in filtered[last_resp_idx + 1 :] if not _RESPONSE_LABEL_RE.match(item)]
        if last_resp_idx >= 0
        else []
    )
    if has_active_generating and has_stop is False and below_resp_content:
        has_active_generating = False
    is_generating = has_active_generating or (not content_lines and has_generating_line)
    return "\n".join(content_lines).strip(), is_generating


def _extract_reply_from_doc_texts(
    texts: list[str],
    *,
    start_marker: str = "",
    end_marker: str = "",
) -> str:
    """Extract the assistant's latest reply from RootWebArea UIA text nodes without footer junk."""
    reply, _ = _extract_reply_state(
        texts,
        start_marker=start_marker,
        end_marker=end_marker,
    )
    return reply


def _extract_last_assistant_reply(
    texts: list[str], *, has_stop: bool | None = None
) -> tuple[str, bool]:
    """Extract the final assistant reply after the last response header, ignoring stale markers."""
    cleaned = [t.strip() for t in texts if isinstance(t, str) and t.strip()]
    if not cleaned:
        return "", False
    resp_idx = -1
    for idx, item in enumerate(cleaned):
        if _RESPONSE_LABEL_RE.match(item):
            resp_idx = idx
    if resp_idx >= 0:
        return _extract_reply_state(cleaned[resp_idx:], has_stop=has_stop)
    return _extract_reply_state(cleaned, has_stop=has_stop)


class UIAdapterError(RuntimeError):
    """Base error for GeminiDesktopUIAdapter."""

    code: str = "UI_ADAPTER_ERROR"


class UILeaseBusyError(UIAdapterError):
    code = "UI_INPUT_LEASE_BUSY"


class UINonInteractiveDesktopError(UIAdapterError):
    code = "NON_INTERACTIVE_DESKTOP"


class UIWindowNotVisibleError(UIAdapterError):
    code = "WINDOW_NOT_VISIBLE"


class UIUserInterruptedError(UIAdapterError):
    code = "USER_INPUT_INTERRUPTED"


class UISecretBlockedError(UIAdapterError):
    code = "MK7_SECRET_BLOCKED"


class UITimeoutError(UIAdapterError):
    code = "UI_REPLY_TIMEOUT"


class UIStaleContextError(UIAdapterError):
    code = "UI_STALE_CONTEXT"


def _sha256_text(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class DesktopSessionProbe:
    visible_window_count: int
    gemini_hwnd: int
    gemini_title: str | None = None
    gemini_pids: tuple[int, ...] = ()


class DesktopUIDriver(Protocol):
    def probe_session(self) -> DesktopSessionProbe: ...
    def try_activate_gemini(self) -> None: ...
    def focus_window(self, hwnd: int) -> bool: ...
    def is_window_focused(self, hwnd: int) -> bool: ...
    def read_chat_title(self, hwnd: int) -> str: ...
    def open_or_select_chat(self, hwnd: int, title_prefix: str) -> str: ...
    def submit_prompt(self, hwnd: int, text: str) -> None: ...
    def read_latest_reply(self, hwnd: int) -> str: ...


def assert_safe_for_ui(text: str) -> None:
    """MK7 gate: block any bearer tokens, API keys, or credential pairs before sending to UI."""
    for pat in _SECRET_PATTERNS:
        if pat.search(text or ""):
            raise UISecretBlockedError("Blocked outbound UI transmission: sensitive token/credential pattern detected (MK7)")


def _discover_gemini_exe(local_app_data: Path) -> str:
    gemini_dir = local_app_data / "Google" / "Gemini"
    if gemini_dir.exists():
        candidates = sorted(
            gemini_dir.glob("app-*/Gemini.exe"),
            key=lambda p: p.parent.name,
            reverse=True,
        )
        if candidates:
            return str(candidates[0])
    return str(gemini_dir / "app-1.19.0" / "Gemini.exe")


def _win32_get_foreground_hwnd() -> int:
    if os.name != "nt":
        return 0
    try:
        user32 = ctypes.windll.user32
        return int(user32.GetForegroundWindow() or 0)
    except Exception:
        return 0


def _win32_focus_hwnd(hwnd: int) -> bool:
    if os.name != "nt" or not hwnd:
        return False
    try:
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        target = ctypes.c_void_p(int(hwnd))
        fg = user32.GetForegroundWindow()
        if int(fg or 0) == int(hwnd):
            return True
        if user32.IsIconic(target):
            user32.ShowWindow(target, 9)  # SW_RESTORE
        cur_tid = int(kernel32.GetCurrentThreadId())
        fg_tid = int(user32.GetWindowThreadProcessId(fg, None)) if fg else 0
        tgt_tid = int(user32.GetWindowThreadProcessId(target, None))
        attached_fg = bool(fg_tid and fg_tid != cur_tid and user32.AttachThreadInput(cur_tid, fg_tid, True))
        attached_tgt = bool(tgt_tid and tgt_tid != cur_tid and user32.AttachThreadInput(cur_tid, tgt_tid, True))
        try:
            user32.SetForegroundWindow(target)
            user32.BringWindowToTop(target)
        finally:
            if attached_tgt:
                user32.AttachThreadInput(cur_tid, tgt_tid, False)
            if attached_fg:
                user32.AttachThreadInput(cur_tid, fg_tid, False)
        if int(user32.GetForegroundWindow() or 0) == int(hwnd):
            return True
        # Windows foreground-lock bypass when called from a background host process.
        if user32.IsIconic(target):
            user32.ShowWindow(target, 9)  # SW_RESTORE
        else:
            user32.ShowWindow(target, 5)  # SW_SHOW
        keyevent = getattr(user32, "keybd_event", None)
        if callable(keyevent):
            keyevent(0x12, 0, 0, 0)  # VK_MENU down
            keyevent(0x12, 0, 0x0002, 0)  # VK_MENU up
        switch_fn = getattr(user32, "SwitchToThisWindow", None)
        if callable(switch_fn):
            switch_fn(target, True)
        time.sleep(0.06)
        user32.SetForegroundWindow(target)
        user32.BringWindowToTop(target)
        return int(user32.GetForegroundWindow() or 0) == int(hwnd)
    except Exception:
        return False


_PERSISTENT_UIA_WORKER_PS = r"""
$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = New-Object System.Text.UTF8Encoding($false)
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Windows.Forms

$script:EditCache = @{}
$script:RootCache = @{}

function Write-JsonLine($obj) {
    $json = $obj | ConvertTo-Json -Compress -Depth 6
    [Console]::Out.WriteLine($json)
    [Console]::Out.Flush()
}

function Get-RootWebArea([int64]$hwnd, [bool]$forceFresh) {
    $key = [string]$hwnd
    $doc = $null
    if (-not $forceFresh -and $script:RootCache.ContainsKey($key)) {
        try {
            $cand = $script:RootCache[$key]
            $null = $cand.Current.Name
            $doc = $cand
        } catch {
            $script:RootCache.Remove($key)
        }
    }
    if (-not $doc) {
        $w = [System.Windows.Automation.AutomationElement]::FromHandle([IntPtr]$hwnd)
        $cond = New-Object System.Windows.Automation.PropertyCondition(
            [System.Windows.Automation.AutomationElement]::AutomationIdProperty, 'RootWebArea')
        $doc = $w.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $cond)
        if ($doc) { $script:RootCache[$key] = $doc }
    }
    return $doc
}

function Test-InsideEdit($element) {
    $editType = [System.Windows.Automation.ControlType]::Edit
    $walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker
    $parent = $element
    for ($i = 0; $i -lt 12; $i++) {
        try { $parent = $walker.GetParent($parent) } catch { return $false }
        if ($null -eq $parent) { return $false }
        try {
            if ($parent.Current.ControlType -eq $editType) { return $true }
            if ($parent.Current.AutomationId -eq 'RootWebArea') { return $false }
        } catch { return $false }
    }
    return $false
}

function Invoke-EditCenterClick($target) {
    $rect = $target.Current.BoundingRectangle
    if ($rect.Width -le 1 -or $rect.Height -le 1) { return $false }
    if (-not ('Win32UiaClick' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class Win32UiaClick {
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int X, int Y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint dwFlags, uint dx, uint dy, uint dwData, System.UIntPtr dwExtraInfo);
}
'@
    }
    $cx = [int]($rect.X + ($rect.Width / 2))
    $cy = [int]($rect.Y + ($rect.Height / 2))
    [Win32UiaClick]::SetCursorPos($cx, $cy) | Out-Null
    [Win32UiaClick]::mouse_event(0x0002, 0, 0, 0, [UIntPtr]::Zero)
    [Win32UiaClick]::mouse_event(0x0004, 0, 0, 0, [UIntPtr]::Zero)
    return $true
}

function Get-TargetEdit([int64]$hwnd) {
    $key = [string]$hwnd
    if ($script:EditCache.ContainsKey($key)) {
        try {
            $cached = $script:EditCache[$key]
            if ($cached.Current.IsEnabled) { return $cached }
        } catch {
            $script:EditCache.Remove($key)
        }
    }
    $w = [System.Windows.Automation.AutomationElement]::FromHandle([IntPtr]$hwnd)
    $editCond = New-Object System.Windows.Automation.PropertyCondition(
        [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
        [System.Windows.Automation.ControlType]::Edit)
    $edits = $w.FindAll([System.Windows.Automation.TreeScope]::Descendants, $editCond)
    $target = $null
    foreach ($e in $edits) {
        if ($e.Current.IsEnabled) {
            $target = $e
            if ($e.Current.Name -match 'Спросить Gemini|Введите запрос для Gemini|Введите запрос|Ask Gemini|Enter a prompt') { break }
        }
    }
    if (-not $target) { throw 'Input Edit element not found in RootWebArea' }
    $script:EditCache[$key] = $target
    return $target
}

function Set-ClipboardRetry([string]$val) {
    for ($i = 0; $i -lt 5; $i++) {
        try {
            [System.Windows.Forms.Clipboard]::SetText($val)
            return
        } catch {
            if ($i -eq 4) { throw }
            Start-Sleep -Milliseconds 20
        }
    }
}

Write-JsonLine @{ ok = $true; ready = $true }

while ($null -ne ($line = [Console]::In.ReadLine())) {
    if ([string]::IsNullOrWhiteSpace($line)) { continue }
    $reqId = $null
    try {
        $req = $line | ConvertFrom-Json
        $reqId = $req.id
        $cmd = [string]$req.cmd
        if ($cmd -eq 'probe') {
            $visible = @(Get-Process | Where-Object { $_.MainWindowHandle -ne 0 -and $_.MainWindowTitle -ne '' }).Count
            $gpids = @((Get-Process Gemini -ErrorAction SilentlyContinue).Id)
            if (-not ('Win32UiaProbe' -as [type])) {
                Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
public static class Win32UiaProbe {
    public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr hWnd, StringBuilder sb, int maxCount);
    [DllImport("user32.dll")] public static extern int GetWindowTextLengthW(IntPtr hWnd);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetClassNameW(IntPtr hWnd, StringBuilder sb, int maxCount);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);
    public sealed class WinInfo {
        public long Hwnd;
        public int Pid;
        public string Title;
        public string ClassName;
    }
    public static List<WinInfo> ListVisible() {
        var result = new List<WinInfo>();
        EnumWindows((hWnd, lParam) => {
            if (!IsWindowVisible(hWnd)) return true;
            int len = GetWindowTextLengthW(hWnd);
            var titleSb = new StringBuilder(Math.Max(1, len + 1));
            if (len > 0) GetWindowTextW(hWnd, titleSb, titleSb.Capacity);
            var clsSb = new StringBuilder(256);
            GetClassNameW(hWnd, clsSb, clsSb.Capacity);
            uint pid;
            GetWindowThreadProcessId(hWnd, out pid);
            result.Add(new WinInfo { Hwnd = hWnd.ToInt64(), Pid = unchecked((int)pid), Title = titleSb.ToString(), ClassName = clsSb.ToString() });
            return true;
        }, IntPtr.Zero);
        return result;
    }
}
'@
            }
            $wins = [Win32UiaProbe]::ListVisible()
            $hwnd = 0
            $title = $null
            foreach ($w in $wins) {
                if ($gpids -contains $w.Pid -or ($w.Title -eq 'Gemini' -and $w.ClassName -match 'Chrome_WidgetWin')) {
                    if ($w.ClassName -match 'Chrome_WidgetWin' -or $hwnd -eq 0) {
                        $hwnd = [int64]$w.Hwnd
                        $title = [string]$w.Title
                        if ($w.ClassName -match 'Chrome_WidgetWin' -and $w.Title -ne '') { break }
                    }
                }
            }
            Write-JsonLine @{ ok = $true; id = $reqId; visible_window_count = $visible; gemini_hwnd = $hwnd; gemini_title = $title; gemini_pids = $gpids }
        }
        elseif ($cmd -eq 'read_title') {
            $doc = Get-RootWebArea ([int64]$req.hwnd) $true
            $name = if ($doc) { [string]$doc.Current.Name } else { '' }
            Write-JsonLine @{ ok = $true; id = $reqId; title = $name }
        }
        elseif ($cmd -eq 'open_chat') {
            $hwnd = [int64]$req.hwnd
            if (-not ('Win32UiaWin' -as [type])) {
                Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class Win32UiaWin {
    [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
}
'@
            }
            if ([Win32UiaWin]::IsIconic([IntPtr]$hwnd)) {
                [Win32UiaWin]::ShowWindow([IntPtr]$hwnd, 9) | Out-Null
                Start-Sleep -Milliseconds 150
            }
            $w = [System.Windows.Automation.AutomationElement]::FromHandle([IntPtr]$hwnd)
            $btns = $w.FindAll([System.Windows.Automation.TreeScope]::Descendants,
                (New-Object System.Windows.Automation.PropertyCondition(
                    [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
                    [System.Windows.Automation.ControlType]::Button)))
            foreach ($b in $btns) {
                if ($b.Current.Name -match 'Новый чат|New chat') {
                    $p = $b.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern)
                    $p.Invoke()
                    break
                }
            }
            $script:RootCache.Remove([string]$hwnd)
            $script:EditCache.Remove([string]$hwnd)
            $readyDeadline = [DateTime]::UtcNow.AddSeconds(10)
            $editReady = $false
            do {
                try {
                    $newEdit = Get-TargetEdit $hwnd
                    if ($newEdit.Current.IsEnabled) { $editReady = $true; break }
                } catch {
                    Start-Sleep -Milliseconds 100
                }
            } while ([DateTime]::UtcNow -lt $readyDeadline)
            if (-not $editReady) { throw 'New chat Edit was not ready within 10s' }
            Write-JsonLine @{ ok = $true; id = $reqId }
        }
        elseif ($cmd -eq 'submit') {
            $hwnd = [int64]$req.hwnd
            $target = Get-TargetEdit $hwnd
            $clicked = Invoke-EditCenterClick $target
            if (-not $clicked) {
                try { $target.SetFocus() } catch {}
            }
            Start-Sleep -Milliseconds 60
            [System.Windows.Forms.SendKeys]::SendWait('^a{BACKSPACE}')
            $textVal = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String([string]$req.b64))
            $inserted = $false
            try {
                $vp = $target.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern)
                $vp.SetValue($textVal)
                $inserted = $true
            } catch { $inserted = $false }
            $hadPrevText = $false
            $prevText = $null
            if (-not $inserted) {
                try {
                    if ([System.Windows.Forms.Clipboard]::ContainsText()) {
                        $prevText = [System.Windows.Forms.Clipboard]::GetText()
                        $hadPrevText = $true
                    }
                } catch {}
                try {
                    Set-ClipboardRetry $textVal
                    [System.Windows.Forms.SendKeys]::SendWait('+{INSERT}')
                    Start-Sleep -Milliseconds 80
                } finally {
                    if ($hadPrevText -and $null -ne $prevText) {
                        try { Set-ClipboardRetry $prevText } catch {}
                    }
                }
            }
            $sent = $false
            try {
                $sendHost = [System.Windows.Automation.AutomationElement]::FromHandle([IntPtr]$hwnd)
                $sendBtns = $sendHost.FindAll([System.Windows.Automation.TreeScope]::Descendants,
                    (New-Object System.Windows.Automation.PropertyCondition(
                        [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
                        [System.Windows.Automation.ControlType]::Button)))
                foreach ($b in $sendBtns) {
                    if ($b.Current.Name -match 'Отправить|Send') {
                        $inv = $b.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern)
                        $inv.Invoke()
                        $sent = $true
                        break
                    }
                }
            } catch { $sent = $false }
            if (-not $sent) {
                [System.Windows.Forms.SendKeys]::SendWait('{ENTER}')
            }
            $readOk = $false
            $remaining = ''
            for ($attempt = 0; $attempt -lt 6; $attempt++) {
                Start-Sleep -Milliseconds 100
                $readOk = $false
                try {
                    $vpLeft = $target.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern)
                    $remaining = [string]$vpLeft.Current.Value
                    $readOk = $true
                } catch {
                    try { $remaining = [string]$target.Current.Name } catch { $remaining = '' }
                }
                if (-not $remaining -or ($remaining.Trim() -ne $textVal.Trim())) { break }
            }
            if ($remaining -and ($remaining.Trim() -eq $textVal.Trim())) {
                [System.Windows.Forms.SendKeys]::SendWait('{ENTER}')
                for ($attempt2 = 0; $attempt2 -lt 4; $attempt2++) {
                    Start-Sleep -Milliseconds 100
                    $readOk = $false
                    try {
                        $vpLeft2 = $target.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern)
                        $remaining = [string]$vpLeft2.Current.Value
                        $readOk = $true
                    } catch {
                        try { $remaining = [string]$target.Current.Name } catch { $remaining = '' }
                    }
                    if (-not $remaining -or ($remaining.Trim() -ne $textVal.Trim())) { break }
                }
                if ($remaining -and ($remaining.Trim() -eq $textVal.Trim())) {
                    throw 'Edit was not cleared after Send'
                }
            }
            Write-JsonLine @{ ok = $true; id = $reqId; clear_verified = [bool]$readOk }
        }
        elseif ($cmd -eq 'edit_resubmit') {
            $hwnd = [int64]$req.hwnd
            $textVal = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String([string]$req.b64))
            $w = [System.Windows.Automation.AutomationElement]::FromHandle([IntPtr]$hwnd)
            $allBtns = $w.FindAll([System.Windows.Automation.TreeScope]::Descendants,
                (New-Object System.Windows.Automation.PropertyCondition(
                    [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
                    [System.Windows.Automation.ControlType]::Button)))
            $editBtn = $null
            foreach ($b in $allBtns) {
                $bName = [string]$b.Current.Name
                if ($b.Current.IsEnabled -and $bName -and ($bName -match 'Изменить(?:\s+запрос|\s+текст.*)?|Редактировать.*|^Edit(?:\s+prompt|\s+text)?$')) {
                    $editBtn = $b
                }
            }
            if (-not $editBtn) {
                Write-JsonLine @{ ok = $true; id = $reqId; edited_in_place = $false }
            } else {
                try {
                    $inv = $editBtn.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern)
                    $inv.Invoke()
                } catch {
                    Invoke-EditCenterClick $editBtn | Out-Null
                }
                Start-Sleep -Milliseconds 180
                $editCond = New-Object System.Windows.Automation.PropertyCondition(
                    [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
                    [System.Windows.Automation.ControlType]::Edit)
                $edits = $w.FindAll([System.Windows.Automation.TreeScope]::Descendants, $editCond)
                $targetEdit = $null
                foreach ($e in $edits) {
                    if ($e.Current.IsEnabled) {
                        $eName = [string]$e.Current.Name
                        if ($eName -notmatch 'Спросить Gemini|Введите запрос для Gemini|Введите запрос|Ask Gemini|Enter a prompt') {
                            $targetEdit = $e
                        }
                    }
                }
                if (-not $targetEdit) { $targetEdit = Get-TargetEdit $hwnd }
                $clickedEdit = Invoke-EditCenterClick $targetEdit
                if (-not $clickedEdit) {
                    try { $targetEdit.SetFocus() } catch {}
                }
                Start-Sleep -Milliseconds 60
                # Always trigger real keyboard input (end + space) so Angular/Material enables the Update button.
                $existingVal = ''
                try {
                    $vpCheck = $targetEdit.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern)
                    $existingVal = [string]$vpCheck.Current.Value
                } catch {}
                if ($existingVal -and $textVal.StartsWith($existingVal.TrimEnd())) {
                    [System.Windows.Forms.SendKeys]::SendWait('^{END} ')
                    Start-Sleep -Milliseconds 120
                } else {
                    [System.Windows.Forms.SendKeys]::SendWait('^a{BACKSPACE}')
                    $hadPrevText = $false
                    $prevText = $null
                    try {
                        if ([System.Windows.Forms.Clipboard]::ContainsText()) {
                            $prevText = [System.Windows.Forms.Clipboard]::GetText()
                            $hadPrevText = $true
                        }
                    } catch {}
                    try {
                        Set-ClipboardRetry $textVal.TrimEnd()
                        [System.Windows.Forms.SendKeys]::SendWait('+{INSERT}')
                        Start-Sleep -Milliseconds 80
                        [System.Windows.Forms.SendKeys]::SendWait(' ')
                        Start-Sleep -Milliseconds 120
                    } finally {
                        if ($hadPrevText -and $null -ne $prevText) {
                            try { Set-ClipboardRetry $prevText } catch {}
                        }
                    }
                }
                $updated = $false
                $afterBtns = $w.FindAll([System.Windows.Automation.TreeScope]::Descendants,
                    (New-Object System.Windows.Automation.PropertyCondition(
                        [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
                        [System.Windows.Automation.ControlType]::Button)))
                foreach ($ub in $afterBtns) {
                    $uName = [string]$ub.Current.Name
                    if ($ub.Current.IsEnabled -and $uName -and ($uName -match '^Обновить|^Update|Отправить|Send')) {
                        try {
                            $uInv = $ub.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern)
                            $uInv.Invoke()
                            $updated = $true
                            break
                        } catch {
                            if (Invoke-EditCenterClick $ub) {
                                $updated = $true
                                break
                            }
                        }
                    }
                }
                if (-not $updated) {
                    [System.Windows.Forms.SendKeys]::SendWait('{ENTER}')
                }
                Write-JsonLine @{ ok = $true; id = $reqId; edited_in_place = $true }
            }
        }
        elseif ($cmd -eq 'read_reply') {
            $hwnd64 = [int64]$req.hwnd
            $doc = $null
            $arr = New-Object System.Collections.Generic.List[string]
            for ($pass = 0; $pass -lt 2; $pass++) {
                $doc = Get-RootWebArea $hwnd64 ($pass -gt 0)
                if (-not $doc) { continue }
                $cacheReq = New-Object System.Windows.Automation.CacheRequest
                $cacheReq.Add([System.Windows.Automation.AutomationElement]::NameProperty)
                $cacheReq.TreeScope = [System.Windows.Automation.TreeScope]::Element
                $cacheReq.Push()
                try {
                    $texts = $doc.FindAll([System.Windows.Automation.TreeScope]::Descendants,
                        (New-Object System.Windows.Automation.PropertyCondition(
                            [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
                            [System.Windows.Automation.ControlType]::Text)))
                } finally {
                    $cacheReq.Pop()
                }
                $arr.Clear()
                $totalTexts = if ($texts) { [int]$texts.Count } else { 0 }
                $editCheckStart = [Math]::Max(0, $totalTexts - 32)
                for ($ti = 0; $ti -lt $totalTexts; $ti++) {
                    $t = $texts[$ti]
                    $name = [string]$t.Cached.Name
                    if (-not $name -or $name.Trim().Length -eq 0) { continue }
                    if ($ti -ge $editCheckStart -and (Test-InsideEdit $t)) { continue }
                    $arr.Add($name)
                }
                if ($arr.Count -gt 0) { break }
            }
            if (-not $doc) {
                Write-JsonLine @{ ok = $true; id = $reqId; items = @() }
            } else {
                $hasStop = $false
                try {
                    $docBtns = $doc.FindAll([System.Windows.Automation.TreeScope]::Descendants,
                        (New-Object System.Windows.Automation.PropertyCondition(
                            [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
                            [System.Windows.Automation.ControlType]::Button)))
                    foreach ($db in $docBtns) {
                        if (-not $db.Current.IsEnabled -or $db.Current.IsOffscreen) { continue }
                        $bName = [string]$db.Current.Name
                        if ($bName -and $bName -match 'Остановить\s+генерацию|Остановить\s+ответ|^Остановить$|^Stop(?:\s+generating|\s+response)?$') {
                            $hasStop = $true
                            break
                        }
                    }
                } catch {}
                Write-JsonLine @{ ok = $true; id = $reqId; items = @($arr); generating = [bool]$hasStop }
            }
        }
        else {
            Write-JsonLine @{ ok = $false; id = $reqId; error = "Unknown UIA worker command: $cmd" }
        }
    } catch {
        Write-JsonLine @{ ok = $false; id = $reqId; error = $_.Exception.Message }
    }
}
"""


class _PersistentUIAWorker:
    """Single-process STA PowerShell worker speaking NDJSON over stdin/stdout."""

    def __init__(self, ps_exe: str = "powershell") -> None:
        self.ps_exe = ps_exe
        self._lock = threading.Lock()
        self._proc: subprocess.Popen[str] | None = None
        self._queue: queue.Queue[str | None] | None = None
        self._reader_thread: threading.Thread | None = None
        self._stderr_thread: threading.Thread | None = None
        self._stderr_tail: deque[str] = deque(maxlen=25)
        self._next_req_id: int = 0
        self._last_call_ts: float = time.monotonic()
        self._call_active: int = 0
        self._script_path: Path | None = None
        atexit.register(self.close)

    @staticmethod
    def _encode_script(script: str) -> str:
        return base64.b64encode(script.encode("utf-16le")).decode("ascii")

    @staticmethod
    def _write_temp_ps_script(script: str, *, prefix: str = "gemini_uia_") -> Path:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8-sig",
            suffix=".ps1",
            prefix=prefix,
            delete=False,
        ) as tf:
            tf.write(script)
            return Path(tf.name)

    @staticmethod
    def _unlink_quietly(path: Path | None) -> None:
        if path is not None:
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass

    def _stderr_suffix(self) -> str:
        if not self._stderr_tail:
            return ""
        return " | stderr: " + " ; ".join(self._stderr_tail)

    def _start_locked(self) -> None:
        self._stderr_tail.clear()
        self._next_req_id = 0
        # Write UTF-8 BOM script file instead of -EncodedCommand to stay well
        # below Windows CreateProcessW 32,767-char limit while keeping Cyrillic literals intact.
        try:
            script_path = self._write_temp_ps_script(_PERSISTENT_UIA_WORKER_PS, prefix="gemini_uia_worker_")
            self._script_path = script_path
            self._proc = subprocess.Popen(
                [
                    self.ps_exe,
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-STA",
                    "-File",
                    str(script_path),
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
            )
        except OSError as exc:
            self._close_locked()
            raise UIAdapterError(f"Failed to start persistent UIA worker: {exc}") from exc
        q: queue.Queue[str | None] = queue.Queue()
        self._queue = q
        proc = self._proc
        stderr_tail = self._stderr_tail

        def _reader() -> None:
            try:
                assert proc.stdout is not None
                for raw_line in proc.stdout:
                    q.put(raw_line)
            except Exception:
                pass
            finally:
                q.put(None)

        def _stderr_reader() -> None:
            try:
                if proc.stderr is None:
                    return
                for raw_err in proc.stderr:
                    cleaned = raw_err.strip()
                    if cleaned:
                        stderr_tail.append(cleaned[:240])
            except Exception:
                pass

        self._reader_thread = threading.Thread(target=_reader, name="uia-worker-stdout", daemon=True)
        self._stderr_thread = threading.Thread(target=_stderr_reader, name="uia-worker-stderr", daemon=True)
        self._reader_thread.start()
        self._stderr_thread.start()

        try:
            ready_line = q.get(timeout=15.0)
        except queue.Empty as exc:
            tail = self._stderr_suffix()
            self._close_locked()
            raise UITimeoutError(f"Persistent UIA worker startup timed out{tail}") from exc
        if ready_line is None:
            tail = self._stderr_suffix()
            self._close_locked()
            raise UIAdapterError(f"Persistent UIA worker exited during startup{tail}")
        try:
            ready = json.loads(ready_line)
        except Exception as exc:
            tail = self._stderr_suffix()
            self._close_locked()
            raise UIAdapterError(f"Invalid UIA worker startup payload: {ready_line[:200]}{tail}") from exc
        if not ready.get("ok"):
            tail = self._stderr_suffix()
            self._close_locked()
            raise UIAdapterError(str(ready.get("error") or f"Persistent UIA worker startup failed{tail}"))

    def _close_locked(self) -> None:
        proc = self._proc
        reader = self._reader_thread
        err_reader = self._stderr_thread
        script_path = self._script_path
        self._proc = None
        self._queue = None
        self._reader_thread = None
        self._stderr_thread = None
        self._script_path = None
        try:
            if proc is not None:
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    try:
                        if stream is not None:
                            stream.close()
                    except Exception:
                        pass
                try:
                    if proc.poll() is None:
                        proc.kill()
                        try:
                            proc.wait(timeout=2.0)
                        except subprocess.TimeoutExpired:
                            try:
                                proc.kill()
                            except Exception:
                                pass
                except Exception:
                    pass
                for th in (reader, err_reader):
                    if th is not None and th.is_alive():
                        th.join(timeout=0.25)
        finally:
            self._unlink_quietly(script_path)

    def close(self) -> None:
        with self._lock:
            self._close_locked()

    def maybe_reap_idle(self, idle_ttl_s: float = 180.0, ui_lock_path: str | Path | None = None) -> bool:
        """Stop the worker when it is idle, no call is active, and ui_input.lock is absent."""
        lock_file = Path(ui_lock_path) if ui_lock_path else None
        with self._lock:
            if self._call_active > 0:
                return False
            if lock_file is not None and lock_file.exists():
                return False
            if self._proc is None or self._proc.poll() is not None:
                return False
            if (time.monotonic() - self._last_call_ts) < float(idle_ttl_s):
                return False
            self._close_locked()
            return True

    def call(self, payload: dict[str, Any], *, timeout_s: float = 20.0) -> dict[str, Any]:
        with self._lock:
            self._call_active += 1
            self._last_call_ts = time.monotonic()
            try:
                if self._proc is None or self._proc.poll() is not None or self._queue is None:
                    self._close_locked()
                    self._start_locked()
                assert self._proc is not None and self._proc.stdin is not None and self._queue is not None
                self._next_req_id += 1
                req_id = self._next_req_id
                framed = {**payload, "id": req_id}
                try:
                    self._proc.stdin.write(json.dumps(framed, ensure_ascii=False) + "\n")
                    self._proc.stdin.flush()
                except Exception as exc:
                    tail = self._stderr_suffix()
                    self._close_locked()
                    raise UIAdapterError(f"Persistent UIA worker write failed: {exc}{tail}") from exc

                try:
                    line = self._queue.get(timeout=timeout_s)
                except queue.Empty as exc:
                    tail = self._stderr_suffix()
                    self._close_locked()
                    raise UITimeoutError(f"Persistent UIA worker timed out after {timeout_s:.1f}s{tail}") from exc

                if line is None:
                    tail = self._stderr_suffix()
                    self._close_locked()
                    raise UIAdapterError(f"Persistent UIA worker exited unexpectedly{tail}")
                try:
                    resp = json.loads(line)
                except Exception as exc:
                    tail = self._stderr_suffix()
                    self._close_locked()
                    raise UIAdapterError(f"Invalid NDJSON response from UIA worker: {line[:200]}{tail}") from exc
                if not isinstance(resp, dict) or resp.get("id") != req_id:
                    got_id = resp.get("id") if isinstance(resp, dict) else None
                    self._close_locked()
                    raise UIAdapterError(f"UIA worker NDJSON request-id mismatch: expected {req_id}, got {got_id!r}")
                if not resp.get("ok"):
                    raise UIAdapterError(str(resp.get("error") or "UIA worker command failed"))
                return resp
            finally:
                self._call_active = max(0, self._call_active - 1)
                self._last_call_ts = time.monotonic()


class Win32UIADriver:
    """Interactive Windows UI Automation driver backed by a persistent STA PowerShell worker."""

    def __init__(self, *, app_exe: str | None = None, ps_exe: str = "powershell") -> None:
        local = Path(os.environ.get("LOCALAPPDATA") or "")
        self.app_exe = app_exe or _discover_gemini_exe(local)
        self._worker = _PersistentUIAWorker(ps_exe=ps_exe)
        self._last_start_marker: str = ""
        self._last_end_marker: str = ""
        self._last_prompt_lines: frozenset[str] = frozenset()
        self._last_generating: bool = False

    def close(self) -> None:
        self._worker.close()

    def maybe_reap_idle(self, idle_ttl_s: float = 180.0, ui_lock_path: str | Path | None = None) -> bool:
        return self._worker.maybe_reap_idle(idle_ttl_s, ui_lock_path=ui_lock_path)

    def _run_ps(self, script: str, *, timeout_s: float = 15.0) -> str:
        """One-shot PowerShell helper. Kept for the 20261114 timeout regression."""
        full_script = (
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n"
            "[Console]::InputEncoding = [System.Text.Encoding]::UTF8\n"
            + script
        )
        encoded = base64.b64encode(full_script.encode("utf-16le")).decode("ascii")
        tmp_ps: Path | None = None
        try:
            if len(encoded) > 16000:
                tmp_ps = _PersistentUIAWorker._write_temp_ps_script(full_script, prefix="gemini_uia_oneshot_")
                cmd = [
                    "powershell",
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-STA",
                    "-File",
                    str(tmp_ps),
                ]
            else:
                cmd = ["powershell", "-NoProfile", "-NonInteractive", "-STA", "-EncodedCommand", encoded]
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_s,
            )
        except subprocess.TimeoutExpired as exc:
            raise UITimeoutError(f"PowerShell UIA command timed out after {timeout_s:.1f}s") from exc
        except OSError as exc:
            raise UIAdapterError(f"PowerShell UIA command failed to launch: {exc}") from exc
        finally:
            _PersistentUIAWorker._unlink_quietly(tmp_ps)
        if proc.returncode != 0:
            raise UIAdapterError(proc.stderr.strip() or f"PowerShell UIA command failed ({proc.returncode})")
        return proc.stdout.strip()

    def probe_session(self) -> DesktopSessionProbe:
        data = self._worker.call({"cmd": "probe"}, timeout_s=15.0)
        return DesktopSessionProbe(
            visible_window_count=int(data.get("visible_window_count") or 0),
            gemini_hwnd=int(data.get("gemini_hwnd") or 0),
            gemini_title=data.get("gemini_title"),
            gemini_pids=tuple(int(p) for p in (data.get("gemini_pids") or [])),
        )

    def try_activate_gemini(self) -> None:
        if Path(self.app_exe).exists():
            subprocess.Popen([self.app_exe])

    def focus_window(self, hwnd: int) -> bool:
        if os.name == "nt":
            return _win32_focus_hwnd(int(hwnd))
        return False

    def is_window_focused(self, hwnd: int) -> bool:
        if os.name == "nt" and int(hwnd) > 0:
            return _win32_get_foreground_hwnd() == int(hwnd)
        return False

    def read_chat_title(self, hwnd: int) -> str:
        data = self._worker.call({"cmd": "read_title", "hwnd": int(hwnd)}, timeout_s=15.0)
        return str(data.get("title") or "").strip()

    def open_or_select_chat(self, hwnd: int, title_prefix: str) -> str:
        if os.name == "nt":
            _win32_focus_hwnd(int(hwnd))
        cur = self.read_chat_title(hwnd)
        if title_prefix in cur:
            return cur
        self._worker.call({"cmd": "open_chat", "hwnd": int(hwnd)}, timeout_s=20.0)
        return self.read_chat_title(hwnd)

    def submit_prompt(self, hwnd: int, text: str) -> bool | None:
        lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
        self._last_start_marker = lines[0][:64] if lines else ""
        self._last_end_marker = lines[-1][:64] if lines else ""
        self._last_prompt_lines = frozenset(lines)
        b64 = base64.b64encode(text.encode("utf-8")).decode("ascii")
        self._last_generating = False
        res = self._worker.call({"cmd": "submit", "hwnd": int(hwnd), "b64": b64}, timeout_s=25.0)
        return bool(res.get("clear_verified", False)) if isinstance(res, dict) else False

    def edit_and_resubmit_prompt(self, hwnd: int, text: str) -> bool:
        """Edit last Gemini prompt (typically adding a trailing space) and click Update."""
        lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
        self._last_start_marker = lines[0][:64] if lines else ""
        self._last_end_marker = lines[-1][:64] if lines else ""
        self._last_prompt_lines = frozenset(lines)
        b64 = base64.b64encode(text.encode("utf-8")).decode("ascii")
        self._last_generating = False
        res = self._worker.call({"cmd": "edit_resubmit", "hwnd": int(hwnd), "b64": b64}, timeout_s=25.0)
        if isinstance(res, dict) and res.get("edited_in_place"):
            return True
        self.submit_prompt(hwnd, text)
        return False

    def read_latest_reply(self, hwnd: int, *, use_markers: bool = True) -> str:
        data = self._worker.call({"cmd": "read_reply", "hwnd": int(hwnd)}, timeout_s=25.0)
        items = data.get("items") or []
        if not isinstance(items, list):
            items = [str(items)]
        str_items = [str(x) for x in items]
        has_stop = bool(data["generating"]) if "generating" in data else None
        if use_markers:
            reply, is_gen = _extract_reply_state(
                str_items,
                start_marker=self._last_start_marker,
                end_marker=self._last_end_marker,
                prompt_lines=self._last_prompt_lines,
                has_stop=has_stop,
            )
        else:
            reply, is_gen = _extract_last_assistant_reply(str_items, has_stop=has_stop)
        self._last_generating = bool(is_gen or bool(has_stop))
        return reply

    def is_reply_generating(self) -> bool:
        return bool(getattr(self, "_last_generating", False))


class GeminiDesktopUIAdapter:
    """Single-owner 4-step UIA adapter for Gemini Desktop -> HandoffAdapter -> Agent Mesh."""

    def __init__(
        self,
        handoff_adapter: HandoffAdapter,
        state_dir: str | Path,
        *,
        driver: DesktopUIDriver | None = None,
        activation_wait_s: float = 5.0,
        lease_stale_s: float = 300.0,
    ) -> None:
        self.adapter = handoff_adapter
        self.state_dir = Path(state_dir).resolve()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.lock_path = self.state_dir / "ui_input.lock"
        self.driver: DesktopUIDriver = driver or Win32UIADriver()
        self.activation_wait_s = float(activation_wait_s)
        self.lease_stale_s = float(lease_stale_s)

    def _reap_idle_worker_if_unlocked(self) -> None:
        if self.lock_path.exists():
            return
        reap = getattr(self.driver, "maybe_reap_idle", None)
        if callable(reap):
            reap(ui_lock_path=self.lock_path)

    @contextmanager
    def acquire_input_lease(self, owner_tag: str = "desktop_ui") -> Iterator[None]:
        now = time.time()
        self._reap_idle_worker_if_unlocked()
        if self.lock_path.exists():
            try:
                existing = json.loads(self.lock_path.read_text(encoding="utf-8"))
                ts = float(existing.get("acquired_at") or 0.0) if isinstance(existing, dict) else 0.0
                owner_live = _lock_owner_is_live(existing)
                if owner_live and (now - ts) < self.lease_stale_s:
                    owner = existing.get("owner") if isinstance(existing, dict) else None
                    raise UILeaseBusyError(f"ui_input.lock held by {owner}")
                self.lock_path.unlink(missing_ok=True)
            except UILeaseBusyError:
                raise
            except (ValueError, OSError):
                try:
                    mtime = self.lock_path.stat().st_mtime
                except OSError:
                    mtime = 0.0
                if mtime and (now - mtime) < min(2.0, self.lease_stale_s):
                    raise UILeaseBusyError("ui_input.lock is being initialized by another controller")
                if mtime and (now - mtime) >= self.lease_stale_s:
                    self.lock_path.unlink(missing_ok=True)
        lease_token = secrets.token_hex(8)
        fd = None
        try:
            fd = os.open(str(self.lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.write(
                fd,
                json.dumps(
                    {
                        "pid": os.getpid(),
                        "owner": owner_tag,
                        "acquired_at": now,
                        "create_time": _process_create_time(os.getpid()),
                        "lease_token": lease_token,
                    }
                ).encode("utf-8"),
            )
            os.close(fd)
            fd = None
        except FileExistsError as exc:
            raise UILeaseBusyError("ui_input.lock already held by another controller") from exc
        finally:
            if fd is not None:
                os.close(fd)
        try:
            yield
        finally:
            try:
                cur = json.loads(self.lock_path.read_text(encoding="utf-8"))
            except Exception:
                cur = None
            if isinstance(cur, dict) and cur.get("lease_token") == lease_token:
                self.lock_path.unlink(missing_ok=True)

    def ensure_window_ready(self) -> int:
        probe = self.driver.probe_session()
        if probe.visible_window_count == 0 and probe.gemini_hwnd == 0:
            raise UINonInteractiveDesktopError(
                "NON_INTERACTIVE_DESKTOP: 0 visible windows observed; run Track B from interactive WinSta0 desktop"
            )
        if probe.gemini_hwnd > 0:
            return probe.gemini_hwnd

        self.driver.try_activate_gemini()
        deadline = time.monotonic() + self.activation_wait_s
        while time.monotonic() < deadline:
            time.sleep(0.2)
            probe = self.driver.probe_session()
            if probe.gemini_hwnd > 0:
                return probe.gemini_hwnd
        raise UIWindowNotVisibleError("WINDOW_NOT_VISIBLE: Gemini.exe window did not surface within timeout")

    def ensure_test_chat(self, hwnd: int, title_prefix: str = DEFAULT_CHAT_PREFIX) -> str:
        return self.driver.open_or_select_chat(hwnd, title_prefix)

    def submit_prompt_text(self, hwnd: int, text: str) -> bool | None:
        assert_safe_for_ui(text)
        if not self.driver.focus_window(hwnd):
            raise UIUserInterruptedError("USER_INPUT_INTERRUPTED: unable to focus Gemini window")
        if not self.driver.is_window_focused(hwnd):
            raise UIUserInterruptedError("USER_INPUT_INTERRUPTED: user or OS stole window focus before submit")
        return self.driver.submit_prompt(hwnd, text)

    def _read_latest_reply_unmarked(self, hwnd: int) -> str:
        read_fn = self.driver.read_latest_reply
        supports_use_markers = False
        try:
            sig = inspect.signature(read_fn)
            supports_use_markers = "use_markers" in sig.parameters or any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
            )
        except (TypeError, ValueError):
            supports_use_markers = False
        return str((read_fn(hwnd, use_markers=False) if supports_use_markers else read_fn(hwnd)) or "")

    def _fallback_unmarked_reply(
        self,
        hwnd: int,
        *,
        previous_text: str,
        gen_probe: Any,
        initial_title: str | None = None,
        prompt: str = "",
        strict_correlation: bool = False,
    ) -> str | None:
        fallback = self._read_latest_reply_unmarked(hwnd).strip()
        fallback_gen = bool(gen_probe()) if callable(gen_probe) else False
        if not fallback or fallback == previous_text or _is_gemini_refusal_reply(fallback) or fallback_gen:
            if strict_correlation and previous_text and fallback == previous_text:
                raise UIStaleContextError(
                    "UI_STALE_CONTEXT: fallback reply matches previous turn text"
                )
            return None
        if previous_text and strict_correlation:
            start_marker = str(getattr(self.driver, "_last_start_marker", "") or "").strip()
            title_changed = False
            if initial_title is not None:
                try:
                    cur_title = str(self.driver.read_chat_title(hwnd) or "").strip()
                    title_changed = bool(cur_title and cur_title != initial_title.strip())
                except Exception:
                    title_changed = False
            prompt_prefix = (prompt.strip().splitlines()[0][:32] if (prompt or "").strip() else "")
            marker_ok = bool(start_marker) or (bool(prompt_prefix) and prompt_prefix in fallback)
            if not marker_ok and not title_changed:
                raise UIStaleContextError(
                    "UI_STALE_CONTEXT: cannot correlate unmarked Gemini reply with submitted prompt"
                )
        return fallback

    def poll_reply(
        self,
        hwnd: int,
        *,
        timeout_s: float = 30.0,
        stable_ms: int = 1500,
        previous_text: str = "",
        stall_timeout_s: float = 45.0,
        require_focus: bool = True,
        initial_title: str | None = None,
        prompt: str = "",
        strict_correlation: bool = False,
    ) -> str:
        timeout_val = max(0.2, float(timeout_s))
        deadline = time.monotonic() + timeout_val
        if stall_timeout_s == 45.0 and timeout_val > 45.0:
            effective_stall = max(45.0, min(timeout_val * 0.8, 120.0))
        else:
            effective_stall = float(stall_timeout_s)
        stall_limit = max(0.05, effective_stall)
        if require_focus and not self.driver.is_window_focused(hwnd):
            raise UIUserInterruptedError("USER_INPUT_INTERRUPTED: window focus lost during submit")
        last_seen = previous_text
        last_change = time.monotonic()
        stable_s = max(0.05, float(stable_ms) / 1000.0)
        gen_probe = getattr(self.driver, "is_reply_generating", None)
        while time.monotonic() < deadline:
            cur = self.driver.read_latest_reply(hwnd)
            still_generating = bool(gen_probe()) if callable(gen_probe) else False
            now = time.monotonic()
            if cur and cur != last_seen:
                last_seen = cur
                last_change = now
            elif still_generating:
                last_change = now
            elif last_seen and last_seen != previous_text and (now - last_change) >= stable_s:
                return last_seen
            elif (now - last_change) >= stall_limit and not still_generating:
                if not last_seen or last_seen == previous_text:
                    recovered = self._fallback_unmarked_reply(
                        hwnd,
                        previous_text=previous_text,
                        gen_probe=gen_probe,
                        initial_title=initial_title,
                        prompt=prompt,
                        strict_correlation=strict_correlation,
                    )
                    if recovered is not None:
                        return recovered
                raise UITimeoutError("UI_REPLY_TIMEOUT: Gemini reply stalled before timeout")
            time.sleep(min(0.15, stable_s / 3.0))
        recovered = self._fallback_unmarked_reply(
            hwnd,
            previous_text=previous_text,
            gen_probe=gen_probe,
            initial_title=initial_title,
            prompt=prompt,
            strict_correlation=strict_correlation,
        )
        if recovered is not None:
            return recovered
        raise UITimeoutError("UI_REPLY_TIMEOUT: Gemini reply did not stabilize before timeout")

    def post_mesh_receipt(self, hwnd: int, receipt: dict[str, Any]) -> dict[str, Any]:
        safe_receipt = redact_secrets(
            {
                "ingress_handoff_id": receipt.get("ingress_handoff_id"),
                "mesh_task_id": receipt.get("mesh_task_id"),
                "status": receipt.get("status"),
                "cleanup_state": receipt.get("cleanup_state"),
                "stop_confirmed": receipt.get("stop_confirmed"),
                "result": receipt.get("result"),
                "error_cause": receipt.get("error_cause"),
            }
        )
        msg = json.dumps(safe_receipt, ensure_ascii=False)
        self.submit_prompt_text(hwnd, f"[AGENT-MESH RECEIPT] {msg}")
        return safe_receipt

    def run_ui_roundtrip(
        self,
        *,
        workspace_id: str,
        idempotency_key: str,
        gemini_prompt: str,
        agent: str = "agy",
        cwd: str | Path | None = None,
        exec_argv: tuple[str, ...] | None = None,
        title_prefix: str = DEFAULT_CHAT_PREFIX,
        reply_timeout_s: float = 15.0,
        stable_ms: int = 200,
    ) -> dict[str, Any]:
        assert_safe_for_ui(gemini_prompt)
        with self.acquire_input_lease(owner_tag=workspace_id):
            hwnd = self.ensure_window_ready()
            chat_title = self.ensure_test_chat(hwnd, title_prefix)
            prev_reply = self.driver.read_latest_reply(hwnd)
            self.submit_prompt_text(hwnd, gemini_prompt)
            stall_s = max(45.0, min(float(reply_timeout_s) * 0.8, 100.0))
            gemini_reply = self.poll_reply(
                hwnd,
                timeout_s=reply_timeout_s,
                stable_ms=stable_ms,
                previous_text=prev_reply,
                stall_timeout_s=stall_s,
            )
            assert_safe_for_ui(gemini_reply)

            req = HandoffRequest(
                idempotency_key=idempotency_key,
                workspace_id=workspace_id,
                source_surface="desktop_ui",
                agent=agent,
                prompt=gemini_reply,
                cwd=cwd,
                browser_conversation_id=chat_title or f"desktop-hwnd-{hwnd}",
                exec_argv=exec_argv,
            )
            receipt = self.adapter.submit_handoff(req, wait=True)
            posted = self.post_mesh_receipt(hwnd, receipt)
            return {
                "hwnd": hwnd,
                "chat_title": chat_title,
                "gemini_reply": gemini_reply,
                "mesh_receipt": receipt,
                "posted_receipt": posted,
            }

    @staticmethod
    def _is_not_ready_error(exc: Exception) -> bool:
        msg = str(exc).lower()
        return "not ready" in msg or "edit element not found" in msg

    def _submit_with_new_chat_fallback(
        self,
        hwnd: int,
        *,
        prompt: str,
        title_prefix: str,
        new_chat: bool,
    ) -> tuple[str, str, str, bool | None]:
        """Try open/submit once; on 'not ready', retry once on active chat with trailing space."""
        try:
            self.driver.focus_window(hwnd)
            if new_chat:
                chat_title = self.ensure_test_chat(hwnd, title_prefix)
            else:
                chat_title = self.driver.read_chat_title(hwnd)
            prev_reply = self.driver.read_latest_reply(hwnd)
            clear_verified = self.submit_prompt_text(hwnd, prompt)
            return prompt, chat_title, prev_reply, clear_verified
        except UIAdapterError as exc:
            if not self._is_not_ready_error(exc):
                raise
            retry_prompt = prompt if prompt.endswith(" ") else (prompt + " ")
            self.driver.focus_window(hwnd)
            time.sleep(0.3)
            chat_title = self.driver.read_chat_title(hwnd)
            prev_reply = self.driver.read_latest_reply(hwnd)
            clear_verified = self.submit_prompt_text(hwnd, retry_prompt)
            return retry_prompt, chat_title, prev_reply, clear_verified

    def ask_desktop_chat(
        self,
        *,
        workspace_id: str,
        prompt: str,
        title_prefix: str = DEFAULT_CHAT_PREFIX,
        new_chat: bool = False,
        reply_timeout_s: float = 90.0,
        stable_ms: int = 2500,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        """Submit a prompt to the interactive Gemini.exe window and return Gemini's stabilized reply."""
        if not isinstance(prompt, str) or not prompt.strip():
            raise UIAdapterError("prompt must be a non-empty string")
        assert_safe_for_ui(prompt)
        req_id = request_id or f"req_{secrets.token_hex(8)}"
        turn_id = f"turn_{secrets.token_hex(6)}"
        with self.acquire_input_lease(owner_tag=workspace_id):
            hwnd = self.ensure_window_ready()
            used_prompt, chat_title, prev_reply, clear_verified = self._submit_with_new_chat_fallback(
                hwnd,
                prompt=prompt,
                title_prefix=title_prefix,
                new_chat=new_chat,
            )
            stall_s = max(45.0, min(float(reply_timeout_s) * 0.8, 100.0))
            reply = self.poll_reply(
                hwnd,
                timeout_s=reply_timeout_s,
                stable_ms=stable_ms,
                previous_text=prev_reply,
                stall_timeout_s=stall_s,
                initial_title=chat_title,
                prompt=used_prompt,
                strict_correlation=True,
            )
            retried_on_refusal = False
            if _is_gemini_refusal_reply(reply):
                retry_prompt = used_prompt + " "
                if not self.driver.focus_window(hwnd):
                    raise UIUserInterruptedError("USER_INPUT_INTERRUPTED: unable to focus Gemini window on retry")
                edit_fn = getattr(self.driver, "edit_and_resubmit_prompt", None)
                if callable(edit_fn):
                    edit_fn(hwnd, retry_prompt)
                else:
                    self.submit_prompt_text(hwnd, retry_prompt)
                reply = self.poll_reply(
                    hwnd,
                    timeout_s=reply_timeout_s,
                    stable_ms=stable_ms,
                    previous_text=reply,
                    stall_timeout_s=stall_s,
                    initial_title=chat_title,
                    prompt=retry_prompt,
                    strict_correlation=True,
                )
                retried_on_refusal = True
            correlation_verified = bool(reply) and (reply != prev_reply)
            out: dict[str, Any] = {
                "ok": True,
                "hwnd": hwnd,
                "chat_title": chat_title,
                "reply": reply,
                "request_id": req_id,
                "turn_id": turn_id,
                "prompt_sha256": _sha256_text(used_prompt),
                "prev_reply_sha256": _sha256_text(prev_reply),
                "response_sha256": _sha256_text(reply),
                "correlation_verified": correlation_verified,
            }
            if retried_on_refusal:
                out["retried_on_refusal"] = True
            if isinstance(clear_verified, bool):
                out["clear_verified"] = clear_verified
            return redact_secrets(out)

    def submit_desktop_chat(
        self,
        *,
        workspace_id: str,
        prompt: str,
        title_prefix: str = DEFAULT_CHAT_PREFIX,
        new_chat: bool = False,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        """Submit prompt under a short input lease and release immediately for async polling."""
        if not isinstance(prompt, str) or not prompt.strip():
            raise UIAdapterError("prompt must be a non-empty string")
        assert_safe_for_ui(prompt)
        req_id = request_id or f"req_{secrets.token_hex(8)}"
        turn_id = f"turn_{secrets.token_hex(6)}"
        with self.acquire_input_lease(owner_tag=workspace_id):
            hwnd = self.ensure_window_ready()
            used_prompt, chat_title, prev_reply, clear_verified = self._submit_with_new_chat_fallback(
                hwnd,
                prompt=prompt,
                title_prefix=title_prefix,
                new_chat=new_chat,
            )
        return {
            "hwnd": hwnd,
            "chat_title": chat_title,
            "prev_reply": prev_reply,
            "clear_verified": clear_verified,
            "request_id": req_id,
            "turn_id": turn_id,
            "prompt_sha256": _sha256_text(used_prompt),
            "prev_reply_sha256": _sha256_text(prev_reply),
        }

    def await_desktop_chat_reply(
        self,
        *,
        workspace_id: str,
        hwnd: int,
        chat_title: str,
        prev_reply: str,
        prompt: str,
        reply_timeout_s: float = 180.0,
        stable_ms: int = 2500,
        clear_verified: bool | None = None,
        request_id: str | None = None,
        turn_id: str | None = None,
        prompt_sha256: str | None = None,
        prev_reply_sha256: str | None = None,
    ) -> dict[str, Any]:
        """Poll for reply completion without holding the UI input lease."""
        req_id = request_id or f"req_{secrets.token_hex(8)}"
        eff_turn_id = turn_id or f"turn_{secrets.token_hex(6)}"
        eff_prompt_sha = prompt_sha256 or _sha256_text(prompt)
        eff_prev_sha = prev_reply_sha256 if prev_reply_sha256 is not None else _sha256_text(prev_reply)
        stall_s = max(45.0, min(float(reply_timeout_s) * 0.85, 180.0))
        reply = self.poll_reply(
            hwnd,
            timeout_s=reply_timeout_s,
            stable_ms=stable_ms,
            previous_text=prev_reply,
            stall_timeout_s=stall_s,
            require_focus=False,
            initial_title=chat_title,
            prompt=prompt,
            strict_correlation=True,
        )
        retried_on_refusal = False
        if _is_gemini_refusal_reply(reply):
            retry_prompt = prompt + " "
            with self.acquire_input_lease(owner_tag=workspace_id):
                if not self.driver.focus_window(hwnd):
                    raise UIUserInterruptedError("USER_INPUT_INTERRUPTED: unable to focus Gemini window on retry")
                edit_fn = getattr(self.driver, "edit_and_resubmit_prompt", None)
                if callable(edit_fn):
                    edit_fn(hwnd, retry_prompt)
                else:
                    self.submit_prompt_text(hwnd, retry_prompt)
            reply = self.poll_reply(
                hwnd,
                timeout_s=reply_timeout_s,
                stable_ms=stable_ms,
                previous_text=reply,
                stall_timeout_s=stall_s,
                require_focus=False,
                initial_title=chat_title,
                prompt=retry_prompt,
                strict_correlation=True,
            )
            retried_on_refusal = True
        correlation_verified = bool(reply) and (reply != prev_reply)
        out: dict[str, Any] = {
            "ok": True,
            "hwnd": hwnd,
            "chat_title": chat_title,
            "reply": reply,
            "request_id": req_id,
            "turn_id": eff_turn_id,
            "prompt_sha256": eff_prompt_sha,
            "prev_reply_sha256": eff_prev_sha,
            "response_sha256": _sha256_text(reply),
            "correlation_verified": correlation_verified,
        }
        if retried_on_refusal:
            out["retried_on_refusal"] = True
        if isinstance(clear_verified, bool):
            out["clear_verified"] = clear_verified
        return redact_secrets(out)

    def read_desktop_chat(
        self,
        *,
        workspace_id: str,
        title_prefix: str = DEFAULT_CHAT_PREFIX,
        tail_only: bool = False,
    ) -> dict[str, Any]:
        """Read the open Gemini reply without focus, submit, or ui_input.lock."""
        if not isinstance(workspace_id, str) or not workspace_id.strip():
            raise UIAdapterError("workspace_id must be a non-empty string")
        probe = self.driver.probe_session()
        if probe.visible_window_count == 0 and probe.gemini_hwnd == 0:
            raise UINonInteractiveDesktopError(
                "NON_INTERACTIVE_DESKTOP: 0 visible windows observed; run Track B from interactive WinSta0 desktop"
            )
        if probe.gemini_hwnd <= 0:
            raise UIWindowNotVisibleError(
                "WINDOW_NOT_VISIBLE: Gemini window is not open for a read-only chat read"
            )
        hwnd = int(probe.gemini_hwnd)
        chat_title = self.driver.read_chat_title(hwnd)
        read_fn = self.driver.read_latest_reply
        supports_use_markers = False
        try:
            sig = inspect.signature(read_fn)
            supports_use_markers = "use_markers" in sig.parameters or any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
            )
        except (TypeError, ValueError):
            supports_use_markers = False
        reply = read_fn(hwnd, use_markers=False) if supports_use_markers else read_fn(hwnd)
        if tail_only:
            lines = [ln for ln in str(reply).splitlines() if ln.strip()]
            reply = lines[-1] if lines else ""
        payload: dict[str, Any] = {
            "ok": True,
            "hwnd": hwnd,
            "workspace_id": workspace_id,
            "title_prefix": title_prefix,
            "title_matches": title_prefix in (chat_title or ""),
            "chat_title": chat_title,
            "reply": reply,
            "tail_only": bool(tail_only),
        }
        gen_probe = getattr(self.driver, "is_reply_generating", None)
        if callable(gen_probe):
            payload["generating"] = bool(gen_probe())
        return redact_secrets(payload)
