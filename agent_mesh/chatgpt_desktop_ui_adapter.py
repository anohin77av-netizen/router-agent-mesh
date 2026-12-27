"""UIA adapter for the ChatGPT desktop app (WebCatalog Electron wrapper).

Why UIA and not CDP
-------------------
The WebCatalog build ships its own Chromium and silently ignores
'--remote-debugging-port' style switches (Electron fuse), so a DOM/CDP adapter is
impossible without replacing the distribution. '--force-renderer-accessibility'
*is* honoured: the page then exposes a real accessibility tree (Document 'ChatGPT',
Edit 'Спросить ChatGPT', message texts), which is everything this adapter needs.
Without the flag the window exposes browser chrome only (15 elements, no Document),
so the adapter fails fast with ChatGptAccessibilityDisabledError and points at
scripts/start_chatgpt_ui.cmd.

Input
-----
Typing uses Win32 SendInput with KEYEVENTF_UNICODE: no clipboard involvement and no
dependence on the active keyboard layout (Ctrl+V degrades to a literal 'ф' under a
Russian layout, and SendKeys drops the Ctrl state).  The window is re-activated with
AttachThreadInput because a plain SetForegroundWindow is silently refused by the
Windows foreground lock.  Focus is verified before every input step; a stolen
foreground raises UIUserInterruptedError - the desktop is interactive and a human
may be using it.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import time
from typing import Any, Protocol

from .events import redact_secrets
from .gemini_desktop_ui_adapter import (
    UIAdapterError,
    UILeaseBusyError,
    UITimeoutError,
    UIUserInterruptedError,
    assert_safe_for_ui,
)

CHATGPT_ACCESSIBILITY_FLAG = "--force-renderer-accessibility"
CHATGPT_LAUNCHER = "scripts/start_chatgpt_ui.cmd"
DEFAULT_CHATGPT_ARGS: tuple[str, ...] = (CHATGPT_ACCESSIBILITY_FLAG,)

_POLL_S = 0.45
_ACTIVATE_ATTEMPTS = 3
#: Prompts at or above this length go through the clipboard instead of per-character typing.
_PASTE_THRESHOLD = 400

#: Chrome / suggestion-screen strings that are never part of a reply.
_UI_TEXT_RE = re.compile(
    r"^(?:"
    r"Спросить\s+ChatGPT"
    r"|Ask\s+anything"
    r"|О\s+ч[её]м\s+вы\s+сегодня\s+думаете\?"
    r"|Чем\s+вы\s+сегодня\s+думаете\?"
    r"|What\s+can\s+I\s+help\s+with\?"
    r"|ChatGPT\s+может\s+допускать\s+ошибки.*"
    r"|ChatGPT\s+can\s+make\s+mistakes.*"
    r"|Временный\s+чат"
    r"|Temporary\s+chat"
    r"|Работайте\s+с\s+ChatGPT"
    r"|Над\s+чем\s+поработаем\?"
    r"|Что\s+будем\s+создавать\?"
    r"|Поручите\s+что\s+угодно"
    r"|What\s+shall\s+we\s+build\?"
    r"|Assign\s+anything"
    r"|Место\s+выполнения"
    r"|Изменить\s+разрешения"
    r"|GPT-\d+(?:\.\d+)?(?:\s+[A-Za-zА-Яа-яЁё0-9_-]+)*"
    r"|(?:Л[её]гкое|Среднее|Высокое|Быстрое|Light|Fast|Medium|High|Pro)"
    r"|ChatGPT\s+(?:сказал|said):?"
    r"|Вы\s+(?:сказали|said):?"
    r"|Последний\s+ответ"
    r"|Latest\s+answer"
    r"|Ответ\s+готов"
    r"|Answer\s+ready"
    r"|Как\s+вам\s+разговор\?.*"
    r"|Astra\s+создана\s+для\s+решения.*"
    r"|Обновите\s+план\s+до\s+Pro.*"
    r")$",
    re.IGNORECASE,
)

_UIA_STATE_PS = r"""
param([Parameter(Mandatory=$true)][long]$Hwnd)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
function SafeInt([double]$v) {
  if ([double]::IsInfinity($v) -or [double]::IsNaN($v)) { return 0 }
  if ($v -gt 2147483647) { return 2147483647 }
  if ($v -lt -2147483648) { return -2147483648 }
  return [int]$v
}
$result = [ordered]@{
  ok = $false
  title = ''
  accessible = $false
  documents = 0
  composer = $null
  texts = @()
  buttons = @()
  error = ''
}
try {
  $root = [System.Windows.Automation.AutomationElement]::FromHandle([IntPtr]$Hwnd)
  if (-not $root) {
    $result.error = 'NO_UIA_ROOT'
  } else {
    $result.title = [string]$root.Current.Name
    $docCond = New-Object System.Windows.Automation.PropertyCondition(
      [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
      [System.Windows.Automation.ControlType]::Document)
    $docs = $root.FindAll([System.Windows.Automation.TreeScope]::Subtree, $docCond)
    $result.documents = [int]$docs.Count
    if ($docs.Count -gt 0) {
      $doc = $null
      $all = $null
      $bestCount = -1
      $bestChatEditCount = -1
      $addrBarRe = 'поисковый запрос|URL-адрес|Address and search bar|Search or enter web address'
      foreach ($cand in $docs) {
        try {
          $candAll = $cand.FindAll([System.Windows.Automation.TreeScope]::Descendants,
            [System.Windows.Automation.Condition]::TrueCondition)
          $cnt = [int]$candAll.Count
          $hasChatEdit = $false
          foreach ($el in $candAll) {
            try {
              $ec = $el.Current
              if ($ec.ControlType.ProgrammaticName -eq 'ControlType.Edit' -and -not $ec.IsOffscreen) {
                $ename = [string]$ec.Name
                if ($ename -notmatch $addrBarRe) {
                  $hasChatEdit = $true
                  break
                }
              }
            } catch { }
          }
          if ($hasChatEdit) {
            if ($cnt -gt $bestChatEditCount) {
              $bestChatEditCount = $cnt
              $doc = $cand
              $all = $candAll
            }
          } elseif ($bestChatEditCount -lt 0 -and $cnt -gt $bestCount) {
            $bestCount = $cnt
            $doc = $cand
            $all = $candAll
          }
        } catch { }
      }
      if (-not $doc) {
        $doc = $docs[$docs.Count - 1]
        $all = $doc.FindAll([System.Windows.Automation.TreeScope]::Descendants,
          [System.Windows.Automation.Condition]::TrueCondition)
      }
      $result.accessible = $true
      $texts = New-Object System.Collections.ArrayList
      $buttons = New-Object System.Collections.ArrayList
      foreach ($el in $all) {
        $c = $el.Current
        $r = $c.BoundingRectangle
        $ct = $c.ControlType.ProgrammaticName
        if ($ct -eq 'ControlType.Edit') {
          if (-not $c.IsOffscreen -and ([string]$c.Name -notmatch $addrBarRe)) {
            $isProse = ([string]$c.ClassName -match 'ProseMirror')
            $replaceComposer = (-not $result.composer) -or ($isProse -and ([string]$result.composer.cls -notmatch 'ProseMirror'))
            if ($replaceComposer) {
              $val = ''
              try {
                $vp = $null
                if ($el.TryGetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern, [ref]$vp)) {
                  $val = [string]$vp.Current.Value
                }
              } catch { }
              if ([string]::IsNullOrWhiteSpace($val)) {
                try {
                  $tp = $null
                  if ($el.TryGetCurrentPattern([System.Windows.Automation.TextPattern]::Pattern, [ref]$tp)) {
                    $val = [string]$tp.DocumentRange.GetText(-1)
                  }
                } catch { }
              }
              $val = $val -replace "^[\r\n]+|[\r\n]+$", ""
              $result.composer = [ordered]@{
                name = [string]$c.Name
                cls = [string]$c.ClassName
                x = SafeInt $r.X; y = SafeInt $r.Y; w = SafeInt $r.Width; h = SafeInt $r.Height
                value = $val
              }
            }
          }
        } elseif ($ct -in @('ControlType.Text', 'ControlType.ListItem', 'ControlType.Heading',
            'ControlType.Paragraph', 'ControlType.Table', 'ControlType.DataItem', 'ControlType.HeaderItem',
            'ControlType.Document', 'ControlType.Custom')) {
          $value = ''
          if ($ct -ne 'ControlType.Custom' -or $el.GetCurrentPropertyValue(
              [System.Windows.Automation.AutomationElement]::IsGridItemPatternAvailableProperty)) {
            $value = [string]$c.Name
          }
          if ([string]::IsNullOrWhiteSpace($value)) {
            try {
              $vp = $null
              if ($el.TryGetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern, [ref]$vp)) {
                $value = [string]$vp.Current.Value
              }
            } catch { }
          }
          if (-not [string]::IsNullOrWhiteSpace($value)) {
            [void]$texts.Add([ordered]@{ t = $value; x = SafeInt $r.X; y = SafeInt $r.Y })
          }
        } elseif ($ct -in @('ControlType.Button', 'ControlType.MenuItem')) {
          if ($c.Name) {
            [void]$buttons.Add([ordered]@{
              n = [string]$c.Name
              x = SafeInt $r.X; y = SafeInt $r.Y; w = SafeInt $r.Width; h = SafeInt $r.Height
            })
          }
        }
      }
      $result.texts = @($texts)
      $result.buttons = @($buttons)
      $result.ok = $true
    }
  }
} catch {
  $result.error = [string]$_.Exception.Message
}
$result | ConvertTo-Json -Depth 6 -Compress
"""


def default_chatgpt_exe() -> Path:
    """Return the installed WebCatalog ChatGPT executable path (may not exist)."""
    local = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    return Path(local) / "Programs" / "WebCatalogApps" / "ChatGPT" / "ChatGPT.exe"


class ChatGptAccessibilityDisabledError(UIAdapterError):
    """The window exists but exposes no page accessibility tree."""

    code = "CHATGPT_ACCESSIBILITY_DISABLED"


class ChatGptWindowNotFoundError(UIAdapterError):
    """No visible ChatGPT desktop window was found."""

    code = "CHATGPT_WINDOW_NOT_FOUND"


class ChatGptDriverError(UIAdapterError):
    """The UIA bridge returned an unusable payload."""

    code = "CHATGPT_DRIVER_ERROR"


class ChatGptPromptNotInsertedError(ChatGptDriverError):
    """Prompt paste/insertion did not land in the ChatGPT composer."""

    code = "CHATGPT_PROMPT_NOT_INSERTED"


class ChatGptSubmitFailedError(ChatGptDriverError):
    """Prompt stayed in the composer after Enter and Send button attempts."""

    code = "CHATGPT_SUBMIT_FAILED"


# One duration part of a status label: "12s", "1 minute", "1 мин", "2h". Parts can be chained ("1m 5s").
_STATUS_DURATION = (
    r"\d+\s*(?:h|hr|hrs|hours?|ч|час(?:а|ов)?"
    r"|m|min|mins|minutes?|м|мин(?:ут[уы]?)?"
    r"|s|sec|secs|seconds?|с|сек(?:унд[аыу]?)?)"
)
_GENERATING_RE = re.compile(
    r"(?:\d{2}:\d{2}\s+)?"
    r"(?:Думает|Думаю|Размышля(?:ет|ю)|Генерир(?:ует(?:ся)?|ую)(?: ответ)?|Печатает|(?:Ищет|Ищу)(?: в интернете)?"
    r"|Thinking|Generating(?: a response)?|Searching(?: the web)?)"
    r"(?:\s*(?:\.{3}|…))?"
    r"(?:\s+(?:for\s+)?" + _STATUS_DURATION + r"(?:\s+" + _STATUS_DURATION + r")*)?\s*(?:\.{3}|…)?",
    re.IGNORECASE,
)
_CHAT_STATUS_RE = re.compile(
    r"(?:\d{2}:\d{2}\s+)?"
    r"(?:Запуск\s+чата|Starting\s+chat"
    r"|(?:Запуска(?:ется|ем|ю)|Выполняется|Анализир(?:ует|ую|уем)|Работает)\s*(?:\.{3}|…))",
    re.IGNORECASE,
)
_ASSISTANT_LABEL_RE = re.compile(r"^(?:ChatGPT\s+(?:сказал|said):?)$", re.IGNORECASE)
_USER_LABEL_RE = re.compile(r"^(?:Вы\s+(?:сказали|said):?)$", re.IGNORECASE)
_ANSWER_READY_RE = re.compile(r"(?:Ответ\s+готов|Answer\s+ready)", re.IGNORECASE)
_STOP_GENERATING_RE = re.compile(r"(?:Остановить генерацию|Stop generating)", re.IGNORECASE)
_PREAMBLE_RE = re.compile(
    r"^(?:Проверю\b|Сначала проверю\b|I(?:['’]ll| will) (?:check|review)\b)",
    re.IGNORECASE,
)


def _redacted_reply(data: dict[str, Any]) -> dict[str, Any]:
    safe = redact_secrets(data)
    if not isinstance(safe, dict):
        raise ChatGptDriverError("Invalid redacted reply")
    return safe


def _answer_ready_count(texts: list[str]) -> int:
    return sum(bool(_ANSWER_READY_RE.fullmatch(text.strip())) for text in texts)


def _join_fragments(parts: list[str]) -> str:
    """Join accessibility text nodes: keep paragraphs, glue split sentences back together."""
    out = ""
    for part in parts:
        if not out:
            out = part
        elif part[:1].islower() or part[:1] in ",.;:!?":
            out = f"{out} {part}"
        else:
            out = f"{out}\n{part}"
    return out.strip("\r\n")


def _read_clipboard_text() -> str:
    """Return the current clipboard text ('' when empty or unavailable)."""
    if os.name != "nt":
        return ""
    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    user32.GetClipboardData.restype = ctypes.c_void_p
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
    if not user32.OpenClipboard(None):
        return ""
    try:
        handle = user32.GetClipboardData(13)  # CF_UNICODETEXT
        if not handle:
            return ""
        pointer = kernel32.GlobalLock(handle)
        if not pointer:
            return ""
        try:
            return ctypes.wstring_at(pointer)
        finally:
            kernel32.GlobalUnlock(handle)
    finally:
        user32.CloseClipboard()


def _write_clipboard_text(text: str) -> None:
    """Replace the clipboard with the given text (CF_UNICODETEXT)."""
    if os.name != "nt":
        raise ChatGptDriverError("clipboard access requires Windows")
    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    kernel32.GlobalAlloc.restype = ctypes.c_void_p
    kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
    user32.SetClipboardData.argtypes = [wintypes.UINT, ctypes.c_void_p]
    data = text.encode("utf-16-le") + b"\x00\x00"
    if not user32.OpenClipboard(None):
        raise ChatGptDriverError("cannot open the clipboard")
    try:
        user32.EmptyClipboard()
        handle = kernel32.GlobalAlloc(0x0002, len(data))  # GMEM_MOVEABLE
        if not handle:
            raise ChatGptDriverError("cannot allocate clipboard memory")
        pointer = kernel32.GlobalLock(handle)
        if not pointer:
            raise ChatGptDriverError("cannot lock clipboard memory")
        ctypes.memmove(pointer, data, len(data))
        kernel32.GlobalUnlock(handle)
        if not user32.SetClipboardData(13, handle):
            raise ChatGptDriverError("cannot set clipboard data")
    finally:
        user32.CloseClipboard()


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").strip()).casefold()


_LATEST_ANSWER_RE = re.compile(r"^(?:Последний\s+ответ|Latest\s+answer)$", re.IGNORECASE)
_UI_MODEL_EFFORT_BADGE_RE = re.compile(
    r"^(?:"
    r"GPT-\d+(?:\.\d+)?(?:\s*[·•|/,-]\s*|\s+)(?:[A-Za-zА-Яа-яЁё0-9_-]+(?:\s*[·•|/,-]\s*|\s+)?){0,6}"
    r"|(?:o[134](?:-mini|-pro|-preview)?)"
    r"|(?:Авто|Auto|Instant|Standard|Extended)"
    r")$",
    re.IGNORECASE,
)


def _reply_fragments(texts: list[str], prompt: str) -> list[str]:
    """Select the current reply before testing for transient status nodes.

    The accessibility tree keeps older turns plus speaker labels ('Вы сказали:' /
    'ChatGPT сказал:'), so the answer is everything after the last assistant label;
    when the renderer exposes no labels the text after the prompt echo is used.
    """
    raw = [t for t in texts if t and t.strip()]
    start = 0
    target = _norm(prompt)
    prompt_at = None
    if target:
        for idx, item in enumerate(raw):
            if _norm(item) == target:
                prompt_at = idx
    if prompt_at is not None:
        # The newest turn always wins: older turns still carry their own labels.
        start = prompt_at + 1
    else:
        assistant_at = None
        for idx, item in enumerate(raw):
            if _ASSISTANT_LABEL_RE.match(item.strip()):
                assistant_at = idx
        if assistant_at is not None:
            start = assistant_at + 1
        else:
            user_at = None
            for idx, item in enumerate(raw):
                if _USER_LABEL_RE.match(item.strip()):
                    user_at = idx
            if user_at is not None:
                start = user_at + 1
    tail = raw[start:]
    latest_at = None
    for idx, item in enumerate(tail):
        if _LATEST_ANSWER_RE.match(item.strip()):
            latest_at = idx
    if latest_at is not None:
        after_latest = [item.strip() for item in tail[latest_at + 1 :] if item.strip()]
        if all(_UI_TEXT_RE.match(s) or _UI_MODEL_EFFORT_BADGE_RE.match(s) for s in after_latest):
            tail = tail[:latest_at]
    cleaned: list[str] = []
    for text in tail:
        if _UI_TEXT_RE.match(text.strip()):
            continue
        fragment = text.strip("\r\n").rstrip()
        if fragment.startswith(" ") and not fragment.startswith(("  ", " \t")):
            fragment = fragment[1:]
        # UIA may split the clock, status and elapsed time into separate nodes.
        if cleaned and (re.fullmatch(r"\d{2}:\d{2}", cleaned[-1]) or _GENERATING_RE.fullmatch(cleaned[-1])):
            combined = f"{cleaned[-1]} {fragment}"
            if _GENERATING_RE.fullmatch(combined):
                cleaned[-1] = combined
                continue
        if not cleaned or fragment != cleaned[-1]:
            cleaned.append(fragment)
    return cleaned


def extract_reply_texts(texts: list[str], prompt: str) -> str:
    """Return reply text without desktop chrome or generation status nodes."""
    return _join_fragments([t for t in _reply_fragments(texts, prompt)
                            if not _GENERATING_RE.fullmatch(t.strip())])


class ChatGptDesktopDriver(Protocol):
    """Everything the adapter needs from the desktop; tests supply a fake."""

    def find_window(self) -> int | None: ...

    def is_focused(self, hwnd: int) -> bool: ...

    def activate(self, hwnd: int) -> bool: ...

    def click(self, x: int, y: int) -> None: ...

    def type_text(self, text: str) -> None: ...

    def paste_text(self, text: str) -> None: ...

    def press_enter(self) -> None: ...

    def clear_composer(self) -> None: ...

    def attach_file(self, hwnd: int, path: str) -> bool: ...

    def probe_page(self, hwnd: int) -> dict[str, Any]: ...


class _KEYBDINPUT(ctypes.Structure):
    _fields_ = [
        ("wVk", wintypes.WORD),
        ("wScan", wintypes.WORD),
        ("dwFlags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        (
            "dwExtraInfo",
            ctypes.c_ulonglong if ctypes.sizeof(ctypes.c_void_p) == 8 else ctypes.c_ulong,
        ),
    ]


class _MOUSEINPUT(ctypes.Structure):
    _fields_ = [
        ("dx", wintypes.LONG),
        ("dy", wintypes.LONG),
        ("mouseData", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        (
            "dwExtraInfo",
            ctypes.c_ulonglong if ctypes.sizeof(ctypes.c_void_p) == 8 else ctypes.c_ulong,
        ),
    ]


class _INPUTUNION(ctypes.Union):
    # The union must be at least as large as MOUSEINPUT, otherwise SendInput rejects
    # the whole struct with ERROR_INVALID_PARAMETER and every keystroke silently dies.
    _fields_ = [("ki", _KEYBDINPUT), ("mi", _MOUSEINPUT)]


class _INPUT(ctypes.Structure):
    _fields_ = [("type", wintypes.DWORD), ("u", _INPUTUNION)]


_INPUT_KEYBOARD = 1


class Win32ChatGptDriver:
    """Real driver: Win32 window/input plumbing plus a one-shot PowerShell UIA probe."""

    def __init__(self, *, exe: str | Path | None = None, ps_exe: str = "powershell") -> None:
        if os.name != "nt":
            raise ChatGptDriverError("ChatGPT desktop adapter requires Windows")
        self.exe = Path(exe) if exe else default_chatgpt_exe()
        self.ps_exe = ps_exe
        self._script_path: Path | None = None
        self._script_lock = threading.Lock()

    # ---- window discovery -------------------------------------------------
    def find_window(self) -> int | None:
        user32 = ctypes.windll.user32
        exe_norm = os.path.normcase(str(self.exe))
        candidates: list[tuple[int, int]] = []
        enum_proc = ctypes.WINFUNCTYPE(ctypes.c_bool, wintypes.HWND, wintypes.LPARAM)

        def _visit(hwnd: int, _lparam: int) -> bool:
            # WebCatalog may own a larger console with "ChatGPT" in its title.
            window_class = ctypes.create_unicode_buffer(128)
            user32.GetClassNameW(hwnd, window_class, len(window_class))
            if window_class.value == "ConsoleWindowClass":
                return True
            if not user32.IsWindowVisible(hwnd):
                return True
            length = user32.GetWindowTextLengthW(hwnd)
            if length <= 0:
                return True
            buf = ctypes.create_unicode_buffer(length + 1)
            user32.GetWindowTextW(hwnd, buf, length + 1)
            if "chatgpt" not in buf.value.casefold():
                return True
            pid = wintypes.DWORD()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            if not self._pid_matches(pid.value, exe_norm):
                return True
            rect = wintypes.RECT()
            if not user32.GetWindowRect(hwnd, ctypes.byref(rect)):
                return True
            area = max(0, rect.right - rect.left) * max(0, rect.bottom - rect.top)
            if area > 0:
                candidates.append((area, int(hwnd)))
            return True

        user32.EnumWindows(enum_proc(_visit), 0)
        if not candidates:
            return None
        candidates.sort(reverse=True)
        return candidates[0][1]

    @staticmethod
    def _pid_matches(pid: int, exe_norm: str) -> bool:
        if pid <= 0:
            return False
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return False
        try:
            buf = ctypes.create_unicode_buffer(1024)
            size = wintypes.DWORD(len(buf))
            query = kernel32.QueryFullProcessImageNameW
            if not query(handle, 0, buf, ctypes.byref(size)):
                return False
            return os.path.normcase(buf.value) == exe_norm
        finally:
            kernel32.CloseHandle(handle)

    # ---- focus ------------------------------------------------------------
    def is_focused(self, hwnd: int) -> bool:
        return int(ctypes.windll.user32.GetForegroundWindow() or 0) == int(hwnd)

    def activate(self, hwnd: int) -> bool:
        """Force the window to the foreground.

        A background process (the mesh gateway) is refused by the Windows foreground
        lock even through AttachThreadInput, so each attempt first taps Alt: synthetic
        input clears the lock and makes the following SetForegroundWindow stick.
        """
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        for _ in range(3):
            if self.is_focused(hwnd):
                return True
            self._tap_alt()
            target = ctypes.c_void_p(int(hwnd))
            if user32.IsIconic(target):
                user32.ShowWindow(target, 9)  # SW_RESTORE
            user32.ShowWindow(target, 5)  # SW_SHOW
            current_tid = int(kernel32.GetCurrentThreadId())
            foreground = user32.GetForegroundWindow()
            attached: list[int] = []
            thread_ids = [
                int(user32.GetWindowThreadProcessId(foreground, None)) if foreground else 0,
                int(user32.GetWindowThreadProcessId(target, None)),
            ]
            for tid in thread_ids:
                if tid and tid != current_tid and user32.AttachThreadInput(current_tid, tid, True):
                    attached.append(tid)
            try:
                user32.BringWindowToTop(target)
                user32.SetForegroundWindow(target)
                user32.SwitchToThisWindow(target, True)
                user32.SetFocus(target)
            finally:
                for tid in attached:
                    user32.AttachThreadInput(current_tid, tid, False)
            time.sleep(0.2)
            if self.is_focused(hwnd):
                return True
        return False

    @staticmethod
    def _tap_alt() -> None:
        user32 = ctypes.windll.user32
        user32.keybd_event(0x12, 0, 0, 0)  # VK_MENU down
        time.sleep(0.02)
        user32.keybd_event(0x12, 0, 2, 0)  # VK_MENU up

    # ---- input ------------------------------------------------------------
    def click(self, x: int, y: int) -> None:
        user32 = ctypes.windll.user32
        user32.SetCursorPos(int(x), int(y))
        time.sleep(0.05)
        user32.mouse_event(0x0002, 0, 0, 0, 0)  # LEFTDOWN
        time.sleep(0.03)
        user32.mouse_event(0x0004, 0, 0, 0, 0)  # LEFTUP

    def type_text(self, text: str) -> None:
        for ch in text:
            self._send_unicode(ord(ch), key_up=False)
            time.sleep(0.005)
            self._send_unicode(ord(ch), key_up=True)
            time.sleep(0.008)

    def press_enter(self) -> None:
        self._send_vk(0x0D, key_up=False)
        time.sleep(0.04)
        self._send_vk(0x0D, key_up=True)

    def clear_composer(self) -> None:
        self._send_vk(0x11, key_up=False)  # Ctrl
        time.sleep(0.04)
        self._send_vk(0x41, key_up=False)  # A
        time.sleep(0.04)
        self._send_vk(0x41, key_up=True)
        time.sleep(0.04)
        self._send_vk(0x11, key_up=True)
        time.sleep(0.05)
        self._send_vk(0x08, key_up=False)  # Backspace
        time.sleep(0.03)
        self._send_vk(0x08, key_up=True)

    def paste_text(self, text: str) -> None:
        """Paste the whole prompt through the clipboard (fast path for long text)."""
        try:
            previous = _read_clipboard_text()
        except ChatGptDriverError:
            previous = ""
        try:
            _write_clipboard_text(text)
        except ChatGptDriverError:
            self.type_text(text)  # clipboard unavailable: degrade to typing
            return
        try:
            self._send_vk(0x11, key_up=False)  # Ctrl
            self._send_vk(0x56, key_up=False)  # V
            time.sleep(0.05)
            self._send_vk(0x56, key_up=True)
            time.sleep(0.05)
            self._send_vk(0x11, key_up=True)
            time.sleep(0.4)
        finally:
            time.sleep(0.2)
            try:
                _write_clipboard_text(previous)
            except ChatGptDriverError:
                pass

    @staticmethod
    def _send_vk(vk: int, *, key_up: bool) -> None:
        user32 = ctypes.windll.user32
        inp = _INPUT()
        inp.type = _INPUT_KEYBOARD
        inp.u.ki = _KEYBDINPUT(vk, 0, 2 if key_up else 0, 0, 0)
        user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(_INPUT))

    @staticmethod
    def _send_unicode(code_point: int, *, key_up: bool) -> None:
        user32 = ctypes.windll.user32
        inp = _INPUT()
        inp.type = _INPUT_KEYBOARD
        inp.u.ki = _KEYBDINPUT(0, code_point, 4 | (2 if key_up else 0), 0, 0)
        user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(_INPUT))

    # ---- attachments ------------------------------------------------------
    def attach_file(self, hwnd: int, path: str | Path) -> bool:
        """Attach one local file through the page's "+" menu and the native file dialog."""
        file_path = Path(path)
        if not file_path.is_file():
            raise UIAdapterError(f"CHATGPT_ATTACHMENT_NOT_FOUND: {file_path}")
        self.activate(hwnd)
        time.sleep(0.2)
        state = self.probe_page(hwnd)
        plus = self._find_button(state, ("добавить файлы и другое", "add files and more"))
        if plus is None:
            raise ChatGptDriverError("CHATGPT_ATTACH_BUTTON_NOT_FOUND")
        self.click(plus["x"] + plus["w"] // 2, plus["y"] + plus["h"] // 2)
        item = None
        menu_prefixes = (
            "файлы и папки",
            "files and folders",
            "добавить фото и файлы",
            "add photos and files",
            "загрузить с компьютера",
            "upload from computer",
        )
        for _ in range(3):
            time.sleep(0.8)
            state = self.probe_page(hwnd)
            item = self._find_button(state, menu_prefixes)
            if item is not None:
                break
        if item is None:
            raise ChatGptDriverError("CHATGPT_UPLOAD_MENU_ITEM_NOT_FOUND")
        self.click(item["x"] + item["w"] // 2, item["y"] + item["h"] // 2)
        dialog = self._wait_file_dialog(timeout_s=6.0)
        if not dialog:
            raise ChatGptDriverError("CHATGPT_FILE_DIALOG_NOT_FOUND")
        ctypes.windll.user32.SetForegroundWindow(ctypes.c_void_p(dialog))
        time.sleep(0.4)
        self._send_vk(0x11, key_up=False)  # Ctrl
        self._send_vk(0x41, key_up=False)  # A
        time.sleep(0.03)
        self._send_vk(0x41, key_up=True)
        time.sleep(0.03)
        self._send_vk(0x11, key_up=True)
        time.sleep(0.1)
        self.type_text(str(file_path))
        time.sleep(0.3)
        self.press_enter()
        time.sleep(2.0)
        return self._attachment_visible(hwnd, file_path.name)

    @staticmethod
    def _find_button(state: dict[str, Any], prefixes: tuple[str, ...]) -> dict[str, Any] | None:
        for button in state.get("buttons") or []:
            if not isinstance(button, dict):
                continue
            name = str(button.get("n") or "").strip().casefold()
            if any(name.startswith(prefix) for prefix in prefixes):
                return button
        return None

    @staticmethod
    def _wait_file_dialog(*, timeout_s: float) -> int:
        user32 = ctypes.windll.user32
        enum_proc = ctypes.WINFUNCTYPE(ctypes.c_bool, wintypes.HWND, wintypes.LPARAM)
        titles = ("открытие", "open")
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            found: list[int] = []

            def _visit(hwnd: int, _lparam: int) -> bool:
                cls = ctypes.create_unicode_buffer(64)
                user32.GetClassNameW(hwnd, cls, 64)
                if cls.value != "#32770" or not user32.IsWindowVisible(hwnd):
                    return True
                buf = ctypes.create_unicode_buffer(256)
                user32.GetWindowTextW(hwnd, buf, 256)
                if buf.value.strip().casefold() in titles:
                    found.append(int(hwnd))
                return True

            user32.EnumWindows(enum_proc(_visit), 0)
            if found:
                return found[-1]
            time.sleep(0.3)
        return 0

    def _attachment_visible(self, hwnd: int, file_name: str) -> bool:
        try:
            state = self.probe_page(hwnd)
        except UIAdapterError:
            return False
        needle = file_name.casefold()
        texts = [str(t.get("t") or "").casefold() for t in state.get("texts") or [] if isinstance(t, dict)]
        buttons = [str(b.get("n") or "").casefold() for b in state.get("buttons") or [] if isinstance(b, dict)]
        composer = str((state.get("composer") or {}).get("value") or "").casefold()
        return any(needle in t for t in texts + buttons) or needle in composer

    # ---- UIA probe --------------------------------------------------------
    def probe_page(self, hwnd: int) -> dict[str, Any]:
        script = self._ensure_script()
        try:
            completed = subprocess.run(
                [
                    self.ps_exe,
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    str(script),
                    "-Hwnd",
                    str(int(hwnd)),
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=25,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise ChatGptDriverError(f"UIA probe failed to run: {exc}") from exc
        raw = (completed.stdout or "").strip()
        if completed.returncode != 0:
            stderr = (completed.stderr or "").strip()[:200]
            raise ChatGptDriverError(
                f"UIA probe exited with code {completed.returncode} (stderr: {stderr})"
            )
        if not raw:
            stderr = (completed.stderr or "").strip()[:200]
            raise ChatGptDriverError(f"UIA probe returned no output (stderr: {stderr})")
        try:
            payload = json.loads(raw)
        except ValueError as exc:
            raise ChatGptDriverError(f"UIA probe returned invalid JSON: {raw[:200]}") from exc
        if not isinstance(payload, dict):
            raise ChatGptDriverError("UIA probe returned a non-object payload")
        return payload

    def _ensure_script(self) -> Path:
        with self._script_lock:
            if self._script_path and self._script_path.exists():
                return self._script_path
            fd, name = tempfile.mkstemp(prefix="chatgpt_uia_", suffix=".ps1")
            try:
                with os.fdopen(fd, "w", encoding="utf-8-sig") as handle:
                    handle.write(_UIA_STATE_PS)
            except Exception:
                os.unlink(name)
                raise
            self._script_path = Path(name)
            return self._script_path


class ChatGptDesktopUIAdapter:
    """Submit a prompt to the ChatGPT desktop window and return the stabilized reply."""

    def __init__(
        self,
        *,
        driver: ChatGptDesktopDriver | None = None,
        reply_timeout_s: float = 90.0,
        stable_ms: int = 1500,
    ) -> None:
        self._driver = driver or Win32ChatGptDriver()
        self.default_reply_timeout_s = float(reply_timeout_s)
        self.default_stable_ms = int(stable_ms)
        self._busy = threading.Lock()

    # ---- public API -------------------------------------------------------
    def ask_desktop_chat(
        self,
        *,
        workspace_id: str,
        prompt: str,
        new_chat: bool = False,
        reply_timeout_s: float | None = None,
        stable_ms: int | None = None,
        attachments: list[str] | None = None,
    ) -> dict[str, Any]:
        if not isinstance(prompt, str) or not prompt.strip():
            raise UIAdapterError("prompt must be a non-empty string")
        assert_safe_for_ui(prompt)
        timeout_s = float(self.default_reply_timeout_s if reply_timeout_s is None else reply_timeout_s)
        stable = int(self.default_stable_ms if stable_ms is None else stable_ms)
        if not self._busy.acquire(blocking=False):
            raise UILeaseBusyError("ChatGPT desktop UI roundtrip is already in progress")
        try:
            hwnd = self._require_window()
            state = self._state(hwnd)
            self._require_accessibility(state)
            previous_texts = self._texts(state)
            previous = extract_reply_texts(previous_texts, "")
            attached = self._attach_all(hwnd, attachments)
            self._submit(hwnd, prompt, keep_composer=bool(attached))
            reply = self._await_reply(
                hwnd,
                prompt,
                previous,
                ready_before=_answer_ready_count(previous_texts),
                timeout_s=timeout_s,
                stable_ms=stable,
            )
            result: dict[str, Any] = {
                "ok": True,
                "app": "chatgpt",
                "surface": "desktop-ui",
                "workspace_id": workspace_id,
                "hwnd": int(hwnd),
                "window_title": str(state.get("title") or ""),
                "reply": reply,
            }
            if new_chat:
                result["new_chat"] = "ignored"
            if attached:
                result["attachments"] = attached
            return _redacted_reply(result)
        finally:
            self._busy.release()

    def submit_desktop_chat(
        self,
        *,
        workspace_id: str,
        prompt: str,
        new_chat: bool = False,
        attachments: list[str] | None = None,
    ) -> dict[str, Any]:
        """Submit a prompt under the short UI lease and return metadata for async polling."""
        if not isinstance(prompt, str) or not prompt.strip():
            raise UIAdapterError("prompt must be a non-empty string")
        assert_safe_for_ui(prompt)
        if not self._busy.acquire(blocking=False):
            raise UILeaseBusyError("ChatGPT desktop UI roundtrip is already in progress")
        try:
            hwnd = self._require_window()
            state = self._state(hwnd)
            self._require_accessibility(state)
            previous_texts = self._texts(state)
            previous = extract_reply_texts(previous_texts, "")
            attached = self._attach_all(hwnd, attachments)
            self._submit(hwnd, prompt, keep_composer=bool(attached))
            return {
                "hwnd": int(hwnd),
                "window_title": str(state.get("title") or ""),
                "previous": previous,
                "ready_before": _answer_ready_count(previous_texts),
                "attached": attached,
                "new_chat": bool(new_chat),
                "workspace_id": workspace_id,
            }
        finally:
            self._busy.release()

    def await_desktop_chat_reply(
        self,
        *,
        workspace_id: str,
        hwnd: int,
        window_title: str,
        previous: str,
        prompt: str,
        ready_before: int = 0,
        reply_timeout_s: float | None = None,
        stable_ms: int | None = None,
        attached: list[str] | None = None,
        new_chat: bool = False,
    ) -> dict[str, Any]:
        """Passively poll for the stabilized reply without holding the UI input lease."""
        timeout_s = float(self.default_reply_timeout_s if reply_timeout_s is None else reply_timeout_s)
        stable = int(self.default_stable_ms if stable_ms is None else stable_ms)
        reply = self._await_reply(
            int(hwnd),
            prompt,
            previous,
            ready_before=int(ready_before),
            timeout_s=timeout_s,
            stable_ms=stable,
        )
        result: dict[str, Any] = {
            "ok": True,
            "app": "chatgpt",
            "surface": "desktop-ui",
            "workspace_id": workspace_id,
            "hwnd": int(hwnd),
            "window_title": str(window_title or ""),
            "reply": reply,
        }
        if new_chat:
            result["new_chat"] = "ignored"
        if attached:
            result["attachments"] = list(attached)
        return _redacted_reply(result)

    def read_desktop_chat(self, *, workspace_id: str) -> dict[str, Any]:
        if not self._busy.acquire(blocking=False):
            raise UILeaseBusyError("ChatGPT desktop UI roundtrip is already in progress")
        try:
            hwnd = self._require_window()
            state = self._state(hwnd)
            self._require_accessibility(state)
            texts = self._texts(state)
            composer = state.get("composer") or {}
            return _redacted_reply(
                {
                    "ok": True,
                    "app": "chatgpt",
                    "surface": "desktop-ui",
                    "workspace_id": workspace_id,
                    "hwnd": int(hwnd),
                    "window_title": str(state.get("title") or ""),
                    "reply": extract_reply_texts(texts, ""),
                    "composer_text": str(composer.get("value") or ""),
                    "transcript": texts,
                }
            )
        finally:
            self._busy.release()

    # ---- internals --------------------------------------------------------
    def _require_window(self) -> int:
        hwnd = self._driver.find_window()
        if not hwnd:
            raise ChatGptWindowNotFoundError(
                "CHATGPT_WINDOW_NOT_FOUND: no visible ChatGPT desktop window. "
                f"Launch it via {CHATGPT_LAUNCHER}."
            )
        return int(hwnd)

    def _state(self, hwnd: int) -> dict[str, Any]:
        state = self._driver.probe_page(hwnd)
        if not isinstance(state, dict):
            raise ChatGptDriverError("UIA probe returned a non-object payload")
        if state.get("error") and not state.get("accessible"):
            raise ChatGptDriverError(f"UIA probe error: {state.get('error')}")
        return state

    @staticmethod
    def _require_accessibility(state: dict[str, Any]) -> None:
        if not state.get("accessible"):
            raise ChatGptAccessibilityDisabledError(
                "CHATGPT_ACCESSIBILITY_DISABLED: the window exposes no page accessibility "
                f"tree. Relaunch the app with {CHATGPT_ACCESSIBILITY_FLAG} via {CHATGPT_LAUNCHER}."
            )

    @staticmethod
    def _texts(state: dict[str, Any]) -> list[str]:
        raw = state.get("texts") or []
        out: list[str] = []
        for item in raw:
            value = item.get("t") if isinstance(item, dict) else item
            if isinstance(value, str) and value.strip() and (not out or value != out[-1]):
                out.append(value)
        return out

    def _attach_all(self, hwnd: int, attachments: list[str] | None) -> list[str]:
        names: list[str] = []
        for raw in attachments or []:
            if not isinstance(raw, str) or not raw.strip():
                raise UIAdapterError("attachment paths must be non-empty strings")
            self._ensure_focus(hwnd, action="attach")
            if not self._driver.attach_file(hwnd, raw):
                raise ChatGptDriverError(f"CHATGPT_ATTACHMENT_NOT_VISIBLE: {raw}")
            names.append(Path(raw).name)
        return names

    @staticmethod
    def _find_send_button(state: dict[str, Any]) -> dict[str, Any] | None:
        return Win32ChatGptDriver._find_button(
            state,
            ("отправить", "send", "отправить сообщение", "send prompt"),
        )

    def _submit(self, hwnd: int, prompt: str, *, keep_composer: bool = False) -> None:
        state = self._state(hwnd)
        composer = state.get("composer") or {}
        if not composer or int(composer.get("w") or 0) <= 0:
            raise ChatGptDriverError("CHATGPT_COMPOSER_NOT_FOUND: the page exposes no prompt field")
        cx = int(composer["x"]) + int(composer["w"]) // 2
        cy = int(composer["y"]) + int(composer["h"]) // 2
        self._ensure_focus(hwnd, action="submit")
        self._driver.click(cx, cy)
        time.sleep(0.25)
        self._ensure_focus(hwnd, action="type")
        if not keep_composer:
            # Attachments live in the composer: clearing would delete the chips.
            self._driver.clear_composer()
            time.sleep(0.15)
        if len(prompt) >= _PASTE_THRESHOLD:
            self._driver.paste_text(prompt)
            time.sleep(0.35)
            if not self._composer_contains(hwnd, prompt):
                if keep_composer:
                    # Clearing here would delete the attached chips: fail loudly instead.
                    raise ChatGptPromptNotInsertedError(
                        "CHATGPT_PROMPT_NOT_INSERTED: long prompt did not land while attachments are attached"
                    )
                # Retry paste once after refocusing and clicking composer.
                self._ensure_focus(hwnd, action="paste-retry")
                self._driver.click(cx, cy)
                time.sleep(0.15)
                self._driver.clear_composer()
                time.sleep(0.15)
                self._driver.paste_text(prompt)
                time.sleep(0.35)
                if not self._composer_contains(hwnd, prompt):
                    if len(prompt) < 1200:
                        self._driver.clear_composer()
                        time.sleep(0.15)
                        self._driver.type_text(prompt)
                    else:
                        raise ChatGptPromptNotInsertedError(
                            "CHATGPT_PROMPT_NOT_INSERTED: prompt did not land in the ChatGPT composer after paste retry"
                        )
        else:
            self._driver.type_text(prompt)
        time.sleep(0.25)
        self._ensure_focus(hwnd, action="send")
        self._driver.press_enter()
        time.sleep(0.4)
        if self._composer_still_holds(hwnd, prompt):
            fresh = self._state(hwnd)
            send_btn = self._find_send_button(fresh)
            if send_btn is not None and int(send_btn.get("w") or 0) > 0 and int(send_btn.get("h") or 0) > 0:
                self._ensure_focus(hwnd, action="send-button")
                self._driver.click(
                    int(send_btn["x"]) + int(send_btn["w"]) // 2,
                    int(send_btn["y"]) + int(send_btn["h"]) // 2,
                )
            else:
                # Enter is occasionally swallowed when the page takes focus back; a second
                # Enter after re-activation is the deterministic fallback.
                self._ensure_focus(hwnd, action="send-fallback")
                self._driver.press_enter()
            time.sleep(0.4)
            if self._composer_still_holds(hwnd, prompt):
                raise ChatGptSubmitFailedError(
                    "CHATGPT_SUBMIT_FAILED: prompt remained in composer after Enter and Send button click"
                )

    def _composer_text(self, hwnd: int) -> str:
        try:
            state = self._state(hwnd)
        except UIAdapterError:
            return ""
        return str((state.get("composer") or {}).get("value") or "")

    def _composer_contains(self, hwnd: int, text: str) -> bool:
        value = self._composer_text(hwnd)
        norm_val = _norm(value)
        norm_txt = _norm(text)
        if not norm_val or not norm_txt:
            return False
        if norm_val == norm_txt:
            return True
        if len(norm_txt) >= 200 and len(norm_val) >= int(len(norm_txt) * 0.8):
            return norm_val.startswith(norm_txt[:60]) and norm_val.endswith(norm_txt[-40:])
        return False

    def _composer_still_holds(self, hwnd: int, prompt: str) -> bool:
        return self._composer_contains(hwnd, prompt)

    def _ensure_focus(self, hwnd: int, *, action: str) -> None:
        for _ in range(_ACTIVATE_ATTEMPTS):
            if self._driver.activate(hwnd) and self._driver.is_focused(hwnd):
                return
            time.sleep(0.25)
        raise UIUserInterruptedError(
            f"USER_INPUT_INTERRUPTED: could not keep ChatGPT ({hwnd}) in the foreground before {action}"
        )

    def _await_reply(
        self,
        hwnd: int,
        prompt: str,
        previous: str,
        *,
        ready_before: int = 0,
        timeout_s: float,
        stable_ms: int,
    ) -> str:
        deadline = time.monotonic() + max(1.0, timeout_s)
        stable_s = max(0.05, stable_ms / 1000.0)
        last_seen = ""
        last_change = time.monotonic()
        saw_ready_drop = False
        last_ready_count = ready_before
        preamble_since: float | None = None
        preamble_grace = min(timeout_s / 3.0, max(stable_s * 3.0, 6.0))
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(_POLL_S, remaining))
            # Reading the accessibility tree needs no foreground; only input does.
            state = self._state(hwnd)
            raw_texts = self._texts(state)
            ready_count = _answer_ready_count(raw_texts)
            saw_ready_drop = saw_ready_drop or ready_count < ready_before
            now = time.monotonic()
            if ready_count != last_ready_count:
                last_ready_count = ready_count
                last_change = now
            # History can contain status labels and ordinary sentences beginning
            # with "Thinking". Only a whole, current status or a live stop button blocks.
            fragments = _reply_fragments(raw_texts, prompt)
            fresh_ready = ready_count > ready_before or (saw_ready_drop and ready_count == ready_before)
            if fresh_ready:
                # A finished turn can retain a leading timer. A trailing timer or
                # a live stop button still blocks completion.
                start = 0
                while start < len(fragments) and _GENERATING_RE.fullmatch(fragments[start].strip()):
                    start += 1
                fragments = fragments[start:]
            if any(
                _GENERATING_RE.fullmatch(t.strip()) or _STOP_GENERATING_RE.fullmatch(t.strip())
                for t in fragments
            ) or any(
                isinstance(button, dict) and _STOP_GENERATING_RE.fullmatch(str(button.get("n") or "").strip())
                for button in state.get("buttons") or []
            ):
                last_seen = ""
                preamble_since = None
                last_change = now
                continue
            candidate = _join_fragments(fragments)
            if (not candidate or candidate == previous or _CHAT_STATUS_RE.fullmatch(candidate.strip())
                    or _CHAT_STATUS_RE.fullmatch(fragments[-1].strip())):
                last_seen = ""
                last_change = now
                preamble_since = None
                continue
            if _PREAMBLE_RE.match(candidate.lstrip()):
                if preamble_since is None:
                    preamble_since = now
            else:
                preamble_since = None
            waiting_for_preamble = (
                preamble_since is not None and not fresh_ready and now - preamble_since < preamble_grace
            )
            if candidate != last_seen or ready_count < ready_before or waiting_for_preamble:
                last_seen = candidate
                last_change = now
            elif now - last_change >= stable_s:
                return last_seen
        if last_seen:
            raise UITimeoutError(
                f"UI_REPLY_TIMEOUT: ChatGPT reply did not stabilize within {timeout_s}s"
            )
        raise UITimeoutError(f"UI_REPLY_TIMEOUT: ChatGPT produced no reply within {timeout_s}s")


def probe_chatgpt_ui(driver: ChatGptDesktopDriver | None = None) -> dict[str, Any]:
    """Return a compact health report for the ChatGPT desktop surface."""
    drv = driver or Win32ChatGptDriver()
    hwnd = drv.find_window()
    if not hwnd:
        return {
            "ok": False,
            "error_code": ChatGptWindowNotFoundError.code,
            "hint": f"launch via {CHATGPT_LAUNCHER}",
        }
    try:
        state = drv.probe_page(int(hwnd))
    except UIAdapterError as exc:
        return {"ok": False, "hwnd": int(hwnd), "error_code": exc.code, "reason": str(exc)}
    if not state.get("accessible"):
        return {
            "ok": False,
            "hwnd": int(hwnd),
            "error_code": ChatGptAccessibilityDisabledError.code,
            "hint": f"restart with {CHATGPT_ACCESSIBILITY_FLAG} via {CHATGPT_LAUNCHER}",
        }
    return {
        "ok": True,
        "hwnd": int(hwnd),
        "title": str(state.get("title") or ""),
        "documents": int(state.get("documents") or 0),
        "composer": bool(state.get("composer")),
        "texts": len(state.get("texts") or []),
    }


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Probe the ChatGPT desktop UIA surface")
    parser.add_argument("--probe", action="store_true", help="print a JSON health report")
    parser.parse_args(argv)
    report = probe_chatgpt_ui()
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report.get("ok") else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
