"""Loopback CDP (Variant A) discovery & DOM probe helper for Qwen Desktop Electron (<webview>)."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import threading
import time
from typing import Any
from urllib.parse import urlparse
import urllib.request

from websockets.sync.client import connect as ws_connect

from .events import redact_secrets
from .gemini_desktop_ui_adapter import UIAdapterError, UILeaseBusyError, UITimeoutError, assert_safe_for_ui


class UIStreamStalledError(UITimeoutError):
    """Raised when Qwen stops generating mid-stream without closing/completing."""

    code = "UI_STREAM_STALLED"


class UIReadyTimeoutError(UITimeoutError):
    """Raised when Qwen CDP endpoint or composer input does not become ready in time."""

    code = "UI_READY_TIMEOUT"


class UISubmitTimeoutError(UITimeoutError):
    """Raised when Qwen prompt insertion/submit does not confirm in time."""

    code = "UI_SUBMIT_TIMEOUT"


class UIFirstTokenTimeoutError(UITimeoutError):
    """Raised when Qwen generation never starts before first_token_timeout_s."""

    code = "UI_FIRST_TOKEN_TIMEOUT"

DEFAULT_QWEN_CDP_ENDPOINT = "http://127.0.0.1:9229"
DEFAULT_QWEN_MODEL = "Qwen4-Max"
_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}

_DOM_PROBE_JS = r"""
(() => {
  const summarize = (el) => ({
    tag: (el.tagName || '').toLowerCase(),
    id: el.id || '',
    role: el.getAttribute ? (el.getAttribute('role') || '') : '',
    placeholder: el.getAttribute ? (el.getAttribute('placeholder') || '') : '',
    ariaLabel: el.getAttribute ? (el.getAttribute('aria-label') || '') : '',
    contentEditable: el.isContentEditable || false,
    disabled: Boolean(el.disabled),
    cls: typeof el.className === 'string' ? el.className.slice(0, 120) : '',
    text: (el.innerText || el.textContent || '').trim().slice(0, 80),
  });
  const inputs = Array.from(document.querySelectorAll('textarea, [contenteditable="true"], [role="textbox"]')).slice(0, 10).map(summarize);
  const buttons = Array.from(document.querySelectorAll('button, [role="button"]')).slice(0, 20).map(summarize);
  return {
    readyState: document.readyState,
    title: document.title || '',
    url: location.href,
    inputCount: inputs.length,
    inputs,
    buttonCount: buttons.length,
    buttons,
  };
})()
""".strip()


class CdpUnavailableError(RuntimeError):
    """Raised when no local CDP endpoint is reachable on loopback."""

    code = "CDP_UNAVAILABLE"


class CdpProtocolError(RuntimeError):
    """Raised when CDP target evaluation returns a protocol or JS exception."""

    code = "CDP_PROTOCOL_ERROR"


@dataclass(frozen=True)
class CdpTarget:
    """Single target entry returned by Chrome/Electron /json endpoint."""

    id: str
    target_type: str
    title: str
    url: str
    ws_url: str


def _assert_loopback_url(url: str) -> str:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme not in {"http", "ws"} or host not in _LOOPBACK_HOSTS:
        raise CdpUnavailableError(f"Refusing non-loopback CDP endpoint: {url!r}")
    return url.rstrip("/")


def discover_cdp_targets(
    endpoint: str = DEFAULT_QWEN_CDP_ENDPOINT,
    *,
    timeout_s: float = 2.0,
) -> list[CdpTarget]:
    """Fetch target descriptors from http://127.0.0.1:9229/json."""
    base = _assert_loopback_url(endpoint)
    req = urllib.request.Request(f"{base}/json", headers={"Accept": "application/json"}, method="GET")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
    except Exception as exc:
        raise CdpUnavailableError(
            "CDP_UNAVAILABLE: Qwen CDP endpoint is not reachable at "
            f"{base}. Launch Qwen.exe with --remote-debugging-port=9229 --remote-debugging-address=127.0.0.1 ({exc})"
        ) from exc

    try:
        payload = json.loads(raw or "[]")
    except Exception as exc:
        raise CdpProtocolError(f"Invalid /json payload from {base}: {exc}") from exc

    targets: list[CdpTarget] = []
    for item in payload if isinstance(payload, list) else []:
        if not isinstance(item, dict):
            continue
        targets.append(
            CdpTarget(
                id=str(item.get("id") or ""),
                target_type=str(item.get("type") or ""),
                title=str(item.get("title") or ""),
                url=str(item.get("url") or ""),
                ws_url=str(item.get("webSocketDebuggerUrl") or ""),
            )
        )
    return targets


def select_qwen_cdp_target(targets: list[CdpTarget]) -> CdpTarget | None:
    """Pick the best Qwen <webview> or page target from CDP target list."""
    candidates = [
        t
        for t in targets
        if t.ws_url
        and not t.url.startswith("devtools://")
        and t.target_type in {"webview", "page"}
    ]
    if not candidates:
        return None

    def _score(t: CdpTarget) -> tuple[int, int]:
        url_l = t.url.lower()
        title_l = t.title.lower()
        is_qwen_url = int("qwen" in url_l or "qianwen" in url_l)
        is_webview = int(t.target_type == "webview")
        is_qwen_title = int("qwen" in title_l)
        return (is_qwen_url * 4 + is_webview * 2 + is_qwen_title, int(not url_l.startswith("file://")))

    return max(candidates, key=_score)


def _cdp_eval_on_ws(ws: Any, call_id: int, expression: str, *, timeout_s: float = 15.0) -> Any:
    """Evaluate a JS expression on an already-open CDP WebSocket."""
    expected_id = int(call_id)
    deadline = time.monotonic() + float(timeout_s)
    ws.send(
        json.dumps(
            {
                "id": expected_id,
                "method": "Runtime.evaluate",
                "params": {
                    "expression": expression,
                    "returnByValue": True,
                    "awaitPromise": True,
                },
            }
        )
    )
    while True:
        # Unrelated CDP events must consume the original deadline, not restart it.
        remaining = min(float(timeout_s), deadline - time.monotonic())
        if remaining <= 0:
            detail = (
                f"TimeoutError: CDP eval timed out after {timeout_s}s "
                f"waiting for response id={expected_id}"
            )
            raise CdpProtocolError(detail) from TimeoutError(detail)
        try:
            raw = ws.recv(timeout=remaining)
        except TimeoutError as exc:
            raise CdpProtocolError(
                f"TimeoutError: CDP eval timed out after {timeout_s}s waiting for response id={expected_id}"
            ) from exc
        msg = json.loads(raw)
        if msg.get("id") != expected_id:
            continue
        if "error" in msg:
            raise CdpProtocolError(f"CDP error: {msg['error']}")
        result = msg.get("result") or {}
        if "exceptionDetails" in result:
            raise CdpProtocolError(f"JS exception in CDP target: {result['exceptionDetails']}")
        return (result.get("result") or {}).get("value")


def cdp_eval(ws_url: str, expression: str, *, timeout_s: float = 15.0) -> Any:
    """Evaluate a JS expression via CDP Runtime.evaluate over loopback WebSocket."""
    _assert_loopback_url(ws_url)
    with ws_connect(ws_url, open_timeout=timeout_s, close_timeout=2.0, proxy=None, max_size=None) as ws:
        return _cdp_eval_on_ws(ws, 1, expression, timeout_s=timeout_s)


_QWEN_READ_STATE_JS = r"""
(() => {
  const turns = Array.from(document.querySelectorAll('.qwen-chat-message-assistant'));
  const last = turns.length ? turns[turns.length - 1] : null;
  const inThink = (el) => Boolean(
    el && (el.closest('.phase-think') || el.closest('[class*="phase-think"]'))
  );
  const inCodeBlock = (el) => Boolean(
    el && (
      el.closest('pre')
      || el.closest('.qwen-markdown-code')
      || el.closest('.qwen-markdown-code-header')
      || el.closest('.qwen-markdown-code-header-actions')
      || el.closest('[class*="code-block"]')
    )
  );
  const stopBtn = document.querySelector(
    'button[aria-label*="Остановить"], button[aria-label*="Stop"], button[class*="stop-button"], [class*="stop-generate"], div[class*="stop-button"], [class*="stop-icon"], [class*="send-"][class*="stop"], [data-testid*="stop"]'
  );
  const extractLang = (preEl, codeEl) => {
    const sources = [
      codeEl ? (codeEl.className || '') : '',
      codeEl && codeEl.parentElement ? (codeEl.parentElement.className || '') : '',
      preEl ? (preEl.className || '') : '',
    ].join(' ');
    let m = /\blanguage-([A-Za-z0-9_+-]+)\b/i.exec(sources);
    if (m) return m[1].toLowerCase();
    m = /\b(python|py|json|bash|sh|shell|javascript|js|typescript|ts|yaml|yml|powershell|ps1|sql|html|css|rust|go|cpp)\b/i.exec(sources);
    if (m) return m[1].toLowerCase();
    const hdr = preEl.querySelector('.qwen-markdown-code-header');
    if (hdr) {
      const firstWord = ((hdr.innerText || hdr.textContent || '').trim().split(/\s+/)[0] || '').toLowerCase();
      if (/^[a-z][a-z0-9_+-]{0,19}$/.test(firstWord)) return firstWord;
    }
    return '';
  };
  const renderNodeText = (node) => {
    if (!node) return '';
    if (!node.querySelectorAll || !node.querySelectorAll('pre').length) {
      return (node.innerText || node.textContent || '').trim();
    }
    const parts = [];
    const walk = (el) => {
      if (!el) return;
      if (String(el.tagName || '').toUpperCase() === 'PRE') {
        const codeEl = el.querySelector ? el.querySelector('code') : null;
        if (codeEl) {
          const lang = extractLang(el, codeEl);
          const rawCode = String(codeEl.textContent || codeEl.innerText || '').replace(/\r\n/g, '\n');
          const codeStreaming = Boolean(stopBtn) || Boolean(
            el.querySelector && el.querySelector('.qwen-markdown-code-body-streaming, [class*="code-body-streaming"]')
          );
          if (rawCode.trim()) {
            const fenceEnd = codeStreaming ? '' : '\n```';
            parts.push('\n```' + lang + '\n' + rawCode.replace(/\n+$/, '') + fenceEnd + '\n');
          }
          return;
        }
      }
      const kids = Array.from(el.childNodes || el.children || []);
      if (!kids.length) {
        const t = (el.innerText || el.textContent || '').trim();
        if (t) parts.push(t);
        return;
      }
      const hasPreDescendant = Boolean(el.querySelectorAll && el.querySelectorAll('pre').length);
      if (!hasPreDescendant) {
        const t = (el.innerText || el.textContent || '').trim();
        if (t) parts.push(t);
        return;
      }
      for (const child of kids) {
        if (child && child.nodeType === 3) {
          const tt = String(child.textContent || '').trim();
          if (tt) parts.push(tt);
        } else {
          walk(child);
        }
      }
    };
    walk(node);
    return parts.join('\n').trim();
  };
  let reply = '';
  let hasPhaseAnswer = false;
  let thinking = false;
  const hasFooterCopy = Boolean(
    last && Array.from(last.querySelectorAll(
      'button[aria-label="Копировать"], button[aria-label="Copy"], '
      + '.qwen-chat-package-comp-new-action-control-container-copy, '
      + '.response-message-footer-actions button, '
      + '[data-testid*="copy"], button[class*="copy"], '
      + '[class*="footer-action"] button, [class*="message-action"] button'
    )).some((btn) => !inCodeBlock(btn))
  );
  const hasStreamingCodeBody = Boolean(
    last && last.querySelector('.qwen-markdown-code-body-streaming, [class*="code-body-streaming"]')
  );
  if (last) {
    thinking = Boolean(last.querySelector('.phase-think, [class*="phase-think"]'));
    const answers = Array.from(last.querySelectorAll('.response-message-content.phase-answer'));
    if (answers.length) {
      hasPhaseAnswer = true;
      reply = answers.map(renderNodeText).filter(Boolean).join('\n\n').trim();
    } else {
      const mdNodes = Array.from(
        last.querySelectorAll('.custom-qwen-markdown, .qwen-markdown')
      ).filter(el => !inThink(el));
      if (mdNodes.length) reply = renderNodeText(mdNodes[mdNodes.length - 1]);
    }
  }
  const ta = document.querySelector('textarea.message-input-textarea, textarea[placeholder*="Qwen"]');
  const hasReadyReply = Boolean(reply) && (hasPhaseAnswer || hasFooterCopy);
  const thinkingNotReady = thinking && !(hasReadyReply && hasFooterCopy);
  return {
    title: document.title || '',
    url: location.href,
    hasInput: Boolean(ta),
    assistantCount: turns.length,
    reply,
    hasPhaseAnswer,
    hasFooterCopy,
    hasStopBtn: Boolean(stopBtn),
    thinking,
    hasStreamingCodeBody,
    streamingIncomplete: (Boolean(last) && !hasFooterCopy) || hasStreamingCodeBody,
    generating: Boolean(stopBtn) || thinkingNotReady || hasStreamingCodeBody || (Boolean(last) && !hasFooterCopy && !reply),
  };
})()
""".strip()

_NEW_CHAT_READY_TIMEOUT_S = 5.0
_NEW_CHAT_POLL_S = 0.1

_QWEN_NEW_CHAT_JS = r"""
(() => {
  const btn = document.querySelector('[aria-label="Новый чат"], [aria-label="New chat"], div.sidebar-entry-fixed-list-content');
  if (!btn) return false;
  btn.click();
  return true;
})()
""".strip()


def _build_qwen_submit_js(prompt: str, model: str = DEFAULT_QWEN_MODEL) -> str:
    prompt_lit = json.dumps(prompt, ensure_ascii=False)
    model_lit = json.dumps((model or "").strip(), ensure_ascii=False)
    return f"""
(async () => {{
  const text = {prompt_lit};
  const desiredModel = {model_lit};
  let selectedModel = '';
  let modelMatched = false;
  let availableModels = [];
  const trigger = document.querySelector(
    '.mms-trigger, .wms-trigger, [aria-label="Select Model"], [aria-label^="Модели"], [aria-label^="Select Model"], [aria-label^="Models"]'
  );
  if (trigger) {{
    selectedModel = (trigger.innerText || '').trim();
    const wantLower = desiredModel.toLowerCase();
    if (!desiredModel || selectedModel.toLowerCase() === wantLower) {{
      modelMatched = Boolean(selectedModel);
    }} else {{
      trigger.click();
      await new Promise(r => setTimeout(r, 300));
      const candidates = Array.from(document.querySelectorAll('.mms-list__item, .wms-list__item, [role="menuitem"], [role="option"]'));
      let matched = null;
      for (const item of candidates) {{
        const nameEl = item.querySelector ? item.querySelector('.mms-list__name-text, .wms-list__name-text') : null;
        const label = ((nameEl ? nameEl.innerText : item.innerText) || '').trim();
        if (label) availableModels.push(label);
        if (!matched && (label.toLowerCase() === wantLower || label.toLowerCase().includes(wantLower))) {{
          matched = item;
        }}
      }}
      if (matched) {{
        matched.click();
        await new Promise(r => setTimeout(r, 200));
        selectedModel = (trigger.innerText || '').trim();
        modelMatched = selectedModel.toLowerCase() === wantLower || selectedModel.toLowerCase().includes(wantLower);
      }} else {{
        document.dispatchEvent(new KeyboardEvent('keydown', {{ key: 'Escape', bubbles: true }}));
        if (document.body && typeof document.body.click === 'function') {{
          document.body.click();
        }}
        selectedModel = (trigger.innerText || '').trim();
      }}
    }}
  }}
  const ta = document.querySelector('textarea.message-input-textarea, textarea[placeholder*="Qwen"]');
  if (!ta) return {{ ok: false, error: 'QWEN_INPUT_NOT_FOUND', selectedModel, modelMatched, availableModels }};
  const prevTurns = document.querySelectorAll('.qwen-chat-message-assistant').length;
  ta.focus();
  const setter = Object.getOwnPropertyDescriptor(window.HTMLTextAreaElement.prototype, 'value')?.set;
  if (setter) {{
    setter.call(ta, text);
  }} else {{
    ta.value = text;
  }}
  ta.dispatchEvent(new Event('input', {{ bubbles: true }}));
  ta.dispatchEvent(new Event('change', {{ bubbles: true }}));
  await new Promise(r => setTimeout(r, 80));
  const sendBtn = document.querySelector('button.send-button');
  if (sendBtn && !sendBtn.disabled) {{
    sendBtn.click();
    return {{ ok: true, method: 'button', prevTurns, selectedModel, requestedModel: desiredModel, modelMatched, availableModels }};
  }}
  ta.dispatchEvent(new KeyboardEvent('keydown', {{
    key: 'Enter', code: 'Enter', keyCode: 13, which: 13, bubbles: true, cancelable: true
  }}));
  return {{ ok: true, method: 'enter', prevTurns, selectedModel, requestedModel: desiredModel, modelMatched, availableModels }};
}})()
""".strip()


def _has_unclosed_code_fence(text: str) -> bool:
    """Return True if *text* contains an opened markdown ``` fence without a closing fence."""
    if not text or "```" not in text:
        return False
    in_fence = False
    fence_len = 0
    for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        stripped = line.lstrip(" ")
        if len(line) - len(stripped) > 3:
            continue
        if not in_fence:
            if stripped.startswith("```"):
                ticks = len(stripped) - len(stripped.lstrip("`"))
                if "`" not in stripped[ticks:]:
                    in_fence = True
                    fence_len = ticks
        else:
            trimmed = stripped.rstrip()
            if len(trimmed) >= fence_len and set(trimmed) == {"`"}:
                in_fence = False
                fence_len = 0
    return in_fence


def _poll_qwen_ws_reply(
    ws: Any,
    *,
    call_id: int,
    prev_count: int,
    prev_reply: str,
    url: str,
    title: str,
    used_model: str,
    reply_timeout_s: float,
    stable_ms: int,
    requested_model: str = "",
    model_matched: bool | None = None,
    stream_stall_s: float = 45.0,
    first_token_timeout_s: float | None = None,
    completion_timeout_s: float | None = None,
    ready_s: float | None = None,
    submit_s: float | None = None,
) -> dict[str, Any]:
    """Shared stabilization poll loop for sync and split-lease Qwen CDP turns."""
    poll_started = time.monotonic()
    eff_completion = float(completion_timeout_s) if completion_timeout_s is not None else float(reply_timeout_s)
    eff_first_token = (
        float(first_token_timeout_s)
        if first_token_timeout_s is not None
        else min(45.0, eff_completion)
    )
    deadline = poll_started + eff_completion
    first_token_deadline = poll_started + eff_first_token
    first_token_at: float | None = None
    stable_s = max(0.05, float(stable_ms) / 1000.0)
    last_seen = ""
    last_change = poll_started
    last_nonempty_reply = ""
    last_content_change = poll_started
    inactive_since: float | None = None

    while time.monotonic() < deadline:
        state = _cdp_eval_on_ws(ws, call_id, _QWEN_READ_STATE_JS, timeout_s=10.0) or {}
        call_id += 1
        now = time.monotonic()
        cur_count = int(state.get("assistantCount") or 0)
        cur_reply = str(state.get("reply") or "").strip()
        if cur_reply and cur_reply != last_nonempty_reply:
            last_nonempty_reply = cur_reply
            last_content_change = now
        if state:
            is_thinking_only = (
                bool(state.get("thinking"))
                and not bool(state.get("hasPhaseAnswer"))
                and not cur_reply
            )
            is_active = bool(state.get("hasStopBtn")) or is_thinking_only
            if is_active:
                inactive_since = None
            elif inactive_since is None:
                inactive_since = now
        else:
            is_active = False
            inactive_since = None
        has_new_turn = cur_count > prev_count or (cur_reply and cur_reply != prev_reply)
        if first_token_at is None and (has_new_turn or is_active or bool(state.get("thinking"))):
            first_token_at = now
        if first_token_at is None and now >= first_token_deadline:
            raise UIFirstTokenTimeoutError(
                f"UI_FIRST_TOKEN_TIMEOUT: Qwen generation did not start within {eff_first_token:.1f}s "
                f"(assistantCount={cur_count}, prev_count={prev_count})"
            )
        has_unclosed_fence = _has_unclosed_code_fence(cur_reply)
        still_generating = (
            bool(state.get("generating"))
            or bool(state.get("hasStopBtn"))
            or bool(state.get("hasStreamingCodeBody"))
            or has_unclosed_fence
            or (has_new_turn and not state.get("hasPhaseAnswer") and not cur_reply)
        )
        if (
            has_new_turn
            and cur_reply
            and cur_reply != prev_reply
            and not state.get("hasFooterCopy")
            and not is_active
            and inactive_since is not None
            and (has_unclosed_fence or bool(state.get("hasStreamingCodeBody")) or bool(state.get("generating")))
            and (now - max(last_content_change, inactive_since)) >= float(stream_stall_s)
        ):
            stalled_for = now - max(last_content_change, inactive_since)
            raise UIStreamStalledError(
                f"UI_STREAM_STALLED: Qwen stream stalled for {stalled_for:.1f}s "
                f"without completing (reply_len={len(cur_reply)}, hasFooterCopy=False, "
                f"hasStopBtn=False, unclosed_fence={has_unclosed_fence})"
            )
        streaming_incomplete = bool(state.get("streamingIncomplete")) and not bool(
            state.get("hasFooterCopy")
        )
        if streaming_incomplete:
            required_stable_s = max(
                stable_s,
                6.0 if state.get("hasPhaseAnswer") and not still_generating else 10.0,
            )
        else:
            required_stable_s = stable_s

        # Lost or stale CDP samples cannot confirm a previously streaming fragment.
        if not cur_reply or cur_reply == prev_reply:
            last_seen = ""
            last_change = now
        elif has_new_turn and cur_reply != last_seen:
            last_seen = cur_reply
            last_change = now
        elif still_generating:
            last_change = now
        elif (
            last_seen
            and last_seen != prev_reply
            and not still_generating
            and not _has_unclosed_code_fence(last_seen)
            and (now - last_change) >= required_stable_s
        ):
            phase_timings = {
                "ready_s": round(ready_s, 4) if ready_s is not None else None,
                "submit_s": round(submit_s, 4) if submit_s is not None else None,
                "first_token_s": round(first_token_at - poll_started, 4) if first_token_at is not None else None,
                "completion_s": round(now - poll_started, 4),
            }
            out: dict[str, Any] = {
                "ok": True,
                "app": "qwen",
                "url": str(state.get("url") or url),
                "title": str(state.get("title") or title),
                "reply": last_seen,
                "phase_timings_s": phase_timings,
            }
            if used_model:
                out["model"] = used_model
            if requested_model:
                out["requested_model"] = requested_model
            if model_matched is not None:
                out["model_matched"] = model_matched
            return redact_secrets(out)
        time.sleep(min(0.15, stable_s / 3.0))

    state = _cdp_eval_on_ws(ws, call_id, _QWEN_READ_STATE_JS, timeout_s=10.0) or {}
    cur_reply = str(state.get("reply") or "").strip()
    streaming_incomplete = bool(state.get("streamingIncomplete")) and not bool(
        state.get("hasFooterCopy")
    )
    deadline_thinking_only = (
        bool(state.get("thinking"))
        and not bool(state.get("hasPhaseAnswer"))
        and not bool(state.get("hasFooterCopy"))
    )
    if (
        cur_reply
        and cur_reply != prev_reply
        and not state.get("generating")
        and not state.get("hasStopBtn")
        and not deadline_thinking_only
        and not state.get("hasStreamingCodeBody")
        and not streaming_incomplete
        and not _has_unclosed_code_fence(cur_reply)
    ):
        now_end = time.monotonic()
        out = {
            "ok": True,
            "app": "qwen",
            "url": str(state.get("url") or url),
            "title": str(state.get("title") or title),
            "reply": cur_reply,
            "recovered_on_deadline": True,
            "phase_timings_s": {
                "ready_s": round(ready_s, 4) if ready_s is not None else None,
                "submit_s": round(submit_s, 4) if submit_s is not None else None,
                "first_token_s": round(first_token_at - poll_started, 4) if first_token_at is not None else None,
                "completion_s": round(now_end - poll_started, 4),
            },
        }
        if used_model:
            out["model"] = used_model
        if requested_model:
            out["requested_model"] = requested_model
        if model_matched is not None:
            out["model_matched"] = model_matched
        return redact_secrets(out)

    raise UITimeoutError(
        "UI_REPLY_TIMEOUT: Qwen reply did not stabilize before timeout "
        f"(reply_len={len(cur_reply)}, hasFooterCopy={bool(state.get('hasFooterCopy'))}, "
        f"hasStopBtn={bool(state.get('hasStopBtn'))}, generating={bool(state.get('generating'))})"
    )


class QwenDesktopCdpAdapter:
    """Loopback CDP adapter for Qwen Desktop Electron (<webview>) chat roundtrips."""

    def __init__(self, *, endpoint: str = DEFAULT_QWEN_CDP_ENDPOINT) -> None:
        self.endpoint = _assert_loopback_url(endpoint)
        self._busy_lock = threading.Lock()

    def ask_desktop_chat(
        self,
        *,
        workspace_id: str,
        prompt: str,
        new_chat: bool = False,
        reply_timeout_s: float = 150.0,
        stable_ms: int = 1800,
        model: str = DEFAULT_QWEN_MODEL,
        ready_timeout_s: float = 15.0,
        submit_timeout_s: float = 15.0,
        first_token_timeout_s: float | None = None,
        completion_timeout_s: float | None = None,
    ) -> dict[str, Any]:
        """Submit a prompt to open Qwen Desktop <webview> over CDP and return stabilized reply."""
        if not isinstance(prompt, str) or not prompt.strip():
            raise UIAdapterError("prompt must be a non-empty string")
        assert_safe_for_ui(prompt)
        if not self._busy_lock.acquire(blocking=False):
            raise UILeaseBusyError("Qwen CDP chat roundtrip is already in progress")
        try:
            t_ready = time.monotonic()
            targets = discover_cdp_targets(self.endpoint, timeout_s=min(3.0, float(ready_timeout_s)))
            selected = select_qwen_cdp_target(targets)
            if selected is None or not selected.ws_url:
                raise CdpUnavailableError(
                    f"CDP_UNAVAILABLE: No Qwen <webview> target found at {self.endpoint}"
                )

            with ws_connect(
                selected.ws_url,
                open_timeout=min(10.0, float(ready_timeout_s)),
                close_timeout=2.0,
                proxy=None,
                max_size=None,
            ) as ws:
                call_id = 1
                if new_chat:
                    _cdp_eval_on_ws(ws, call_id, _QWEN_NEW_CHAT_JS, timeout_s=min(10.0, float(ready_timeout_s)))
                    call_id += 1
                    call_id = _poll_assistant_count_zero(
                        ws,
                        call_id,
                        timeout_s=min(_NEW_CHAT_READY_TIMEOUT_S, float(ready_timeout_s)),
                        poll_s=_NEW_CHAT_POLL_S,
                    )

                try:
                    call_id, before = _wait_qwen_input_ready(ws, call_id, timeout_s=float(ready_timeout_s))
                except CdpProtocolError as exc:
                    raise UIReadyTimeoutError(f"UI_READY_TIMEOUT: {exc}") from exc
                ready_s = time.monotonic() - t_ready
                prev_count = int(before.get("assistantCount") or 0)
                prev_reply = str(before.get("reply") or "")

                t_submit = time.monotonic()
                try:
                    submit_res = _cdp_eval_on_ws(
                        ws,
                        call_id,
                        _build_qwen_submit_js(prompt, model=model),
                        timeout_s=float(submit_timeout_s),
                    ) or {}
                except CdpProtocolError as exc:
                    if "TimeoutError" in str(exc):
                        raise UISubmitTimeoutError(f"UI_SUBMIT_TIMEOUT: {exc}") from exc
                    raise
                submit_s = time.monotonic() - t_submit
                call_id += 1
                if not submit_res.get("ok"):
                    raise CdpProtocolError(str(submit_res.get("error") or "Failed to submit prompt to Qwen DOM"))
                used_model = str(submit_res.get("selectedModel") or "").strip()
                raw_matched = submit_res.get("modelMatched")
                model_matched = bool(raw_matched) if isinstance(raw_matched, bool) else None

                return _poll_qwen_ws_reply(
                    ws,
                    call_id=call_id,
                    prev_count=prev_count,
                    prev_reply=prev_reply,
                    url=selected.url,
                    title=selected.title,
                    used_model=used_model,
                    reply_timeout_s=reply_timeout_s,
                    stable_ms=stable_ms,
                    requested_model=model,
                    model_matched=model_matched,
                    first_token_timeout_s=first_token_timeout_s,
                    completion_timeout_s=completion_timeout_s,
                    ready_s=ready_s,
                    submit_s=submit_s,
                )
        finally:
            self._busy_lock.release()

    def submit_desktop_chat(
        self,
        *,
        workspace_id: str,
        prompt: str,
        new_chat: bool = False,
        model: str = DEFAULT_QWEN_MODEL,
        ready_timeout_s: float = 15.0,
        submit_timeout_s: float = 15.0,
    ) -> dict[str, Any]:
        """Submit prompt to Qwen CDP and release the short busy lock immediately."""
        if not isinstance(prompt, str) or not prompt.strip():
            raise UIAdapterError("prompt must be a non-empty string")
        assert_safe_for_ui(prompt)
        if not self._busy_lock.acquire(blocking=False):
            raise UILeaseBusyError("Qwen CDP chat roundtrip is already in progress")
        try:
            t_ready = time.monotonic()
            targets = discover_cdp_targets(self.endpoint, timeout_s=min(3.0, float(ready_timeout_s)))
            selected = select_qwen_cdp_target(targets)
            if selected is None or not selected.ws_url:
                raise CdpUnavailableError(
                    f"CDP_UNAVAILABLE: No Qwen <webview> target found at {self.endpoint}"
                )
            with ws_connect(
                selected.ws_url,
                open_timeout=min(10.0, float(ready_timeout_s)),
                close_timeout=2.0,
                proxy=None,
                max_size=None,
            ) as ws:
                call_id = 1
                if new_chat:
                    _cdp_eval_on_ws(ws, call_id, _QWEN_NEW_CHAT_JS, timeout_s=min(10.0, float(ready_timeout_s)))
                    call_id += 1
                    call_id = _poll_assistant_count_zero(
                        ws,
                        call_id,
                        timeout_s=min(_NEW_CHAT_READY_TIMEOUT_S, float(ready_timeout_s)),
                        poll_s=_NEW_CHAT_POLL_S,
                    )
                try:
                    call_id, before = _wait_qwen_input_ready(ws, call_id, timeout_s=float(ready_timeout_s))
                except CdpProtocolError as exc:
                    raise UIReadyTimeoutError(f"UI_READY_TIMEOUT: {exc}") from exc
                ready_s = time.monotonic() - t_ready
                prev_count = int(before.get("assistantCount") or 0)
                prev_reply = str(before.get("reply") or "")
                t_submit = time.monotonic()
                try:
                    submit_res = _cdp_eval_on_ws(
                        ws,
                        call_id,
                        _build_qwen_submit_js(prompt, model=model),
                        timeout_s=float(submit_timeout_s),
                    ) or {}
                except CdpProtocolError as exc:
                    if "TimeoutError" in str(exc):
                        raise UISubmitTimeoutError(f"UI_SUBMIT_TIMEOUT: {exc}") from exc
                    raise
                submit_s = time.monotonic() - t_submit
                if not submit_res.get("ok"):
                    raise CdpProtocolError(str(submit_res.get("error") or "Failed to submit prompt to Qwen DOM"))
                used_model = str(submit_res.get("selectedModel") or "").strip()
                raw_matched = submit_res.get("modelMatched")
                model_matched = bool(raw_matched) if isinstance(raw_matched, bool) else None
            return {
                "ws_url": selected.ws_url,
                "url": selected.url,
                "title": selected.title,
                "prev_count": prev_count,
                "prev_reply": prev_reply,
                "used_model": used_model,
                "requested_model": model,
                "model_matched": model_matched,
                "phase_timings_s": {
                    "ready_s": round(ready_s, 4),
                    "submit_s": round(submit_s, 4),
                },
            }
        finally:
            self._busy_lock.release()

    def await_desktop_chat_reply(
        self,
        *,
        ws_url: str,
        url: str,
        title: str,
        prev_count: int,
        prev_reply: str,
        used_model: str = "",
        reply_timeout_s: float = 180.0,
        stable_ms: int = 1800,
        first_token_timeout_s: float | None = None,
        completion_timeout_s: float | None = None,
        ready_s: float | None = None,
        submit_s: float | None = None,
    ) -> dict[str, Any]:
        """Poll an already-submitted Qwen CDP turn until stabilized without holding _busy_lock."""
        with ws_connect(
            ws_url, open_timeout=10.0, close_timeout=2.0, proxy=None, max_size=None
        ) as ws:
            return _poll_qwen_ws_reply(
                ws,
                call_id=1,
                prev_count=prev_count,
                prev_reply=prev_reply,
                url=url,
                title=title,
                used_model=used_model,
                reply_timeout_s=reply_timeout_s,
                stable_ms=stable_ms,
                first_token_timeout_s=first_token_timeout_s,
                completion_timeout_s=completion_timeout_s,
                ready_s=ready_s,
                submit_s=submit_s,
            )

    def read_desktop_chat(self, *, workspace_id: str) -> dict[str, Any]:
        """Read the open Qwen chat via CDP without sending a prompt or starting a chat."""
        if not self._busy_lock.acquire(blocking=False):
            raise UILeaseBusyError("Qwen CDP chat roundtrip is already in progress")
        try:
            targets = discover_cdp_targets(self.endpoint, timeout_s=3.0)
            selected = select_qwen_cdp_target(targets)
            if selected is None or not selected.ws_url:
                raise CdpUnavailableError(
                    f"CDP_UNAVAILABLE: No Qwen <webview> target found at {self.endpoint}"
                )
            with ws_connect(
                selected.ws_url,
                open_timeout=10.0,
                close_timeout=2.0,
                proxy=None,
                max_size=None,
            ) as ws:
                state = _cdp_eval_on_ws(ws, 1, _QWEN_READ_STATE_JS, timeout_s=10.0) or {}
            if not isinstance(state, dict):
                raise CdpProtocolError("Qwen read-state returned a non-object")
            return redact_secrets(
                {
                    "ok": True,
                    "app": "qwen",
                    "workspace_id": workspace_id,
                    "url": str(state.get("url") or selected.url),
                    "title": str(state.get("title") or selected.title),
                    "reply": str(state.get("reply") or ""),
                    "assistantCount": int(state.get("assistantCount") or 0),
                    "generating": bool(state.get("generating")),
                    "hasPhaseAnswer": bool(state.get("hasPhaseAnswer")),
                    "hasFooterCopy": bool(state.get("hasFooterCopy")),
                    "hasStopBtn": bool(state.get("hasStopBtn")),
                    "streamingIncomplete": bool(state.get("streamingIncomplete")),
                }
            )
        finally:
            self._busy_lock.release()


def _wait_qwen_input_ready(
    ws: Any,
    call_id: int,
    *,
    timeout_s: float = 15.0,
    poll_s: float = 0.25,
) -> tuple[int, dict[str, Any]]:
    """Wait until Qwen Desktop composer textarea is hydrated in the DOM."""
    deadline = time.monotonic() + float(timeout_s)
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise CdpProtocolError(
                f"QWEN_INPUT_NOT_FOUND: composer textarea not hydrated within {timeout_s}s"
            )
        state = _cdp_eval_on_ws(
            ws,
            call_id,
            _QWEN_READ_STATE_JS,
            timeout_s=min(10.0, remaining),
        ) or {}
        call_id += 1
        if isinstance(state, dict) and state.get("hasInput") is True:
            return call_id, state
        step = min(float(poll_s), max(0.0, deadline - time.monotonic()))
        if step > 0:
            time.sleep(step)


def _poll_assistant_count_zero(ws: Any, call_id: int, *, timeout_s: float, poll_s: float) -> int:
    """Poll read-state until assistantCount is 0. Returns the next CDP call id."""
    deadline = time.monotonic() + float(timeout_s)
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise UITimeoutError(
                "UI_REPLY_TIMEOUT: Qwen new chat did not reach assistantCount==0 "
                f"within {timeout_s}s"
            )
        state = _cdp_eval_on_ws(
            ws,
            call_id,
            _QWEN_READ_STATE_JS,
            timeout_s=min(10.0, remaining),
        ) or {}
        call_id += 1
        if isinstance(state, dict) and int(state.get("assistantCount") or 0) == 0:
            return call_id
        step = min(float(poll_s), max(0.0, deadline - time.monotonic()))
        if step > 0:
            time.sleep(step)


def probe_qwen_cdp(endpoint: str = DEFAULT_QWEN_CDP_ENDPOINT, *, timeout_s: float = 5.0) -> dict[str, Any]:
    """Inspect Qwen Desktop CDP targets and summarize interactive DOM elements."""
    targets = discover_cdp_targets(endpoint, timeout_s=min(timeout_s, 3.0))
    selected = select_qwen_cdp_target(targets)
    dom_summary: Any = None
    if selected is not None:
        dom_summary = cdp_eval(selected.ws_url, _DOM_PROBE_JS, timeout_s=timeout_s)
    return redact_secrets(
        {
            "ok": selected is not None,
            "endpoint": endpoint,
            "target_count": len(targets),
            "targets": [
                {"id": t.id, "type": t.target_type, "title": t.title, "url": t.url}
                for t in targets
            ],
            "selected": (
                {
                    "id": selected.id,
                    "type": selected.target_type,
                    "title": selected.title,
                    "url": selected.url,
                }
                if selected is not None
                else None
            ),
            "dom_probe": dom_summary,
        }
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Inspect Qwen Desktop CDP targets")
    parser.add_argument("--endpoint", default=DEFAULT_QWEN_CDP_ENDPOINT)
    parser.add_argument("--probe", action="store_true", help="Probe targets and summarize DOM elements")
    args = parser.parse_args(argv)
    if args.probe:
        try:
            out = probe_qwen_cdp(args.endpoint)
        except (CdpUnavailableError, CdpProtocolError) as exc:
            print(json.dumps({"ok": False, "error_code": exc.code, "error": str(exc)}, ensure_ascii=False, indent=2))
            return 1
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0 if out.get("ok") else 1
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
