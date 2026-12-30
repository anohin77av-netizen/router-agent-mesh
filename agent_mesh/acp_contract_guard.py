"""WP2 fail-closed ACP contract guard for single-agent native ACP pilot (agy).

Target repo path: agent_mesh/acp_contract_guard.py

Invariants:
- Single-agent pilot allowlist: ACP_NATIVE_ALLOWLIST defaults to ("agy",).
- Fail-closed UNSUPPORTED_ACP_OP (-32601 / HTTP 501): unsupported agents or ACP
  operations NEVER fall back silently to shell execution.
- Contour 1 (Pre-dispatch): MK4 hop_depth == 0 check, read-only flag check,
  module scoping (allowed_modules), and synchronous MK7 secret scan via
  scripts/redaction.py (`redact(text, generic=False) != text`).
- SessionPool containment: fail_closed_on_quarantined_key=True, verified tree
  proof required on close, STOP_UNKNOWN -> AcpQuarantineHoldError.
- Contour 2 (Post-run Egress, STRICTLY OUTSIDE AcpSessionPool._lock, turn_lock,
  and SQLite transactions): Level-3 egress shaping (max_inline_bytes=8192 ->
  stored_as_artifact with sha256) and optional anomaly egress filter hook.
"""

from __future__ import annotations

import hashlib
import importlib
import importlib.util
import json
import math
import os
import re
import secrets
import subprocess
import threading
import time
from collections import deque
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Literal, cast

from .acp_client import (
    AcpClient,
    AcpClientError,
    AcpSessionNotFoundError,
    _extract_session_failure,
    _extract_update_texts,
    validate_auto_compact_override,
)
from .ps_containment import (
    _foreach_body_contained, _ruff_args_readonly, is_trusted_python_head,
    pytest_override_ok, script_stays_contained, script_view,
)
from .permission_buffer import _permission_metrics, scratch_pipeline_stage_ok, smart_script_view
from .governance_constants import BLOCKED_NESTED_CLIS
from .session_modes import (
    PROFILE_SESSION_CAPABILITIES,
    UNSUPPORTED_ACP_OP_CODE,
    UnsupportedAcpOperationError,
    validate_session_id,
)
from .session_pool import (
    AcpSessionPool,
    ClientOwnershipState,
    SessionPoolKey,
    UnconfirmedTurnError,
)

DEFAULT_ACP_NATIVE_ALLOWLIST: frozenset[str] = frozenset({"agy"})
WP5_DEFAULT_ACP_NATIVE_ALLOWLIST: frozenset[str] = frozenset(
    {"agy", "grok", "qwen", "codex_acp", "claude_acp"}
)
_NATIVE_ACP_ALLOWLIST_ALIASES: dict[str, str] = {
    "agy_acp": "agy",
    "grok_acp": "grok",
    "qwen_acp": "qwen",
}
MAX_WP2_ACP_NATIVE_AGENTS: int = 1
DEFAULT_MAX_INLINE_BYTES: int = 8192
DEFAULT_AGY_ACP_MODEL: str = "gemini-helium-high"
_WT_WALK_SKIP_DIRS: frozenset[str] = frozenset({
    ".git", "__pycache__", ".venv", ".ruff_cache", ".pytest_cache",
    ".mypy_cache", ".tmp", ".pyinstaller_cache", ".hypothesis", ".tox", "node_modules",
})


def _filter_git_ignored(workspace: Path, rel_paths: list[str]) -> list[str]:
    """Exclude git-ignored relative paths from detected_fs_mods; fail open on non-git/errors."""
    if not rel_paths or not (workspace / ".git").exists():
        return rel_paths
    try:
        from .safe_git import git_command, git_env

        cmd = [
            arg for arg in git_command(workspace, "check-ignore", "--stdin", "-z")
            if arg != "--literal-pathspecs"
        ]
        proc = subprocess.run(
            cmd,
            input="\0".join(rel_paths).encode("utf-8"),
            capture_output=True,
            timeout=5.0,
            check=False,
            env=git_env(),
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        return rel_paths
    if proc.returncode != 0:
        return rel_paths
    ignored = {p.replace("\\", "/") for p in proc.stdout.decode("utf-8", errors="replace").split("\0") if p}
    return [p for p in rel_paths if p not in ignored]


def _resolve_default_acp_model(
    agent: str, env: Mapping[str, str] | None = None
) -> str | None:
    norm = _NATIVE_ACP_ALLOWLIST_ALIASES.get(agent.strip().lower(), agent.strip().lower())
    if norm != "agy":
        return None
    source = os.environ if env is None else env
    override = str(source.get("ROUTER_AGY_ACP_DEFAULT_MODEL", "")).strip()
    if override.lower() in {"none", "off", "default"}:
        return None
    return override or DEFAULT_AGY_ACP_MODEL


def resolve_acp_native_allowlist(
    env: Mapping[str, str] | None = None,
    *,
    default: Iterable[str] = WP5_DEFAULT_ACP_NATIVE_ALLOWLIST,
) -> frozenset[str]:
    """Resolve native ACP agent allowlist from ACP_NATIVE_ALLOWLIST env var."""
    source = os.environ if env is None else env
    raw = source.get("ACP_NATIVE_ALLOWLIST")
    if raw is not None:
        parsed = frozenset(
            part.strip().lower() for part in str(raw).split(",") if part.strip()
        )
        if parsed:
            return parsed
    return frozenset(
        str(item).strip().lower() for item in default if str(item).strip()
    )

VALID_MODULES: frozenset[str] = frozenset(
    {
        "code_read",
        "code_verify",
        "code_edit",
        "cad_kompas",
        "data_sql_web",
        "ops_desktop",
    }
)

CapabilityModule = Literal[
    "code_read",
    "code_verify",
    "code_edit",
    "cad_kompas",
    "data_sql_web",
    "ops_desktop",
]

# Native ACP operations permitted per verified agent in WP2/WP5.
# Operations absent here (e.g. 'fork', 'raw_shell_exec', 'write_apply', or
# 'close_session' for qwen) fail closed with UNSUPPORTED_ACP_OP and never fall
# back to shell execution.
_NATIVE_ACP_OPERATIONS = frozenset(
    {"start", "resume", "deliver_existing", "prompt", "list_sessions", "cancel", "close_session"}
)
_NATIVE_ACP_WITH_FORK = _NATIVE_ACP_OPERATIONS | {"fork"}
ACP_SUPPORTED_OPERATIONS: dict[str, frozenset[str]] = {
    "agy": _NATIVE_ACP_WITH_FORK,
    "agy_acp": _NATIVE_ACP_WITH_FORK,
    "grok": _NATIVE_ACP_OPERATIONS,
    "grok_acp": _NATIVE_ACP_OPERATIONS,
    "qwen": _NATIVE_ACP_OPERATIONS - {"close_session"},
    "qwen_acp": _NATIVE_ACP_OPERATIONS - {"close_session"},
    "codex_acp": _NATIVE_ACP_WITH_FORK,
    "claude_acp": _NATIVE_ACP_WITH_FORK,
}

_FORBIDDEN_WRITE_MODES: frozenset[str] = frozenset(
    {
        "write",
        "edit",
        "accept-edits",
        "auto",
        "full-auto",
        "dangerously-skip-permissions",
        "yolo",
    }
)

_LEADING_SLASH_CMD_RE = re.compile(r"^\s*(/[^\s]+)")
_READING_EXTEND_RE = re.compile(
    r"(\[READING_EXTEND\]|беру\s+время\s+на\s+чтение|taking\s+(?:more|additional)\s+time\s+to\s+read)",
    re.IGNORECASE,
)

_SUBSTANTIVE_RESULT_RE = re.compile(
    r"(?:"
    r"```"
    r"|\{[^{}\n]*:[^{}\n]*\}"
    r"|\b(?:VERDICT|FINDING|FINDINGS)\s*[:=-]"
    r"|\b(?:P[012]|PASS|FAIL|APPROVED|REJECTED)\b"
    r"|\bline\s+\d+\b"
    r"|\b[A-Za-z0-9_./\\-]+\.(?:py|js|ts|json|ya?ml|toml|sql|md):\d+"
    r")"
)
_EXPLICIT_NOOP_RE = re.compile(
    r"(?:"
    r"no\s+changes?\s+(?:needed|required|necessary|made)"
    r"|already\s+(?:fixed|clean|implemented|up\s+to\s+date)"
    r"|nothing\s+to\s+(?:change|fix|update)"
    r"|изменени[яй]\s+не\s+требуется"
    r"|уже\s+исправлено"
    r"|правок\s+не\s+требуется"
    r")",
    re.IGNORECASE,
)

_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?…])\s+|\n+")
_INTENT_SENTENCE_RE = re.compile(
    r"^[\s>*#\-–—]*(?:(?:ok(?:ay)?|sure|now|first|next|then|хорошо|теперь|сначала|затем|далее|сейчас)[,!]?\s+)*"
    r"(?:i(?:['’]ll|\s+will|\s*['’]m\s+going\s+to|\s+am\s+going\s+to)\b|let\s+me\b"
    r"|(?:я\s+)?(?:проверю|изучу|посмотрю|проанализирую|проведу|прочитаю|открою)\b|начинаю\b|приступаю\b)",
    re.IGNORECASE,
)
# A statement about what was found, as opposed to what is going to be looked at.
_OUTCOME_RE = re.compile(
    r"\bno\s+(?:\w+\s+){0,2}(?:bugs?|issues?|problems?|vulnerabilit(?:y|ies)|errors?|defects?|changes?)\b"
    r"|\b(?:is|are)\s+(?:correct|safe|fine|broken|vulnerable|wrong)\b"
    r"|не\s+(?:найден|обнаружен)|(?:обнаружен|найден)(?:а|о|ы)?\b|изменени[яй]\s+не\s+требуется",
    re.IGNORECASE,
)
# Structured evidence counts wherever it appears.
_STRUCTURED_RESULT_RE = re.compile(r"```|\{[^{}\n]*:[^{}\n]*\}|\b(?:VERDICT|FINDINGS?)\s*[:=]\s*\S")


_GREETING_RE = re.compile(
    r"^(?:(?:hello|hi|hey|great question|good question|thanks|thank you|certainly|absolutely|got it"
    r"|привет|здравствуйте|отличный вопрос|хороший вопрос|конечно|понял|спасибо)\b[^.!?\n]{0,30}[.!?,]\s*)+",
    re.IGNORECASE,
)


def _has_result(text: str) -> bool:
    """Evidence of an outcome. Words such as PASS, P1 or 'line 10' inside a promise are not one."""
    if _STRUCTURED_RESULT_RE.search(text):
        return True
    for sentence in _SENTENCE_SPLIT_RE.split(text):
        if not _INTENT_SENTENCE_RE.match(sentence):
            if _SUBSTANTIVE_RESULT_RE.search(sentence) or _OUTCOME_RE.search(sentence):
                return True
            continue
        # A promise counts only when it states the outcome after a colon or dash.
        parts = re.split(r":\s|\s[—–]\s", sentence, maxsplit=1)
        if len(parts) == 2 and _OUTCOME_RE.search(parts[1]):
            return True
    return False


def _check_substantive_acp_output(
    *,
    reply_text: str,
    read_only: bool,
    allow_worktree_write: bool,
    files_modified: Sequence[str],
    has_successful_write_cb: bool,
    denied_tool_count: int,
    tool_err_count: int,
) -> str | None:
    """Reject preamble-only, tool-denied, and empty write completions (P0-2)."""
    stripped = (reply_text or "").strip()
    if not stripped:
        return None if has_successful_write_cb else "empty_response"

    body = _GREETING_RE.sub("", stripped)  # "Hello! I'll check..." is still only a promise
    has_substance = _has_result(body)
    is_preamble = bool(_INTENT_SENTENCE_RE.match(body)) and not has_substance

    if (
        (denied_tool_count > 0 or tool_err_count > 0)
        and not has_successful_write_cb
        and len(stripped) < 512
        and not has_substance
    ):
        return "tool_denied_incomplete"

    if allow_worktree_write and not read_only and not files_modified and not has_successful_write_cb:
        if _EXPLICIT_NOOP_RE.search(stripped) and denied_tool_count == 0 and tool_err_count == 0:
            return None
        if len(stripped) < 300 and is_preamble:
            return "write_noop_incomplete"

    if len(stripped) < 420 and is_preamble:
        return "preamble_only_incomplete"

    return None

_FALLBACK_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{16,}"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|AIza|sk-)[A-Za-z0-9_\-]{12,}"),
    re.compile(
        r"(?i)\b(?:api[_-]?key|password|passwd|secret|private[_-]?key)\s*[:=]\s*"
        r"(?:"
        r"['\"][^\s'\",;}{]{10,}['\"]"
        r"|(?!None\b|True\b|False\b|null\b|true\b|false\b"
        r"|(?:Optional|Union|Literal|Callable|Sequence|Mapping|Iterable|list|dict|tuple|set|frozenset)\["
        r"|[A-Za-z_][A-Za-z0-9_.]*\([A-Za-z0-9_., ]*\))"
        r"[^\s'\",;}{]{10,}"
        r")"
    ),
    re.compile(r"-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----"),
)

SecretScanner = Callable[[str], bool]
PostRunEgressFilter = Callable[["AcpTurnResult"], dict[str, Any]]


class AcpContractError(RuntimeError):
    """Base fail-closed error for ACP contract enforcement."""

    code: str = "ACP_CONTRACT_ERROR"
    rpc_code: int = -32002
    http_status: int = 400
    allow_shell_fallback: bool = False

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        rpc_code: int | None = None,
        http_status: int | None = None,
    ) -> None:
        super().__init__(message)
        if code is not None:
            self.code = code
        if rpc_code is not None:
            self.rpc_code = int(rpc_code)
        if http_status is not None:
            self.http_status = int(http_status)


class AcpPolicyViolationError(AcpContractError):
    """Raised when MK4, MK7 secret scan, read-only, or module policy blocks a turn."""

    code: str = "POLICY_DENIED"
    rpc_code: int = -32002
    http_status: int = 403


class AcpQuarantineHoldError(AcpContractError):
    """Raised when a session key is quarantined after unverified stop/cleanup."""

    code: str = "STOP_UNKNOWN_HOLD"
    rpc_code: int = -32002
    http_status: int = 409


class AcpSessionNotFoundContractError(AcpContractError):
    """Raised when native ACP reports JSON-RPC -32002 (session does not exist)."""

    code: str = "SESSION_NOT_FOUND"
    rpc_code: int = -32002
    http_status: int = 404


StallReason = Literal["STOP_STALL_TTFT", "STOP_STALL_IDLE", "STOP_LOOP"]


class AcpStallError(AcpContractError):
    def __init__(self, reason: StallReason, *, stop_confirmed: bool = False) -> None:
        super().__init__(reason, code=reason)
        self.reason = reason
        self.stop_confirmed = stop_confirmed


@dataclass(frozen=True)
class TurnWatchdogConfig:
    ttft_timeout_s: float = 35.0
    idle_timeout_s: float = 45.0
    max_repeat_tool_calls: int = 4
    poll_interval_s: float = 2.0
    thought_counts_as_first_token: bool = True
    suppress_repeated_status: bool = False
    # Identical repeated tool-call/plan updates (machine keepalives). None: they count as progress
    # (historical behaviour). A number: they are not progress, but keep the turn open for at most
    # that many extra seconds after its last distinct progress. 0 is the strict mode.
    # Repeated message/thought text is governed only by suppress_repeated_status.
    keepalive_grace_s: float | None = None

    def __post_init__(self) -> None:
        grace = self.keepalive_grace_s
        if grace is not None and (
            isinstance(grace, bool) or not isinstance(grace, (int, float))
            or not math.isfinite(grace) or not 0 <= grace <= 3600
        ):
            raise ValueError("keepalive grace must be between 0 and 3600 seconds")
        for value in (self.ttft_timeout_s, self.idle_timeout_s, self.poll_interval_s):
            if not math.isfinite(value) or value <= 0:
                raise ValueError("watchdog intervals must be finite and positive")
        if not isinstance(self.max_repeat_tool_calls, int) or not 1 <= self.max_repeat_tool_calls <= 6:
            raise ValueError("repeat threshold must be between 1 and 6")


class TurnTelemetryTracker:
    def __init__(self, config: TurnWatchdogConfig, *, clock: Callable[[], float] = time.monotonic):
        self.config = config
        self.run_ref = ""
        self.clock = clock
        self.started_at = self.last_progress_at = clock()
        self.first_token_at: float | None = None
        self.max_gap_s = 0.0
        self.progress_events = 0
        self.last_keepalive_at = self.started_at
        self._grace = config.keepalive_grace_s
        self._last_status: bytes | None = None
        self.signatures: deque[tuple[str, str]] = deque(maxlen=6)
        self._max_usage_used: int = 0
        self._updates: dict[tuple[str, str], bytes] = {}

    def _duplicate(self, kind: str, key: str, payload: Any) -> bool:
        # Keep only fingerprints, bounded per turn. Stream chunks can legitimately repeat.
        fingerprint = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).digest()
        slot = (kind, key)
        previous = self._updates.pop(slot, None)
        if len(self._updates) >= 128:
            del self._updates[next(iter(self._updates))]
        self._updates[slot] = fingerprint
        return previous == fingerprint

    def record_update(self, upd: dict[str, Any]) -> None:
        update = upd.get("update", upd)
        if not isinstance(update, dict):
            return
        kind = update.get("sessionUpdate")
        call_id = update.get("toolCallId") or update.get("tool_call_id")
        if self._grace is not None:
            if kind == "plan" and self._duplicate("plan", "", update.get("entries", update)):
                return  # A repeated plan provides no evidence of an active tool.
            identified = isinstance(call_id, str) and bool(call_id)
            if kind == "tool_call_update" or (kind == "tool_call" and identified):
                # Ignore envelope clocks, never timestamps inside actual input or output.
                payload = {k: v for k, v in update.items() if k not in ("timestamp", "updatedAt", "updated_at")}
                if self._duplicate(kind, call_id if identified else "", payload):
                    if update.get("status") in ("in_progress", "running", "working"):
                        self.last_keepalive_at = self.clock()
                    return
        if kind == "tool_call":
            name = update.get("name") or update.get("title") or update.get("kind")
            args = update.get("rawInput", update.get("args"))
            locations = update.get("locations")
            has_identity_payload = bool(args) or bool(locations)
            if name and (has_identity_payload or update.get("status") != "pending"):
                sig_payload = args if args is not None else locations
                digest = hashlib.sha256(json.dumps(sig_payload, sort_keys=True).encode()).hexdigest()
                if not (isinstance(call_id, str) and call_id
                        and self._duplicate("signature", call_id, [name, digest])):
                    self.signatures.append((str(name), digest))
        elif kind in ("agent_message_chunk", "agent_thought_chunk"):
            content = update.get("content")
            text = content.get("text") if isinstance(content, dict) else content
            if not text:
                return
            is_reading_extend = isinstance(text, str) and bool(_READING_EXTEND_RE.search(text))
            if (
                not is_reading_extend
                and self.config.suppress_repeated_status
                and isinstance(text, str)
                and len(text.strip()) >= 8
            ):
                status = hashlib.sha256(text.strip().encode()).digest()
                if status == self._last_status:
                    return  # repeated chatter never holds the turn open: a looping model sounds like this
                self._last_status = status
            elif is_reading_extend:
                self._last_status = None
        elif kind == "usage_update":
            used = update.get("used")
            if isinstance(used, int) and not isinstance(used, bool) and used > self._max_usage_used:
                self._max_usage_used = used
                self._mark_progress()
            return
        elif kind not in ("tool_call_update", "plan"):
            return
        if kind not in ("agent_message_chunk", "agent_thought_chunk"):
            self._last_status = None
        self._mark_progress()
        if self.first_token_at is None and (
            kind in ("tool_call", "agent_message_chunk")
            or (self.config.thought_counts_as_first_token and kind == "agent_thought_chunk")
        ):
            self.first_token_at = self.last_progress_at

    def _mark_progress(self) -> None:
        now = self.clock()
        if self.progress_events:
            self.max_gap_s = max(self.max_gap_s, now - self.last_progress_at)
        self.progress_events += 1
        self.last_progress_at = now

    def snapshot(self, now: float) -> dict[str, Any]:
        """Observation only: durations in seconds, no raw updates."""
        return {
            "first_token_s": None if self.first_token_at is None else round(self.first_token_at - self.started_at, 3),
            "idle_s": round(max(0.0, now - self.last_progress_at), 3),
            "max_gap_s": round(max(self.max_gap_s, now - self.last_progress_at if self.progress_events else 0.0), 3),
            "events": self.progress_events,
        }

    def check_breach(self, now: float) -> StallReason | None:
        from .liveness import observe
        first = self.first_token_at is None
        age = now - (self.started_at if first else self.last_progress_at)
        limit = self.config.ttft_timeout_s if first else self.config.idle_timeout_s
        grace = self._grace or 0.0
        held = not first and grace > 0 and now - self.last_keepalive_at <= limit and age <= limit + grace
        tail = list(self.signatures)[-self.config.max_repeat_tool_calls:]
        repeated = len(tail) == self.config.max_repeat_tool_calls and len(set(tail)) == 1
        obs = observe(age, limit, first=first, held=held, repeated=repeated)
        if obs != getattr(self, "_last_observation", None):
            obs.log("watchdog", self.run_ref)
            self._last_observation = obs
        return obs.breach


@dataclass(frozen=True)
class PermissionDecision:
    action: Literal["allow_once", "reject_once", "escalate"]
    reason: str
    requires_mk3_slot: bool = False
    # Only a successful static script decision with no filesystem lookups may be reused.
    cacheable: bool = field(default=False, compare=False, repr=False)


_SAFE_TEMP_DIR_RE = re.compile(
    r"^(?:\.pytest[\w.-]*|out/scratch/[\w./-]+|scratch/[\w./-]+)$",
    re.IGNORECASE,
)
_SHELL_WRAPPER_RE = re.compile(
    r"""^\s*(?:"[^"]*(?:pwsh|powershell|cmd)(?:\.exe)?"|'[^']*(?:pwsh|powershell|cmd)(?:\.exe)?'|(?:pwsh|powershell|cmd)(?:\.exe)?)\s+(?:(?:-NoProfile|-NonInteractive|-NoLogo|-ExecutionPolicy\s+\S+)\s+)*(?:-Command|-c|/c)\s+(?P<body>.+)\s*$""",
    re.IGNORECASE | re.DOTALL,
)
_SAFE_ENV_PREFIX_RE = re.compile(
    r"""^\$env:(?:TMP|TEMP|PYTHONPATH|PYTHONUTF8|PYTHONDONTWRITEBYTECODE|PYTHONIOENCODING)(?:\s*=\s*\$env:(?:TMP|TEMP|PYTHONPATH|PYTHONUTF8|PYTHONDONTWRITEBYTECODE|PYTHONIOENCODING))*\s*=\s*.+$""",
    re.IGNORECASE,
)
_SAFE_VAR_ASSIGN_RE = re.compile(
    r"""^\$[A-Za-z_][A-Za-z0-9_]*\s*=\s*(?:@\([^;]*\)|\(Get-Location\)\.Path|'[^']*'|\"[^\"]*\")$""",
    re.IGNORECASE,
)
_SAFE_FOREACH_CLEANUP_RE = re.compile(
    r"""^foreach\s*\(\s*\$[A-Za-z_]\w*\s+in\s+@\(\s*(?P<items>[^)]+)\s*\)\s*\)\s*\{(?P<body>(?:[^{}]|\{[^{}]*\})+)\}$""",
    re.IGNORECASE | re.DOTALL,
)
_SAFE_GIT_SUBCOMMANDS = frozenset({"status", "diff", "log", "show", "rev-parse", "branch"})
_SAFE_PS_READ_CMDS = frozenset({
    "rg", "select-string", "select-object", "get-childitem", "get-content",
    "test-path", "write-output", "new-item", "measure-object",
})
_PYTEST_VALUE_FLAGS = frozenset({"-k", "-m", "-o", "--basetemp", "--maxfail", "--tb"})
_PYTEST_SIMPLE_FLAGS = frozenset({"-q", "-v", "-vv", "-x", "-s", "-rs", "--co", "--collect-only"})


def _unescape_double_quoted_body(body: str) -> str | None:
    """Safely unescape backslash-escaped quotes/backslashes inside a double-quoted body."""
    if len(body) < 2 or body[0] != '"' or body[-1] != '"':
        return None
    inner = body[1:-1]
    out: list[str] = []
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if ch == "\\":
            if i + 1 < n and inner[i + 1] in ('"', "\\"):
                out.append(inner[i + 1])
                i += 2
                continue
            out.append(ch)
            i += 1
            continue
        if ch == '"':
            return None
        out.append(ch)
        i += 1
    return "".join(out)


def _unwrap_shell_command(command: str) -> tuple[str, bool]:
    """Unwrap pwsh/powershell/cmd -Command '...' wrappers, returning (inner, was_wrapped)."""
    m = _SHELL_WRAPPER_RE.match(command)
    if not m:
        return command, False
    body = m.group("body").strip()
    if len(body) >= 2 and body[0] == body[-1] == "'":
        inner = body[1:-1]
        # Handle both PowerShell '' escaping and POSIX-style '\'' escaping used by codex-acp.
        inner = inner.replace("'\\''", "'").replace("''", "'")
        return inner, True
    if len(body) >= 2 and body[0] == body[-1] == '"':
        unescaped = _unescape_double_quoted_body(body)
        if unescaped is None:
            return command, False
        return unescaped, True
    return body, True


def _split_ps_statements(script: str) -> list[str]:
    """Split a PowerShell script on top-level ';' and newlines outside quotes, parens, and braces."""
    parts: list[str] = []
    buf: list[str] = []
    in_quote: str | None = None
    brace_depth = 0
    paren_depth = 0
    i = 0
    n = len(script)
    while i < n:
        ch = script[i]
        if in_quote:
            buf.append(ch)
            if ch == in_quote:
                if in_quote == "'" and i + 1 < n and script[i + 1] == "'":
                    buf.append(script[i + 1])
                    i += 1
                else:
                    in_quote = None
        else:
            if ch in ("'", '"'):
                in_quote = ch
                buf.append(ch)
            elif ch == "{":
                brace_depth += 1
                buf.append(ch)
            elif ch == "}":
                brace_depth = max(0, brace_depth - 1)
                buf.append(ch)
            elif ch == "(":
                paren_depth += 1
                buf.append(ch)
            elif ch == ")":
                paren_depth = max(0, paren_depth - 1)
                buf.append(ch)
            elif ch in (";", "\n", "\r") and brace_depth == 0 and paren_depth == 0:
                stmt = "".join(buf).strip()
                if stmt:
                    parts.append(stmt)
                buf.clear()
            else:
                buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _split_ps_pipeline(stmt: str) -> list[str]:
    """Split a single statement on top-level '|' outside quotes."""
    stages: list[str] = []
    buf: list[str] = []
    in_quote: str | None = None
    for ch in stmt:
        if in_quote:
            buf.append(ch)
            if ch == in_quote:
                in_quote = None
        else:
            if ch in ("'", '"'):
                in_quote = ch
                buf.append(ch)
            elif ch == "|":
                seg = "".join(buf).strip()
                if seg:
                    stages.append(seg)
                buf.clear()
            else:
                buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        stages.append(tail)
    return stages


def _is_safe_temp_target(raw: str) -> bool:
    cleaned = raw.strip().strip("'\"").replace("\\", "/")
    if not cleaned or ".." in cleaned.split("/"):
        return False
    return _SAFE_TEMP_DIR_RE.fullmatch(cleaned) is not None


def _has_safe_recursive_remove_only(command: str) -> bool:
    """Return True if every Remove-Item -Recurse in command targets only .pytest* / scratch/*."""
    inner, wrapped = _unwrap_shell_command(command)
    if not wrapped and "\n" not in inner and ";" not in inner:
        # Direct simple `Remove-Item [-LiteralPath|-Path] <target> -Recurse [-Force]`
        if re.fullmatch(
            r"""\s*remove-item\s+(?:-(?:literalpath|path)\s+)?(?P<target>'[^']+'|"[^"]+"|\S+)\s+(?:-(?:recurse|force)\s*)+""",
            inner.strip(),
            re.IGNORECASE,
        ):
            m = re.search(r"""remove-item\s+(?:-(?:literalpath|path)\s+)?(?P<target>'[^']+'|"[^"]+"|\S+)""", inner, re.IGNORECASE)
            return bool(m and _is_safe_temp_target(m.group("target")))
        return False
    stmts = _split_ps_statements(inner)
    if not stmts:
        return False
    saw_remove = False
    for stmt in stmts:
        if not re.search(r"(?i)\bremove-item\b", stmt):
            continue
        saw_remove = True
        fc = _SAFE_FOREACH_CLEANUP_RE.fullmatch(stmt.strip())
        if fc:
            # Reuse the strict loop-var binding check so `$victim='src'; foreach ($d in @('.pytest_x')) { Remove-Item $victim }` is rejected.
            if not _foreach_body_contained(
                re.match(
                    r"^foreach\s*\(\s*\$(?P<var>\w+)\s+in\s+@\((?P<items>[^)]*)\)\s*\)\s*\{(?P<body>.*)\}$",
                    stmt.strip(),
                    re.IGNORECASE | re.DOTALL,
                ) or fc,
                _split_ps_statements,
            ):
                return False
            continue
        m = re.fullmatch(
            r"""\s*remove-item\s+(?:-(?:literalpath|path)\s+)?(?P<target>'[^']+'|"[^"]+"|\S+)\s+(?:-(?:recurse|force)\s*)+""",
            stmt.strip(),
            re.IGNORECASE,
        )
        if not m or not _is_safe_temp_target(m.group("target")):
            return False
    return saw_remove


def _pytest_args_ok(
    args: list[str], base: Path, validate: Callable[..., tuple[str, PermissionDecision | None]],
    *, allow_empty_addopts: bool,
) -> bool:
    """One grammar for pytest and python -m pytest. Consume each value exactly once."""
    it = iter(args)
    for token in it:
        clean = token.strip("'\"")
        if clean in _PYTEST_SIMPLE_FLAGS:
            continue
        key, sep, attached = clean.partition("=")
        if key in _PYTEST_VALUE_FLAGS:
            if sep and key not in {"--basetemp", "--maxfail", "--tb"}:
                return False
            raw = attached if sep else next(it, "")
            val = raw.strip("'\"")
            if not val or val.startswith("-"):
                return False
            if key == "-o":
                if not pytest_override_ok(raw, allow_empty_addopts=allow_empty_addopts):
                    return False
            elif key == "--basetemp":
                if not _is_safe_temp_target(val) or validate(val, base)[1]:
                    return False
            elif key == "--maxfail":
                if not re.fullmatch(r"[0-9]{1,9}", val):
                    return False
            elif key == "--tb":
                if val not in {"auto", "long", "short", "line", "native", "no"}:
                    return False
            elif not re.fullmatch(r"[A-Za-z0-9_ ()-]+", val):
                return False
            continue
        if clean.startswith("-") or validate(clean.split("::")[0], base)[1]:
            return False
    return True


def _is_safe_worktree_script(
    inner: str,
    effective_base: Path,
    validate_path_fn: Callable[..., tuple[str, PermissionDecision | None]],
    *, allow_empty_addopts: bool = False, allow_scratch_write: bool = False,
    allow_call_operator: bool = True,
) -> tuple[bool, bool]:
    """Check if every statement in a wrapped/multi-line PowerShell script is safe for worktree verification.

    Returns (all_safe, uses_pytest).
    """
    stmts = _split_ps_statements(inner)
    if not stmts:
        return False, False
    uses_pytest = False
    for stmt in stmts:
        s = stmt.strip()
        if not s:
            continue
        if _SAFE_ENV_PREFIX_RE.fullmatch(s):
            continue
        if _SAFE_VAR_ASSIGN_RE.fullmatch(s):
            continue
        fc = _SAFE_FOREACH_CLEANUP_RE.fullmatch(s)
        if fc:
            raw_items = [x.strip() for x in fc.group("items").split(",") if x.strip()]
            if raw_items and all(_is_safe_temp_target(it) for it in raw_items):
                continue
            return False, False
        if re.fullmatch(
            r"""remove-item\s+(?:-(?:literalpath|path)\s+)?(?P<target>'[^']+'|"[^"]+"|\S+)\s+(?:-(?:recurse|force)\s*)+""",
            s,
            re.IGNORECASE,
        ):
            m = re.search(r"""remove-item\s+(?:-(?:literalpath|path)\s+)?(?P<target>'[^']+'|"[^"]+"|\S+)""", s, re.IGNORECASE)
            if m and _is_safe_temp_target(m.group("target")):
                continue
            return False, False
        stages = _split_ps_pipeline(s)
        if not stages:
            return False, False
        for stage in stages:
            toks = re.findall(r"""(?<!\S)(?:"[^"]*"|'[^']*')|\S+""", stage)
            if not toks:
                return False, False
            if allow_call_operator and toks[0] == "&" and len(toks) >= 2 and is_trusted_python_head(toks[1]):
                head_tok = toks[1]
                rest = toks[2:]
            else:
                head_tok = toks[0]
                rest = toks[1:]
            head = head_tok.strip("'\"").lower()
            if is_trusted_python_head(head_tok) and len(rest) >= 2 and rest[0] == "-m":
                mod = rest[1].lower()
                mod_args = rest[2:]
                if mod == "pytest":
                    uses_pytest = True
                    if not _pytest_args_ok(mod_args, effective_base, validate_path_fn,
                                           allow_empty_addopts=allow_empty_addopts):
                        return False, False
                    continue
                if mod == "ruff" and len(mod_args) >= 1 and mod_args[0].lower() in {"check", "format"}:
                    if not _ruff_args_readonly(mod_args[0].lower(), mod_args[1:]):
                        return False, False
                    for tok in mod_args[1:]:
                        clean = tok.strip("'\"")
                        if clean.startswith("-"):
                            continue
                        _, denied = validate_path_fn(clean, effective_base)
                        if denied:
                            return False, False
                    continue
                if mod in {"py_compile", "compileall"}:
                    for tok in mod_args:
                        clean = tok.strip("'\"")
                        if clean.startswith("-"):
                            continue
                        _, denied = validate_path_fn(clean, effective_base)
                        if denied:
                            return False, False
                    continue
                return False, False
            if head == "pytest":
                uses_pytest = True
                if not _pytest_args_ok(toks[1:], effective_base, validate_path_fn,
                                       allow_empty_addopts=allow_empty_addopts):
                    return False, False
                continue
            if head == "ruff" and len(toks) >= 2 and toks[1].lower() in {"check", "format"}:
                if not _ruff_args_readonly(toks[1].lower(), toks[2:]):
                    return False, False
                for tok in toks[2:]:
                    clean = tok.strip("'\"")
                    if clean.startswith("-"):
                        continue
                    _, denied = validate_path_fn(clean, effective_base)
                    if denied:
                        return False, False
                continue
            if head == "git" and len(toks) >= 2 and toks[1].lower() in _SAFE_GIT_SUBCOMMANDS:
                if toks[1].lower() == "branch" and any(t in {"-D", "-d", "-f", "--delete", "-m", "-M"} for t in toks[2:]):
                    return False, False
                continue
            if head in _SAFE_PS_READ_CMDS:
                if head == "new-item":
                    if not re.search(r"(?i)-itemtype\s+directory\b", stage):
                        return False, False
                continue
            scratch_ok = scratch_pipeline_stage_ok(
                toks,
                base=effective_base,
                validate=validate_path_fn,
                is_safe_temp_target=_is_safe_temp_target,
                allow_scratch_write=allow_scratch_write,
            )
            if scratch_ok is True:
                continue
            if scratch_ok is False:
                return False, False
            return False, False
    return True, uses_pytest


def evaluate_acp_permission(
    request: dict[str, Any], *, workspace: Path, allowed_change_scope: Sequence[str] = (),
    forbidden_change_scope: Sequence[str] = (".agents/CORE.md",),
    script_policy: str = "balanced", allow_empty_addopts: bool = False,
    readonly_roots: Sequence[Path] = (),
) -> PermissionDecision:
    """Classify structured tool effects. Only simple, explicit targets can receive a grant."""
    unknown = PermissionDecision("escalate", "Effect requires review")
    tool = request.get("toolCall", request)
    if not isinstance(tool, dict):
        return unknown
    kind = tool.get("kind") or tool.get("operation") or tool.get("method")
    inputs = tool.get("rawInput", tool)
    if not isinstance(inputs, dict):
        return unknown
    labels = [tool[name] for name in ("kind", "operation", "method") if name in tool]
    if any(label != kind for label in labels):
        return unknown
    root = workspace.resolve()
    home_resolved = Path.home().resolve()
    resolved_ro_roots: list[tuple[Path, str]] = []
    for ro_item in readonly_roots:
        try:
            ro_raw = str(ro_item)
            if os.name == "nt" and ro_raw.startswith(("\\\\?\\", "\\\\.\\")):
                continue
            ro_res = Path(ro_item).resolve()
            if not ro_res.is_dir() or ro_res == ro_res.parent or ro_res == home_resolved:
                continue
            ro_real = os.path.realpath(ro_res)
            if (ro_res, ro_real) not in resolved_ro_roots:
                resolved_ro_roots.append((ro_res, ro_real))
        except (ValueError, OSError, RuntimeError):
            continue

    def in_scope(relative: str, scope: Sequence[str]) -> bool:
        from fnmatch import fnmatchcase

        return any(fnmatchcase(relative.casefold(), pattern.replace("\\", "/").rstrip("/").casefold())
                   or relative.casefold().startswith(pattern.rstrip("/").casefold() + "/")
                   for pattern in scope)

    checked_path = False

    def validate_path(value: str, base: Path = root) -> tuple[str, PermissionDecision | None]:
        nonlocal checked_path
        checked_path = True
        path = value.replace("\\", "/")
        if re.search(r"(?i)(?:^|/)(?:\.env(?:\.[^/]*)?|(?:gateway_)?tokens\.json)(?:[:/]|$)|(?:%localappdata%|appdata/local)/router_", path):
            return "", PermissionDecision("reject_once", "Protected credential path")
        if any(part.endswith((" ", ".")) for part in path.split("/") if part not in {".", ".."}):
            return "", PermissionDecision("reject_once", "Ambiguous Windows path")
        try:
            resolved = (base / path).resolve()
        except (ValueError, OSError, RuntimeError):
            return "", PermissionDecision("reject_once", "Invalid path")
        if not resolved.is_relative_to(root):
            return "", PermissionDecision("reject_once", "Outside workspace")
        rel = resolved.relative_to(root).as_posix()
        if any(part.lower() in {"tokens.json", "gateway_tokens.json", ".env"} or
               part.lower().startswith(".env.") for part in resolved.parts):
            return "", PermissionDecision("reject_once", "Protected credential path")
        if in_scope(rel, forbidden_change_scope):
            return "", PermissionDecision("reject_once", "Forbidden scope")
        return rel, None

    def validate_readonly_path(value: str, base: Path = root) -> tuple[str, bool, PermissionDecision | None]:
        rel, denied = validate_path(value, base)
        if denied is None:
            return rel, True, None
        if denied.reason != "Outside workspace" or not resolved_ro_roots:
            return "", False, denied
        path = value.replace("\\", "/")
        if os.name == "nt" and path.startswith(("//?/", "//./")):
            return "", False, PermissionDecision("reject_once", "Invalid path")
        if ".." in path.split("/"):
            return "", False, PermissionDecision("reject_once", "Outside workspace")
        try:
            resolved = (base / path).resolve()
            target_real = os.path.realpath(resolved)
        except (ValueError, OSError, RuntimeError):
            return "", False, PermissionDecision("reject_once", "Invalid path")
        if any(part.lower() in {"tokens.json", "gateway_tokens.json", ".env"} or
               part.lower().startswith(".env.") for part in resolved.parts):
            return "", False, PermissionDecision("reject_once", "Protected credential path")
        for ro_res, ro_real in resolved_ro_roots:
            if not resolved.is_relative_to(ro_res):
                continue
            if not (target_real == ro_real or target_real.startswith(ro_real + os.sep)):
                continue
            return resolved.relative_to(ro_res).as_posix(), False, None
        return "", False, PermissionDecision("reject_once", "Outside workspace")

    def validate_temp(value: str, base: Path) -> tuple[str, PermissionDecision | None]:
        # A temporary name is an additional constraint, never an implicit grant.
        from fnmatch import fnmatchcase

        raw = value.replace("\\", "/")
        if not _is_safe_temp_target(raw) or any(
            part in ("", ".", "..") or re.fullmatch(
                r"(?i)(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:\..*)?", part
            ) for part in raw.split("/")
        ):
            return "", unknown
        rel, denied = validate_path(raw, base)
        if denied:
            return "", denied
        # Reject redirected targets even when a link points back into this workspace.
        target = base / raw
        if target != root / rel:
            return "", unknown
        try:
            info = target.lstat()
        except FileNotFoundError:
            pass
        except OSError:
            return "", unknown
        else:
            import stat

            if not (stat.S_ISDIR(info.st_mode) or (stat.S_ISREG(info.st_mode) and info.st_nlink == 1)):
                return "", unknown
        for pattern in allowed_change_scope:
            scope = pattern.replace("\\", "/").rstrip("/")
            path = rel
            if os.name == "nt":
                path, scope = path.casefold(), scope.casefold()
            if scope and (fnmatchcase(path, scope) or path.startswith(scope + "/")):
                return rel, None
        return "", unknown

    locations = tool.get("locations", [])
    if not isinstance(locations, list):
        return unknown
    command = inputs.get("command")
    is_readonly_kind = command is None and kind in ("read", "fs/read_text_file", "search", "glob", "grep", "list")
    location_paths: list[str] = []
    location_entries: list[tuple[str, bool]] = []
    for location in locations:
        if not isinstance(location, dict) or not isinstance(location.get("path"), str):
            return unknown
        if is_readonly_kind and resolved_ro_roots:
            location_path, loc_in_ws, denied = validate_readonly_path(location["path"])
        else:
            location_path, denied = validate_path(location["path"])
            loc_in_ws = True
        if denied:
            return denied
        location_paths.append(location_path)
        location_entries.append((location_path, loc_in_ws))

    if command is not None:
        if isinstance(command, list) and all(isinstance(arg, str) for arg in command):
            tokens = command
            command = " ".join(tokens)
        elif isinstance(command, str):
            tokens = re.findall(r"""(?<!\S)(?:"[^"]*"|'[^']*')|\S+""", command)
        if not isinstance(command, str):
            return unknown
        args = inputs.get("args", [])
        if not isinstance(args, list) or not all(isinstance(arg, str) for arg in args):
            return unknown
        if args:
            tokens = [*tokens, *args]
            command = " ".join(tokens)
        inner_cmd, was_wrapped = _unwrap_shell_command(command)
        words = set(re.findall(r"[\w-]+", command.casefold())) | set(re.findall(r"[\w-]+", inner_cmd.casefold()))
        if BLOCKED_NESTED_CLIS.intersection(words):
            return PermissionDecision("reject_once", "Forbidden command")
        for check_str in (command, inner_cmd):
            if re.search(r"(?i)\bgit\s+(?:push\b|reset\s+--hard\b)", check_str):
                return PermissionDecision("reject_once", "Forbidden command")
            if re.search(r"(?i)(?:^|[\s/'\"])(?:\.env(?:\.[^/\s'\"]*)?|(?:gateway_)?tokens\.json)(?:[:/\s'\"]|$)|(?:%localappdata%|appdata[\\/]+local)[\\/]+router_", check_str):
                return PermissionDecision("reject_once", "Protected credential path")
        if re.search(r"(?i)\bremove-item\b.*-rec(?:urse)?\b", inner_cmd) and not (
            allowed_change_scope and _has_safe_recursive_remove_only(command)
        ):
            return PermissionDecision("reject_once", "Forbidden command")
        resolved_dirs: dict[str, Path] = {}
        for key in ("directory", "cwd"):
            if key in inputs:
                value = inputs[key]
                if not isinstance(value, str) or not value.strip():
                    return PermissionDecision("reject_once", "Invalid working directory")
                relative, denied = validate_path(value)
                if denied:
                    return denied
                resolved_dirs[key] = (root / relative).resolve()
        if "directory" in resolved_dirs and "cwd" in resolved_dirs and resolved_dirs["directory"] != resolved_dirs["cwd"]:
            return PermissionDecision("reject_once", "Conflicting working directories")
        effective_base = resolved_dirs.get("cwd") or resolved_dirs.get("directory") or root
        if "is_background" in inputs and not isinstance(inputs["is_background"], bool):
            return PermissionDecision("reject_once", "Invalid is_background flag")
        if "description" in inputs and not isinstance(inputs["description"], str):
            return PermissionDecision("reject_once", "Invalid description metadata")
        if "timeout" in inputs:
            timeout_val = inputs["timeout"]
            if (
                not isinstance(timeout_val, (int, float))
                or isinstance(timeout_val, bool)
                or not math.isfinite(timeout_val)
                or timeout_val < 0
            ):
                return PermissionDecision("reject_once", "Invalid timeout metadata")
        if "risk" in inputs:
            if not isinstance(inputs["risk"], bool):
                return PermissionDecision("reject_once", "Invalid risk flag")
            if inputs["risk"] is True:
                return unknown

        if (
            allowed_change_scope
            and (was_wrapped or "\n" in command or ";" in command)
            and kind in (None, "execute", "command", "shell", "terminal/create")
            and not location_paths
            and set(inputs) <= {"command", "args", "kind", "method", "operation",
                                "description", "directory", "cwd", "is_background",
                                "timeout", "risk"}
        ):
            # A comment can only be recognized in an explicit PowerShell script,
            # never in cmd.exe or a command assembled from separate argv fields.
            _ps_prefix_re = (
                r"(?is)\s*(?:\"[^\"]*(?:pwsh|powershell)(?:\.exe)?\"|'[^']*(?:pwsh|powershell)(?:\.exe)?'"
                r"|(?:pwsh|powershell)(?:\.exe)?)\s+"
                r"(?:(?:-NoProfile|-NoLogo|-NonInteractive|-ExecutionPolicy\s+\S+)\s+)*"
                r"(?:-Command|-c)\s+"
            )
            is_ps_single = (
                was_wrapped and not args and isinstance(inputs["command"], str)
                and re.fullmatch(_ps_prefix_re + r"'(?:[^']|'')*'\s*", command) is not None
            )
            is_ps_double = (
                was_wrapped and not args and isinstance(inputs["command"], str)
                and re.fullmatch(_ps_prefix_re + r"\"(?:\\[\"\\]|[^\"$`])*\"\s*", command) is not None
            )
            if script_policy not in ("balanced", "strict", "smart", "native"):
                return PermissionDecision("escalate", "Unknown script policy")
            if script_policy in ("smart", "native"):
                explicit_ps = is_ps_single or is_ps_double
                require_ast = script_policy == "native" or bool(
                    re.search(
                        r"(?i)\b(?:Out-File|Tee-Object|New-Item|Remove-Item|foreach)\b|\$\(|--basetemp", inner_cmd
                    )
                )
                view, ast_verified = smart_script_view(
                    inner_cmd, powershell=explicit_ps, require_ast=require_ast,
                )
            else:
                view = script_view(
                    inner_cmd,
                    balanced=(script_policy == "balanced"),
                    powershell=("#" in inner_cmd and is_ps_single),
                )
                ast_verified = False
            if view is None:
                return PermissionDecision("escalate", "Ambiguous shell syntax")
            if ast_verified:
                _metrics = _permission_metrics.get()
                if _metrics is not None:
                    _metrics["ast_verified"] = True
            is_cmd_wrapper = bool(re.match(r"(?i)^\W*(?:\S*[\\/])?cmd(?:\.exe)?\b", command))
            allow_scratch = script_policy in ("smart", "native")
            safe_script, uses_pytest = _is_safe_worktree_script(
                view, effective_base, validate_path,
                allow_empty_addopts=(script_policy in ("balanced", "smart") and allow_empty_addopts is True),
                allow_scratch_write=allow_scratch,
                allow_call_operator=not is_cmd_wrapper,
            )
            # The allowlist names the commands; the second gate checks they cannot do more than that.
            # cmd.exe expands %VAR% before the command runs, so its scripts with % go to review.
            if safe_script and script_stays_contained(
                view, effective_base, validate_path, _split_ps_statements, _split_ps_pipeline,
                allow_scratch_write=allow_scratch, allow_call_operator=not is_cmd_wrapper,
                validate_temp=validate_temp,
            ) and not ("%" in inner_cmd and is_cmd_wrapper):
                return PermissionDecision(
                    "allow_once", "Safe worktree verification script", uses_pytest, cacheable=not checked_path,
                )

        def _balanced_token(tok: str) -> bool:
            if not tok:
                return False
            if tok[0] in ("'", '"') or tok[-1] in ("'", '"'):
                return len(tok) >= 2 and tok[0] == tok[-1]
            return True

        if not all(_balanced_token(t) for t in tokens):
            return unknown
        if len(tokens) >= 2 and is_trusted_python_head(tokens[0]) and tokens[1] == "-m":
            tokens = tokens[2:]
        pytest = bool(tokens) and tokens[0].strip("'\"").lower() in {"pytest", "pytest.exe"}
        is_ruff_check = (
            len(tokens) >= 2
            and tokens[0].strip("'\"").lower() in {"ruff", "ruff.exe"}
            and tokens[1].strip("'\"").lower() == "check"
        )
        if not pytest and not is_ruff_check:
            return unknown
        flags = {"-q", "-v", "-x", "-s", "-rs", "--tb=short", "--tb=line", "--tb=no"}
        targets = []
        args_iter = iter(tokens[1:] if pytest else tokens[2:])
        for token in args_iter:
            if pytest and token in flags:
                continue
            if pytest and token == "-k":
                expr = next(args_iter, "")
                if not re.fullmatch(r"""[A-Za-z0-9_]+|"[A-Za-z0-9_ ()]+"|'[A-Za-z0-9_ ()]+'""", expr):
                    return PermissionDecision("reject_once", "Invalid pytest expression")
                continue
            clean = token.strip("\"'")
            _, denied = validate_path(clean.split("::")[0], effective_base)
            if denied:
                return denied
            targets.append(clean)
        if (kind in (None, "execute", "command", "shell", "terminal/create")
                and not location_paths and "\n" not in command and "\r" not in command
                and targets and all(re.fullmatch(r"[\w./\\-]+\.py(?:::\w+)*", arg) and not arg.startswith("-")
                            for arg in targets)
                and set(inputs) <= {"command", "args", "kind", "method", "operation",
                                    "description", "directory", "cwd", "is_background",
                                    "timeout", "risk"}):
            return PermissionDecision("allow_once", "Targeted check", pytest)
        return unknown

    if command is None and kind in ("search", "glob", "grep", "list"):
        allowed_search_keys = {
            "kind", "operation", "method", "path", "dir_path", "directory",
            "pattern", "glob", "include", "file_pattern", "query",
            "case_sensitive", "limit", "max_results", "offset",
        }
        if set(inputs) - allowed_search_keys:
            return unknown
        search_target = inputs.get("path")
        if search_target is None:
            search_target = inputs.get("dir_path")
        if search_target is None:
            search_target = inputs.get("directory")
        if search_target is None:
            search_target = "."
        if not isinstance(search_target, str) or not search_target.strip():
            return unknown
        if resolved_ro_roots:
            relative_dir, in_ws, denied = validate_readonly_path(search_target)
        else:
            relative_dir, denied = validate_path(search_target)
            in_ws = True
        if denied:
            return denied
        if location_entries and any(
            (loc_in_ws != in_ws) or (relative_dir != "." and item != relative_dir and not item.startswith(relative_dir + "/"))
            for item, loc_in_ws in location_entries
        ):
            return unknown
        return PermissionDecision("allow_once", "Workspace search" if in_ws else "Read-only allowed root search")

    raw_path = inputs.get("path")
    if raw_path is None and kind in ("read", "fs/read_text_file", "write", "edit", "fs/write_text_file"):
        raw_path = inputs.get("file_path") or inputs.get("filePath") or inputs.get("target_file")
    if raw_path is None and kind in ("write", "edit", "fs/write_text_file") and "rawInput" not in tool and location_paths:
        allowed_envelope_keys = {
            "kind", "operation", "method", "toolCallId", "tool_call_id",
            "title", "name", "status", "locations", "content", "standard", "_meta",
        }
        if not (set(inputs) - allowed_envelope_keys) and all(
            loc != "." and in_scope(loc, allowed_change_scope) for loc in location_paths
        ):
            return PermissionDecision("allow_once", "Scoped write")
        return unknown
    if not isinstance(raw_path, str) or not raw_path:
        return unknown
    if kind in ("read", "fs/read_text_file") and resolved_ro_roots:
        relative, in_ws, denied = validate_readonly_path(raw_path)
    else:
        relative, denied = validate_path(raw_path)
        in_ws = True
    if denied:
        return denied
    if any(item != relative or loc_in_ws != in_ws for item, loc_in_ws in location_entries):
        return unknown
    allowed_io_keys = {"kind", "operation", "method", "path", "content", "line", "limit"}
    if kind in ("read", "fs/read_text_file"):
        allowed_io_keys = allowed_io_keys | {"file_path", "filePath", "target_file", "offset"}
    if kind in ("write", "edit", "fs/write_text_file"):
        allowed_io_keys = allowed_io_keys | {
            "file_path", "filePath", "target_file",
            "old_string", "new_string", "oldText", "newText", "replace_all",
        }
        if "rawInput" not in tool:
            allowed_io_keys = allowed_io_keys | {
                "toolCallId", "tool_call_id", "title", "name", "status", "locations", "standard", "_meta",
            }
    if set(inputs) - allowed_io_keys:
        return unknown
    if kind in ("read", "fs/read_text_file") and relative != ".":
        return PermissionDecision("allow_once", "Workspace read" if in_ws else "Read-only allowed root")
    if kind in ("write", "edit", "fs/write_text_file") and in_ws and relative != "." and in_scope(relative, allowed_change_scope):
        return PermissionDecision("allow_once", "Scoped write")
    return unknown


@dataclass(frozen=True, slots=True)
class AcpTurnRequest:
    """Validated request for a single ACP turn over AcpContractGuard."""

    agent: str
    operation: str
    prompt: str
    pool_key: SessionPoolKey
    workspace: Path
    idempotency_key: str
    correlation_id: str
    target_session_id: str | None = None
    deadline_s: float = 120.0
    hop_depth: int = 0
    leaf_allowed: bool = False
    read_only: bool = True
    requested_mode: str | None = None
    capability_module: CapabilityModule = "code_read"
    allowed_modules: tuple[str, ...] | None = None
    max_inline_bytes: int = DEFAULT_MAX_INLINE_BYTES
    allowed_slash_commands: tuple[str, ...] | None = None
    cancel_event: threading.Event | None = None
    watchdog: TurnWatchdogConfig | None = None
    model_id: str | None = None
    reasoning_effort: str | None = None
    mcp_servers: tuple[dict[str, Any], ...] = ()
    allowed_mcp_tools: tuple[str, ...] = ()
    allow_fs_read: bool = True
    fork_message_id: str | None = None
    retire_on_cancel: bool = False


@dataclass(frozen=True, slots=True)
class AcpTurnResult:
    """Outcome of a single ACP turn with egress shaping and audit metadata."""

    ok: bool
    agent: str
    operation: str
    session_id: str | None
    turn_id: str | None
    stop_reason: str
    reply_text: str
    stored_as_artifact: bool = False
    artifact: dict[str, Any] | None = None
    child_pid: int | None = None
    child_create_time: int | None = None
    launch_count: int | None = None
    active_processes: int | None = None
    elapsed_s: float = 0.0
    updates_count: int = 0
    cleanup_state: str = "PENDING"
    complete_tree: bool = False
    stop_confirmed: bool = False
    token_usage: dict[str, Any] | None = None
    tool_call_errors: list[dict[str, Any]] = field(default_factory=list)
    egress_filter_report: dict[str, Any] | None = None
    raw_result: dict[str, Any] = field(default_factory=dict)
    restore_method: str | None = None
    thought_text: str = ""
    last_message_id: str | None = None
    files_modified: list[str] = field(default_factory=list)

    @property
    def response_text(self) -> str:
        return self.reply_text

    def to_trace_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "agent": self.agent,
            "operation": self.operation,
            "session_id": self.session_id,
            "restore_method": self.restore_method,
            "turn_id": self.turn_id,
            "stop_reason": self.stop_reason,
            "stored_as_artifact": self.stored_as_artifact,
            "artifact": self.artifact,
            "child_pid": self.child_pid,
            "child_create_time": self.child_create_time,
            "launch_count": self.launch_count,
            "active_processes": self.active_processes,
            "elapsed_s": self.elapsed_s,
            "updates_count": self.updates_count,
            "cleanup_state": self.cleanup_state,
            "complete_tree": self.complete_tree,
            "stop_confirmed": self.stop_confirmed,
            "token_usage": self.token_usage,
            "tool_call_errors": list(self.tool_call_errors),
            "egress_filter_report": self.egress_filter_report,
        }


def _load_repo_redaction_fn(repo_root: Path | None = None) -> Callable[..., str] | None:
    """Load real scripts/redaction.py `redact(value, *, generic=False) -> str` if available."""
    roots: list[Path] = []
    if repo_root is not None:
        roots.append(Path(repo_root).resolve())
    default_root = Path(__file__).resolve().parents[1]
    if default_root not in roots:
        roots.append(default_root)

    for root in roots:
        candidate = root / "scripts" / "redaction.py"
        if not candidate.is_file():
            continue
        spec = importlib.util.spec_from_file_location("_router_v6_redaction", candidate)
        if spec is None or spec.loader is None:
            continue
        mod = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(mod)
        except Exception:
            continue
        fn = getattr(mod, "redact", None)
        if callable(fn):
            return cast(Callable[..., str], fn)

    try:
        imported_mod = importlib.import_module("scripts.redaction")
        imported_redact = getattr(imported_mod, "redact", None)

        if callable(imported_redact):
            return cast(Callable[..., str], imported_redact)
    except Exception:
        pass
    return None


def build_mk7_secret_scanner(repo_root: Path | None = None) -> SecretScanner:
    """Build a fail-closed secret detector matching WP1 (`redact(text, generic=False) != text`)."""
    repo_redact = _load_repo_redaction_fn(repo_root)

    def _has_secret(text: str) -> bool:
        if not text:
            return False
        if repo_redact is not None:
            try:
                if repo_redact(text, generic=False) != text:
                    return True
            except TypeError:
                if repo_redact(text) != text:
                    return True
        return any(pattern.search(text) is not None for pattern in _FALLBACK_SECRET_PATTERNS)

    return _has_secret


def _redact_for_trace(text: str, repo_redact: Callable[..., str] | None) -> str:
    out = text
    if repo_redact is not None:
        try:
            out = repo_redact(out, generic=False)
        except TypeError:
            out = repo_redact(out)
    for pattern in _FALLBACK_SECRET_PATTERNS:
        out = pattern.sub("<redacted>", out)
    return out


def _atomic_write_bytes(dest: Path, data: bytes) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(f".{dest.name}.tmp.{secrets.token_hex(6)}")
    try:
        with open(tmp, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, dest)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def _extract_reply_text(
    prompt_result: dict[str, Any] | None,
    updates: list[dict[str, Any]],
) -> str:
    if isinstance(prompt_result, dict):
        for key in ("response_text", "output", "text", "response", "message"):
            val = prompt_result.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return _extract_update_texts(updates)[0].strip()


def _is_valid_pos_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _publish_client_process(
    client: Any,
    on_process_started: Callable[[int, int], None] | None,
) -> bool:
    """Publish live child (pid, create_time) from an ACP client when available."""
    if on_process_started is None or client is None:
        return False
    pid: Any = None
    create_time: Any = None
    server = getattr(client, "server", None)
    if server is not None:
        pid = getattr(server, "child_pid", None)
        create_time = getattr(server, "child_create_time", None)
    if not (_is_valid_pos_int(pid) and _is_valid_pos_int(create_time)):
        guardian = getattr(client, "guardian_client", None)
        inspect_fn = getattr(guardian, "inspect", None)
        if callable(inspect_fn):
            try:
                info = inspect_fn()
            except Exception:
                info = None
            if isinstance(info, dict):
                pid = info.get("child_pid")
                create_time = info.get("child_create_time")
    if not (_is_valid_pos_int(pid) and _is_valid_pos_int(create_time)):
        return False
    try:
        on_process_started(int(pid), int(create_time))
    except Exception:
        return False
    return True


def _normalize_slash_commands(commands: Iterable[str] | None) -> frozenset[str]:
    if not commands:
        return frozenset()
    out: set[str] = set()
    for cmd in commands:
        clean = str(cmd or "").strip().lower()
        if clean:
            out.add(clean if clean.startswith("/") else f"/{clean}")
    return frozenset(out)


class AcpContractGuard:
    """Enforces WP2 single-agent native ACP policy, UNSUPPORTED_ACP_OP, and egress shaping."""

    def __init__(
        self,
        *,
        pool: AcpSessionPool | None = None,
        state_dir: str | Path | None = None,
        repo_root: str | Path | None = None,
        native_allowlist: Iterable[str] = DEFAULT_ACP_NATIVE_ALLOWLIST,
        single_agent_pilot: bool = True,
        supported_operations: dict[str, frozenset[str]] | None = None,
        max_inline_bytes: int = DEFAULT_MAX_INLINE_BYTES,
        secret_scanner: SecretScanner | None = None,
        post_run_filter: PostRunEgressFilter | None = None,
        rpc_timeout_s: float = 15.0,
        allowed_slash_commands: Iterable[str] = (),
        auto_compact_override: str | None = None,
    ) -> None:
        normalized_allowlist = frozenset(
            str(item).strip().lower() for item in native_allowlist if str(item).strip()
        )
        if not normalized_allowlist:
            raise ValueError("ACP native_allowlist must contain at least one agent")
        if single_agent_pilot and len(normalized_allowlist) > MAX_WP2_ACP_NATIVE_AGENTS:
            raise ValueError(
                f"WP2 single-agent pilot allows at most {MAX_WP2_ACP_NATIVE_AGENTS} agent in "
                f"ACP_NATIVE_ALLOWLIST, got {sorted(normalized_allowlist)}"
            )

        if pool is not None and not pool.fail_closed_on_quarantined_key:
            raise ValueError(
                "AcpContractGuard requires AcpSessionPool(fail_closed_on_quarantined_key=True)"
            )

        self.pool = pool
        eff_state_dir = state_dir or (pool.state_dir if pool is not None else None)
        self.state_dir = Path(eff_state_dir).resolve() if eff_state_dir is not None else None
        self.repo_root = Path(repo_root).resolve() if repo_root is not None else None
        self.native_allowlist = normalized_allowlist
        self.single_agent_pilot = bool(single_agent_pilot)
        self.supported_operations: dict[str, frozenset[str]] = {
            k.lower().strip(): frozenset(v)
            for k, v in (supported_operations or ACP_SUPPORTED_OPERATIONS).items()
        }
        self.max_inline_bytes = max(256, int(max_inline_bytes))
        self.rpc_timeout_s = float(rpc_timeout_s)
        self.allowed_slash_commands: frozenset[str] = _normalize_slash_commands(
            allowed_slash_commands
        )
        self.auto_compact_override: str | None = (
            validate_auto_compact_override(auto_compact_override)
            if auto_compact_override is not None
            else None
        )
        self._repo_redact = _load_repo_redaction_fn(self.repo_root)
        self._secret_scanner = secret_scanner or build_mk7_secret_scanner(self.repo_root)
        self._post_run_filter = post_run_filter

        self._lock = threading.RLock()
        self._trace_entries: list[dict[str, Any]] = []
        self._shutdown_receipts: list[dict[str, Any]] = []
        if self.pool is not None and self.pool.client_factory is None:
            self.pool.client_factory = self._default_pool_client_factory

    def _default_pool_client_factory(self, key: SessionPoolKey) -> AcpClient:
        from .agent_profiles import build_writable_acp_profile, get_profile_by_id

        policy_tokens = (key.policy_digest or "").split(":")
        allow_fs_read = "fs=0" not in policy_tokens
        allow_write = "rw" in policy_tokens
        clean_read_only = "clean=1" in policy_tokens
        profile = build_writable_acp_profile(key.profile_id) if allow_write else get_profile_by_id(key.profile_id)
        assert self.pool is not None
        return AcpClient(
            profile=profile,
            run_dir=self.pool.state_dir / f"sess_{int(time.time() * 1000)}_{secrets.token_hex(4)}",
            workspace=Path(key.canonical_workspace),
            allow_fs_read=allow_fs_read,
            allow_write=allow_write,
            allowed_change_scope=("*",) if allow_write else (),
            clean_read_only=clean_read_only,
        )

    def _allowed_write_roots(self) -> tuple[Path, ...]:
        base = self.repo_root if self.repo_root is not None else Path(__file__).resolve().parents[1]
        from .allowed_roots import resolve_extra_allowed_roots

        return (base.resolve(), *resolve_extra_allowed_roots(base, explicit_env_only=True))

    def _validate_write_worktree(self, workspace: Path) -> Path:
        try:
            resolved = Path(workspace).resolve(strict=True)
        except (OSError, RuntimeError, ValueError, TypeError):
            raise AcpPolicyViolationError(
                "WORKTREE_SCOPE_INVALID: write ACP workspace must be an existing directory",
                code="WORKTREE_SCOPE_INVALID",
            ) from None
        if not resolved.is_dir():
            raise AcpPolicyViolationError(
                "WORKTREE_SCOPE_INVALID: write ACP workspace must be an existing directory",
                code="WORKTREE_SCOPE_INVALID",
            )
        ws_real = os.path.realpath(resolved)
        for root in self._allowed_write_roots():
            if not resolved.is_relative_to(root):
                continue
            root_real = os.path.realpath(root)
            if not (ws_real == root_real or ws_real.startswith(root_real + os.sep)):
                continue
            rel_parts = resolved.relative_to(root).parts
            if ".worktrees" in rel_parts:
                wt_idx = rel_parts.index(".worktrees")
                if wt_idx + 1 < len(rel_parts):
                    return resolved
        raise AcpPolicyViolationError(
            "WORKTREE_SCOPE_INVALID: write ACP turns require an isolated .worktrees/<task> directory inside allowed roots",
            code="WORKTREE_SCOPE_INVALID",
        )

    # ------------------------------------------------------------------
    # Contour 1: Pre-dispatch static & policy checks (fail-closed)
    # ------------------------------------------------------------------
    def assert_operation_supported(self, agent: str, operation: str) -> tuple[str, str]:
        """Validate agent allowlist and operation whitelist; never allow shell fallback."""
        norm_agent = str(agent or "").strip().lower()
        norm_op = str(operation or "").strip().lower()
        allowlist_key = _NATIVE_ACP_ALLOWLIST_ALIASES.get(norm_agent, norm_agent)
        if not norm_agent or (
            norm_agent not in self.native_allowlist and allowlist_key not in self.native_allowlist
        ):
            raise UnsupportedAcpOperationError(
                agent=norm_agent or "<empty>",
                operation=norm_op or "<empty>",
                reason=(
                    f"agent {norm_agent!r} is not in ACP_NATIVE_ALLOWLIST="
                    f"{sorted(self.native_allowlist)} (no silent shell fallback)"
                ),
            )

        allowed_ops = self.supported_operations.get(norm_agent, frozenset())
        if not norm_op or norm_op not in allowed_ops:
            raise UnsupportedAcpOperationError(
                agent=norm_agent,
                operation=norm_op or "<empty>",
                reason=(
                    f"operation {norm_op!r} is not supported for native ACP agent "
                    f"{norm_agent!r} (allowed={sorted(allowed_ops)}; no silent shell fallback)"
                ),
            )

        # Cross-check static session capability matrix for native ACP operations.
        caps_key = {"agy": "agy_acp", "grok": "grok_acp", "qwen": "qwen_acp"}.get(norm_agent, norm_agent)
        profile_caps = PROFILE_SESSION_CAPABILITIES.get(caps_key) or PROFILE_SESSION_CAPABILITIES.get(norm_agent)
        if profile_caps is not None and norm_op in {"start", "resume", "fork"}:
            if not bool(profile_caps.get(norm_op)):
                raise UnsupportedAcpOperationError(
                    agent=norm_agent,
                    operation=norm_op,
                    reason=(
                        f"PROFILE_SESSION_CAPABILITIES[{norm_agent!r}][{norm_op!r}] is False "
                        "(no silent shell fallback)"
                    ),
                )
        return norm_agent, norm_op

    def validate_delivery_request(
        self,
        *,
        agent: str,
        operation: str,
        prompt: str,
        hop_depth: int = 0,
        leaf_allowed: bool = False,
        read_only: bool = True,
        requested_mode: str | None = None,
        capability_module: str = "code_read",
        allowed_modules: tuple[str, ...] | None = None,
        allowed_slash_commands: Iterable[str] | None = None,
        allow_worktree_write: bool = False,
    ) -> tuple[str, str]:
        """Run Contour 1 pre-dispatch checks for both pooled turns and targeted delivery."""
        norm_agent, norm_op = self.assert_operation_supported(agent, operation)

        if hop_depth > 0 and not leaf_allowed:
            raise AcpPolicyViolationError(
                f"MK4_LEAF_FORBIDDEN: native ACP {norm_agent}:{norm_op} blocked at hop_depth={hop_depth}",
                code="MK4_LEAF_FORBIDDEN",
            )

        if not read_only and not allow_worktree_write:
            raise AcpPolicyViolationError(
                "WP2 native ACP pilot is strictly read_only; write turns require WP4 write_two_step",
                code="WRITE_IN_READONLY",
            )

        if requested_mode is not None:
            norm_mode = requested_mode.strip().lower()
            forbidden_modes = (
                frozenset({"dangerously-skip-permissions", "yolo"})
                if allow_worktree_write
                else _FORBIDDEN_WRITE_MODES
            )
            if norm_mode in forbidden_modes:
                raise AcpPolicyViolationError(
                    f"Forbidden write/auto mode {requested_mode!r} in WP2 read-only ACP pilot",
                    code="WRITE_IN_READONLY",
                )

        if capability_module not in VALID_MODULES:
            raise AcpPolicyViolationError(
                f"Unknown capability module {capability_module!r}",
                code="MODULE_NOT_ALLOWED",
            )
        if allowed_modules is not None and capability_module not in allowed_modules:
            raise AcpPolicyViolationError(
                f"Module {capability_module!r} is outside allowed_modules={list(allowed_modules)}",
                code="MODULE_NOT_ALLOWED",
            )

        if not isinstance(prompt, str) or not prompt.strip():
            raise AcpPolicyViolationError(
                "ACP prompt must be a non-empty string",
                code="INVALID_PROMPT",
                rpc_code=-32602,
                http_status=400,
            )

        # agy 1.5.15 executes leading slash commands even after attached files/links.
        # Fail closed unless explicitly permitted by guard policy (requests can only narrow).
        slash_match = _LEADING_SLASH_CMD_RE.match(prompt)
        if slash_match is not None:
            cmd = slash_match.group(1).lower()
            eff_allowed = (
                self.allowed_slash_commands
                if allowed_slash_commands is None
                else (self.allowed_slash_commands & _normalize_slash_commands(allowed_slash_commands))
            )
            if cmd not in eff_allowed:
                raise AcpPolicyViolationError(
                    f"DISALLOWED_SLASH_COMMAND: leading slash command {cmd!r} is forbidden by ACP policy",
                    code="DISALLOWED_SLASH_COMMAND",
                )

        if self._secret_scanner(prompt):
            raise AcpPolicyViolationError(
                "MK7_SECRET_BLOCKED: outbound ACP prompt contains detected secret material",
                code="MK7_SECRET_BLOCKED",
            )

        return norm_agent, norm_op

    # ------------------------------------------------------------------
    # Pooled multi-turn ACP execution with strict lock/egress separation
    # ------------------------------------------------------------------
    def execute_turn(
        self,
        req: AcpTurnRequest,
        *,
        on_update: Callable[[dict[str, Any]], None] | None = None,
        on_heartbeat: Callable[[dict[str, Any]], None] | None = None,
        on_process_started: Callable[[int, int], None] | None = None,
    ) -> AcpTurnResult:
        """Execute one serialized read-only ACP turn over AcpSessionPool with fail-closed guards."""
        return self._execute_turn_impl(
            req,
            allow_worktree_write=False,
            on_update=on_update,
            on_heartbeat=on_heartbeat,
            on_process_started=on_process_started,
        )

    def execute_write_turn(
        self,
        req: AcpTurnRequest,
        *,
        on_update: Callable[[dict[str, Any]], None] | None = None,
        on_heartbeat: Callable[[dict[str, Any]], None] | None = None,
        on_process_started: Callable[[int, int], None] | None = None,
    ) -> AcpTurnResult:
        """Execute one serialized writable ACP turn strictly inside an isolated .worktrees/<task>."""
        if req.read_only is not False:
            raise AcpPolicyViolationError(
                "execute_write_turn requires req.read_only=False",
                code="WRITE_IN_READONLY",
            )
        resolved_ws = self._validate_write_worktree(req.workspace)
        tokens = [tok for tok in (req.pool_key.policy_digest or "").split(":") if tok and tok != "ro"]
        if "rw" not in tokens:
            tokens.insert(0, "rw")
        rw_digest = ":".join(tokens)
        eff_key = (
            req.pool_key
            if rw_digest == req.pool_key.policy_digest
            else replace(req.pool_key, policy_digest=rw_digest)
        )
        eff_key = replace(eff_key, canonical_workspace=str(resolved_ws))
        eff_req = replace(req, workspace=resolved_ws, pool_key=eff_key)
        return self._execute_turn_impl(
            eff_req,
            allow_worktree_write=True,
            on_update=on_update,
            on_heartbeat=on_heartbeat,
            on_process_started=on_process_started,
        )

    def _execute_turn_impl(
        self,
        req: AcpTurnRequest,
        *,
        allow_worktree_write: bool = False,
        on_update: Callable[[dict[str, Any]], None] | None = None,
        on_heartbeat: Callable[[dict[str, Any]], None] | None = None,
        on_process_started: Callable[[int, int], None] | None = None,
    ) -> AcpTurnResult:
        """Execute one serialized ACP turn over AcpSessionPool with fail-closed guards."""
        started_at = time.monotonic()
        if not math.isfinite(req.deadline_s) or not 0.0 < req.deadline_s <= 3600.0:
            raise AcpContractError(
                f"deadline_s must be finite and in (0, 3600], got {req.deadline_s}",
                code="INVALID_DEADLINE",
                rpc_code=-32602,
                http_status=400,
            )
        deadline = started_at + req.deadline_s

        def remaining_budget() -> float:
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                raise TimeoutError("ACP turn deadline expired during acquisition or setup")
            return remaining

        def rpc_timeout() -> float:
            return min(self.rpc_timeout_s, remaining_budget())

        if self.pool is None:
            raise AcpContractError(
                "AcpSessionPool is not attached to AcpContractGuard",
                code="ACP_POOL_UNCONFIGURED",
                rpc_code=-32003,
                http_status=503,
            )

        norm_agent, norm_op = self.validate_delivery_request(
            agent=req.agent,
            operation=req.operation,
            prompt=req.prompt,
            hop_depth=req.hop_depth,
            leaf_allowed=req.leaf_allowed,
            read_only=req.read_only,
            requested_mode=req.requested_mode,
            capability_module=req.capability_module,
            allowed_modules=req.allowed_modules,
            allowed_slash_commands=req.allowed_slash_commands,
            allow_worktree_write=allow_worktree_write,
        )

        if req.mcp_servers:
            mcp_blob = json.dumps(list(req.mcp_servers), ensure_ascii=False, sort_keys=True)
            if self._secret_scanner(mcp_blob):
                raise AcpPolicyViolationError(
                    "MK7_SECRET_BLOCKED: outbound ACP mcp_servers contains detected secret material",
                    code="MK7_SECRET_BLOCKED",
                )
        if req.allowed_mcp_tools:
            from .router_bus_mcp import _ACP_WORKER_ALLOWED_MCP_TOOLS

            for tool_name in req.allowed_mcp_tools:
                if not isinstance(tool_name, str) or tool_name not in _ACP_WORKER_ALLOWED_MCP_TOOLS:
                    raise AcpPolicyViolationError(
                        f"MCP_TOOL_NOT_ALLOWED: tool {tool_name!r} is outside allowed worker MCP set",
                        code="MCP_TOOL_NOT_ALLOWED",
                    )

        clean_target_sid: str | None = None
        if norm_op in {"resume", "deliver_existing", "fork"}:
            clean_target_sid = validate_session_id(req.target_session_id)
        elif req.target_session_id is not None:
            clean_target_sid = validate_session_id(req.target_session_id)

        workspace = req.workspace.resolve()
        if Path(req.pool_key.canonical_workspace).resolve() != workspace:
            raise AcpPolicyViolationError(
                "ACP pool workspace does not match the requested workspace",
                code="POOL_WORKSPACE_MISMATCH",
            )
        profile_id = req.pool_key.profile_id
        if _NATIVE_ACP_ALLOWLIST_ALIASES.get(profile_id, profile_id) != (
            _NATIVE_ACP_ALLOWLIST_ALIASES.get(norm_agent, norm_agent)
        ):
            raise AcpPolicyViolationError(
                "ACP pool profile does not match the authorized agent",
                code="POOL_PROFILE_MISMATCH",
            )

        # Fail closed before acquiring if pool already holds a quarantined record for this key.
        with self.pool._lock:
            if any(
                rec.slot.key == req.pool_key and rec.state == ClientOwnershipState.QUARANTINED
                for rec in self.pool._owned_clients.values()
            ):
                raise AcpQuarantineHoldError(
                    f"Session key is quarantined after unverified stop (STOP_UNKNOWN): {req.pool_key}"
                )

        updates_seen: list[dict[str, Any]] = []
        post_run_filter = self._post_run_filter
        tracker: TurnTelemetryTracker | None = None
        tracker_lock = threading.Lock()
        finished = threading.Event()
        cancel_event = req.cancel_event
        breach: StallReason | None = None

        def check_locked() -> None:
            nonlocal breach
            if tracker is not None and breach is None:
                breach = tracker.check_breach(time.monotonic())
                if breach and cancel_event is not None:
                    cancel_event.set()

        def monitor() -> None:
            assert tracker is not None
            while not finished.wait(tracker.config.poll_interval_s):
                with tracker_lock:
                    check_locked()
                    heartbeat = {"started_at": tracker.started_at, "first_token_at": tracker.first_token_at,
                                 "last_progress_at": tracker.last_progress_at, "reason": breach,
                                 **tracker.snapshot(time.monotonic())}
                if on_heartbeat is not None:
                    try:
                        on_heartbeat(heartbeat)
                    except Exception:
                        pass  # Telemetry consumers must not disable deadline enforcement.
                if breach:
                    return

        def _capture_update(upd: dict[str, Any]) -> None:
            if tracker is not None:
                with tracker_lock:
                    check_locked()
                    tracker.record_update(upd)
                    check_locked()
            updates_seen.append(upd)
            if on_update is not None and post_run_filter is None:
                on_update(upd)

        turn_receipt: dict[str, Any] = {}
        active_sid: str | None = None
        restore_method: str | None = None
        pre_cancelled = False
        cancel_set = False
        retire_on_cancel = allow_worktree_write or req.retire_on_cancel
        retired_tree_verified = False
        stop_reason = "cancel_unconfirmed"
        prompt_res: dict[str, Any] = {}
        active_turn_cleared = False

        # AcpSessionPool.acquire() serializes turns via turn_lock; no anomaly gate runs inside.
        if self.pool.client_factory is None:
            self.pool.client_factory = self._default_pool_client_factory
        try:
            with self.pool.acquire(req.pool_key, timeout_s=remaining_budget()) as client:
                remaining_budget()
                proc_published = _publish_client_process(client, on_process_started)
                if not getattr(client, "_initialized", False):
                    client.initialize(timeout_s=rpc_timeout())
                    if not proc_published:
                        proc_published = _publish_client_process(client, on_process_started)

                mcp_kwargs: dict[str, Any] = (
                    {"mcp_servers": [dict(s) for s in req.mcp_servers]}
                    if req.mcp_servers
                    else {}
                )
                eager_server_names = [
                    str(s["name"]).strip()
                    for s in req.mcp_servers
                    if isinstance(s, dict) and isinstance(s.get("name"), str) and s["name"].strip()
                ]
                session_meta: dict[str, Any] = {}
                if norm_agent in {"agy", "agy_acp"} and req.mcp_servers and eager_server_names:
                    session_meta["antigravity"] = {"eagerMcpServers": eager_server_names}
                if norm_agent in {"grok", "grok_acp"}:
                    if eager_server_names:
                        session_meta["rules"] = (
                            f"Use ONLY these MCP servers: {', '.join(eager_server_names)}. "
                            "Do not call any other MCP server (such as kompas-v6 or router-bus) "
                            "even if present from project configuration."
                        )
                    elif req.read_only:
                        session_meta["rules"] = (
                            "Do not call any MCP servers (search_tool/use_tool) in this session; "
                            "use only local read-only file and search tools."
                        )
                if req.fork_message_id is not None and norm_op != "fork":
                    raise AcpPolicyViolationError(
                        "fork_message_id is only valid with operation='fork'",
                        code="INVALID_FORK_ARG",
                        rpc_code=-32602,
                        http_status=400,
                    )
                fork_meta: dict[str, Any] = dict(session_meta)
                if (
                    norm_op == "fork"
                    and norm_agent in {"agy", "agy_acp"}
                    and isinstance(req.fork_message_id, str)
                    and req.fork_message_id.strip()
                ):
                    fork_meta["jetbrains"] = {
                        "air": {"fork": {"messageId": req.fork_message_id.strip()}}
                    }
                session_meta_kwargs: dict[str, Any] = (
                    {"session_meta": session_meta} if session_meta else {}
                )
                fork_meta_kwargs: dict[str, Any] = (
                    {"session_meta": fork_meta} if fork_meta else {}
                )
                client_tools = getattr(client, "tools", None)
                has_fs_read_setter = bool(
                    client_tools is not None and hasattr(client_tools, "set_allow_fs_read")
                )
                prev_allow_fs_read = getattr(client_tools, "allow_fs_read", True) if has_fs_read_setter else True
                has_write_scope_attr = bool(
                    allow_worktree_write
                    and client_tools is not None
                    and isinstance(getattr(client_tools, "allowed_change_scope", None), tuple)
                )
                prev_change_scope = getattr(client_tools, "allowed_change_scope", ()) if has_write_scope_attr else ()
                has_perm_policy_dict = bool(
                    allow_worktree_write
                    and client_tools is not None
                    and isinstance(getattr(client_tools, "permission_policy", None), dict)
                )
                prev_use_eval = (
                    client_tools.permission_policy.get("use_structured_evaluator")
                    if has_perm_policy_dict
                    else None
                )
                has_prev_use_eval = (
                    "use_structured_evaluator" in client_tools.permission_policy
                    if has_perm_policy_dict
                    else False
                )
                prev_script_policy = (
                    client_tools.permission_policy.get("script_policy")
                    if has_perm_policy_dict
                    else None
                )
                has_prev_script_policy = (
                    "script_policy" in client_tools.permission_policy
                    if has_perm_policy_dict
                    else False
                )
                if has_fs_read_setter:
                    client_tools.set_allow_fs_read(req.allow_fs_read)
                if has_write_scope_attr and not prev_change_scope:
                    client_tools.allowed_change_scope = ("*",)
                if has_perm_policy_dict:
                    client_tools.permission_policy["use_structured_evaluator"] = True
                    client_tools.permission_policy.setdefault("script_policy", "smart")
                if self.state_dir is not None:
                    audit_path = self.state_dir / "acp_child_tool_audit.jsonl"
                    audit_path.parent.mkdir(parents=True, exist_ok=True)
                    with open(audit_path, "a", encoding="utf-8"):
                        pass
                    set_audit_ctx = getattr(client, "set_turn_audit_context", None)
                    if callable(set_audit_ctx):
                        set_audit_ctx(
                            task_id=req.correlation_id,
                            correlation_id=req.correlation_id,
                            audit_log_path=audit_path,
                        )
                try:
                    if norm_op == "fork":
                        assert clean_target_sid is not None
                        if not client.supports_session_operation("fork", rpc_timeout()):
                            raise UnsupportedAcpOperationError(
                                agent=norm_agent,
                                operation="fork",
                                reason=(
                                    f"ACP server for {norm_agent!r} does not advertise session/fork "
                                    "(no silent shell fallback)"
                                ),
                            )
                        client.fork_session(
                            session_id=clean_target_sid,
                            cwd=workspace,
                            timeout_s=rpc_timeout(),
                            **mcp_kwargs,
                            **fork_meta_kwargs,
                        )
                        restore_method = "session/fork"
                    elif norm_op in {"resume", "deliver_existing"}:
                        assert clean_target_sid is not None
                        if client.session_id != clean_target_sid:
                            restore_method = self._attach_existing_session(
                                client,
                                agent=norm_agent,
                                operation=norm_op,
                                target_session_id=clean_target_sid,
                                cwd=workspace,
                                rpc_timeout=rpc_timeout,
                                **mcp_kwargs,
                                **session_meta_kwargs,
                            )
                    elif norm_op == "start" and clean_target_sid is None:
                        client.new_session(
                            cwd=workspace,
                            timeout_s=rpc_timeout(),
                            **mcp_kwargs,
                            **session_meta_kwargs,
                        )

                    remaining_budget()
                    active_sid = client.session_id
                    if active_sid is None or (
                        clean_target_sid is not None
                        and norm_op not in {"start", "fork"}
                        and active_sid != clean_target_sid
                    ):
                        raise AcpSessionNotFoundError("No matching active ACP session")

                    if req.requested_mode and getattr(client, "active_mode", None) != req.requested_mode:
                        if getattr(client, "last_session_modes", None):
                            client.set_mode(req.requested_mode, session_id=active_sid, timeout_s=rpc_timeout())
                    if req.model_id and hasattr(client, "set_model"):
                        client.set_model(req.model_id, session_id=active_sid, timeout_s=rpc_timeout())
                    elif hasattr(client, "set_model"):
                        default_model = _resolve_default_acp_model(norm_agent)
                        if default_model:
                            raw_models = getattr(client, "last_session_models", None)
                            current_model = (
                                raw_models.get("currentModelId")
                                if isinstance(raw_models, dict)
                                else None
                            )
                            available = (
                                client._collect_available_models()
                                if hasattr(client, "_collect_available_models")
                                else []
                            )
                            supported = (
                                not available
                                or default_model in available
                                or any(
                                    cand.startswith(f"{default_model}[")
                                    for cand in available
                                )
                            )
                            if supported and current_model != default_model:
                                client.set_model(
                                    default_model,
                                    session_id=active_sid,
                                    timeout_s=rpc_timeout(),
                                )
                    if req.reasoning_effort and hasattr(client, "apply_reasoning_effort"):
                        client.apply_reasoning_effort(
                            req.reasoning_effort, session_id=active_sid, timeout_s=rpc_timeout()
                        )

                    receipt_options = (
                        {"persist_receipt": False}
                        if post_run_filter is not None and isinstance(client, AcpClient)
                        else {}
                    )
                    monitor_thread = None
                    if req.watchdog is not None:
                        tracker = TurnTelemetryTracker(req.watchdog)
                        tracker.run_ref = req.correlation_id
                        cancel_event = req.cancel_event or threading.Event()
                        monitor_thread = threading.Thread(target=monitor, daemon=True)
                        monitor_thread.start()
                    has_mcp_scope_setter = bool(
                        req.allowed_mcp_tools
                        and client_tools is not None
                        and hasattr(client_tools, "set_allowed_mcp_tools")
                    )
                    if has_mcp_scope_setter:
                        server_names = [
                            str(s.get("name") or "")
                            for s in req.mcp_servers
                            if isinstance(s, dict) and s.get("name")
                        ]
                        client_tools.set_allowed_mcp_tools(req.allowed_mcp_tools, server_names=server_names)
                    wt_before: dict[str, tuple[int, int]] | None = None
                    if allow_worktree_write and not req.read_only and workspace.is_dir():
                        wt_before = {}
                        for root_dir, dirnames, filenames in os.walk(workspace):
                            dirnames[:] = [d for d in dirnames if d not in _WT_WALK_SKIP_DIRS]
                            for fname in filenames:
                                fpath = Path(root_dir) / fname
                                try:
                                    st = fpath.stat()
                                    rel = fpath.relative_to(workspace).as_posix()
                                    wt_before[rel] = (int(st.st_mtime_ns), int(st.st_size))
                                except OSError:
                                    continue
                    turn_receipt = {}
                    audit_errors_before = (
                        int(getattr(client, "_audit_write_errors", 0))
                        if self.state_dir is not None
                        else 0
                    )
                    try:
                        if cancel_event is not None and cancel_event.is_set():
                            pre_cancelled = True
                            turn_receipt = {}
                        else:
                            rem_budget = remaining_budget()
                            prolong_kwargs: dict[str, Any] = {}
                            if rem_budget >= 10.0 and isinstance(client, AcpClient):
                                prolong_kwargs = {
                                    "prolong_step_s": min(180.0, max(30.0, rem_budget * 0.5)),
                                    "max_budget_s": min(3600.0, max(req.deadline_s * 2.5, req.deadline_s + 600.0)),
                                }
                            turn_receipt = client.prompt(
                                req.prompt,
                                session_id=active_sid,
                                turn_budget_s=rem_budget,
                                on_update=_capture_update,
                                cancel_event=cancel_event,
                                **receipt_options,
                                **prolong_kwargs,
                            )
                            if self.state_dir is not None:
                                audit_errors_after = int(getattr(client, "_audit_write_errors", 0))
                                if audit_errors_after > audit_errors_before:
                                    raise RuntimeError(
                                        "ACP child tool audit log write failed during turn "
                                        f"({audit_errors_after - audit_errors_before} error(s))"
                                    )
                    except Exception:
                        if breach:
                            raise UnconfirmedTurnError() from None
                        raise
                    finally:
                        if wt_before is not None and workspace.is_dir():
                            detected_fs_mods: list[str] = []
                            for root_dir, dirnames, filenames in os.walk(workspace):
                                dirnames[:] = [d for d in dirnames if d not in _WT_WALK_SKIP_DIRS]
                                for fname in filenames:
                                    fpath = Path(root_dir) / fname
                                    try:
                                        st = fpath.stat()
                                        rel = fpath.relative_to(workspace).as_posix()
                                        cur_sig = (int(st.st_mtime_ns), int(st.st_size))
                                        if wt_before.get(rel) != cur_sig:
                                            detected_fs_mods.append(rel)
                                    except OSError:
                                        continue
                            detected_fs_mods = _filter_git_ignored(workspace, detected_fs_mods)
                            if detected_fs_mods and isinstance(turn_receipt, dict):
                                existing_fm = list(turn_receipt.get("files_modified") or [])
                                for rel in sorted(detected_fs_mods):
                                    if rel not in existing_fm:
                                        existing_fm.append(rel)
                                turn_receipt["files_modified"] = existing_fm
                        if has_mcp_scope_setter:
                            client_tools.set_allowed_mcp_tools(())
                        finished.set()
                        if monitor_thread is not None:
                            monitor_thread.join()
                            with tracker_lock:
                                check_locked()
                            if tracker is not None and on_heartbeat is not None:
                                try:
                                    on_heartbeat({**tracker.snapshot(time.monotonic()), "reason": breach,
                                                  "started_at": tracker.started_at,
                                                  "first_token_at": tracker.first_token_at,
                                                  "last_progress_at": tracker.last_progress_at})
                                except Exception:
                                    pass
                finally:
                    clear_audit_ctx = getattr(client, "clear_turn_audit_context", None)
                    if callable(clear_audit_ctx):
                        clear_audit_ctx()
                    if has_fs_read_setter:
                        client_tools.set_allow_fs_read(prev_allow_fs_read)
                    if has_write_scope_attr:
                        client_tools.allowed_change_scope = prev_change_scope
                    if has_perm_policy_dict:
                        if has_prev_use_eval:
                            client_tools.permission_policy["use_structured_evaluator"] = prev_use_eval
                        else:
                            client_tools.permission_policy.pop("use_structured_evaluator", None)
                        if has_prev_script_policy:
                            client_tools.permission_policy["script_policy"] = prev_script_policy
                        else:
                            client_tools.permission_policy.pop("script_policy", None)
                raw_res = turn_receipt.get("result")
                prompt_res = raw_res if isinstance(raw_res, dict) else {}
                if pre_cancelled:
                    stop_reason = "cancelled"
                else:
                    stop_reason = str(
                        prompt_res.get("stopReason")
                        or turn_receipt.get("stop_reason")
                        or turn_receipt.get("stopReason")
                        or "unknown"
                    ).lower()
                active_turn_cleared = (
                    hasattr(client, "active_turn_id")
                    and getattr(client, "active_turn_id") is None
                )
                stall_unconfirmed = breach and (
                    stop_reason not in {"end_turn", "canceled", "cancelled"}
                    or not active_turn_cleared
                )
                cancel_set = bool(cancel_event is not None and cancel_event.is_set())
                if retire_on_cancel and (
                    breach or stop_reason in {"canceled", "cancelled", "cancel_unconfirmed", "timeout"}
                    or cancel_set
                ):
                    # Retire this exact slot while still holding its turn lock.
                    if cancel_set:
                        stop_reason = "cancelled"
                    raise UnconfirmedTurnError()
                if stall_unconfirmed or stop_reason == "cancel_unconfirmed" or (
                    "result" in turn_receipt and raw_res is None
                ):
                    raise UnconfirmedTurnError()
        except UnconfirmedTurnError as exc:
            retired_tree_verified = retire_on_cancel and exc.tree_verified
            # The pool has handled teardown. Preserve the structured turn receipt.
            if breach:
                stop_reason = "cancel_unconfirmed"
                prompt_res = {}
        except UnsupportedAcpOperationError:
            raise
        except AcpSessionNotFoundError as exc:
            raise AcpSessionNotFoundContractError(
                f"SESSION_NOT_FOUND: target ACP session does not exist ({exc})"
            ) from exc
        except AcpClientError as exc:
            if getattr(exc, "rpc_code", None) == -32002:
                raise AcpSessionNotFoundContractError(
                    f"SESSION_NOT_FOUND: target ACP session does not exist ({exc})"
                ) from exc
            raise
        except RuntimeError as exc:
            if "STOP_UNKNOWN" in str(exc) or "quarantined" in str(exc).lower():
                raise AcpQuarantineHoldError(str(exc)) from exc
            raise

        # ------------------------------------------------------------------
        # Contour 2 (Post-run Egress): STRICTLY OUTSIDE AcpSessionPool locks
        # ------------------------------------------------------------------
        if breach:
            confirmed = (retired_tree_verified if retire_on_cancel
                         else stop_reason in {"canceled", "cancelled", "end_turn"})
            with self._lock:
                self._trace_entries.append({"ok": False, "session_id": active_sid,
                                            "correlation_id": req.correlation_id, "stop_reason": breach,
                                            "stop_confirmed": confirmed, "receipt_stop_reason": stop_reason})
                del self._trace_entries[:-512]
            raise AcpStallError(breach, stop_confirmed=confirmed)

        turn_id = (
            str(turn_receipt["turn_id"])
            if turn_receipt.get("turn_id") is not None
            else f"turn_{secrets.token_hex(6)}"
        )
        raw_reply = str(turn_receipt.get("response_text") or "").strip() or _extract_reply_text(prompt_res, updates_seen)
        raw_thought = str(turn_receipt.get("thought_text") or "")
        if not raw_thought:
            _, raw_thought = _extract_update_texts(updates_seen)
        egress_limit = max(256, min(int(req.max_inline_bytes), self.max_inline_bytes))

        # Determine cleanup/stop status conservatively: session stays alive in pool unless closed.
        raw_session_failure = turn_receipt.get("session_failure")
        has_session_failure = (
            isinstance(raw_session_failure, (dict, str)) and bool(raw_session_failure)
        )
        if not has_session_failure and updates_seen:
            detected_failure = _extract_session_failure(updates_seen)
            if detected_failure is not None:
                has_session_failure = True

        raw_callbacks = turn_receipt.get("client_callbacks")
        has_successful_write_cb = isinstance(raw_callbacks, list) and any(
            isinstance(cb, dict)
            and cb.get("method") == "fs/write_text_file"
            and cb.get("outcome") == "ok"
            for cb in raw_callbacks
        )
        denied_tool_count = 0
        successful_tool_count = 0
        if isinstance(raw_callbacks, list):
            for cb in raw_callbacks:
                if not isinstance(cb, dict):
                    continue
                cb_method = str(cb.get("method") or "")
                cb_outcome = str(cb.get("outcome") or "").strip().lower()
                if cb_method == "session/request_permission" or cb_method.startswith("fs/"):
                    if cb_outcome == "denied" or cb.get("error_code") is not None:
                        denied_tool_count += 1
                    elif cb_outcome in {"approved", "ok"}:
                        successful_tool_count += 1
        files_modified: list[str] = []
        seen_files: set[str] = set()
        raw_files = turn_receipt.get("files_modified")
        if isinstance(raw_files, (list, tuple)):
            for item in raw_files:
                if isinstance(item, str) and item.strip():
                    clean_f = _redact_for_trace(item.strip(), self._repo_redact)
                    if clean_f not in seen_files:
                        seen_files.add(clean_f)
                        files_modified.append(clean_f)
        if isinstance(raw_callbacks, list):
            for cb in raw_callbacks:
                if (
                    isinstance(cb, dict)
                    and cb.get("method") == "fs/write_text_file"
                    and cb.get("outcome") == "ok"
                ):
                    cand = cb.get("rel_path") or cb.get("path_basename")
                    if isinstance(cand, str) and cand.strip():
                        clean_f = _redact_for_trace(cand.strip(), self._repo_redact)
                        if clean_f not in seen_files:
                            seen_files.add(clean_f)
                            files_modified.append(clean_f)

        if has_session_failure:
            ok = False
            stop_reason = "session_failure"
            cleanup_state = "UNKNOWN"
            complete_tree = False
            stop_confirmed = False
        elif stop_reason == "end_turn" and not cancel_set:
            reply_stripped = raw_reply.strip()
            raw_errs_check = turn_receipt.get("tool_call_errors")
            tool_err_count = len(raw_errs_check) if isinstance(raw_errs_check, list) else 0
            incomplete_reason = _check_substantive_acp_output(
                reply_text=reply_stripped,
                read_only=bool(req.read_only),
                allow_worktree_write=bool(allow_worktree_write),
                files_modified=files_modified,
                has_successful_write_cb=has_successful_write_cb,
                denied_tool_count=denied_tool_count,
                tool_err_count=tool_err_count,
            )
            if incomplete_reason == "empty_response":
                ok = False
                stop_reason = "empty_response"
                cleanup_state = "UNKNOWN"
                complete_tree = False
                stop_confirmed = False
            elif incomplete_reason is not None:
                ok = False
                stop_reason = incomplete_reason
                cleanup_state = "NOT_APPLICABLE"
                complete_tree = True
                stop_confirmed = True
            else:
                ok = True
                cleanup_state = "NOT_APPLICABLE"
                complete_tree = True
                stop_confirmed = True
        elif retire_on_cancel and stop_reason in {"canceled", "cancelled", "cancel_unconfirmed", "timeout"}:
            ok = False
            complete_tree = stop_confirmed = retired_tree_verified
            cleanup_state = "verified" if retired_tree_verified else "unknown"
            if stop_reason != "timeout":
                stop_reason = "cancelled" if retired_tree_verified else "cancel_unconfirmed"
        elif stop_reason in {"canceled", "cancelled"}:
            ok = False
            cleanup_state = "NOT_APPLICABLE" if pre_cancelled else "PENDING"
            complete_tree = False
            stop_confirmed = pre_cancelled or active_turn_cleared
        else:
            ok = False
            cleanup_state = "UNKNOWN"
            complete_tree = False
            stop_confirmed = False

        raw_usage = turn_receipt.get("token_usage")
        if not isinstance(raw_usage, dict):
            for ukey in ("usage", "tokenUsage", "token_usage"):
                candidate = prompt_res.get(ukey)
                if isinstance(candidate, dict) and candidate:
                    raw_usage = dict(candidate)
                    break
        token_usage = dict(raw_usage) if isinstance(raw_usage, dict) and raw_usage else None

        raw_tool_errors = turn_receipt.get("tool_call_errors")
        redacted_tool_errors: list[dict[str, Any]] = []
        if isinstance(raw_tool_errors, list):
            for item in raw_tool_errors:
                if not isinstance(item, dict):
                    continue
                clean_item = dict(item)
                if isinstance(clean_item.get("error"), str):
                    clean_item["error"] = _redact_for_trace(clean_item["error"], self._repo_redact)
                if isinstance(clean_item.get("title"), str):
                    clean_item["title"] = _redact_for_trace(clean_item["title"], self._repo_redact)
                redacted_tool_errors.append(clean_item)

        raw_last_msg_id = turn_receipt.get("last_message_id")
        last_message_id = (
            raw_last_msg_id.strip()
            if isinstance(raw_last_msg_id, str) and raw_last_msg_id.strip()
            else None
        )
        preliminary = AcpTurnResult(
            ok=ok,
            agent=norm_agent,
            operation=norm_op,
            session_id=str(turn_receipt.get("session_id") or active_sid or "") or None,
            turn_id=turn_id,
            stop_reason=stop_reason,
            reply_text=_redact_for_trace(raw_reply, self._repo_redact),
            child_pid=_as_opt_int(turn_receipt.get("child_pid")),
            child_create_time=_as_opt_int(turn_receipt.get("child_create_time")),
            launch_count=_as_opt_int(turn_receipt.get("launch_count")),
            active_processes=_as_opt_int(turn_receipt.get("active_processes")),
            elapsed_s=float(turn_receipt.get("elapsed_s") or 0.0),
            updates_count=int(turn_receipt.get("updates_count") or len(updates_seen)),
            cleanup_state=cleanup_state,
            complete_tree=complete_tree,
            stop_confirmed=stop_confirmed,
            token_usage=token_usage,
            tool_call_errors=redacted_tool_errors,
            raw_result=dict(prompt_res),
            restore_method=restore_method,
            thought_text=_redact_for_trace(raw_thought, self._repo_redact),
            last_message_id=last_message_id,
            files_modified=files_modified,
        )

        # Invoke optional Contour 2 anomaly egress filter outside all locks & SQLite transactions.
        egress_report: dict[str, Any] | None = None
        if post_run_filter is not None:
            egress_report = dict(post_run_filter(preliminary))
        if egress_report is not None and str(egress_report.get("decision") or "").upper() == "BLOCK":
            final_result = replace(
                preliminary,
                ok=False,
                reply_text="[BLOCKED_BY_EGRESS_FILTER]",
                thought_text="[BLOCKED_BY_EGRESS_FILTER]",
                token_usage=None,
                tool_call_errors=[],
                egress_filter_report=egress_report,
                raw_result={},
            )
        else:
            reply_text, stored_as_artifact, artifact_meta = self._shape_egress_text(
                preliminary.reply_text, turn_id=turn_id, max_inline_bytes=egress_limit,
            )
            thought_text, _, _ = self._shape_egress_text(
                preliminary.thought_text, turn_id=f"{turn_id}_thought", max_inline_bytes=egress_limit,
            )
            final_result = replace(
                preliminary,
                reply_text=reply_text,
                stored_as_artifact=stored_as_artifact,
                artifact=artifact_meta,
                thought_text=thought_text,
                egress_filter_report=egress_report,
            )
            if receipt_options and turn_receipt:
                client.save_turn_receipt(turn_receipt)
            if post_run_filter is not None and on_update is not None:
                for update in updates_seen:
                    on_update(update)

        trace_entry = {
            **final_result.to_trace_dict(),
            "idempotency_key": req.idempotency_key,
            "correlation_id": req.correlation_id,
            "capability_module": req.capability_module,
            "recorded_at": time.time(),
        }
        with self._lock:
            self._trace_entries.append(trace_entry)
            if len(self._trace_entries) > 512:
                del self._trace_entries[:-512]
        return final_result

    def _attach_existing_session(
        self,
        client: Any,
        *,
        agent: str,
        operation: str,
        target_session_id: str,
        cwd: Path,
        rpc_timeout: Callable[[], float],
        mcp_servers: list[dict[str, Any]] | None = None,
        session_meta: dict[str, Any] | None = None,
    ) -> str:
        mcp_kwargs = {"mcp_servers": mcp_servers} if mcp_servers else {}
        meta_kwargs = {"session_meta": session_meta} if session_meta else {}
        if client.supports_session_operation("resume", rpc_timeout()):
            client.resume_session(
                target_session_id, cwd=cwd, timeout_s=rpc_timeout(), **mcp_kwargs, **meta_kwargs
            )
            restore_method = "session/resume"
        elif client.supports_session_operation("load", rpc_timeout()):
            client.load_session(
                target_session_id, cwd=cwd, timeout_s=rpc_timeout(), **mcp_kwargs, **meta_kwargs
            )
            restore_method = "session/load"
        else:
            rpc_timeout()
            raise UnsupportedAcpOperationError(
                agent=agent,
                operation=operation,
                reason=(
                    f"ACP server for {agent!r} advertises neither session/resume nor "
                    "session/load (no silent shell fallback)"
                ),
            )
        if getattr(client, "session_id", None) != target_session_id:
            raise AcpClientError(
                f"ACP attached to wrong session {getattr(client, 'session_id', None)!r}, "
                f"expected {target_session_id!r}"
            )
        return restore_method

    def _shape_egress_text(
        self,
        safe_text: str,
        *,
        turn_id: str,
        max_inline_bytes: int,
    ) -> tuple[str, bool, dict[str, Any] | None]:
        """Level 3 token economy: spill oversized replies to external state_dir with SHA-256."""
        encoded = safe_text.encode("utf-8")
        if len(encoded) <= max_inline_bytes:
            return safe_text, False, None

        preview_budget = max(128, min(1024, max_inline_bytes // 4))
        preview = encoded[:preview_budget].decode("utf-8", errors="ignore").rstrip()
        if self.state_dir is None:
            return f"[truncated bytes={len(encoded)}] {preview}...", False, None

        digest = hashlib.sha256(encoded).hexdigest()
        artifact_id = f"art_acp_{re.sub(r'[^A-Za-z0-9_.-]+', '_', turn_id)[:48]}_{digest[:12]}"
        dest = self.state_dir / "artifacts" / "acp" / f"{artifact_id}.txt"
        _atomic_write_bytes(dest, encoded)

        summary = (
            f"[stored_as_artifact id={artifact_id} bytes={len(encoded)} sha256={digest[:16]}] "
            f"{preview}..."
        )
        artifact_meta = {
            "id": artifact_id,
            "sha256": digest,
            "bytes": len(encoded),
            "path": str(dest),
            "max_inline_bytes": max_inline_bytes,
        }
        return summary, True, artifact_meta

    def shutdown(self, grace_s: float = 5.0) -> dict[str, Any]:
        """Gracefully drain and shut down the attached AcpSessionPool, recording cleanup receipts."""
        if self.pool is None:
            return {
                "closed_sessions_count": 0,
                "unclosed_sessions_count": 0,
                "quarantined_sessions_count": 0,
                "cleanup_state": "verified",
                "complete_tree": True,
                "stop_confirmed": True,
            }
        summary = self.pool.shutdown(grace_s=grace_s)
        with self._lock:
            self._shutdown_receipts.append({"shutdown_at": time.time(), **summary})
        return summary

    def trace_entries(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(item) for item in self._trace_entries]

    def cleanup_receipts(self) -> list[dict[str, Any]]:
        pool_receipts = self.pool.cleanup_receipts() if self.pool is not None else []
        with self._lock:
            return {
                "pool_close_receipts": pool_receipts,
                "shutdown_summaries": [dict(s) for s in self._shutdown_receipts],
            }["pool_close_receipts"]

    def export_artifacts(self, out_dir: str | Path) -> tuple[Path, Path]:
        """Atomically write WP2 acceptance artifacts acp_session_trace.json & job_cleanup_receipts.json."""
        target = Path(out_dir).resolve()
        with self._lock:
            trace_payload = {
                "schema_version": "wp2-acp-trace/1.0.0",
                "native_allowlist": sorted(self.native_allowlist),
                "auto_compact_override": self.auto_compact_override,
                "turns_count": len(self._trace_entries),
                "turns": [dict(item) for item in self._trace_entries],
            }
            cleanup_payload = {
                "schema_version": "wp2-job-cleanup-receipts/1.0.0",
                "pool_close_receipts": self.pool.cleanup_receipts() if self.pool is not None else [],
                "shutdown_summaries": [dict(item) for item in self._shutdown_receipts],
            }

        trace_path = target / "acp_session_trace.json"
        receipts_path = target / "job_cleanup_receipts.json"
        _atomic_write_bytes(
            trace_path,
            (json.dumps(trace_payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode(
                "utf-8"
            ),
        )
        _atomic_write_bytes(
            receipts_path,
            (
                json.dumps(cleanup_payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
            ).encode("utf-8"),
        )
        return trace_path, receipts_path


def _as_opt_int(value: Any) -> int | None:
    return value if type(value) is int else None


__all__ = [
    "ACP_SUPPORTED_OPERATIONS",
    "AcpContractError",
    "AcpContractGuard",
    "AcpPolicyViolationError",
    "AcpQuarantineHoldError",
    "AcpSessionNotFoundContractError",
    "AcpTurnRequest",
    "AcpTurnResult",
    "CapabilityModule",
    "DEFAULT_ACP_NATIVE_ALLOWLIST",
    "DEFAULT_MAX_INLINE_BYTES",
    "MAX_WP2_ACP_NATIVE_AGENTS",
    "UNSUPPORTED_ACP_OP_CODE",
    "UnsupportedAcpOperationError",
    "VALID_MODULES",
    "WP5_DEFAULT_ACP_NATIVE_ALLOWLIST",
    "build_mk7_secret_scanner",
    "resolve_acp_native_allowlist",
]
