"""Three-contour intelligent permission buffer for ACP command evaluation.

Contour 1: ``PsAstCanonicalBuffer`` + ``smart_script_view`` — fast pure-Python screening
backed by a warm, minimal-env native PowerShell ``Parser::ParseInput`` verifier (never executes
scripts) to eliminate brittle regex rejections on multi-line comments, interior quoted dashes,
and standalone ``2>&1`` stream merges.

Contour 2: ``scratch_pipeline_stage_ok`` — read-only ``Out-String`` and workspace-scratch-only
``Out-File`` / ``Tee-Object`` validation (``.pytest*``, ``out/scratch/*``, ``scratch/*``).

Contour 3: ``PermissionEscalationBuffer`` — semantic decision memoization keyed on volatile-ID-
stripped ``effect_digest``, session-scoped unanswered-timeout circuit breaker, and privacy-safe
categorical diagnostic ring buffer.
"""

from __future__ import annotations

import atexit
import base64
from collections import Counter, OrderedDict, deque
from collections.abc import Callable, Sequence
from contextvars import ContextVar
import hashlib
import json
import os
import queue
import re
import shutil
import subprocess
import threading
import time
from typing import Any

from .ps_containment import script_view, trusted_python_paths

# Set/reset by the ACP callback, never populated from request metadata.
_permission_metrics: ContextVar[dict[str, Any] | None] = ContextVar("permission_metrics", default=None)

_CTRL_OR_UNICODE_BREAK_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\x85\u2028\u2029]")
_UNICODE_QUOTE_LOOKALIKE_RE = re.compile(r"[\u2018-\u201f\u00ab\u00bb\u2039\u203a]")
_DASH_LOOKALIKES = frozenset("\u2013\u2014\u2015\u2212")

_SAFE_PWSH_ENV_KEYS = (
    "SYSTEMROOT",
    "WINDIR",
    "PATH",
    "TEMP",
    "TMP",
    "HOME",
    "USERPROFILE",
)

_PWSH_AST_VERIFIER_TEMPLATE = r"""
$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [System.Text.Encoding]::UTF8
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

function Get-NormalizedTokens($tokens, [bool]$DropStderrMerge) {
    $items = New-Object System.Collections.Generic.List[string]
    foreach ($tok in $tokens) {
        $kind = [string]$tok.Kind
        if ($kind -eq 'Comment' -or $kind -eq 'EndOfInput') { continue }
        if ($DropStderrMerge -and $kind -eq 'Redirection' -and $tok.Text -ceq '2>&1') { continue }
        if ($kind -eq 'NewLine') {
            if ($items.Count -gt 0 -and $items[$items.Count - 1] -ne "NewLine:`n") {
                $items.Add("NewLine:`n")
            }
            continue
        }
        $items.Add("$kind`:$($tok.Text)")
    }
    while ($items.Count -gt 0 -and $items[$items.Count - 1] -eq "NewLine:`n") {
        $items.RemoveAt($items.Count - 1)
    }
    return $items
}

# Fail closed on indirect invocation, nested evaluation and unsupported command heads.
$heads = @('git','git.exe','python','python.exe','py','pytest','pytest.exe','ruff','ruff.exe','rg','rg.exe',
    'Select-String','Select-Object','Get-ChildItem','Get-Content','Test-Path','Write-Output','New-Item',
    'Measure-Object','Out-File','Tee-Object','Out-String','Get-Location','Get-Item','Remove-Item')
$trustedPythons = @(__TRUSTED_PYTHONS__)
$parameters = @{
    'Out-File' = @('FilePath','LiteralPath','Encoding','Append','NoNewline','Force','Width')
    'Tee-Object' = @('FilePath','LiteralPath','Append')
    'Out-String' = @('Stream','NoNewline','Width')
    'New-Item' = @('ItemType','Path','Force')
    'Remove-Item' = @('Path','LiteralPath','Force','Recurse')
}
function Test-CommandTree($tree) {
    $unsafe = $tree.Find({
        param($n)
        if ($n -is [System.Management.Automation.Language.CommandAst]) {
            $head = $n.GetCommandName()
            if ($n.InvocationOperator -eq 'Ampersand') {
                if ($n.CommandElements.Count -lt 1 -or
                    $n.CommandElements[0] -isnot [System.Management.Automation.Language.StringConstantExpressionAst] -or
                    $head __NOTIN_OP__ $trustedPythons) { return $true }
            } elseif ($n.InvocationOperator -eq 'Unknown') {
                if ($head -notin $heads -and $head __NOTIN_OP__ $trustedPythons) { return $true }
            } else {
                return $true
            }
            if ($parameters.ContainsKey($head)) {
                foreach ($el in $n.CommandElements) {
                    if ($el -is [System.Management.Automation.Language.CommandParameterAst] -and
                        $el.ParameterName -notin $parameters[$head]) { return $true }
                }
            }
        }
        if ($n -is [System.Management.Automation.Language.SubExpressionAst] -or
            $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst]) {
            # Same literal GUID idiom as the directory gate in ps_containment.
            return $n.Extent.Text -cnotin @('$([guid]::NewGuid())','[guid]::NewGuid()')
        }
        return $n -is [System.Management.Automation.Language.ScriptBlockExpressionAst] -or
               $n -is [System.Management.Automation.Language.FileRedirectionAst] -or
               $n -is [System.Management.Automation.Language.UsingExpressionAst]
    }, $true)
    return $null -eq $unsafe
}

while ($null -ne ($line = [Console]::In.ReadLine())) {
    if (-not $line) { continue }
    $ok = $false
    try {
        $req = $line | ConvertFrom-Json
        $orig = [string]$req.orig
        $view = [string]$req.view
        $tokA = $null; $errA = $null
        $tokB = $null; $errB = $null
        $astA = [System.Management.Automation.Language.Parser]::ParseInput($orig, [ref]$tokA, [ref]$errA)
        $astB = [System.Management.Automation.Language.Parser]::ParseInput($view, [ref]$tokB, [ref]$errB)
        if ($errA.Count -eq 0 -and $errB.Count -eq 0) {
            $badMerge = $false
            $merges = $astA.FindAll({
                param($n) $n -is [System.Management.Automation.Language.MergingRedirectionAst]
            }, $true)
            foreach ($m in $merges) {
                if ([string]$m.FromStream -ne 'Error' -or [string]$m.ToStream -ne 'Output') {
                    $badMerge = $true
                    break
                }
            }
            if (-not $badMerge -and (Test-CommandTree $astA)) {
                $sigA = @(Get-NormalizedTokens $tokA $true)
                $sigB = @(Get-NormalizedTokens $tokB $false)
                if ($sigA.Count -gt 0 -and $sigA.Count -eq $sigB.Count) {
                    $match = $true
                    for ($i = 0; $i -lt $sigA.Count; $i++) {
                        if (-not [string]::Equals($sigA[$i], $sigB[$i], [StringComparison]::Ordinal)) {
                            $match = $false
                            break
                        }
                    }
                    $ok = $match
                }
            }
        }
    } catch {
        $ok = $false
    }
    if ($ok) {
        [Console]::Out.WriteLine('{"ok":true}')
    } else {
        [Console]::Out.WriteLine('{"ok":false}')
    }
    [Console]::Out.Flush()
}
"""

_OUT_STRING_SWITCHES = frozenset({"-stream", "-nonewline"})
_OUT_FILE_SWITCHES = frozenset({"-append", "-nonewline", "-force"})
_OUT_FILE_ENCODINGS = frozenset(
    {"ascii", "utf8", "utf8bom", "utf8nobom", "unicode", "oem", "default"}
)
_TEE_SWITCHES = frozenset({"-append"})
_SCRATCH_CMDS = frozenset({"out-string", "out-file", "tee-object"})
_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")
_UNSAFE_PATH_CHAR_RE = re.compile(r"[$`]")

_VOLATILE_PARAM_KEYS = frozenset({"requestId", "id", "options", "_meta"})
_VOLATILE_TOOL_KEYS = frozenset({"toolCallId", "tool_call_id", "status", "_meta"})

_REASON_CODE_MAP = {
    "Safe worktree verification script": "SAFE_WORKTREE_SCRIPT",
    "Targeted check": "TARGETED_CHECK",
    "Workspace read": "WORKSPACE_READ",
    "Read-only allowed root": "READONLY_ALLOWED_ROOT",
    "Workspace search": "WORKSPACE_SEARCH",
    "Read-only allowed root search": "READONLY_ALLOWED_ROOT_SEARCH",
    "Scoped write": "SCOPED_WRITE",
    "Ambiguous shell syntax": "AMBIGUOUS_SHELL_SYNTAX",
    "Protected credential path": "PROTECTED_CREDENTIAL_PATH",
    "Outside workspace": "OUTSIDE_WORKSPACE",
    "Forbidden command": "FORBIDDEN_COMMAND",
    "Forbidden scope": "FORBIDDEN_SCOPE",
    "Effect requires review": "EFFECT_REQUIRES_REVIEW",
    "Unknown script policy": "UNKNOWN_SCRIPT_POLICY",
    "Ambiguous Windows path": "AMBIGUOUS_WINDOWS_PATH",
    "Invalid path": "INVALID_PATH",
    "Invalid working directory": "INVALID_WORKING_DIRECTORY",
    "Conflicting working directories": "CONFLICTING_WORKING_DIRS",
    "Invalid is_background flag": "INVALID_BACKGROUND_FLAG",
    "Invalid description metadata": "INVALID_DESCRIPTION_META",
    "Invalid pytest expression": "INVALID_PYTEST_EXPR",
}


def _build_pwsh_ast_verifier_script(trusted_pythons: Sequence[str] = ()) -> str:
    """Build the PowerShell AST verifier script with exact trusted Python literals."""
    items = ",".join("'" + p.replace("'", "''") + "'" for p in trusted_pythons if p)
    notin_op = "-notin" if os.name == "nt" else "-cnotin"
    return (
        _PWSH_AST_VERIFIER_TEMPLATE
        .replace("__TRUSTED_PYTHONS__", items, 1)
        .replace("__NOTIN_OP__", notin_op)
    )


_PWSH_AST_VERIFIER_SCRIPT = _build_pwsh_ast_verifier_script()


def _strip_outer_quotes(token: str) -> tuple[str, bool]:
    if len(token) >= 2 and token[0] == token[-1] and token[0] in ("'", '"'):
        return token[1:-1], True
    if token.startswith(("'", '"')) or token.endswith(("'", '"')):
        return token, False
    return token, True


def _minimal_pwsh_env() -> dict[str, str]:
    env: dict[str, str] = {}
    for key in _SAFE_PWSH_ENV_KEYS:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    return env


def _find_powershell_binary() -> str | None:
    for name in ("pwsh", "pwsh.exe", "powershell.exe", "powershell"):
        found = shutil.which(name)
        if found:
            return found
    return None


class PsAstCanonicalBuffer:
    """Thread-safe LRU cache + lazy warm PowerShell static AST equivalence verifier."""

    def __init__(
        self,
        *,
        maxsize: int = 512,
        timeout_s: float = 1.5,
        startup_timeout_s: float = 8.0,
    ) -> None:
        self._maxsize = max(1, int(maxsize))
        self._timeout_s = float(timeout_s)
        self._startup_timeout_s = max(self._timeout_s, float(startup_timeout_s))
        self._lock = threading.Lock()
        self._cache: OrderedDict[str, bool] = OrderedDict()
        self._proc: subprocess.Popen[bytes] | None = None
        self._stdin_queue: queue.Queue[bytes | None] | None = None
        self._stdout_queue: queue.Queue[bytes | None] | None = None
        self._io_thread: threading.Thread | None = None

    @staticmethod
    def _cache_key(orig: str, view: str) -> str:
        h = hashlib.sha256()
        h.update(orig.encode("utf-8"))
        h.update(b"\x00")
        h.update(view.encode("utf-8"))
        return h.hexdigest()

    def _start_worker_locked(self) -> tuple[bool, bool]:
        if self._proc is not None and self._proc.poll() is None:
            return True, False
        self._close_locked()
        binary = _find_powershell_binary()
        if not binary:
            return False, False
        script = _build_pwsh_ast_verifier_script(trusted_python_paths())
        encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            proc = subprocess.Popen(
                [binary, "-NoProfile", "-NonInteractive", "-NoLogo", "-EncodedCommand", encoded],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=_minimal_pwsh_env(),
                creationflags=flags,
            )
        except OSError:
            return False, False
        requests: queue.Queue[bytes | None] = queue.Queue()
        answers: queue.Queue[bytes | None] = queue.Queue()

        def _exchange() -> None:
            # One request at a time. Both pipe writes and reads can stall.
            assert proc.stdin is not None and proc.stdout is not None
            try:
                with proc.stdin, proc.stdout:
                    while (payload := requests.get()) is not None:
                        proc.stdin.write(payload)
                        proc.stdin.flush()
                        line = proc.stdout.readline(128)
                        if not line.endswith(b"\n"):
                            break
                        answers.put(line)
                        del payload
            except (OSError, ValueError):
                pass
            finally:
                answers.put(None)

        thread = threading.Thread(target=_exchange, daemon=True, name="mesh-ps-ast-io")
        self._proc = proc
        self._stdin_queue = requests
        self._stdout_queue = answers
        self._io_thread = thread
        try:
            thread.start()
        except RuntimeError:
            self._io_thread = None
            self._close_locked()
            return False, False
        return True, True

    def _close_locked(self) -> None:
        proc, requests, thread = self._proc, self._stdin_queue, self._io_thread
        self._proc = self._stdin_queue = self._stdout_queue = self._io_thread = None
        if proc is None:
            return
        if requests is not None:
            requests.put(None)
        # Terminate first. Closing a pipe held by a blocked writer can itself block.
        if proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=1.0)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=1.0)
                except Exception:
                    pass
        if thread is not None:
            thread.join(timeout=0.25)
        else:
            for stream in (proc.stdin, proc.stdout):
                if stream is not None:
                    stream.close()

    def close(self) -> None:
        with self._lock:
            self._close_locked()
            self._cache.clear()

    def verify_equivalence(self, orig: str, view: str) -> bool:
        """Only verified positive token matches are reusable. Bound queue and pipe waits."""
        start = time.monotonic()
        metrics = _permission_metrics.get()

        def result(state: str, ok: bool = False) -> bool:
            if metrics is not None:
                metrics["parser_state"] = state
                metrics["parser_ms"] = round((time.monotonic() - start) * 1000, 3)
            return ok

        if not orig or not view or max(len(orig), len(view)) > 65536 or "\0" in orig or "\0" in view:
            return result("invalid")
        try:
            key = self._cache_key(orig, view)
        except UnicodeError:
            return result("invalid")
        if not self._lock.acquire(timeout=self._startup_timeout_s):
            return result("busy")
        try:
            if key in self._cache:
                self._cache.move_to_end(key)
                return result("hit", True)
            started, fresh = self._start_worker_locked()
            if not started:
                return result("unavailable")
            assert self._stdin_queue is not None and self._stdout_queue is not None
            payload = (json.dumps({"orig": orig, "view": view}, ensure_ascii=True) + "\n").encode()
            remaining = self._startup_timeout_s - (time.monotonic() - start)
            if remaining <= 0:
                return result("busy")
            self._stdin_queue.put(payload)
            try:
                line = self._stdout_queue.get(timeout=remaining if fresh else min(remaining, self._timeout_s))
            except queue.Empty:
                self._close_locked()
                return result("timeout")
            # The helper emits exactly one of two fixed ASCII responses.
            answer = line.rstrip(b"\r\n") if line is not None else b""
            if answer == b'{"ok":false}':
                return result("mismatch")
            if answer != b'{"ok":true}':
                self._close_locked()
                return result("io_error")
            self._cache[key] = True
            if len(self._cache) > self._maxsize:
                self._cache.popitem(last=False)
            return result("cold" if fresh else "warm", True)
        finally:
            self._lock.release()


_DEFAULT_AST_BUFFER_LOCK = threading.Lock()
_DEFAULT_AST_BUFFER: PsAstCanonicalBuffer | None = None


def get_default_ast_buffer() -> PsAstCanonicalBuffer:
    global _DEFAULT_AST_BUFFER
    with _DEFAULT_AST_BUFFER_LOCK:
        if _DEFAULT_AST_BUFFER is None:
            _DEFAULT_AST_BUFFER = PsAstCanonicalBuffer()
        return _DEFAULT_AST_BUFFER


def close_default_ast_buffer() -> None:
    global _DEFAULT_AST_BUFFER
    with _DEFAULT_AST_BUFFER_LOCK:
        buf = _DEFAULT_AST_BUFFER
        _DEFAULT_AST_BUFFER = None
    if buf is not None:
        buf.close()


atexit.register(close_default_ast_buffer)


def _prescreen_ps_script(script: str) -> tuple[str | None, bool, bool, bool]:
    """Pure-Python quote-aware pre-screen for smart PowerShell normalization.

    Returns ``(candidate_view, has_outside_hash, has_stream_merge, has_quoted_dash)``.
    """
    if (
        not script
        or "`" in script
        or _CTRL_OR_UNICODE_BREAK_RE.search(script)
        or _UNICODE_QUOTE_LOOKALIKE_RE.search(script)
    ):
        return None, False, False, False

    out: list[str] = []
    quote = ""
    has_outside_hash = False
    has_stream_merge = False
    has_quoted_dash = False
    has_stage_token = False
    i = 0
    n = len(script)

    while i < n:
        ch = script[i]
        if quote:
            if ch in _DASH_LOOKALIKES:
                has_quoted_dash = True
            if ch == quote:
                if i + 1 < n and script[i + 1] == quote:
                    out.append(ch)
                    out.append(ch)
                    i += 2
                    continue
                quote = ""
            out.append(ch)
            i += 1
            continue

        if ch in ("'", '"'):
            quote = ch
            has_stage_token = True
            out.append(ch)
            i += 1
            continue

        if ch in _DASH_LOOKALIKES:
            return None, False, False, False

        if ch == "#":
            if i == 0 or script[i - 1] in " \t;|\r\n":
                has_outside_hash = True
                while i < n and script[i] not in "\r\n":
                    i += 1
                continue
            return None, False, False, False

        if (
            ch == "2"
            and script[i : i + 4] == "2>&1"
            and has_stage_token
            and i > 0
            and script[i - 1] in " \t"
            and (i + 4 == n or script[i + 4] in " \t;|\r\n")
        ):
            has_stream_merge = True
            i += 4
            continue

        if ch in "\r\n;|":
            has_stage_token = False
        elif ch not in " \t":
            has_stage_token = True

        out.append(ch)
        i += 1

    if quote:
        return None, False, False, False

    lines = [line.rstrip(" \t") for line in "".join(out).splitlines()]
    non_empty = [line for line in lines if line.strip()]
    if not non_empty:
        return None, False, False, False
    return "\n".join(non_empty), has_outside_hash, has_stream_merge, has_quoted_dash


def smart_script_view(
    script: str,
    *,
    powershell: bool,
    ast_buffer: PsAstCanonicalBuffer | None = None,
    require_ast: bool = False,
) -> tuple[str | None, bool]:
    """Return ``(analysis_view, ast_verified)`` for ``script_policy='smart'``.

    Fast path delegates directly to ``ps_containment.script_view(balanced=True)``.
    When that returns ``None`` for an explicit PowerShell wrapper, runs the pure-Python
    pre-screen and verifies non-comment token equivalence with native ``Parser::ParseInput``.
    """
    if not require_ast and "2>&1" not in script:
        fast_view = script_view(script, balanced=True, powershell=powershell)
        if fast_view is not None:
            return fast_view, False
    if not powershell:
        return None, False

    candidate, has_outside_hash, has_stream_merge, has_quoted_dash = _prescreen_ps_script(script)
    if candidate is None:
        return None, False

    if not require_ast and not has_outside_hash and not has_stream_merge and has_quoted_dash:
        return candidate, False

    verifier = ast_buffer if ast_buffer is not None else get_default_ast_buffer()
    if verifier.verify_equivalence(script, candidate):
        return candidate, True
    return None, False


def _parse_flag_and_value(token: str) -> tuple[str, str | None]:
    lower = token.lower()
    for sep in (":", "="):
        if sep in lower:
            idx = lower.index(sep)
            return lower[:idx], token[idx + 1 :]
    return lower, None


def _validate_scratch_target(
    raw_target: str,
    *,
    base: Any,
    validate: Callable[..., tuple[Any, Any]],
    is_safe_temp_target: Callable[[str], bool],
) -> bool:
    unquoted, balanced = _strip_outer_quotes(raw_target.strip())
    if not balanced or not unquoted:
        return False
    if _UNSAFE_PATH_CHAR_RE.search(unquoted):
        return False
    if _DRIVE_PREFIX_RE.match(unquoted):
        return False
    if not is_safe_temp_target(unquoted):
        return False
    return validate(unquoted, base)[1] is None


def scratch_pipeline_stage_ok(
    tokens: list[str],
    *,
    base: Any,
    validate: Callable[..., tuple[Any, Any]],
    is_safe_temp_target: Callable[[str], bool],
    allow_scratch_write: bool,
) -> bool | None:
    """Validate ``Out-String``, ``Out-File``, and ``Tee-Object`` pipeline stages.

    Returns ``None`` for unrelated commands, ``True`` if safe, ``False`` if denied/escalated.
    """
    if not tokens:
        return None
    head, balanced = _strip_outer_quotes(tokens[0])
    if not balanced:
        return None
    cmd = head.lower()
    if cmd not in _SCRATCH_CMDS:
        return None

    args = tokens[1:]
    if cmd == "out-string":
        it = iter(args)
        for tok in it:
            flag, attached = _parse_flag_and_value(tok)
            if flag in _OUT_STRING_SWITCHES and attached is None:
                continue
            if flag == "-width":
                raw_val = attached if attached is not None else next(it, "")
                val, ok = _strip_outer_quotes(raw_val)
                if not ok or not re.fullmatch(r"[0-9]{1,5}", val) or int(val) < 1:
                    return False
                continue
            return False
        return True

    if not allow_scratch_write:
        return False

    targets: list[str] = []
    it = iter(args)
    if cmd == "tee-object":
        for tok in it:
            if tok.startswith("-"):
                flag, attached = _parse_flag_and_value(tok)
                if flag in {"-variable", "-v", "-inputobject"}:
                    return False
                if flag in _TEE_SWITCHES and attached is None:
                    continue
                if flag in {"-filepath", "-literalpath"}:
                    raw_val = attached if attached is not None else next(it, "")
                    if not raw_val:
                        return False
                    targets.append(raw_val)
                    continue
                return False
            targets.append(tok)
    else:  # out-file
        for tok in it:
            if tok.startswith("-"):
                flag, attached = _parse_flag_and_value(tok)
                if flag == "-inputobject":
                    return False
                if flag in _OUT_FILE_SWITCHES and attached is None:
                    continue
                if flag in {"-filepath", "-literalpath", "-path"}:
                    raw_val = attached if attached is not None else next(it, "")
                    if not raw_val:
                        return False
                    targets.append(raw_val)
                    continue
                if flag == "-encoding":
                    raw_val = attached if attached is not None else next(it, "")
                    val, ok = _strip_outer_quotes(raw_val)
                    if not ok or val.lower() not in _OUT_FILE_ENCODINGS:
                        return False
                    continue
                if flag == "-width":
                    raw_val = attached if attached is not None else next(it, "")
                    val, ok = _strip_outer_quotes(raw_val)
                    if not ok or not re.fullmatch(r"[0-9]{1,5}", val) or int(val) < 1:
                        return False
                    continue
                return False
            targets.append(tok)

    if len(targets) != 1:
        return False
    return _validate_scratch_target(
        targets[0],
        base=base,
        validate=validate,
        is_safe_temp_target=is_safe_temp_target,
    )


def classify_reason_code(reason: str | None) -> str:
    """Map a PermissionDecision reason to a privacy-safe categorical code."""
    if not reason:
        return "UNKNOWN"
    return _REASON_CODE_MAP.get(str(reason), "OTHER")


def compute_effect_digest(params: dict[str, Any]) -> str:
    """Canonical SHA-256 of effect-bearing fields, stripping volatile per-call IDs."""
    normalized: dict[str, Any] = {}
    for key, val in params.items():
        if key in _VOLATILE_PARAM_KEYS:
            continue
        if key == "toolCall" and isinstance(val, dict):
            normalized[key] = {
                tk: tv for tk, tv in val.items() if tk not in _VOLATILE_TOOL_KEYS
            }
        else:
            normalized[key] = val
    encoded = json.dumps(
        normalized,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class PermissionEscalationBuffer:
    """Semantic memoization, unanswered-timeout circuit breaker, and diagnostic ring buffer."""

    def __init__(
        self, *, decision_maxsize: int = 512, telemetry_maxlen: int = 256,
        cooldown_maxsize: int = 1024, session_maxsize: int = 256, streak_ttl_s: float = 900,
    ) -> None:
        self._lock = threading.Lock()
        self._decision_maxsize = max(1, int(decision_maxsize))
        self._decision_cache: OrderedDict[tuple[Any, ...], Any] = OrderedDict()
        self._cooldown_maxsize = max(1, int(cooldown_maxsize))
        self._session_maxsize = max(1, int(session_maxsize))
        self._streak_ttl_s = max(0.0, float(streak_ttl_s))
        self._cooldowns: OrderedDict[tuple[str, str, str], float] = OrderedDict()
        self._unanswered_streak: OrderedDict[tuple[str, str], tuple[int, float]] = OrderedDict()
        self._next_expiry = float("inf")
        self._telemetry: deque[dict[str, Any]] = deque(maxlen=max(1, int(telemetry_maxlen)))

    def get_cached_decision(self, cache_key: tuple[Any, ...]) -> Any | None:
        with self._lock:
            val = self._decision_cache.get(cache_key)
            if val is not None:
                self._decision_cache.move_to_end(cache_key)
            return val

    def put_cached_decision(self, cache_key: tuple[Any, ...], decision: Any) -> None:
        with self._lock:
            self._decision_cache[cache_key] = decision
            self._decision_cache.move_to_end(cache_key)
            while len(self._decision_cache) > self._decision_maxsize:
                self._decision_cache.popitem(last=False)

    def _expire_locked(self, now: float) -> None:
        # Cooldowns can have different durations. Avoid a full scan on ordinary lookups.
        if now >= self._next_expiry:
            for key, expiry in list(self._cooldowns.items()):
                if expiry <= now:
                    del self._cooldowns[key]
            self._next_expiry = min(self._cooldowns.values(), default=float("inf"))
        while self._unanswered_streak and next(iter(self._unanswered_streak.values()))[1] <= now:
            self._unanswered_streak.popitem(last=False)

    def check_cooldown(self, owner_key: str, session_id: str, effect_digest: str) -> bool:
        now = time.monotonic()
        ck = (owner_key, session_id, effect_digest)
        with self._lock:
            self._expire_locked(now)
            return ck in self._cooldowns

    def effective_timeout(
        self,
        owner_key: str,
        session_id: str,
        base_timeout_s: float,
        *,
        streak_threshold: int = 2,
        unattended_timeout_s: float = 5.0,
    ) -> float:
        with self._lock:
            self._expire_locked(time.monotonic())
            streak, _ = self._unanswered_streak.get((owner_key, session_id), (0, 0.0))
        if streak_threshold > 0 and streak >= streak_threshold:
            return min(float(base_timeout_s), float(unattended_timeout_s))
        return float(base_timeout_s)

    def record_operator_resolution(
        self, owner_key: str, session_id: str, effect_digest: str
    ) -> None:
        sk = (owner_key, session_id)
        ck = (owner_key, session_id, effect_digest)
        with self._lock:
            self._unanswered_streak.pop(sk, None)
            self._cooldowns.pop(ck, None)

    def record_unanswered_timeout(
        self,
        owner_key: str,
        session_id: str,
        effect_digest: str,
        *,
        cooldown_s: float = 300.0,
    ) -> None:
        sk = (owner_key, session_id)
        ck = (owner_key, session_id, effect_digest)
        with self._lock:
            now = time.monotonic()
            self._expire_locked(now)
            count, _ = self._unanswered_streak.pop(sk, (0, 0.0))
            self._unanswered_streak[sk] = (count + 1, now + self._streak_ttl_s)
            if len(self._unanswered_streak) > self._session_maxsize:
                self._unanswered_streak.popitem(last=False)
            if cooldown_s > 0:
                expiry = now + float(cooldown_s)
                self._cooldowns[ck] = expiry
                self._cooldowns.move_to_end(ck)
                self._next_expiry = min(self._next_expiry, expiry)
                if len(self._cooldowns) > self._cooldown_maxsize:
                    self._cooldowns.popitem(last=False)

    def record_telemetry(
        self,
        *,
        session_id: str | None,
        turn_id: str | None,
        evaluation: str | None,
        reason_code: str | None,
        policy_mode: str | None,
        cache_hit: bool,
        ast_verified: bool,
        review: str | None,
        evaluation_ms: float | None,
        review_ms: float | None,
    ) -> None:
        entry = {
            "ts": time.time(),
            "session_id": session_id,
            "turn_id": turn_id,
            "evaluation": evaluation,
            "reason_code": reason_code,
            "policy_mode": policy_mode,
            "cache_hit": bool(cache_hit),
            "ast_verified": bool(ast_verified),
            "review": review,
            "evaluation_ms": evaluation_ms,
            "review_ms": review_ms,
        }
        with self._lock:
            self._telemetry.append(entry)

    def summary(self) -> dict[str, Any]:
        with self._lock:
            rows = list(self._telemetry)
            self._expire_locked(time.monotonic())
            active_cooldowns = len(self._cooldowns)
            unattended_sessions = len(self._unanswered_streak)
            cache_size = len(self._decision_cache)
        evaluations = Counter(r["evaluation"] for r in rows if r["evaluation"])
        reasons = Counter(r["reason_code"] for r in rows if r["reason_code"])
        reviews = Counter(r["review"] for r in rows if r["review"])
        return {
            "total": len(rows),
            "cache_hits": sum(1 for r in rows if r["cache_hit"]),
            "ast_verified_count": sum(1 for r in rows if r["ast_verified"]),
            "active_cooldowns": active_cooldowns,
            "sessions_with_timeouts": unattended_sessions,
            "decision_cache_size": cache_size,
            "evaluations": dict(evaluations),
            "reason_codes": dict(reasons),
            "reviews": dict(reviews),
        }
