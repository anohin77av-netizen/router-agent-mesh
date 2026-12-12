"""Pure-stdlib shared governance constants and boundary helpers (WP5-5).

Deliberately imports ONLY Python standard library modules so scripts invoked with
``python -S -I -X utf8`` (such as ``scripts/hooks/bus_governance_pre_hook.py``) can load
this module directly via ``importlib.util.spec_from_file_location`` in milliseconds
without pulling in Pydantic, PyYAML, asyncio, or ``agent_mesh.__init__``.
"""

from __future__ import annotations

import os
from pathlib import Path
import re
from typing import Iterable, Sequence

RULE_PACK_VERSION: str = "wp5.5-1.0.0"

# Hard-blocking code anomaly types on the bus pipeline (Spec 01 §Б.2).
# SIGNATURE_CHANGED (CA1201) is deliberately excluded and downgraded to WARN.
HARD_BLOCK_CODE_ANOMALIES: frozenset[str] = frozenset(
    {
        "SYNTAX_ERROR",
        "ENCODING_CORRUPTED",
        "HALLUCINATED_API",
        "HALLUCINATED_IMPORT",
        "STUBBED",
        "EVASIVE_STUB",
        "SAFEGUARD_REMOVED",
        "MISSING",
    }
)

# Policy-class findings that map to FailureClass.POLICY_DENIED.
POLICY_VIOLATION_TYPES: frozenset[str] = frozenset(
    {
        "SECRET_EXPOSURE",
        "READ_ONLY_WRITE_ATTEMPT",
        "READ_ONLY_MUTATION_CLAIM",
        "DISALLOWED_TOOL_CALL",
        "DESTRUCTIVE_COMMAND",
        "PATH_OUTSIDE_WORKSPACE",
        "SECURITY_KEY_WEAKENED",
        "POLICY_RULE_WEAKENED",
        "DESTRUCTIVE_DDL",
        "MISSING_WHERE",
    }
)

SDK_WATCHED_MODULES: frozenset[str] = frozenset(
    {"agents", "claude_agent_sdk", "openai_codex"}
)

BLOCKED_NESTED_CLIS: frozenset[str] = frozenset(
    {
        "claude",
        "codex",
        "grok",
        "cursor",
        "cursor-agent",
        "agy",
        "qwen",
        "dsh",
    }
)

# Trigger regex for process spawn / termination changes (Contour 3 Async R1).
LAUNCH_RE: re.Pattern[str] = re.compile(
    r"\b(?:"
    r"subprocess\.(?:Popen|run|call|check_call|check_output)"
    r"|asyncio\.create_subprocess_(?:exec|shell)"
    r"|os\.(?:system|popen|spawn[a-z]*|exec[a-z]*|kill|startfile)"
    r"|CreateProcess[AW]?"
    r"|TerminateProcess"
    r"|TerminateJobObject"
    r"|AssignProcessToJobObject"
    r"|NtResumeProcess"
    r"|win32job|win32process"
    r"|taskkill(?:\.exe)?"
    r"|ProcessPoolExecutor"
    r")\b"
)

# PostToolUse Python edit advisory trigger (used by scripts/hooks/post_edit_anomaly_check.py).
POST_EDIT_LAUNCH_RE: re.Pattern[str] = re.compile(
    r"\bsubprocess\.|\bPopen\b|create_subprocess_(?:exec|shell)|\bos\.system\b"
    r"|\bos\.kill\b|\.terminate\(\)|\.kill\(\)|TerminateProcess|win_job_sandbox"
    r"|SandboxJob|anomaly_process|anomaly_worker|taskkill"
)

_READONLY_GIT_CMD_RE: re.Pattern[str] = re.compile(
    r"""(?ix)
    (?:^|[\s"'`=(])git(?:\.exe)?
    (?:\s+|['"]\s*,\s*['"])
    (?:status|diff|log|show|rev-parse|ls-files|describe|blame|cat-file
      |branch(?:\s+|['"]\s*,\s*['"])--show-current|symbolic-ref)\b
    """
)


class R1BoundaryViolationError(ValueError):
    """Raised when R1 watched_paths or shared_state_paths leave disposable temp storage."""


def _strip_win_prefix(path: Path) -> Path:
    raw = str(path)
    if raw[:8].upper() == "\\\\?\\UNC\\":
        return Path("\\\\" + raw[8:])
    if raw.startswith("\\\\?\\"):
        return Path(raw[4:])
    return path


def _readonly_git_lines(lines: Iterable[str]) -> list[str]:
    """Filter out lines that only invoke read-only git inspection commands."""
    kept: list[str] = []
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        if _READONLY_GIT_CMD_RE.search(stripped) and len(LAUNCH_RE.findall(stripped)) <= 1:
            continue
        kept.append(line)
    return kept


def extract_added_diff_lines(diff_text: str) -> list[str]:
    """Extract added/modified code lines from unified git diff (excluding +++ headers)."""
    added: list[str] = []
    for line in diff_text.splitlines():
        if line.startswith("+++ ") or line.startswith("--- ") or line.startswith("@@ "):
            continue
        if line.startswith("+"):
            added.append(line[1:])
    return added


def should_trigger_r1(
    diff_text: str,
    changed_py_files: Sequence[str] = (),
) -> bool:
    """Return True iff Python changes introduce/modify process spawn or kill logic."""
    if changed_py_files and not any(p.lower().endswith(".py") for p in changed_py_files):
        return False
    added_lines = extract_added_diff_lines(diff_text)
    if not added_lines and diff_text and "@@" not in diff_text:
        added_lines = diff_text.splitlines()
    filtered = _readonly_git_lines(added_lines)
    return any(LAUNCH_RE.search(line) is not None for line in filtered)


def validate_r1_temp_paths(
    paths: Sequence[str | Path],
    *,
    allowed_temp_root: str | Path | None = None,
    forbidden_roots: Sequence[str | Path] = (),
) -> tuple[Path, ...]:
    """Ensure R1 watched/shared paths live ONLY inside a disposable temp directory."""
    import tempfile

    temp_base = _strip_win_prefix(
        Path(allowed_temp_root or tempfile.gettempdir()).expanduser().resolve()
    )
    forbidden_resolved: list[Path] = [
        _strip_win_prefix(Path(root).expanduser().resolve())
        for root in forbidden_roots
        if str(root or "").strip()
    ]

    validated: list[Path] = []
    for raw in paths:
        raw_path = Path(raw).expanduser()
        resolved = _strip_win_prefix(raw_path.resolve(strict=False))

        if resolved == temp_base or not resolved.is_relative_to(temp_base):
            raise R1BoundaryViolationError(
                f"R1 path {resolved} must reside strictly inside disposable temp root {temp_base}"
            )

        for forbidden in forbidden_resolved:
            if (
                resolved == forbidden
                or resolved.is_relative_to(forbidden)
                or forbidden.is_relative_to(resolved)
            ):
                raise R1BoundaryViolationError(
                    f"R1 path {resolved} intersects protected root {forbidden}"
                )

        cur = raw_path
        while True:
            is_junction = (
                hasattr(os, "path")
                and hasattr(os.path, "isjunction")
                and os.path.isjunction(cur)
            )
            if cur.is_symlink() or is_junction:
                raise R1BoundaryViolationError(
                    f"R1 path component {cur} cannot be a symlink or junction"
                )
            if cur == cur.parent or _strip_win_prefix(cur.resolve(strict=False)) == temp_base:
                break
            cur = cur.parent

        validated.append(resolved)

    return tuple(validated)


__all__ = [
    "BLOCKED_NESTED_CLIS",
    "HARD_BLOCK_CODE_ANOMALIES",
    "LAUNCH_RE",
    "POLICY_VIOLATION_TYPES",
    "POST_EDIT_LAUNCH_RE",
    "R1BoundaryViolationError",
    "RULE_PACK_VERSION",
    "SDK_WATCHED_MODULES",
    "_READONLY_GIT_CMD_RE",
    "_readonly_git_lines",
    "_strip_win_prefix",
    "extract_added_diff_lines",
    "should_trigger_r1",
    "validate_r1_temp_paths",
]
