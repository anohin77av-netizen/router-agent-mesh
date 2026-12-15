"""Windows-native Sandbox Controller & Execution Boundary for Router Agent Mesh.

Thin, fail-closed policy and launch-normalization layer over ``WindowsJob`` and
``ExecutionManager`` for Windows CLI agents (Codex CLI, Claude Code, Antigravity
CLI, Grok CLI, Qwen CLI, DSH, Cursor).

Design invariants:
- Pure Python stdlib (zero third-party dependencies; zero win32com/pythoncom).
- Fail-closed pre-dispatch validation across 3 surfaces:
  1. Files & cwd: workspace containment, no ``..``/NUL/ADS/reserved Win32 names,
     no symlinks or Windows junctions/DriveFS reparse points, CreateProcessW
     cwd length <= 247 chars, state_dir strictly outside workspace.
  2. Rights & MK4: leaf recursion guard, read-only write/bypass flag blocker,
     explicit opt-in for shell wrappers (cmd/powershell).
  3. Environment, Network & MK7: credential scrubbing, argv secret scan,
     UTF-8/non-interactive Windows CLI normalization.
- Explicit failure taxonomy separating ``POLICY_DENIED`` vs
  ``CLI_SANDBOX_DENIED`` vs ``OS_PERMISSION_DENIED`` vs
  ``TIMEOUT_OR_KILL_UNCONFIRMED`` (never conflates bus policy with CLI sandbox).
- Preserves ``cursor`` profile support untouched.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
import hashlib
import json
from pathlib import Path
import re
import shutil
import stat
from typing import Any

from urllib.parse import urlsplit

from .redaction import contains_secret as _contains_secret, redact_text as _redact_text


class NetworkPolicyMode(str, Enum):
    """Endpoint validation and proxy settings only. No OS traffic filtering."""

    OFFLINE = "offline"
    LOOPBACK_ONLY = "loopback_only"
    CONTROLLED = "controlled"


WINDOWS_CREATEPROCESS_MAX_CWD: int = 247

VALID_ROLES: frozenset[str] = frozenset({"operator", "orchestrator", "worker", "observer"})

# Nested agent CLIs blocked at hop_depth >= 1 or worker role (MK4; cursor preserved).
BLOCKED_NESTED_CLIS: frozenset[str] = frozenset(
    {"claude", "codex", "grok", "cursor", "cursor-agent", "agy", "qwen", "dsh"}
)

# Known CLI executable aliases -> canonical profile id
CLI_PROFILE_BY_EXE: Mapping[str, str] = {
    "codex": "codex",
    "claude": "claude",
    "agy": "agy",
    "grok": "grok",
    "qwen": "qwen",
    "dsh": "dsh",
    "cursor": "cursor",
    "cursor-agent": "cursor",
}

SHELL_WRAPPER_EXES: frozenset[str] = frozenset(
    {"cmd", "powershell", "pwsh", "wscript", "cscript", "mshta", "sh", "bash"}
)

WINDOWS_RESERVED_DEVICE_NAMES: frozenset[str] = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)

# Bus/operator credentials always scrubbed from leaf CLI environments (MK4/MK7)
DEFAULT_DROP_ENV_KEYS: frozenset[str] = frozenset(
    {
        "ROUTER_V6_GATEWAY_TOKEN",
        "ROUTER_V6_GATEWAY_TOKEN_FILE",
        "ROUTER_V6_SHARED_MCP_TOKEN",
        "MESH_TOKEN_FILE",
        "ROUTER_BUS_HOP",
        "ROUTER_V6_DELEGATION_DEPTH",
    }
)

PROVIDER_SECRET_ENV_KEYS: frozenset[str] = frozenset(
    {
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "XAI_API_KEY",
        "DEEPSEEK_API_KEY",
        "GH_TOKEN",
        "GITHUB_TOKEN",
    }
)

PROXY_ENV_KEYS: frozenset[str] = frozenset(
    {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"}
)

# Flags that request write/auto-approve/sandbox-bypass — forbidden when read_only=True
READONLY_FORBIDDEN_FLAGS: frozenset[str] = frozenset(
    {
        "--dangerously-skip-permissions",
        "--full-auto",
        "--yolo",
        "--write",
        "--edit",
        "--auto-approve",
        "--allow-write",
        "--accept-edits",
    }
)

READONLY_FORBIDDEN_FLAG_VALUES: frozenset[tuple[str, str]] = frozenset(
    {
        ("-s", "workspace-write"),
        ("-s", "danger-full-access"),
        ("--permission-mode", "bypasspermissions"),
        ("--permission-mode", "acceptedits"),
        ("--permission-mode", "dontask"),
        ("--sandbox", "workspace-write"),
        ("--sandbox", "danger-full-access"),
        ("--mode", "accept-edits"),
        ("--mode", "auto"),
        ("--mode", "write"),
        ("--approval-mode", "auto-edit"),
        ("--approval-mode", "yolo"),
        ("--approval-mode", "full-auto"),
    }
)

# Patterns emitted by leaf CLI sandboxes/hooks (distinct from bus POLICY_DENIED)
_CLI_SANDBOX_DENIAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("sandbox_auto_denied", re.compile(r"(?i)sandbox[_ ]auto[_ ]denied|auto-denied.*permission")),
    ("blocked_by_sandbox", re.compile(r"(?i)blocked\s+by\s+sandbox|sandbox\s+violation|sandbox.*denied")),
    ("approval_rejected", re.compile(r"(?i)command\s+rejected\s+by\s+approval\s+policy|user\s+denied\s+permission")),
    ("hook_blocked", re.compile(r"(?i)turn\s+blocked\s+by\s+a\s+hook|hook\s+denied\s+the\s+tool\s+call")),
    ("action_denied", re.compile(r"(?i)\baction_denied\b|\bdenied_actions\b|permission\s+check\s+failed")),
)

# Patterns emitted by Windows OS / Win32 ACL / CreateProcessW failures
_OS_PERMISSION_DENIAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("winerror_5_access_denied", re.compile(r"(?i)WinError\s+5\b|ERROR_ACCESS_DENIED|Access\s+is\s+denied")),
    ("winerror_267_invalid_dir", re.compile(r"(?i)WinError\s+267\b|directory\s+name\s+is\s+invalid")),
    ("winerror_1314_privilege", re.compile(r"(?i)WinError\s+1314\b|required\s+privilege\s+is\s+not\s+held")),
    ("winerror_32_sharing", re.compile(r"(?i)WinError\s+32\b|used\s+by\s+another\s+process")),
)


class BoundaryDenialCode(str, Enum):
    """Explicit failure taxonomy separating bus policy, CLI sandbox, OS ACL, and kill evidence."""

    OK = "OK"
    POLICY_DENIED = "POLICY_DENIED"
    CLI_SANDBOX_DENIED = "CLI_SANDBOX_DENIED"
    OS_PERMISSION_DENIED = "OS_PERMISSION_DENIED"
    TIMEOUT_OR_KILL_UNCONFIRMED = "TIMEOUT_OR_KILL_UNCONFIRMED"
    CLI_ERROR = "CLI_ERROR"


class BoundaryViolationError(PermissionError):
    """Fail-closed pre-dispatch error raised before spawning a Windows process."""

    def __init__(self, rule_id: str, message: str, *, code: BoundaryDenialCode = BoundaryDenialCode.POLICY_DENIED) -> None:
        self.rule_id = rule_id
        self.code = code
        self.detail = _redact_text(message)
        super().__init__(f"{code.value} [{rule_id}]: {self.detail}")


@dataclass(frozen=True, slots=True)
class WindowsJobResourceLimits:
    """Resource ceiling applied to a Windows Job Object (Win32 ExtendedLimitInformation)."""

    active_process_limit: int | None = 32
    job_memory_limit_mb: int | None = 2048
    die_on_unhandled_exception: bool = True
    kill_on_job_close: bool = True

    def __post_init__(self) -> None:
        if self.kill_on_job_close is not True or type(self.die_on_unhandled_exception) is not bool:
            raise ValueError("Job teardown is mandatory and flags must be boolean")
        if self.active_process_limit is not None:
            if type(self.active_process_limit) is not int or self.active_process_limit < 1 or self.active_process_limit > 512:
                raise ValueError(f"active_process_limit must be in 1..512, got {self.active_process_limit!r}")
        if self.job_memory_limit_mb is not None:
            if type(self.job_memory_limit_mb) is not int or self.job_memory_limit_mb < 64 or self.job_memory_limit_mb > 65536:
                raise ValueError(f"job_memory_limit_mb must be in 64..65536, got {self.job_memory_limit_mb!r}")

    @property
    def job_memory_limit_bytes(self) -> int | None:
        return None if self.job_memory_limit_mb is None else int(self.job_memory_limit_mb) * 1024 * 1024

    def to_dict(self) -> dict[str, Any]:
        return {
            "active_process_limit": self.active_process_limit,
            "job_memory_limit_mb": self.job_memory_limit_mb,
            "job_memory_limit_bytes": self.job_memory_limit_bytes,
            "die_on_unhandled_exception": self.die_on_unhandled_exception,
            "kill_on_job_close": self.kill_on_job_close,
        }


@dataclass(frozen=True, slots=True)
class WindowsSandboxPolicy:
    """Declarative Windows execution boundary policy for a single CLI dispatch."""

    workspace: Path
    additional_roots: tuple[Path, ...] = ()
    state_dir: Path | None = None
    role: str = "worker"
    hop_depth: int = 0
    read_only: bool = True
    allow_network: bool = False
    allow_shell_wrappers: bool = False
    scrub_provider_keys: bool = True
    max_cwd_chars: int = WINDOWS_CREATEPROCESS_MAX_CWD
    deadline_s: float = 120.0
    job_limits: WindowsJobResourceLimits = field(default_factory=WindowsJobResourceLimits)
    extra_drop_env: frozenset[str] = frozenset()
    allowed_cli_profiles: frozenset[str] | None = None

    network_mode: NetworkPolicyMode | None = None
    allowed_endpoints: tuple[str, ...] = ()

    @property
    def effective_network_mode(self) -> NetworkPolicyMode:
        if self.network_mode is not None:
            return NetworkPolicyMode(self.network_mode)
        return NetworkPolicyMode.CONTROLLED if self.allow_network else NetworkPolicyMode.OFFLINE

    def __post_init__(self) -> None:
        if self.role not in VALID_ROLES:
            raise ValueError(f"Invalid role {self.role!r}; expected one of {sorted(VALID_ROLES)}")
        if isinstance(self.hop_depth, bool) or self.hop_depth < 0:
            raise ValueError(f"Invalid hop_depth: {self.hop_depth!r}")
        if isinstance(self.max_cwd_chars, bool) or not (32 <= self.max_cwd_chars <= WINDOWS_CREATEPROCESS_MAX_CWD):
            raise ValueError(f"max_cwd_chars must be in 32..{WINDOWS_CREATEPROCESS_MAX_CWD}")
        if isinstance(self.deadline_s, bool) or not (1.0 <= float(self.deadline_s) <= 3600.0):
            raise ValueError(f"deadline_s must be in 1..3600, got {self.deadline_s!r}")


@dataclass(frozen=True, slots=True)
class WindowsLaunchSpec:
    """Validated, normalized launch parameters ready for ExecutionManager / WindowsJob."""

    argv: tuple[str, ...]
    cwd: Path
    cli_profile: str | None
    extra_env: Mapping[str, str]
    drop_env: tuple[str, ...]
    deadline_s: float
    job_limits: WindowsJobResourceLimits
    policy_digest: str


@dataclass(frozen=True, slots=True)
class OutcomeClassification:
    """Post-run classification distinguishing policy, CLI sandbox, OS ACL, and kill state."""

    code: BoundaryDenialCode
    ok: bool
    signal: str | None
    detail: str


def strip_win_extended_prefix(path: Path) -> Path:
    """Normalize Win32 extended-length prefixes (\\\\?\\ and \\\\?\\UNC\\)."""
    raw = str(path)
    if raw[:8].upper() == "\\\\?\\UNC\\":
        return Path("\\\\" + raw[8:])
    if raw.startswith("\\\\?\\"):
        return Path(raw[4:])
    return path


def _exe_stem(token: str) -> str:
    name = Path(token).name.lower()
    for ext in (".exe", ".cmd", ".bat", ".com", ".ps1"):
        if name.endswith(ext):
            return name[: -len(ext)]
    return name


def _validate_windows_path_syntax(raw_path: str, *, label: str) -> None:
    if not isinstance(raw_path, str) or not raw_path.strip() or "\x00" in raw_path:
        raise BoundaryViolationError("WIN_SBX_PATH_SYNTAX", f"{label} must be a non-empty path without NUL bytes")
    cleaned = raw_path.strip()
    if ".." in Path(cleaned).parts:
        raise BoundaryViolationError("WIN_SBX_PATH_TRAVERSAL", f"{label} contains parent traversal '..'")
    # Reject NTFS Alternate Data Streams (colon outside drive prefix C:\)
    no_prefix = cleaned[4:] if cleaned.startswith("\\\\?\\") else cleaned
    tail = no_prefix[2:] if len(no_prefix) >= 2 and no_prefix[1] == ":" and no_prefix[0].isalpha() else no_prefix
    if ":" in tail:
        raise BoundaryViolationError("WIN_SBX_NTFS_ADS", f"{label} contains NTFS alternate data stream syntax ':'")
    for part in Path(no_prefix).parts:
        if part in ("\\", "/", ""):
            continue
        if len(part) >= 2 and part[1] == ":":
            continue
        stem = part.split(".", 1)[0].rstrip(" ").upper()
        if stem in WINDOWS_RESERVED_DEVICE_NAMES:
            raise BoundaryViolationError(
                "WIN_SBX_RESERVED_DEVICE",
                f"{label} references reserved Windows device name {part!r}",
            )


def _has_reparse_or_symlink(path: Path, *, stop_at: Path) -> bool:
    cur = path
    stop_res = strip_win_extended_prefix(stop_at.resolve(strict=False))
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
    while True:
        try:
            st = cur.lstat()
        except FileNotFoundError:
            pass
        else:
            if stat.S_ISLNK(st.st_mode) or (getattr(st, "st_file_attributes", 0) & reparse_flag):
                return True
        cur_res = strip_win_extended_prefix(cur.resolve(strict=False))
        if cur == cur.parent or cur_res == stop_res:
            return False
        cur = cur.parent


def validate_windows_cwd(
    cwd: str | Path,
    policy: WindowsSandboxPolicy,
    *,
    check_reparse: bool = True,
) -> Path:
    """Validate execution cwd against workspace containment, reparse points, and 247-char limit."""
    raw = str(cwd)
    _validate_windows_path_syntax(raw, label="cwd")

    ws_root = strip_win_extended_prefix(Path(policy.workspace).expanduser().resolve(strict=True))
    if not ws_root.is_dir():
        raise BoundaryViolationError("WIN_SBX_WORKSPACE_MISSING", f"Workspace root is not a directory: {ws_root}")

    if policy.state_dir is not None:
        st_root = strip_win_extended_prefix(Path(policy.state_dir).expanduser().resolve(strict=False))
        if st_root == ws_root or st_root.is_relative_to(ws_root):
            raise BoundaryViolationError(
                "WIN_SBX_STATE_INSIDE_WORKSPACE",
                "Runtime state_dir must be strictly outside workspace",
            )

    allowed_roots: list[Path] = [ws_root]
    for extra in policy.additional_roots:
        try:
            ext_res = strip_win_extended_prefix(Path(extra).expanduser().resolve(strict=True))
        except OSError:
            continue
        if ext_res.is_dir() and ext_res not in allowed_roots:
            allowed_roots.append(ext_res)

    if policy.state_dir is not None and any(
        st_root.is_relative_to(root) or root.is_relative_to(st_root) for root in allowed_roots
    ):
        raise BoundaryViolationError("WIN_SBX_STATE_OVERLAP", "State and project roots must be disjoint")

    cand = Path(raw).expanduser()
    if not cand.is_absolute():
        cand = ws_root / cand
    try:
        resolved = strip_win_extended_prefix(cand.resolve(strict=True))
    except OSError as exc:
        raise BoundaryViolationError("WIN_SBX_CWD_MISSING", f"Execution cwd does not exist: {raw!r}") from exc

    if not resolved.is_dir():
        raise BoundaryViolationError("WIN_SBX_CWD_NOT_DIR", f"Execution cwd is not a directory: {resolved}")

    matching_root = next((r for r in allowed_roots if resolved == r or resolved.is_relative_to(r)), None)
    if matching_root is None:
        raise BoundaryViolationError(
            "WIN_SBX_CWD_ESCAPE",
            f"Execution cwd {resolved} escapes configured workspace roots",
        )

    if check_reparse and _has_reparse_or_symlink(cand, stop_at=matching_root):
        raise BoundaryViolationError(
            "WIN_SBX_REPARSE_REJECTED",
            f"Execution cwd contains symlink/junction/DriveFS reparse point: {raw!r}",
        )

    if len(str(resolved)) > policy.max_cwd_chars:
        raise BoundaryViolationError(
            "WIN_SBX_CWD_TOO_LONG",
            f"Execution cwd length {len(str(resolved))} exceeds Windows CreateProcessW limit {policy.max_cwd_chars}",
        )

    return resolved


def validate_windows_argv(argv: Sequence[str], policy: WindowsSandboxPolicy) -> tuple[tuple[str, ...], str | None]:
    """Validate argv against shell wrappers, MK4 recursion, read-only flags, and MK7 secrets."""
    if not isinstance(argv, (list, tuple)) or not argv:
        raise BoundaryViolationError("WIN_SBX_EMPTY_ARGV", "argv must be a non-empty list of strings")

    cleaned: list[str] = []
    for idx, tok in enumerate(argv):
        if not isinstance(tok, str) or not tok or "\x00" in tok:
            raise BoundaryViolationError("WIN_SBX_INVALID_ARG", f"argv[{idx}] must be a non-empty string without NUL")
        if _contains_secret(tok):
            raise BoundaryViolationError(
                "WIN_SBX_MK7_SECRET_IN_ARGV",
                f"Secret pattern detected in argv[{idx}]; pass credentials via scoped store, never argv",
            )
        cleaned.append(tok)

    exe_stem = _exe_stem(cleaned[0])
    if exe_stem in SHELL_WRAPPER_EXES and not policy.allow_shell_wrappers:
        raise BoundaryViolationError(
            "WIN_SBX_SHELL_WRAPPER_FORBIDDEN",
            f"Direct shell wrapper {exe_stem!r} is forbidden by Windows sandbox policy",
        )

    cli_profile = CLI_PROFILE_BY_EXE.get(exe_stem)

    # MK4 leaf recursion guard
    if (policy.hop_depth >= 1 or policy.role == "worker") and exe_stem in BLOCKED_NESTED_CLIS:
        raise BoundaryViolationError(
            "WIN_SBX_MK4_LEAF_RECURSION",
            f"Nested CLI {exe_stem!r} is forbidden at role={policy.role!r}, hop_depth={policy.hop_depth}",
        )

    if cli_profile is not None and policy.allowed_cli_profiles is not None:
        if cli_profile not in policy.allowed_cli_profiles:
            raise BoundaryViolationError(
                "WIN_SBX_PROFILE_FORBIDDEN",
                f"CLI profile {cli_profile!r} is not in allowed_cli_profiles",
            )

    if policy.read_only:
        low_args = [t.lower() for t in cleaned[1:]]
        if cli_profile == "agy" and "--sandbox" not in cleaned[1:][:low_args.index("--") if "--" in low_args else None]:
            raise BoundaryViolationError("WIN_SBX_AGY_SANDBOX_REQUIRED", "agy requires explicit --sandbox")
        for tok in low_args:
            flag_name, sep, flag_val = tok.partition("=")
            if flag_name in READONLY_FORBIDDEN_FLAGS:
                raise BoundaryViolationError(
                    "WIN_SBX_READONLY_FLAG_FORBIDDEN",
                    f"Write/bypass flag {flag_name!r} is forbidden when read_only=True",
                )
            if sep and (flag_name, flag_val) in READONLY_FORBIDDEN_FLAG_VALUES:
                raise BoundaryViolationError(
                    "WIN_SBX_READONLY_MODE_FORBIDDEN",
                    f"Write mode {flag_name}={flag_val!r} is forbidden when read_only=True",
                )
        for i in range(len(low_args) - 1):
            pair = (low_args[i], low_args[i + 1])
            if pair in READONLY_FORBIDDEN_FLAG_VALUES:
                raise BoundaryViolationError(
                    "WIN_SBX_READONLY_MODE_FORBIDDEN",
                    f"Write mode '{pair[0]} {pair[1]}' is forbidden when read_only=True",
                )

    return tuple(cleaned), cli_profile


def validate_network_policy(policy: WindowsSandboxPolicy) -> None:
    mode = policy.effective_network_mode
    if mode == NetworkPolicyMode.OFFLINE and policy.allowed_endpoints:
        raise BoundaryViolationError("WIN_NETWORK_OFFLINE", "Offline mode requires empty endpoints")
    for endpoint in policy.allowed_endpoints:
        try:
            url = urlsplit(endpoint)
            valid = (url.scheme in {"http", "https", "ws", "wss"} and url.hostname
                     and url.username is None and url.port != 0)
        except ValueError:
            valid = False
        if not valid:
            raise BoundaryViolationError("WIN_NETWORK_INVALID", "Invalid service URL")
        if mode == NetworkPolicyMode.LOOPBACK_ONLY and url.hostname not in {"localhost", "::1", "127.0.0.1"}:
            raise BoundaryViolationError("WIN_NETWORK_NON_LOOPBACK", "Expected a local service URL")


def build_sanitized_windows_env(
    policy: WindowsSandboxPolicy,
    *,
    extra_env: Mapping[str, str] | None = None,
    drop_env: Sequence[str] | None = None,
) -> tuple[dict[str, str], tuple[str, ...]]:
    """Compute Windows-normalized env overrides and MK4/MK7 dropped env keys."""
    validate_network_policy(policy)
    mode = policy.effective_network_mode
    dropped = set(DEFAULT_DROP_ENV_KEYS)
    dropped.update(str(k).upper() for k in (*policy.extra_drop_env, *(drop_env or ())))
    if policy.scrub_provider_keys:
        dropped |= set(PROVIDER_SECRET_ENV_KEYS)
    if mode != NetworkPolicyMode.CONTROLLED:
        dropped.update(PROXY_ENV_KEYS)

    overrides: dict[str, str] = {
        "PYTHONUTF8": "1",
        "PYTHONIOENCODING": "utf-8",
        "GIT_TERMINAL_PROMPT": "0",
        "GCM_INTERACTIVE": "never",
        "NO_COLOR": "1",
        "MESH_ROLE": policy.role,
    }
    if policy.hop_depth >= 1 or policy.role == "worker":
        overrides["MESH_LEAF"] = "1"
    if mode != NetworkPolicyMode.CONTROLLED:
        overrides["PIP_NO_INDEX"] = "1"
        overrides["NO_PROXY"] = "*" if mode == NetworkPolicyMode.OFFLINE else "127.0.0.1,localhost,::1"

    defaults = overrides.copy()
    if extra_env:
        for raw_k, raw_v in extra_env.items():
            k = str(raw_k).upper()
            v = str(raw_v)
            if not k or "=" in k or "\x00" in k or "\x00" in v:
                raise BoundaryViolationError("WIN_SBX_ENV_NUL", f"NUL byte in env variable {k!r}")
            if k not in dropped and defaults.get(k) == v:
                continue
            if k in dropped or k in overrides or k == "MESH_LEAF":
                raise BoundaryViolationError(
                    "WIN_SBX_ENV_FORBIDDEN_KEY",
                    f"Caller attempted to inject scrubbed credential env key {k!r}",
                )
            if _contains_secret(v):
                raise BoundaryViolationError("WIN_ENV_SECRET_LEAK", "Secret in environment override")
            overrides[k] = v

    return overrides, tuple(sorted(dropped))


def prepare_windows_launch(
    argv: Sequence[str],
    cwd: str | Path,
    policy: WindowsSandboxPolicy,
    *,
    extra_env: Mapping[str, str] | None = None,
    drop_env: Sequence[str] | None = None,
    resolve_executable: bool = False,
    check_reparse: bool = True,
) -> WindowsLaunchSpec:
    """Validate and normalize a Windows CLI launch before passing to ExecutionManager / WindowsJob."""
    resolved_cwd = validate_windows_cwd(cwd, policy, check_reparse=check_reparse)
    validated_argv, cli_profile = validate_windows_argv(argv, policy)

    final_argv = list(validated_argv)
    if resolve_executable and not Path(final_argv[0]).is_absolute():
        found = shutil.which(final_argv[0])
        if found:
            final_argv[0] = found

    env_overrides, dropped_keys = build_sanitized_windows_env(
        policy,
        extra_env=extra_env,
        drop_env=drop_env,
    )

    digest_payload = {
        "role": policy.role,
        "hop_depth": policy.hop_depth,
        "read_only": policy.read_only,
        "network_mode": policy.effective_network_mode.value,
        "endpoints": sorted(policy.allowed_endpoints),
        "deadline_s": float(policy.deadline_s),
        "workspace": str(policy.workspace),
        "roots": sorted(map(str, policy.additional_roots)),
        "state_dir": str(policy.state_dir),
        "drop_env": dropped_keys,
        "allow_shell_wrappers": policy.allow_shell_wrappers,
        "max_cwd_chars": policy.max_cwd_chars,
        "profiles": None if policy.allowed_cli_profiles is None else sorted(policy.allowed_cli_profiles),
        "cwd": str(resolved_cwd),
        "cli_profile": cli_profile,
        "job_limits": policy.job_limits.to_dict(),
    }
    policy_digest = hashlib.sha256(
        json.dumps(digest_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()[:16]

    return WindowsLaunchSpec(
        argv=tuple(final_argv),
        cwd=resolved_cwd,
        cli_profile=cli_profile,
        extra_env=env_overrides,
        drop_env=dropped_keys,
        deadline_s=float(policy.deadline_s),
        job_limits=policy.job_limits,
        policy_digest=policy_digest,
    )


def classify_windows_outcome(
    *,
    exit_code: int,
    stdout: str = "",
    stderr: str = "",
    execution_meta: Mapping[str, Any] | None = None,
) -> OutcomeClassification:
    """Classify post-run outcome into POLICY_DENIED / CLI_SANDBOX_DENIED / OS_PERMISSION_DENIED / TIMEOUT / OK."""
    meta = execution_meta or {}
    combined = stderr if exit_code == 0 else f"{stderr}\n{stdout}"

    # 1. Positive stop / cleanup evidence check (fail-closed; never false PASS)
    cleanup_state = str(meta.get("cleanup_state") or "unknown").lower()
    complete_tree = meta.get("complete_tree")
    outcome = str(meta.get("outcome") or "").lower()
    if outcome in {"timed_out", "canceled", "timeout"} or exit_code == 124 or cleanup_state != "verified" or complete_tree is not True:
        reason = str(meta.get("reason") or f"exit={exit_code}, cleanup_state={cleanup_state}, complete_tree={complete_tree}")
        return OutcomeClassification(
            code=BoundaryDenialCode.TIMEOUT_OR_KILL_UNCONFIRMED,
            ok=False,
            signal="timeout_or_unconfirmed_cleanup",
            detail=_redact_text(reason)[:240],
        )

    # 2. Explicit pre-dispatch bus policy denial
    if str(meta.get("denial_code") or "") == BoundaryDenialCode.POLICY_DENIED.value:
        return OutcomeClassification(
            code=BoundaryDenialCode.POLICY_DENIED,
            ok=False,
            signal=str(meta.get("rule_id") or "policy_denied"),
            detail=_redact_text(str(meta.get("reason") or stderr))[:240],
        )

    # 3. Leaf CLI internal sandbox/approval denial (checked even if exit_code == 0)
    if meta.get("denial_code") == BoundaryDenialCode.CLI_SANDBOX_DENIED.value:
        return OutcomeClassification(code=BoundaryDenialCode.CLI_SANDBOX_DENIED, ok=False,
                                     signal="cli_sandbox_denied", detail=_redact_text(str(meta.get("reason", "")))[:240])
    for sig_name, pat in _CLI_SANDBOX_DENIAL_PATTERNS:
        m = pat.search(combined)
        if m:
            return OutcomeClassification(
                code=BoundaryDenialCode.CLI_SANDBOX_DENIED,
                ok=False,
                signal=sig_name,
                detail=_redact_text(m.group(0))[:240],
            )

    # 4. Windows OS / ACL / CreateProcessW denial
    if exit_code != 0:
        for sig_name, pat in _OS_PERMISSION_DENIAL_PATTERNS:
            m = pat.search(combined)
            if m:
                return OutcomeClassification(
                    code=BoundaryDenialCode.OS_PERMISSION_DENIED,
                    ok=False,
                    signal=sig_name,
                    detail=_redact_text(m.group(0))[:240],
                )
        snippet = _redact_text((stderr or stdout or f"exit_code={exit_code}").strip())[:240]
        return OutcomeClassification(
            code=BoundaryDenialCode.CLI_ERROR,
            ok=False,
            signal=f"exit_{exit_code}",
            detail=snippet,
        )

    return OutcomeClassification(
        code=BoundaryDenialCode.OK,
        ok=True,
        signal=None,
        detail="verified_ok",
    )


__all__ = [
    "NetworkPolicyMode",
    "validate_network_policy",
    "BLOCKED_NESTED_CLIS",
    "BoundaryDenialCode",
    "BoundaryViolationError",
    "CLI_PROFILE_BY_EXE",
    "DEFAULT_DROP_ENV_KEYS",
    "OutcomeClassification",
    "PROVIDER_SECRET_ENV_KEYS",
    "SHELL_WRAPPER_EXES",
    "WINDOWS_CREATEPROCESS_MAX_CWD",
    "WindowsJobResourceLimits",
    "WindowsLaunchSpec",
    "WindowsSandboxPolicy",
    "build_sanitized_windows_env",
    "classify_windows_outcome",
    "prepare_windows_launch",
    "strip_win_extended_prefix",
    "validate_windows_argv",
    "validate_windows_cwd",
]
