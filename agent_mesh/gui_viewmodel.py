"""Read-only observer ViewModel and SQLite projection adapter for Agent Mesh GUI-01.

Invariants:
- Strictly read-only: opens SQLite via URI `?mode=ro` with `PRAGMA query_only = ON`.
- Never instantiates mutating `TaskBook(path)`, never creates directories/tables/columns,
  never invokes reconciliation, Windows Job open/kill, or supervisor start/stop.
- Enforces allowlist projection and deep MK7 secret redaction (`owner_key`, tokens,
  headers, env, signing material).
- Keeps `state`, `outcome`, `cancel_requested`, `cleanup_state`, and `stop_confirmed`
  explicit and distinct; never upgrades UNKNOWN/error/input-required into success.
"""

from __future__ import annotations

from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import threading
import time
from typing import Any, Sequence

from agent_mesh.bus_config import load_agent_profiles
from agent_mesh.observer_runtime import PoolObservationReader

VIEW_MODEL_VERSION = "gui-01.v1"
LEGACY_ADAPTER_VERSION = "legacy-c68-ro-v1"
CORE_V2_ADAPTER_VERSION = "core-v2-ro-v1"
CORE_V3_ADAPTER_VERSION = "core-v3-ro-v1"

DEFAULT_PAGE_LIMIT = 100
MAX_PAGE_LIMIT = 500
MAX_TEXT_FIELD_CHARS = 4096

_SENSITIVE_KEY_PARTS = (
    "token",
    "secret",
    "password",
    "passwd",
    "authorization",
    "cookie",
    "owner_key",
    "api_key",
    "apikey",
    "private_key",
    "credential",
    "hop",
    "signing",
    "signature",
    "env",
    "headers",
    "bearer",
)

_SECRET_VALUE_RE = re.compile(
    r"(?i:\b(?:Bearer|Basic)\s+)[A-Za-z0-9._~+/=-]{6,}"
    r"|\bsk-[A-Za-z0-9_-]{12,}"
    r"|\bgh[pousr]_[A-Za-z0-9]{12,}"
    r"|\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r"|(?i:\b(?:token|secret|password|passwd|api_key|apikey|owner_key))\s*[:=]\s*['\"]?[A-Za-z0-9._~+/=-]{6,}['\"]?"
    r"|\bCANARY_[A-Z0-9_]*(?:SECRET|TOKEN|KEY)[A-Z0-9_]*"
)

_VALID_PROVENANCES = frozenset(
    {
        "agent_reported",
        "client_executed",
        "tool",
        "stdout",
        "stderr",
        "guardian",
        "guardian_observed",
        "independently_verified",
    }
)


# Agents can write to their own worktrees, so git must not run anything from repository settings.
_GIT_FLAGS = (
    "--no-pager",
    "-c",
    "core.fsmonitor=false",
    "-c",
    f"core.hooksPath={os.devnull}",
    "-c",
    "protocol.allow=never",
    "-c",
    f"core.attributesFile={os.devnull}",
)
_WIN_DRIVE_REL_RE = re.compile(r"^[A-Za-z]:(?![\\/])")
_UNSAFE_GIT_CONFIG_SECTIONS = frozenset({"filter", "include", "includeif"})
_MAX_GIT_CONFIG_BYTES = 262144


def _git_env() -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", ""),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_TERMINAL_PROMPT": "0",
        "LC_ALL": "C",
    }
    if os.environ.get("SYSTEMROOT"):
        env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
    return env


def _is_unsafe_git_pointer(raw: str) -> bool:
    """Reject empty, NUL, UNC, Windows device/extended, or drive-relative paths before any stat/resolve."""
    if not raw or "\x00" in raw:
        return True
    if len(raw) >= 2 and raw[0] in "\\/" and raw[1] in "\\/":
        return True
    if _WIN_DRIVE_REL_RE.match(raw):
        return True
    return False


def _git_config_has_unsafe_section(text: str) -> bool:
    """Return True if git config text defines a filter/include/includeIf section."""
    text = text.lstrip("\ufeff")
    in_quote = False
    escaped = False
    i = 0
    n = len(text)
    at_header_pos = True
    while i < n:
        ch = text[i]
        if in_quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_quote = False
            elif ch == "\n":
                in_quote = False
                at_header_pos = True
            i += 1
            continue
        if ch in ("#", ";"):
            nl = text.find("\n", i)
            if nl == -1:
                break
            i = nl + 1
            at_header_pos = True
            continue
        if ch == "\n":
            at_header_pos = True
            i += 1
            continue
        if ch in (" ", "\t", "\r"):
            i += 1
            continue
        if ch == '"':
            in_quote = True
            at_header_pos = False
            i += 1
            continue
        if ch == "[" and at_header_pos:
            j = i + 1
            header_in_quote = False
            header_esc = False
            while j < n and text[j] != "\n":
                c = text[j]
                if header_in_quote:
                    if header_esc:
                        header_esc = False
                    elif c == "\\":
                        header_esc = True
                    elif c == '"':
                        header_in_quote = False
                elif c == '"':
                    header_in_quote = True
                elif c == "]":
                    break
                j += 1
            header = text[i + 1 : j].strip()
            sec = re.split(r'[\s."]', header, maxsplit=1)[0].lower() if header else ""
            if sec in _UNSAFE_GIT_CONFIG_SECTIONS:
                return True
            i = j + 1 if j < n else n
            at_header_pos = True
            continue
        at_header_pos = False
        i += 1
    return False


def _has_unsafe_git_config(common_dir: Path, gitdir: Path) -> bool:
    """Fail closed if repo config or worktree config defines external filter/include directives."""
    targets = ((common_dir / "config", True), (gitdir / "config.worktree", False))
    for cfg_path, required in targets:
        if _is_link_or_reparse(cfg_path):
            return True
        if not cfg_path.exists():
            if required:
                return True
            continue
        if not cfg_path.is_file():
            return True
        try:
            with cfg_path.open("rb") as stream:
                raw = stream.read(_MAX_GIT_CONFIG_BYTES + 1)
            if len(raw) > _MAX_GIT_CONFIG_BYTES:
                return True
            text = raw.decode("utf-8-sig")
        except (OSError, UnicodeDecodeError):
            return True
        if _git_config_has_unsafe_section(text):
            return True
    return False


def _is_link_or_reparse(path: Path) -> bool:
    """Return True for POSIX symlinks and Windows symlinks/junctions/reparse points."""
    try:
        st = path.lstat()
    except FileNotFoundError:
        return False
    except OSError:
        return True
    try:
        if path.is_symlink():
            return True
        is_junction_fn = getattr(path, "is_junction", None)
        if callable(is_junction_fn) and bool(is_junction_fn()):
            return True
    except OSError:
        return True
    if stat.S_ISLNK(st.st_mode):
        return True
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return bool(reparse_flag and (getattr(st, "st_file_attributes", 0) & reparse_flag))


def _git_marker(path: Path) -> str:
    """Read a bounded (<=16 KiB) UTF-8 git pointer file; callers catch ValueError/OSError."""
    if _is_link_or_reparse(path) or not path.is_file():
        return ""
    with path.open("rb") as stream:
        raw = stream.read(16385)
    return raw.decode("utf-8").strip() if len(raw) <= 16384 else ""


def _trusted_worktree_root(workspace: Path) -> Path | None:
    marker = workspace / ".git"
    try:
        if _is_link_or_reparse(marker):
            return None
        if marker.is_dir():
            root = marker / "worktrees"
        else:
            text = _git_marker(marker)
            if not text.startswith("gitdir: "):
                return None
            raw_gitdir = text[8:].strip()
            if _is_unsafe_git_pointer(raw_gitdir):
                return None
            target = workspace / raw_gitdir
            if _is_link_or_reparse(target):
                return None
            gitdir = target.resolve(strict=True)
            root = gitdir.parent if gitdir.parent.name == "worktrees" else gitdir / "worktrees"
        return None if _is_link_or_reparse(root) else root.resolve(strict=True)
    except (OSError, ValueError, RuntimeError):
        return None


def _worktree_is_trusted(entry: Path, wt_root: Path, trusted: Path | None) -> bool:
    """Check worktree marker, repository registration, commondir, and config safety."""
    try:
        if trusted is None or _is_link_or_reparse(wt_root) or _is_link_or_reparse(entry):
            return False
        resolved_entry = entry.resolve(strict=True)
        if resolved_entry.parent != wt_root.resolve(strict=True):
            return False
        if resolved_entry.name != entry.name:
            return False
        marker = entry / ".git"
        text = _git_marker(marker)
        if not text.startswith("gitdir: "):
            return False
        raw_gitdir = text[8:].strip()
        if _is_unsafe_git_pointer(raw_gitdir):
            return False
        target = entry / raw_gitdir
        if _is_link_or_reparse(target):
            return False
        gitdir = target.resolve(strict=True)
        if gitdir.parent != trusted:
            return False
        commondir_file = gitdir / "commondir"
        common_text = _git_marker(commondir_file)
        if _is_unsafe_git_pointer(common_text):
            return False
        common_target = gitdir / common_text
        if _is_link_or_reparse(common_target) or common_target.resolve(strict=True) != trusted.parent:
            return False
        back = _git_marker(gitdir / "gitdir")
        if _is_unsafe_git_pointer(back):
            return False
        back_target = gitdir / back
        if _is_link_or_reparse(back_target) or back_target.resolve(strict=True) != marker.resolve(strict=True):
            return False
        return not _has_unsafe_git_config(trusted.parent, gitdir)
    except (OSError, ValueError, RuntimeError):
        return False


class PaginationError(ValueError):
    """Raised when pagination parameters violate explicit bounds."""


def _is_sensitive_key(key: str) -> bool:
    lower = key.lower()
    if lower in {"owner_fingerprint", "token_required", "auth_required", "envelope_valid"}:
        return False
    return any(part in lower for part in _SENSITIVE_KEY_PARTS)


def _scrub_string(value: str, extra_secrets: Sequence[str] = ()) -> str:
    cleaned = _SECRET_VALUE_RE.sub("<redacted>", value)
    for sec in extra_secrets:
        if sec and len(sec) >= 6 and sec in cleaned:
            cleaned = cleaned.replace(sec, "<redacted>")
    return cleaned


def truncate_text(
    value: str | None,
    *,
    max_chars: int = MAX_TEXT_FIELD_CHARS,
    extra_secrets: Sequence[str] = (),
) -> tuple[str | None, bool, int]:
    """Scrub secrets and enforce an explicit character ceiling with truncation metadata."""
    if value is None:
        return None, False, 0
    scrubbed = _scrub_string(str(value), extra_secrets=extra_secrets)
    orig_len = len(scrubbed)
    if orig_len <= max_chars:
        return scrubbed, False, orig_len
    return scrubbed[:max_chars] + "… [усечено]", True, orig_len


def sanitize_for_observer(
    value: Any,
    *,
    extra_secrets: Sequence[str] = (),
    max_depth: int = 6,
) -> Any:
    """Recursively scrub secrets, env, headers, and arbitrary nested structures."""
    if max_depth <= 0:
        return "<truncated_depth>"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        text, _, _ = truncate_text(value, extra_secrets=extra_secrets)
        return text
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if _is_sensitive_key(key_str):
                out[key_str] = "<redacted>"
            else:
                out[key_str] = sanitize_for_observer(v, extra_secrets=extra_secrets, max_depth=max_depth - 1)
        return out
    if isinstance(value, (list, tuple)):
        return [
            sanitize_for_observer(item, extra_secrets=extra_secrets, max_depth=max_depth - 1)
            for item in list(value)[:100]
        ]
    return _scrub_string(str(value), extra_secrets=extra_secrets)


def _owner_fingerprint(owner_key: Any) -> str:
    if not owner_key or not isinstance(owner_key, str):
        return "unknown"
    digest = hashlib.sha256(owner_key.encode("utf-8")).hexdigest()[:12]
    return f"sha256:{digest}"


def _open_readonly_sqlite(db_path: Path) -> sqlite3.Connection:
    uri = f"{db_path.resolve().as_uri()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=5.0)
    conn.execute("PRAGMA query_only = ON")
    conn.execute("PRAGMA busy_timeout = 3000")
    return conn


def inspect_sqlite_schema(conn: sqlite3.Connection) -> dict[str, Any]:
    """Classify SQLite schema without modifying any table or metadata."""
    rows = conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
    tables = {str(r[0]) for r in rows}

    schema_version: str | None = None
    if "schema_meta" in tables:
        sm_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(schema_meta)").fetchall()}
        if "version" in sm_cols:
            try:
                row = conn.execute("SELECT version FROM schema_meta LIMIT 1").fetchone()
                schema_version = str(row[0]) if row and row[0] is not None else None
            except sqlite3.Error:
                return {
                    "mode": "schema_unknown",
                    "schema_version": None,
                    "adapter": None,
                    "tables": sorted(tables),
                    "reason": "Таблица schema_meta повреждена или имеет неизвестный формат",
                }
        elif {"key", "value"}.issubset(sm_cols):
            try:
                meta_rows = dict(conn.execute("SELECT key, value FROM schema_meta").fetchall())
                schema_version = str(meta_rows.get("schema_version", "")) or None
            except sqlite3.Error:
                return {
                    "mode": "schema_unknown",
                    "schema_version": None,
                    "adapter": None,
                    "tables": sorted(tables),
                    "reason": "Таблица schema_meta повреждена или имеет неизвестный формат",
                }
        else:
            return {
                "mode": "schema_unknown",
                "schema_version": None,
                "adapter": None,
                "tables": sorted(tables),
                "reason": "Таблица schema_meta имеет неизвестную структуру",
            }
    elif "schema_version" in tables:
        try:
            ver_row = conn.execute("SELECT version FROM schema_version LIMIT 1").fetchone()
            schema_version = str(ver_row[0]) if ver_row else None
        except sqlite3.Error:
            return {
                "mode": "schema_unknown",
                "schema_version": None,
                "adapter": None,
                "tables": sorted(tables),
                "reason": "Таблица schema_version имеет неизвестную структуру",
            }

    if schema_version not in (None, "1", "2", "3", "v1", "v2", "v3", "legacy-c68"):
        return {
            "mode": "schema_unknown",
            "schema_version": schema_version,
            "adapter": None,
            "tables": sorted(tables),
            "reason": f"Неподдерживаемая версия схемы БД: {schema_version}",
        }

    if "tasks" not in tables:
        return {
            "mode": "schema_unknown",
            "schema_version": schema_version,
            "adapter": None,
            "tables": sorted(tables),
            "reason": "В файле tasks.sqlite3 отсутствует обязательная таблица tasks",
        }

    col_rows = conn.execute("PRAGMA table_info(tasks)").fetchall()
    columns = {str(r[1]) for r in col_rows}
    if not {"id", "record"}.issubset(columns):
        return {
            "mode": "schema_unknown",
            "schema_version": schema_version,
            "adapter": None,
            "tables": sorted(tables),
            "reason": f"Незнакомая структура таблицы tasks (колонки: {sorted(columns)})",
        }

    has_sessions = False
    if "sessions" in tables:
        sess_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(sessions)").fetchall()}
        has_sessions = {"session_id", "record"}.issubset(sess_cols) or {"id", "record"}.issubset(sess_cols)

    has_events = False
    if "events" in tables:
        ev_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(events)").fetchall()}
        has_events = (
            {"sequence", "kind"}.issubset(ev_cols)
            or {"id", "kind"}.issubset(ev_cols)
            or {"seq", "kind"}.issubset(ev_cols)
        )

    has_permissions = False
    if "permissions" in tables:
        perm_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(permissions)").fetchall()}
        has_permissions = {"permission_id", "status"}.issubset(perm_cols)

    if schema_version in {"3", "v3"}:
        mode = "core_v3"
        adapter = CORE_V3_ADAPTER_VERSION
    elif schema_version in {"2", "v2"} or has_sessions or has_events:
        mode = "core_v2"
        adapter = CORE_V2_ADAPTER_VERSION
    else:
        mode = "legacy_c68"
        adapter = LEGACY_ADAPTER_VERSION

    return {
        "mode": mode,
        "schema_version": schema_version,
        "adapter": adapter,
        "tables": sorted(tables),
        "has_sessions_table": has_sessions,
        "has_events_table": has_events,
        "has_permissions_table": has_permissions,
        "reason": None,
    }


def _compute_display_status(
    *,
    state: str,
    outcome: str | None,
    cancel_requested: bool,
    cleanup_state: str,
    stop_confirmed: bool,
) -> tuple[str, str, str]:
    """Return (display_severity, display_status_label, cleanup_label).

    Guarantees G03: error/input-required/UNKNOWN never map to 'success';
    completed + unknown cleanup is surfaced as 'warning' with both facts visible.
    """
    cleanup_norm = (cleanup_state or "unknown").lower()
    if cleanup_norm == "verified" and stop_confirmed:
        cleanup_label = "Очистка подтверждена (verified, stop_confirmed=true)"
    elif cleanup_norm == "not_started":
        cleanup_label = "Очистка не запускалась (not_started)"
    elif cleanup_norm == "in_progress":
        cleanup_label = "Очистка выполняется (in_progress)"
    elif cleanup_norm == "quarantined":
        cleanup_label = "Карантин процесса (quarantined, stop_confirmed=false)"
    else:
        cleanup_label = (
            f"Очистка НЕ подтверждена ({cleanup_norm}, stop_confirmed={str(bool(stop_confirmed)).lower()})"
        )

    st = (state or "unknown").lower()
    out = outcome.lower() if isinstance(outcome, str) else None

    if st == "input-required":
        return "attention", "Требуется действие / разрешение (input-required)", cleanup_label

    if st == "queued":
        if cancel_requested:
            return "warning", "В очереди (запрошена отмена)", cleanup_label
        return "info", "В очереди (queued)", cleanup_label

    if st in {"running", "working"}:
        if cancel_requested:
            return "warning", "Выполняется — запрошена отмена (остановка не подтверждена)", cleanup_label
        return "active", f"Выполняется ({st})", cleanup_label

    if st == "cancel_unconfirmed" or (cancel_requested and not stop_confirmed and out in {None, "canceled"}):
        return (
            "error" if cleanup_norm == "quarantined" else "warning",
            "Отмена запрошена, остановка НЕ подтверждена (UNKNOWN)",
            cleanup_label,
        )

    if cleanup_norm == "quarantined":
        return "error", f"Карантин / ошибка очистки (outcome={out or 'none'})", cleanup_label

    if st == "failed" or out in {"failed", "timed_out"}:
        label = "Таймаут выполнения (timed_out)" if out == "timed_out" else "Ошибка выполнения (failed)"
        return "error", label, cleanup_label

    if st == "canceled" or out == "canceled":
        if stop_confirmed and cleanup_norm == "verified":
            return "neutral", "Отменено (остановка подтверждена)", cleanup_label
        return "warning", "Отменено, но очистка НЕ подтверждена", cleanup_label

    if st == "completed" or out == "completed":
        if cleanup_norm == "verified" and stop_confirmed:
            return "success", "Выполнено (очистка подтверждена)", cleanup_label
        return (
            "warning",
            f"Выполнено (completed), но очистка {cleanup_norm.upper()}",
            cleanup_label,
        )

    return "error", f"Неизвестное состояние ({st})", cleanup_label


def _load_attempts_by_task_key(
    state_dir: Path,
    *,
    now_wall: float,
    extra_secrets: Sequence[str] = (),
) -> dict[str, list[dict[str, Any]]]:
    """Read `state_dir/attempts/<task_key>/<nonce>/{meta,result}.json` without touching OS handles."""
    attempts_root = state_dir / "attempts"
    by_key: dict[str, list[dict[str, Any]]] = {}
    if not attempts_root.exists() or not attempts_root.is_dir():
        return by_key

    try:
        task_dirs = sorted(p for p in attempts_root.iterdir() if p.is_dir())
    except OSError:
        return by_key

    for task_dir in task_dirs:
        entries: list[dict[str, Any]] = []
        try:
            nonce_dirs = sorted(p for p in task_dir.iterdir() if p.is_dir())
        except OSError:
            continue
        for nonce_dir in nonce_dirs:
            meta: dict[str, Any] = {}
            res: dict[str, Any] = {}
            meta_file = nonce_dir / "meta.json"
            res_file = nonce_dir / "result.json"
            if meta_file.is_file():
                try:
                    loaded = json.loads(meta_file.read_text(encoding="utf-8"))
                    if isinstance(loaded, dict):
                        meta = loaded
                except Exception:
                    meta = {"read_error": "invalid_meta_json"}
            if res_file.is_file():
                try:
                    loaded_res = json.loads(res_file.read_text(encoding="utf-8"))
                    if isinstance(loaded_res, dict):
                        res = loaded_res
                except Exception:
                    res = {"read_error": "invalid_result_json"}

            if not meta and not res:
                continue

            budget_s = meta.get("effective_budget_s")
            if budget_s is None:
                budget_s = meta.get("execution_budget_s")
            if budget_s is None:
                budget_s = meta.get("timeout_seconds")
            if budget_s is None:
                budget_s = meta.get("wall_clock_timeout_s")
            budget_source_label = meta.get("budget_source")

            monotonic_verified = bool(
                meta.get("monotonic_verified") is True or meta.get("guardian_monotonic_verified") is True
            )
            auth_rem = meta.get("guardian_remaining_s")
            if auth_rem is None and monotonic_verified:
                auth_rem = meta.get("remaining_s")
            if auth_rem is None and monotonic_verified:
                auth_rem = meta.get("remaining_seconds")

            if monotonic_verified and isinstance(auth_rem, (int, float)):
                budget_obj = {
                    "effective_budget_s": float(budget_s) if isinstance(budget_s, (int, float)) else None,
                    "remaining_s": round(max(0.0, float(auth_rem)), 1),
                    "estimated_remaining_s": None,
                    "source": str(budget_source_label or "guardian_monotonic"),
                    "monotonic_verified": True,
                    "status": "authoritative",
                }
            elif isinstance(budget_s, (int, float)) and isinstance(meta.get("started_at"), (int, float)):
                elapsed_wall = max(0.0, now_wall - float(meta["started_at"]))
                est_rem = round(max(0.0, float(budget_s) - elapsed_wall), 1)
                budget_obj = {
                    "effective_budget_s": float(budget_s),
                    "remaining_s": None,
                    "estimated_remaining_s": est_rem,
                    "source": "legacy_wall_clock_estimate",
                    "monotonic_verified": False,
                    "status": "estimated_unverified",
                }
            elif isinstance(budget_s, (int, float)):
                budget_obj = {
                    "effective_budget_s": float(budget_s),
                    "remaining_s": None,
                    "estimated_remaining_s": None,
                    "source": str(budget_source_label or "configured_budget_only"),
                    "monotonic_verified": False,
                    "status": "configured_only",
                }
            else:
                budget_obj = {
                    "effective_budget_s": None,
                    "remaining_s": None,
                    "estimated_remaining_s": None,
                    "source": "unavailable",
                    "monotonic_verified": False,
                    "status": "unavailable",
                }

            reason_txt, reason_trunc, _ = truncate_text(
                res.get("reason") if isinstance(res.get("reason"), str) else None,
                extra_secrets=extra_secrets,
            )
            raw_nonce = str(meta.get("nonce") or nonce_dir.name)
            attempt_ref = hashlib.sha256(f"attempt:{raw_nonce}".encode("utf-8")).hexdigest()[:12]
            entries.append(
                {
                    "nonce": attempt_ref,
                    "attempt_ref": attempt_ref,
                    "job_name": _scrub_string(str(meta.get("job_name") or ""), extra_secrets=extra_secrets)
                    or None,
                    "guardian_pid": meta.get("pid") if isinstance(meta.get("pid"), int) else None,
                    "create_time": meta.get("create_time")
                    if isinstance(meta.get("create_time"), int)
                    else None,
                    "started_at": meta.get("started_at")
                    if isinstance(meta.get("started_at"), (int, float))
                    else None,
                    "committed_outcome": res.get("outcome") if isinstance(res.get("outcome"), str) else None,
                    "cleanup_state": res.get("cleanup_state")
                    if isinstance(res.get("cleanup_state"), str)
                    else None,
                    "complete_tree": res.get("complete_tree")
                    if isinstance(res.get("complete_tree"), bool)
                    else None,
                    "cli_exit": res.get("cli_exit") if isinstance(res.get("cli_exit"), int) else None,
                    "reason": reason_txt,
                    "reason_truncated": reason_trunc,
                    "budget": budget_obj,
                }
            )
        if entries:
            by_key[task_dir.name] = entries
    return by_key


def _extract_artifact_refs(
    raw_artifacts: Any,
    *,
    extra_secrets: Sequence[str] = (),
) -> list[dict[str, Any]]:
    """Extract metadata-only artifact references without reading arbitrary files."""
    if not isinstance(raw_artifacts, list):
        return []
    refs: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_artifacts[:30]):
        if not isinstance(item, dict):
            continue
        name = _scrub_string(str(item.get("name") or f"artifact-{idx}"), extra_secrets=extra_secrets)
        parts = item.get("parts")
        part_kinds: list[str] = []
        execution_summary: dict[str, Any] | None = None
        if isinstance(parts, list):
            for part in parts[:10]:
                if isinstance(part, dict):
                    kind = str(part.get("kind") or "unknown")
                    part_kinds.append(kind)
                    pdata = part.get("data")
                    if isinstance(pdata, dict) and isinstance(pdata.get("execution"), dict):
                        exec_raw = pdata["execution"]
                        execution_summary = {
                            "outcome": exec_raw.get("outcome"),
                            "cleanup_state": exec_raw.get("cleanup_state"),
                            "complete_tree": exec_raw.get("complete_tree"),
                            "guardian_exited": exec_raw.get("guardian_exited"),
                            "cli_exit": exec_raw.get("cli_exit"),
                        }
        ref_entry: dict[str, Any] = {
            "name": name,
            "part_kinds": part_kinds,
            "file_browser_available": False,
        }
        if isinstance(item.get("sha256"), str):
            ref_entry["sha256"] = item["sha256"][:64]
        if isinstance(item.get("uri"), str):
            # Expose only basename/label, never open or proxy arbitrary paths.
            uri_clean = _scrub_string(item["uri"], extra_secrets=extra_secrets)
            ref_entry["reference_label"] = (
                Path(uri_clean).name if ("/" in uri_clean or "\\" in uri_clean) else uri_clean
            )
        if execution_summary is not None:
            ref_entry["execution_evidence"] = sanitize_for_observer(
                execution_summary, extra_secrets=extra_secrets
            )
        refs.append(ref_entry)
    return refs


def _normalize_task_record(
    raw: dict[str, Any],
    *,
    attempts_by_key: dict[str, list[dict[str, Any]]],
    now_wall: float,
    extra_secrets: Sequence[str] = (),
) -> dict[str, Any]:
    task_id = str(raw.get("id") or raw.get("task_id") or "")
    status_obj = raw.get("status")
    if isinstance(status_obj, dict):
        state = str(status_obj.get("state") or "unknown")
    elif isinstance(status_obj, str):
        state = status_obj
    else:
        state = "unknown"

    outcome_raw = raw.get("outcome")
    outcome = str(outcome_raw) if isinstance(outcome_raw, str) and outcome_raw else None
    cancel_requested = bool(raw.get("cancel_requested", False))
    cleanup_state = str(raw.get("cleanup_state") or "unknown")
    stop_confirmed = bool(raw.get("stop_confirmed", False))
    execution_started = bool(raw.get("execution_started", False))

    severity, status_label, cleanup_label = _compute_display_status(
        state=state,
        outcome=outcome,
        cancel_requested=cancel_requested,
        cleanup_state=cleanup_state,
        stop_confirmed=stop_confirmed,
    )

    err_txt, err_trunc, err_len = truncate_text(
        raw.get("error_cause") if isinstance(raw.get("error_cause"), str) else None,
        extra_secrets=extra_secrets,
    )

    task_key = hashlib.sha256(task_id.encode("utf-8")).hexdigest() if task_id else ""
    attempts = list(attempts_by_key.get(task_key, []))

    raw_attempt = raw.get("attempt")
    if isinstance(raw_attempt, dict) and not attempts:
        nonce = str(raw_attempt.get("nonce") or "")
        attempts.append(
            {
                "nonce": nonce or "recorded-attempt",
                "job_name": _scrub_string(str(raw_attempt.get("job_name") or ""), extra_secrets=extra_secrets)
                or None,
                "guardian_pid": raw.get("pid") if isinstance(raw.get("pid"), int) else None,
                "create_time": raw.get("create_time") if isinstance(raw.get("create_time"), int) else None,
                "started_at": None,
                "committed_outcome": outcome,
                "cleanup_state": cleanup_state,
                "complete_tree": None,
                "cli_exit": raw.get("cli_exit") if isinstance(raw.get("cli_exit"), int) else None,
                "reason": None,
                "reason_truncated": False,
                "budget": {
                    "effective_budget_s": None,
                    "remaining_s": None,
                    "estimated_remaining_s": None,
                    "source": "unavailable",
                    "monotonic_verified": False,
                    "status": "unavailable",
                },
            }
        )

    # Derive task-level effective budget from authoritative task record or latest attempt.
    task_budget_s = raw.get("effective_budget_s")
    if task_budget_s is None:
        task_budget_s = raw.get("execution_budget_s")
    if task_budget_s is None:
        task_budget_s = raw.get("turn_budget_s")

    if attempts:
        latest_budget = dict(attempts[-1]["budget"])
        if latest_budget.get("effective_budget_s") is None and isinstance(task_budget_s, (int, float)):
            latest_budget["effective_budget_s"] = float(task_budget_s)
            latest_budget["source"] = str(raw.get("budget_source") or "task_record")
            latest_budget["status"] = "configured_only"
        budget_info = latest_budget
    elif isinstance(task_budget_s, (int, float)):
        monotonic_ok = bool(raw.get("monotonic_verified") is True)
        rem_raw = raw.get("guardian_remaining_s")
        budget_info = {
            "effective_budget_s": float(task_budget_s),
            "remaining_s": round(max(0.0, float(rem_raw)), 1)
            if monotonic_ok and isinstance(rem_raw, (int, float))
            else None,
            "estimated_remaining_s": None,
            "source": str(
                raw.get("budget_source") or ("guardian_monotonic" if monotonic_ok else "task_record")
            ),
            "monotonic_verified": monotonic_ok,
            "status": "authoritative"
            if monotonic_ok and isinstance(rem_raw, (int, float))
            else "configured_only",
        }
    else:
        budget_info = {
            "effective_budget_s": None,
            "remaining_s": None,
            "estimated_remaining_s": None,
            "source": "unavailable",
            "monotonic_verified": False,
            "status": "unavailable",
        }

    agent_id = _scrub_string(
        str(raw.get("agent") or raw.get("agent_id") or "unspecified"), extra_secrets=extra_secrets
    )
    context_id = _scrub_string(
        str(raw.get("context_id") or raw.get("session_id") or "default"),
        extra_secrets=extra_secrets,
    )

    created_at = raw.get("created_at") if isinstance(raw.get("created_at"), (int, float)) else None
    updated_at = raw.get("updated_at") if isinstance(raw.get("updated_at"), (int, float)) else None
    if created_at is None and attempts and isinstance(attempts[0].get("started_at"), (int, float)):
        created_at = attempts[0]["started_at"]

    return {
        "task_id": task_id,
        "state": state,
        "outcome": outcome,
        "cancel_requested": cancel_requested,
        "cleanup_state": cleanup_state,
        "stop_confirmed": stop_confirmed,
        "execution_started": execution_started,
        "display_severity": severity,
        "display_status_label": status_label,
        "cleanup_label": cleanup_label,
        "transport_status": _scrub_string(
            str(raw.get("transport_status") or "unknown"), extra_secrets=extra_secrets
        ),
        "cli_exit": raw.get("cli_exit") if isinstance(raw.get("cli_exit"), int) else None,
        "envelope_valid": raw.get("envelope_valid") if isinstance(raw.get("envelope_valid"), bool) else None,
        "acceptance": _scrub_string(
            str(raw.get("acceptance") or "not_evaluated"), extra_secrets=extra_secrets
        ),
        "error_cause": err_txt,
        "error_cause_truncated": err_trunc,
        "error_cause_original_length": err_len,
        "owner_fingerprint": _owner_fingerprint(raw.get("owner_key")),
        "agent_id": agent_id,
        "context_id": context_id,
        "created_at": created_at,
        "updated_at": updated_at,
        "budget": budget_info,
        "attempts": attempts,
        "artifact_refs": _extract_artifact_refs(raw.get("artifacts"), extra_secrets=extra_secrets),
    }


def _read_supervisor_state(state_dir: Path, *, extra_secrets: Sequence[str] = ()) -> dict[str, Any]:
    sup_file = state_dir / "qwen_supervisor.json"
    if not sup_file.exists():
        return {"present": False, "status": "not_configured", "details": None}
    try:
        raw = json.loads(sup_file.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return {"present": True, "status": "invalid_format", "details": None}
        return {
            "present": True,
            "status": str(raw.get("status") or "observed"),
            "details": sanitize_for_observer(raw, extra_secrets=extra_secrets),
        }
    except Exception:
        return {"present": True, "status": "read_error", "details": None}


def _read_sanitized_profiles(
    workspace: Path | None,
    *,
    extra_secrets: Sequence[str] = (),
) -> list[dict[str, Any]]:
    """Load configured profiles safely without exposing env/tokens/raw secret argv."""
    config_candidate: Path | None = None
    if workspace is not None:
        for rel in ("configs/agent_mesh_agents.json", "configs/agents.json", "configs/agents.example.json"):
            cand = workspace / rel
            if cand.is_file():
                config_candidate = cand
                break
    try:
        raw_profiles = load_agent_profiles(config_candidate)
    except Exception:
        return []

    items: list[dict[str, Any]] = []
    if not isinstance(raw_profiles, dict):
        return items

    for agent_id, cfg in sorted(raw_profiles.items()):
        if not isinstance(cfg, dict):
            continue
        argv_raw = cfg.get("argv")
        executable = (
            str(argv_raw[0])
            if isinstance(argv_raw, list) and argv_raw
            else str(cfg.get("executable") or agent_id)
        )
        supports_acp = cfg.get("supports_acp")
        acp_verified = bool(cfg.get("acp_verified") is True)
        status_str = str(
            cfg.get("capability_status")
            or (
                "verified"
                if acp_verified
                else ("declared_unverified" if supports_acp else "headless_or_unsupported")
            )
        )
        items.append(
            {
                "agent_id": _scrub_string(str(agent_id), extra_secrets=extra_secrets),
                "executable": Path(_scrub_string(executable, extra_secrets=extra_secrets)).name
                or str(agent_id),
                "transport": _scrub_string(
                    str(cfg.get("transport") or ("acp_stdio" if supports_acp else "headless_cli")),
                    extra_secrets=extra_secrets,
                ),
                "supports_acp": bool(supports_acp) if isinstance(supports_acp, bool) else False,
                "acp_verified": acp_verified,
                "capability_status": status_str,
                "default_budget_s": float(cfg["turn_budget_s"])
                if isinstance(cfg.get("turn_budget_s"), (int, float))
                else None,
            }
        )
    return items


def _read_sessions_from_db(
    conn: sqlite3.Connection,
    *,
    extra_secrets: Sequence[str] = (),
) -> list[dict[str, Any]]:
    col_rows = conn.execute("PRAGMA table_info(sessions)").fetchall()
    cols = {str(r[1]) for r in col_rows}
    id_col = "session_id" if "session_id" in cols else "id"
    rows = conn.execute(f"SELECT {id_col}, record FROM sessions ORDER BY {id_col} ASC LIMIT 200").fetchall()
    items: list[dict[str, Any]] = []
    for sid, rec_txt in rows:
        try:
            rec = json.loads(rec_txt) if isinstance(rec_txt, str) else {}
        except Exception:
            rec = {}
        if not isinstance(rec, dict):
            rec = {}
        # Never infer health from mere presence of a session row (§4.3).
        health_verified = bool(rec.get("health_verified") is True)
        items.append(
            {
                "session_id": _scrub_string(str(sid), extra_secrets=extra_secrets),
                "agent_id": _scrub_string(str(rec.get("agent_id") or "unknown"), extra_secrets=extra_secrets),
                "state": _scrub_string(
                    str(rec.get("state") or "recorded_unverified"), extra_secrets=extra_secrets
                ),
                "health_status": "verified_alive" if health_verified else "unverified_record_only",
                "current_task_id": _scrub_string(
                    str(rec.get("current_task_id") or ""), extra_secrets=extra_secrets
                )
                or None,
                "turn_id": _scrub_string(str(rec.get("turn_id") or ""), extra_secrets=extra_secrets) or None,
                "updated_at": rec.get("updated_at")
                if isinstance(rec.get("updated_at"), (int, float))
                else None,
            }
        )
    return items


class MeshGuiObserverReader:
    """Thread-safe, strictly read-only projection builder for Agent Mesh state."""

    def __init__(
        self,
        *,
        state_dir: Path,
        workspace: Path,
        extra_secrets: Sequence[str] = (),
    ) -> None:
        self.state_dir = Path(state_dir).resolve()
        self.workspace = Path(workspace).resolve()
        self._extra_secrets = tuple(s for s in extra_secrets if s)
        self._seq_lock = threading.Lock()
        self._sequence = 0

    def _next_sequence(self) -> tuple[int, str]:
        with self._seq_lock:
            self._sequence += 1
            seq = self._sequence
        return seq, f"snap-{seq:08d}"

    @staticmethod
    def validate_pagination(limit_raw: Any, offset_raw: Any) -> tuple[int, int]:
        if limit_raw is None or limit_raw == "":
            limit = DEFAULT_PAGE_LIMIT
        else:
            try:
                limit = int(limit_raw)
            except (TypeError, ValueError) as exc:
                raise PaginationError("Параметр limit должен быть целым числом") from exc
        if limit < 1 or limit > MAX_PAGE_LIMIT:
            raise PaginationError(
                f"Параметр limit={limit} выходит за допустимый диапазон 1..{MAX_PAGE_LIMIT}"
            )

        if offset_raw is None or offset_raw == "":
            offset = 0
        else:
            try:
                offset = int(offset_raw)
            except (TypeError, ValueError) as exc:
                raise PaginationError("Параметр offset должен быть целым неотрицательным числом") from exc
        if offset < 0:
            raise PaginationError("Параметр offset не может быть отрицательным")
        return limit, offset

    def _build_capabilities(self, schema_info: dict[str, Any] | None) -> dict[str, dict[str, Any]]:
        mode = (schema_info or {}).get("mode")
        has_sessions = bool((schema_info or {}).get("has_sessions_table"))
        has_events = bool((schema_info or {}).get("has_events_table"))
        has_perms = bool((schema_info or {}).get("has_permissions_table"))
        adapter = (schema_info or {}).get("adapter") or "none"

        tasks_ok = mode in {"legacy_c68", "core_v2", "core_v3", "empty_uninitialized", "state_dir_missing"}
        leases = self.read_leases_page(limit=1)
        memory = self.read_memory_summary(limit=1)
        inbox_path = self.state_dir / "message_board.sqlite3"
        has_inbox = inbox_path.is_file()

        pool_obs = PoolObservationReader.read_latest_pool(self.state_dir)
        pool_avail = pool_obs.get("availability", "unavailable")

        return {
            "tasks_snapshot": {
                "supported": tasks_ok,
                "availability": "available" if tasks_ok and mode in {"legacy_c68", "core_v2", "core_v3"} else ("empty" if mode == "empty_uninitialized" else "unavailable"),
                "source": adapter if mode in {"legacy_c68", "core_v2", "core_v3"} else str(mode or "unavailable"),
                "reason": None if tasks_ok else (schema_info or {}).get("reason"),
            },
            "terminal_history": {
                "supported": tasks_ok,
                "availability": "available" if tasks_ok else "unavailable",
                "source": adapter if mode in {"legacy_c68", "core_v2", "core_v3"} else str(mode or "unavailable"),
                "reason": None if tasks_ok else "История недоступна из-за ошибки схемы/чтения БД",
            },
            "sessions_list": {
                "supported": has_sessions,
                "availability": "available" if has_sessions else "unavailable",
                "source": adapter if has_sessions else "unavailable",
                "reason": None
                if has_sessions
                else "Не поддерживается этой версией ядра (таблица сессий отсутствует в БД)",
            },
            "canonical_event_journal": {
                "supported": has_events,
                "availability": "available" if has_events else "unavailable",
                "source": adapter if has_events else "degraded_snapshot_only",
                "reason": None
                if has_events
                else "Не поддерживается этой версией ядра: режим только снимков состояния (degraded snapshot-only)",
            },
            "permissions": {
                "supported": has_perms,
                "availability": "available" if has_perms else "unavailable",
                "source": adapter if has_perms else "unavailable",
                "reason": None if has_perms else "Таблица permissions отсутствует в БД",
            },
            "fenced_leases": {
                "supported": leases["supported"],
                "availability": leases["availability"],
                "source": "file_leases.sqlite3",
                "reason": leases.get("reason"),
            },
            "provenance_memory": {
                "supported": memory["supported"],
                "availability": memory["availability"],
                "source": "memory_store.sqlite3",
                "reason": memory.get("reason"),
            },
            "sqlite_inbox": {
                "supported": has_inbox,
                "availability": "available" if has_inbox else "unavailable",
                "source": "message_board.sqlite3" if has_inbox else "unavailable",
                "reason": None if has_inbox else "Файл message_board.sqlite3 отсутствует на диске",
            },
            "live_pool": {
                "supported": True,
                "availability": pool_avail,
                "source": "observer/pools/*.json",
                "reason": pool_obs.get("reason"),
            },
            "monotonic_budget_proof": {
                "supported": mode in {"core_v2", "core_v3"},
                "availability": "available" if mode in {"core_v2", "core_v3"} else "unavailable",
                "source": "guardian_monotonic" if mode in {"core_v2", "core_v3"} else "legacy_wall_clock_estimate",
                "reason": None
                if mode in {"core_v2", "core_v3"}
                else "На legacy c68 остаток бюджета оценивается по wall-clock, если нет прямого доказательства guardian",
            },
            "operator_actions_gui02": {
                "supported": False,
                "availability": "unavailable",
                "source": "disabled_by_contract_gui01",
                "reason": "Операторские действия (dispatch, cancel, approve, файловый браузер) отключены в поставке GUI-01",
            },
        }

    def _load_all_tasks_and_schema(
        self,
        *,
        now_wall: float,
    ) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]], list[str]]:
        """Return (source_info, all_normalized_tasks, sessions_items, warnings)."""
        warnings: list[str] = []
        db_path = self.state_dir / "tasks.sqlite3"

        if not self.state_dir.exists():
            return (
                {
                    "status": "state_dir_missing",
                    "mode": "state_dir_missing",
                    "schema_version": None,
                    "adapter": None,
                    "read_only": True,
                    "db_exists": False,
                    "message": "Каталог состояния ещё не создан (запустите agent-mesh init или укажите активный --state-dir)",
                },
                [],
                [],
                ["Каталог состояния отсутствует на диске; отображается пустое начальное представление."],
            )

        if not db_path.exists():
            return (
                {
                    "status": "empty_uninitialized",
                    "mode": "empty_uninitialized",
                    "schema_version": None,
                    "adapter": LEGACY_ADAPTER_VERSION,
                    "read_only": True,
                    "db_exists": False,
                    "message": "База задач tasks.sqlite3 ещё не создана (задач пока не поступало)",
                },
                [],
                [],
                [],
            )

        attempts_by_key = _load_attempts_by_task_key(
            self.state_dir, now_wall=now_wall, extra_secrets=self._extra_secrets
        )

        try:
            with closing(_open_readonly_sqlite(db_path)) as conn:
                schema_info = inspect_sqlite_schema(conn)
                if schema_info["mode"] == "schema_unknown":
                    reason = str(schema_info.get("reason") or "Неизвестная схема SQLite")
                    return (
                        {
                            "status": "schema_unknown",
                            "mode": "schema_unknown",
                            "schema_version": schema_info.get("schema_version"),
                            "adapter": None,
                            "read_only": True,
                            "db_exists": True,
                            "error_code": "SCHEMA_UNKNOWN",
                            "message": reason,
                        },
                        [],
                        [],
                        [reason],
                    )

                rows = conn.execute("SELECT id, record FROM tasks ORDER BY id ASC").fetchall()
                tasks: list[dict[str, Any]] = []
                corrupt_count = 0
                for row_id, rec_str in rows:
                    try:
                        parsed = json.loads(rec_str) if isinstance(rec_str, str) else None
                    except Exception:
                        parsed = None
                    if not isinstance(parsed, dict):
                        corrupt_count += 1
                        parsed = {
                            "id": str(row_id),
                            "status": {"state": "unknown"},
                            "outcome": None,
                            "cleanup_state": "unknown",
                            "stop_confirmed": False,
                            "error_cause": "Повреждённая JSON-запись в таблице tasks",
                        }
                    else:
                        parsed = dict(parsed)
                        parsed.setdefault("id", str(row_id))
                    tasks.append(
                        _normalize_task_record(
                            parsed,
                            attempts_by_key=attempts_by_key,
                            now_wall=now_wall,
                            extra_secrets=self._extra_secrets,
                        )
                    )

                if corrupt_count > 0:
                    warnings.append(f"Обнаружено повреждённых JSON-записей задач: {corrupt_count}")

                sessions_items: list[dict[str, Any]] = []
                if schema_info.get("has_sessions_table"):
                    sessions_items = _read_sessions_from_db(conn, extra_secrets=self._extra_secrets)

                if schema_info["mode"] == "legacy_c68":
                    warnings.append(
                        "Подключена БД legacy-c68 (без schema_version): сессии и канонический журнал событий не поддерживаются этой версией ядра."
                    )

                return (
                    {
                        "status": "ok",
                        "mode": schema_info["mode"],
                        "schema_version": schema_info.get("schema_version"),
                        "adapter": schema_info.get("adapter"),
                        "read_only": True,
                        "db_exists": True,
                        "has_sessions_table": bool(schema_info.get("has_sessions_table")),
                        "has_events_table": bool(schema_info.get("has_events_table")),
                        "has_permissions_table": bool(schema_info.get("has_permissions_table")),
                        "message": "Чтение из SQLite выполнено в режиме mode=ro / query_only=ON",
                    },
                    tasks,
                    sessions_items,
                    warnings,
                )
        except sqlite3.Error as exc:
            msg, _, _ = truncate_text(f"Ошибка чтения SQLite: {exc}", extra_secrets=self._extra_secrets)
            return (
                {
                    "status": "read_error",
                    "mode": "read_error",
                    "schema_version": None,
                    "adapter": None,
                    "read_only": True,
                    "db_exists": True,
                    "error_code": "SQLITE_READ_ERROR",
                    "message": msg or "Ошибка чтения SQLite",
                },
                [],
                [],
                [msg or "Ошибка чтения SQLite"],
            )

    @staticmethod
    def _compute_summary_counts(tasks: Sequence[dict[str, Any]]) -> dict[str, int]:
        counts = {
            "total": len(tasks),
            "queued": 0,
            "running": 0,
            "input_required": 0,
            "completed": 0,
            "failed": 0,
            "canceled": 0,
            "cancel_unconfirmed": 0,
            "cleanup_unknown": 0,
            "quarantined": 0,
        }
        for t in tasks:
            st = str(t.get("state") or "unknown").lower()
            out = str(t.get("outcome") or "").lower()
            cleanup = str(t.get("cleanup_state") or "unknown").lower()

            if st == "queued":
                counts["queued"] += 1
            elif st in {"running", "working"}:
                counts["running"] += 1
            elif st == "input-required":
                counts["input_required"] += 1
            elif st == "cancel_unconfirmed":
                counts["cancel_unconfirmed"] += 1

            if out == "completed" or (not out and st == "completed"):
                counts["completed"] += 1
            elif out in {"failed", "timed_out"} or (not out and st == "failed"):
                counts["failed"] += 1
            elif out == "canceled" or (not out and st == "canceled"):
                counts["canceled"] += 1

            if cleanup == "quarantined":
                counts["quarantined"] += 1
            elif cleanup == "unknown" and (
                t.get("execution_started") or t.get("outcome") is not None or t.get("cancel_requested")
            ):
                counts["cleanup_unknown"] += 1
        return counts

    def build_snapshot(
        self,
        *,
        status_filter: str | None = None,
        outcome_filter: str | None = None,
        cleanup_filter: str | None = None,
        agent_filter: str | None = None,
        context_filter: str | None = None,
        task_query: str | None = None,
        limit: int = DEFAULT_PAGE_LIMIT,
        offset: int = 0,
    ) -> dict[str, Any]:
        """Build a versioned, paginated, read-only ViewModel snapshot."""
        limit_val, offset_val = self.validate_pagination(limit, offset)
        now_wall = time.time()
        seq, snapshot_id = self._next_sequence()

        source_info, all_tasks, sessions_items, warnings = self._load_all_tasks_and_schema(now_wall=now_wall)
        capabilities = self._build_capabilities(source_info)
        summary_counts = self._compute_summary_counts(all_tasks)

        filtered = all_tasks
        if status_filter:
            sf = status_filter.strip().lower()
            filtered = [t for t in filtered if str(t.get("state") or "").lower() == sf]
        if outcome_filter:
            of = outcome_filter.strip().lower()
            filtered = [t for t in filtered if str(t.get("outcome") or "none").lower() == of]
        if cleanup_filter:
            cf = cleanup_filter.strip().lower()
            filtered = [t for t in filtered if str(t.get("cleanup_state") or "").lower() == cf]
        if agent_filter:
            af = agent_filter.strip().lower()
            filtered = [t for t in filtered if str(t.get("agent_id") or "").lower() == af]
        if context_filter:
            cxf = context_filter.strip().lower()
            filtered = [t for t in filtered if str(t.get("context_id") or "").lower() == cxf]
        if task_query:
            qf = task_query.strip().lower()
            filtered = [
                t
                for t in filtered
                if qf in str(t.get("task_id") or "").lower()
                or qf in str(t.get("agent_id") or "").lower()
                or qf in str(t.get("context_id") or "").lower()
            ]

        # Sort newest/active first, deterministic tie-breaker on task_id.
        filtered.sort(
            key=lambda item: (
                0 if item.get("state") in {"running", "working", "input-required", "queued"} else 1,
                -(float(item["created_at"]) if isinstance(item.get("created_at"), (int, float)) else 0.0),
                str(item.get("task_id") or ""),
            )
        )

        total_filtered = len(filtered)
        page_items = filtered[offset_val : offset_val + limit_val]

        sessions_supported = bool(capabilities["sessions_list"]["supported"])
        sessions_block = {
            "supported": sessions_supported,
            "reason": capabilities["sessions_list"]["reason"],
            "items": sessions_items if sessions_supported else [],
        }

        return {
            "view_model_version": VIEW_MODEL_VERSION,
            "snapshot_id": snapshot_id,
            "sequence": seq,
            "observed_at": now_wall,
            "workspace_name": self.workspace.name or str(self.workspace),
            "state_scope_label": self.state_dir.name or "state",
            "source": source_info,
            "capabilities": capabilities,
            "warnings": warnings,
            "summary_counts": summary_counts,
            "tasks": page_items,
            "pagination": {
                "limit": limit_val,
                "offset": offset_val,
                "returned": len(page_items),
                "total_filtered": total_filtered,
                "total_all": len(all_tasks),
                "has_more": (offset_val + len(page_items)) < total_filtered,
            },
            "sessions": sessions_block,
            "profiles": _read_sanitized_profiles(self.workspace, extra_secrets=self._extra_secrets),
            "supervisor": _read_supervisor_state(self.state_dir, extra_secrets=self._extra_secrets),
        }

    def get_task_detail(self, task_id: str) -> tuple[dict[str, Any] | None, dict[str, Any]]:
        """Fetch a single sanitized task detail record and source metadata."""
        now_wall = time.time()
        seq, _ = self._next_sequence()
        source_info, all_tasks, _, _ = self._load_all_tasks_and_schema(now_wall=now_wall)
        meta = {"sequence": seq, "observed_at": now_wall, "source": source_info}
        if source_info.get("status") in {"schema_unknown", "read_error"}:
            return None, meta
        for item in all_tasks:
            if item.get("task_id") == task_id:
                return item, meta
        return None, meta

    def read_events_page(
        self,
        *,
        after_seq: int = 0,
        after_id: int | str | None = None,
        task_id: str | None = None,
        session_id: str | None = None,
        provenance: str | None = None,
        producer: str | None = None,
        kind: str | None = None,
        limit: int = DEFAULT_PAGE_LIMIT,
    ) -> dict[str, Any]:
        """Read by global row id; seq remains scoped to its task, not a cursor."""
        limit_val, _ = self.validate_pagination(limit, 0)
        try:
            cursor_val = int(after_id if after_id is not None else after_seq)
        except (TypeError, ValueError) as exc:
            raise PaginationError("Параметр after_seq должен быть целым неотрицательным числом") from exc
        if cursor_val < 0 or cursor_val > 2**63 - 1:
            raise PaginationError("Курсор должен быть в диапазоне 0..9223372036854775807")

        now_wall = time.time()
        db_path = self.state_dir / "tasks.sqlite3"
        # File identity, not modification time/length: inserts must not invalidate
        # cursors. POSIX ctime is mutation time, so only use birthtime when present.
        try:
            source_stat = db_path.stat()
            incarnation = (source_stat.st_dev, source_stat.st_ino,
                           getattr(source_stat, "st_birthtime_ns", None))
            source_id = hashlib.sha256(repr(incarnation).encode("ascii")).hexdigest()[:24]
        except OSError:
            source_id = None
        if not self.state_dir.exists() or not db_path.exists():
            return {
                "supported": False,
                "source_id": source_id,
                "mode": "degraded_snapshot_only",
                "reason": "Не поддерживается этой версией ядра или база ещё не создана (degraded snapshot-only mode)",
                "events": [],
                "next_cursor": cursor_val,
                "next_after_id": str(cursor_val),
                "has_more": False,
                "observed_at": now_wall,
            }

        try:
            with closing(_open_readonly_sqlite(db_path)) as conn:
                schema_info = inspect_sqlite_schema(conn)
                if schema_info["mode"] == "schema_unknown":
                    return {
                        "supported": False,
                        "source_id": source_id,
                        "mode": "schema_unknown",
                        "error_code": "SCHEMA_UNKNOWN",
                        "reason": str(schema_info.get("reason") or "Неизвестная схема SQLite"),
                        "events": [],
                        "next_cursor": cursor_val,
                        "next_after_id": str(cursor_val),
                        "has_more": False,
                        "observed_at": now_wall,
                    }
                if not schema_info.get("has_events_table"):
                    return {
                        "supported": False,
                        "source_id": source_id,
                        "mode": "degraded_snapshot_only",
                        "reason": "Не поддерживается этой версией ядра (legacy c68): канонический журнал событий отсутствует, используется только снимок состояния",
                        "events": [],
                        "next_cursor": cursor_val,
                        "next_after_id": str(cursor_val),
                        "has_more": False,
                        "observed_at": now_wall,
                    }

                col_rows = conn.execute("PRAGMA table_info(events)").fetchall()
                cols = {str(r[1]) for r in col_rows}

                cursor_col = "id" if "id" in cols else "sequence"
                seq_col = "seq" if "seq" in cols else cursor_col
                payload_col = "payload_json" if "payload_json" in cols else ("payload" if "payload" in cols else "NULL")
                attempt_nonce_col = "attempt_nonce" if "attempt_nonce" in cols else "NULL"
                turn_id_col = "turn_id" if "turn_id" in cols else "NULL"
                artifact_ref_col = "artifact_ref" if "artifact_ref" in cols else "NULL"

                select_cols = [
                    cursor_col,
                    "event_id" if "event_id" in cols else f"CAST({cursor_col} AS TEXT)",
                    "task_id" if "task_id" in cols else "NULL",
                    "session_id" if "session_id" in cols else "NULL",
                    "kind",
                    "provenance" if "provenance" in cols else "'unknown'",
                    "created_at" if "created_at" in cols else "NULL",
                    payload_col,
                    seq_col,
                    attempt_nonce_col,
                    turn_id_col,
                    artifact_ref_col,
                    "producer" if "producer" in cols else "NULL",
                    "schema_version" if "schema_version" in cols else "NULL",
                ]
                clauses = [f"{cursor_col} > ?"]
                params: list[Any] = [cursor_val]
                if task_id and "task_id" in cols:
                    clauses.append("task_id = ?")
                    params.append(task_id)
                if session_id and "session_id" in cols:
                    clauses.append("session_id = ?")
                    params.append(session_id)
                for column, value in (("provenance", provenance), ("producer", producer), ("kind", kind)):
                    if value is not None:
                        # An unavailable column cannot satisfy an explicit filter.
                        clauses.append(f"{column} = ?" if column in cols else "0 = ?")
                        params.append(value if column in cols else 1)

                sql = (
                    f"SELECT {', '.join(select_cols)} FROM events "
                    f"WHERE {' AND '.join(clauses)} "
                    f"ORDER BY {cursor_col} ASC LIMIT ?"
                )
                params.append(limit_val + 1)
                raw_rows = conn.execute(sql, params).fetchall()

                has_more = len(raw_rows) > limit_val
                sliced_rows = raw_rows[:limit_val]

                seen_keys: set[tuple[int, str]] = set()
                events: list[dict[str, Any]] = []
                next_cursor = cursor_val

                for (
                    cursor_num,
                    ev_id,
                    t_id,
                    s_id,
                    kind,
                    prov,
                    created_at,
                    payload_raw,
                    seq_val,
                    attempt_nonce_raw,
                    turn_id_raw,
                    artifact_ref_raw,
                    producer_raw,
                    schema_version_raw,
                ) in sliced_rows:
                    seq_int = int(cursor_num)
                    seq_display = int(seq_val) if seq_val is not None else seq_int
                    ev_id_str = _scrub_string(
                        str(ev_id or f"ev-{seq_int}"), extra_secrets=self._extra_secrets
                    )
                    dedup_key = (seq_int, ev_id_str)
                    if dedup_key in seen_keys:
                        continue
                    seen_keys.add(dedup_key)
                    if seq_int > next_cursor:
                        next_cursor = seq_int

                    prov_str = str(prov or "unknown").lower()
                    if prov_str not in _VALID_PROVENANCES:
                        prov_str = "unknown"

                    attempt_ref: str | None = None
                    if attempt_nonce_raw:
                        attempt_ref = hashlib.sha256(f"attempt:{attempt_nonce_raw}".encode("utf-8")).hexdigest()[:12]

                    payload_obj: Any = None
                    payload_truncated = False
                    if isinstance(payload_raw, str):
                        try:
                            parsed_payload = json.loads(payload_raw)
                            payload_obj = sanitize_for_observer(
                                parsed_payload, extra_secrets=self._extra_secrets
                            )
                        except Exception:
                            txt, payload_truncated, _ = truncate_text(
                                payload_raw, extra_secrets=self._extra_secrets
                            )
                            payload_obj = txt
                    elif payload_raw is not None:
                        payload_obj = sanitize_for_observer(payload_raw, extra_secrets=self._extra_secrets)

                    events.append(
                        {
                            "sequence": str(seq_int) if cursor_col == "id" or seq_int > 2**53 - 1 else seq_int,
                            "id": str(seq_int),
                            "seq": str(seq_display),
                            "schema_version": schema_version_raw,
                            "producer": _scrub_string(str(producer_raw), extra_secrets=self._extra_secrets)
                            if producer_raw is not None else None,
                            "event_scope": {"type": "task", "task_id": _scrub_string(str(t_id), extra_secrets=self._extra_secrets)}
                            if t_id is not None else {"type": "unscoped"},
                            "event_id": ev_id_str,
                            "task_id": _scrub_string(str(t_id), extra_secrets=self._extra_secrets)
                            if t_id
                            else None,
                            "session_id": _scrub_string(str(s_id), extra_secrets=self._extra_secrets)
                            if s_id
                            else None,
                            "turn_id": _scrub_string(str(turn_id_raw), extra_secrets=self._extra_secrets)
                            if turn_id_raw
                            else None,
                            "attempt_ref": attempt_ref,
                            "artifact_ref": _scrub_string(str(artifact_ref_raw), extra_secrets=self._extra_secrets)
                            if artifact_ref_raw
                            else None,
                            "kind": _scrub_string(str(kind or "event"), extra_secrets=self._extra_secrets),
                            "provenance": prov_str,
                            "created_at": float(created_at) if isinstance(created_at, (int, float)) else None,
                            "payload": payload_obj,
                            "payload_truncated": payload_truncated,
                        }
                    )

                return {
                    "supported": True,
                    "source_id": source_id,
                    "mode": "canonical_journal",
                    "reason": None,
                    "events": events,
                    "next_cursor": str(next_cursor) if cursor_col == "id" or next_cursor > 2**53 - 1 else next_cursor,
                    "next_after_id": str(next_cursor),
                    "has_more": has_more,
                    "observed_at": now_wall,
                }
        except sqlite3.Error as exc:
            msg, _, _ = truncate_text(f"Ошибка чтения журнала: {exc}", extra_secrets=self._extra_secrets)
            return {
                "supported": False,
                "source_id": source_id,
                "mode": "read_error",
                "error_code": "SQLITE_READ_ERROR",
                "reason": msg or "Ошибка чтения журнала",
                "events": [],
                "next_cursor": cursor_val,
                "next_after_id": str(cursor_val),
                "has_more": False,
                "observed_at": now_wall,
            }

    def read_leases_page(
        self,
        *,
        limit: int = DEFAULT_PAGE_LIMIT,
        offset: int = 0,
    ) -> dict[str, Any]:
        limit_val, offset_val = self.validate_pagination(limit, offset)
        leases_path = self.state_dir / "file_leases.sqlite3"
        now_wall = time.time()

        if not leases_path.is_file():
            return {
                "supported": False,
                "availability": "unavailable",
                "reason": "Файл file_leases.sqlite3 отсутствует на диске",
                "items": [],
                "total": 0,
                "observed_at": now_wall,
            }

        try:
            with closing(_open_readonly_sqlite(leases_path)) as conn:
                tables = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if "resource_leases" not in tables:
                    return {
                        "supported": False,
                        "availability": "incompatible_schema",
                        "reason": "В file_leases.sqlite3 отсутствует таблица resource_leases",
                        "items": [],
                        "total": 0,
                        "observed_at": now_wall,
                    }

                total_row = conn.execute("SELECT count(*) FROM resource_leases").fetchone()
                total = int(total_row[0]) if total_row else 0

                sql = (
                    "SELECT resource_key, raw_path, owner, fencing_token, acquired_at, lease_until "
                    "FROM resource_leases ORDER BY acquired_at DESC LIMIT ? OFFSET ?"
                )
                rows = conn.execute(sql, [limit_val, offset_val]).fetchall()

                items = []
                for r_key, r_path, owner, token, acq_at, until in rows:
                    items.append({
                        "resource_key": _scrub_string(str(r_key), extra_secrets=self._extra_secrets),
                        "raw_path": _scrub_string(str(r_path or ""), extra_secrets=self._extra_secrets),
                        "owner_label": _owner_fingerprint(owner),
                        "fencing_token": str(token) if isinstance(token, int) and token > (2**53) else token,
                        "acquired_at": float(acq_at) if isinstance(acq_at, (int, float)) else None,
                        "lease_until": float(until) if isinstance(until, (int, float)) else None,
                        "is_expired": bool(now_wall > float(until)) if isinstance(until, (int, float)) else False,
                    })

                return {
                    "supported": True,
                    "availability": "available" if total > 0 else "empty",
                    "reason": None,
                    "items": items,
                    "total": total,
                    "observed_at": now_wall,
                }
        except sqlite3.Error as exc:
            return {
                "supported": False,
                "availability": "error",
                "reason": f"Ошибка чтения file_leases.sqlite3: {exc}",
                "items": [],
                "total": 0,
                "observed_at": now_wall,
            }

    def read_memory_summary(
        self,
        *,
        scope: str | None = None,
        search: str | None = None,
        limit: int = DEFAULT_PAGE_LIMIT,
        offset: int = 0,
    ) -> dict[str, Any]:
        limit_val, offset_val = self.validate_pagination(limit, offset)
        mem_path = self.state_dir / "memory_store.sqlite3"
        now_wall = time.time()

        if not mem_path.is_file():
            return {
                "supported": False,
                "availability": "unavailable",
                "reason": "Файл memory_store.sqlite3 отсутствует на диске",
                "items": [],
                "total_rows": 0,
                "verified_count": 0,
                "expired_count": 0,
                "active_count": 0,
                "global_revision": None,
                "revision_note": "Ревизия отслеживается per-fact; глобальной ревизии нет",
                "observed_at": now_wall,
            }

        try:
            with closing(_open_readonly_sqlite(mem_path)) as conn:
                tables = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if "facts" not in tables:
                    return {
                        "supported": False,
                        "availability": "incompatible_schema",
                        "reason": "В memory_store.sqlite3 отсутствует таблица facts",
                        "items": [],
                        "total_rows": 0,
                        "verified_count": 0,
                        "expired_count": 0,
                        "active_count": 0,
                        "global_revision": None,
                        "observed_at": now_wall,
                    }

                r_tot = conn.execute("SELECT count(*) FROM facts").fetchone()
                total = int(r_tot[0]) if r_tot else 0

                r_ver = conn.execute("SELECT count(*) FROM facts WHERE verification_status = 'verified'").fetchone()
                verified_count = int(r_ver[0]) if r_ver else 0

                r_exp = conn.execute("SELECT count(*) FROM facts WHERE expires_at IS NOT NULL AND expires_at <= ?", [now_wall]).fetchone()
                expired_count = int(r_exp[0]) if r_exp else 0
                active_count = max(0, total - expired_count)

                clauses = []
                params: list[Any] = []
                if scope:
                    clauses.append("scope = ?")
                    params.append(scope)
                if search:
                    clauses.append("(key LIKE ? OR content LIKE ?)")
                    s_pat = f"%{search}%"
                    params.extend([s_pat, s_pat])

                where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
                sql = (
                    f"SELECT fact_id, scope, key, content, author, provenance, verification_status, revision, created_at, updated_at, expires_at "
                    f"FROM facts {where_sql} ORDER BY updated_at DESC LIMIT ? OFFSET ?"
                )
                params.extend([limit_val, offset_val])
                rows = conn.execute(sql, params).fetchall()

                items = []
                for fid, sc, k, content, author, prov, status, rev, cr_at, up_at, ex_at in rows:
                    cnt_clean, cnt_trunc, _ = truncate_text(str(content or ""), extra_secrets=self._extra_secrets)
                    items.append({
                        "fact_id": str(fid),
                        "scope": str(sc),
                        "key": str(k),
                        "content": cnt_clean,
                        "content_truncated": cnt_trunc,
                        "author": str(author or ""),
                        "provenance": str(prov or "unknown"),
                        "verification_status": str(status or "unknown"),
                        "revision": int(rev) if isinstance(rev, int) else 1,
                        "created_at": float(cr_at) if isinstance(cr_at, (int, float)) else None,
                        "updated_at": float(up_at) if isinstance(up_at, (int, float)) else None,
                        "expires_at": float(ex_at) if isinstance(ex_at, (int, float)) else None,
                        "is_expired": bool(now_wall > float(ex_at)) if isinstance(ex_at, (int, float)) else False,
                    })

                return {
                    "supported": True,
                    "availability": "available" if total > 0 else "empty",
                    "reason": None,
                    "total_rows": total,
                    "verified_count": verified_count,
                    "expired_count": expired_count,
                    "active_count": active_count,
                    "global_revision": None,
                    "revision_note": "Ревизия отслеживается per-fact; глобальной ревизии нет",
                    "items": items,
                    "observed_at": now_wall,
                }
        except sqlite3.Error as exc:
            return {
                "supported": False,
                "availability": "error",
                "reason": f"Ошибка чтения memory_store.sqlite3: {exc}",
                "items": [],
                "total_rows": 0,
                "verified_count": 0,
                "expired_count": 0,
                "active_count": 0,
                "global_revision": None,
                "observed_at": now_wall,
            }

    def read_inbox_summary(
        self,
        *,
        channel: str | None = None,
        recipient: str | None = None,
        limit: int = DEFAULT_PAGE_LIMIT,
    ) -> dict[str, Any]:
        limit_val, _ = self.validate_pagination(limit, 0)
        inbox_path = self.state_dir / "message_board.sqlite3"
        now_wall = time.time()

        if not inbox_path.is_file():
            return {
                "supported": False,
                "availability": "unavailable",
                "reason": "Файл message_board.sqlite3 отсутствует на диске",
                "status_counts": {},
                "items": [],
                "observed_at": now_wall,
            }

        try:
            with closing(_open_readonly_sqlite(inbox_path)) as conn:
                tables = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if "inbox_messages" not in tables:
                    return {
                        "supported": False,
                        "availability": "incompatible_schema",
                        "reason": "В message_board.sqlite3 отсутствует таблица inbox_messages",
                        "status_counts": {},
                        "items": [],
                        "observed_at": now_wall,
                    }

                status_rows = conn.execute("SELECT status, count(*) FROM inbox_messages GROUP BY status").fetchall()
                counts = {str(st): int(c) for st, c in status_rows}

                clauses = []
                params: list[Any] = []
                if channel:
                    clauses.append("channel = ?")
                    params.append(channel)
                if recipient:
                    clauses.append("recipient = ?")
                    params.append(recipient)

                where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
                sql = (
                    f"SELECT msg_id, seq, channel, sender_owner, recipient, task_id, summary, status, created_at "
                    f"FROM inbox_messages {where_sql} ORDER BY created_at DESC LIMIT ?"
                )
                params.append(limit_val)
                rows = conn.execute(sql, params).fetchall()

                items = []
                for mid, s_num, ch, sender, rcpt, tid, summ, st, cr_at in rows:
                    items.append({
                        "msg_id": str(mid),
                        "seq": int(s_num) if isinstance(s_num, int) else None,
                        "channel": str(ch),
                        "sender_owner": _owner_fingerprint(sender),
                        "recipient": str(rcpt),
                        "task_id": _scrub_string(str(tid or ""), extra_secrets=self._extra_secrets) or None,
                        "summary": _scrub_string(str(summ or ""), extra_secrets=self._extra_secrets),
                        "status": str(st),
                        "created_at": float(cr_at) if isinstance(cr_at, (int, float)) else None,
                    })

                total = sum(counts.values())
                return {
                    "supported": True,
                    "availability": "available" if total > 0 else "empty",
                    "reason": None,
                    "status_counts": counts,
                    "total_messages": total,
                    "items": items,
                    "observed_at": now_wall,
                }
        except sqlite3.Error as exc:
            return {
                "supported": False,
                "availability": "error",
                "reason": f"Ошибка чтения message_board.sqlite3: {exc}",
                "status_counts": {},
                "items": [],
                "observed_at": now_wall,
            }

    def read_permissions_page(
        self,
        *,
        status: str | None = None,
        task_id: str | None = None,
        session_id: str | None = None,
        limit: int = DEFAULT_PAGE_LIMIT,
        offset: int = 0,
    ) -> dict[str, Any]:
        limit_val, offset_val = self.validate_pagination(limit, offset)
        db_path = self.state_dir / "tasks.sqlite3"
        now_wall = time.time()

        if not db_path.is_file():
            return {
                "supported": False,
                "availability": "unavailable",
                "reason": "База tasks.sqlite3 отсутствует на диске",
                "items": [],
                "total": 0,
                "observed_at": now_wall,
            }

        try:
            with closing(_open_readonly_sqlite(db_path)) as conn:
                tables = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if "permissions" not in tables:
                    return {
                        "supported": False,
                        "availability": "incompatible_schema",
                        "reason": "Таблица permissions отсутствует в tasks.sqlite3",
                        "items": [],
                        "total": 0,
                        "observed_at": now_wall,
                    }

                clauses = []
                params: list[Any] = []
                if status:
                    clauses.append("status = ?")
                    params.append(status)
                if task_id:
                    clauses.append("task_id = ?")
                    params.append(task_id)
                if session_id:
                    clauses.append("session_id = ?")
                    params.append(session_id)

                where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
                total_row = conn.execute(f"SELECT count(*) FROM permissions {where_sql}", params).fetchone()
                total = int(total_row[0]) if total_row else 0

                sql = (
                    f"SELECT permission_id, owner_key, session_id, turn_id, task_id, request_id, "
                    f"operation, operation_digest, options_json, status, selected_option_id, "
                    f"expires_at, created_at, resolved_at FROM permissions {where_sql} "
                    f"ORDER BY created_at DESC LIMIT ? OFFSET ?"
                )
                params_query = list(params) + [limit_val, offset_val]
                rows = conn.execute(sql, params_query).fetchall()

                items = []
                for pid, o_key, sid, tid, tsk_id, req_id, op, op_dig, opts_raw, st, sel_opt, exp_at, cr_at, res_at in rows:
                    opts_list = []
                    if opts_raw:
                        try:
                            parsed_opts = json.loads(opts_raw)
                            if isinstance(parsed_opts, list):
                                opts_list = parsed_opts
                        except Exception:
                            opts_list = []

                    is_expired = False
                    if st == "pending" and isinstance(exp_at, (int, float)) and now_wall > float(exp_at):
                        is_expired = True

                    items.append({
                        "permission_id": str(pid),
                        "owner_label": _owner_fingerprint(o_key),
                        "session_id": _scrub_string(str(sid or ""), extra_secrets=self._extra_secrets) or None,
                        "turn_id": _scrub_string(str(tid or ""), extra_secrets=self._extra_secrets) or None,
                        "task_id": _scrub_string(str(tsk_id or ""), extra_secrets=self._extra_secrets) or None,
                        "request_id": str(req_id or ""),
                        "operation": _scrub_string(str(op or ""), extra_secrets=self._extra_secrets),
                        "operation_digest": str(op_dig or ""),
                        "options": opts_list,
                        "status": str(st),
                        "selected_option_id": str(sel_opt) if sel_opt else None,
                        "expires_at": float(exp_at) if isinstance(exp_at, (int, float)) else None,
                        "created_at": float(cr_at) if isinstance(cr_at, (int, float)) else None,
                        "resolved_at": float(res_at) if isinstance(res_at, (int, float)) else None,
                        "observed_expired": is_expired,
                    })

                return {
                    "supported": True,
                    "availability": "available" if total > 0 else "empty",
                    "reason": None,
                    "items": items,
                    "total": total,
                    "observed_at": now_wall,
                }
        except sqlite3.Error as exc:
            return {
                "supported": False,
                "availability": "error",
                "reason": f"Ошибка чтения permissions: {exc}",
                "items": [],
                "total": 0,
                "observed_at": now_wall,
            }

    def read_pool_observation(self) -> dict[str, Any]:
        return PoolObservationReader.read_latest_pool(self.state_dir)

    def read_board_feed(
        self,
        *,
        channel: str | None = None,
        limit: int = DEFAULT_PAGE_LIMIT,
    ) -> dict[str, Any]:
        """Read-only projection of board_messages and task_claims from message_board.sqlite3."""
        limit_val, _ = self.validate_pagination(limit, 0)
        db_path = self.state_dir / "message_board.sqlite3"
        now_wall = time.time()
        if not db_path.is_file():
            return {
                "supported": False,
                "availability": "unavailable",
                "reason": "База message_board.sqlite3 отсутствует на диске",
                "channels": {},
                "claims": [],
                "items": [],
                "observed_at": now_wall,
            }
        try:
            with closing(_open_readonly_sqlite(db_path)) as conn:
                tables = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if "board_messages" not in tables:
                    return {
                        "supported": False,
                        "availability": "empty",
                        "reason": "Таблица board_messages ещё не создана",
                        "channels": {},
                        "claims": [],
                        "items": [],
                        "observed_at": now_wall,
                    }
                channels = {
                    str(ch): int(cnt)
                    for ch, cnt in conn.execute(
                        "SELECT channel, COUNT(*) FROM board_messages WHERE expires_at > ? GROUP BY channel ORDER BY channel",
                        (now_wall,),
                    ).fetchall()
                }
                sql = (
                    "SELECT seq, msg_id, channel, sender, role, summary, artifact_path, tags_json, created_at "
                    "FROM board_messages WHERE expires_at > ?"
                )
                params: list[Any] = [now_wall]
                if channel:
                    sql += " AND channel = ?"
                    params.append(channel)
                sql += " ORDER BY seq DESC LIMIT ?"
                params.append(limit_val)
                items = []
                for seq, mid, ch, sender, role, summ, art, raw_tags, cr_at in conn.execute(sql, params).fetchall():
                    tags_list: list[str] = []
                    if isinstance(raw_tags, str) and raw_tags.strip():
                        try:
                            parsed = json.loads(raw_tags)
                            if isinstance(parsed, list):
                                tags_list = [str(x) for x in parsed][:12]
                        except Exception:
                            tags_list = []
                    items.append({
                        "seq": int(seq),
                        "msg_id": str(mid),
                        "channel": str(ch),
                        "sender": _scrub_string(str(sender), extra_secrets=self._extra_secrets),
                        "role": str(role),
                        "summary": _scrub_string(str(summ or ""), extra_secrets=self._extra_secrets),
                        "artifact_path": _scrub_string(str(art or ""), extra_secrets=self._extra_secrets) or None,
                        "tags": tags_list,
                        "created_at": float(cr_at) if isinstance(cr_at, (int, float)) else None,
                    })
                claims = []
                if "task_claims" in tables:
                    for tid, oid, luntil, ftok in conn.execute(
                        "SELECT task_id, owner_id, lease_until, fencing_token FROM task_claims "
                        "WHERE lease_until > ? ORDER BY lease_until DESC LIMIT ?",
                        (now_wall, limit_val),
                    ).fetchall():
                        claims.append({
                            "task_id": _scrub_string(str(tid), extra_secrets=self._extra_secrets),
                            "owner": _scrub_string(str(oid), extra_secrets=self._extra_secrets),
                            "lease_until": float(luntil),
                            "fencing_token": int(ftok),
                        })
                return {
                    "supported": True,
                    "availability": "available" if (items or claims) else "empty",
                    "channels": channels,
                    "claims": claims,
                    "items": items,
                    "observed_at": now_wall,
                }
        except sqlite3.Error as exc:
            return {
                "supported": False,
                "availability": "error",
                "reason": f"Ошибка чтения board_messages: {exc}",
                "channels": {},
                "claims": [],
                "items": [],
                "observed_at": now_wall,
            }

    def read_forum_overview(self, *, limit: int = DEFAULT_PAGE_LIMIT) -> dict[str, Any]:
        """Read-only overview of forum topics, latest posts, and assigned forum tasks."""
        limit_val, _ = self.validate_pagination(limit, 0)
        db_path = self.state_dir / "message_board.sqlite3"
        now_wall = time.time()
        if not db_path.is_file():
            return {"supported": False, "availability": "unavailable", "topics": [], "posts": [], "tasks": [], "observed_at": now_wall}
        try:
            with closing(_open_readonly_sqlite(db_path)) as conn:
                tables = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if not {"forum_topics", "forum_posts"}.issubset(tables):
                    return {"supported": True, "availability": "empty", "topics": [], "posts": [], "tasks": [], "observed_at": now_wall}
                topics = [
                    {"project": str(p), "topic": str(t), "title": _scrub_string(str(ttl or ""), extra_secrets=self._extra_secrets), "state": str(st)}
                    for p, t, ttl, st in conn.execute("SELECT project, topic, title, state FROM forum_topics ORDER BY rowid DESC LIMIT ?", (limit_val,)).fetchall()
                ]
                posts = [
                    {
                        "seq": int(seq),
                        "project": str(p),
                        "topic": str(t),
                        "author": _scrub_string(str(auth), extra_secrets=self._extra_secrets),
                        "kind": str(kind),
                        "text": _scrub_string(str(txt or ""), extra_secrets=self._extra_secrets),
                        "created_at": float(cr) if isinstance(cr, (int, float)) else None,
                    }
                    for seq, p, t, auth, kind, txt, cr in conn.execute(
                        "SELECT seq, project, topic, author, kind, text, created FROM forum_posts ORDER BY seq DESC LIMIT ?",
                        (limit_val,),
                    ).fetchall()
                ]
                ftasks = []
                if "forum_tasks" in tables:
                    for p, t, tid, res, assg, st in conn.execute(
                        "SELECT project, topic, task, resource, assignee, state FROM forum_tasks ORDER BY latest DESC LIMIT ?",
                        (limit_val,),
                    ).fetchall():
                        ftasks.append({
                            "project": str(p), "topic": str(t), "task": str(tid),
                            "resource": _scrub_string(str(res or ""), extra_secrets=self._extra_secrets),
                            "assignee": _scrub_string(str(assg or ""), extra_secrets=self._extra_secrets),
                            "state": str(st),
                        })
                avail = "available" if (topics or posts or ftasks) else "empty"
                return {"supported": True, "availability": avail, "topics": topics, "posts": posts, "tasks": ftasks, "observed_at": now_wall}
        except sqlite3.Error as exc:
            return {"supported": False, "availability": "error", "reason": str(exc), "topics": [], "posts": [], "tasks": [], "observed_at": now_wall}

    def read_stage_kits(self, *, limit: int = DEFAULT_PAGE_LIMIT) -> dict[str, Any]:
        """Read-only snapshot of stage_kits.sqlite3 assignments and recent events."""
        limit_val, _ = self.validate_pagination(limit, 0)
        db_path = self.state_dir / "stage_kits.sqlite3"
        now_wall = time.time()
        if not db_path.is_file():
            return {"supported": False, "availability": "unavailable", "assignments": [], "events": [], "observed_at": now_wall}
        try:
            with closing(_open_readonly_sqlite(db_path)) as conn:
                tables = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if "stage_assignments" not in tables:
                    return {"supported": True, "availability": "empty", "assignments": [], "events": [], "observed_at": now_wall}
                assigns = [
                    {
                        "agent_id": str(a), "task_id": str(tid), "kit": str(kit),
                        "rev": int(rev), "assigned_by": _scrub_string(str(by), extra_secrets=self._extra_secrets),
                        "updated_at": float(upd), "expires_at": float(exp),
                    }
                    for a, tid, kit, rev, by, upd, exp in conn.execute(
                        "SELECT agent_id, task_id, kit, rev, assigned_by, updated_at, expires_at FROM stage_assignments ORDER BY updated_at DESC LIMIT ?",
                        (limit_val,),
                    ).fetchall()
                ]
                events = []
                if "stage_events" in tables:
                    for eid, a, tid, kit, rev, act, cr in conn.execute(
                        "SELECT event_id, agent_id, task_id, kit, rev, actor, created_at FROM stage_events ORDER BY event_id DESC LIMIT ?",
                        (limit_val,),
                    ).fetchall():
                        events.append({"event_id": int(eid), "agent_id": str(a), "task_id": str(tid), "kit": str(kit), "rev": int(rev), "actor": str(act), "created_at": float(cr)})
                return {"supported": True, "availability": "available" if (assigns or events) else "empty", "assignments": assigns, "events": events, "observed_at": now_wall}
        except sqlite3.Error as exc:
            return {"supported": False, "availability": "error", "reason": str(exc), "assignments": [], "events": [], "observed_at": now_wall}

    def read_worktree_diffs(self) -> dict[str, Any]:
        """Bounded read-only diff summary across active .worktrees/* folders in workspace."""
        import subprocess

        now_wall = time.time()
        wt_root = self.workspace / ".worktrees"
        try:
            if _is_link_or_reparse(wt_root):
                return {
                    "supported": True,
                    "availability": "available",
                    "worktrees": [{"name": ".worktrees", "status": "untrusted worktree: git not run", "diff_stat": ""}],
                    "observed_at": now_wall,
                }
            if not wt_root.is_dir():
                return {"supported": True, "availability": "empty", "worktrees": [], "observed_at": now_wall}
            entries = sorted(wt_root.iterdir())
        except OSError:
            return {"supported": True, "availability": "empty", "worktrees": [], "observed_at": now_wall}
        items: list[dict[str, Any]] = []
        trusted = _trusted_worktree_root(self.workspace)
        for entry in entries:
            if len(items) >= 24:
                break
            safe_name = _scrub_string(entry.name, extra_secrets=self._extra_secrets)
            if _is_link_or_reparse(entry):
                items.append({"name": safe_name, "status": "untrusted worktree: git not run", "diff_stat": ""})
                continue
            try:
                if not entry.is_dir():
                    continue
            except OSError:
                continue
            status_txt = ""
            diff_stat = ""
            if not _worktree_is_trusted(entry, wt_root, trusted):
                items.append({"name": safe_name, "status": "untrusted worktree: git not run", "diff_stat": ""})
                continue
            try:
                st = subprocess.run(
                    ["git", *_GIT_FLAGS, "-C", str(entry), "status", "--short"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=3,
                    check=False,
                    env=_git_env(),
                )
                df = subprocess.run(
                    ["git", *_GIT_FLAGS, "-C", str(entry), "diff", "--stat", "--no-ext-diff", "--no-textconv"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=3,
                    check=False,
                    env=_git_env(),
                )
                if st.returncode or df.returncode:
                    raise RuntimeError("git read failed")
                status_txt = _scrub_string((st.stdout or "").strip(), extra_secrets=self._extra_secrets)[:1024]
                diff_stat = _scrub_string((df.stdout or "").strip(), extra_secrets=self._extra_secrets)[:1024]
            except Exception:
                status_txt = "git status or diff unavailable"
            items.append({"name": safe_name, "status": status_txt, "diff_stat": diff_stat})
        return {"supported": True, "availability": "available" if items else "empty", "worktrees": items, "observed_at": now_wall}
