"""Shared multi-workspace allowlist reader for router-agent-mesh.

Reads the same user-editable ``allowed_roots.json`` file managed by
``router_v6/scripts/allowed_roots.py`` plus ``ADDITIONAL_PROJECT_ROOTS``.
With explicit opt-in, also allows a parent ``Projects`` directory
containing the primary workspace root.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

DEFAULT_ALLOWED_ROOTS_FILE = (
    Path(os.getenv("LOCALAPPDATA") or (Path.home() / ".config"))
    / "router_v6"
    / "allowed_roots.json"
)


def is_forbidden_system_root(path: Path) -> bool:
    """Reject filesystem roots and OS system directories (matching router_v6)."""
    try:
        resolved = path.expanduser().resolve()
    except (OSError, RuntimeError, ValueError):
        return True
    if resolved == resolved.parent:
        return True
    low = str(resolved).rstrip("\\/").lower()
    if os.name == "nt":
        prefix_blocked = (
            os.getenv("WINDIR", r"C:\Windows"),
            os.getenv("ProgramFiles", r"C:\Program Files"),
            os.getenv("ProgramFiles(x86)", r"C:\Program Files (x86)"),
            os.getenv("ProgramData", r"C:\ProgramData"),
        )
        for root_str in prefix_blocked:
            norm = root_str.rstrip("\\/").lower()
            if norm and (low == norm or low.startswith(norm + "\\")):
                return True
        users_root = (os.getenv("SystemDrive", "C:").rstrip("\\/") + "\\users").lower()
        if low == users_root:
            return True
    else:
        posix_blocked = (
            "/etc",
            "/usr",
            "/bin",
            "/sbin",
            "/lib",
            "/lib64",
            "/var",
            "/proc",
            "/sys",
            "/dev",
            "/boot",
            "/root",
        )
        for root_str in posix_blocked:
            if low == root_str or low.startswith(root_str + "/"):
                return True
    return False


def get_allowed_roots_file() -> Path:
    override = os.getenv("ROUTER_ALLOWED_ROOTS_FILE", "").strip()
    return Path(override) if override else DEFAULT_ALLOWED_ROOTS_FILE


def load_allowed_roots_file(path: Path | None = None) -> tuple[Path, ...]:
    """Load persisted allowed directories; skipped during pytest unless env-overridden."""
    explicit_env = os.getenv("ROUTER_ALLOWED_ROOTS_FILE", "").strip()
    if path is None and not explicit_env and os.getenv("PYTEST_CURRENT_TEST"):
        return ()
    target = path if path is not None else get_allowed_roots_file()
    try:
        if not target.is_file():
            return ()
        raw_text = target.read_text(encoding="utf-8-sig").strip()
    except (OSError, UnicodeError):
        return ()
    if not raw_text:
        return ()
    entries: list[str] = []
    try:
        parsed = json.loads(raw_text)
        if isinstance(parsed, dict) and isinstance(parsed.get("allowed_roots"), list):
            entries = [str(x).strip() for x in parsed["allowed_roots"] if isinstance(x, str) and x.strip()]
        elif isinstance(parsed, list):
            entries = [str(x).strip() for x in parsed if isinstance(x, str) and x.strip()]
    except (ValueError, RecursionError):
        if raw_text.startswith(("[", "{", '"')):
            return ()
        entries = [
            ln.strip() for ln in raw_text.splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
    roots: list[Path] = []
    for item in entries:
        try:
            resolved = Path(item).expanduser().resolve()
        except (OSError, RuntimeError, ValueError):
            continue
        if is_forbidden_system_root(resolved):
            continue
        if resolved.is_dir() and resolved not in roots:
            roots.append(resolved)
    return tuple(roots)


def resolve_extra_allowed_roots(primary_root: Path, *, explicit_env_only: bool = False) -> tuple[Path, ...]:
    """Return additional allowed workspace roots excluding ``primary_root``."""
    primary = primary_root.resolve()
    extras: list[Path] = []
    env_present = "ADDITIONAL_PROJECT_ROOTS" in os.environ
    env_val = os.getenv("ADDITIONAL_PROJECT_ROOTS", "")
    for raw in env_val.split(os.pathsep):
        clean = raw.strip()
        if not clean:
            continue
        try:
            extra = Path(clean).expanduser().resolve()
        except (OSError, RuntimeError, ValueError):
            continue
        if is_forbidden_system_root(extra):
            continue
        if extra.is_dir() and extra != primary and extra not in extras:
            extras.append(extra)
    if explicit_env_only:
        return tuple(extras)
    for extra in load_allowed_roots_file():
        if extra != primary and extra not in extras:
            extras.append(extra)
    if (
        os.getenv("ROUTER_ENABLE_DEFAULT_PROJECTS_ROOT") == "1"
        and os.getenv("ROUTER_DISABLE_DEFAULT_PROJECTS_ROOT") != "1"
        and not (env_present and env_val.strip() == "")
        and primary.parent.name.lower() == "projects"
        and primary.parent.is_dir()
        and not is_forbidden_system_root(primary.parent)
        and primary.parent != primary
        and primary.parent not in extras
    ):
        extras.append(primary.parent)
    return tuple(extras)
