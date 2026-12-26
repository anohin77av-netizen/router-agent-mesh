"""Git policy for supervisor-owned repositories and registered worktrees."""
from __future__ import annotations

import os
import subprocess
from functools import lru_cache
from pathlib import Path

from .gui.git_trust import (
    _GIT_FLAGS,
    _git_env,
    _git_marker,
    _has_unsafe_git_config,
    _is_link_or_reparse,
    _is_unsafe_git_pointer,
    _worktree_is_trusted,
)


def git_env() -> dict[str, str]:
    return {**_git_env(), "GIT_NO_LAZY_FETCH": "1", "GIT_NO_REPLACE_OBJECTS": "1"}


def git_binary() -> str:
    # Search only absolute operator PATH entries, never the agent's current directory.
    for folder in os.get_exec_path():
        if os.path.isabs(folder):
            candidate = Path(folder) / ("git.exe" if os.name == "nt" else "git")
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return str(candidate)
    raise FileNotFoundError("Git unavailable on trusted PATH")


_USER_SETTINGS = (("core.excludesFile", "path"), ("core.autocrlf", None), ("core.eol", None))


def _user_config_env(home: str, profile: str, xdg: str, scope: str) -> dict[str, str]:
    env: dict[str, str] = {
        "PATH": os.environ.get("PATH", ""),
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_TERMINAL_PROMPT": "0",
        "LC_ALL": "C",
    }
    if scope == "--global":
        env["GIT_CONFIG_NOSYSTEM"] = "1"
    elif scope == "--system":
        env["GIT_CONFIG_GLOBAL"] = os.devnull
    for key in ("SYSTEMROOT", "WINDIR", "PROGRAMDATA"):
        val = os.environ.get(key)
        if val:
            env[key] = val
    if not home:
        for key in ("HOMEDRIVE", "HOMEPATH"):
            val = os.environ.get(key)
            if val:
                env[key] = val
    if home:
        env["HOME"] = home
    if profile:
        env["USERPROFILE"] = profile
    if xdg:
        env["XDG_CONFIG_HOME"] = xdg
    return env


@lru_cache(maxsize=8)
def _user_flags(home: str, profile: str, xdg: str) -> tuple[str, ...]:
    """The few operator settings that only describe files. Reading them runs nothing.

    Without them git ignores the operator's global ignore rules (which often cover secrets) and
    rewrites line endings. Everything else in the global and system configuration stays unused."""
    flags: list[str] = []
    for key, kind in _USER_SETTINGS:
        value = ""
        for scope in ("--global", "--system"):
            args = [git_binary(), *_GIT_FLAGS, "config", scope, "--includes"]
            args += [f"--type={kind}"] if kind else []
            try:
                proc = subprocess.run(
                    [*args, "--get", key], capture_output=True, text=True, timeout=5, check=False,
                    env=_user_config_env(home, profile, xdg, scope),
                    cwd=os.path.abspath(os.sep), stdin=subprocess.DEVNULL,
                )
            except (OSError, subprocess.SubprocessError):
                continue
            value = proc.stdout.strip() if proc.returncode == 0 else ""
            if value:
                break
        if not value and key == "core.excludesFile":
            base = xdg or (os.path.join(home, ".config") if home else "")
            default = os.path.join(base, "git", "ignore") if base else ""
            value = default if default and os.path.isfile(default) else ""
        if value:
            flags += ["-c", f"{key}={value}"]
    return tuple(flags)


def user_flags() -> tuple[str, ...]:
    home = os.environ.get("HOME", "")
    profile = os.environ.get("USERPROFILE", "")
    return _user_flags(home or profile, profile, os.environ.get("XDG_CONFIG_HOME", ""))


def linked_gitdir(entry: Path, trusted: Path | None = None) -> Path:
    """Bind the pointer to a known registry, including a reverse registration."""
    if trusted is None:
        if entry.parent.name != ".worktrees":
            raise ValueError("Missing worktree registry")
        trusted = entry.parent.parent / ".git" / "worktrees"
    if (_is_link_or_reparse(trusted.parent) or _is_link_or_reparse(trusted)
            or not _worktree_is_trusted(entry, entry.parent, trusted)):
        raise ValueError("Untrusted worktree registration or configuration")
    raw = _git_marker(entry / ".git")
    if not raw.startswith("gitdir: ") or _is_unsafe_git_pointer(raw[8:].strip()):
        raise ValueError("Invalid worktree pointer")
    # Use the supervisor's metadata path, never pass the pointer to Git for discovery.
    gitdir = trusted / Path(raw[8:].strip()).name
    back = _git_marker(gitdir / "gitdir")
    if (_is_link_or_reparse(gitdir) or _is_unsafe_git_pointer(back)
            or (gitdir / back).resolve(strict=True) != entry / ".git"
            or _has_unsafe_git_config(trusted.parent, gitdir)):
        raise ValueError("Worktree registration changed")
    return gitdir


def git_command(root: Path, command: str, *args: str, registry: Path | None = None) -> list[str]:
    if _is_link_or_reparse(root) or root.absolute() != root.resolve(strict=True):
        raise ValueError("Linked root")
    root = root.resolve(strict=True)
    marker = root / ".git"
    if _is_link_or_reparse(marker):
        raise ValueError("Invalid Git marker")
    if registry is not None or root.parent.name == ".worktrees" or marker.is_file():
        gitdir = linked_gitdir(root, registry)
    else:
        gitdir = marker
        if (not marker.is_dir()
                or (marker / "commondir").exists() or _is_link_or_reparse(marker / "commondir")
                or _has_unsafe_git_config(marker, marker)):
            raise ValueError("Untrusted Git directory or configuration")
    flags: list[str] = []
    if command in {"diff", "show"}:
        flags.extend(["--no-ext-diff", "--no-textconv"])
    if command in {"diff", "status", "show"}:
        flags.append("--ignore-submodules=all")
    return [git_binary(), *_GIT_FLAGS, *user_flags(), "--literal-pathspecs", "-C", str(root),
            f"--git-dir={gitdir}", f"--work-tree={root}", command, *flags, *args]
