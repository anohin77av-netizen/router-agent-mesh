"""Git policy for supervisor-owned repositories and registered worktrees."""
from __future__ import annotations

import os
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
    return [git_binary(), *_GIT_FLAGS, "--literal-pathspecs", "-C", str(root),
            f"--git-dir={gitdir}", f"--work-tree={root}", command, *flags, *args]
