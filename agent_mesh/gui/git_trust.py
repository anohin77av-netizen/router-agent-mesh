"""Fail-closed Git worktree trust validation helpers for GUI observer."""
from __future__ import annotations

import os
from pathlib import Path
import re
import stat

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
