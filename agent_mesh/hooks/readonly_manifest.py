"""Bounded read-only evidence. No Git invocation, discovery or ignore rules."""
from __future__ import annotations

import hashlib
import math
import os
import stat
import time
from pathlib import Path

from ..gui.git_trust import _is_link_or_reparse
from ..safe_git import linked_gitdir

Snapshot = tuple[str, str, tuple[tuple[str, str], ...], str]
MAX_ENTRIES = 150_000
MAX_SECONDS = 12.0
MAX_HASH_BYTES = 256 * 1024 * 1024
_REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


def _read_checked(path: Path, info: os.stat_result) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(info, opened):
            raise ValueError("File replaced")
        data = stream.read(info.st_size + 1)
        if len(data) != info.st_size or os.fstat(stream.fileno()).st_mtime_ns != info.st_mtime_ns:
            raise ValueError("File changed")
        return data


def snapshot(worktree_path: str) -> Snapshot | None:
    budget = MAX_SECONDS
    if not math.isfinite(budget) or budget <= 0:
        return None
    end = time.monotonic() + budget
    rows: dict[str, str] = {}
    remaining = MAX_HASH_BYTES
    try:
        root = Path(worktree_path).absolute()
        if root.resolve(strict=True) != root or not root.is_dir():
            return None
        stack = [(root, "")]
        head_ref = ""
        marker = root / ".git"
        if _is_link_or_reparse(marker):
            return None
        if marker.is_file() or root.parent.name == ".worktrees":
            private = linked_gitdir(root)
            stack.append((private, ".git/worktree"))
            common = private.parent.parent
            for name in ("config", "hooks", "info", "refs", "packed-refs"):
                item = common / name
                try:
                    item.lstat()
                except FileNotFoundError:
                    continue
                stack.append((item, ".git/" + name))
        while stack:
            path, rel = stack.pop()
            if time.monotonic() >= end or len(rows) >= MAX_ENTRIES:
                return None
            info = path.lstat()
            mode = info.st_mode
            token = f"{mode}:{info.st_dev}:{info.st_ino}"
            if stat.S_ISLNK(mode) or getattr(info, "st_file_attributes", 0) & _REPARSE:
                if not rel:
                    return None
                token += f":link:{info.st_size}:{info.st_mtime_ns}:{info.st_ctime_ns}"
                if stat.S_ISLNK(mode):
                    token += ":" + os.readlink(path)
            elif stat.S_ISDIR(mode):
                with os.scandir(path) as entries:
                    for entry in entries:
                        if len(stack) + len(rows) >= MAX_ENTRIES or time.monotonic() >= end:
                            return None
                        stack.append((Path(entry.path), rel + "/" + entry.name if rel else entry.name))
            else:
                token += f":{info.st_size}:{info.st_mtime_ns}:{info.st_ctime_ns}"
                critical = (path.name.startswith(".env") or rel == ".git" or
                            (rel.startswith(".git/") and not rel.startswith((".git/objects/", ".git/logs/"))))
                if stat.S_ISREG(mode) and (critical or (not rel.startswith(".git/") and info.st_size <= 2_097_152)):
                    if info.st_size > min(remaining, 16_777_216):
                        return None
                    remaining -= info.st_size
                    data = _read_checked(path, info)
                    token += ":" + hashlib.sha256(data).hexdigest()
                    if rel in {".git/HEAD", ".git/worktree/HEAD"} and data.startswith(b"ref: "):
                        head_ref = ".git/" + os.fsdecode(data[5:].strip())
            rows[rel] = token
        if time.monotonic() >= end:
            return None
        items = tuple(sorted(rows.items()))
        refs = tuple(row for row in items if row[0] in {".git/HEAD", ".git/worktree/HEAD", head_ref})
        head = hashlib.sha256(repr(refs).encode("utf-8", "surrogatepass")).hexdigest()
        return (str(root), "manifest-v1", items, head) if time.monotonic() < end else None
    except (OSError, ValueError, RuntimeError, OverflowError):
        return None
