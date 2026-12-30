"""Bounded read-only evidence. Strict manifest uses no Git; trusted fast mode uses safe_git."""
from __future__ import annotations

import hashlib
import math
import os
import re
import stat
import struct
import subprocess
import time
from pathlib import Path

from .. import safe_git
from ..gui.git_trust import _is_link_or_reparse
from ..safe_git import linked_gitdir

Snapshot = tuple[str, str, tuple[tuple[str, str], ...], str]
MAX_ENTRIES = 150_000
MAX_SECONDS = 12.0
MAX_HASH_BYTES = 256 * 1024 * 1024
_MAX_CRITICAL_FILE_BYTES = 16_777_216
_MAX_WORKTREE_FILE_BYTES = 2_097_152
_MAX_STATUS_BYTES = 16_777_216
_REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
_HEAD_OID_RE = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")


_DEPENDENCY_DIRS = frozenset({"node_modules", ".venv", "venv", "__pypackages__"})
MAX_DEPENDENCY_HASH_BYTES = 64 * 1024 * 1024
# The router spills oversized tool answers here itself (TTL 30 min), also during read-only calls.
_ANSWER_SPILL_RE = re.compile(r"scratch/artifacts/[0-9a-f]{32}(?:\.meta)?\.json")
# Router semantic index SQLite files updated during read-only `sem:` searches.
_SEMANTIC_INDEX_RE = re.compile(r"data/code_index\.db(?:-(?:wal|shm|journal))?")


_INDEX_EXTENSIONS = frozenset({b"TREE", b"REUC", b"link", b"UNTR", b"FSMN", b"EOIE", b"IEOT", b"sdir"})
_SEMANTIC_INDEX_EXTENSIONS = frozenset({b"REUC", b"link", b"sdir"})


def _read_varint_v4(data: bytes, pos: int, limit: int) -> tuple[int, int] | None:
    if pos >= limit:
        return None
    b = data[pos]
    pos += 1
    val = b & 0x7F
    while b & 0x80:
        if pos >= limit:
            return None
        val += 1
        b = data[pos]
        pos += 1
        val = (val << 7) + (b & 0x7F)
    return val, pos


def _semantic_git_index_digest(data: bytes) -> str | None:
    """Hash semantic Git index v2/v3/v4 entries (stage, flags, mode, oid, path), ignoring stat cache.

    Includes assume-valid (0x8000), v3+ extended flags (skip-worktree / intent-to-add),
    and non-cache semantic extensions (REUC/link/sdir).
    Returns None (fail-closed -> caller falls back to full raw bytes + metadata)
    for unsupported versions, invalid checksums, or malformed structures.
    """
    n = len(data)
    if n < 32 or data[:4] != b"DIRC":
        return None
    version, count = struct.unpack_from(">II", data, 4)
    if version not in (2, 3, 4):
        return None
    if hashlib.sha1(data[:-20]).digest() == data[-20:]:
        oid_len = 20
        limit = n - 20
    elif n >= 44 and hashlib.sha256(data[:-32]).digest() == data[-32:]:
        oid_len = 32
        limit = n - 32
    else:
        return None

    pos = 12
    prev_path = b""
    entries: list[tuple[int, int, int, int, str, bytes]] = []
    fixed_base = 40 + oid_len  # 10*4 stat/mode/uid/gid/size + oid
    for _ in range(count):
        entry_start = pos
        if pos + fixed_base + 2 > limit:
            return None
        mode = struct.unpack_from(">I", data, pos + 24)[0]
        oid_pos = pos + 40
        oid_hex = data[oid_pos : oid_pos + oid_len].hex()
        flags = struct.unpack_from(">H", data, oid_pos + oid_len)[0]
        assume_valid = (flags >> 15) & 0x1
        stage = (flags >> 12) & 0x3
        extended = bool(flags & 0x4000) and version >= 3
        ext_flags = 0
        pos = oid_pos + oid_len + 2
        if extended:
            if pos + 2 > limit:
                return None
            ext_flags = struct.unpack_from(">H", data, pos)[0]
            pos += 2
        if version == 4:
            decoded = _read_varint_v4(data, pos, limit)
            if decoded is None:
                return None
            strip_len, pos = decoded
            if strip_len > len(prev_path):
                return None
            nul = data.find(b"\x00", pos, limit)
            if nul == -1:
                return None
            suffix = data[pos:nul]
            path_bytes = prev_path[: len(prev_path) - strip_len] + suffix
            pos = nul + 1
            prev_path = path_bytes
        else:
            nul = data.find(b"\x00", pos, limit)
            if nul == -1:
                return None
            path_bytes = data[pos:nul]
            header_and_path = (pos - entry_start) + len(path_bytes)
            padded_len = (header_and_path + 8) & ~7
            pos = entry_start + padded_len
            if pos > limit:
                return None
        entries.append((stage, assume_valid, ext_flags, mode, oid_hex, path_bytes))

    # Validate any trailing index extension headers strictly (fail-closed on unknown corruption).
    semantic_exts: list[tuple[bytes, bytes]] = []
    while pos < limit:
        if pos + 8 > limit:
            return None
        ext_sig = data[pos : pos + 4]
        ext_size = struct.unpack_from(">I", data, pos + 4)[0]
        payload_start = pos + 8
        pos = payload_start + ext_size
        if pos > limit or (ext_sig not in _INDEX_EXTENSIONS and not ext_sig.isupper()):
            return None
        if ext_sig in _SEMANTIC_INDEX_EXTENSIONS:
            semantic_exts.append((ext_sig, data[payload_start:pos]))

    h = hashlib.sha256()
    for stage, assume_valid, ext_flags, mode, oid_hex, path_bytes in sorted(
        entries, key=lambda e: (e[5], e[0], e[1], e[2], e[3], e[4])
    ):
        h.update(f"{stage}:{assume_valid}:{ext_flags}:{mode}:{oid_hex}:".encode("ascii"))
        h.update(path_bytes)
        h.update(b"\x00")
    for ext_sig, ext_payload in sorted(semantic_exts, key=lambda item: item[0]):
        h.update(b"\x01")
        h.update(ext_sig)
        h.update(struct.pack(">I", len(ext_payload)))
        h.update(ext_payload)
    return h.hexdigest()


def _is_answer_spill(entry: os.DirEntry[str], rel: str) -> bool:
    """Match only regular files with a generated name; links and anything else stay guarded."""
    if _ANSWER_SPILL_RE.fullmatch(rel) is None:
        return False
    try:
        info = Path(entry.path).lstat()
    except FileNotFoundError:
        return True  # Expired answer removed by the router between listing and lstat.
    return stat.S_ISREG(info.st_mode) and not _is_link_or_reparse_stat(info)


def _is_volatile_tool_cache(entry: os.DirEntry[str], rel: str) -> bool:
    """Exclude router-owned volatile read-only caches while keeping links/reparse points guarded."""
    if rel == ".ruff_cache":
        try:
            info = Path(entry.path).lstat()
        except FileNotFoundError:
            return True
        return stat.S_ISDIR(info.st_mode) and not _is_link_or_reparse_stat(info)
    if _SEMANTIC_INDEX_RE.fullmatch(rel) is not None:
        try:
            info = Path(entry.path).lstat()
        except FileNotFoundError:
            return True
        return stat.S_ISREG(info.st_mode) and not _is_link_or_reparse_stat(info)
    return False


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


def _is_link_or_reparse_stat(info: os.stat_result) -> bool:
    return bool(stat.S_ISLNK(info.st_mode) or (getattr(info, "st_file_attributes", 0) & _REPARSE))


def _link_token(path: Path, info: os.stat_result) -> str:
    mode = info.st_mode
    token = f"{mode}:{info.st_dev}:{info.st_ino}:link:{info.st_size}:{info.st_mtime_ns}:{info.st_ctime_ns}"
    if stat.S_ISLNK(mode):
        token += ":" + os.readlink(path)
    return token


def _meta_token(info: os.stat_result) -> str:
    return f"{info.st_mode}:{info.st_dev}:{info.st_ino}:{info.st_size}:{info.st_mtime_ns}:{info.st_ctime_ns}"


def _dir_token(info: os.stat_result) -> str:
    return f"{info.st_mode}:{info.st_dev}:{info.st_ino}"


def _safe_rel_parts(rel: str) -> list[str] | None:
    if not rel or "\x00" in rel or rel.startswith("/") or _DRIVE_PREFIX_RE.match(rel):
        return None
    parts = rel.split("/")
    if any(part in ("", ".", "..") for part in parts):
        return None
    return parts


def _parse_head_ref(data: bytes) -> str | None:
    """Return validated '.git/refs/...' relative ref path, '' if detached, or None if unsafe."""
    if not data.startswith(b"ref: "):
        return ""
    raw_ref = os.fsdecode(data[5:].strip())
    if not raw_ref or "\x00" in raw_ref or "\\" in raw_ref or ":" in raw_ref or raw_ref.startswith("/"):
        return None
    parts = raw_ref.split("/")
    if len(parts) < 2 or parts[0] != "refs" or any(part in ("", ".", "..") for part in parts):
        return None
    return ".git/" + raw_ref


def snapshot(worktree_path: str) -> Snapshot | None:
    budget = MAX_SECONDS
    if not math.isfinite(budget) or budget <= 0:
        return None
    end = time.monotonic() + budget
    rows: dict[str, str] = {}
    remaining = MAX_HASH_BYTES
    dependency_remaining = MAX_DEPENDENCY_HASH_BYTES
    try:
        root = Path(worktree_path).absolute()
        if root.resolve(strict=True) != root or not root.is_dir():
            return None
        stack = [(root, "")]
        head_ref = ""
        marker = root / ".git"
        if _is_link_or_reparse(marker):
            return None
        is_linked = marker.is_file() or root.parent.name == ".worktrees"
        is_root_git = (not is_linked) and marker.is_dir()
        if is_linked:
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
            if _is_link_or_reparse_stat(info):
                if not rel:
                    return None
                token += f":link:{info.st_size}:{info.st_mtime_ns}:{info.st_ctime_ns}"
                if stat.S_ISLNK(mode):
                    token += ":" + os.readlink(path)
            elif stat.S_ISDIR(mode):
                with os.scandir(path) as entries:
                    for entry in entries:
                        child_rel = rel + "/" + entry.name if rel else entry.name
                        if is_root_git and child_rel in {".worktrees", ".git/worktrees"}:
                            entry_info = Path(entry.path).lstat()
                            if (
                                stat.S_ISDIR(entry_info.st_mode)
                                and not (getattr(entry_info, "st_file_attributes", 0) & _REPARSE)
                                and not stat.S_ISLNK(entry_info.st_mode)
                            ):
                                continue
                        if _is_answer_spill(entry, child_rel) or _is_volatile_tool_cache(entry, child_rel):
                            continue
                        if len(stack) + len(rows) >= MAX_ENTRIES or time.monotonic() >= end:
                            return None
                        stack.append((Path(entry.path), child_rel))
            else:
                token += f":{info.st_size}:{info.st_mtime_ns}:{info.st_ctime_ns}"
                critical = (path.name.startswith(".env") or rel == ".git" or
                            (rel.startswith(".git/") and not rel.startswith((".git/objects/", ".git/logs/"))))
                if stat.S_ISREG(mode) and (critical or (not rel.startswith(".git/") and info.st_size <= _MAX_WORKTREE_FILE_BYTES)):
                    dependency = not critical and not _DEPENDENCY_DIRS.isdisjoint(rel.split("/")[:-1])
                    data = None
                    if dependency:
                        # Installed packages have their own budget; beyond it only metadata is compared,
                        # so a large environment does not make every read-only task fail.
                        if info.st_size <= min(dependency_remaining, _MAX_CRITICAL_FILE_BYTES):
                            dependency_remaining -= info.st_size
                            data = _read_checked(path, info)
                    else:
                        if info.st_size > min(remaining, _MAX_CRITICAL_FILE_BYTES):
                            return None
                        remaining -= info.st_size
                        data = _read_checked(path, info)
                    if data is not None:
                        if rel in {".git/index", ".git/worktree/index"}:
                            sem = _semantic_git_index_digest(data)
                            if sem is not None:
                                token = f"git-index-v1:{sem}"
                            else:
                                token += ":" + hashlib.sha256(data).hexdigest()
                        else:
                            token += ":" + hashlib.sha256(data).hexdigest()
                        if rel in {".git/HEAD", ".git/worktree/HEAD"} and data.startswith(b"ref: "):
                            head_ref = ".git/" + os.fsdecode(data[5:].strip())
            rows[rel] = token
        if time.monotonic() >= end:
            return None
        items = tuple(sorted(rows.items()))
        refs = tuple(
            row for row in items
            if row[0] in {".git/HEAD", ".git/worktree/HEAD", ".git/packed-refs", head_ref}
        )
        head = hashlib.sha256(repr(refs).encode("utf-8", "surrogatepass")).hexdigest()
        return (str(root), "manifest-v1", items, head) if time.monotonic() < end else None
    except (OSError, ValueError, RuntimeError, OverflowError):
        return None


def snapshot_critical(root: Path, *, end: float, remaining: int) -> tuple[dict[str, str], str] | None:
    """Hash critical Git metadata and root-level .env* entries without following symlinks/reparse points."""
    try:
        if time.monotonic() >= end or remaining < 0:
            return None
        if _is_link_or_reparse(root) or not root.is_dir():
            return None
        git_dir = root / ".git"
        if _is_link_or_reparse(git_dir) or not git_dir.is_dir():
            return None
        rows: dict[str, str] = {}
        head_ref = ""

        def _record_regular(path: Path, info: os.stat_result, rel: str = "") -> tuple[str, bytes] | None:
            nonlocal remaining
            if info.st_size > min(remaining, _MAX_CRITICAL_FILE_BYTES):
                return None
            remaining -= info.st_size
            data = _read_checked(path, info)
            if rel in {".git/index", ".git/worktree/index"}:
                sem = _semantic_git_index_digest(data)
                if sem is not None:
                    return f"git-index-v1:{sem}", data
            return f"{_meta_token(info)}:{hashlib.sha256(data).hexdigest()}", data

        def _record_direct_file(rel: str, path: Path) -> bytes | None:
            if time.monotonic() >= end or len(rows) >= MAX_ENTRIES:
                raise ValueError("Budget or entry limit exceeded")
            try:
                info = path.lstat()
            except FileNotFoundError:
                rows[rel] = "missing"
                return None
            if _is_link_or_reparse_stat(info):
                raise ValueError("Critical path is symlink or reparse point")
            if stat.S_ISDIR(info.st_mode):
                rows[rel] = _dir_token(info)
                return None
            if stat.S_ISREG(info.st_mode):
                recorded = _record_regular(path, info, rel)
                if recorded is None:
                    raise ValueError("Critical file size limit exceeded")
                token, data = recorded
                rows[rel] = token
                return data
            rows[rel] = _meta_token(info)
            return None

        head_data = _record_direct_file(".git/HEAD", git_dir / "HEAD")
        if head_data is not None:
            parsed_ref = _parse_head_ref(head_data)
            if parsed_ref is None:
                return None
            head_ref = parsed_ref

        if _is_link_or_reparse(git_dir / "refs"):
            return None
        if head_ref:
            ref_parts = head_ref.split("/")[1:]
            cur: Path | None = git_dir
            cur_info: os.stat_result | None = None
            for part in ref_parts:
                assert cur is not None
                cur = cur / part
                try:
                    cur_info = cur.lstat()
                except FileNotFoundError:
                    rows[head_ref] = "missing"
                    cur = None
                    cur_info = None
                    break
                if _is_link_or_reparse_stat(cur_info):
                    return None
            if cur is not None and cur_info is not None:
                if stat.S_ISDIR(cur_info.st_mode):
                    rows[head_ref] = _dir_token(cur_info)
                elif stat.S_ISREG(cur_info.st_mode):
                    recorded = _record_regular(cur, cur_info)
                    if recorded is None:
                        return None
                    rows[head_ref] = recorded[0]
                else:
                    rows[head_ref] = _meta_token(cur_info)

        _record_direct_file(".git/packed-refs", git_dir / "packed-refs")
        _record_direct_file(".git/config", git_dir / "config")
        _record_direct_file(".git/index", git_dir / "index")

        for name in ("hooks", "info"):
            base = git_dir / name
            base_rel = ".git/" + name
            if time.monotonic() >= end or len(rows) >= MAX_ENTRIES:
                return None
            try:
                base_info = base.lstat()
            except FileNotFoundError:
                rows[base_rel] = "missing"
                continue
            if _is_link_or_reparse_stat(base_info):
                return None
            if not stat.S_ISDIR(base_info.st_mode):
                if stat.S_ISREG(base_info.st_mode):
                    recorded = _record_regular(base, base_info)
                    if recorded is None:
                        return None
                    rows[base_rel] = recorded[0]
                else:
                    rows[base_rel] = _meta_token(base_info)
                continue
            stack = [(base, base_rel)]
            while stack:
                cur_path, cur_rel = stack.pop()
                if time.monotonic() >= end or len(rows) >= MAX_ENTRIES:
                    return None
                info = cur_path.lstat()
                if _is_link_or_reparse_stat(info):
                    rows[cur_rel] = _link_token(cur_path, info)
                elif stat.S_ISDIR(info.st_mode):
                    rows[cur_rel] = _dir_token(info)
                    with os.scandir(cur_path) as entries:
                        for entry in entries:
                            if len(stack) + len(rows) >= MAX_ENTRIES or time.monotonic() >= end:
                                return None
                            stack.append((Path(entry.path), cur_rel + "/" + entry.name))
                elif stat.S_ISREG(info.st_mode):
                    recorded = _record_regular(cur_path, info)
                    if recorded is None:
                        return None
                    rows[cur_rel] = recorded[0]
                else:
                    rows[cur_rel] = _meta_token(info)

        with os.scandir(root) as entries:
            for entry in entries:
                if not entry.name.startswith(".env"):
                    continue
                if time.monotonic() >= end or len(rows) >= MAX_ENTRIES:
                    return None
                env_path = Path(entry.path)
                info = env_path.lstat()
                if _is_link_or_reparse_stat(info):
                    rows[entry.name] = _link_token(env_path, info)
                elif stat.S_ISDIR(info.st_mode):
                    rows[entry.name] = _dir_token(info)
                elif stat.S_ISREG(info.st_mode):
                    recorded = _record_regular(env_path, info)
                    if recorded is None:
                        return None
                    rows[entry.name] = recorded[0]
                else:
                    rows[entry.name] = _meta_token(info)

        if time.monotonic() >= end:
            return None
        head_keys = {".git/HEAD", ".git/packed-refs"}
        if head_ref:
            head_keys.add(head_ref)
        head_rows = tuple(sorted((k, v) for k, v in rows.items() if k in head_keys))
        head_digest = hashlib.sha256(repr(head_rows).encode("utf-8", "surrogatepass")).hexdigest()
        return rows, head_digest
    except (OSError, ValueError, RuntimeError, OverflowError):
        return None


def _is_real_worktrees_dir(root: Path) -> bool:
    try:
        info = (root / ".worktrees").lstat()
    except FileNotFoundError:
        return False
    return stat.S_ISDIR(info.st_mode) and not _is_link_or_reparse_stat(info)


def snapshot_trusted_git_fast(worktree_path: str) -> Snapshot | None:
    """Fast read-only baseline for a registered root Git repo via safe_git + critical metadata."""
    budget = MAX_SECONDS
    if not math.isfinite(budget) or budget <= 0:
        return None
    end = time.monotonic() + budget
    remaining = MAX_HASH_BYTES
    try:
        root = Path(worktree_path).absolute()
        if (
            root.parent.name == ".worktrees"
            or root.resolve(strict=True) != root
            or not root.is_dir()
            or _is_link_or_reparse(root)
            or not (root / ".git").is_dir()
            or _is_link_or_reparse(root / ".git")
        ):
            return None
        if time.monotonic() >= end:
            return None
        cmd = safe_git.git_command(root, "status", "--porcelain=v2", "--branch", "-z", "-uall")
        timeout = min(5.0, max(0.1, end - time.monotonic()))
        proc = subprocess.run(
            cmd,
            env={**safe_git.git_env(), "GIT_OPTIONAL_LOCKS": "0"},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=False,
            timeout=timeout,
            check=False,
        )
        if proc.returncode != 0 or len(proc.stdout) > _MAX_STATUS_BYTES or time.monotonic() >= end:
            return None

        rows: dict[str, str] = {}
        head_oid: str | None = None
        real_worktrees_dir = _is_real_worktrees_dir(root)

        def _should_skip_worktrees(rel: str) -> bool:
            return real_worktrees_dir and (rel == ".worktrees" or rel.startswith(".worktrees/"))

        def _merge_row(key: str, value: str) -> None:
            rows[key] = f"{rows[key]}|{value}" if key in rows else value

        def _record_status_entry(status: str, xy: str, rel: str) -> bool:
            nonlocal remaining
            if _should_skip_worktrees(rel):
                return True
            if len(rows) >= MAX_ENTRIES or time.monotonic() >= end:
                return False
            rel_check = rel[:-1] if rel.endswith("/") else rel
            parts = _safe_rel_parts(rel_check)
            if parts is None:
                return False
            cur = root
            info: os.stat_result | None = None
            for idx, part in enumerate(parts):
                cur = cur / part
                try:
                    info = cur.lstat()
                except FileNotFoundError:
                    if "D" in xy:
                        _merge_row(rel_check, f"{status}:missing")
                        return True
                    return False
                if idx < len(parts) - 1 and _is_link_or_reparse_stat(info):
                    return False
            assert info is not None
            if _is_link_or_reparse_stat(info):
                _merge_row(rel_check, f"{status}:{_link_token(cur, info)}")
            elif stat.S_ISDIR(info.st_mode):
                _merge_row(rel_check, f"{status}:{_dir_token(info)}")
            elif stat.S_ISREG(info.st_mode):
                token = f"{status}:{_meta_token(info)}"
                if info.st_size <= _MAX_WORKTREE_FILE_BYTES:
                    if info.st_size > remaining:
                        return False
                    remaining -= info.st_size
                    data = _read_checked(cur, info)
                    token += ":" + hashlib.sha256(data).hexdigest()
                _merge_row(rel_check, token)
            else:
                _merge_row(rel_check, f"{status}:{_meta_token(info)}")
            return True

        tokens = proc.stdout.split(b"\0")
        i = 0
        while i < len(tokens):
            tok = tokens[i]
            i += 1
            if not tok:
                continue
            if time.monotonic() >= end or len(rows) >= MAX_ENTRIES:
                return None
            if tok.startswith(b"# "):
                if tok.startswith(b"# branch.oid "):
                    oid = os.fsdecode(tok[13:].strip())
                    if _HEAD_OID_RE.fullmatch(oid):
                        head_oid = oid
                continue
            if tok.startswith(b"1 "):
                parts = tok.split(b" ", 8)
                if len(parts) != 9:
                    return None
                xy = os.fsdecode(parts[1])
                sub = os.fsdecode(parts[2])
                meta = ":".join(os.fsdecode(p) for p in parts[3:8])
                rel = os.fsdecode(parts[8]).replace("\\", "/")
                if not _record_status_entry(f"1:{xy}:{sub}:{meta}", xy, rel):
                    return None
            elif tok.startswith(b"2 "):
                parts = tok.split(b" ", 9)
                if len(parts) != 10 or i >= len(tokens):
                    return None
                xy = os.fsdecode(parts[1])
                sub = os.fsdecode(parts[2])
                meta = ":".join(os.fsdecode(p) for p in parts[3:9])
                rel = os.fsdecode(parts[9]).replace("\\", "/")
                orig_raw = tokens[i]
                i += 1
                status = f"2:{xy}:{sub}:{meta}"
                if not _record_status_entry(status, xy, rel):
                    return None
                if orig_raw:
                    orig_rel = os.fsdecode(orig_raw).replace("\\", "/")
                    if not _should_skip_worktrees(orig_rel):
                        if len(rows) >= MAX_ENTRIES:
                            return None
                        _merge_row(f"<-:{orig_rel}", status)
            elif tok.startswith(b"u "):
                parts = tok.split(b" ", 10)
                if len(parts) != 11:
                    return None
                xy = os.fsdecode(parts[1])
                sub = os.fsdecode(parts[2])
                meta = ":".join(os.fsdecode(p) for p in parts[3:10])
                rel = os.fsdecode(parts[10]).replace("\\", "/")
                if not _record_status_entry(f"u:{xy}:{sub}:{meta}", xy, rel):
                    return None
            elif tok.startswith(b"? "):
                rel = os.fsdecode(tok[2:]).replace("\\", "/")
                if not _record_status_entry("??", "", rel):
                    return None
            elif tok.startswith(b"! "):
                continue
            else:
                return None

        if head_oid is not None:
            rows["<git-head-oid>"] = head_oid

        crit = snapshot_critical(root, end=end, remaining=remaining)
        if crit is None or time.monotonic() >= end:
            return None
        crit_rows, crit_head = crit
        for key, value in crit_rows.items():
            _merge_row(key, value)
        if len(rows) > MAX_ENTRIES:
            return None
        head = hashlib.sha256(repr((head_oid, crit_head)).encode("utf-8", "surrogatepass")).hexdigest()
        return (str(root), "git-fast-v1", tuple(sorted(rows.items())), head) if time.monotonic() < end else None
    except (OSError, ValueError, RuntimeError, OverflowError, subprocess.SubprocessError):
        return None
