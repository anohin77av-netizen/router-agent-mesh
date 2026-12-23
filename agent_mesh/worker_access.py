"""Non-mutating preflight under the intended worker account. No implicit grants."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .allowed_roots import get_allowed_roots_file


def _can_change(path: Path) -> bool:
    if sys.platform != "win32":
        return path.stat().st_uid == os.geteuid() or os.access(
            path, os.W_OK, effective_ids=os.access in os.supports_effective_ids)
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                       wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    create.restype = wintypes.HANDLE
    close = kernel.CloseHandle
    close.argtypes = [wintypes.HANDLE]
    close.restype = wintypes.BOOL
    # Probe permissions separately. OPEN_EXISTING never creates or truncates.
    rights = [0x2, 0x4, 0x10000, 0x40000, 0x80000]  # write, append, delete, change ACL, change owner
    if path.is_dir():
        rights.append(0x40)  # FILE_DELETE_CHILD
    for right in rights:
        handle = create(str(path), right, 7, None, 3, 0x02000000, None)
        if handle != wintypes.HANDLE(-1).value:
            close(handle)
            return True
        if ctypes.get_last_error() != 5:  # only ERROR_ACCESS_DENIED is conclusive
            raise OSError("permission probe inconclusive")
    return False


def inspect(workspace: Path, state: Path, roots: Path) -> dict[str, str]:
    git = workspace / ".git"
    targets = {"workspace": workspace, "workspace_parent": workspace.parent, "git": git, "git_config": git / "config",
               "worktrees": git / "worktrees", "roots_parent": roots.parent, "roots": roots,
               "state": state, "state_parent": state.parent, "tokens": state / "gateway_tokens.json"}
    results: dict[str, str] = {}
    try:
        for i, child in enumerate(state.iterdir()):
            if child.name.lower().endswith((".sqlite3", ".sqlite", ".db", "-wal", "-shm", "-journal")):
                targets[f"database_{i}"] = child
    except OSError:
        results["database_inventory"] = "unknown"
    parents = {"worktrees": "git", "roots": "roots_parent", "tokens": "state"}
    for label, path in targets.items():
        try:
            if path.is_symlink() or getattr(path, "is_junction", lambda: False)() or path.resolve(strict=True) != path.absolute():
                results[label] = "unknown"
            elif label in {"git", "roots_parent", "state"} and not path.is_dir():
                results[label] = "unknown"
            else:
                results[label] = "writable" if _can_change(path) else "denied"
        except FileNotFoundError:
            parent = "state" if label.startswith("database_") else parents.get(label)
            results[label] = "absent" if parent and results.get(parent) == "denied" else "unknown"
        except (RuntimeError, ValueError, OSError):
            results[label] = "unknown"
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--state-dir", type=Path, required=True)
    parser.add_argument("--roots-file", type=Path, default=get_allowed_roots_file())
    args = parser.parse_args()
    report = inspect(args.workspace, args.state_dir, args.roots_file)
    print(json.dumps(report))
    if any(v in {"unknown", "writable"} for v in report.values()):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
