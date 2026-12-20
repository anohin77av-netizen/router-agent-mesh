"""Offline SQLite snapshots. Stop all writers first. Never overwrite a running state."""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path
from typing import Any

_EXT = {".sqlite3", ".sqlite", ".db"}


def _sources(root: Path) -> list[Path]:
    files = sorted(p for p in root.iterdir() if p.suffix.lower() in _EXT)
    if not files or any(p.is_symlink() or not p.is_file() or p.resolve().parent != root for p in files):
        raise ValueError("expected local SQLite files in the specified directory")
    return files


def _check(path: Path) -> str:
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise ValueError("database integrity check failed")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify(root: Path) -> dict[str, str]:
    root = root.resolve(strict=True)
    manifest = root / "manifest.json"
    if manifest.is_symlink():
        raise ValueError("unexpected manifest link")
    meta = json.loads(manifest.read_text(encoding="utf-8"))
    actual = {p.name: _check(p) for p in _sources(root)}
    if (meta != {"version": 1, "files": actual}
            or set(p.name for p in root.iterdir()) != set(actual) | {"manifest.json"}):
        raise ValueError("snapshot mismatch")
    return actual


def snapshot(source: Path, output: Path, *, restore: bool = False) -> dict[str, str]:
    source = source.resolve(strict=True)
    if output.is_symlink() or output.exists() or output.resolve().is_relative_to(source):
        raise ValueError("use a new directory outside the source")
    output = output.resolve()
    expected = verify(source) if restore else {}
    files = _sources(source)
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        stage = Path(tmp).resolve() / "data"
        stage.mkdir(mode=0o700)
        digests = {}
        for path in files:
            dest = stage / path.name
            if restore:
                shutil.copyfile(path, dest)
            else:
                with (closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as src,
                      closing(sqlite3.connect(dest)) as dst):
                    src.backup(dst)
                    dst.execute("PRAGMA journal_mode=DELETE")
            dest.chmod(0o600)
            digests[path.name] = _check(dest)
        if restore and expected != digests:
            raise ValueError("snapshot changed during restore")
        if not restore:
            (stage / "manifest.json").write_text(json.dumps({"version": 1, "files": digests}), encoding="utf-8")
            verify(stage)
        if output.exists():
            raise FileExistsError(output)
        stage.rename(output)
    return digests


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("backup", "verify", "restore"))
    parser.add_argument("source", type=Path)
    parser.add_argument("output", nargs="?", type=Path)
    args: Any = parser.parse_args()
    if args.operation == "verify" and args.output is None:
        info = verify(args.source)
    elif args.operation != "verify" and args.output is not None:
        info = snapshot(args.source, args.output, restore=args.operation == "restore")
    else:
        parser.error("backup/restore require a new output directory, verify takes source only")
    print(json.dumps({"operation": args.operation, "verified_databases": len(info)}))


if __name__ == "__main__":
    main()
