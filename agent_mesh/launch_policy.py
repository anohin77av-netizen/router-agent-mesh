"""Supervisor-side launch policy. Never accept isolation flags from task payloads."""
from __future__ import annotations

import hashlib
import logging
import os
import sys
from pathlib import Path

_pin: tuple[Path, str] | None = None


def roots_bytes(path: Path, *, starting: bool = False) -> bytes | None:
    return _read_pinned_with_digest(path, starting=starting)[1]


def _read_pinned_target(path: Path) -> tuple[Path, bytes | None]:
    resolved = path.resolve()
    try:
        stream = resolved.open("rb")
    except FileNotFoundError:
        return resolved, None

    def identity(info: os.stat_result) -> tuple[int, ...]:
        fields = (info.st_ino, info.st_size, info.st_mtime_ns)
        return fields if os.name == "nt" else (*fields, info.st_dev)

    with stream:
        opened = identity(os.fstat(stream.fileno()))
        raw = stream.read()
        if path.resolve() != resolved or identity(os.stat(resolved)) != opened:
            raise OSError("allowed roots target changed during read")
    return resolved, raw


def _read_pinned_with_digest(path: Path, *, starting: bool = False) -> tuple[Path, bytes | None, str]:
    expected = os.environ.get("MESH_ALLOWED_ROOTS_SHA256")
    try:
        resolved, raw = _read_pinned_target(path)
        digest = hashlib.sha256(raw).hexdigest() if raw is not None else "absent"
        if expected is not None and (raw is None or digest != expected.strip().lower()):
            raise PermissionError("allowed roots SHA256 mismatch")
        if _pin is not None and (resolved, digest) != _pin:
            raise PermissionError("allowed roots changed since startup")
        return resolved, raw, digest
    except (OSError, RuntimeError, ValueError) as exc:
        if _pin is None and expected is None and not starting:
            return path, None, "absent"
        logging.getLogger(__name__).error("Allowed roots changed or unreadable. Dispatch refused.")
        raise PermissionError("allowed roots integrity failure, operator review required") from exc


def pin_roots() -> None:
    from .allowed_roots import get_allowed_roots_file
    global _pin
    path = get_allowed_roots_file()
    resolved, _, digest = _read_pinned_with_digest(path, starting=True)
    _pin = (resolved, digest)


def check_launch(*, isolated: bool = False, paths: tuple[Path, Path] | None = None) -> None:
    if _pin is not None or "MESH_ALLOWED_ROOTS_SHA256" in os.environ:
        from .allowed_roots import get_allowed_roots_file
        roots_bytes(get_allowed_roots_file())
    required = os.getenv("MESH_REQUIRE_ISOLATION", "0")
    if required not in ("0", "1") or (required == "1" and not isolated):
        if paths is not None and required == "1":
            from .allowed_roots import get_allowed_roots_file
            from .worker_access import inspect
            report = inspect(*paths, get_allowed_roots_file())
            unsafe = [key for key, value in report.items() if value in ("unknown", "writable")]
            if unsafe:
                raise PermissionError("worker isolation unavailable, writable or unknown: " + ", ".join(unsafe[:16]))
        raise PermissionError("worker filesystem isolation unavailable on this route, refusing launch")


def isolate(argv: list[str], provider: str) -> list[str]:
    """No host project, credentials, writable bind mounts or inherited network."""
    if (provider != "direct" or sys.platform != "linux" or not Path("/usr/bin/bwrap").is_file()
            or not argv):
        raise PermissionError("isolated execution requires Linux, /usr/bin/bwrap and direct provider")
    return [
        "/usr/bin/bwrap", "--unshare-all", "--die-with-parent", "--new-session",
        "--cap-drop", "ALL", "--clearenv", "--setenv", "PATH", "/usr/bin:/bin",
        "--setenv", "HOME", "/tmp", "--setenv", "MESH_LEAF", "1",
        "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin",
        "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--tmpfs", "/work", "--chdir", "/work", "--", *argv,
    ]
