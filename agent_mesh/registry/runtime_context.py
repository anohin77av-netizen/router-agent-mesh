"""Shared task authority and machine-wide, nonblocking resource leases."""
from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
import os
import tempfile
import threading
from typing import Any

from agent_mesh.workspace_runtime import resolve_runtime_paths


class ResourceBusyError(RuntimeError):
    pass


_RESOURCE_LOCKS: dict[str, threading.Lock] = {}
_REGISTRY_LOCK = threading.Lock()


@contextmanager
def resource_lock(name: str):
    if name != "kompas_single_instance":
        raise ValueError("unknown shared resource")
    with _REGISTRY_LOCK:
        local = _RESOURCE_LOCKS.setdefault(name, threading.Lock())
    if not local.acquire(blocking=False):
        raise ResourceBusyError("RESOURCE_BUSY")
    stream = None
    locked = False
    try:
        lock_path = Path(tempfile.gettempdir()) / "router_v6_kompas_single_instance.lock"
        stream = lock_path.open("a+b")
        stream.seek(0, os.SEEK_END)
        if stream.tell() == 0:
            stream.write(b"0")
            stream.flush()
        stream.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            locked = True
        except OSError:
            raise ResourceBusyError("RESOURCE_BUSY") from None
        yield
    finally:
        try:
            if stream is not None:
                try:
                    if locked:
                        stream.seek(0)
                        if os.name == "nt":
                            import msvcrt
                            msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
                        else:
                            import fcntl
                            fcntl.flock(stream.fileno(), fcntl.LOCK_UN)
                finally:
                    stream.close()
        finally:
            local.release()


class RuntimeContext:
    """Resolve once; instantiate both services lazily against the same store."""

    def __init__(self, *, workspace: Path, state_dir: Path, allow_custom_argv: bool = False,
                 trusted_readonly_argv: tuple[tuple[str, ...], ...] = (),
                 task_service: Any = None, handoff_adapter: Any = None) -> None:
        self.workspace = workspace
        self.state_dir = state_dir
        self.allow_custom_argv = allow_custom_argv
        self.trusted_readonly_argv = tuple(tuple(a) for a in trusted_readonly_argv)
        self._task_service = task_service
        self._handoff_adapter = handoff_adapter
        self._lock = threading.RLock()

    @classmethod
    def create(cls, repo_root: Path, state_dir: Path | None = None, *,
               allow_custom_argv: bool = False,
               trusted_readonly_argv: tuple[tuple[str, ...], ...] = (),
               task_service: Any = None,
               handoff_adapter: Any = None) -> RuntimeContext:
        paths = resolve_runtime_paths(workspace=repo_root, state_dir=state_dir,
                                      allow_missing_workspace=True)
        return cls(workspace=paths.workspace, state_dir=paths.state_dir,
                   allow_custom_argv=allow_custom_argv,
                   trusted_readonly_argv=trusted_readonly_argv,
                   task_service=task_service,
                   handoff_adapter=handoff_adapter)

    @property
    def task_service(self):
        with self._lock:
            if self._task_service is None:
                from agent_mesh.task_service import TaskService
                self._task_service = TaskService(state_dir=self.state_dir, workspace=self.workspace)
            return self._task_service

    @property
    def handoff_adapter(self):
        with self._lock:
            if self._handoff_adapter is None:
                from agent_mesh.handoff_adapter import HandoffAdapter
                self._handoff_adapter = HandoffAdapter(
                    state_dir=self.state_dir, workspace=self.workspace,
                    task_service=self.task_service, allow_custom_argv=self.allow_custom_argv,
                    trusted_readonly_argv=self.trusted_readonly_argv)
            return self._handoff_adapter

    def resource_lock(self, name: str):
        return resource_lock(name)
