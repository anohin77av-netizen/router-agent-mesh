"""Do not report a task as completed while its acceptance is still being decided."""
from __future__ import annotations

import functools
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any


class AcceptanceGate:
    """Tasks held by the current call are released when that call ends, whatever happens."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._held: dict[str, int] = {}
        self._local = threading.local()

    @contextmanager
    def scope(self) -> Iterator[None]:
        outer = getattr(self._local, "frames", None)
        mine: list[str] = []
        self._local.frames = mine
        try:
            yield
        finally:
            self._local.frames = outer
            with self._lock:
                for task_id in mine:
                    self._held[task_id] -= 1
                    if self._held[task_id] <= 0:
                        del self._held[task_id]

    def hold(self, task_id: str) -> None:
        frames = getattr(self._local, "frames", None)
        if frames is None:
            return
        with self._lock:
            self._held[task_id] = self._held.get(task_id, 0) + 1
        frames.append(task_id)

    def keep(self, task_id: str) -> None:
        """Never release: the verdict could not be stored, so 'completed' must not be shown."""
        with self._lock:
            self._held[task_id] = self._held.get(task_id, 0) + 1_000_000

    def mask(self, task: dict[str, Any], task_id: str) -> dict[str, Any]:
        with self._lock:
            held = task_id in self._held
        status = task.get("status")
        if held and isinstance(status, dict) and status.get("state") == "completed":
            return {**task, "status": {"state": "working", "message": "verifying"}}
        return task


def gate_of(owner: Any) -> AcceptanceGate:
    """The owner's gate; partial gateways (mixins used on their own) get one on first use."""
    gate = getattr(owner, "_acceptance_gate", None)
    if gate is None:
        gate = owner._acceptance_gate = AcceptanceGate()
    return gate


def gated(method: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(method)
    def wrapper(self: Any, *args: Any, **kwargs: Any) -> Any:
        if self is None:
            return method(self, *args, **kwargs)
        with gate_of(self).scope():
            return method(self, *args, **kwargs)

    return wrapper
