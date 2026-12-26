"""Operator-owned post-write test selection. Never read selectors from the worker payload."""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path, PureWindowsPath
from typing import Any

from .contract_models import ContractHookRejection

Selector = tuple[str, str | None]


def _unique(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("duplicate key")
    return result


def validate_plan_rows(worktree: str, rows: Any) -> tuple[Selector, ...]:
    """Validate operator-supplied test selector rows for an existing absolute worktree."""
    if not worktree:
        raise ValueError("worktree is required")
    root = Path(worktree).resolve(strict=True)
    if not root.is_dir():
        raise ValueError("worktree is not a directory")
    if not isinstance(rows, list) or not 1 <= len(rows) <= 8:
        raise ValueError("checks must be a list of 1..8 entries")
    checks: list[Selector] = []
    for row in rows:
        if not isinstance(row, dict) or set(row) - {"path", "filter"} or "path" not in row:
            raise ValueError("invalid check entry")
        path, match = row["path"], row.get("filter")
        if (
            not isinstance(path, str)
            or len(path) > 1024
            or path.strip() != path
            or not path.isprintable()
        ):
            raise ValueError("invalid check path")
        filename, *nodes = path.split("::")
        if (
            not filename.endswith(".py")
            or filename.startswith(("-", "@"))
            or PureWindowsPath(filename).anchor
            or ":" in filename
            or "\\" in filename
            or any(p in {"", ".", ".."} for p in filename.split("/"))
            or any(not n.strip() for n in nodes)
        ):
            raise ValueError("invalid check filename")
        target = root / filename
        if target.resolve(strict=True) != target or not target.is_file():
            raise ValueError("check target missing or escapes worktree")
        if match is not None and (
            not isinstance(match, str) or not match.strip() or not match.isprintable() or len(match) > 512
        ):
            raise ValueError("invalid check filter")
        if (path, match) in checks:
            raise ValueError("duplicate check selector")
        checks.append((path, match))
    return tuple(checks)


class OperatorCheckPlanRegistry:
    """Thread-safe operator-owned dynamic check plans for worktrees created after startup."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._plans: dict[str, tuple[Selector, ...]] = {}

    def set_plan(self, worktree: str, rows: Any) -> tuple[str, tuple[Selector, ...]]:
        root = str(Path(worktree).resolve(strict=True))
        checks = validate_plan_rows(root, rows)
        with self._lock:
            self._plans[root] = checks
        return root, checks

    def clear_plan(self, worktree: str) -> tuple[str, bool]:
        root = str(Path(worktree).resolve())
        with self._lock:
            existed = root in self._plans
            self._plans.pop(root, None)
        return root, existed

    def get_plan(self, worktree: str) -> tuple[Selector, ...] | None:
        root = str(Path(worktree).resolve(strict=True))
        with self._lock:
            return self._plans.get(root)

    def snapshot(self) -> dict[str, list[dict[str, str]]]:
        with self._lock:
            return {
                wt: [
                    {"path": p, **({"filter": f} if f is not None else {})}
                    for p, f in selectors
                ]
                for wt, selectors in self._plans.items()
            }


def _verifier_supports_checks(verifier: object) -> bool:
    if not callable(getattr(verifier, "verify_plan", None)):
        return False
    supported = getattr(verifier, "supports_assigned_checks", None)
    return callable(supported) and supported() is True


def bind_checks(
    worktree: str | None,
    verifier: object,
    *,
    dynamic_plans: OperatorCheckPlanRegistry | None = None,
) -> tuple[Selector, ...]:
    if dynamic_plans is not None and worktree:
        try:
            dyn = dynamic_plans.get_plan(worktree)
        except (ValueError, OSError, RuntimeError) as exc:
            raise ContractHookRejection(
                -32002, "CHECK_PLAN_INVALID", "Missing or invalid operator test plan or verifier for worktree"
            ) from exc
        if dyn is not None:
            if not _verifier_supports_checks(verifier):
                raise ContractHookRejection(
                    -32002, "CHECK_PLAN_INVALID", "Verifier does not support assigned check plans"
                )
            return dyn
    raw = os.environ.get("MESH_COMMIT_CHECKS")
    if raw is None:
        return ()
    try:
        if not worktree or not _verifier_supports_checks(verifier) or len(raw) > 32000:
            raise ValueError
        root = Path(worktree).resolve(strict=True)
        plans = json.loads(raw, object_pairs_hook=_unique)
        if not isinstance(plans, dict) or not root.is_dir():
            raise ValueError
        rows = plans[str(root)]
        return validate_plan_rows(str(root), rows)
    except (ValueError, KeyError, TypeError, OSError, RuntimeError) as exc:
        raise ContractHookRejection(
            -32002, "CHECK_PLAN_INVALID", "Missing or invalid operator test plan or verifier for worktree"
        ) from exc
