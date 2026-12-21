"""Operator-owned post-write test selection. Never read selectors from the worker payload."""

from __future__ import annotations

import json
import os
from pathlib import Path, PureWindowsPath
from typing import Any

from .contract_models import ContractHookRejection

Selector = tuple[str, str | None]


def _unique(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("duplicate key")
    return result


def bind_checks(worktree: str | None, verifier: object) -> tuple[Selector, ...]:
    raw = os.environ.get("MESH_COMMIT_CHECKS")
    if raw is None:
        return ()
    try:
        if not worktree or not callable(getattr(verifier, "verify_plan", None)) or len(raw) > 32000:
            raise ValueError
        supported = getattr(verifier, "supports_assigned_checks", None)
        if not callable(supported) or supported() is not True:
            raise ValueError
        root = Path(worktree).resolve(strict=True)
        plans = json.loads(raw, object_pairs_hook=_unique)
        if not isinstance(plans, dict) or not root.is_dir():
            raise ValueError
        rows = plans[str(root)]
        if not isinstance(rows, list) or not 1 <= len(rows) <= 8:
            raise ValueError
        checks: list[Selector] = []
        for row in rows:
            if not isinstance(row, dict) or set(row) - {"path", "filter"}:
                raise ValueError
            path, match = row["path"], row.get("filter")
            if (
                not isinstance(path, str)
                or len(path) > 1024
                or path.strip() != path
                or not path.isprintable()
            ):
                raise ValueError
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
                raise ValueError
            target = root / filename
            if target.resolve(strict=True) != target or not target.is_file():
                raise ValueError
            if match is not None and (
                not isinstance(match, str) or not match.strip() or not match.isprintable() or len(match) > 512
            ):
                raise ValueError
            if (path, match) in checks:
                raise ValueError
            checks.append((path, match))
        return tuple(checks)
    except (ValueError, KeyError, TypeError, OSError, RuntimeError) as exc:
        raise ContractHookRejection(
            -32002, "CHECK_PLAN_INVALID", "Missing or invalid operator test plan or verifier for worktree"
        ) from exc
