"""Run scoped Router test verification for an Agent Mesh task."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import stat
import tempfile
import threading
import time
from collections.abc import Awaitable, Callable, Mapping
from pathlib import Path, PureWindowsPath


_Dispatch = Callable[[str, dict[str, str]], Awaitable[str | Mapping[str, object]]]
_TreeObserver = Callable[[Path], Awaitable[str | None]]
_SHA256 = re.compile(r"[0-9a-f]{64}")
_RUNNER_STATUSES = ("success", "failed", "no_tests_found", "error", "timeout")
_COUNT_KEYS = ("passed", "failed", "errors", "skipped", "xfailed", "xpassed")
_LEASE_GUARD = threading.Lock()
_LEASE_LOCKS: dict[Path, threading.Lock] = {}


class WorktreeLeaseBusyError(RuntimeError):
    """Raised when an exclusive verification lease is already held for a worktree."""


class WorktreeLease:
    """Exclusive in-process and lockfile lease covering a worktree verification cycle."""

    def __init__(self, workspace: Path, *, lease_dir: Path | None = None) -> None:
        self.workspace = workspace.resolve()
        self.lease_dir = (lease_dir or (Path(tempfile.gettempdir()) / "router_v6_worktree_leases")).resolve()
        digest = hashlib.sha256(str(self.workspace).encode("utf-8")).hexdigest()[:32]
        self.lock_path = self.lease_dir / f"{digest}.lease"
        self.lease_id = secrets.token_hex(16)
        self._mem_lock: threading.Lock | None = None
        self._held = False

    def __enter__(self) -> WorktreeLease:
        with _LEASE_GUARD:
            mem_lock = _LEASE_LOCKS.setdefault(self.workspace, threading.Lock())
        if not mem_lock.acquire(blocking=False):
            raise WorktreeLeaseBusyError(f"worktree lease is already held: {self.workspace}")
        self._mem_lock = mem_lock
        try:
            self.lease_dir.mkdir(parents=True, exist_ok=True)
            fd = os.open(self.lock_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                meta = json.dumps({
                    "lease_id": self.lease_id, "pid": os.getpid(), "acquired_at": time.time(),
                }).encode("utf-8")
                os.write(fd, meta)
            finally:
                os.close(fd)
            self._held = True
            return self
        except FileExistsError:
            self._mem_lock.release()
            self._mem_lock = None
            raise WorktreeLeaseBusyError(f"worktree lease is already held: {self.workspace}") from None
        except Exception:
            self._mem_lock.release()
            self._mem_lock = None
            raise

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        try:
            if self._held:
                self.lock_path.unlink(missing_ok=True)
                self._held = False
        finally:
            if self._mem_lock is not None:
                self._mem_lock.release()
                self._mem_lock = None


def relative_test_path(path: str) -> bool:
    # Validate both syntaxes before creating a worktree, including on POSIX.
    return all(not p.anchor and ".." not in p.parts for p in (Path(path), PureWindowsPath(path)))


def _resolve_selector(workspace: Path, path: str) -> tuple[Path, str]:
    if not isinstance(path, str) or not path.strip():
        raise ValueError("empty test selector")
    root = workspace.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("workspace must be a directory")
    relative = (root / path).relative_to(root)
    selected = root
    for segment in relative.parts:
        if segment == "..":
            raise ValueError("parent traversal in test selector")
        selected = selected / segment
        entry = selected.lstat()
        attributes = getattr(entry, "st_file_attributes", 0)
        if stat.S_ISLNK(entry.st_mode) or attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError("redirected test selector")
    return root, selected.resolve(strict=True).relative_to(root).as_posix()


def _as_digest(value: object) -> str | None:
    return value if isinstance(value, str) and _SHA256.fullmatch(value) else None


async def _observe(workspace: Path, observe_tree: _TreeObserver | None) -> str | None:
    if observe_tree is None:
        return None
    try:
        return _as_digest(await observe_tree(workspace))
    except Exception:
        return None


def _disposition(result: Mapping[str, object], counts: dict[str, int]) -> tuple[str, str]:
    status = result["raw_status"]
    if result["termination"] == "timeout_unconfirmed":
        return "ERROR", "test_runner_timeout_unconfirmed"
    if status in (None, "error") or counts.get("errors", 0):
        return "ERROR", "test_runner_error"
    if status == "failed" or counts.get("failed", 0) or counts.get("xpassed", 0):
        return "REJECT", "tests_failed"
    if (
        status != "success"
        or result["raw_passed"] is not True
        or not counts.get("passed", 0)
        or counts.get("failed") != 0
        or counts.get("errors") != 0
        or result["exit_code"] != 0
        or result["junit_sha256"] is None
    ):
        return "INCOMPLETE", "insufficient_test_evidence"
    before, after = result["tree_before_sha256"], result["tree_after_sha256"]
    if before is None or after is None:
        return "INCOMPLETE", "tree_observation_unavailable"
    if before != after:
        return "INCOMPLETE", "candidate_tree_changed"
    return "PASS", "verified"


async def verify_tests(
    *,
    workspace: Path,
    path: str,
    dispatch: _Dispatch,
    test_filter: str | None = None,
    observe_tree: _TreeObserver | None = None,
    require_attestation: bool = False,
    expected_request_id: str | None = None,
    lease_held: bool = False,
    lease_id: str | None = None,
    verify_receipt_fn: Callable[..., list[str]] | None = None,
) -> dict[str, object]:
    """Dispatch one test selection and report evidence without subprocess output.

    The caller supplies an assigned workspace and binds the authenticated
    identity to the dispatcher. The observer attests to HEAD and tree content.
    """
    try:
        root, selector = _resolve_selector(workspace, path)
    except (OSError, RuntimeError, ValueError):
        return {"disposition": "DENIED", "reason": "invalid_test_scope"}

    args = {"workspace": str(root), "path": selector}
    if test_filter is not None:
        if not isinstance(test_filter, str):
            return {"disposition": "DENIED", "reason": "invalid_test_filter"}
        args["filter"] = test_filter

    before = await _observe(root, observe_tree)
    timed_out = False
    try:
        raw_result = await dispatch("code_test_runner", args)
        payload = json.loads(raw_result) if isinstance(raw_result, str) else raw_result
    except TimeoutError:
        timed_out = True
        payload = None
    except Exception:
        payload = None
    after = await _observe(root, observe_tree)
    if not isinstance(payload, Mapping):
        payload = {}

    counts: dict[str, int] = {}
    summary = payload.get("summary")
    if isinstance(summary, Mapping):
        for key in _COUNT_KEYS:
            count = summary.get(key)
            if type(count) is int and count >= 0:
                counts[key] = count
    status, passed, exit_code = (payload.get(key) for key in ("status", "passed", "exit_code"))
    timed_out |= status == "timeout" or payload.get("termination") == "timeout_unconfirmed"
    result: dict[str, object] = {
        "path": selector,
        "filter": test_filter,
        "raw_status": status if isinstance(status, str) and status in _RUNNER_STATUSES else None,
        "raw_passed": passed if type(passed) is bool else None,
        "counts": counts,
        "exit_code": exit_code if type(exit_code) is int else None,
        "termination": "timeout_unconfirmed" if timed_out else None,
        "junit_sha256": _as_digest(payload.get("junit_sha256")),
        "tree_before_sha256": before,
        "tree_after_sha256": after,
    }
    disposition, reason = _disposition(result, counts)
    if payload.get("error_code") == "ROUTER_RUNNER_WORKSPACE_UNSUPPORTED":
        disposition, reason = "ERROR", "router_runner_workspace_unsupported"
    if disposition == "PASS" and payload.get("failures"):
        disposition, reason = "REJECT", "tests_failed"
    if lease_held:
        result["lease_exclusive"] = True
        if lease_id is not None:
            result["lease_id"] = lease_id
    if disposition == "PASS" and require_attestation:
        if not lease_held:
            disposition, reason = "INCOMPLETE", "worktree_lease_unavailable"
        else:
            disposition, reason = _attest_router_receipt(
                payload, result, root=root, expected_request_id=expected_request_id,
                verify_receipt_fn=verify_receipt_fn,
            )
    result.update(disposition=disposition, reason=reason)
    return result


def _attest_router_receipt(
    payload: Mapping[str, object],
    result: dict[str, object],
    *,
    root: Path,
    expected_request_id: str | None,
    verify_receipt_fn: Callable[..., list[str]] | None,
) -> tuple[str, str]:
    receipt = payload.get("receipt")
    if not isinstance(receipt, Mapping):
        return "INCOMPLETE", "trusted_test_attestation_unavailable"
    verifier = verify_receipt_fn
    if verifier is None:
        return "INCOMPLETE", "receipt_verifier_unavailable"
    try:
        errors = verifier(
            payload,
            worktree=root,
            expect_tool="code_test_runner",
            expect_request_id=expected_request_id,
        )
    except Exception:
        errors = ["receipt verification failed"]
    inputs = receipt.get("inputs")
    ws_digest = _as_digest(inputs.get("workspace")) if isinstance(inputs, Mapping) else None
    receipt_id = receipt.get("receipt_id")
    if not isinstance(errors, list) or errors or ws_digest is None or not isinstance(receipt_id, str) or not receipt_id:
        return "INCOMPLETE", "trusted_test_attestation_unavailable"
    result["receipt_id"] = receipt_id
    result["attestation"] = "router_signed_receipt"
    return "PASS", "verified"
