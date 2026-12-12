"""WP5-4: Desktop lease with monotonic fencing, safe terminal CWD, and pytest reconciliation.

MK1: Zero win32com/pythoncom/pywintypes imports (process inspection uses ctypes/kernel32).
MK7: Logs never emit secrets or raw owner labels.
"""

from __future__ import annotations

import contextlib
import ctypes
from dataclasses import dataclass
from enum import Enum
import hashlib
import json
import logging
import math
import os
from pathlib import Path
import sqlite3
import sys
import threading
import time
from types import TracebackType
from typing import TYPE_CHECKING, Any, Callable, ContextManager, Iterator, Literal, Protocol, Self
import uuid
import xml.etree.ElementTree as ET
from xml.parsers import expat

if TYPE_CHECKING:
    from agent_mesh.gateway_contract_hook import ContractDispatchContext

__all__ = [
    "DesktopLeaseError",
    "LockOrderViolationError",
    "LeaseBusyError",
    "StaleFencingTokenError",
    "LeaseStoreError",
    "UnsafeCwdError",
    "PytestReconciliationError",
    "ProcessIdentity",
    "ProcessInspector",
    "LeaseRecord",
    "DesktopLeaseManager",
    "DesktopLeaseHandle",
    "kompas_slot_scope",
    "kompas_slot_held",
    "validate_terminal_cwd",
    "DeliveryOutcome",
    "VerificationDecisionLike",
    "PytestDeliveryReconciliation",
    "write_pytest_delivery_manifest",
    "reconcile_pytest_delivery_unknown",
]

logger = logging.getLogger(__name__)


class DesktopLeaseError(Exception):
    """Base error for desktop lease, CWD validation, and delivery reconciliation."""


class LockOrderViolationError(DesktopLeaseError):
    """DesktopLease acquire attempted while _KOMPAS_SLOT is held (fail-closed)."""


class LeaseBusyError(DesktopLeaseError):
    """Lease is held by a live owner within TTL; takeover forbidden."""


class StaleFencingTokenError(DesktopLeaseError):
    """Supplied fencing token or lease identity is stale or inactive."""


class LeaseStoreError(DesktopLeaseError):
    """SQLite WAL lease store failure or integrity violation."""


class UnsafeCwdError(DesktopLeaseError):
    """Terminal cwd violates worktree containment or canonicalization rules."""


class PytestReconciliationError(DesktopLeaseError):
    """Pytest delivery reconciliation failed or could not clear unknown state."""


_KOMPAS_SLOT_MUTEX = threading.Lock()
_KOMPAS_SLOT_HOLDERS: dict[int, int] = {}


@contextlib.contextmanager
def kompas_slot_scope() -> Iterator[None]:
    """Track _KOMPAS_SLOT ownership per thread so DesktopLease -> _KOMPAS_SLOT cannot invert."""
    tid = threading.get_ident()
    with _KOMPAS_SLOT_MUTEX:
        _KOMPAS_SLOT_HOLDERS[tid] = _KOMPAS_SLOT_HOLDERS.get(tid, 0) + 1
    try:
        yield
    finally:
        with _KOMPAS_SLOT_MUTEX:
            depth = _KOMPAS_SLOT_HOLDERS.get(tid, 0) - 1
            if depth > 0:
                _KOMPAS_SLOT_HOLDERS[tid] = depth
            else:
                _KOMPAS_SLOT_HOLDERS.pop(tid, None)


def kompas_slot_held() -> bool:
    """Return True if any thread in this process currently holds _KOMPAS_SLOT."""
    with _KOMPAS_SLOT_MUTEX:
        return bool(_KOMPAS_SLOT_HOLDERS)


_CREATE_TIME_TOLERANCE_S = 1.0


@dataclass(frozen=True, slots=True)
class ProcessIdentity:
    pid: int
    create_time: float


class ProcessInspector(Protocol):
    def current_identity(self) -> ProcessIdentity: ...

    def is_alive(self, identity: ProcessIdentity) -> bool: ...


if sys.platform == "win32":
    _PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    _ERROR_INVALID_PARAMETER = 87
    _FILETIME_EPOCH_DELTA_100NS = 116444736000000000

    class _FILETIME(ctypes.Structure):
        _fields_ = [
            ("dwLowDateTime", ctypes.c_ulong),
            ("dwHighDateTime", ctypes.c_ulong),
        ]

    def _filetime_to_epoch(ft: _FILETIME) -> float:
        value = (int(ft.dwHighDateTime) << 32) | int(ft.dwLowDateTime)
        return (value - _FILETIME_EPOCH_DELTA_100NS) / 1e7

    class WindowsProcessInspector:
        """Inspect Windows process liveness and creation time via kernel32 only (MK1)."""

        def __init__(self) -> None:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.OpenProcess.argtypes = (ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong)
            k32.OpenProcess.restype = ctypes.c_void_p
            k32.GetProcessTimes.argtypes = (
                ctypes.c_void_p,
                ctypes.POINTER(_FILETIME),
                ctypes.POINTER(_FILETIME),
                ctypes.POINTER(_FILETIME),
                ctypes.POINTER(_FILETIME),
            )
            k32.GetProcessTimes.restype = ctypes.c_int
            k32.CloseHandle.argtypes = (ctypes.c_void_p,)
            k32.CloseHandle.restype = ctypes.c_int
            k32.GetCurrentProcess.restype = ctypes.c_void_p
            self._k32: Any = k32

        def _times(self, handle: Any) -> tuple[float, bool] | None:
            creation = _FILETIME()
            exit_t = _FILETIME()
            kernel_t = _FILETIME()
            user_t = _FILETIME()
            ok = int(
                self._k32.GetProcessTimes(
                    handle,
                    ctypes.byref(creation),
                    ctypes.byref(exit_t),
                    ctypes.byref(kernel_t),
                    ctypes.byref(user_t),
                )
            )
            if not ok:
                return None
            exited = ((int(exit_t.dwHighDateTime) << 32) | int(exit_t.dwLowDateTime)) != 0
            return _filetime_to_epoch(creation), exited

        def current_identity(self) -> ProcessIdentity:
            times = self._times(self._k32.GetCurrentProcess())
            if times is None:
                raise DesktopLeaseError("GetProcessTimes(self) failed")
            return ProcessIdentity(pid=os.getpid(), create_time=times[0])

        def is_alive(self, identity: ProcessIdentity) -> bool:
            if identity.pid <= 0:
                return True
            handle = self._k32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, 0, identity.pid)
            if not handle:
                return ctypes.get_last_error() != _ERROR_INVALID_PARAMETER
            try:
                times = self._times(handle)
                if times is None:
                    return True
                create_time, exited = times
                if exited:
                    return False
                return abs(create_time - identity.create_time) <= _CREATE_TIME_TOLERANCE_S
            finally:
                self._k32.CloseHandle(handle)


class PosixProcInspector:
    """POSIX /proc process inspector for non-Windows test environments."""

    def __init__(self) -> None:
        sysconf = getattr(os, "sysconf", None)
        if sysconf is None:
            raise DesktopLeaseError("os.sysconf unavailable")
        self._hz = int(sysconf("SC_CLK_TCK"))
        self._btime = self._read_btime()
        self._read_starttime(os.getpid())

    @staticmethod
    def _read_btime() -> float:
        with open("/proc/stat", encoding="ascii") as fh:
            for line in fh:
                if line.startswith("btime "):
                    return float(line.split()[1])
        raise DesktopLeaseError("btime missing in /proc/stat")

    def _read_starttime(self, pid: int) -> tuple[float, str]:
        with open(f"/proc/{pid}/stat", encoding="ascii", errors="replace") as fh:
            data = fh.read()
        tail = data[data.rindex(")") + 2 :].split()
        state = tail[0]
        starttime_ticks = int(tail[19])
        return self._btime + starttime_ticks / self._hz, state

    def current_identity(self) -> ProcessIdentity:
        create_time, _ = self._read_starttime(os.getpid())
        return ProcessIdentity(pid=os.getpid(), create_time=create_time)

    def is_alive(self, identity: ProcessIdentity) -> bool:
        if identity.pid <= 0:
            return True
        try:
            create_time, state = self._read_starttime(identity.pid)
        except (FileNotFoundError, ProcessLookupError):
            return False
        except (OSError, ValueError, IndexError):
            return True
        if state == "Z":
            return False
        return abs(create_time - identity.create_time) <= _CREATE_TIME_TOLERANCE_S


class KillOnlyProcessInspector:
    """Fallback POSIX inspector when /proc is unavailable."""

    def current_identity(self) -> ProcessIdentity:
        return ProcessIdentity(pid=os.getpid(), create_time=0.0)

    def is_alive(self, identity: ProcessIdentity) -> bool:
        if sys.platform == "win32" or identity.pid <= 0:
            return True
        try:
            os.kill(identity.pid, 0)
        except ProcessLookupError:
            return False
        except OSError:
            return True
        return True


def _default_process_inspector() -> ProcessInspector:
    if sys.platform == "win32":
        return WindowsProcessInspector()
    try:
        return PosixProcInspector()
    except (OSError, ValueError, DesktopLeaseError):
        return KillOnlyProcessInspector()


_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS desktop_lease (
    resource TEXT PRIMARY KEY NOT NULL,
    fencing_token INTEGER NOT NULL CHECK (fencing_token >= 0),
    lease_id TEXT,
    owner_pid INTEGER,
    owner_create_time REAL,
    owner_label TEXT NOT NULL DEFAULT '',
    acquired_at REAL,
    heartbeat_at REAL,
    ttl_seconds REAL,
    CHECK ((owner_pid IS NULL) = (lease_id IS NULL)),
    CHECK ((owner_pid IS NULL) = (owner_create_time IS NULL)),
    CHECK ((owner_pid IS NULL) = (acquired_at IS NULL)),
    CHECK ((owner_pid IS NULL) = (heartbeat_at IS NULL)),
    CHECK ((owner_pid IS NULL) = (ttl_seconds IS NULL))
)
"""


@dataclass(frozen=True, slots=True)
class LeaseRecord:
    resource: str
    fencing_token: int
    lease_id: str | None
    owner: ProcessIdentity | None
    owner_label: str
    acquired_at: float | None
    heartbeat_at: float | None
    ttl_seconds: float | None


class DesktopLeaseManager:
    """SQLite WAL single-row lease with monotonic fencing and (pid, create_time) liveness."""

    def __init__(
        self,
        db_path: str | os.PathLike[str],
        *,
        resource: str = "desktop",
        ttl_s: float = 60.0,
        ttl_seconds: float | None = None,
        process_inspector: ProcessInspector | None = None,
        inspector: ProcessInspector | None = None,
        kompas_slot_guard: Callable[[], bool] | None = None,
        busy_timeout_ms: int = 5000,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not resource:
            raise ValueError("resource must be non-empty")
        effective_ttl = ttl_s if ttl_seconds is None else ttl_seconds
        if not math.isfinite(effective_ttl) or effective_ttl <= 0:
            raise ValueError("ttl_s must be finite and > 0")
        if busy_timeout_ms < 0:
            raise ValueError("busy_timeout_ms must be >= 0")
        resolved_inspector = inspector if inspector is not None else process_inspector
        self._db_path = Path(os.fspath(db_path)).resolve(strict=False)
        self._resource = resource
        self._ttl = float(effective_ttl)
        self._inspector: ProcessInspector = (
            resolved_inspector if resolved_inspector is not None else _default_process_inspector()
        )
        self._guard: Callable[[], bool] = (
            kompas_slot_guard if kompas_slot_guard is not None else kompas_slot_held
        )
        self._busy_timeout_ms = busy_timeout_ms
        self._clock = clock
        self._lock = threading.RLock()
        self._schema_ready = False

    def _connect(self) -> sqlite3.Connection:
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(
            self._db_path,
            timeout=self._busy_timeout_ms / 1000.0,
            isolation_level=None,
            check_same_thread=False,
        )
        try:
            conn.execute(f"PRAGMA busy_timeout={self._busy_timeout_ms}")
            row = conn.execute("PRAGMA journal_mode=WAL").fetchone()
            mode = str(row[0]).lower() if row is not None else ""
            if mode != "wal":
                raise LeaseStoreError(
                    f"WAL unavailable (journal_mode={mode!r}); local filesystem required"
                )
            conn.execute("PRAGMA synchronous=FULL")
        except BaseException:
            conn.close()
            raise
        return conn

    @contextlib.contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    yield conn
                except BaseException:
                    with contextlib.suppress(sqlite3.Error):
                        conn.execute("ROLLBACK")
                    raise
                conn.execute("COMMIT")
            finally:
                conn.close()

    def _ensure_schema(self) -> None:
        with self._lock:
            if self._schema_ready:
                return
            with self._transaction() as conn:
                conn.execute(_SCHEMA_SQL)
                conn.execute(
                    "INSERT OR IGNORE INTO desktop_lease (resource, fencing_token) VALUES (?, 0)",
                    (self._resource,),
                )
                conn.execute("PRAGMA user_version=1")
            self._schema_ready = True

    def _read_record(self, conn: sqlite3.Connection) -> LeaseRecord | None:
        row = conn.execute(
            "SELECT fencing_token, lease_id, owner_pid, owner_create_time, owner_label,"
            " acquired_at, heartbeat_at, ttl_seconds FROM desktop_lease WHERE resource=?",
            (self._resource,),
        ).fetchone()
        if row is None:
            return None
        owner: ProcessIdentity | None = None
        if row[2] is not None:
            owner = ProcessIdentity(pid=int(row[2]), create_time=float(row[3]))
        return LeaseRecord(
            resource=self._resource,
            fencing_token=int(row[0]),
            lease_id=str(row[1]) if row[1] is not None else None,
            owner=owner,
            owner_label=str(row[4]),
            acquired_at=float(row[5]) if row[5] is not None else None,
            heartbeat_at=float(row[6]) if row[6] is not None else None,
            ttl_seconds=float(row[7]) if row[7] is not None else None,
        )

    def _owner_alive(self, owner: ProcessIdentity) -> bool:
        try:
            return bool(self._inspector.is_alive(owner))
        except Exception as exc:
            logger.warning("liveness probe failed (%s); fail-closed -> alive", type(exc).__name__)
            return True

    def acquire(self, *, owner_label: str = "") -> DesktopLeaseHandle:
        """Acquire the lease, failing closed on _KOMPAS_SLOT inversion or active TTL owner."""
        if self._guard():
            raise LockOrderViolationError(
                "DesktopLease acquire while _KOMPAS_SLOT is held; "
                "required lock hierarchy: DesktopLease -> _KOMPAS_SLOT"
            )
        identity = self._inspector.current_identity()
        if identity.pid <= 0:
            raise DesktopLeaseError("invalid current process identity")
        try:
            self._ensure_schema()
            with self._transaction() as conn:
                record = self._read_record(conn)
                if record is None:
                    raise LeaseStoreError("lease row missing")
                now = self._clock()
                if record.owner is not None:
                    if record.heartbeat_at is None or record.ttl_seconds is None:
                        raise LeaseStoreError("corrupt lease row: missing heartbeat/ttl")
                    expired = (now - record.heartbeat_at) > record.ttl_seconds
                    alive = self._owner_alive(record.owner)
                    if alive and not expired:
                        raise LeaseBusyError(
                            f"lease busy: resource={self._resource} "
                            f"pid={record.owner.pid} token={record.fencing_token}"
                        )
                    logger.warning(
                        "desktop lease takeover: resource=%s old_pid=%d new_token=%d reason=%s",
                        self._resource,
                        record.owner.pid,
                        record.fencing_token + 1,
                        "dead_process" if not alive else "ttl_expired",
                    )
                new_token = record.fencing_token + 1
                lease_id = uuid.uuid4().hex
                cursor = conn.execute(
                    "UPDATE desktop_lease SET fencing_token=?, lease_id=?, owner_pid=?,"
                    " owner_create_time=?, owner_label=?, acquired_at=?, heartbeat_at=?,"
                    " ttl_seconds=? WHERE resource=? AND fencing_token=?",
                    (
                        new_token,
                        lease_id,
                        identity.pid,
                        identity.create_time,
                        owner_label,
                        now,
                        now,
                        self._ttl,
                        self._resource,
                        record.fencing_token,
                    ),
                )
                if cursor.rowcount != 1:
                    raise LeaseStoreError("lease row changed under IMMEDIATE transaction")
            return DesktopLeaseHandle(
                manager=self,
                resource=self._resource,
                fencing_token=new_token,
                lease_id=lease_id,
                owner=identity,
                ttl_seconds=self._ttl,
                heartbeat_at=now,
            )
        except sqlite3.Error as exc:
            raise LeaseStoreError(f"lease store failure: {exc}") from exc

    def inspect(self) -> LeaseRecord | None:
        try:
            self._ensure_schema()
            with self._lock:
                conn = self._connect()
                try:
                    return self._read_record(conn)
                finally:
                    conn.close()
        except sqlite3.Error as exc:
            raise LeaseStoreError(f"lease store failure: {exc}") from exc

    def current_token(self) -> int:
        record = self.inspect()
        if record is None:
            raise LeaseStoreError("lease row missing")
        return record.fencing_token

    def validate_fencing_token(self, token: int) -> None:
        """Validate that token matches current active owner's fencing token."""
        record = self.inspect()
        if record is None or record.owner is None or token != record.fencing_token:
            current = record.fencing_token if record is not None else None
            raise StaleFencingTokenError(
                f"fencing token rejected: supplied={token} current={current} "
                f"active={record is not None and record.owner is not None}"
            )

    def as_context_provider(
        self, *, owner_label: str = ""
    ) -> Callable[[ContractDispatchContext], ContextManager[bool]]:
        """Adapt DesktopLeaseManager to RestrictedOpsAdapter(desktop_lease=...)."""

        @contextlib.contextmanager
        def _provide(plan: ContractDispatchContext) -> Iterator[bool]:
            label = owner_label or f"{plan.principal_role}:{plan.attempt_id}"
            handle = self.acquire(owner_label=label)
            try:
                handle.assert_valid()
                yield True
            finally:
                with contextlib.suppress(StaleFencingTokenError, LeaseStoreError):
                    handle.release()

        return _provide


class DesktopLeaseHandle:
    """Fenced lease handle whose renew/release/assert_valid fail closed on stale tokens."""

    def __init__(
        self,
        *,
        manager: DesktopLeaseManager,
        resource: str,
        fencing_token: int,
        lease_id: str,
        owner: ProcessIdentity,
        ttl_seconds: float,
        heartbeat_at: float,
    ) -> None:
        self._manager = manager
        self._resource = resource
        self._fencing_token = fencing_token
        self._lease_id = lease_id
        self._owner = owner
        self._ttl = ttl_seconds
        self._heartbeat = heartbeat_at
        self._released = False
        self._lock = threading.Lock()

    @property
    def resource(self) -> str:
        return self._resource

    @property
    def fencing_token(self) -> int:
        return self._fencing_token

    @property
    def lease_id(self) -> str:
        return self._lease_id

    @property
    def owner(self) -> ProcessIdentity:
        return self._owner

    @property
    def expires_at(self) -> float:
        with self._lock:
            return self._heartbeat + self._ttl

    def renew(self) -> None:
        with self._lock:
            if self._released:
                raise StaleFencingTokenError("lease already released")
            now = self._manager._clock()
            try:
                with self._manager._transaction() as conn:
                    cursor = conn.execute(
                        "UPDATE desktop_lease SET heartbeat_at=? WHERE resource=?"
                        " AND fencing_token=? AND lease_id=? AND owner_pid=? AND owner_create_time=?",
                        (
                            now,
                            self._resource,
                            self._fencing_token,
                            self._lease_id,
                            self._owner.pid,
                            self._owner.create_time,
                        ),
                    )
                    if cursor.rowcount != 1:
                        raise StaleFencingTokenError(
                            f"stale fencing token {self._fencing_token} "
                            f"for resource {self._resource}"
                        )
            except sqlite3.Error as exc:
                raise LeaseStoreError(f"lease store failure: {exc}") from exc
            self._heartbeat = now

    def release(self) -> None:
        """Idempotent fenced release that never clears another owner's lease."""
        with self._lock:
            if self._released:
                return
            try:
                with self._manager._transaction() as conn:
                    cursor = conn.execute(
                        "UPDATE desktop_lease SET lease_id=NULL, owner_pid=NULL,"
                        " owner_create_time=NULL, owner_label='', acquired_at=NULL,"
                        " heartbeat_at=NULL, ttl_seconds=NULL"
                        " WHERE resource=? AND fencing_token=? AND lease_id=?",
                        (self._resource, self._fencing_token, self._lease_id),
                    )
                    if cursor.rowcount != 1:
                        raise StaleFencingTokenError(
                            f"stale fencing token {self._fencing_token} "
                            f"for resource {self._resource}"
                        )
            except sqlite3.Error as exc:
                raise LeaseStoreError(f"lease store failure: {exc}") from exc
            self._released = True

    def assert_valid(self) -> None:
        with self._lock:
            if self._released:
                raise StaleFencingTokenError("lease already released")
        record = self._manager.inspect()
        if (
            record is None
            or record.owner is None
            or record.fencing_token != self._fencing_token
            or record.lease_id != self._lease_id
        ):
            raise StaleFencingTokenError(
                f"lease no longer valid: resource={self._resource} token={self._fencing_token}"
            )

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.release()


def _resolve_existing_dir(raw: str | os.PathLike[str], *, what: str) -> Path:
    text = os.fspath(raw)
    if not text or not text.strip():
        raise UnsafeCwdError(f"{what}: empty path")
    drive, tail = os.path.splitdrive(text)
    if drive and not tail.startswith(("/", "\\")):
        raise UnsafeCwdError(f"{what}: drive-relative path forbidden")
    if not os.path.isabs(text):
        raise UnsafeCwdError(f"{what}: absolute path required")
    if ".." in Path(text).parts:
        raise UnsafeCwdError(f"{what}: parent traversal forbidden")
    try:
        resolved = Path(text).resolve(strict=True)
        is_dir = resolved.is_dir()
    except (OSError, RuntimeError) as exc:
        raise UnsafeCwdError(f"{what}: cannot resolve path ({type(exc).__name__})") from exc
    if not is_dir:
        raise UnsafeCwdError(f"{what}: not an existing directory")
    return resolved


def _is_within(candidate: Path, root: Path) -> bool:
    return Path(os.path.normcase(str(candidate))).is_relative_to(
        Path(os.path.normcase(str(root)))
    )


def validate_terminal_cwd(cwd: str | os.PathLike[str], worktree_root: str | os.PathLike[str]) -> Path:
    """Resolve cwd and worktree_root strictly and reject escapes via junctions or symlinks."""
    root = _resolve_existing_dir(worktree_root, what="worktree_root")
    target = _resolve_existing_dir(cwd, what="cwd")
    if not _is_within(target, root):
        raise UnsafeCwdError("cwd resolves outside the assigned worktree (symlink/junction escape)")
    return target


_MANIFEST_SCHEMA_VERSION = 1
_MANIFEST_MAX_BYTES = 1 << 20
_JUNIT_MAX_BYTES = 32 << 20
_HEX64 = set("0123456789abcdef")


class DeliveryOutcome(Enum):
    DELIVERED_PASS = "delivered_pass"
    DELIVERED_FAIL = "delivered_fail"
    UNKNOWN = "unknown"
    CONFLICT = "conflict"


class VerificationDecisionLike(Protocol):
    @property
    def verifier_verdict(self) -> Literal["PASS", "FAIL", "STALE", "INCOMPLETE"]: ...

    @property
    def can_accept(self) -> bool: ...


@dataclass(frozen=True, slots=True)
class PytestDeliveryReconciliation:
    task_id: str
    outcome: DeliveryOutcome
    rerun_required: bool
    manual_review_required: bool
    reason: str
    exit_code: int | None = None
    tests: int = 0
    failures: int = 0
    errors: int = 0
    skipped: int = 0


def _unknown(task_id: str, reason: str, exit_code: int | None = None) -> PytestDeliveryReconciliation:
    return PytestDeliveryReconciliation(
        task_id=task_id,
        outcome=DeliveryOutcome.UNKNOWN,
        rerun_required=True,
        manual_review_required=False,
        reason=reason,
        exit_code=exit_code,
    )


def _conflict(task_id: str, reason: str, exit_code: int | None = None) -> PytestDeliveryReconciliation:
    return PytestDeliveryReconciliation(
        task_id=task_id,
        outcome=DeliveryOutcome.CONFLICT,
        rerun_required=False,
        manual_review_required=True,
        reason=reason,
        exit_code=exit_code,
    )


class _JunitDtdForbiddenError(Exception):
    """Raised when expat encounters a DOCTYPE or entity declaration."""


def _assert_no_xml_dtd(data: bytes) -> None:
    parser = expat.ParserCreate()

    def _reject_dtd(*_args: object) -> None:
        raise _JunitDtdForbiddenError()

    parser.StartDoctypeDeclHandler = _reject_dtd
    parser.EntityDeclHandler = _reject_dtd
    parser.UnparsedEntityDeclHandler = _reject_dtd
    parser.NotationDeclHandler = _reject_dtd
    try:
        parser.Parse(data, True)
    except expat.ExpatError:
        return


def write_pytest_delivery_manifest(
    artifacts_dir: str | os.PathLike[str],
    *,
    task_id: str,
    exit_code: int,
    junit_relpath: str,
    manifest_name: str = "pytest_delivery.json",
) -> Path:
    """Write atomic pytest delivery commit manifest after junit XML is flushed to disk."""
    if not task_id:
        raise ValueError("task_id must be non-empty")
    if not junit_relpath or os.path.isabs(junit_relpath):
        raise ValueError("junit_relpath must be relative and non-empty")
    base = Path(os.fspath(artifacts_dir)).resolve(strict=True)
    junit_target = (base / junit_relpath).resolve(strict=True)
    if not _is_within(junit_target, base) or not junit_target.is_file():
        raise PytestReconciliationError("junit_relpath escapes artifacts_dir or is not a file")
    data = junit_target.read_bytes()
    if len(data) > _JUNIT_MAX_BYTES:
        raise ValueError("junit artifact too large")
    manifest = {
        "schema_version": _MANIFEST_SCHEMA_VERSION,
        "task_id": task_id,
        "exit_code": exit_code,
        "junit_path": junit_relpath,
        "junit_sha256": hashlib.sha256(data).hexdigest(),
    }
    tmp = base / f"{manifest_name}.tmp"
    dest = base / manifest_name
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, separators=(",", ":"))
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, dest)
    return dest


def reconcile_pytest_delivery_unknown(
    task_id: str,
    *,
    worktree_root: str | os.PathLike[str],
    artifacts_dir: str | os.PathLike[str],
    decision: VerificationDecisionLike,
    unknown_event: threading.Event | None = None,
    manifest_name: str = "pytest_delivery.json",
) -> PytestDeliveryReconciliation:
    """Reconcile _PYTEST_DELIVERY_UNKNOWN strictly against manifest, JUnit XML, and WorktreeVerificationDecision."""
    if not task_id:
        raise ValueError("task_id must be non-empty")
    result = _reconcile(
        task_id,
        worktree_root=worktree_root,
        artifacts_dir=artifacts_dir,
        decision=decision,
        manifest_name=manifest_name,
    )
    cleared = False
    if (
        unknown_event is not None
        and result.outcome is DeliveryOutcome.DELIVERED_PASS
        and decision.verifier_verdict == "PASS"
        and decision.can_accept is True
    ):
        unknown_event.clear()
        cleared = True
    logger.info(
        "pytest delivery reconciliation: task_id=%s outcome=%s reason=%s rerun=%s manual=%s cleared=%s",
        task_id,
        result.outcome.value,
        result.reason,
        result.rerun_required,
        result.manual_review_required,
        cleared,
    )
    return result


def _reconcile(
    task_id: str,
    *,
    worktree_root: str | os.PathLike[str],
    artifacts_dir: str | os.PathLike[str],
    decision: VerificationDecisionLike,
    manifest_name: str,
) -> PytestDeliveryReconciliation:
    verdict = decision.verifier_verdict
    if verdict == "STALE":
        return _unknown(task_id, "decision_stale")
    if verdict == "INCOMPLETE":
        return _unknown(task_id, "decision_incomplete")

    try:
        root = _resolve_existing_dir(worktree_root, what="worktree_root")
    except UnsafeCwdError:
        return _conflict(task_id, "worktree_root_unavailable")

    raw_artifacts = Path(os.fspath(artifacts_dir))
    try:
        artifacts = _resolve_existing_dir(artifacts_dir, what="artifacts_dir")
    except UnsafeCwdError:
        if not raw_artifacts.exists():
            return _unknown(task_id, "artifacts_missing")
        return _conflict(task_id, "artifacts_dir_invalid")
    if not _is_within(artifacts, root):
        return _conflict(task_id, "artifacts_escape_worktree")

    try:
        manifest_path = (artifacts / manifest_name).resolve(strict=True)
    except (OSError, RuntimeError):
        return _unknown(task_id, "manifest_missing")
    if not _is_within(manifest_path, artifacts):
        return _conflict(task_id, "manifest_escape")
    if not manifest_path.is_file():
        return _unknown(task_id, "manifest_missing")
    try:
        raw = manifest_path.read_bytes()
    except OSError:
        return _conflict(task_id, "manifest_unreadable")
    if len(raw) > _MANIFEST_MAX_BYTES:
        return _conflict(task_id, "manifest_too_large")
    try:
        parsed = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        return _conflict(task_id, "manifest_corrupt")
    if not isinstance(parsed, dict):
        return _conflict(task_id, "manifest_corrupt")
    manifest: dict[str, object] = parsed

    schema = manifest.get("schema_version")
    if not isinstance(schema, int) or isinstance(schema, bool) or schema != _MANIFEST_SCHEMA_VERSION:
        return _conflict(task_id, "manifest_schema_unsupported")
    manifest_task = manifest.get("task_id")
    if not isinstance(manifest_task, str) or not manifest_task:
        return _conflict(task_id, "manifest_corrupt")
    if manifest_task != task_id:
        return _unknown(task_id, "foreign_task_artifacts")
    exit_code = manifest.get("exit_code")
    if not isinstance(exit_code, int) or isinstance(exit_code, bool):
        return _conflict(task_id, "manifest_corrupt")
    junit_rel = manifest.get("junit_path")
    if not isinstance(junit_rel, str) or not junit_rel or os.path.isabs(junit_rel):
        return _conflict(task_id, "manifest_corrupt", exit_code)
    junit_sha = manifest.get("junit_sha256")
    if not isinstance(junit_sha, str) or len(junit_sha) != 64 or not set(junit_sha) <= _HEX64:
        return _conflict(task_id, "manifest_corrupt", exit_code)

    try:
        junit_path = (artifacts / junit_rel).resolve(strict=True)
    except (OSError, RuntimeError):
        return _conflict(task_id, "junit_missing", exit_code)
    if not _is_within(junit_path, artifacts) or not junit_path.is_file():
        return _conflict(task_id, "junit_escape_or_not_file", exit_code)
    try:
        junit_bytes = junit_path.read_bytes()
    except OSError:
        return _conflict(task_id, "junit_unreadable", exit_code)
    if len(junit_bytes) > _JUNIT_MAX_BYTES:
        return _conflict(task_id, "junit_too_large", exit_code)
    if hashlib.sha256(junit_bytes).hexdigest() != junit_sha:
        return _conflict(task_id, "junit_hash_mismatch", exit_code)
    lowered = junit_bytes.lower()
    if b"<!doctype" in lowered or b"<!entity" in lowered:
        return _conflict(task_id, "junit_dtd_forbidden", exit_code)
    try:
        _assert_no_xml_dtd(junit_bytes)
    except _JunitDtdForbiddenError:
        return _conflict(task_id, "junit_dtd_forbidden", exit_code)
    try:
        root_el = ET.fromstring(junit_bytes)
    except ET.ParseError:
        return _conflict(task_id, "junit_parse_error", exit_code)
    if root_el.tag not in ("testsuites", "testsuite"):
        return _conflict(task_id, "junit_root_invalid", exit_code)
    suites = list(root_el.iter("testsuite"))
    if not suites:
        return _conflict(task_id, "junit_no_suites", exit_code)

    tests = failures = errors = skipped = 0
    for suite in suites:
        try:
            t = int(suite.get("tests", ""))
            f = int(suite.get("failures", "0"))
            e = int(suite.get("errors", "0"))
            s = int(suite.get("skipped", "0"))
        except ValueError:
            return _conflict(task_id, "junit_counts_invalid", exit_code)
        if min(t, f, e, s) < 0:
            return _conflict(task_id, "junit_counts_invalid", exit_code)
        tests += t
        failures += f
        errors += e
        skipped += s

    if exit_code == 0:
        if tests <= 0 or failures > 0 or errors > 0:
            return _conflict(task_id, "exit0_contradicts_junit", exit_code)
        artifacts_pass = True
    elif exit_code == 1:
        if failures + errors <= 0:
            return _conflict(task_id, "exit1_contradicts_junit", exit_code)
        artifacts_pass = False
    elif exit_code in (2, 3, 4, 5):
        return _unknown(task_id, f"pytest_inconclusive_exit_{exit_code}", exit_code)
    else:
        return _conflict(task_id, "unexpected_exit_code", exit_code)

    if verdict == "PASS":
        if decision.can_accept is not True or not artifacts_pass:
            return _conflict(task_id, "decision_contradicts_artifacts", exit_code)
        return PytestDeliveryReconciliation(
            task_id=task_id,
            outcome=DeliveryOutcome.DELIVERED_PASS,
            rerun_required=False,
            manual_review_required=False,
            reason="artifacts_adopted",
            exit_code=exit_code,
            tests=tests,
            failures=failures,
            errors=errors,
            skipped=skipped,
        )

    if verdict == "FAIL":
        if decision.can_accept is True or artifacts_pass:
            return _conflict(task_id, "decision_contradicts_artifacts", exit_code)
        return PytestDeliveryReconciliation(
            task_id=task_id,
            outcome=DeliveryOutcome.DELIVERED_FAIL,
            rerun_required=False,
            manual_review_required=False,
            reason="verified_test_failure",
            exit_code=exit_code,
            tests=tests,
            failures=failures,
            errors=errors,
            skipped=skipped,
        )

    return _conflict(task_id, "decision_verdict_unsupported", exit_code)
