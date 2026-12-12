"""Persistent SQLite V7AuthorityClient backed by external execution_ledger.sqlite3.

Target repo path: agent_mesh/storage/authority_store.py
Companion migration: agent_mesh/storage/0002_authority_epochs.sql

Invariants:
- External state_dir: strictly outside repo_root (enforced via ExecutionLedgerStore).
- ACID WAL transactions: isolation_level=None + BEGIN IMMEDIATE + synchronous=FULL + FK ON.
- Monotonic authority_epoch: survives restarts and blocks regression at DB trigger level.
- Single-use AuthorityPermit: atomic ISSUED -> REDEEMED CAS; idempotent retry for the same
  attempt_id; PermitReplayError for any other attempt_id; PermitBindingMismatchError on any
  field tampering; StaleEpochError on superseded/future epoch; persisted EXPIRED transitions.
- Ledger FK coherence: atomically mirrors permits into `authority_permits` whenever parent
  `tasks(task_id)` exists, and records audit entries in `state_transitions` (`entity_type='permit'`).
"""

from __future__ import annotations

import secrets
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ..authority_bridge import (
    AuthorityBridgeError,
    AuthorityUnavailableError,
    PermitReplayError,
    PolicyDeniedError,
    StaleEpochError,
)
from ..contracts.execution_contracts import (
    AuthorityMode,
    AuthorityPermit,
    PermitStatus,
    utc_now_iso,
)
from .ledger_init import (
    DEFAULT_LEDGER_FILENAME,
    ExecutionLedgerStore,
)

AUTHORITY_MIGRATION_VERSION = "0002_authority_epochs"
DEFAULT_AUTHORITY_MIGRATION_PATH = Path(__file__).with_name("0002_authority_epochs.sql")


class PermitBindingMismatchError(PolicyDeniedError):
    """Raised when a permit is redeemed with mismatched workspace/task/capability/digests."""

    code: str = "PERMIT_BINDING_MISMATCH"


class PermitExpiredError(PolicyDeniedError):
    """Raised when a permit's expires_at_utc deadline has elapsed."""

    code: str = "PERMIT_EXPIRED"


class PermitRevokedError(PolicyDeniedError):
    """Raised when a permit was explicitly revoked before redemption."""

    code: str = "PERMIT_REVOKED"


def _parse_utc_iso(value: str) -> datetime:
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _is_expired_iso(expires_at_utc: str, now: datetime | None = None) -> bool:
    ref = now or datetime.now(timezone.utc)
    return ref >= _parse_utc_iso(expires_at_utc)


def _row_to_permit(row: sqlite3.Row) -> AuthorityPermit:
    return AuthorityPermit(
        permit_id=str(row["permit_id"]),
        task_id=str(row["task_id"]),
        canonical_id=str(row["canonical_id"]),
        schema_digest=str(row["schema_digest"]),
        input_digest=str(row["input_digest"]),
        workspace_id=str(row["workspace_id"]),
        authority_epoch=int(row["authority_epoch"]),
        authority_mode=AuthorityMode(str(row["authority_mode"])),
        issuer=str(row["issuer"]),
        status=PermitStatus(str(row["status"])),
        redeemed_attempt_id=(
            str(row["redeemed_attempt_id"]) if row["redeemed_attempt_id"] is not None else None
        ),
        issued_at_utc=str(row["issued_at_utc"]),
        expires_at_utc=str(row["expires_at_utc"]),
        redeemed_at_utc=(
            str(row["redeemed_at_utc"]) if row["redeemed_at_utc"] is not None else None
        ),
    )


class SQLiteV7AuthorityClient:
    """Thread-safe, restart-durable SQLite implementation of V7AuthorityClient."""

    def __init__(
        self,
        *,
        state_dir: str | Path | None = None,
        repo_root: str | Path | None = None,
        ledger: ExecutionLedgerStore | None = None,
        db_filename: str = DEFAULT_LEDGER_FILENAME,
        ddl_path: str | Path | None = None,
        migration_path: str | Path | None = None,
        initial_epoch: int = 1,
        permit_ttl_s: float = 180.0,
        issuer: str = "v7_local_sqlite",
        authority_mode: AuthorityMode = AuthorityMode.ENFORCE,
        require_existing_task: bool = False,
        auto_init: bool = True,
    ) -> None:
        if isinstance(initial_epoch, bool) or int(initial_epoch) < 1:
            raise ValueError(f"initial_epoch must be an integer >= 1, got {initial_epoch!r}")
        if isinstance(permit_ttl_s, bool) or float(permit_ttl_s) <= 0.0:
            raise ValueError(f"permit_ttl_s must be > 0.0, got {permit_ttl_s!r}")

        if ledger is not None:
            self.ledger = ledger
        else:
            if state_dir is None or repo_root is None:
                raise ValueError("Provide either `ledger` or both `state_dir` and `repo_root`")
            self.ledger = ExecutionLedgerStore(
                state_dir=state_dir,
                repo_root=repo_root,
                db_filename=db_filename,
                ddl_path=ddl_path,
                auto_init=False,
            )

        self.db_path = self.ledger.db_path
        self.state_dir = self.ledger.state_dir
        self.repo_root = self.ledger.repo_root
        self.migration_path = (
            Path(migration_path).expanduser().resolve()
            if migration_path is not None
            else DEFAULT_AUTHORITY_MIGRATION_PATH.resolve()
        )
        self._initial_epoch = int(initial_epoch)
        self._permit_ttl_s = float(permit_ttl_s)
        self._issuer = str(issuer)
        self._authority_mode = (
            authority_mode
            if isinstance(authority_mode, AuthorityMode)
            else AuthorityMode(str(authority_mode).lower())
        )
        if self._authority_mode not in {AuthorityMode.SHADOW, AuthorityMode.ENFORCE}:
            raise ValueError(
                f"Permit authority_mode must be 'shadow' or 'enforce', got {self._authority_mode!r}"
            )
        self.require_existing_task = bool(require_existing_task)
        self._lock = threading.RLock()

        if auto_init:
            self.initialize()

    # ------------------------------------------------------------------
    # Connection & explicit WAL transaction helpers
    # ------------------------------------------------------------------
    def _connect(self, *, timeout_s: float = 5.0) -> sqlite3.Connection:
        eff_timeout = max(0.05, float(timeout_s))
        busy_ms = max(50, int(eff_timeout * 1000))
        self.state_dir.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=eff_timeout,
            isolation_level=None,
        )
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA synchronous = FULL;")
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute(f"PRAGMA busy_timeout = {busy_ms};")
        except Exception:
            conn.close()
            raise
        return conn

    @contextmanager
    def _write_tx(self, *, timeout_s: float = 5.0) -> Iterator[sqlite3.Connection]:
        with self._lock:
            try:
                with closing(self._connect(timeout_s=timeout_s)) as conn:
                    conn.execute("BEGIN IMMEDIATE;")
                    try:
                        yield conn
                    except Exception:
                        if conn.in_transaction:
                            conn.execute("ROLLBACK;")
                        raise
                    else:
                        if conn.in_transaction:
                            conn.execute("COMMIT;")
            except sqlite3.OperationalError as exc:
                msg = str(exc).lower()
                if "locked" in msg or "busy" in msg:
                    raise AuthorityUnavailableError(
                        f"SQLite authority store busy/locked (timeout_s={timeout_s}): {exc}"
                    ) from exc
                raise

    @contextmanager
    def _read_conn(self, *, timeout_s: float = 1.0) -> Iterator[sqlite3.Connection]:
        try:
            with closing(self._connect(timeout_s=timeout_s)) as conn:
                yield conn
        except sqlite3.OperationalError as exc:
            msg = str(exc).lower()
            if "locked" in msg or "busy" in msg:
                raise AuthorityUnavailableError(
                    f"SQLite authority store busy/locked (timeout_s={timeout_s}): {exc}"
                ) from exc
            raise

    def initialize(self) -> list[str]:
        """Ensure base ledger (0001) and authority epochs (0002) migrations are applied."""
        applied = list(self.ledger.initialize())
        if self.ledger.apply_migration(
            version=AUTHORITY_MIGRATION_VERSION,
            ddl_path=self.migration_path,
        ):
            applied.append(AUTHORITY_MIGRATION_VERSION)
        return applied

    # ------------------------------------------------------------------
    # Internal SQLite helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _validate_workspace_id(workspace_id: str) -> str:
        clean = str(workspace_id or "").strip()
        if not clean:
            raise ValueError("workspace_id must be a non-empty string")
        return clean

    def _ensure_epoch_row_locked(
        self,
        conn: sqlite3.Connection,
        workspace_id: str,
        *,
        actor: str = "v7_local_sqlite",
    ) -> int:
        conn.execute(
            """
            INSERT OR IGNORE INTO authority_epochs (
                workspace_id, current_epoch, updated_at_utc, updated_by, reason_code
            ) VALUES (?, ?, ?, ?, 'EPOCH_INIT')
            """,
            (workspace_id, self._initial_epoch, utc_now_iso(), actor),
        )
        row = conn.execute(
            "SELECT current_epoch FROM authority_epochs WHERE workspace_id = ?",
            (workspace_id,),
        ).fetchone()
        assert row is not None
        return int(row["current_epoch"])

    @staticmethod
    def _mirror_to_ledger_permits_locked(
        conn: sqlite3.Connection,
        permit: AuthorityPermit,
        *,
        require_existing_task: bool = False,
    ) -> bool:
        """Mirror permit into `authority_permits` when parent `tasks(task_id)` exists."""
        task_exists = (
            conn.execute(
                "SELECT 1 FROM tasks WHERE task_id = ?",
                (permit.task_id,),
            ).fetchone()
            is not None
        )
        if not task_exists:
            if require_existing_task:
                raise KeyError(f"Task not found for permit FK: {permit.task_id!r}")
            return False

        conn.execute(
            """
            INSERT INTO authority_permits (
                permit_id, task_id, canonical_id, schema_digest, input_digest,
                workspace_id, authority_epoch, authority_mode, issuer, status,
                redeemed_attempt_id, issued_at_utc, expires_at_utc, redeemed_at_utc
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(permit_id) DO UPDATE SET
                status = excluded.status,
                authority_mode = CASE
                    WHEN authority_permits.authority_mode = 'shadow' AND excluded.authority_mode = 'enforce'
                    THEN authority_permits.authority_mode
                    ELSE excluded.authority_mode
                END,
                redeemed_attempt_id = excluded.redeemed_attempt_id,
                redeemed_at_utc = excluded.redeemed_at_utc
            """,
            (
                permit.permit_id,
                permit.task_id,
                permit.canonical_id,
                permit.schema_digest,
                permit.input_digest,
                permit.workspace_id,
                int(permit.authority_epoch),
                permit.authority_mode.value,
                permit.issuer,
                permit.status.value,
                permit.redeemed_attempt_id,
                permit.issued_at_utc,
                permit.expires_at_utc,
                permit.redeemed_at_utc,
            ),
        )
        return True

    @staticmethod
    def _record_permit_transition_locked(
        conn: sqlite3.Connection,
        *,
        permit_id: str,
        from_state: str | None,
        to_state: str,
        reason_code: str,
        actor: str,
        authority_epoch: int,
        correlation_id: str,
        created_at_utc: str,
    ) -> None:
        conn.execute(
            """
            INSERT INTO state_transitions (
                entity_type, entity_id, from_state, to_state,
                reason_code, actor, authority_epoch, correlation_id, created_at_utc
            ) VALUES ('permit', ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                permit_id,
                from_state,
                to_state,
                reason_code,
                actor,
                int(authority_epoch),
                correlation_id,
                created_at_utc,
            ),
        )

    # ------------------------------------------------------------------
    # V7AuthorityClient protocol + management API
    # ------------------------------------------------------------------
    def get_current_epoch(self, workspace_id: str, *, timeout_s: float = 1.0) -> int:
        ws = self._validate_workspace_id(workspace_id)
        with self._read_conn(timeout_s=timeout_s) as conn:
            row = conn.execute(
                "SELECT current_epoch FROM authority_epochs WHERE workspace_id = ?",
                (ws,),
            ).fetchone()
            return int(row["current_epoch"]) if row is not None else self._initial_epoch

    def bump_epoch(
        self,
        workspace_id: str,
        *,
        actor: str = "v7_local_sqlite",
        reason_code: str = "EPOCH_BUMP",
        timeout_s: float = 5.0,
    ) -> int:
        ws = self._validate_workspace_id(workspace_id)
        now = utc_now_iso()
        with self._write_tx(timeout_s=timeout_s) as conn:
            conn.execute(
                """
                INSERT INTO authority_epochs (
                    workspace_id, current_epoch, updated_at_utc, updated_by, reason_code
                ) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(workspace_id) DO UPDATE SET
                    current_epoch = authority_epochs.current_epoch + 1,
                    updated_at_utc = excluded.updated_at_utc,
                    updated_by = excluded.updated_by,
                    reason_code = excluded.reason_code
                """,
                (ws, self._initial_epoch + 1, now, actor, reason_code),
            )
            row = conn.execute(
                "SELECT current_epoch FROM authority_epochs WHERE workspace_id = ?",
                (ws,),
            ).fetchone()
            assert row is not None
            return int(row["current_epoch"])

    def evaluate_policy(
        self,
        *,
        workspace_id: str,
        principal_role: str,
        principal_scopes: tuple[str, ...],
        canonical_id: str,
        schema_digest: str,
        input_digest: str,
        expected_epoch: int,
        timeout_s: float = 1.0,
    ) -> tuple[bool, int, str]:
        del principal_role, principal_scopes, canonical_id, schema_digest, input_digest
        ws = self._validate_workspace_id(workspace_id)
        current = self.get_current_epoch(ws, timeout_s=timeout_s)
        if isinstance(expected_epoch, bool) or int(expected_epoch) < 1:
            return False, current, "INVALID_EPOCH"
        exp = int(expected_epoch)
        if exp < current:
            return False, current, "STALE_EPOCH"
        if exp > current:
            return False, current, "FUTURE_EPOCH_INVALID"
        return True, current, "ALLOW"

    def issue_permit(
        self,
        *,
        task_id: str,
        workspace_id: str,
        canonical_id: str,
        schema_digest: str,
        input_digest: str,
        ttl_s: float | None = None,
        authority_mode: AuthorityMode | None = None,
        issuer: str | None = None,
        actor: str = "v7_local_sqlite",
        timeout_s: float = 5.0,
    ) -> AuthorityPermit:
        ws = self._validate_workspace_id(workspace_id)
        eff_ttl = self._permit_ttl_s if ttl_s is None else float(ttl_s)
        if eff_ttl <= 0.0:
            raise ValueError(f"ttl_s must be > 0.0, got {eff_ttl!r}")

        eff_mode = authority_mode or self._authority_mode
        if eff_mode not in {AuthorityMode.SHADOW, AuthorityMode.ENFORCE}:
            raise ValueError(f"Permit authority_mode must be 'shadow' or 'enforce', got {eff_mode!r}")

        with self._write_tx(timeout_s=timeout_s) as conn:
            epoch = self._ensure_epoch_row_locked(conn, ws, actor=actor)
            now_dt = datetime.now(timezone.utc)
            exp_dt = now_dt + timedelta(seconds=eff_ttl)
            permit = AuthorityPermit(
                permit_id=f"prm_{secrets.token_hex(12)}",
                task_id=task_id,
                canonical_id=canonical_id,
                schema_digest=schema_digest,
                input_digest=input_digest,
                workspace_id=ws,
                authority_epoch=epoch,
                authority_mode=eff_mode,
                issuer=issuer or self._issuer,
                status=PermitStatus.ISSUED,
                issued_at_utc=now_dt.isoformat(),
                expires_at_utc=exp_dt.isoformat(),
            )
            conn.execute(
                """
                INSERT INTO v7_authority_permits (
                    permit_id, task_id, canonical_id, schema_digest, input_digest,
                    workspace_id, authority_epoch, authority_mode, issuer, status,
                    redeemed_attempt_id, issued_at_utc, expires_at_utc,
                    redeemed_at_utc, revoked_at_utc, revoked_reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'ISSUED', NULL, ?, ?, NULL, NULL, NULL)
                """,
                (
                    permit.permit_id,
                    permit.task_id,
                    permit.canonical_id,
                    permit.schema_digest,
                    permit.input_digest,
                    permit.workspace_id,
                    int(permit.authority_epoch),
                    permit.authority_mode.value,
                    permit.issuer,
                    permit.issued_at_utc,
                    permit.expires_at_utc,
                ),
            )
            self._mirror_to_ledger_permits_locked(
                conn,
                permit,
                require_existing_task=self.require_existing_task,
            )
            self._record_permit_transition_locked(
                conn,
                permit_id=permit.permit_id,
                from_state=None,
                to_state=PermitStatus.ISSUED.value,
                reason_code="PERMIT_ISSUED",
                actor=actor,
                authority_epoch=epoch,
                correlation_id=permit.task_id,
                created_at_utc=permit.issued_at_utc,
            )
            return permit

    def redeem_permit(
        self,
        *,
        permit_id: str,
        task_id: str,
        attempt_id: str,
        workspace_id: str,
        canonical_id: str,
        schema_digest: str,
        input_digest: str,
        expected_epoch: int,
        timeout_s: float = 1.0,
        actor: str = "v7_local_sqlite",
    ) -> AuthorityPermit:
        ws = self._validate_workspace_id(workspace_id)
        if not attempt_id or not str(attempt_id).strip():
            raise PolicyDeniedError("attempt_id must be a non-empty string")

        expired_now = False
        redeemed_permit: AuthorityPermit | None = None

        with self._write_tx(timeout_s=timeout_s) as conn:
            epoch_row = conn.execute(
                "SELECT current_epoch FROM authority_epochs WHERE workspace_id = ?",
                (ws,),
            ).fetchone()
            current_epoch = (
                int(epoch_row["current_epoch"]) if epoch_row is not None else self._initial_epoch
            )
            if isinstance(expected_epoch, bool) or int(expected_epoch) != current_epoch:
                raise StaleEpochError(
                    f"expected_epoch={expected_epoch} != current_epoch={current_epoch}"
                )

            row = conn.execute(
                "SELECT * FROM v7_authority_permits WHERE permit_id = ?",
                (permit_id,),
            ).fetchone()
            if row is None:
                raise PolicyDeniedError(f"Unknown permit_id: {permit_id}")

            permit = _row_to_permit(row)
            mismatched_fields: list[str] = []
            if permit.workspace_id != ws:
                mismatched_fields.append("workspace_id")
            if permit.task_id != task_id:
                mismatched_fields.append("task_id")
            if permit.canonical_id != canonical_id:
                mismatched_fields.append("canonical_id")
            if permit.schema_digest != schema_digest:
                mismatched_fields.append("schema_digest")
            if permit.input_digest != input_digest:
                mismatched_fields.append("input_digest")
            if mismatched_fields:
                raise PermitBindingMismatchError(
                    "Permit binding mismatch (tampered fields: "
                    + ", ".join(mismatched_fields)
                    + ")"
                )

            if permit.authority_epoch != current_epoch:
                raise StaleEpochError(
                    f"Permit bound to superseded authority_epoch={permit.authority_epoch} "
                    f"(current={current_epoch})"
                )

            if permit.authority_mode != AuthorityMode.ENFORCE:
                raise PolicyDeniedError(
                    f"Permit {permit_id} has authority_mode={permit.authority_mode.value!r} "
                    "and cannot be redeemed under ENFORCE mode"
                )

            if permit.status == PermitStatus.REVOKED:
                raise PermitRevokedError(f"Permit {permit_id} was revoked")

            if permit.status == PermitStatus.EXPIRED:
                raise PermitExpiredError(f"Permit {permit_id} expired")

            if permit.status == PermitStatus.REDEEMED:
                if permit.redeemed_attempt_id == attempt_id:
                    return permit
                raise PermitReplayError(
                    f"Permit {permit_id} already redeemed by attempt {permit.redeemed_attempt_id}"
                )

            now_dt = datetime.now(timezone.utc)
            now_iso = now_dt.isoformat()
            if _is_expired_iso(permit.expires_at_utc, now=now_dt):
                conn.execute(
                    """
                    UPDATE v7_authority_permits
                    SET status = 'EXPIRED'
                    WHERE permit_id = ? AND status = 'ISSUED'
                    """,
                    (permit_id,),
                )
                expired_permit = permit.model_copy(update={"status": PermitStatus.EXPIRED})
                self._mirror_to_ledger_permits_locked(conn, expired_permit)
                self._record_permit_transition_locked(
                    conn,
                    permit_id=permit_id,
                    from_state=PermitStatus.ISSUED.value,
                    to_state=PermitStatus.EXPIRED.value,
                    reason_code="PERMIT_EXPIRED",
                    actor=actor,
                    authority_epoch=current_epoch,
                    correlation_id=attempt_id,
                    created_at_utc=now_iso,
                )
                expired_now = True
            else:
                cur = conn.execute(
                    """
                    UPDATE v7_authority_permits
                    SET status = 'REDEEMED',
                        redeemed_attempt_id = ?,
                        redeemed_at_utc = ?
                    WHERE permit_id = ? AND status = 'ISSUED'
                    """,
                    (attempt_id, now_iso, permit_id),
                )
                if cur.rowcount != 1:
                    raise PermitReplayError(f"Concurrent CAS conflict redeeming permit {permit_id}")
                redeemed_permit = permit.model_copy(
                    update={
                        "status": PermitStatus.REDEEMED,
                        "redeemed_attempt_id": attempt_id,
                        "redeemed_at_utc": now_iso,
                    }
                )
                self._mirror_to_ledger_permits_locked(conn, redeemed_permit)
                self._record_permit_transition_locked(
                    conn,
                    permit_id=permit_id,
                    from_state=PermitStatus.ISSUED.value,
                    to_state=PermitStatus.REDEEMED.value,
                    reason_code="PERMIT_REDEEMED",
                    actor=actor,
                    authority_epoch=current_epoch,
                    correlation_id=attempt_id,
                    created_at_utc=now_iso,
                )

        if expired_now:
            raise PermitExpiredError(f"Permit {permit_id} expired")
        assert redeemed_permit is not None
        return redeemed_permit

    def revoke_permit(
        self,
        permit_id: str,
        *,
        reason: str = "OPERATOR_REVOKED",
        actor: str = "v7_local_sqlite",
        timeout_s: float = 5.0,
    ) -> AuthorityPermit:
        now_iso = utc_now_iso()
        with self._write_tx(timeout_s=timeout_s) as conn:
            row = conn.execute(
                "SELECT * FROM v7_authority_permits WHERE permit_id = ?",
                (permit_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Permit not found: {permit_id!r}")
            permit = _row_to_permit(row)
            if permit.status == PermitStatus.REVOKED:
                return permit
            if permit.status == PermitStatus.REDEEMED:
                raise PermitReplayError(
                    f"Cannot revoke permit {permit_id} already redeemed by {permit.redeemed_attempt_id}"
                )
            conn.execute(
                """
                UPDATE v7_authority_permits
                SET status = 'REVOKED',
                    revoked_at_utc = ?,
                    revoked_reason = ?
                WHERE permit_id = ? AND status IN ('ISSUED', 'EXPIRED')
                """,
                (now_iso, reason, permit_id),
            )
            revoked = permit.model_copy(update={"status": PermitStatus.REVOKED})
            self._mirror_to_ledger_permits_locked(conn, revoked)
            self._record_permit_transition_locked(
                conn,
                permit_id=permit_id,
                from_state=permit.status.value,
                to_state=PermitStatus.REVOKED.value,
                reason_code=reason,
                actor=actor,
                authority_epoch=permit.authority_epoch,
                correlation_id=permit.task_id,
                created_at_utc=now_iso,
            )
            return revoked

    def get_permit(self, permit_id: str, *, timeout_s: float = 1.0) -> AuthorityPermit | None:
        with self._read_conn(timeout_s=timeout_s) as conn:
            row = conn.execute(
                "SELECT * FROM v7_authority_permits WHERE permit_id = ?",
                (permit_id,),
            ).fetchone()
            return _row_to_permit(row) if row is not None else None


__all__ = [
    "AUTHORITY_MIGRATION_VERSION",
    "AuthorityBridgeError",
    "DEFAULT_AUTHORITY_MIGRATION_PATH",
    "PermitBindingMismatchError",
    "PermitExpiredError",
    "PermitReplayError",
    "PermitRevokedError",
    "PolicyDeniedError",
    "SQLiteV7AuthorityClient",
    "StaleEpochError",
]
