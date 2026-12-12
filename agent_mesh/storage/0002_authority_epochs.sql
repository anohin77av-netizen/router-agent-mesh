-- Migration: 0002_authority_epochs
-- Target runtime DB: <external_state_dir>/execution_ledger.sqlite3
-- Applied atomically via ExecutionLedgerStore.apply_migration() under BEGIN IMMEDIATE.

CREATE TABLE IF NOT EXISTS authority_epochs (
    workspace_id TEXT PRIMARY KEY CHECK (length(trim(workspace_id)) >= 1),
    current_epoch INTEGER NOT NULL CHECK (current_epoch >= 1),
    updated_at_utc TEXT NOT NULL,
    updated_by TEXT NOT NULL DEFAULT 'v7_local_sqlite',
    reason_code TEXT NOT NULL DEFAULT 'EPOCH_INIT'
);

CREATE TRIGGER IF NOT EXISTS trg_authority_epochs_monotonic
BEFORE UPDATE OF current_epoch ON authority_epochs
FOR EACH ROW
WHEN NEW.current_epoch < OLD.current_epoch
BEGIN
    SELECT RAISE(ABORT, 'AUTHORITY_EPOCH_REGRESSION_FORBIDDEN');
END;

CREATE TRIGGER IF NOT EXISTS trg_authority_epochs_no_delete
BEFORE DELETE ON authority_epochs
FOR EACH ROW
BEGIN
    SELECT RAISE(ABORT, 'AUTHORITY_EPOCH_DELETE_FORBIDDEN');
END;

CREATE TABLE IF NOT EXISTS v7_authority_permits (
    permit_id TEXT PRIMARY KEY CHECK (length(permit_id) >= 8),
    task_id TEXT NOT NULL CHECK (length(task_id) >= 4),
    canonical_id TEXT NOT NULL CHECK (length(canonical_id) >= 5),
    schema_digest TEXT NOT NULL CHECK (length(schema_digest) = 64),
    input_digest TEXT NOT NULL CHECK (length(input_digest) = 64),
    workspace_id TEXT NOT NULL CHECK (length(trim(workspace_id)) >= 1),
    authority_epoch INTEGER NOT NULL CHECK (authority_epoch >= 1),
    authority_mode TEXT NOT NULL CHECK (authority_mode IN ('shadow', 'enforce')),
    issuer TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('ISSUED', 'REDEEMED', 'REVOKED', 'EXPIRED')),
    redeemed_attempt_id TEXT,
    issued_at_utc TEXT NOT NULL,
    expires_at_utc TEXT NOT NULL,
    redeemed_at_utc TEXT,
    revoked_at_utc TEXT,
    revoked_reason TEXT
);

CREATE INDEX IF NOT EXISTS idx_v7_permits_workspace_status
    ON v7_authority_permits(workspace_id, status, authority_epoch);
CREATE INDEX IF NOT EXISTS idx_v7_permits_task
    ON v7_authority_permits(task_id, status);
