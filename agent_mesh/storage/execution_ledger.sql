-- Target runtime file: <external_state_dir>/execution_ledger.sqlite3
-- Required connection pragmas on every open:
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;

CREATE TABLE IF NOT EXISTS tasks (
    task_id             TEXT PRIMARY KEY,
    workspace_id        TEXT NOT NULL,
    idempotency_key     TEXT NOT NULL,
    canonical_id        TEXT NOT NULL,
    schema_digest       TEXT NOT NULL CHECK (length(schema_digest) = 64),
    input_digest        TEXT NOT NULL CHECK (length(input_digest) = 64),
    effect              TEXT NOT NULL,
    source_surface      TEXT NOT NULL,
    principal_role      TEXT NOT NULL,
    correlation_id      TEXT NOT NULL,
    parent_task_id      TEXT,
    hop_depth           INTEGER NOT NULL DEFAULT 0 CHECK (hop_depth >= 0),
    worktree_path       TEXT,
    base_git_head       TEXT,
    task_state          TEXT NOT NULL CHECK (task_state IN (
                            'NEW','STAGED','IN_PROGRESS','QUARANTINED',
                            'ACCEPTED','FAILED','CANCELED','STOP_UNKNOWN_HOLD'
                        )),
    acceptance_state    TEXT NOT NULL DEFAULT 'PENDING' CHECK (acceptance_state IN (
                            'PENDING','QUARANTINED_READY','QUARANTINED_STALE',
                            'VERIFYING','ACCEPTED','REJECTED_VERIFICATION',
                            'EVIDENCE_INCOMPLETE'
                        )),
    active_attempt_id   TEXT,
    staging_id          TEXT UNIQUE,
    confirmation_nonce  TEXT,
    staging_expires_at  REAL,
    created_at_utc      TEXT NOT NULL,
    updated_at_utc      TEXT NOT NULL,
    UNIQUE (workspace_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS authority_permits (
    permit_id           TEXT PRIMARY KEY,
    task_id             TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE RESTRICT,
    canonical_id        TEXT NOT NULL,
    schema_digest       TEXT NOT NULL CHECK (length(schema_digest) = 64),
    input_digest        TEXT NOT NULL CHECK (length(input_digest) = 64),
    workspace_id        TEXT NOT NULL,
    authority_epoch     INTEGER NOT NULL CHECK (authority_epoch >= 1),
    authority_mode      TEXT NOT NULL CHECK (authority_mode IN ('shadow', 'enforce')),
    issuer              TEXT NOT NULL,
    status              TEXT NOT NULL CHECK (status IN ('ISSUED', 'REDEEMED', 'REVOKED', 'EXPIRED')),
    redeemed_attempt_id TEXT,
    issued_at_utc       TEXT NOT NULL,
    expires_at_utc      TEXT NOT NULL,
    redeemed_at_utc     TEXT
);

CREATE TABLE IF NOT EXISTS attempts (
    attempt_id          TEXT PRIMARY KEY,
    task_id             TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE RESTRICT,
    attempt_seq         INTEGER NOT NULL CHECK (attempt_seq >= 1),
    attempt_nonce       TEXT NOT NULL UNIQUE,
    job_name            TEXT NOT NULL UNIQUE,
    run_dir             TEXT NOT NULL UNIQUE,
    authority_epoch     INTEGER NOT NULL CHECK (authority_epoch >= 1),
    permit_id           TEXT REFERENCES authority_permits(permit_id) ON DELETE RESTRICT,
    correlation_id      TEXT NOT NULL,
    hop_signature       TEXT NOT NULL,
    session_mode        TEXT NOT NULL,
    backend_plane       TEXT,
    deadline_s          REAL NOT NULL CHECK (deadline_s > 0 AND deadline_s <= 3600),
    attempt_state       TEXT NOT NULL CHECK (attempt_state IN (
                            'RESERVED','AUTHORIZING','DISPATCHING','RUNNING',
                            'CANCEL_REQUESTED','DELIVERY_UNKNOWN','COMPLETED_RAW',
                            'TIMED_OUT_CONFIRMED','CANCELED_CONFIRMED',
                            'FAILED_PRE_DISPATCH','REJECTED_POLICY','STOP_UNKNOWN'
                        )),
    delivery_state      TEXT NOT NULL CHECK (delivery_state IN (
                            'NOT_SENT','DISPATCHED','ACKED',
                            'DELIVERY_RETRIED','DELIVERY_UNKNOWN','DELIVERY_FAILED'
                        )),
    cleanup_state       TEXT NOT NULL CHECK (cleanup_state IN (
                            'NOT_APPLICABLE','PENDING','VERIFIED','QUARANTINED','UNKNOWN'
                        )),
    stop_confirmed      INTEGER NOT NULL DEFAULT 0 CHECK (stop_confirmed IN (0, 1)),
    complete_tree       INTEGER NOT NULL DEFAULT 0 CHECK (complete_tree IN (0, 1)),
    raw_exit_code       INTEGER,
    failure_class       TEXT,
    started_at_utc      TEXT NOT NULL,
    finished_at_utc     TEXT,
    UNIQUE (task_id, attempt_seq)
);

CREATE TABLE IF NOT EXISTS evidence_receipts (
    receipt_id          TEXT PRIMARY KEY,
    task_id             TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE RESTRICT,
    attempt_id          TEXT NOT NULL UNIQUE REFERENCES attempts(attempt_id) ON DELETE RESTRICT,
    canonical_id        TEXT NOT NULL,
    schema_digest       TEXT NOT NULL CHECK (length(schema_digest) = 64),
    input_digest        TEXT NOT NULL CHECK (length(input_digest) = 64),
    output_digest       TEXT NOT NULL CHECK (length(output_digest) = 64),
    authority_epoch     INTEGER NOT NULL,
    permit_id           TEXT,
    outcome             TEXT NOT NULL,
    cleanup_state       TEXT NOT NULL,
    complete_tree       INTEGER NOT NULL CHECK (complete_tree IN (0, 1)),
    candidate_sha256    TEXT,
    manifest_sha256     TEXT,
    artifact_digest     TEXT,
    verifier_verdict    TEXT CHECK (verifier_verdict IS NULL OR verifier_verdict IN ('PASS', 'FAIL', 'STALE', 'INCOMPLETE')),
    verifier_digest     TEXT,
    fallback_used       INTEGER NOT NULL DEFAULT 0 CHECK (fallback_used IN (0, 1)),
    fallback_reason     TEXT,
    gpu_profile_json    TEXT,
    shadow_diff_json    TEXT,
    receipt_sha256      TEXT NOT NULL CHECK (length(receipt_sha256) = 64),
    created_at_utc      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS state_transitions (
    seq_id              INTEGER PRIMARY KEY AUTOINCREMENT,
    entity_type         TEXT NOT NULL CHECK (entity_type IN ('task', 'attempt', 'permit', 'acceptance')),
    entity_id           TEXT NOT NULL,
    from_state          TEXT,
    to_state            TEXT NOT NULL,
    reason_code         TEXT NOT NULL,
    actor               TEXT NOT NULL,
    authority_epoch     INTEGER NOT NULL,
    correlation_id      TEXT NOT NULL,
    created_at_utc      TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tasks_state ON tasks(workspace_id, task_state);
CREATE INDEX IF NOT EXISTS idx_attempts_active ON attempts(attempt_state, delivery_state);
CREATE INDEX IF NOT EXISTS idx_permits_lookup ON authority_permits(workspace_id, status, authority_epoch);
CREATE INDEX IF NOT EXISTS idx_transitions_entity ON state_transitions(entity_type, entity_id, seq_id);
