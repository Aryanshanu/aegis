-- Project Aegis: Immutable Append-Only Audit Ledger

CREATE TABLE IF NOT EXISTS aegis_audit_log (
    id BIGSERIAL PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    agent_id TEXT NOT NULL,
    session_id TEXT,
    tool TEXT NOT NULL,
    target TEXT,
    risk_level TEXT NOT NULL,
    verdict TEXT NOT NULL,
    status_code INT NOT NULL,
    latency_ms DOUBLE PRECISION NOT NULL,
    sanitized BOOLEAN NOT NULL DEFAULT FALSE,
    redactions_count INT NOT NULL DEFAULT 0,
    ipi_detected BOOLEAN NOT NULL DEFAULT FALSE,
    policy_allowed BOOLEAN NOT NULL DEFAULT FALSE,
    anomaly_flagged BOOLEAN NOT NULL DEFAULT FALSE,
    council_invoked BOOLEAN NOT NULL DEFAULT FALSE,
    council_vetoed BOOLEAN NOT NULL DEFAULT FALSE,
    kill_switch_triggered BOOLEAN NOT NULL DEFAULT FALSE,
    reasons JSONB NOT NULL DEFAULT '[]'::jsonb,
    council_votes JSONB NOT NULL DEFAULT '[]'::jsonb,
    payload_hash TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    record_hash TEXT NOT NULL,
    output_quarantined BOOLEAN NOT NULL DEFAULT FALSE
);

-- Upgrade path for ledgers created before output scanning existed.
ALTER TABLE aegis_audit_log ADD COLUMN IF NOT EXISTS output_quarantined BOOLEAN NOT NULL DEFAULT FALSE;

CREATE INDEX IF NOT EXISTS idx_aegis_audit_agent_ts ON aegis_audit_log (agent_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_aegis_audit_verdict ON aegis_audit_log (verdict, timestamp DESC);
-- Used by the gateway on startup to find the chain head and resume the chain.
CREATE INDEX IF NOT EXISTS idx_aegis_audit_prev_hash ON aegis_audit_log (prev_hash);

CREATE TABLE IF NOT EXISTS aegis_forensic_dumps (
    id BIGSERIAL PRIMARY KEY,
    dump_id TEXT NOT NULL UNIQUE,
    agent_id TEXT NOT NULL,
    triggered_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    reason TEXT NOT NULL,
    latency_ms DOUBLE PRECISION NOT NULL,
    snapshot JSONB NOT NULL
);

-- Enforce append-only immutability at the database layer
CREATE OR REPLACE FUNCTION prevent_audit_mutation()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'aegis_audit_log is append-only; UPDATE and DELETE are forbidden';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_immutable_audit_update ON aegis_audit_log;
CREATE TRIGGER trg_immutable_audit_update
BEFORE UPDATE OR DELETE ON aegis_audit_log
FOR EACH ROW EXECUTE FUNCTION prevent_audit_mutation();

-- Row triggers do not fire on TRUNCATE, so block it with a statement trigger.
DROP TRIGGER IF EXISTS trg_immutable_audit_truncate ON aegis_audit_log;
CREATE TRIGGER trg_immutable_audit_truncate
BEFORE TRUNCATE ON aegis_audit_log
FOR EACH STATEMENT EXECUTE FUNCTION prevent_audit_mutation();
