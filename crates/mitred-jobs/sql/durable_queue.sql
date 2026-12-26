-- mitred durable job queue (Postgres-first, CP). 2026-12-25.
-- HelixDB fallback is a custom Backend design, AP-labelled; SQLite refused.
-- Invariants:
--   * (tenant, lane, idempotency_key) is identity everywhere; no
--     cross-tenant dedupe, no lane cross-talk.
--   * Dedupe claim and outcome commit atomically: evidence ledger row
--     and job -> done in one transaction, so crash-mid-job redelivers
--     (at-least-once) and duplicate-after-commit never re-probes.
--   * Leases expire; expired leases requeue or dead-letter by attempt
--     bound. Heartbeat extends only the owner's lease.
CREATE TABLE IF NOT EXISTS mitred_jobs_durable (
    tenant          TEXT NOT NULL,
    lane            TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    payload         JSONB NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending','leased','done','dead')),
    attempts        INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    max_attempts    INTEGER NOT NULL CHECK (max_attempts >= 1),
    lease_owner     TEXT,
    lease_expires_at TIMESTAMPTZ,
    heartbeat_at    TIMESTAMPTZ,
    available_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_error      TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant, lane, idempotency_key)
);
CREATE INDEX IF NOT EXISTS mitred_jobs_durable_claim_idx
    ON mitred_jobs_durable (lane, status, available_at);
CREATE INDEX IF NOT EXISTS mitred_jobs_durable_lease_idx
    ON mitred_jobs_durable (status, lease_expires_at);

-- Durable evidence ledger: exactly one committed outcome per job
-- identity. Insert-or-nothing is the idempotent-effect commit point.
CREATE TABLE IF NOT EXISTS mitred_evidence_ledger (
    tenant          TEXT NOT NULL,
    lane            TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    status          TEXT NOT NULL,
    outcome         JSONB NOT NULL,
    evidence_sha256 TEXT NOT NULL CHECK (evidence_sha256 ~ '^[0-9a-f]{64}$'),
    committed_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant, lane, idempotency_key)
);
