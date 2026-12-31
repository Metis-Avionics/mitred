-- mitred pool substrate: admission (outbox) + inbox + outcome
-- (receipt chain) tables. Postgres tier: ACID — admission and every
-- state transition are single transactions (see pool_pg.rs).
-- Records carry references and hashes, never payloads (CIA /
-- confidentiality leg): the job payload lives only in the Apalis
-- backend's own tables, never here.

CREATE TABLE IF NOT EXISTS mitred_pool_admissions (
    admission_id    TEXT PRIMARY KEY,
    tenant          TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    kind            TEXT NOT NULL,
    input_sha256    TEXT NOT NULL,
    seed            BIGINT,
    state           TEXT NOT NULL
        CHECK (state IN ('admitted', 'running', 'completed', 'failed')),
    UNIQUE (tenant, idempotency_key)
);

CREATE INDEX IF NOT EXISTS mitred_pool_admissions_open
    ON mitred_pool_admissions (state) WHERE state IN ('admitted', 'running');

CREATE TABLE IF NOT EXISTS mitred_pool_outcomes (
    chain_seq       BIGINT PRIMARY KEY,
    admission_id    TEXT NOT NULL REFERENCES mitred_pool_admissions (admission_id),
    tenant          TEXT NOT NULL,
    status          TEXT NOT NULL,
    result_sha256   TEXT NOT NULL,
    backend         TEXT NOT NULL,
    summary         JSONB NOT NULL,
    saga            JSONB NOT NULL,
    prev_receipt_hash TEXT NOT NULL,
    receipt_hash    TEXT NOT NULL UNIQUE
);
