//! Postgres tier of the pool admission store (`pool_store.rs`).
//!
//! ACID, stated plainly: admission (duplicate check + bound check
//! + insert), claim (`Admitted → Running`), and finish (outcome
//! insert + terminal transition + chain append) are each a single
//! transaction on this tier. Serialisation inside a transaction
//! uses a transaction-scoped advisory lock — one lock for the
//! admission seam, one for the receipt-chain tail — so the bound
//! and the chain order are facts of the database, not of any
//! process's memory. This is the CP tier: under partition it
//! refuses rather than diverging (the in-memory tier in
//! `pool_store.rs` is the AP-labelled dev tier and claims neither
//! ACID nor durability).
//!
//! SQLite is refused as a store tier, as everywhere in this
//! crate. Runtime queries only — no compile-time `DATABASE_URL`
//! (same discipline as `durable.rs`).

use crate::pool_store::{
    AdmissionRecord, AdmissionState, AdmitOutcome, ClaimOutcome, OutcomeDraft, PoolOutcome,
    SagaRecord, StoreError,
};
use sqlx::Row;
use sqlx::postgres::PgPool;

/// Migration for the pool tables (`sql/pool_admissions.sql`).
pub const MIGRATION_SQL: &str = include_str!("../sql/pool_admissions.sql");

/// Advisory-lock keys for the two serial seams. Fixed constants:
/// every pool instance in the estate serialises on the same two
/// locks, which is the point.
const ADMIT_LOCK: i64 = 0x6d69_7472_6564_0001; // "mitred" + seam 1
const CHAIN_LOCK: i64 = 0x6d69_7472_6564_0002; // "mitred" + seam 2

fn backend(e: sqlx::Error) -> StoreError {
    StoreError::Backend(e.to_string())
}

/// Postgres-backed [`crate::pool_store::AdmissionStore`].
#[derive(Debug, Clone)]
pub struct PgAdmissionStore {
    pool: PgPool,
}

impl PgAdmissionStore {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Apply the migration (idempotent DDL).
    pub async fn migrate(&self) -> Result<(), StoreError> {
        sqlx::raw_sql(MIGRATION_SQL)
            .execute(&self.pool)
            .await
            .map_err(backend)?;
        Ok(())
    }
}

fn state_of(row: &sqlx::postgres::PgRow) -> Result<AdmissionState, StoreError> {
    let label: String = row.get("state");
    AdmissionState::from_label(&label)
        .ok_or_else(|| StoreError::Malformed(format!("unknown admission state {label}")))
}

fn record_of(row: &sqlx::postgres::PgRow) -> Result<AdmissionRecord, StoreError> {
    Ok(AdmissionRecord {
        admission_id: row.get("admission_id"),
        tenant: row.get("tenant"),
        idempotency_key: row.get("idempotency_key"),
        kind: row.get("kind"),
        input_sha256: row.get("input_sha256"),
        seed: row.get::<Option<i64>, _>("seed").map(|s| s as u64),
        state: state_of(row)?,
    })
}

fn outcome_of(row: &sqlx::postgres::PgRow) -> Result<PoolOutcome, StoreError> {
    let saga: SagaRecord = serde_json::from_value(row.get("saga"))
        .map_err(|e| StoreError::Malformed(format!("saga: {e}")))?;
    Ok(PoolOutcome {
        admission_id: row.get("admission_id"),
        tenant: row.get("tenant"),
        status: row.get("status"),
        result_sha256: row.get("result_sha256"),
        backend: row.get("backend"),
        summary: row.get("summary"),
        saga,
        chain_seq: row.get::<i64, _>("chain_seq") as u64,
        prev_receipt_hash: row.get("prev_receipt_hash"),
        receipt_hash: row.get("receipt_hash"),
    })
}

impl crate::pool_store::AdmissionStore for PgAdmissionStore {
    async fn admit(
        &self,
        record: AdmissionRecord,
        queue_bound: usize,
    ) -> Result<AdmitOutcome, StoreError> {
        let mut tx = self.pool.begin().await.map_err(backend)?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(ADMIT_LOCK)
            .execute(&mut *tx)
            .await
            .map_err(backend)?;
        let existing = sqlx::query(
            "SELECT admission_id, state FROM mitred_pool_admissions \
             WHERE tenant = $1 AND idempotency_key = $2",
        )
        .bind(&record.tenant)
        .bind(&record.idempotency_key)
        .fetch_optional(&mut *tx)
        .await
        .map_err(backend)?;
        if let Some(row) = existing {
            let state = state_of(&row)?;
            let admission_id: String = row.get("admission_id");
            tx.rollback().await.map_err(backend)?;
            return Ok(AdmitOutcome::Duplicate {
                admission_id,
                state,
            });
        }
        let depth: i64 = sqlx::query(
            "SELECT COUNT(*) AS n FROM mitred_pool_admissions \
             WHERE state IN ('admitted', 'running')",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(backend)?
        .get("n");
        if depth >= queue_bound as i64 {
            tx.rollback().await.map_err(backend)?;
            return Ok(AdmitOutcome::Shed {
                depth: depth as usize,
                bound: queue_bound,
            });
        }
        sqlx::query(
            "INSERT INTO mitred_pool_admissions \
             (admission_id, tenant, idempotency_key, kind, input_sha256, seed, state) \
             VALUES ($1, $2, $3, $4, $5, $6, 'admitted')",
        )
        .bind(&record.admission_id)
        .bind(&record.tenant)
        .bind(&record.idempotency_key)
        .bind(&record.kind)
        .bind(&record.input_sha256)
        .bind(record.seed.map(|s| s as i64))
        .execute(&mut *tx)
        .await
        .map_err(backend)?;
        tx.commit().await.map_err(backend)?;
        Ok(AdmitOutcome::Admitted)
    }

    async fn claim(&self, admission_id: &str) -> Result<ClaimOutcome, StoreError> {
        // One statement: the transition and the ownership test are
        // the same atomic operation.
        let claimed = sqlx::query(
            "UPDATE mitred_pool_admissions SET state = 'running' \
             WHERE admission_id = $1 AND state = 'admitted' \
             RETURNING admission_id",
        )
        .bind(admission_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(backend)?;
        if claimed.is_some() {
            return Ok(ClaimOutcome::Claimed);
        }
        let row = sqlx::query("SELECT state FROM mitred_pool_admissions WHERE admission_id = $1")
            .bind(admission_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(backend)?;
        match row {
            None => Ok(ClaimOutcome::Unknown),
            Some(row) => Ok(ClaimOutcome::AlreadyHandled {
                state: state_of(&row)?,
            }),
        }
    }

    async fn finish(&self, draft: OutcomeDraft) -> Result<PoolOutcome, StoreError> {
        if draft.terminal_state.is_open() {
            return Err(StoreError::Malformed(format!(
                "finish called with non-terminal state {}",
                draft.terminal_state.label()
            )));
        }
        let mut tx = self.pool.begin().await.map_err(backend)?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(CHAIN_LOCK)
            .execute(&mut *tx)
            .await
            .map_err(backend)?;
        // The admission must be Running: finish is the second half
        // of a claim, and a finish without one is refused, so a
        // duplicated finish cannot append a second receipt.
        let updated = sqlx::query(
            "UPDATE mitred_pool_admissions SET state = $2 \
             WHERE admission_id = $1 AND state = 'running'",
        )
        .bind(&draft.admission_id)
        .bind(draft.terminal_state.label())
        .execute(&mut *tx)
        .await
        .map_err(backend)?;
        if updated.rows_affected() != 1 {
            tx.rollback().await.map_err(backend)?;
            return Err(StoreError::Malformed(format!(
                "finish for {}: admission is not in running state",
                draft.admission_id
            )));
        }
        let tail = sqlx::query(
            "SELECT chain_seq, receipt_hash FROM mitred_pool_outcomes \
             ORDER BY chain_seq DESC LIMIT 1",
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(backend)?;
        let (chain_seq, prev) = match &tail {
            Some(row) => (
                row.get::<i64, _>("chain_seq") + 1,
                row.get::<String, _>("receipt_hash"),
            ),
            None => (0, crate::pool_store::genesis_receipt_hash()),
        };
        // Recompute the receipt here rather than trusting a caller:
        // the chain is only as honest as its least-checked append.
        let receipt = crate::pool_store::receipt_hash_for(&prev, &draft);
        sqlx::query(
            "INSERT INTO mitred_pool_outcomes \
             (chain_seq, admission_id, tenant, status, result_sha256, backend, \
              summary, saga, prev_receipt_hash, receipt_hash) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(chain_seq)
        .bind(&draft.admission_id)
        .bind(&draft.tenant)
        .bind(&draft.status)
        .bind(&draft.result_sha256)
        .bind(&draft.backend)
        .bind(&draft.summary)
        .bind(
            serde_json::to_value(&draft.saga)
                .map_err(|e| StoreError::Malformed(format!("saga: {e}")))?,
        )
        .bind(&prev)
        .bind(&receipt)
        .execute(&mut *tx)
        .await
        .map_err(backend)?;
        tx.commit().await.map_err(backend)?;
        Ok(PoolOutcome {
            admission_id: draft.admission_id.clone(),
            tenant: draft.tenant.clone(),
            status: draft.status.clone(),
            result_sha256: draft.result_sha256.clone(),
            backend: draft.backend.clone(),
            summary: draft.summary.clone(),
            saga: draft.saga.clone(),
            chain_seq: chain_seq as u64,
            prev_receipt_hash: prev,
            receipt_hash: receipt,
        })
    }

    async fn record(&self, admission_id: &str) -> Option<AdmissionRecord> {
        let row = sqlx::query(
            "SELECT admission_id, tenant, idempotency_key, kind, input_sha256, seed, state \
             FROM mitred_pool_admissions WHERE admission_id = $1",
        )
        .bind(admission_id)
        .fetch_optional(&self.pool)
        .await
        .ok()?;
        row.as_ref().and_then(|r| record_of(r).ok())
    }

    async fn outcome(&self, admission_id: &str) -> Option<PoolOutcome> {
        let row = sqlx::query(
            "SELECT chain_seq, admission_id, tenant, status, result_sha256, backend, \
                    summary, saga, prev_receipt_hash, receipt_hash \
             FROM mitred_pool_outcomes WHERE admission_id = $1",
        )
        .bind(admission_id)
        .fetch_optional(&self.pool)
        .await
        .ok()?;
        row.as_ref().and_then(|r| outcome_of(r).ok())
    }

    async fn outcomes(&self) -> Vec<PoolOutcome> {
        let rows = sqlx::query(
            "SELECT chain_seq, admission_id, tenant, status, result_sha256, backend, \
                    summary, saga, prev_receipt_hash, receipt_hash \
             FROM mitred_pool_outcomes ORDER BY chain_seq ASC",
        )
        .fetch_all(&self.pool)
        .await
        .unwrap_or_default();
        rows.iter().filter_map(|r| outcome_of(r).ok()).collect()
    }

    async fn open_count(&self) -> usize {
        let row = sqlx::query(
            "SELECT COUNT(*) AS n FROM mitred_pool_admissions \
             WHERE state IN ('admitted', 'running')",
        )
        .fetch_one(&self.pool)
        .await;
        match row {
            Ok(row) => row.get::<i64, _>("n") as usize,
            Err(_) => 0,
        }
    }
}
