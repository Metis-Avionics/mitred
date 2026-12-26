//! Durable Postgres backend for mitred job lanes (Postgres-first, CP).
//!
//! Closes the unhappy-path closures C1/C2/F4 for the durable lane:
//! dedupe-before-effect with a volatile ledger converted at-least-once
//! into at-most-once on crash, and wall-clock timeout recorded a
//! verdict while blocking work kept probing (zombie egress).
//!
//! Semantics, honestly stated:
//! * Delivery is **at-least-once**. Exactly-once is refused as a claim.
//! * Identity is `(tenant, lane, idempotency_key)` everywhere — no
//!   cross-tenant dedupe, no lane cross-talk.
//! * The commit point is one transaction: evidence-ledger insert
//!   (insert-or-nothing) + job `done`. Crash before commit redelivers;
//!   duplicate after commit dedupes and never re-probes. Effects must
//!   therefore be idempotent or read-only (native scan probes are;
//!   external creates stay with the Rig executor gate, never here).
//! * Claim is a lease with heartbeat. Lease expiry requeues, or
//!   dead-letters when the attempt bound is spent. Only the lease
//!   owner may heartbeat, complete, fail or release.
//! * Timeout outcome is committed only after the blocking task has
//!   actually joined (cancel flag set, heartbeat keeps the lease), so
//!   no probe egress happens after a timeout outcome exists.
//! * Enqueue sheds typed at a per-(tenant, lane) depth bound enforced
//!   in the enqueue transaction, not by an in-memory counter.
//!
//! HelixDB fallback: no upstream Apalis backend exists; a custom
//! Backend over theSix L5 is design-only and AP-labelled (duplicated
//! or reordered jobs may waste compute, never mint a finding, because
//! handlers re-derive gates). SQLite refused as backend and as test
//! substitute.

use crate::{JobOutcome, NativeScanJob, execute};
use serde_json::Value;
use sqlx::postgres::PgPool;
use sqlx::{PgPool as Pool, Row};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub const MIGRATION_SQL: &str = include_str!("../sql/durable_queue.sql");
/// Default per-(tenant, lane) pending+leased bound; beyond it shed typed.
pub const DEFAULT_QUEUE_BOUND: i64 = 256;

#[derive(Debug)]
pub enum DurableError {
    Sql(sqlx::Error),
    /// Caller tried to act on a lease it does not own (or that expired
    /// and was reclaimed). Fail closed: no state changed.
    LeaseNotOwned,
    Malformed(String),
}
impl std::fmt::Display for DurableError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sql(e) => write!(f, "postgres: {e}"),
            Self::LeaseNotOwned => write!(f, "lease not owned by this worker"),
            Self::Malformed(m) => write!(f, "malformed: {m}"),
        }
    }
}
impl std::error::Error for DurableError {}
impl From<sqlx::Error> for DurableError {
    fn from(e: sqlx::Error) -> Self {
        Self::Sql(e)
    }
}
pub type DurableResult<T> = Result<T, DurableError>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnqueueOutcome {
    Enqueued,
    /// Same identity already exists (any status): never re-probe.
    Duplicate,
    /// Depth bound reached: typed shedding, never silent drop.
    Shed {
        depth: i64,
        bound: i64,
    },
}

#[derive(Debug, Clone)]
pub struct ClaimedJob {
    pub tenant: String,
    pub lane: String,
    pub idempotency_key: String,
    pub payload: Value,
    pub attempt: i32,
    pub max_attempts: i32,
    pub worker: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompleteOutcome {
    /// Evidence committed by this call; job done.
    Committed,
    /// Evidence already existed (duplicate/crash-after-commit):
    /// exactly one outcome row stands; this delivery deduped.
    AlreadyCommitted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FailOutcome {
    Requeued,
    DeadLettered,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    pub requeued: u64,
    pub dead_lettered: u64,
}

#[derive(Clone)]
pub struct DurableQueue {
    pool: Pool,
}

impl DurableQueue {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Idempotent migrations (CREATE TABLE IF NOT EXISTS).
    pub async fn migrate(&self) -> DurableResult<()> {
        sqlx::raw_sql(MIGRATION_SQL).execute(&self.pool).await?;
        Ok(())
    }

    /// Enqueue with backend-enforced typed shedding. The depth count
    /// and insert run in one transaction under an advisory lock keyed
    /// by (tenant, lane), so concurrent producers cannot race past
    /// the bound.
    pub async fn enqueue(
        &self,
        tenant: &str,
        lane: &str,
        idempotency_key: &str,
        payload: &Value,
        max_attempts: i32,
        bound: i64,
    ) -> DurableResult<EnqueueOutcome> {
        if tenant.trim().is_empty() || lane.trim().is_empty() || idempotency_key.trim().is_empty() {
            return Err(DurableError::Malformed(
                "tenant, lane and idempotency_key must be non-empty".into(),
            ));
        }
        if max_attempts < 1 {
            return Err(DurableError::Malformed("max_attempts must be >= 1".into()));
        }
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2))")
            .bind(tenant)
            .bind(lane)
            .execute(&mut *tx)
            .await?;
        let existing: Option<String> = sqlx::query_scalar(
            "SELECT status FROM mitred_jobs_durable \
             WHERE tenant=$1 AND lane=$2 AND idempotency_key=$3",
        )
        .bind(tenant)
        .bind(lane)
        .bind(idempotency_key)
        .fetch_optional(&mut *tx)
        .await?;
        if existing.is_some() {
            tx.commit().await?;
            return Ok(EnqueueOutcome::Duplicate);
        }
        let depth: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM mitred_jobs_durable \
             WHERE tenant=$1 AND lane=$2 AND status IN ('pending','leased')",
        )
        .bind(tenant)
        .bind(lane)
        .fetch_one(&mut *tx)
        .await?;
        if depth >= bound {
            tx.commit().await?;
            return Ok(EnqueueOutcome::Shed { depth, bound });
        }
        sqlx::query(
            "INSERT INTO mitred_jobs_durable \
             (tenant, lane, idempotency_key, payload, max_attempts) \
             VALUES ($1,$2,$3,$4,$5)",
        )
        .bind(tenant)
        .bind(lane)
        .bind(idempotency_key)
        .bind(payload)
        .bind(max_attempts)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(EnqueueOutcome::Enqueued)
    }

    /// Requeue expired leases; dead-letter those whose attempt bound
    /// is spent. Crash recovery entry point, also run inside claim.
    pub async fn recover_expired(&self) -> DurableResult<RecoveryReport> {
        let dead = sqlx::query(
            "UPDATE mitred_jobs_durable SET status='dead', \
             last_error=COALESCE(last_error,'lease expired, attempts spent'), \
             lease_owner=NULL, lease_expires_at=NULL, updated_at=now() \
             WHERE status='leased' AND lease_expires_at < now() \
               AND attempts >= max_attempts",
        )
        .execute(&self.pool)
        .await?
        .rows_affected();
        let requeued = sqlx::query(
            "UPDATE mitred_jobs_durable SET status='pending', \
             lease_owner=NULL, lease_expires_at=NULL, available_at=now(), \
             updated_at=now() \
             WHERE status='leased' AND lease_expires_at < now() \
               AND attempts < max_attempts",
        )
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(RecoveryReport {
            requeued,
            dead_lettered: dead,
        })
    }

    /// Claim one available job in `lane` under a lease. SKIP LOCKED:
    /// concurrent workers never claim the same row.
    pub async fn claim(
        &self,
        lane: &str,
        worker: &str,
        lease: Duration,
    ) -> DurableResult<Option<ClaimedJob>> {
        self.recover_expired().await?;
        let row = sqlx::query(
            "UPDATE mitred_jobs_durable j SET status='leased', \
             attempts=j.attempts+1, lease_owner=$2, heartbeat_at=now(), \
             lease_expires_at=now() + make_interval(secs => $3), \
             updated_at=now() \
             WHERE (j.tenant, j.lane, j.idempotency_key) = ( \
               SELECT tenant, lane, idempotency_key FROM mitred_jobs_durable \
               WHERE lane=$1 AND status='pending' AND available_at <= now() \
               ORDER BY created_at \
               FOR UPDATE SKIP LOCKED LIMIT 1) \
             RETURNING j.tenant, j.lane, j.idempotency_key, j.payload, \
                       j.attempts, j.max_attempts",
        )
        .bind(lane)
        .bind(worker)
        .bind(lease.as_secs_f64())
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| ClaimedJob {
            tenant: r.get("tenant"),
            lane: r.get("lane"),
            idempotency_key: r.get("idempotency_key"),
            payload: r.get("payload"),
            attempt: r.get("attempts"),
            max_attempts: r.get("max_attempts"),
            worker: worker.to_string(),
        }))
    }

    /// Extend the owner's lease. False = lease lost (expired/reclaimed
    /// or never owned); caller must stop and must not commit.
    pub async fn heartbeat(&self, job: &ClaimedJob, lease: Duration) -> DurableResult<bool> {
        let n = sqlx::query(
            "UPDATE mitred_jobs_durable SET heartbeat_at=now(), \
             lease_expires_at=now() + make_interval(secs => $5), updated_at=now() \
             WHERE tenant=$1 AND lane=$2 AND idempotency_key=$3 \
               AND status='leased' AND lease_owner=$4",
        )
        .bind(&job.tenant)
        .bind(&job.lane)
        .bind(&job.idempotency_key)
        .bind(&job.worker)
        .bind(lease.as_secs_f64())
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(n == 1)
    }

    /// Atomic commit: evidence insert-or-nothing + job done, one
    /// transaction, lease owner only. This is the idempotent-effect
    /// commit point that replaces dedupe-before-effect.
    pub async fn complete(
        &self,
        job: &ClaimedJob,
        status: &str,
        outcome: &Value,
        evidence_sha256: &str,
    ) -> DurableResult<CompleteOutcome> {
        let mut tx = self.pool.begin().await?;
        let owned: Option<String> = sqlx::query_scalar(
            "SELECT status FROM mitred_jobs_durable \
             WHERE tenant=$1 AND lane=$2 AND idempotency_key=$3 \
               AND status='leased' AND lease_owner=$4 FOR UPDATE",
        )
        .bind(&job.tenant)
        .bind(&job.lane)
        .bind(&job.idempotency_key)
        .bind(&job.worker)
        .fetch_optional(&mut *tx)
        .await?;
        if owned.is_none() {
            tx.rollback().await?;
            return Err(DurableError::LeaseNotOwned);
        }
        let inserted = sqlx::query(
            "INSERT INTO mitred_evidence_ledger \
             (tenant, lane, idempotency_key, status, outcome, evidence_sha256) \
             VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING",
        )
        .bind(&job.tenant)
        .bind(&job.lane)
        .bind(&job.idempotency_key)
        .bind(status)
        .bind(outcome)
        .bind(evidence_sha256)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        sqlx::query(
            "UPDATE mitred_jobs_durable SET status='done', lease_owner=NULL, \
             lease_expires_at=NULL, updated_at=now() \
             WHERE tenant=$1 AND lane=$2 AND idempotency_key=$3",
        )
        .bind(&job.tenant)
        .bind(&job.lane)
        .bind(&job.idempotency_key)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(if inserted == 1 {
            CompleteOutcome::Committed
        } else {
            CompleteOutcome::AlreadyCommitted
        })
    }

    /// Transient failure: requeue with backoff, or dead-letter when
    /// the attempt bound is spent or the failure is not retryable.
    /// Only idempotent steps may be retried; callers pass
    /// `retryable=false` for anything else.
    pub async fn fail(
        &self,
        job: &ClaimedJob,
        error: &str,
        retryable: bool,
        backoff: Duration,
    ) -> DurableResult<FailOutcome> {
        let dead = !retryable || job.attempt >= job.max_attempts;
        let n = if dead {
            sqlx::query(
                "UPDATE mitred_jobs_durable SET status='dead', last_error=$5, \
                 lease_owner=NULL, lease_expires_at=NULL, updated_at=now() \
                 WHERE tenant=$1 AND lane=$2 AND idempotency_key=$3 \
                   AND status='leased' AND lease_owner=$4",
            )
            .bind(&job.tenant)
            .bind(&job.lane)
            .bind(&job.idempotency_key)
            .bind(&job.worker)
            .bind(error)
            .execute(&self.pool)
            .await?
            .rows_affected()
        } else {
            sqlx::query(
                "UPDATE mitred_jobs_durable SET status='pending', last_error=$5, \
                 lease_owner=NULL, lease_expires_at=NULL, \
                 available_at=now() + make_interval(secs => $6), updated_at=now() \
                 WHERE tenant=$1 AND lane=$2 AND idempotency_key=$3 \
                   AND status='leased' AND lease_owner=$4",
            )
            .bind(&job.tenant)
            .bind(&job.lane)
            .bind(&job.idempotency_key)
            .bind(&job.worker)
            .bind(error)
            .bind(backoff.as_secs_f64())
            .execute(&self.pool)
            .await?
            .rows_affected()
        };
        if n != 1 {
            return Err(DurableError::LeaseNotOwned);
        }
        Ok(if dead {
            FailOutcome::DeadLettered
        } else {
            FailOutcome::Requeued
        })
    }

    /// Release a claim without consuming the attempt (refusal/panic
    /// path, closure F4): a corrected replay with the same key must
    /// not dedupe into oblivion. Owner only.
    pub async fn release(&self, job: &ClaimedJob) -> DurableResult<()> {
        let n = sqlx::query(
            "UPDATE mitred_jobs_durable SET status='pending', \
             attempts=GREATEST(attempts-1,0), lease_owner=NULL, \
             lease_expires_at=NULL, available_at=now(), updated_at=now() \
             WHERE tenant=$1 AND lane=$2 AND idempotency_key=$3 \
               AND status='leased' AND lease_owner=$4",
        )
        .bind(&job.tenant)
        .bind(&job.lane)
        .bind(&job.idempotency_key)
        .bind(&job.worker)
        .execute(&self.pool)
        .await?
        .rows_affected();
        if n != 1 {
            return Err(DurableError::LeaseNotOwned);
        }
        Ok(())
    }

    /// Committed evidence for one identity, if any.
    pub async fn evidence(
        &self,
        tenant: &str,
        lane: &str,
        idempotency_key: &str,
    ) -> DurableResult<Option<Value>> {
        let row: Option<Value> = sqlx::query_scalar(
            "SELECT outcome FROM mitred_evidence_ledger \
             WHERE tenant=$1 AND lane=$2 AND idempotency_key=$3",
        )
        .bind(tenant)
        .bind(lane)
        .bind(idempotency_key)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    /// (pending, leased, done, dead) for a lane; tenant-scoped when
    /// `tenant` is Some.
    pub async fn stats(
        &self,
        tenant: Option<&str>,
        lane: &str,
    ) -> DurableResult<(i64, i64, i64, i64)> {
        let mut out = (0, 0, 0, 0);
        for (i, status) in ["pending", "leased", "done", "dead"].iter().enumerate() {
            let n: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM mitred_jobs_durable \
                 WHERE lane=$1 AND status=$2 AND ($3::text IS NULL OR tenant=$3)",
            )
            .bind(lane)
            .bind(status)
            .bind(tenant)
            .fetch_one(&self.pool)
            .await?;
            match i {
                0 => out.0 = n,
                1 => out.1 = n,
                2 => out.2 = n,
                _ => out.3 = n,
            }
        }
        Ok(out)
    }
}

/// Run one claimed native-scan job durably: heartbeat while the
/// blocking probe runs, cancel on wall-clock, and commit the outcome
/// only after the blocking task joins — no zombie egress after a
/// timeout outcome (closure C2). Lease loss mid-run aborts commit:
/// the outcome is dropped, redelivery owns the job.
pub async fn run_claimed_native(
    queue: &DurableQueue,
    claimed: &ClaimedJob,
    lease: Duration,
    wall_clock: Duration,
) -> DurableResult<CompleteOutcome> {
    let job: NativeScanJob = serde_json::from_value(claimed.payload.clone())
        .map_err(|e| DurableError::Malformed(format!("payload: {e}")))?;
    if job.tenant != claimed.tenant || job.idempotency_key != claimed.idempotency_key {
        // Payload identity must match queue identity; a mismatched
        // payload is a producer bug, dead-letter rather than probe.
        queue
            .fail(claimed, "payload identity mismatch", false, Duration::ZERO)
            .await?;
        return Err(DurableError::Malformed("payload identity mismatch".into()));
    }
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_flag = cancel.clone();
    let job_for_blocking = job.clone();
    let mut run = tokio::task::spawn_blocking(move || execute(&job_for_blocking, &cancel_flag));
    let deadline = tokio::time::Instant::now() + wall_clock;
    let heartbeat_every = (lease / 3).max(Duration::from_millis(50));
    let mut timed_out = false;
    let outcome: JobOutcome = loop {
        tokio::select! {
            joined = &mut run => {
                break match joined {
                    Ok(out) if timed_out => JobOutcome {
                        status: "wall-clock-timeout".into(),
                        ..out
                    },
                    Ok(out) => out,
                    Err(e) => {
                        // Panic: release claim (attempt not consumed),
                        // corrected replay must not dedupe away.
                        let _ = queue.release(claimed).await;
                        return Err(DurableError::Malformed(format!("worker panic: {e}")));
                    }
                };
            }
            _ = tokio::time::sleep_until(deadline), if !timed_out => {
                timed_out = true;
                cancel.store(true, Ordering::SeqCst);
                // Do NOT commit yet: await join above so no probe
                // egress can occur after the timeout outcome exists.
            }
            _ = tokio::time::sleep(heartbeat_every) => {
                if !queue.heartbeat(claimed, lease).await? {
                    cancel.store(true, Ordering::SeqCst);
                    let _ = run.await;
                    return Err(DurableError::LeaseNotOwned);
                }
            }
        }
    };
    let outcome_json = serde_json::to_value(&outcome)
        .map_err(|e| DurableError::Malformed(format!("outcome: {e}")))?;
    queue
        .complete(
            claimed,
            &outcome.status,
            &outcome_json,
            &outcome.evidence_sha256,
        )
        .await
}

/// Drain loop for the native-scan lane until shutdown resolves.
/// Poll-claim with typed idle sleep; concurrency via spawned tasks.
pub async fn run_durable_native_worker<F>(
    queue: DurableQueue,
    worker: String,
    lease: Duration,
    wall_clock: Duration,
    shutdown: F,
) where
    F: std::future::Future<Output = Result<(), std::io::Error>> + Send + 'static,
{
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            claimed = queue.claim("native-scan", &worker, lease) => {
                match claimed {
                    Ok(Some(job)) => {
                        let q = queue.clone();
                        tokio::spawn(async move {
                            let _ = run_claimed_native(&q, &job, lease, wall_clock).await;
                        });
                    }
                    Ok(None) => tokio::time::sleep(Duration::from_millis(100)).await,
                    Err(_) => tokio::time::sleep(Duration::from_millis(250)).await,
                }
            }
        }
    }
}
