//! Real-Postgres durable queue proof. Run:
//! DATABASE_URL=postgres://postgres@127.0.0.1:55432/postgres \
//!   cargo test -p mitred-jobs --features postgres --test postgres_lane -- --ignored
#![cfg(feature = "postgres")]
use apalis::prelude::*;
use mitred_jobs::*;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[tokio::test]
#[ignore = "needs real Postgres via DATABASE_URL"]
async fn postgres_durable_lane_completes_and_dedupes() {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let pool = apalis_postgres::PgPool::connect(&url).await.unwrap();
    apalis_postgres::PostgresStorage::setup(&pool)
        .await
        .unwrap();
    let mut backend = apalis_postgres::PostgresStorage::new(&pool);
    // Closed loopback port: deterministic complete outcome.
    let kind = NativeScanKind::ConnectScan {
        targets: vec!["127.0.0.1:9".into()],
        timeout_ms: 300,
        threads: 2,
    };
    let job = NativeScanJob {
        tenant: "t1".into(),
        idempotency_key: format!("pg-{}", std::process::id()),
        scope_hash: scope_hash("t1", &kind),
        policy_version: "policy-2026-12-25".into(),
        suppression_allowed: false,
        kind,
    };
    backend.push(job.clone()).await.unwrap();
    backend.push(job).await.unwrap();
    let ledger: SharedLedger = Arc::new(Mutex::new(Ledger::default()));
    run_postgres_worker(backend, ledger.clone(), 2, async {
        tokio::time::sleep(Duration::from_secs(8)).await;
        Ok::<(), std::io::Error>(())
    })
    .await;
    let l = ledger.lock().unwrap();
    assert_eq!(l.outcomes.len(), 1, "duplicate deduped: {:?}", l.outcomes);
    assert_eq!(l.deduped, 1);
    assert_eq!(l.outcomes[0].status, "complete");
}
