//! Real-Postgres durable backend proof (crash recovery, lease expiry,
//! dead-letter, tenant isolation, typed shedding, zombie-egress).
//! Run against a throwaway cluster:
//!   DATABASE_URL=postgres://... \
//!   cargo test -p mitred-jobs --features postgres \
//!     --test durable_postgres -- --ignored --test-threads=1
#![cfg(feature = "postgres")]
use mitred_jobs::durable::*;
use mitred_jobs::*;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

async fn queue() -> DurableQueue {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let pool = sqlx::postgres::PgPool::connect(&url).await.unwrap();
    let q = DurableQueue::new(pool);
    q.migrate().await.unwrap();
    // Test isolation: wipe durable tables (throwaway cluster only).
    sqlx::query("TRUNCATE mitred_jobs_durable, mitred_evidence_ledger")
        .execute(q.pool())
        .await
        .unwrap();
    q
}

fn payload(tenant: &str, key: &str, target: &str) -> serde_json::Value {
    let kind = NativeScanKind::ConnectScan {
        targets: vec![target.into()],
        timeout_ms: 300,
        threads: 2,
    };
    let job = NativeScanJob {
        tenant: tenant.into(),
        idempotency_key: key.into(),
        scope_hash: scope_hash(tenant, &kind),
        policy_version: "policy-2026-12-25".into(),
        suppression_allowed: false,
        kind,
    };
    serde_json::to_value(job).unwrap()
}

/// Counting loopback listener: every probe connection increments.
fn counting_listener() -> (String, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let count = Arc::new(AtomicUsize::new(0));
    let c = count.clone();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            c.fetch_add(1, Ordering::SeqCst);
            let _ = s.write_all(b"SSH-2.0-FixtureSSH_9.9\r\n");
        }
    });
    (addr, count)
}

#[tokio::test]
#[ignore = "needs real Postgres via DATABASE_URL"]
async fn crash_mid_job_recovers_duplicate_never_reprobes() {
    let q = queue().await;
    let (target, probes) = counting_listener();
    let p = payload("t1", "crash-1", &target);
    assert_eq!(
        q.enqueue("t1", "native-scan", "crash-1", &p, 3, 256)
            .await
            .unwrap(),
        EnqueueOutcome::Enqueued
    );
    // Worker A claims, then "crashes": no heartbeat, no complete.
    let a = q
        .claim("native-scan", "worker-a", Duration::from_millis(300))
        .await
        .unwrap()
        .expect("A claims");
    assert_eq!(a.attempt, 1);
    // While leased, B cannot claim; duplicate enqueue dedupes.
    assert!(
        q.claim("native-scan", "worker-b", Duration::from_secs(5))
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        q.enqueue("t1", "native-scan", "crash-1", &p, 3, 256)
            .await
            .unwrap(),
        EnqueueOutcome::Duplicate
    );
    // Lease expires -> recovery requeues -> B claims and completes.
    tokio::time::sleep(Duration::from_millis(450)).await;
    let report = q.recover_expired().await.unwrap();
    assert_eq!(report.requeued, 1);
    let b = q
        .claim("native-scan", "worker-b", Duration::from_secs(5))
        .await
        .unwrap()
        .expect("B reclaims after crash");
    assert_eq!(b.attempt, 2);
    // Stale owner A can no longer commit (fail closed).
    let stale = q
        .complete(
            &a,
            "complete",
            &serde_json::json!({"stale": true}),
            &"0".repeat(64),
        )
        .await;
    assert!(matches!(stale, Err(DurableError::LeaseNotOwned)));
    let done = run_claimed_native(&q, &b, Duration::from_secs(5), Duration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(done, CompleteOutcome::Committed);
    assert_eq!(probes.load(Ordering::SeqCst), 1, "exactly one probe");
    // Duplicate after commit: deduped at enqueue, evidence stands once.
    assert_eq!(
        q.enqueue("t1", "native-scan", "crash-1", &p, 3, 256)
            .await
            .unwrap(),
        EnqueueOutcome::Duplicate
    );
    let ev = q.evidence("t1", "native-scan", "crash-1").await.unwrap();
    assert_eq!(ev.unwrap()["status"], "complete");
    assert_eq!(
        q.stats(Some("t1"), "native-scan").await.unwrap(),
        (0, 0, 1, 0)
    );
    assert_eq!(
        probes.load(Ordering::SeqCst),
        1,
        "duplicate never re-probes"
    );
}

#[tokio::test]
#[ignore = "needs real Postgres via DATABASE_URL"]
async fn lease_heartbeat_dead_letter_tenant_isolation_shedding() {
    let q = queue().await;
    // Tenant isolation: same key, two tenants, both enqueue+claim.
    for tenant in ["t1", "t2"] {
        let p = payload(tenant, "same-key", "127.0.0.1:9");
        assert_eq!(
            q.enqueue(tenant, "native-scan", "same-key", &p, 2, 256)
                .await
                .unwrap(),
            EnqueueOutcome::Enqueued
        );
    }
    // Heartbeat extends lease past original expiry.
    let j = q
        .claim("native-scan", "w1", Duration::from_millis(400))
        .await
        .unwrap()
        .unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(q.heartbeat(&j, Duration::from_millis(400)).await.unwrap());
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        q.recover_expired().await.unwrap().requeued,
        0,
        "heartbeat held lease"
    );
    // Non-owner heartbeat refused.
    let mut forged = j.clone();
    forged.worker = "intruder".into();
    assert!(!q.heartbeat(&forged, Duration::from_secs(5)).await.unwrap());
    // Fail retryable -> requeue; fail again at bound -> dead-letter.
    assert_eq!(
        q.fail(&j, "transient", true, Duration::ZERO).await.unwrap(),
        FailOutcome::Requeued
    );
    let j2 = q
        .claim("native-scan", "w1", Duration::from_secs(5))
        .await
        .unwrap()
        .unwrap();
    // j2 may be either tenant's job; fail whichever until dead exists.
    let _ = q
        .fail(&j2, "transient", true, Duration::ZERO)
        .await
        .unwrap();
    // Drain remaining: claim+fail non-retryable -> dead.
    while let Some(jx) = q
        .claim("native-scan", "w1", Duration::from_secs(5))
        .await
        .unwrap()
    {
        let _ = q.fail(&jx, "fatal", false, Duration::ZERO).await.unwrap();
    }
    let (_, _, _, dead) = q.stats(None, "native-scan").await.unwrap();
    assert_eq!(dead, 2, "both tenant jobs dead-lettered, none lost");
    // Typed shedding at bound, enforced in backend transaction.
    for i in 0..3 {
        let p = payload("t9", &format!("shed-{i}"), "127.0.0.1:9");
        let out = q
            .enqueue("t9", "native-scan", &format!("shed-{i}"), &p, 1, 2)
            .await
            .unwrap();
        if i < 2 {
            assert_eq!(out, EnqueueOutcome::Enqueued);
        } else {
            assert_eq!(out, EnqueueOutcome::Shed { depth: 2, bound: 2 });
        }
    }
    // Release does not consume attempt (F4): claim, release, reclaim
    // sees attempt 1 again, corrected replay not deduped away.
    let r = q
        .claim("native-scan", "w2", Duration::from_secs(5))
        .await
        .unwrap()
        .unwrap();
    q.release(&r).await.unwrap();
    let r2 = q
        .claim("native-scan", "w2", Duration::from_secs(5))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r2.idempotency_key, r.idempotency_key);
    assert_eq!(r2.attempt, 1, "release refunded the attempt");
}

#[tokio::test]
#[ignore = "needs real Postgres via DATABASE_URL"]
async fn timeout_outcome_after_join_no_zombie_egress() {
    let q = queue().await;
    // Stalling listener: accepts, never banners; template read waits.
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            h.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            std::thread::sleep(Duration::from_secs(3));
        }
    });
    let yaml = "id: stall\ninfo: {name: x, severity: info}\nhttp:\n  - method: GET\n    path: ['{{BaseURL}}/']\n    matchers:\n      - type: status\n        status: [200]\n";
    let kind = NativeScanKind::Template {
        yaml: yaml.into(),
        target: format!("http://127.0.0.1:{port}"),
        timeout_ms: 1500,
    };
    let job = NativeScanJob {
        tenant: "t1".into(),
        idempotency_key: "stall-1".into(),
        scope_hash: scope_hash("t1", &kind),
        policy_version: "policy-2026-12-25".into(),
        suppression_allowed: false,
        kind,
    };
    let p = serde_json::to_value(&job).unwrap();
    q.enqueue("t1", "native-scan", "stall-1", &p, 1, 256)
        .await
        .unwrap();
    let claimed = q
        .claim("native-scan", "w1", Duration::from_secs(10))
        .await
        .unwrap()
        .unwrap();
    // Wall clock 300ms < template timeout 1500ms: outcome must be
    // wall-clock-timeout and committed only after blocking joins.
    let started = std::time::Instant::now();
    run_claimed_native(
        &q,
        &claimed,
        Duration::from_secs(10),
        Duration::from_millis(300),
    )
    .await
    .unwrap();
    let ev = q
        .evidence("t1", "native-scan", "stall-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ev["status"], "wall-clock-timeout");
    let hits_at_outcome = hits.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(
        hits.load(Ordering::SeqCst),
        hits_at_outcome,
        "no egress after timeout outcome (started {:?})",
        started.elapsed()
    );
}
