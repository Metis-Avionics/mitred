use mitred_events::*;
use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex};
fn rec(tenant: &str, key: &str, n: u64, generation: u64, vec: &[(&str, u64)], ev: &str) -> Record {
    Record {
        tenant_id: tenant.into(),
        key: key.into(),
        value_hash: format!("{n:064x}"),
        generation,
        vector: VersionVector(
            vec.iter()
                .map(|(k, v)| (k.to_string(), *v))
                .collect::<BTreeMap<_, _>>(),
        ),
        origin: "l5".into(),
        event_id: ev.into(),
        lamport: 1,
    }
}
#[test]
fn cross_tenant_same_event_id_not_deduped() {
    let l6 = InMemoryL6::default();
    let a = rec("t1", "k1", 1, 0, &[("l5", 1)], "e-shared");
    let b = rec("t2", "k1", 2, 0, &[("l5", 1)], "e-shared");
    assert_eq!(reconcile("t1", &[a], &l6, 3).unwrap().applied, vec!["k1"]);
    let r = reconcile("t2", &[b], &l6, 3).unwrap();
    assert_eq!(
        r.applied,
        vec!["k1"],
        "tenant B must not be deduped by tenant A event_id"
    );
    assert_eq!(
        l6.read("t2", "k1").unwrap().unwrap().value_hash,
        format!("{:064x}", 2)
    );
}
#[test]
fn cas_put_dominated_or_equal_vector_never_overwrites() {
    let l6 = InMemoryL6::default();
    l6.seed(rec("t1", "k1", 1, 2, &[("l6", 2)], "e0"));
    // Generation matches but vector is stale (dominated): must not overwrite.
    let stale = rec("t1", "k1", 2, 2, &[("l6", 1)], "e1");
    assert_eq!(
        l6.cas_put(2, &stale).unwrap(),
        CasOutcome::ConflictQuarantined
    );
    assert_eq!(
        l6.read("t1", "k1").unwrap().unwrap().value_hash,
        format!("{:064x}", 1)
    );
    // Equal vector, different hash: divergent, must not overwrite.
    let div = rec("t1", "k1", 3, 2, &[("l6", 2)], "e2");
    assert_eq!(
        l6.cas_put(2, &div).unwrap(),
        CasOutcome::ConflictQuarantined
    );
    assert_eq!(
        l6.read("t1", "k1").unwrap().unwrap().value_hash,
        format!("{:064x}", 1)
    );
}
#[test]
fn empty_event_id_and_zero_attempts_refused() {
    let l6 = InMemoryL6::default();
    let bad = rec("t1", "k1", 1, 0, &[("l5", 1)], "");
    assert!(reconcile("t1", &[bad], &l6, 3).is_err());
    let good = rec("t1", "k1", 1, 0, &[("l5", 1)], "e1");
    assert!(
        reconcile("t1", &[good], &l6, 0).is_err(),
        "0 attempts must not silently become 1"
    );
}
#[tokio::test]
async fn job_idempotency_key_tenant_scoped() {
    use job::*;
    let state: SharedState = Arc::new(Shared {
        l6: InMemoryL6::default(),
        seen: Mutex::new(HashSet::new()),
        reports: Mutex::new(Vec::new()),
        refused: Mutex::new(Vec::new()),
    });
    let mk = |tenant: &str, n: u64| ReconcileJob {
        tenant_id: tenant.into(),
        idempotency_key: "same-key".into(),
        l5_log: vec![rec(
            tenant,
            "k1",
            n,
            0,
            &[("l5", 1)],
            &format!("e-{tenant}"),
        )],
    };
    run_jobs(vec![mk("t1", 1), mk("t2", 2)], state.clone()).await;
    assert_eq!(
        state.reports.lock().unwrap().len(),
        2,
        "same key, different tenant = two jobs"
    );
}

#[test]
fn empty_origin_and_uppercase_hash_refused() {
    let l6 = InMemoryL6::default();
    let mut bad = rec("t1", "k1", 1, 0, &[("l5", 1)], "e1");
    bad.origin = String::new();
    assert!(reconcile("t1", &[bad], &l6, 3).is_err());
    let mut up = rec("t1", "k1", 0xab, 0, &[("l5", 1)], "e2");
    up.value_hash = up.value_hash.to_uppercase();
    assert!(reconcile("t1", &[up], &l6, 3).is_err());
}
