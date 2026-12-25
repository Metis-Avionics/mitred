//! L5 (HelixDB, AP authority when Postgres absent) -> L6 (Postgres, CP
//! anchor) reconciliation with generation CAS.
//!
//! Rules: deterministic order (lamport, origin, event_id); L6-wins on
//! concurrent conflict; losing L5 writes quarantined, never silently
//! overwritten; stale-generation CAS refused; convergence bounded,
//! unconverged reported fail-closed; tenant-scoped; idempotent replay
//! by event_id; Rayon parallel diff with ordered deterministic output.
//! Exactly-once is refused: at-least-once delivery, idempotent effects.

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Mutex;

pub const DEFAULT_ATTEMPTS: u32 = 3;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionVector(pub BTreeMap<String, u64>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VectorRelation {
    Equal,
    Dominates,
    DominatedBy,
    Concurrent,
}

impl VersionVector {
    pub fn bump(&mut self, node: &str) {
        *self.0.entry(node.into()).or_insert(0) += 1;
    }
    pub fn relation(&self, other: &Self) -> VectorRelation {
        let (mut gt, mut lt) = (false, false);
        let keys: HashSet<&String> = self.0.keys().chain(other.0.keys()).collect();
        for k in keys {
            let (a, b) = (
                self.0.get(k).copied().unwrap_or(0),
                other.0.get(k).copied().unwrap_or(0),
            );
            gt |= a > b;
            lt |= a < b;
        }
        match (gt, lt) {
            (false, false) => VectorRelation::Equal,
            (true, false) => VectorRelation::Dominates,
            (false, true) => VectorRelation::DominatedBy,
            (true, true) => VectorRelation::Concurrent,
        }
    }
    pub fn merge(&self, other: &Self) -> Self {
        let mut out = self.clone();
        for (k, v) in &other.0 {
            let e = out.0.entry(k.clone()).or_insert(0);
            *e = (*e).max(*v);
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub tenant_id: String,
    pub key: String,
    pub value_hash: String,
    /// L6 generation this write is based on / holds. CAS compares it.
    pub generation: u64,
    pub vector: VersionVector,
    pub origin: String,
    pub event_id: String,
    pub lamport: u64,
}

impl Record {
    pub fn validate(&self) -> Result<(), String> {
        if self.tenant_id.is_empty() {
            return Err(format!("{}: empty tenant refused", self.event_id));
        }
        if self.key.is_empty() {
            return Err(format!("{}: empty key refused", self.event_id));
        }
        if self.event_id.is_empty() {
            return Err("empty event_id refused".into());
        }
        if self.origin.is_empty() {
            return Err(format!("{}: empty origin refused", self.event_id));
        }
        // Lowercase only: uppercase would compare unequal to the same
        // hash in lowercase and mint a false divergence.
        if self.value_hash.len() != 64
            || !self
                .value_hash
                .chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
        {
            return Err(format!("{}: malformed value_hash refused", self.event_id));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Quarantine {
    pub tenant_id: String,
    pub key: String,
    pub l5: Record,
    pub l6_value_hash: String,
    pub l6_generation: u64,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CasOutcome {
    Applied,
    AlreadyApplied,
    StaleRefused,
    ConflictQuarantined,
}

/// L6 authority contract. Postgres implementation: sql/l6_cas.sql
/// (UPDATE ... WHERE generation = $expected; 0 rows = stale/conflict).
pub trait L6Store: Send + Sync {
    fn read(&self, tenant: &str, key: &str) -> Result<Option<Record>, String>;
    fn cas_put(&self, expected_generation: u64, rec: &Record) -> Result<CasOutcome, String>;
    fn quarantine(&self, q: Quarantine) -> Result<(), String>;
    fn quarantined(&self, tenant: &str) -> Vec<Quarantine>;
}

/// In-memory model of the L6 CAS contract. Model-scope only: live
/// Postgres proof is sql/ + scripts; HelixDB live proof owed.
#[derive(Default)]
pub struct InMemoryL6 {
    inner: Mutex<Inner>,
}
#[derive(Default)]
struct Inner {
    rows: HashMap<(String, String), Record>,
    applied_events: HashSet<(String, String)>,
    quarantine: Vec<Quarantine>,
    fail_reads: usize,
}
impl InMemoryL6 {
    pub fn seed(&self, rec: Record) {
        let mut g = self.inner.lock().unwrap();
        g.applied_events
            .insert((rec.tenant_id.clone(), rec.event_id.clone()));
        g.rows.insert((rec.tenant_id.clone(), rec.key.clone()), rec);
    }
    pub fn fail_next_reads(&self, n: usize) {
        self.inner.lock().unwrap().fail_reads = n;
    }
}
impl L6Store for InMemoryL6 {
    fn read(&self, tenant: &str, key: &str) -> Result<Option<Record>, String> {
        let mut g = self.inner.lock().unwrap();
        if g.fail_reads > 0 {
            g.fail_reads -= 1;
            return Err("L6 unreachable (simulated partition)".into());
        }
        Ok(g.rows.get(&(tenant.into(), key.into())).cloned())
    }
    fn cas_put(&self, expected: u64, rec: &Record) -> Result<CasOutcome, String> {
        rec.validate()?;
        let mut g = self.inner.lock().unwrap();
        if g.applied_events
            .contains(&(rec.tenant_id.clone(), rec.event_id.clone()))
        {
            return Ok(CasOutcome::AlreadyApplied);
        }
        let k = (rec.tenant_id.clone(), rec.key.clone());
        match g.rows.get(&k) {
            None if expected == 0 => {
                let mut stored = rec.clone();
                stored.generation = 1;
                g.rows.insert(k, stored);
                g.applied_events
                    .insert((rec.tenant_id.clone(), rec.event_id.clone()));
                Ok(CasOutcome::Applied)
            }
            None => Ok(CasOutcome::StaleRefused),
            Some(cur) if cur.generation != expected => Ok(CasOutcome::StaleRefused),
            Some(cur) if cur.value_hash == rec.value_hash => {
                g.applied_events
                    .insert((rec.tenant_id.clone(), rec.event_id.clone()));
                Ok(CasOutcome::AlreadyApplied)
            }
            Some(cur) => {
                // CAS generation matches is not enough: only a
                // dominating vector may overwrite. Concurrent =
                // dual-authority, DominatedBy = stale L5, Equal with
                // a different hash = divergent. All quarantine.
                if rec.vector.relation(&cur.vector) != VectorRelation::Dominates {
                    return Ok(CasOutcome::ConflictQuarantined);
                }
                let mut stored = rec.clone();
                stored.generation = expected + 1;
                stored.vector = rec.vector.merge(&cur.vector);
                g.rows.insert(k, stored);
                g.applied_events
                    .insert((rec.tenant_id.clone(), rec.event_id.clone()));
                Ok(CasOutcome::Applied)
            }
        }
    }
    fn quarantine(&self, q: Quarantine) -> Result<(), String> {
        let mut g = self.inner.lock().unwrap();
        if !g
            .quarantine
            .iter()
            .any(|x| x.tenant_id == q.tenant_id && x.l5.event_id == q.l5.event_id)
        {
            g.quarantine.push(q);
        }
        Ok(())
    }
    fn quarantined(&self, tenant: &str) -> Vec<Quarantine> {
        self.inner
            .lock()
            .unwrap()
            .quarantine
            .iter()
            .filter(|q| q.tenant_id == tenant)
            .cloned()
            .collect()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub tenant_id: String,
    pub applied: Vec<String>,
    pub already_converged: Vec<String>,
    pub quarantined: Vec<Quarantine>,
    pub unconverged: Vec<String>,
    pub dual_authority_keys: Vec<String>,
}
impl Report {
    pub fn converged(&self) -> bool {
        self.quarantined.is_empty() && self.unconverged.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Class {
    Apply(u64),
    Already,
    Quarantine(String),
    DualAuthority(String),
    Unconverged,
}

fn classify(l5: &Record, l6: &Result<Option<Record>, String>) -> Class {
    match l6 {
        Err(_) => Class::Unconverged,
        Ok(None) => Class::Apply(0),
        Ok(Some(cur)) if cur.value_hash == l5.value_hash => Class::Already,
        Ok(Some(cur)) => match l5.vector.relation(&cur.vector) {
            VectorRelation::Dominates => Class::Apply(cur.generation),
            VectorRelation::Concurrent => {
                Class::DualAuthority("concurrent vectors: dual-authority partition write".into())
            }
            VectorRelation::DominatedBy => Class::Quarantine("L6 dominates: stale L5 write".into()),
            VectorRelation::Equal => {
                Class::Quarantine("equal vector, different hash: divergent write".into())
            }
        },
    }
}

/// Reconcile one tenant's L5 log into L6. Whole batch validated first;
/// cross-tenant/tenantless/malformed refuses the run (no half-reconcile).
pub fn reconcile(
    tenant: &str,
    l5: &[Record],
    l6: &dyn L6Store,
    max_attempts: u32,
) -> Result<Report, String> {
    if tenant.is_empty() {
        return Err("empty tenant refused".into());
    }
    if max_attempts == 0 {
        return Err("max_attempts 0 refused: not silently widened to 1".into());
    }
    for tx in l5 {
        tx.validate()?;
        if tx.tenant_id != tenant {
            return Err(format!(
                "{}: cross-tenant reconciliation refused",
                tx.event_id
            ));
        }
    }
    // Deterministic total order; latest write per key reconciles.
    let mut ordered: Vec<&Record> = l5.iter().collect();
    ordered.sort_by(|a, b| {
        (a.lamport, &a.origin, &a.event_id).cmp(&(b.lamport, &b.origin, &b.event_id))
    });
    let mut latest: Vec<&Record> = Vec::new();
    for tx in ordered {
        if let Some(p) = latest.iter().position(|t| t.key == tx.key) {
            latest[p] = tx;
        } else {
            latest.push(tx);
        }
    }
    // Rayon parallel diff: read+classify in parallel, ordered collect
    // keeps output bit-identical to serial.
    let reads: Vec<Result<Option<Record>, String>> = latest
        .par_iter()
        .map(|tx| {
            let mut last = Err("no attempt".to_string());
            for _ in 0..max_attempts {
                match l6.read(tenant, &tx.key) {
                    Ok(v) => return Ok(v),
                    Err(e) => last = Err(e),
                }
            }
            last
        })
        .collect();
    let classes: Vec<Class> = latest
        .par_iter()
        .zip(reads.par_iter())
        .map(|(tx, r)| classify(tx, r))
        .collect();

    let mut report = Report {
        tenant_id: tenant.into(),
        ..Default::default()
    };
    // Ordered apply: CAS serialised per key order, deterministic.
    for ((tx, read), class) in latest.iter().zip(reads.iter()).zip(classes.iter()) {
        match class {
            Class::Already => report.already_converged.push(tx.key.clone()),
            Class::Unconverged => report.unconverged.push(tx.key.clone()),
            Class::Apply(expected) => match l6.cas_put(*expected, tx)? {
                CasOutcome::Applied => report.applied.push(tx.key.clone()),
                CasOutcome::AlreadyApplied => report.already_converged.push(tx.key.clone()),
                CasOutcome::StaleRefused | CasOutcome::ConflictQuarantined => {
                    // Lost a race between diff and apply: quarantine, never retry-blind.
                    let cur = l6.read(tenant, &tx.key).ok().flatten();
                    let q = Quarantine {
                        tenant_id: tenant.into(),
                        key: tx.key.clone(),
                        l5: (*tx).clone(),
                        l6_value_hash: cur
                            .as_ref()
                            .map(|c| c.value_hash.clone())
                            .unwrap_or_default(),
                        l6_generation: cur.as_ref().map(|c| c.generation).unwrap_or(0),
                        reason: "CAS refused at apply: generation moved".into(),
                    };
                    l6.quarantine(q.clone())?;
                    report.quarantined.push(q);
                }
            },
            Class::Quarantine(reason) | Class::DualAuthority(reason) => {
                if matches!(class, Class::DualAuthority(_)) {
                    report.dual_authority_keys.push(tx.key.clone());
                }
                let cur = read.as_ref().ok().and_then(|o| o.as_ref());
                let q = Quarantine {
                    tenant_id: tenant.into(),
                    key: tx.key.clone(),
                    l5: (*tx).clone(),
                    l6_value_hash: cur.map(|c| c.value_hash.clone()).unwrap_or_default(),
                    l6_generation: cur.map(|c| c.generation).unwrap_or(0),
                    reason: reason.clone(),
                };
                l6.quarantine(q.clone())?;
                report.quarantined.push(q);
            }
        }
    }
    // Bounded convergence verification: re-read applied keys.
    let mut still: Vec<String> = Vec::new();
    for key in &report.applied {
        let want = latest
            .iter()
            .find(|t| &t.key == key)
            .map(|t| t.value_hash.clone());
        let mut ok = false;
        for _ in 0..max_attempts {
            if let Ok(Some(cur)) = l6.read(tenant, key) {
                ok = Some(cur.value_hash) == want;
                break;
            }
        }
        if !ok {
            still.push(key.clone());
        }
    }
    if !still.is_empty() {
        report.applied.retain(|k| !still.contains(k));
        report.unconverged.extend(still);
    }
    Ok(report)
}

pub mod job {
    //! Daemonless reconciliation job: Tokio + Apalis, no daemon.
    //! Handler re-checks tenant/idempotency; gates live in reconcile().
    use super::*;
    use apalis::prelude::*;
    use std::sync::Arc;

    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct ReconcileJob {
        pub tenant_id: String,
        pub idempotency_key: String,
        pub l5_log: Vec<Record>,
    }

    pub struct Shared {
        pub l6: InMemoryL6,
        pub seen: Mutex<HashSet<(String, String)>>,
        pub reports: Mutex<Vec<Report>>,
        pub refused: Mutex<Vec<String>>,
    }
    pub type SharedState = Arc<Shared>;

    async fn handle(job: ReconcileJob, data: Data<SharedState>) {
        if job.tenant_id.is_empty() || job.idempotency_key.is_empty() {
            data.refused.lock().unwrap().push(job.idempotency_key);
            return;
        }
        // Claim before effect so concurrent duplicates dedupe, but
        // release the claim on refusal/panic below so a corrected
        // replay is not deduped into oblivion. A process crash loses
        // this in-memory claim with the process; the durable queue
        // redelivers and reconcile idempotency absorbs it.
        if !data
            .seen
            .lock()
            .unwrap()
            .insert((job.tenant_id.clone(), job.idempotency_key.clone()))
        {
            return; // idempotent replay: at-least-once, effect once
        }
        // CPU/diff work off the async workers.
        let seen_key = (job.tenant_id.clone(), job.idempotency_key.clone());
        let state = data.clone();
        let report = tokio::task::spawn_blocking(move || {
            reconcile(&job.tenant_id, &job.l5_log, &state.l6, DEFAULT_ATTEMPTS)
        })
        .await;
        match report {
            Ok(Ok(r)) => {
                // Claim stands: effect done, replay dedupes.
                let _ = &seen_key;
                data.reports.lock().unwrap().push(r)
            }
            _ => {
                data.seen.lock().unwrap().remove(&seen_key);
                data.refused.lock().unwrap().push(job.idempotency_key)
            }
        }
    }

    pub async fn run_jobs(jobs: Vec<ReconcileJob>, state: SharedState) {
        let mut storage = MemoryStorage::new();
        for j in jobs {
            storage.push(j).await.expect("push job");
        }
        let worker = WorkerBuilder::new("l5l6-reconcile")
            .backend(storage)
            .concurrency(2)
            .parallelize(tokio::spawn)
            .data(state)
            .build(handle);
        let _ = worker
            .run_until(async {
                tokio::time::sleep(std::time::Duration::from_millis(900)).await;
                Ok::<(), std::io::Error>(())
            })
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn h(seed: &str) -> String {
        let mut out = String::new();
        for (i, b) in seed.bytes().enumerate() {
            out.push_str(&format!("{:02x}", b.wrapping_add(i as u8)));
        }
        while out.len() < 64 {
            out.push('0');
        }
        out.truncate(64);
        out
    }
    fn rec(
        key: &str,
        val: &str,
        generation: u64,
        vec: &[(&str, u64)],
        origin: &str,
        ev: &str,
        lam: u64,
    ) -> Record {
        Record {
            tenant_id: "t1".into(),
            key: key.into(),
            value_hash: h(val),
            generation,
            vector: VersionVector(vec.iter().map(|(k, v)| (k.to_string(), *v)).collect()),
            origin: origin.into(),
            event_id: ev.into(),
            lamport: lam,
        }
    }

    #[test]
    fn cas_stale_generation_refused() {
        let l6 = InMemoryL6::default();
        l6.seed(rec("k1", "v1", 3, &[("l6", 3)], "l6", "e0", 1));
        let stale = rec("k1", "v2", 2, &[("l5", 1), ("l6", 3)], "l5", "e1", 2);
        assert_eq!(l6.cas_put(2, &stale).unwrap(), CasOutcome::StaleRefused);
        assert_eq!(l6.read("t1", "k1").unwrap().unwrap().value_hash, h("v1"));
    }

    #[test]
    fn partition_dual_authority_quarantined_never_overwritten() {
        // Both sides advanced from base {l6:1} during partition.
        let l6 = InMemoryL6::default();
        l6.seed(rec("k1", "l6-write", 2, &[("l6", 2)], "l6", "e-l6", 5));
        let l5 = vec![rec(
            "k1",
            "l5-write",
            1,
            &[("l6", 1), ("l5", 1)],
            "l5",
            "e-l5",
            5,
        )];
        let r = reconcile("t1", &l5, &l6, 3).unwrap();
        assert_eq!(r.dual_authority_keys, vec!["k1".to_string()]);
        assert_eq!(r.quarantined.len(), 1);
        assert_eq!(r.quarantined[0].l5.value_hash, h("l5-write"));
        assert!(!r.converged());
        // L6 value stands; losing write preserved in quarantine store.
        assert_eq!(
            l6.read("t1", "k1").unwrap().unwrap().value_hash,
            h("l6-write")
        );
        assert_eq!(l6.quarantined("t1").len(), 1);
    }

    #[test]
    fn dominating_l5_applies_and_replay_idempotent() {
        let l6 = InMemoryL6::default();
        l6.seed(rec("k1", "v1", 1, &[("l6", 1)], "l6", "e0", 1));
        let l5 = vec![
            rec("k1", "v2", 1, &[("l6", 1), ("l5", 1)], "l5", "e1", 2),
            rec("k2", "w1", 0, &[("l5", 1)], "l5", "e2", 3),
        ];
        let r = reconcile("t1", &l5, &l6, 3).unwrap();
        assert_eq!(r.applied, vec!["k1".to_string(), "k2".to_string()]);
        assert!(r.converged());
        assert_eq!(l6.read("t1", "k1").unwrap().unwrap().generation, 2);
        // Replay same log: no double-apply, already converged.
        let r2 = reconcile("t1", &l5, &l6, 3).unwrap();
        assert!(r2.applied.is_empty() && r2.converged());
    }

    #[test]
    fn unconverged_when_l6_unreachable_bounded() {
        let l6 = InMemoryL6::default();
        l6.fail_next_reads(99);
        let l5 = vec![rec("k1", "v1", 0, &[("l5", 1)], "l5", "e1", 1)];
        let r = reconcile("t1", &l5, &l6, 3).unwrap();
        assert_eq!(r.unconverged, vec!["k1".to_string()]);
        assert!(!r.converged());
    }

    #[test]
    fn cross_tenant_and_malformed_refused_whole_batch() {
        let l6 = InMemoryL6::default();
        let mut foreign = rec("k1", "v1", 0, &[("l5", 1)], "l5", "e1", 1);
        foreign.tenant_id = "t2".into();
        assert!(reconcile("t1", &[foreign], &l6, 3).is_err());
        let mut bad = rec("k1", "v1", 0, &[("l5", 1)], "l5", "e1", 1);
        bad.value_hash = "nope".into();
        assert!(reconcile("t1", &[bad], &l6, 3).is_err());
        assert!(reconcile("", &[], &l6, 3).is_err());
    }

    #[test]
    fn rayon_diff_deterministic_regardless_of_input_order() {
        let build = |reverse: bool| {
            let l6 = InMemoryL6::default();
            let mut log: Vec<Record> = (0..64)
                .map(|i| {
                    rec(
                        &format!("k{i:02}"),
                        &format!("v{i}"),
                        0,
                        &[("l5", 1)],
                        "l5",
                        &format!("e{i}"),
                        i as u64,
                    )
                })
                .collect();
            if reverse {
                log.reverse();
            }
            reconcile("t1", &log, &l6, 3).unwrap()
        };
        assert_eq!(build(false), build(true));
    }

    #[test]
    fn tenant_isolation_same_key() {
        let l6 = InMemoryL6::default();
        let mut a = rec("k1", "va", 0, &[("l5", 1)], "l5", "ea", 1);
        let mut b = rec("k1", "vb", 0, &[("l5", 1)], "l5", "eb", 1);
        b.tenant_id = "t2".into();
        assert!(
            reconcile("t1", std::slice::from_ref(&a), &l6, 3)
                .unwrap()
                .converged()
        );
        a.tenant_id = "t1".into();
        assert!(reconcile("t2", &[b], &l6, 3).unwrap().converged());
        assert_eq!(l6.read("t1", "k1").unwrap().unwrap().value_hash, h("va"));
        assert_eq!(l6.read("t2", "k1").unwrap().unwrap().value_hash, h("vb"));
    }

    #[tokio::test]
    async fn apalis_job_idempotent_and_tenant_gated() {
        use job::*;
        use std::sync::Arc;
        let state: SharedState = Arc::new(Shared {
            l6: InMemoryL6::default(),
            seen: Mutex::new(HashSet::new()),
            reports: Mutex::new(Vec::new()),
            refused: Mutex::new(Vec::new()),
        });
        let mk = |key: &str, tenant: &str| ReconcileJob {
            tenant_id: tenant.into(),
            idempotency_key: key.into(),
            l5_log: vec![rec("k1", "v1", 0, &[("l5", 1)], "l5", "e1", 1)],
        };
        run_jobs(
            vec![mk("job-1", "t1"), mk("job-1", "t1"), mk("job-2", "")],
            state.clone(),
        )
        .await;
        assert_eq!(state.reports.lock().unwrap().len(), 1);
        assert!(state.reports.lock().unwrap()[0].converged());
        assert_eq!(state.refused.lock().unwrap().len(), 1);
    }
}
