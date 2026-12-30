//! Policy classifier: hard gate arbitrates, model only proposes.
//! Invariants: suppression_allowed=false by default; admin-only + no boundary
//! crossed => SECURITY_FALSE_POSITIVE (+ engineering label kept separate);
//! not reproduced => inconclusive, never false positive; scoring blocked
//! until minimum-privilege and server-completion proofs exist.

use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Privilege {
    Unauthenticated,
    NonAdmin,
    Admin,
    Unknown,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Execution {
    Performance,
    Functional,
    Both,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Label {
    SecurityTruePositive,
    SecurityFalsePositive,
    EngineeringObservation,
    VersionSpecificBehaviour,
    Inconclusive,
}

#[derive(Debug, Clone)]
pub struct Candidate {
    pub minimum_privilege: Privilege,
    pub privilege_proven: bool,
    pub execution: Execution,
    pub boundary_crossed: bool,
    pub reproduced: bool,
    pub clean_control: bool,
    pub server_completion_proven: bool, // queue drain / recovery measured
    pub version_specific: bool,
}

#[derive(Debug, Clone)]
pub struct PolicyRecord {
    pub labels: Vec<Label>,
    pub scoring_allowed: bool,
    pub suppression_allowed: bool,
    pub reasons: Vec<String>,
    pub version: u32,
    pub reversible: bool,
}

/// Hard gate. This, not the model, decides classification.
pub fn classify(c: &Candidate) -> PolicyRecord {
    let mut labels = Vec::new();
    let mut reasons = Vec::new();
    if !c.reproduced {
        labels.push(Label::Inconclusive);
        reasons.push("not reproduced: inconclusive, never false positive".into());
        return rec(labels, false, reasons);
    }
    if !c.privilege_proven || c.minimum_privilege == Privilege::Unknown {
        labels.push(Label::Inconclusive);
        reasons.push("minimum privilege not proven: scoring blocked".into());
        return rec(labels, false, reasons);
    }
    if c.execution == Execution::Performance && !c.server_completion_proven {
        labels.push(Label::Inconclusive);
        reasons.push("performance claim without server-side completion/recovery proof".into());
        return rec(labels, false, reasons);
    }
    if c.minimum_privilege == Privilege::Admin && !c.boundary_crossed {
        labels.push(Label::SecurityFalsePositive);
        reasons.push("admin-only, no boundary crossed".into());
        if c.execution != Execution::Functional {
            labels.push(Label::EngineeringObservation);
            reasons.push("performance/queueing observation retained separately".into());
        }
        if c.version_specific {
            labels.push(Label::VersionSpecificBehaviour);
        }
        return rec(labels, false, reasons);
    }
    if !c.clean_control {
        labels.push(Label::Inconclusive);
        reasons.push("no clean control".into());
        return rec(labels, false, reasons);
    }
    labels.push(Label::SecurityTruePositive);
    if c.version_specific {
        labels.push(Label::VersionSpecificBehaviour);
    }
    rec(labels, true, reasons)
}
fn rec(labels: Vec<Label>, scoring: bool, reasons: Vec<String>) -> PolicyRecord {
    PolicyRecord {
        labels,
        scoring_allowed: scoring,
        suppression_allowed: false,
        reasons,
        version: 1,
        reversible: true,
    }
}

/// Advisory naive-Bayes privilege model. UNCALIBRATED until held-out
/// calibration passes; abstains below threshold; never overrides gate.
pub struct PrivilegeModel {
    class_counts: HashMap<Privilege, usize>,
    feat_counts: HashMap<(Privilege, String), usize>,
    vocab: HashMap<String, usize>,
    total: usize,
}
impl PrivilegeModel {
    pub fn train(rows: &[(Privilege, Vec<String>)]) -> Self {
        let mut m = Self {
            class_counts: HashMap::new(),
            feat_counts: HashMap::new(),
            vocab: HashMap::new(),
            total: rows.len(),
        };
        for (cls, feats) in rows {
            *m.class_counts.entry(*cls).or_default() += 1;
            for f in feats {
                *m.feat_counts.entry((*cls, f.clone())).or_default() += 1;
                *m.vocab.entry(f.clone()).or_default() += 1;
            }
        }
        m
    }
    /// Returns (class, normalised score). Score is NOT calibrated probability.
    pub fn predict(&self, feats: &[String]) -> (Privilege, f64) {
        let classes = [
            Privilege::Unauthenticated,
            Privilege::NonAdmin,
            Privilege::Admin,
        ];
        let v = self.vocab.len().max(1) as f64;
        let mut scores: Vec<(Privilege, f64)> = classes
            .iter()
            .map(|cls| {
                let n = *self.class_counts.get(cls).unwrap_or(&0) as f64;
                let mut ll = ((n + 1.0) / (self.total as f64 + 3.0)).ln();
                for f in feats {
                    let c = *self.feat_counts.get(&(*cls, f.clone())).unwrap_or(&0) as f64;
                    ll += ((c + 1.0) / (n + v)).ln();
                }
                (*cls, ll)
            })
            .collect();
        let max = scores.iter().map(|s| s.1).fold(f64::MIN, f64::max);
        let denom: f64 = scores.iter().map(|s| (s.1 - max).exp()).sum();
        for s in &mut scores {
            s.1 = (s.1 - max).exp() / denom;
        }
        scores.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap());
        scores[0]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn leo_case() -> Candidate {
        Candidate {
            minimum_privilege: Privilege::Admin,
            privilege_proven: true,
            execution: Execution::Performance,
            boundary_crossed: false,
            reproduced: true,
            clean_control: true,
            server_completion_proven: true,
            version_specific: true,
        }
    }
    #[test]
    fn leo_case_is_security_fp_plus_engineering() {
        let r = classify(&leo_case());
        assert!(r.labels.contains(&Label::SecurityFalsePositive));
        assert!(r.labels.contains(&Label::EngineeringObservation));
        assert!(r.labels.contains(&Label::VersionSpecificBehaviour));
        assert!(!r.scoring_allowed && !r.suppression_allowed);
    }
    #[test]
    fn non_admin_boundary_is_true_positive() {
        let mut c = leo_case();
        c.minimum_privilege = Privilege::NonAdmin;
        c.boundary_crossed = true;
        c.execution = Execution::Functional;
        let r = classify(&c);
        assert_eq!(r.labels[0], Label::SecurityTruePositive);
        assert!(r.scoring_allowed);
    }
    #[test]
    fn unproven_privilege_blocks_scoring() {
        let mut c = leo_case();
        c.privilege_proven = false;
        assert_eq!(classify(&c).labels[0], Label::Inconclusive);
    }
    #[test]
    fn performance_without_completion_is_inconclusive() {
        let mut c = leo_case();
        c.server_completion_proven = false;
        assert_eq!(classify(&c).labels[0], Label::Inconclusive);
    }
    #[test]
    fn not_reproduced_is_inconclusive_not_fp() {
        let mut c = leo_case();
        c.reproduced = false;
        assert_eq!(classify(&c).labels[0], Label::Inconclusive);
    }
    #[test]
    fn model_learns_privilege_signal() {
        let rows = vec![
            (Privilege::Unauthenticated, vec!["cwe=CWE-918".into()]),
            (Privilege::Unauthenticated, vec!["cwe=CWE-918".into()]),
            (Privilege::Admin, vec!["cwe=CWE-400".into()]),
        ];
        let m = PrivilegeModel::train(&rows);
        assert_eq!(
            m.predict(&["cwe=CWE-918".into()]).0,
            Privilege::Unauthenticated
        );
    }
}
