//! Oracle-differential harness shape.
//!
//! The real tools (ZAP / Nuclei / sqlmap, pinned in
//! `.github/workflows/security.yml`) remain the oracle; this module
//! measures native-vs-oracle agreement over recorded findings — plain
//! data in, confusion counts + a divergence register out. It is the
//! same shape the complexity engine consumes (TP/FP/FN/TN as
//! calibration evidence) and the directus-rs pattern generalised:
//! candidate ≠ verified, divergence is recorded, never averaged away.
//!
//! Keys are the join vocabulary per lane: ZAP pluginid for passive
//! checks, Nuclei template-id, sqlmap technique+parameter. The
//! `universe` is every key both sides were *evaluated* on — without
//! it TN is unknowable and precision/recall would be fabricated.
//! Keys outside the universe are reported as divergences of kind
//! `OutsideUniverse`, not silently dropped or counted.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DivergenceKind {
    /// Native fired, oracle did not.
    FalsePositive,
    /// Oracle fired, native did not.
    FalseNegative,
    /// A side reported a key that was never in the evaluated universe
    /// (harness bug or corpus drift — either way, recorded).
    OutsideUniverse,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Divergence {
    pub key: String,
    pub kind: DivergenceKind,
    /// Free-text register note (fixture, oracle pin, triage). The
    /// harness leaves it empty; the register owner fills it.
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Agreement {
    pub true_positives: usize,
    pub false_positives: usize,
    pub false_negatives: usize,
    pub true_negatives: usize,
    /// Sorted by key, deterministic.
    pub divergences: Vec<Divergence>,
}

impl Agreement {
    /// Fraction of universe keys both sides agreed on. `None` on an
    /// empty universe — agreement over nothing is not 100%.
    #[must_use]
    pub fn agreement_rate(&self) -> Option<f64> {
        let total =
            self.true_positives + self.false_positives + self.false_negatives + self.true_negatives;
        if total == 0 {
            None
        } else {
            Some((self.true_positives + self.true_negatives) as f64 / total as f64)
        }
    }

    /// TP / (TP+FP); `None` when native never fired.
    #[must_use]
    pub fn precision(&self) -> Option<f64> {
        let denom = self.true_positives + self.false_positives;
        (denom > 0).then(|| self.true_positives as f64 / denom as f64)
    }

    /// TP / (TP+FN); `None` when the oracle never fired.
    #[must_use]
    pub fn recall(&self) -> Option<f64> {
        let denom = self.true_positives + self.false_negatives;
        (denom > 0).then(|| self.true_positives as f64 / denom as f64)
    }
}

/// Compare native-positive and oracle-positive key sets over the
/// evaluated universe.
#[must_use]
pub fn compare(
    universe: &BTreeSet<String>,
    native_positive: &BTreeSet<String>,
    oracle_positive: &BTreeSet<String>,
) -> Agreement {
    let mut agreement = Agreement {
        true_positives: 0,
        false_positives: 0,
        false_negatives: 0,
        true_negatives: 0,
        divergences: Vec::new(),
    };
    for key in universe {
        match (native_positive.contains(key), oracle_positive.contains(key)) {
            (true, true) => agreement.true_positives += 1,
            (true, false) => {
                agreement.false_positives += 1;
                agreement.divergences.push(Divergence {
                    key: key.clone(),
                    kind: DivergenceKind::FalsePositive,
                    note: String::new(),
                });
            }
            (false, true) => {
                agreement.false_negatives += 1;
                agreement.divergences.push(Divergence {
                    key: key.clone(),
                    kind: DivergenceKind::FalseNegative,
                    note: String::new(),
                });
            }
            (false, false) => agreement.true_negatives += 1,
        }
    }
    for key in native_positive.union(oracle_positive) {
        if !universe.contains(key) {
            agreement.divergences.push(Divergence {
                key: key.clone(),
                kind: DivergenceKind::OutsideUniverse,
                note: String::new(),
            });
        }
    }
    agreement.divergences.sort_by(|a, b| {
        a.key
            .cmp(&b.key)
            .then(format!("{:?}", a.kind).cmp(&format!("{:?}", b.kind)))
    });
    agreement
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(keys: &[&str]) -> BTreeSet<String> {
        keys.iter().map(|k| (*k).to_owned()).collect()
    }

    #[test]
    fn confusion_counts_and_divergence_register() {
        // Passive lane example: ZAP pluginids as keys.
        let universe = set(&["10038", "10035", "10021", "10020", "10036"]);
        let native = set(&["10038", "10021", "10036"]);
        let oracle = set(&["10038", "10021", "10020"]);
        let a = compare(&universe, &native, &oracle);
        assert_eq!(a.true_positives, 2);
        assert_eq!(a.false_positives, 1);
        assert_eq!(a.false_negatives, 1);
        assert_eq!(a.true_negatives, 1);
        assert_eq!(a.divergences.len(), 2);
        assert_eq!(a.divergences[0].key, "10020");
        assert_eq!(a.divergences[0].kind, DivergenceKind::FalseNegative);
        assert_eq!(a.divergences[1].kind, DivergenceKind::FalsePositive);
        assert!((a.agreement_rate().unwrap() - 0.6).abs() < 1e-9);
        assert!((a.precision().unwrap() - 2.0 / 3.0).abs() < 1e-9);
        assert!((a.recall().unwrap() - 2.0 / 3.0).abs() < 1e-9);
    }

    #[test]
    fn outside_universe_keys_recorded_not_counted() {
        let a = compare(&set(&["a"]), &set(&["a", "surprise"]), &set(&["a"]));
        assert_eq!(a.true_positives, 1);
        assert_eq!(a.false_positives, 0);
        assert_eq!(a.divergences.len(), 1);
        assert_eq!(a.divergences[0].kind, DivergenceKind::OutsideUniverse);
    }

    #[test]
    fn empty_universe_rates_are_none_not_fabricated() {
        let a = compare(&set(&[]), &set(&[]), &set(&[]));
        assert_eq!(a.agreement_rate(), None);
        assert_eq!(a.precision(), None);
        assert_eq!(a.recall(), None);
    }

    #[test]
    fn perfect_agreement_has_empty_register() {
        let a = compare(&set(&["x", "y"]), &set(&["x"]), &set(&["x"]));
        assert_eq!(a.agreement_rate(), Some(1.0));
        assert!(a.divergences.is_empty());
    }
}
