//! Heatmap vectors — the deterministic `mitred.heatmap.v1` contract.
//!
//! What a heatmap vector is: mitred's defence-coverage score per
//! (surface, technique) pair — the Navigator-layer input the report
//! stage renders and G3 baselines. The formula is a contract row in
//! `mitred.toml` (`[contracts.heatmap]`, formula
//! `mitred.heatmap.v1`):
//!
//! ```text
//! v(surface, technique) =
//!     1.0  when the technique is test-covered (a TESTED_BY edge
//!          ingested from findings v1 touches this surface and the
//!          technique),                       — covered
//!     0.5  when a D3FEND defense counters the technique on the
//!          surface but no test does,           — mitigated, untested
//!     0.0  otherwise                           — uncovered
//! aggregate(surface) = mean(v over the surface's techniques)
//! ```
//!
//! Properties held by construction and checked by proptest: every
//! score sits in [0, 1]; adding test coverage can only raise a score;
//! adding a defense can only raise a score; the aggregate is the mean
//! of the per-technique scores; and the whole computation is
//! deterministic (order-independent, BTreeMap-backed).
//!
//! Coverage honesty ties into the graph's D3FEND rule: D3FEND covers
//! only ~51% of live ATT&CK techniques — a 0.5/0.0 score for an
//! unmapped technique is recorded, never silently claimed as
//! defended. The report prints the computed coverage, not a claim.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The contract version — matches `mitred.toml [contracts.heatmap]`.
pub const HEATMAP_CONTRACT: &str = "mitred.heatmap.v1";

/// Score for a test-covered technique.
pub const COVERED_SCORE: f64 = 1.0;
/// Score for a defense-mitigated but test-uncovered technique.
pub const MITIGATED_SCORE: f64 = 0.5;
/// Score for an uncovered technique — recorded, never claimed.
pub const UNCOVERED_SCORE: f64 = 0.0;

/// Coverage inputs for one technique on one surface — the state the
/// graph and the findings ingest produce. Not `Copy`: the id is an
/// owned String and the rows travel through BTreeMaps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TechniqueCoverage {
    /// ATT&CK technique id, e.g. `T1059.001`.
    pub technique: String,
    /// A TESTED_BY edge (findings v1 scan-ran) covers it here.
    pub test_covered: bool,
    /// A D3FEND defense counters it here.
    pub defense_mitigated: bool,
}

impl TechniqueCoverage {
    /// Build the uncovered default for a technique id.
    #[must_use]
    pub fn uncovered(technique: &str) -> TechniqueCoverage {
        TechniqueCoverage {
            technique: technique.to_string(),
            test_covered: false,
            defense_mitigated: false,
        }
    }

    /// The contract score: covered / mitigated / uncovered.
    #[must_use]
    pub fn score(&self) -> f64 {
        if self.test_covered {
            assert_eq!(COVERED_SCORE, 1.0, "contract row is fixed at 1.0");
            COVERED_SCORE
        } else if self.defense_mitigated {
            assert_eq!(MITIGATED_SCORE, 0.5, "contract row is fixed at 0.5");
            MITIGATED_SCORE
        } else {
            assert_eq!(UNCOVERED_SCORE, 0.0, "contract row is fixed at 0.0");
            UNCOVERED_SCORE
        }
    }
}

/// The heatmap vector for one surface: per-technique scores keyed by
/// technique id (BTreeMap — deterministic order), plus the aggregate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SurfaceHeatmap {
    /// The surface node id from the interchange graph.
    pub surface: String,
    /// Per-technique scores, sorted by technique id.
    pub vector: BTreeMap<String, f64>,
    /// Mean of the per-technique scores (0.0 for an empty vector —
    /// an empty surface is recorded, never silently perfect).
    pub aggregate: f64,
    /// The contract version that produced this vector.
    pub contract: String,
}

/// Compute the heatmap vector for one surface from its coverage rows.
#[must_use]
pub fn surface_heatmap(surface: &str, coverage: &[TechniqueCoverage]) -> SurfaceHeatmap {
    assert!(!surface.is_empty(), "surface ids are never empty");
    let mut vector = BTreeMap::new();
    let mut total = 0.0_f64;
    for row in coverage {
        assert!(!row.technique.is_empty(), "technique ids are never empty");
        let score = row.score();
        assert!(
            (0.0..=1.0).contains(&score),
            "score must sit in the contract range"
        );
        total += score;
        vector.insert(row.technique.clone(), score);
    }
    let aggregate = if vector.is_empty() {
        0.0
    } else {
        let mean = total / vector.len() as f64;
        assert!((0.0..=1.0).contains(&mean), "aggregate stays in range");
        mean
    };
    SurfaceHeatmap {
        surface: surface.to_string(),
        vector,
        aggregate,
        contract: HEATMAP_CONTRACT.to_string(),
    }
}

/// The monotonicity helper the proptest uses: raising coverage (test
/// or defense) never lowers a score.
#[must_use]
pub fn raises_coverage(before: TechniqueCoverage, after: TechniqueCoverage) -> f64 {
    assert_eq!(before.technique, after.technique, "same technique only");
    let delta = after.score() - before.score();
    assert!(delta >= 0.0, "raising coverage never lowers the score");
    delta
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn score_ladder_matches_the_contract_rows() {
        let bare = TechniqueCoverage::uncovered("T1059.001");
        assert_eq!(bare.score(), UNCOVERED_SCORE);
        let mitigated = TechniqueCoverage {
            test_covered: false,
            defense_mitigated: true,
            ..bare.clone()
        };
        assert_eq!(mitigated.score(), MITIGATED_SCORE);
        let covered = TechniqueCoverage {
            test_covered: true,
            defense_mitigated: false,
            ..bare.clone()
        };
        assert_eq!(covered.score(), COVERED_SCORE);
        let both = TechniqueCoverage {
            test_covered: true,
            defense_mitigated: true,
            ..bare.clone()
        };
        assert_eq!(both.score(), COVERED_SCORE, "coverage dominates");
        // The named constants are the contract, not just implementation.
        assert_eq!(COVERED_SCORE, 1.0);
        assert_eq!(MITIGATED_SCORE, 0.5);
        assert_eq!(UNCOVERED_SCORE, 0.0);
    }

    #[test]
    fn aggregate_is_the_mean_and_empty_surfaces_are_zero() {
        let rows = vec![
            TechniqueCoverage {
                technique: "T1".into(),
                test_covered: true,
                defense_mitigated: false,
            },
            TechniqueCoverage {
                technique: "T2".into(),
                test_covered: false,
                defense_mitigated: true,
            },
            TechniqueCoverage {
                technique: "T3".into(),
                test_covered: false,
                defense_mitigated: false,
            },
        ];
        let hm = surface_heatmap("s1", &rows);
        assert_eq!(hm.aggregate, (1.0 + 0.5 + 0.0) / 3.0);
        let empty = surface_heatmap("s2", &[]);
        assert_eq!(empty.aggregate, 0.0, "an empty surface records 0.0");
        assert_eq!(empty.contract, "mitred.heatmap.v1");
    }

    #[test]
    fn vector_order_is_deterministic_regardless_of_input_order() {
        let a = vec![
            TechniqueCoverage::uncovered("T2"),
            TechniqueCoverage::uncovered("T1"),
        ];
        let b = vec![
            TechniqueCoverage::uncovered("T1"),
            TechniqueCoverage::uncovered("T2"),
        ];
        let ha = surface_heatmap("s", &a);
        let hb = surface_heatmap("s", &b);
        assert_eq!(ha, hb, "BTreeMap backing makes order irrelevant");
        let keys: Vec<&String> = ha.vector.keys().collect();
        assert_eq!(keys, vec![&"T1".to_string(), &"T2".to_string()]);
    }

    #[test]
    fn raising_coverage_never_lowers_the_score() {
        let bare = TechniqueCoverage::uncovered("T1");
        let d1 = raises_coverage(
            bare.clone(),
            TechniqueCoverage {
                defense_mitigated: true,
                ..bare.clone()
            },
        );
        assert_eq!(d1, 0.5);
        let d2 = raises_coverage(
            bare.clone(),
            TechniqueCoverage {
                test_covered: true,
                ..bare.clone()
            },
        );
        assert_eq!(d2, 1.0);
        let d3 = raises_coverage(bare.clone(), bare);
        assert_eq!(d3, 0.0);
    }
}
