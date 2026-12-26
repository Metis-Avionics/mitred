//! mitred-matchgorithm — the matchgorithm algorithm suite, ported.
//!
//! Naming lineage: the suffix `matchgorithm` is preserved verbatim
//! from `RAliane/MoreTrash/Matcher`'s own `Cargo.toml` (`name =
//! "matchgorithm"`, v1.0.0, MIT) — the Matchgorithm matching app of
//! the mysteriousHounslow lineage. The wave brief rendered the same
//! name as "MATCHGOITHM" (see docs/MATCHGOITHM.md, which records both
//! spellings); this crate keeps the old app's machine-readable
//! spelling because that is the lineage document of record.
//!
//! Purpose: the numeric core mitred uses to map MITRE ATT&CK / CAPEC
//! techniques onto directus-rs surfaces and D3FEND defenses onto
//! mitigations, and to compute the deterministic heatmap vectors the
//! report stage renders — the open methodology the user directive
//! calls "the matchgorithm implementation … maps directus-rs' attack
//! techniques, tactics and defenses".
//!
//! What was ported vs designed (evidence in
//! docs/survey/reference-survey.md):
//!
//! | Module | Provenance |
//! |---|---|
//! | [`constraints`] | Ported from the old `ConstraintSolver` (OR-Tools CP-SAT, single-variable grammar) as exact bound intersection — the old fallback path was already bounds-only. |
//! | [`boosting`] | Pure-Rust GBDT re-implementation of the old `XGBoostEngine` (`num_boost_round=100`, squared loss) + the exact `_fallback_scoring` parity port; the old repo shipped no model file. |
//! | [`kmeans`] | Designed fresh (no source exists — escalation E2), seeded k-means++ + bounded Lloyd. |
//! | [`gradient`] | Designed fresh (no source exists — escalation E3), GD/momentum/Adam + finite-difference verification. |
//! | [`assignment`] | Designed fresh (OR-Tools was never used for matching), O(n³) Hungarian/JV, brute-force-verified. |
//! | [`softmax`] | Built 2026-12-19 (was absent): temperature softmax grading of previous choices + the connected softmax → hard-constraints → GBDT-correction pipeline. |
//! | [`calibration`] | Built 2026-12-25 (P1): temperature scaling fit on train settled choices, judged held-out (NLL+Brier gate, ECE reported); softmax alone is not calibration, unproven fits are unusable. |
//! | [`rng`] | SplitMix64 — the suite's only randomness, fully seeded. |
//! | [`heatmap`] | The `mitred.heatmap.v1` contract (contract row in mitred.toml). |
//! | [`interchange`] | The directus-rs hypergraph interchange reader + validator (docs/interchange.md, fixture fixtures/interchange/v1.json). |
//! | [`mapping`] | Techniques → surfaces (assignment) and defenses → mitigations, producing surface heatmap vectors. |
//! | [`attack_surface`] | The validated-use-case report renderer (`mitred report attack-surface`). |
//!
//! Discipline: `#![forbid(unsafe_code)]`, no `unwrap`/`expect` in
//! non-test code, bounded loops with hard caps, ≥ 2 assertions in
//! every public routine, typed errors (`MitredError`), deterministic
//! seeds — the repo's gates must pass on day one.

#![forbid(unsafe_code)]

pub mod assignment;
pub mod attack_surface;
pub mod bayes;
pub mod boosting;
pub mod calibration;
pub mod constraints;
pub mod gradient;
pub mod heatmap;
pub mod interchange;
pub mod kmeans;
pub mod mapping;
pub mod rng;
pub mod softmax;
pub mod valley;

/// The suite's shared determinism rule, stated as data: every
/// algorithm records its seed (or proves it needs none) so a result
/// can be reproduced byte for byte from its inputs.
pub const DETERMINISM_CONTRACT: &str = "same inputs + same seed → same output";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn determinism_contract_is_stated_in_data() {
        assert_eq!(
            DETERMINISM_CONTRACT,
            "same inputs + same seed → same output"
        );
    }

    #[test]
    fn core_modules_are_exported() {
        // The suite is one import surface; the naming lineage lives in
        // the crate README, the survey and docs/MATCHGOITHM.md.
        assert!(std::any::type_name::<kmeans::KMeansFit>().contains("kmeans"));
        assert!(std::any::type_name::<boosting::BoostModel>().contains("boosting"));
        assert!(std::any::type_name::<constraints::ConstraintResult>().contains("constraints"));
        assert!(std::any::type_name::<assignment::Assignment>().contains("assignment"));
        assert!(std::any::type_name::<gradient::DescentFit>().contains("gradient"));
    }
}

/// Property tests at the crate's trust boundaries: clustering
/// convergence/termination + distance monotonicity over arbitrary
/// point sets, and descent over arbitrary convex quadratics.
#[cfg(test)]
mod prop_suite {
    use crate::gradient::{self, Objective};
    use crate::kmeans::{self, KMeansFit, KMeansParams};
    use crate::softmax;
    use mitred_core::MitredError;
    use proptest::prelude::*;

    /// Unexpected runtime errors in a valid-strategy input must FAIL
    /// the case, not silently shrink (proptest 1.12 removed
    /// `prop_unwrap`; this explicit mapping keeps that discipline).
    fn as_fail<T>(r: Result<T, MitredError>) -> Result<T, TestCaseError> {
        r.map_err(|e| TestCaseError::fail(format!("unexpected error: {e}")))
    }

    proptest! {
        /// Arbitrary point sets: fit always terminates (bounded
        /// Lloyd), the output is well-formed, inertia non-negative.
        #[test]
        fn kmeans_converges_or_terminates(
            n in 1usize..40usize,
            k in 1usize..5usize,
            seed in 0u64..1_000u64,
        ) {
            let points: Vec<Vec<f64>> = (0..n)
                .map(|i| vec![(i % 17) as f64, ((i * 7) % 23) as f64])
                .collect();
            let params = as_fail(KMeansParams::new(k, seed))?;
            let fit: KMeansFit = as_fail(kmeans::fit(&points, &params))?;
            prop_assert_eq!(fit.assignments.len(), n);
            prop_assert!(fit.assignments.iter().all(|a| *a < k));
            prop_assert!(fit.inertia >= 0.0);
            prop_assert!(fit.iterations <= kmeans::MAX_ITERS);
        }

        /// Distance monotonicity: the assigned centroid is the
        /// nearest one for every point, after the final iterated fit.
        #[test]
        fn kmeans_assignment_is_nearest_centroid(
            n in 2usize..40usize,
            k in 1usize..5usize,
            seed in 0u64..1_000u64,
        ) {
            let points: Vec<Vec<f64>> = (0..n)
                .map(|i| vec![(i % 19) as f64, ((i * 3) % 29) as f64])
                .collect();
            let params = as_fail(KMeansParams::new(k, seed))?;
            let fit: KMeansFit = as_fail(kmeans::fit(&points, &params))?;
            for (i, p) in points.iter().enumerate() {
                let own = &fit.centroids[fit.assignments[i]];
                let own_d = kmeans::point_sq_dist(p, own);
                for c in &fit.centroids {
                    prop_assert!(kmeans::point_sq_dist(p, c) >= own_d);
                }
            }
        }

        /// Gradient descent on random positive-definite quadratics:
        /// terminates, improves the start value, stays finite.
        #[test]
        fn gd_improves_a_random_quadratic(
            a in 0.1f64..3.0f64,
            b in 0.1f64..3.0f64,
            c in 0.1f64..3.0f64,
            x0 in -5.0f64..5.0f64,
            y0 in -5.0f64..5.0f64,
        ) {
            struct Quad { q00: f64, q11: f64, t0: f64, t1: f64, start: [f64; 2] }
            let q = Quad { q00: a, q11: b, t0: 10.0 * c, t1: c, start: [x0, y0] };
            impl Objective for Quad {
                fn value(&self, x: &[f64]) -> f64 {
                    self.q00 * (x[0] - self.t0) * (x[0] - self.t0)
                        + self.q11 * (x[1] - self.t1) * (x[1] - self.t1)
                }
                fn gradient_into(&self, x: &[f64], out: &mut [f64]) {
                    out[0] = 2.0 * self.q00 * (x[0] - self.t0);
                    out[1] = 2.0 * self.q11 * (x[1] - self.t1);
                }
            }
            let params = as_fail(gradient::DescentParams::adam(0.25))?;
            let fit = as_fail(gradient::minimize(&q, &[x0, y0], &params))?;
            let start_value = q.value(&q.start);
            prop_assert!(fit.value < start_value, "descent must improve");
            prop_assert!(fit.solution.iter().all(|v| v.is_finite()));
        }

        /// Softmax over arbitrary finite scores/temperatures: sums
        /// to one, every grade in [0, 1], order-preserving
        /// (monotonicity: a higher score never grades lower).
        #[test]
        fn softmax_sums_to_one_and_is_monotone(
            scores in proptest::collection::vec(-50.0f64..50.0, 1..24),
            temperature in 0.05f64..20.0,
        ) {
            let p = as_fail(softmax::softmax(&scores, temperature))?;
            prop_assert_eq!(p.len(), scores.len());
            prop_assert!(p.iter().all(|x| (0.0..=1.0).contains(x)));
            prop_assert!((p.iter().sum::<f64>() - 1.0).abs() < 1e-9);
            for i in 0..scores.len() {
                for j in 0..scores.len() {
                    if scores[i] > scores[j] {
                        prop_assert!(p[i] >= p[j]);
                    }
                }
            }
            // Log form agrees and stays finite/non-positive.
            let logs = as_fail(softmax::log_softmax(&scores, temperature))?;
            prop_assert!(logs.iter().all(|l| l.is_finite() && *l <= 0.0));
        }
    }
}
