//! EKF belief refinement over coupling state (Leo 2026-12-19).
//!
//! Name resolution is extraction correctness — deterministic.
//! This module is the complementary half: belief refinement
//! under noise over time. State per module is log-coupling;
//! measurements are observed severity (stress outcomes,
//! verification results, telemetry) mapped to the same log
//! scale. Diagonal scalar EKF per module: random-walk predict,
//! linearised update (identity observation on log scale, so the
//! EKF step is exact for this model). Covariance is carried and
//! printed — uncertainty is part of the output, never hidden.
//! Lineage: economic-prv `prv-filter` EKF (8-dim domain state);
//! not adoptable as-is for per-module scalar coupling, hence
//! this small diagonal form. Calibration state is unchanged by
//! filtering alone; upgrades need settled outcomes.

use serde::{Deserialize, Serialize};

/// Belief over one module's log-coupling strength.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CouplingBelief {
    pub path: String,
    /// Posterior mean of log-coupling.
    pub mean: f64,
    /// Posterior variance (covariance, scalar diagonal).
    pub variance: f64,
    /// Measurement epochs folded in.
    pub epochs: u32,
}

impl CouplingBelief {
    /// Prior from a coupling score (H3): mean = ln(1+score),
    /// wide prior variance — the map is a guess until measured.
    pub fn from_score(path: &str, score: f64) -> Self {
        Self {
            path: path.to_string(),
            mean: (1.0 + score.max(0.0)).ln(),
            variance: 1.0,
            epochs: 0,
        }
    }

    /// Predict step: random walk, variance grows by process
    /// noise `q` (codebase drifts between epochs).
    pub fn predict(&mut self, q: f64) {
        self.variance += q.max(0.0);
    }

    /// Update step with a severity measurement on log scale and
    /// measurement variance `r`. Returns innovation (surprise).
    /// Non-finite measurements are refused, belief unchanged.
    pub fn update(&mut self, measurement: f64, r: f64) -> Option<f64> {
        if !measurement.is_finite() || !r.is_finite() || r <= 0.0 {
            return None;
        }
        let innovation = measurement - self.mean;
        let gain = self.variance / (self.variance + r);
        self.mean += gain * innovation;
        self.variance *= 1.0 - gain;
        self.epochs += 1;
        Some(innovation)
    }

    /// Posterior coupling estimate with 95% interval, exp scale.
    pub fn estimate(&self) -> (f64, f64, f64) {
        let sd = self.variance.max(0.0).sqrt();
        (
            self.mean.exp(),
            (self.mean - 1.96 * sd).exp(),
            (self.mean + 1.96 * sd).exp(),
        )
    }
}

/// Map an observed stress outcome to a log-severity measurement:
/// failure (err rate ≥5%) is strong evidence of high coupling,
/// latency-only degradation weaker, graceful handling weakest.
/// Effective onset concurrency `c` (severity-weighted per
/// round-three criteria): measurement = ln(256/c) scaled so
/// earlier onset = higher severity. No onset → measurement at
/// floor with wide variance handled by caller via `r`.
pub fn severity_measurement(effective_onset: Option<f64>) -> f64 {
    match effective_onset {
        Some(c) if c > 0.0 => (256.0 / c).ln(),
        _ => 0.0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn belief_sharpens_with_consistent_measurements() {
        let mut b = CouplingBelief::from_score("api/src/collections.rs", 401.0);
        let v0 = b.variance;
        for _ in 0..5 {
            b.predict(0.01);
            assert!(b.update(2.0, 0.25).is_some());
        }
        assert!(b.variance < v0, "covariance shrinks: {}", b.variance);
        assert_eq!(b.epochs, 5);
        let (est, lo, hi) = b.estimate();
        assert!(lo < est && est < hi && lo > 0.0);
    }

    #[test]
    fn unhappy_paths_refused() {
        let mut b = CouplingBelief::from_score("x.rs", 10.0);
        assert!(b.update(f64::NAN, 0.25).is_none());
        assert!(b.update(1.0, 0.0).is_none());
        assert!(b.update(1.0, f64::INFINITY).is_none());
        assert_eq!(b.epochs, 0);
        assert_eq!(severity_measurement(None), 0.0);
        assert!(severity_measurement(Some(64.0)) > severity_measurement(Some(256.0)));
    }

    proptest::proptest! {
        #[test]
        fn variance_never_negative_or_nan(
            measurements in proptest::collection::vec(-5.0f64..10.0, 0..20)
        ) {
            let mut b = CouplingBelief::from_score("m.rs", 100.0);
            for m in measurements {
                b.predict(0.05);
                let _ = b.update(m, 0.5);
                proptest::prop_assert!(b.variance >= 0.0 && b.variance.is_finite());
                proptest::prop_assert!(b.mean.is_finite());
            }
        }
    }
}
