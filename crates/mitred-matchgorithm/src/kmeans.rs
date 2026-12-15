//! K-means clustering — deterministic seeded Lloyd iterations.
//!
//! Ported scope: the old matchgorithm platform documented an
//! "evolutionary algorithms" matching stage, but **no K-means source
//! exists** in the surveyed repos (see docs/survey/reference-survey.md,
//! escalation E2) — this module is a fresh, deterministic
//! implementation of the standard algorithm:
//!
//! 1. k-means++ seeding (Arthur & Vassilvitskii 2007) drawn from
//!    [`crate::rng::SplitMix64`] with the caller's seed,
//! 2. Lloyd iterations (assign / refill / recompute) until the
//!    centroid shift drops under `tolerance` or `max_iters` is
//!    reached — the loop is hard-bounded by [`MAX_ITERS`],
//! 3. empty clusters pull in the point farthest from its current
//!    centroid (fixed scan order, source kept non-empty when
//!    possible) — deterministic, no RNG in the loop.
//!
//! Every result carries `iterations` and `converged`, so a run is
//! reproducible and its termination is recorded, not assumed.

use mitred_core::MitredError;
use serde::{Deserialize, Serialize};

use crate::rng::SplitMix64;

/// Hard upper bound for the Lloyd loop — bounded-loop discipline.
pub const MAX_ITERS: u32 = 1_000;
/// Hard upper bound for `k` — bounded allocation discipline.
pub const MAX_K: usize = 64;

/// K-means hyper-parameters. `seed` plus `max_iters` plus `tolerance`
/// plus the input fully determine the run: same in → same out.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct KMeansParams {
    /// Number of clusters, `1..=MAX_K`.
    pub k: usize,
    /// Lloyd-loop cap (clamped to [`MAX_ITERS`]).
    pub max_iters: u32,
    /// Centroid shift under which the loop declares convergence.
    pub tolerance: f64,
    /// Seed for the k-means++ draw — recorded with every result.
    pub seed: u64,
}

impl KMeansParams {
    /// Validate and build params with the suite defaults
    /// (max_iters = 100, tolerance = 1e-6). Fails closed on a bad `k`.
    pub fn new(k: usize, seed: u64) -> Result<KMeansParams, MitredError> {
        if k == 0 || k > MAX_K {
            return Err(MitredError::InvalidInput(format!(
                "kmeans: k={k} out of range 1..={MAX_K}"
            )));
        }
        Ok(KMeansParams {
            k,
            max_iters: 100,
            tolerance: 1e-6,
            seed,
        })
    }
}

/// The fit result: centroids, assignments, inertia, termination facts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KMeansFit {
    /// Final centroids, `k` vectors of the input dimension.
    pub centroids: Vec<Vec<f64>>,
    /// Per-point cluster index in `0..k`.
    pub assignments: Vec<usize>,
    /// Sum of squared distances to assigned centroids (≥ 0).
    pub inertia: f64,
    /// Lloyd iterations actually run (bounded, recorded).
    pub iterations: u32,
    /// True when the loop ended via tolerance, not the cap.
    pub converged: bool,
    /// The seed that produced this fit — recorded for reproducibility.
    pub seed: u64,
}

/// Fit K-means over `points` (non-empty, one shared dimension, all
/// finite). Fails closed with [`MitredError::InvalidInput`] otherwise.
pub fn fit(points: &[Vec<f64>], params: &KMeansParams) -> Result<KMeansFit, MitredError> {
    validate_input(points, params)?;
    let mut rng = SplitMix64::new(params.seed);
    let dims = points[0].len();
    assert!(dims >= 1, "validated input has non-zero dimension");
    let max_iters = params.max_iters.clamp(1, MAX_ITERS);
    assert!(max_iters <= MAX_ITERS, "Lloyd loop bound must hold");
    let mut centroids = seed_centroids(points, params.k, &mut rng);
    let mut assignments = vec![0usize; points.len()];
    let mut iterations: u32 = 0;
    let mut converged = false;
    while iterations < max_iters {
        iterations += 1;
        assign_step(points, &centroids, &mut assignments);
        refill_empty_clusters(points, &centroids, &mut assignments, params.k);
        let shift = recompute_centroids(points, &assignments, &mut centroids);
        if shift <= params.tolerance {
            converged = true;
            break;
        }
    }
    let inertia = total_inertia(points, &centroids, &assignments);
    assert!(inertia >= 0.0, "inertia must be non-negative");
    assert!(iterations <= max_iters, "loop cap must hold");
    Ok(KMeansFit {
        centroids,
        assignments,
        inertia,
        iterations,
        converged,
        seed: params.seed,
    })
}

/// Input validation: non-empty, one shared dimension, finite values.
fn validate_input(points: &[Vec<f64>], params: &KMeansParams) -> Result<(), MitredError> {
    if points.is_empty() {
        return Err(MitredError::InvalidInput(
            "kmeans: no points to cluster".to_string(),
        ));
    }
    if params.k == 0 || params.k > MAX_K {
        return Err(MitredError::InvalidInput(format!(
            "kmeans: k={} out of range 1..={MAX_K}",
            params.k
        )));
    }
    let dims = points[0].len();
    if dims == 0 {
        return Err(MitredError::InvalidInput(
            "kmeans: point dimension must be at least 1".to_string(),
        ));
    }
    for p in points {
        if p.len() != dims {
            return Err(MitredError::InvalidInput(
                "kmeans: inconsistent point dimensions".to_string(),
            ));
        }
        for v in p {
            if !v.is_finite() {
                return Err(MitredError::InvalidInput(
                    "kmeans: non-finite coordinate".to_string(),
                ));
            }
        }
    }
    Ok(())
}

/// k-means++ seeding: first centroid is point 0, then each next
/// centroid is drawn with probability ∝ D²(x, nearest centroid).
fn seed_centroids(points: &[Vec<f64>], k: usize, rng: &mut SplitMix64) -> Vec<Vec<f64>> {
    assert!(!points.is_empty(), "pre-validated non-empty input");
    let mut centroids: Vec<Vec<f64>> = vec![points[0].clone()];
    while centroids.len() < k {
        let weighted: Vec<f64> = points
            .iter()
            .map(|p| {
                // Weight each point by its distance to the nearest
                // seeded centroid so far.
                let mut best = f64::INFINITY;
                for c in &centroids {
                    let d = sq_dist(p, c);
                    if d < best {
                        best = d;
                    }
                }
                assert!(best.is_finite(), "nearest distance must be finite");
                best
            })
            .collect();
        let total: f64 = weighted.iter().sum();
        assert!(total.is_finite(), "distance totals must stay finite");
        if total <= 0.0 {
            // All remaining points coincide with their centroids:
            // duplicate centroid 0. Deterministic and terminates.
            centroids.push(points[0].clone());
            continue;
        }
        let draw = rng.next_f64() * total;
        let idx = weighted_scan(&weighted, draw).unwrap_or(points.len() - 1);
        assert!(idx < points.len(), "weighted draw lands inside the set");
        centroids.push(points[idx].clone());
    }
    assert_eq!(centroids.len(), k, "seeding produced exactly k centroids");
    centroids
}

/// First index whose cumulative weight exceeds `draw` (linear scan,
/// negative weights treated as 0 — the weights are squared distances).
fn weighted_scan(weights: &[f64], draw: f64) -> Option<usize> {
    let mut acc = 0.0_f64;
    for (i, w) in weights.iter().enumerate() {
        acc += w.max(0.0);
        if acc > draw {
            return Some(i);
        }
    }
    None
}

/// Assignment step: nearest centroid per point, ties → lowest index.
fn assign_step(points: &[Vec<f64>], centroids: &[Vec<f64>], out: &mut [usize]) {
    assert_eq!(points.len(), out.len(), "one assignment slot per point");
    for (i, p) in points.iter().enumerate() {
        let mut best_j = 0usize;
        let mut best_d = f64::INFINITY;
        for (j, c) in centroids.iter().enumerate() {
            let d = sq_dist(p, c);
            if d < best_d {
                best_d = d;
                best_j = j;
            }
        }
        assert!(best_j < centroids.len(), "assignment lands on a centroid");
        out[i] = best_j;
    }
}

/// Empty-cluster fix: the point farthest from its current centroid
/// moves into the empty cluster, unless that would empty its source.
fn refill_empty_clusters(
    points: &[Vec<f64>],
    centroids: &[Vec<f64>],
    assignments: &mut [usize],
    k: usize,
) {
    assert_eq!(centroids.len(), k, "one refill slot per centroid");
    let mut counts = vec![0usize; k];
    for a in assignments.iter() {
        assert!(*a < k, "assignment inside range before refill");
        counts[*a] += 1;
    }
    for c in 0..k {
        if counts[c] > 0 {
            continue;
        }
        let mut best_i: Option<usize> = None;
        let mut best_d = f64::NEG_INFINITY;
        for (i, p) in points.iter().enumerate() {
            let own = assignments[i];
            assert!(own < centroids.len(), "assignment inside range");
            let d = sq_dist(p, &centroids[own]);
            if d > best_d {
                best_d = d;
                best_i = Some(i);
            }
        }
        assert!(best_d.is_finite(), "farthest point distance is finite");
        if let Some(target) = best_i {
            let source = assignments[target];
            if counts[source] > 1 {
                // Moving keeps every other cluster non-empty.
                counts[source] -= 1;
                assignments[target] = c;
                counts[c] = 1;
            }
        }
    }
}

/// Recompute step: non-empty centroid = mean of members; returns the
/// max centroid shift (the convergence signal).
fn recompute_centroids(
    points: &[Vec<f64>],
    assignments: &[usize],
    centroids: &mut [Vec<f64>],
) -> f64 {
    let dims = points[0].len();
    let mut sums = vec![vec![0.0_f64; dims]; centroids.len()];
    let mut counts = vec![0usize; centroids.len()];
    for (i, p) in points.iter().enumerate() {
        let c = assignments[i];
        assert!(c < centroids.len(), "assignment inside range in recompute");
        counts[c] += 1;
        for (d, v) in p.iter().enumerate() {
            sums[c][d] += *v;
        }
    }
    let mut shift = 0.0_f64;
    for (c, centroid) in centroids.iter_mut().enumerate() {
        if counts[c] == 0 {
            continue; // empty cluster keeps its previous position
        }
        assert!(counts[c] > 0, "only non-empty centroids move");
        for (d, centroid_v) in centroid.iter_mut().enumerate() {
            let mean = sums[c][d] / counts[c] as f64;
            assert!(mean.is_finite(), "centroid coordinates stay finite");
            shift = shift.max((mean - *centroid_v).abs());
            *centroid_v = mean;
        }
    }
    assert!(shift.is_finite(), "centroid shift stays finite");
    shift
}

/// Sum over points of squared distance to their assigned centroid.
fn total_inertia(points: &[Vec<f64>], centroids: &[Vec<f64>], assignments: &[usize]) -> f64 {
    let mut acc = 0.0_f64;
    for (i, p) in points.iter().enumerate() {
        let c = assignments[i];
        assert!(c < centroids.len(), "assignment inside range in inertia");
        acc += sq_dist(p, &centroids[c]);
    }
    acc
}

/// Squared Euclidean distance.
fn sq_dist(a: &[f64], b: &[f64]) -> f64 {
    assert_eq!(a.len(), b.len(), "distances need one shared dimension");
    let mut acc = 0.0_f64;
    for i in 0..a.len() {
        let d = a[i] - b[i];
        acc += d * d;
    }
    assert!(acc >= 0.0, "squared distance must be non-negative");
    acc
}

/// Public squared-Euclidean distance — the same function the fit uses
/// internally, exposed so downstream stages and the proptest verify
/// the identical code path. Bounded by the shared dimension check.
#[must_use]
pub fn point_sq_dist(a: &[f64], b: &[f64]) -> f64 {
    sq_dist(a, b)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(k: usize) -> KMeansParams {
        KMeansParams::new(k, 42).expect("valid k")
    }

    #[test]
    fn two_well_separated_clusters() {
        let points = vec![
            vec![0.0, 0.0],
            vec![0.1, 0.0],
            vec![0.0, 0.1],
            vec![10.0, 10.0],
            vec![10.1, 10.0],
            vec![10.0, 10.1],
        ];
        let fit = fit(&points, &params(2)).expect("fits");
        assert!(fit.converged, "trivially separable input converges");
        assert_eq!(fit.assignments[0], fit.assignments[1]);
        assert_eq!(fit.assignments[0], fit.assignments[2]);
        assert_eq!(fit.assignments[3], fit.assignments[4]);
        assert_ne!(fit.assignments[0], fit.assignments[3]);
    }

    #[test]
    fn deterministic_for_same_seed_and_input() {
        let points = vec![vec![1.0], vec![2.0], vec![8.0], vec![9.0]];
        let a = fit(&points, &params(2)).expect("fits");
        let b = fit(&points, &params(2)).expect("fits");
        assert_eq!(a, b, "same seed + input must be identical");
    }

    #[test]
    fn rejects_empty_and_mismatched_input() {
        assert!(fit(&[], &params(1)).is_err());
        let mixed = vec![vec![1.0, 2.0], vec![1.0]];
        assert!(fit(&mixed, &params(1)).is_err());
        let nan = vec![vec![f64::NAN]];
        assert!(fit(&nan, &params(1)).is_err());
        let zero_dim: Vec<Vec<f64>> = vec![vec![]];
        assert!(fit(&zero_dim, &params(1)).is_err());
        assert!(KMeansParams::new(0, 1).is_err());
        assert!(KMeansParams::new(MAX_K + 1, 1).is_err());
    }

    #[test]
    fn lloyd_loop_is_bounded_and_reports_termination() {
        let points: Vec<Vec<f64>> = (0..50).map(|i| vec![i as f64]).collect();
        let mut p = params(3);
        p.max_iters = 1;
        let fit = fit(&points, &p).expect("fits");
        assert_eq!(fit.iterations, 1, "cap respected exactly");
        assert!(!fit.converged, "one iteration rarely converges");
        assert!(fit.inertia >= 0.0);
    }

    #[test]
    fn k_equal_points_assigns_singly() {
        let points = vec![vec![0.0], vec![1.0]];
        let fit = fit(&points, &params(2)).expect("k == n fits");
        assert_ne!(fit.assignments[0], fit.assignments[1]);
        assert!(fit.inertia < 0.5, "each point sits on its centroid");
    }

    #[test]
    fn k_above_points_terminates_bounded() {
        let points = vec![vec![0.0], vec![1.0]];
        let p = KMeansParams::new(MAX_K, 1).expect("valid k");
        let fit = fit(&points, &p).expect("bounded run completes");
        assert!(fit.iterations <= MAX_ITERS);
        assert!(fit.assignments.iter().all(|a| *a < MAX_K));
    }
}
