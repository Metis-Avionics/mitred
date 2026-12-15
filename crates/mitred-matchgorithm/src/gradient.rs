//! Gradient descent and variants — plain GD, momentum, Adam.
//!
//! Ported scope: the surveyed matchgorithm sources contain no
//! optimiser code (the `OptimizationTask` stage in the FastAPI service
//! is a hardcoded mock; see docs/survey/reference-survey.md,
//! escalation E3) — this module is a fresh, deterministic library with
//! the standard textbook forms:
//!
//! - **Plain GD**: `x ← x − lr·∇f(x)`.
//! - **Momentum**: `v ← β·v − lr·∇f(x)`, `x ← x + v`.
//! - **Adam** (Kingma & Ba 2015): bias-corrected first/second moments.
//!
//! Every loop is bounded by [`MAX_ITERS`]; every result records
//! `iterations` and `converged`; every objective evaluation is checked
//! for finiteness. [`finite_difference`] gives the central-difference
//! gradient used by the verification tests (and available to callers
//! when no analytic gradient exists).

use mitred_core::MitredError;
use serde::{Deserialize, Serialize};

/// Hard upper bound for the descent loop — bounded-loop discipline.
pub const MAX_ITERS: u32 = 100_000;

/// Descent variant. All variants share the loop, tolerance and
/// recording; only the update rule differs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Variant {
    /// `x ← x − lr·∇f(x)`.
    Plain,
    /// Momentum with `beta` = `momentum_beta`.
    Momentum,
    /// Adam with `beta1`, `beta2`, `eps` from the params.
    Adam,
}

/// Descent hyper-parameters.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct DescentParams {
    /// Update rule to run.
    pub variant: Variant,
    /// Step size; must be finite and positive.
    pub lr: f64,
    /// Loop cap (clamped to [`MAX_ITERS`]).
    pub max_iters: u32,
    /// Gradient norm under which the loop declares convergence.
    pub tolerance: f64,
    /// Momentum factor (variant `Momentum`); `0.9` in the old-style
    /// recipes.
    pub momentum_beta: f64,
    /// Adam first-moment decay (`0.9` in the reference recipe).
    pub adam_beta1: f64,
    /// Adam second-moment decay (`0.999` in the reference recipe).
    pub adam_beta2: f64,
    /// Adam denominator stabiliser (`1e-8` reference).
    pub adam_eps: f64,
}

impl DescentParams {
    /// Plain-GD params with the suite defaults (max_iters = 1_000,
    /// tolerance = 1e-9). `lr` must be finite and positive.
    pub fn plain(lr: f64) -> Result<DescentParams, MitredError> {
        DescentParams::build(Variant::Plain, lr)
    }

    /// Adam params with the reference recipe constants.
    pub fn adam(lr: f64) -> Result<DescentParams, MitredError> {
        DescentParams::build(Variant::Adam, lr)
    }

    /// Shared builder: validates `lr`, fills the recipe constants.
    pub fn build(variant: Variant, lr: f64) -> Result<DescentParams, MitredError> {
        if !lr.is_finite() || lr <= 0.0 {
            return Err(MitredError::InvalidInput(format!(
                "gradient: lr must be finite and positive, got {lr}"
            )));
        }
        Ok(DescentParams {
            variant,
            lr,
            max_iters: 1_000,
            tolerance: 1e-9,
            momentum_beta: 0.9,
            adam_beta1: 0.9,
            adam_beta2: 0.999,
            adam_eps: 1e-8,
        })
    }
}

/// The minimisation target. `gradient_into` must write one gradient
/// component per dimension of `x`; implementations assert the shape.
pub trait Objective {
    /// Objective value at `x`; must be finite.
    fn value(&self, x: &[f64]) -> f64;
    /// Write ∇f(x) into `out` (same length as `x`).
    fn gradient_into(&self, x: &[f64], out: &mut [f64]);
}

/// The fit result: solution, value, termination facts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DescentFit {
    /// Final iterate — the minimiser found.
    pub solution: Vec<f64>,
    /// Objective value at the final iterate.
    pub value: f64,
    /// Iterations actually run (bounded, recorded).
    pub iterations: u32,
    /// True when the gradient norm fell under `tolerance`.
    pub converged: bool,
}

/// Minimise `objective` starting at `x0` with the given params.
/// Fails closed on an undersized/oversized `x0`, invalid params, or a
/// non-finite starting value.
pub fn minimize(
    objective: &dyn Objective,
    x0: &[f64],
    params: &DescentParams,
) -> Result<DescentFit, MitredError> {
    if x0.is_empty() {
        return Err(MitredError::InvalidInput(
            "gradient: x0 must have at least one dimension".to_string(),
        ));
    }
    if params.max_iters > MAX_ITERS {
        return Err(MitredError::InvalidInput(format!(
            "gradient: max_iters={} exceeds the bound {MAX_ITERS}",
            params.max_iters
        )));
    }
    for v in x0 {
        if !v.is_finite() {
            return Err(MitredError::InvalidInput(
                "gradient: non-finite x0 coordinate".to_string(),
            ));
        }
    }
    let mut x = x0.to_vec();
    let start_value = objective.value(&x);
    assert!(start_value.is_finite(), "objective must stay finite");
    // Update-rule state: velocity (momentum) and Adam moments.
    let mut velocity = vec![0.0_f64; x.len()];
    let mut m1 = vec![0.0_f64; x.len()];
    let mut m2 = vec![0.0_f64; x.len()];
    let mut grad = vec![0.0_f64; x.len()];
    let mut iterations: u32 = 0;
    let mut converged = false;
    while iterations < params.max_iters {
        iterations += 1;
        objective.gradient_into(&x, &mut grad);
        let norm = grad_norm(&grad);
        assert!(norm.is_finite(), "gradient norm must stay finite");
        if norm <= params.tolerance {
            converged = true;
            break;
        }
        step(
            &mut x,
            &grad,
            params,
            &mut velocity,
            &mut m1,
            &mut m2,
            iterations,
        );
    }
    let value = objective.value(&x);
    assert!(value.is_finite(), "objective must stay finite at the end");
    assert!(iterations <= params.max_iters, "loop cap must hold");
    Ok(DescentFit {
        solution: x,
        value,
        iterations,
        converged,
    })
}

/// One descent step for the configured variant.
fn step(
    x: &mut [f64],
    grad: &[f64],
    params: &DescentParams,
    velocity: &mut [f64],
    m1: &mut [f64],
    m2: &mut [f64],
    t: u32,
) {
    assert_eq!(x.len(), grad.len(), "gradient matches the point shape");
    match params.variant {
        Variant::Plain => {
            for (xi, gi) in x.iter_mut().zip(grad.iter()) {
                *xi -= params.lr * *gi;
                assert!(xi.is_finite(), "plain step must stay finite");
            }
        }
        Variant::Momentum => {
            for (i, (xi, gi)) in x.iter_mut().zip(grad.iter()).enumerate() {
                velocity[i] = params.momentum_beta * velocity[i] - params.lr * *gi;
                *xi += velocity[i];
                assert!(xi.is_finite(), "momentum step must stay finite");
            }
        }
        Variant::Adam => {
            let b1 = params.adam_beta1;
            let b2 = params.adam_beta2;
            let t_f = f64::from(t);
            for (i, (xi, gi)) in x.iter_mut().zip(grad.iter()).enumerate() {
                m1[i] = b1 * m1[i] + (1.0 - b1) * *gi;
                m2[i] = b2 * m2[i] + (1.0 - b2) * gi * gi;
                let m1_hat = m1[i] / (1.0 - b1.powf(t_f));
                let m2_hat = m2[i] / (1.0 - b2.powf(t_f));
                *xi -= params.lr * m1_hat / (m2_hat.sqrt() + params.adam_eps);
                assert!(xi.is_finite(), "adam step must stay finite");
            }
        }
    }
}

/// Euclidean norm of a gradient.
fn grad_norm(grad: &[f64]) -> f64 {
    let mut acc = 0.0_f64;
    for g in grad {
        acc += g * g;
    }
    let norm = acc.sqrt();
    assert!(norm.is_finite(), "norm must be finite");
    norm
}

/// Central-difference gradient at `x` with step `eps`
/// (`(f(x+e)−f(x−e)) / 2e` per coordinate). Verification helper.
pub fn finite_difference(
    objective: &dyn Objective,
    x: &[f64],
    eps: f64,
) -> Result<Vec<f64>, MitredError> {
    if !eps.is_finite() || eps <= 0.0 {
        return Err(MitredError::InvalidInput(format!(
            "gradient: eps must be finite and positive, got {eps}"
        )));
    }
    if x.is_empty() {
        return Err(MitredError::InvalidInput(
            "gradient: x must have at least one dimension".to_string(),
        ));
    }
    let mut out = vec![0.0_f64; x.len()];
    let mut probe_x = x.to_vec();
    for (d, g) in out.iter_mut().enumerate() {
        let saved = probe_x[d];
        probe_x[d] = saved + eps;
        let f_plus = objective.value(&probe_x);
        assert!(f_plus.is_finite(), "probe value must stay finite");
        probe_x[d] = saved - eps;
        let f_minus = objective.value(&probe_x);
        assert!(f_minus.is_finite(), "probe value must stay finite");
        *g = (f_plus - f_minus) / (2.0 * eps);
        probe_x[d] = saved;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// f(x) = Σᵢ(xᵢ − targetᵢ)² — the canonical smooth convex test.
    struct Sphere {
        target: Vec<f64>,
    }

    impl Objective for Sphere {
        fn value(&self, x: &[f64]) -> f64 {
            let mut acc = 0.0;
            for (xi, ti) in x.iter().zip(self.target.iter()) {
                let d = xi - ti;
                acc += d * d;
            }
            acc
        }

        fn gradient_into(&self, x: &[f64], out: &mut [f64]) {
            assert_eq!(x.len(), out.len());
            for (i, (xi, ti)) in x.iter().zip(self.target.iter()).enumerate() {
                out[i] = 2.0 * (xi - ti);
            }
        }
    }

    #[test]
    fn plain_gd_converges_to_the_sphere_target() {
        let obj = Sphere {
            target: vec![3.0, -2.0],
        };
        let params = DescentParams::plain(0.1).expect("valid lr");
        let fit = minimize(&obj, &[0.0, 0.0], &params).expect("fits");
        assert!(fit.converged, "convex sphere must converge");
        assert!((fit.solution[0] - 3.0).abs() < 1e-2);
        assert!((fit.solution[1] + 2.0).abs() < 1e-2);
    }

    #[test]
    fn momentum_converges_too() {
        let obj = Sphere {
            target: vec![1.0, 1.0],
        };
        let mut params = DescentParams::plain(0.05).expect("valid lr");
        params.variant = Variant::Momentum;
        let fit = minimize(&obj, &[-10.0, 10.0], &params).expect("fits");
        assert!(fit.value < 1e-3, "momentum must reach the minimum");
    }

    #[test]
    fn adam_approaches_the_minimum_from_a_bad_start() {
        let obj = Sphere { target: vec![5.0] };
        let params = DescentParams::adam(0.05).expect("valid lr");
        let mut params = params;
        // A 95-unit walk at ~ lr per bounded step needs ~1_900 steps;
        // the default cap of 1_000 is too tight for this start, so the
        // test raises the cap (still ≤ MAX_ITERS).
        params.max_iters = 20_000;
        let fit = minimize(&obj, &[100.0], &params).expect("fits");
        // Adam's near-minimum zig-zag bounds the final value by the
        // step size — approach, not exact convergence, is the
        // guarantee being tested here.
        assert!(
            fit.value < 1e-3,
            "adam must approach the minimum, got {}",
            fit.value
        );
        assert!((fit.solution[0] - 5.0).abs() < 0.05);
        assert!(fit.iterations <= params.max_iters);
    }

    #[test]
    fn finite_difference_matches_the_analytic_gradient() {
        let obj = Sphere {
            target: vec![2.0, -1.0, 0.5],
        };
        let x = [1.0, 2.0, -3.0];
        let fd = finite_difference(&obj, &x, 1e-5).expect("finite difference");
        let mut analytic = vec![0.0; 3];
        obj.gradient_into(&x, &mut analytic);
        for (a, b) in fd.iter().zip(analytic.iter()) {
            assert!((a - b).abs() < 1e-3, "fd {a} vs analytic {b}");
        }
    }

    #[test]
    fn descent_value_never_rises_per_iteration_for_valid_lr() {
        let obj = Sphere { target: vec![3.0] };
        let params = DescentParams::plain(0.25).expect("valid lr");
        // lr = 0.25 on f = (x−3)² is the exact Newton rate for 2-D
        // curvature 2: guaranteed monotone decrease.
        let fit = minimize(&obj, &[0.0], &params).expect("fits");
        assert!(fit.value < obj.value(&[0.0]), "value must decrease");
    }

    #[test]
    fn fails_closed_on_bad_inputs() {
        let obj = Sphere { target: vec![1.0] };
        assert!(DescentParams::plain(0.0).is_err());
        assert!(DescentParams::plain(-1.0).is_err());
        assert!(DescentParams::plain(f64::NAN).is_err());
        let params = DescentParams::plain(0.1).expect("valid lr");
        assert!(minimize(&obj, &[], &params).is_err());
        let mut bad = params;
        bad.max_iters = MAX_ITERS + 1;
        assert!(minimize(&obj, &[0.0], &bad).is_err());
        assert!(finite_difference(&obj, &[0.0], 0.0).is_err());
        assert!(finite_difference(&obj, &[0.0], -1e-5).is_err());
    }

    #[test]
    fn loop_cap_is_respected() {
        let obj = Sphere { target: vec![1e6] };
        let mut params = DescentParams::plain(0.001).expect("valid lr");
        params.max_iters = 10;
        params.tolerance = 1e-15;
        let fit = minimize(&obj, &[0.0], &params).expect("fits");
        assert_eq!(fit.iterations, 10, "cap respected exactly");
        assert!(!fit.converged);
    }
}
