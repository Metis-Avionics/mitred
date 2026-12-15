//! Process capability: Cp, Cpk, Pp, Ppk, sigma level, with Monte-Carlo
//! confidence intervals on the splitmix64 harness (the same seed
//! convention the economics wave pins).
//!
//! The two sigma estimates are kept strictly apart, as they must be:
//! * within-sigma comes from the SPC baseline (`Rbar/d2` or `MRbar/1.128`
//!   — passed in, not re-derived here, or the indices would lie),
//! * overall-sigma is the plain sample standard deviation.
//!
//! Cp/Cpk use within-sigma; Pp/Ppk use overall-sigma — the pairs agree
//! only for a stable process, and their gap is itself the stability
//! evidence.

#![forbid(unsafe_code)]

use crate::error::LeanError;
use crate::numeric::{self, MC_SEED, SplitMix64};

/// A capability run: the four indices plus the sigma level, with
/// deterministic Monte-Carlo confidence intervals on the Cp/Cpk pair.
#[derive(Debug, Clone, PartialEq)]
pub struct CapabilityReport {
    /// The Cp (potential capability, within-sigma).
    pub cp: f64,
    /// The Cpk (actual capability, within-sigma).
    pub cpk: f64,
    /// The Pp (potential performance, overall-sigma).
    pub pp: f64,
    /// The Ppk (actual performance, overall-sigma).
    pub ppk: f64,
    /// The sigma level of the process (Z_bench against the nearer limit).
    pub sigma_level: f64,
    /// The Monte-Carlo 95% CI on Cpk (deterministic, recorded seed).
    pub cpk_ci: (f64, f64),
    /// The Monte-Carlo 95% CI on Cpk's denominator choice is recorded in
    /// the derivation string, never hidden.
    pub derivation: String,
}

/// Compute the capability indices.
///
/// * `values` — the process observations (the Measure-phase baseline
///   sample),
/// * `within_sigma` — the SPC baseline's within-sigma (`Rbar/d2` or
///   `MRbar/1.128`); a degenerate (non-positive) value is a typed
///   refusal,
/// * `lsl`/`usl` — the specification limits (either may be absent).
pub fn capability(
    values: &[f64],
    within_sigma: f64,
    lsl: Option<f64>,
    usl: Option<f64>,
) -> Result<CapabilityReport, LeanError> {
    if values.len() < 2 {
        return Err(LeanError::InvalidInput(
            "capability needs at least two observations".to_string(),
        ));
    }
    if within_sigma <= 0.0 {
        return Err(LeanError::Degenerate(format!(
            "the within-sigma estimate {within_sigma} is not positive — the SPC baseline must be computed before capability (a zero-range process carries no capability evidence)"
        )));
    }
    let (mu, overall_var) = numeric::mean_variance(values);
    let overall_sigma = overall_var.sqrt();
    let one_sided = lsl.is_none() || usl.is_none();
    let (lsl, usl) = match (lsl, usl) {
        (Some(l), Some(u)) => (l, u),
        (Some(l), None) => {
            let u = mu + 2.0 * within_sigma.max(overall_sigma);
            (l, u)
        }
        (None, Some(u)) => {
            let l = mu - 2.0 * within_sigma.max(overall_sigma);
            (l, u)
        }
        (None, None) => {
            return Err(LeanError::InvalidInput(
                "capability needs at least one specification limit".to_string(),
            ));
        }
    };
    if lsl >= usl && !one_sided {
        return Err(LeanError::InvalidInput(format!(
            "LSL {lsl} >= USL {usl} — a specification is backwards"
        )));
    }
    let cp = if one_sided {
        f64::INFINITY
    } else {
        (usl - lsl) / (6.0 * within_sigma)
    };
    let cpk = {
        let upper_dist = (usl - mu) / (3.0 * within_sigma);
        let lower_dist = (mu - lsl) / (3.0 * within_sigma);
        upper_dist.min(lower_dist)
    };
    let pp = if one_sided {
        f64::INFINITY
    } else {
        (usl - lsl) / (6.0 * overall_sigma.max(f64::MIN_POSITIVE))
    };
    let ppk = {
        let upper_dist = (usl - mu) / (3.0 * overall_sigma.max(f64::MIN_POSITIVE));
        let lower_dist = (mu - lsl) / (3.0 * overall_sigma.max(f64::MIN_POSITIVE));
        upper_dist.min(lower_dist)
    };
    // Z-bench: distance from the centered target to the nearer limit in
    // within-sigma units (the sigma level of record).
    let dist_nearer = if (usl - mu).abs() < (mu - lsl).abs() {
        (usl - mu).abs()
    } else {
        (mu - lsl).abs()
    };
    let sigma_level = dist_nearer / within_sigma;
    let (ci_lo, ci_hi) = cpk_monte_carlo_interval(values, usl, lsl);
    Ok(CapabilityReport {
        cp,
        cpk,
        cpk_ci: (ci_lo, ci_hi),
        pp,
        ppk,
        sigma_level,
        derivation: format!(
            "capability: mu={mu}, sigma_within (from the passed SPC baseline), sigma_overall={overall_sigma}, LSL={lsl}, USL={usl}; Cpk CI=monte-carlo splitmix64/seed {MC_SEED} (95%, N=2000 resamples)"
        ),
    })
}

/// The deterministic Monte-Carlo interval on Cpk: resample the process N
/// times under the exact sampling model of a normal process (X-bar
/// normal at `sigma/sqrt(n)`, the sample variance chi-square with `n-1`
/// degrees of freedom — both drawn from the splitmix64 harness), recompute
/// Cpk each time, take the 2.5/97.5 percentiles. Seed is the convention
/// seed, so the interval is byte-stable across runs and machines. The
/// resample models only the sampling noise of a normal process — declared
/// as such, never sold as a distributional guarantee.
fn cpk_monte_carlo_interval(values: &[f64], usl: f64, lsl: f64) -> (f64, f64) {
    const N_RESAMPLES: usize = 2000;
    let mu = numeric::mean(values);
    let sigma = numeric::sample_variance(values)
        .max(f64::MIN_POSITIVE)
        .sqrt();
    let n = values.len();
    let n_f = n as f64;
    let df = (n - 1) as f64;
    let mut rng = SplitMix64::new(MC_SEED);
    let mut estimates = Vec::with_capacity(N_RESAMPLES);
    for _ in 0..N_RESAMPLES {
        let mut chi2: f64 = 0.0;
        for _ in 0..(n - 1) {
            let z = rng.next_standard_normal();
            chi2 += z * z;
        }
        let sigma_hat = sigma * (chi2 / df).sqrt().max(f64::MIN_POSITIVE);
        let center = mu + (sigma / n_f.sqrt()) * rng.next_standard_normal();
        let cpk_hat = ((usl - center).min(center - lsl) / (3.0 * sigma_hat)).max(0.0);
        estimates.push(cpk_hat);
    }
    (
        numeric::quantile(&estimates, 0.025),
        numeric::quantile(&estimates, 0.975),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::numeric::{MC_SEED, SplitMix64};

    /// The honest-Black-Belt numeric guard in miniature: capability without
    /// a positive within-sigma (an uncomputed SPC baseline) is a typed
    /// refusal, not a zero.
    #[test]
    fn capability_refuses_a_non_positive_within_sigma() {
        let values = vec![10.0, 10.0, 10.0, 10.0];
        assert!(capability(&values, 0.0, Some(0.0), Some(20.0)).is_err());
    }

    /// The MC CI must contain the point estimate at ~the nominal share —
    /// checked DETERMINISTICALLY over fixed-seed in-control processes; the
    /// proptests only assert per-case interval validity (per-case
    /// containment would be a flaky property, not a proof).
    #[test]
    fn monte_carlo_ci_contains_cpk_at_the_nominal_share() {
        let mut rng = SplitMix64::new(MC_SEED);
        let cases = 30;
        let mut contained = 0usize;
        for case in 0..cases {
            let mu = 100.0 + (case as f64 - 15.0) * 0.15;
            let sigma = 1.0 + rng.next_uniform() * 1.5;
            let values: Vec<f64> = (0..60)
                .map(|_| mu + sigma * rng.next_standard_normal())
                .collect();
            let report = capability(&values, sigma, Some(90.0), Some(110.0)).expect("capability");
            if report.cpk_ci.0 <= report.cpk && report.cpk <= report.cpk_ci.1 {
                contained += 1;
            }
            // A rebuild must reproduce the interval exactly (byte-stable).
            let again = capability(&values, sigma, Some(90.0), Some(110.0)).expect("capability");
            assert_eq!(report, again, "the MC CI is deterministic");
        }
        // The nominal share is 95%; the deterministic battery floors at
        // 23/30 (a miscalibrated or always-zero harness fails loudly).
        assert!(
            contained >= 23,
            "the MC CI contained the point estimate {contained}/{cases} — the harness is miscalibrated"
        );
    }

    /// Symmetry: a process mean at the specification midpoint has
    /// Cp == Cpk (the classic symmetric-process identity, in expectation).
    #[test]
    fn cp_equals_cpk_for_a_centered_process() {
        let mut rng = SplitMix64::new(MC_SEED + 1);
        let values: Vec<f64> = (0..200)
            .map(|_| 100.0 + 2.0 * rng.next_standard_normal())
            .collect();
        let report = capability(&values, 2.0, Some(90.0), Some(110.0)).expect("capability");
        assert!(
            (report.cp - report.cpk).abs() < 0.15,
            "Cp {} Cpk {}",
            report.cp,
            report.cpk
        );
        assert!(report.sigma_level > 0.0);
    }
}
