//! Quantification — FAIR-style quantified risk per finding.
//!
//! Purpose: turn a finding into a quantified risk case: loss
//! event frequency × loss magnitude, Monte Carlo, expected loss +
//! percentiles, residual risk after controls. Every finding in a
//! report carries its risk case; an unquantified finding is marked
//! absent, never fabricated.
//!
//! The rule of this module: a point estimate with no distribution
//! is a defect. Every number in a risk case carries its
//! distribution and its input quality, so a reader can tell a
//! measured loss from a guessed one.
//!
//! Status: IMPLEMENTED (small, std-only). The Monte Carlo sampler
//! here is real: a deterministic seeded xorshift RNG, lognormal /
//! triangular / normal / point distributions, percentile reporting.
//! It is the scaffold-scale sampler (default 10,000 runs) — the
//! 100M-path production engine lives in `mitred-economics` via the
//! prv engine, not here.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

/// How good the inputs to a quantification are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InputQuality {
    /// Measured from the engagement's own data.
    Measured,
    /// Estimated from comparable engagements / public data.
    Estimated,
    /// A guess, recorded as such — never presented as measured.
    Guessed,
}

/// A distribution family for one uncertain input.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Distribution {
    /// Lognormal: `median` and log-sigma. Default for loss event
    /// frequency.
    Lognormal {
        median: f64,
        sigma: f64,
    },
    /// Triangular: min / most-likely / max. Default for loss magnitude.
    Triangular {
        min: f64,
        mode: f64,
        max: f64,
    },
    /// Normal: mean and standard deviation.
    Normal {
        mean: f64,
        std_dev: f64,
    },
    /// A point estimate. Allowed ONLY when the input genuinely is a
    /// single known value — and the risk case must still say so.
    Point(f64),
}

impl Distribution {
    /// Sample one value from the distribution using the given RNG.
    pub fn sample(&self, rng: &mut SmallRng) -> f64 {
        match *self {
            Distribution::Lognormal { median, sigma } => {
                // Box-Muller normal, then exp.
                let z = rng.normal();
                (median.ln() + sigma * z).exp()
            }
            Distribution::Triangular { min, mode, max } => {
                let u = rng.next_f64();
                let range = max - min;
                if range <= 0.0 {
                    return mode;
                }
                let c = (mode - min) / range;
                if u < c {
                    min + (u * range * (mode - min)).sqrt()
                } else {
                    max - ((1.0 - u) * range * (max - mode)).sqrt()
                }
            }
            Distribution::Normal { mean, std_dev } => mean + std_dev * rng.normal(),
            Distribution::Point(value) => value,
        }
    }
}

/// A small deterministic RNG (xorshift64*), std-only.
///
/// Deterministic on purpose: the same seed reproduces the same
/// run, and every result records its seed. This is a sampler, not
/// a cryptographic RNG — never use it for keys or tokens.
#[derive(Debug, Clone)]
pub struct SmallRng {
    state: u64,
}

impl SmallRng {
    pub fn new(seed: u64) -> Self {
        // Zero is a fixed point for xorshift; avoid it.
        let state = if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        };
        Self { state }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Uniform in [0, 1).
    pub fn next_f64(&mut self) -> f64 {
        const MAX: f64 = (1u64 << 53) as f64;
        ((self.next_u64() >> 11) as f64) / MAX
    }

    /// Standard normal via Box-Muller.
    pub fn normal(&mut self) -> f64 {
        let u1 = self.next_f64().max(f64::MIN_POSITIVE);
        let u2 = self.next_f64();
        (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos()
    }
}

/// Loss magnitude: one loss event's cost, split into primary and
/// secondary losses.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LossMagnitude {
    /// Primary loss (direct cost of the event).
    pub primary: Distribution,
    /// Secondary loss (response, legal, reputation, ...).
    pub secondary: Distribution,
}

/// The effect of one control on frequency and/or magnitude.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlEffect {
    /// Control id, e.g. a NIST 800-53 or ISO 27001 control.
    pub control_id: String,
    /// Multiplicative reduction in loss event frequency (0..1].
    pub lef_multiplier: f64,
    /// Multiplicative reduction in loss magnitude (0..1].
    pub lm_multiplier: f64,
}

/// A quantified finding: frequency × magnitude, before and after
/// controls.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindingQuantification {
    /// Finding id this quantifies.
    pub finding_id: String,
    /// Loss event frequency distribution (events per year).
    pub lef: Distribution,
    /// Loss magnitude distribution (currency per event).
    pub lm: LossMagnitude,
    /// Controls applied, in order.
    pub controls: Vec<ControlEffect>,
    /// How good the inputs are.
    pub input_quality: InputQuality,
}

/// The Monte Carlo result for one finding.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskCase {
    /// Finding id.
    pub finding_id: String,
    /// Expected annualized loss (mean of the simulated losses).
    pub expected_loss: f64,
    /// Loss percentiles, in the order requested (e.g. 50/90/95).
    pub percentiles: Vec<(u32, f64)>,
    /// Expected loss after controls (residual risk).
    pub residual_expected_loss: f64,
    /// Residual percentiles, same order as `percentiles`.
    pub residual_percentiles: Vec<(u32, f64)>,
    /// Number of Monte Carlo trials run.
    pub runs: u64,
    /// Seed used — recorded with every result.
    pub seed: u64,
    /// Currency of the loss figures.
    pub currency: String,
    /// Input quality of the underlying quantification.
    pub input_quality: InputQuality,
}

/// Run the Monte Carlo for one finding.
///
/// Samples `runs` trials: each trial draws a loss event frequency
/// and a loss magnitude, multiplies them into an annualized loss,
/// then applies the control multipliers for the residual. Returns
/// the mean and the requested percentiles. Deterministic for a
/// given seed.
pub fn run_monte_carlo(
    finding: &FindingQuantification,
    runs: u64,
    seed: u64,
    percentiles: &[u32],
    currency: &str,
) -> RiskCase {
    let mut rng = SmallRng::new(seed);
    let mut losses: Vec<f64> = Vec::with_capacity(runs as usize);
    let lef_mult: f64 = finding
        .controls
        .iter()
        .map(|c| c.lef_multiplier)
        .product();
    let lm_mult: f64 = finding
        .controls
        .iter()
        .map(|c| c.lm_multiplier)
        .product();
    for _ in 0..runs {
        let lef = finding.lef.sample(&mut rng).max(0.0);
        let primary = finding.lm.primary.sample(&mut rng).max(0.0);
        let secondary = finding.lm.secondary.sample(&mut rng).max(0.0);
        losses.push(lef * (primary + secondary));
    }
    let expected_loss = losses.iter().sum::<f64>() / losses.len().max(1) as f64;
    let mut sorted = losses.clone();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let pct = |p: u32| -> f64 {
        if sorted.is_empty() {
            return 0.0;
        }
        let rank = (p as f64 / 100.0) * (sorted.len() as f64 - 1.0);
        let lo = rank.floor() as usize;
        let hi = rank.ceil() as usize;
        if lo == hi {
            sorted[lo]
        } else {
            sorted[lo] + (sorted[hi] - sorted[lo]) * (rank - lo as f64)
        }
    };
    let percentiles_out: Vec<(u32, f64)> = percentiles.iter().map(|&p| (p, pct(p))).collect();
    let residual: Vec<f64> = losses.iter().map(|l| l * lef_mult * lm_mult).collect();
    let residual_expected_loss = residual.iter().sum::<f64>() / residual.len().max(1) as f64;
    let mut residual_sorted = residual;
    residual_sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let residual_pct = |p: u32| -> f64 {
        if residual_sorted.is_empty() {
            return 0.0;
        }
        let rank = (p as f64 / 100.0) * (residual_sorted.len() as f64 - 1.0);
        let lo = rank.floor() as usize;
        let hi = rank.ceil() as usize;
        if lo == hi {
            residual_sorted[lo]
        } else {
            residual_sorted[lo]
                + (residual_sorted[hi] - residual_sorted[lo]) * (rank - lo as f64)
        }
    };
    let residual_percentiles_out: Vec<(u32, f64)> =
        percentiles.iter().map(|&p| (p, residual_pct(p))).collect();
    RiskCase {
        finding_id: finding.finding_id.clone(),
        expected_loss,
        percentiles: percentiles_out,
        residual_expected_loss,
        residual_percentiles: residual_percentiles_out,
        runs,
        seed,
        currency: currency.to_string(),
        input_quality: finding.input_quality,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_finding() -> FindingQuantification {
        FindingQuantification {
            finding_id: "F-1".to_string(),
            lef: Distribution::Lognormal {
                median: 0.5,
                sigma: 0.5,
            },
            lm: LossMagnitude {
                primary: Distribution::Triangular {
                    min: 10_000.0,
                    mode: 50_000.0,
                    max: 200_000.0,
                },
                secondary: Distribution::Point(5_000.0),
            },
            controls: vec![ControlEffect {
                control_id: "AC-2".to_string(),
                lef_multiplier: 0.5,
                lm_multiplier: 0.8,
            }],
            input_quality: InputQuality::Estimated,
        }
    }

    #[test]
    fn monte_carlo_is_deterministic_for_a_seed() {
        let finding = test_finding();
        let a = run_monte_carlo(&finding, 1_000, 42, &[50, 90, 95], "EUR");
        let b = run_monte_carlo(&finding, 1_000, 42, &[50, 90, 95], "EUR");
        assert_eq!(a.expected_loss, b.expected_loss);
        assert_eq!(a.percentiles, b.percentiles);
        assert_eq!(a.residual_expected_loss, b.residual_expected_loss);
    }

    #[test]
    fn percentiles_are_ordered_and_residual_is_lower() {
        let finding = test_finding();
        let result = run_monte_carlo(&finding, 2_000, 42, &[50, 90, 95], "EUR");
        let values: Vec<f64> = result.percentiles.iter().map(|(_, v)| *v).collect();
        assert!(values[0] <= values[1] && values[1] <= values[2]);
        assert!(result.residual_expected_loss < result.expected_loss);
        assert!(result.expected_loss > 0.0);
    }

    #[test]
    fn point_distributions_sample_exactly() {
        let mut rng = SmallRng::new(7);
        assert_eq!(Distribution::Point(3.5).sample(&mut rng), 3.5);
    }
}
