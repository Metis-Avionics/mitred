//! BSM / Black-76 — the option to *not* act, priced with contracted
//! assumptions.
//!
//! The pricing analogy (per docs/economics.md): the "underlying" is
//! the surface's residual loss exposure (S), the "strike" is the
//! mitigation cost (K), the option prices is the *value of waiting* —
//! bought information against accrued exposure. BSM is a pricing
//! analogy with DECLARED assumptions, never presented as a hedge
//! instrument. The assumptions live in [`PricingAssumptions`] and are
//! required parameters: a call that skips its disclosure is a typed
//! refusal, not a silently-implied model.
//!
//! Contracted assumptions (validated before any number leaves this
//! module):
//!   - **lognormal loss process** — the loss exposure follows a
//!     geometric Brownian motion over the horizon; documented limits:
//!     cyber loss is fat-tailed, BSM is a lens, ALE is the baseline;
//!   - **horizon = quarter** (`[contracts.economics] horizon`),
//!   - **the risk-free proxy is disclosed** (from
//!     `[economics] risk_free_rate`, a marked placeholder pending
//!     treasury calibration — disclosed, never implied).
//!
//! Guarantees (proptests + deterministic gate grid):
//!   - the call premium is monotone non-decreasing in volatility,
//!   - the call premium is monotone non-decreasing in time (r ≥ 0),
//!   - zero volatility behaves deterministically: the premium
//!     collapses to the discounted forward intrinsic (no NaN),
//!   - every non-finite intermediate result is a typed refusal.

use crate::provenance::Provenance;
use mitred_core::MitredError;
use serde::{Deserialize, Serialize};

/// The pricing assumptions of record — required by every pricing
/// call. There is no default: an unstated assumption is the defect
/// the falsifiability discipline exists to catch.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PricingAssumptions {
    /// The contracted model statement, e.g. `BSM/Black-76 on a
    /// lognormal loss process` — must match
    /// `[contracts.economics] pricing_model`.
    pub model: String,
    /// The contracted horizon, e.g. `quarter` — must match
    /// `[contracts.economics] horizon`.
    pub horizon: String,
    /// The risk-free proxy: rate AND its disclosure.
    pub risk_free_proxy: RiskFreeProxy,
}

/// The disclosed risk-free proxy (never implied).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskFreeProxy {
    /// Annual rate, as a decimal (0.03 = 3%).
    pub rate: f64,
    /// Where the rate came from — the config row and its status.
    /// An empty disclosure is a refusal.
    pub disclosure: String,
}

impl PricingAssumptions {
    /// Build the assumptions from the loaded config, contracting the
    /// model + horizon rows from the same constants the config file
    /// carries (`[contracts.economics]`).
    #[must_use]
    pub fn from_contract(model: &str, horizon: &str, rate: f64, disclosure: &str) -> Self {
        Self {
            model: model.to_string(),
            horizon: horizon.to_string(),
            risk_free_proxy: RiskFreeProxy {
                rate,
                disclosure: disclosure.to_string(),
            },
        }
    }

    /// Validate the disclosure contract. Every pricing call runs
    /// this first — the assumptions are a parameter, not a default.
    pub fn validate(&self) -> Result<(), MitredError> {
        if self.horizon != "quarter" {
            return Err(MitredError::Economics(format!(
                "pricing horizon {:?} breaches the contract (expected \"quarter\")",
                self.horizon
            )));
        }
        if self.model != "BSM/Black-76" {
            return Err(MitredError::Economics(format!(
                "pricing model {:?} breaches the contract (expected \"BSM/Black-76\")",
                self.model
            )));
        }
        if self.risk_free_proxy.disclosure.trim().is_empty() {
            return Err(MitredError::Economics(
                "the risk-free proxy is undisclosed — a pricing run without its disclosure is refused (assumptions are contracted, never implied)".to_string(),
            ));
        }
        if !(0.0..=1.0).contains(&self.risk_free_proxy.rate) {
            return Err(MitredError::Economics(format!(
                "risk-free proxy rate {} outside [0, 1]",
                self.risk_free_proxy.rate
            )));
        }
        Ok(())
    }

    /// The assumption disclosure line, printed with every premium.
    #[must_use]
    pub fn disclosure_line(&self) -> String {
        format!(
            "assumptions (contracted, not implied): model = {}; horizon = {}; risk-free proxy = {} ({}); lognormal loss process",
            self.model, self.horizon, self.risk_free_proxy.rate, self.risk_free_proxy.disclosure
        )
    }
}

/// One priced option: the surface's delay option.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BsmValuation {
    /// Surface of record.
    pub surface_id: String,
    /// Call premium — the value of waiting (currency, discounted).
    pub premium: f64,
    /// Delta: sensitivity of the premium to the exposure.
    pub delta: f64,
    /// Vega: sensitivity of the premium to the volatility.
    pub vega: f64,
    /// Theta: sensitivity of the premium to the passage of time,
    /// per year (negative: the waiting option decays as the horizon
    /// approaches). Prices time decay only — it carries no hazard
    /// accrual, so it must never be read as the full cost of delay.
    #[serde(default)]
    pub theta: f64,
    /// Gamma: sensitivity of delta to the exposure.
    #[serde(default)]
    pub gamma: f64,
    /// Black-76 premium on the forward (quarter carry convention).
    pub black76_premium: f64,
    /// Implied volatility recovered from the premium (bisection on
    /// the monotone-premium guarantee).
    pub implied_volatility: Option<f64>,
    /// The volatility fed in (from the loss curve).
    pub input_volatility: f64,
    /// Time to the pricing horizon, in years (the quarter or the
    /// nearer binding deadline — recorded, never assumed).
    pub time_years: f64,
    /// The spot/strike the premium was priced on.
    pub spot: f64,
    pub strike: f64,
    /// Provenance + the assumption disclosure.
    pub provenance: Provenance,
    /// The disclosure line from the assumptions.
    pub disclosure: String,
}

/// The normal CDF, machine-precision: Maclaurin-series erf for the
/// central range (|t| < 2, truncation < 10⁻¹⁸) and the Laplace
/// continued fraction for erfc in the tail (t ≥ 2), so Φ(0) is exact
/// and the premium/implied-vol solvers see a smooth, accurate Φ.
/// Far tails clamp (|x| > 6 — bounded error ≤ 10⁻⁹ on the CDF).
#[must_use]
pub fn normal_cdf(x: f64) -> f64 {
    assert!(x.is_finite(), "normal_cdf over a finite argument");
    if x < -6.0 {
        return 0.0;
    }
    if x > 6.0 {
        return 1.0;
    }
    let t = x / std::f64::consts::SQRT_2;
    if x < 0.0 {
        0.5 * erfc_tail(-t)
    } else if t < 2.0 {
        0.5 * (1.0 + erf_series(t))
    } else {
        1.0 - 0.5 * erfc_tail(t)
    }
}

/// erf by its Maclaurin series — erf(t) = 2/√π · Σ (−1)ⁿ t^{2n+1} /
/// (n!·(2n+1)); absolute truncation < 10⁻¹⁸ for |t| ≤ 2.
fn erf_series(t: f64) -> f64 {
    assert!(
        (0.0..2.0).contains(&t),
        "erf series covers the central range only"
    );
    let mut term = t; // n = 0 term: 2/√π · t
    let mut sum = 0.0_f64;
    let factor = 2.0 / (std::f64::consts::PI.sqrt());
    for n in 0..40_u32 {
        sum += term;
        // term_{n+1} = term · (−t²·(2n+1)) / ((n+1)(2n+3))
        let k = f64::from(n);
        term *= -(t * t) * (2.0 * k + 1.0) / ((k + 1.0) * (2.0 * k + 3.0));
        if term.abs() < 1e-19 {
            break;
        }
    }
    assert!(sum.is_finite() && sum <= 1.0, "erf series stayed finite");
    factor * sum
}

/// erfc(t ≥ 2) via the Laplace continued fraction (A&S 7.1.14 form):
/// erfc(t) = (e^{−t²}/√π)·F, F = 1/(t + (1/2)/(t + (2/2)/(t + (3/2)/(t + …)))))
/// evaluated by the modified Lentz recurrence (self-terminating at
/// machine precision — no depth guessing); `normal_cdf` feeds it only
/// the tail range.
fn erfc_tail(t: f64) -> f64 {
    assert!(t >= 0.0, "erfc_tail covers t ≥ 0");
    if t < 2.0 {
        // Central coverage via the complement of the series erf
        // (identity: erfc(t) = 1 − erf(t), exact by definition).
        return 1.0 - erf_series(t);
    }
    // Modified Lentz recurrence for F = a₁/(b₁ + a₂/(b₂ + …)) with
    // a₁ = 1, a_k = (k−1)/2 (k ≥ 2), b_k = t.
    const TINY: f64 = 1e-300;
    let mut a = 1.0_f64;
    let mut f = TINY;
    let mut c = f;
    let mut d = 0.0_f64;
    for k in 1..=400_usize {
        if k > 1 {
            a = (k - 1) as f64 / 2.0;
        }
        d = t + a * d;
        d = if d.abs() < TINY { TINY } else { 1.0 / d };
        c = t + a / c;
        c = if c.abs() < TINY { TINY } else { c };
        let delta = c * d;
        f *= delta;
        assert!(f.is_finite(), "erfc continued fraction stayed finite");
        if (delta - 1.0).abs() < 1e-16 {
            break;
        }
    }
    let erfc = (-t * t).exp() / (std::f64::consts::PI.sqrt()) * f;
    assert!(
        erfc.is_finite() && (0.0..=1.0).contains(&erfc),
        "erfc tail in range"
    );
    erfc
}

/// Input validation for one pricing call (typed refusals, one pass).
fn validate_pricing_inputs(spot: f64, time_years: f64, volatility: f64) -> Result<(), MitredError> {
    assert!(
        spot.is_finite() && time_years.is_finite(),
        "pricing needs finite inputs"
    );
    if spot <= 0.0 {
        return Err(MitredError::InvalidInput(format!(
            "BSM spot (loss exposure) {spot} must be positive"
        )));
    }
    if time_years <= 0.0 {
        return Err(MitredError::InvalidInput(format!(
            "BSM time-to-horizon {time_years} must be positive"
        )));
    }
    if volatility < 0.0 {
        return Err(MitredError::InvalidInput(format!(
            "BSM volatility {volatility} must be non-negative"
        )));
    }
    Ok(())
}

/// Price the BSM call on a lognormal loss process — the guarded core.
///
/// Guards: spot > 0, strike > 0, time > 0, volatility ≥ 0; the
/// σ→0 limit is the discounted forward intrinsic (deterministic);
/// non-finite intermediates (|r·t| ≥ 700) are typed refusals.
///
/// Returns `(premium, delta, vega)`.
pub fn bsm_call_premium(
    spot: f64,
    strike: f64,
    time_years: f64,
    risk_free: f64,
    volatility: f64,
) -> Result<(f64, f64, f64), MitredError> {
    assert!(
        risk_free.is_finite() && volatility.is_finite() && time_years.is_finite(),
        "pricing needs finite inputs"
    );
    validate_pricing_inputs(spot, time_years, volatility)?;
    let r_t = risk_free * time_years;
    if r_t.abs() >= 700.0 {
        return Err(MitredError::Economics(format!(
            "BSM overflow guard: risk-free × horizon = {r_t} (|r·t| ≥ 700)"
        )));
    }
    if volatility == 0.0 {
        // Zero-vol behaves deterministically: discounted forward
        // intrinsic, no d1/d2 evaluation at all.
        let intrinsic = (spot - strike * (-r_t).exp()).max(0.0);
        let delta = if intrinsic > 0.0 { 1.0 } else { 0.0 };
        assert!(
            intrinsic.is_finite() && intrinsic >= 0.0,
            "zero-vol premium"
        );
        return Ok((intrinsic, delta, 0.0));
    }
    if strike <= 0.0 {
        return Err(MitredError::InvalidInput(format!(
            "BSM strike (mitigation cost) {strike} must be positive"
        )));
    }
    let (n_d1, n_d2, sqrt_t, d1) = bsm_terms(spot, strike, time_years, risk_free, volatility)?;
    let discount = (-r_t).exp();
    let premium = spot * n_d1 - strike * discount * n_d2;
    let delta = n_d1;
    let pdf_d1 = (-0.5 * d1 * d1).exp() / (2.0 * std::f64::consts::PI).sqrt();
    let vega = spot * sqrt_t * pdf_d1;
    if !(premium.is_finite() && delta.is_finite() && vega.is_finite()) {
        return Err(MitredError::Economics(format!(
            "BSM outputs non-finite (spot {spot}, strike {strike}, sigma {volatility}, t {time_years}) — guarded refusal"
        )));
    }
    // Analytic invariants — the module refuses to publish a premium
    // that violates its own bounds.
    assert!(premium >= -1e-9, "premium non-negative");
    assert!(
        premium <= spot * (1.0 + 1e-9),
        "a call premium never exceeds its spot"
    );
    assert!((0.0..=1.0).contains(&delta), "delta in [0, 1]");
    Ok((premium, delta, vega))
}

/// The d-terms and their normal weights — kept apart so the
/// overflow guards run before any `normal_cdf` assert can.
fn bsm_terms(
    spot: f64,
    strike: f64,
    time_years: f64,
    risk_free: f64,
    volatility: f64,
) -> Result<(f64, f64, f64, f64), MitredError> {
    let sqrt_t = time_years.sqrt();
    let sigma_sqrt_t = volatility * sqrt_t;
    assert!(sigma_sqrt_t > 0.0, "forward-sigma product positive");
    let d1_top = (spot / strike).ln() + (risk_free + 0.5 * volatility * volatility) * time_years;
    let d1 = d1_top / sigma_sqrt_t;
    let d2 = d1 - sigma_sqrt_t;
    if !(d1.is_finite() && d2.is_finite()) {
        return Err(MitredError::Economics(format!(
            "BSM d-terms non-finite (spot {spot}, strike {strike}, sigma {volatility}, t {time_years}) — guarded refusal"
        )));
    }
    assert!(d1.is_finite(), "d1 checked before normal_cdf");
    Ok((normal_cdf(d1), normal_cdf(d2), sqrt_t, d1))
}

/// The full Greek set for one priced delay option.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct BsmGreeks {
    /// Call premium — the value of waiting.
    pub premium: f64,
    /// Δ: premium sensitivity per unit of exposure.
    pub delta: f64,
    /// ν: premium sensitivity per unit (100 points) of volatility.
    pub vega: f64,
    /// Θ: premium sensitivity per year of elapsed time (decay).
    pub theta: f64,
    /// Γ: delta sensitivity per unit of exposure.
    pub gamma: f64,
}

/// Price the BSM call with its Greeks — the guarded core.
///
/// Same guards as [`bsm_call_premium`]. Theta is the analytic
/// call theta, `−S·φ(d1)·σ/(2√T) − r·K·e^(−rT)·N(d2)`, per year;
/// gamma is `φ(d1)/(S·σ·√T)`. At zero volatility theta collapses
/// to the carry term `−r·K·e^(−rT)` in the money and 0 out of it,
/// gamma to 0 — deterministic, no NaN.
pub fn bsm_call_greeks(
    spot: f64,
    strike: f64,
    time_years: f64,
    risk_free: f64,
    volatility: f64,
) -> Result<BsmGreeks, MitredError> {
    let (premium, delta, vega) = bsm_call_premium(spot, strike, time_years, risk_free, volatility)?;
    if volatility == 0.0 {
        let theta = if premium > 0.0 {
            -risk_free * strike * (-risk_free * time_years).exp()
        } else {
            0.0
        };
        assert!(theta.is_finite(), "zero-vol theta finite");
        return Ok(BsmGreeks {
            premium,
            delta,
            vega,
            theta,
            gamma: 0.0,
        });
    }
    let (n_d2, sqrt_t, d1) = {
        let (_, n_d2, sqrt_t, d1) = bsm_terms(spot, strike, time_years, risk_free, volatility)?;
        (n_d2, sqrt_t, d1)
    };
    let pdf_d1 = (-0.5 * d1 * d1).exp() / (2.0 * std::f64::consts::PI).sqrt();
    let theta = -spot * pdf_d1 * volatility / (2.0 * sqrt_t)
        - risk_free * strike * (-risk_free * time_years).exp() * n_d2;
    let gamma = pdf_d1 / (spot * volatility * sqrt_t);
    if !(theta.is_finite() && gamma.is_finite()) {
        return Err(MitredError::Economics(format!(
            "BSM theta/gamma non-finite (spot {spot}, strike {strike}, sigma {volatility}, t {time_years}) — guarded refusal"
        )));
    }
    Ok(BsmGreeks {
        premium,
        delta,
        vega,
        theta,
        gamma,
    })
}

/// Black-76 on the forward (the quarter-carry convention): the same
/// underlying priced at its forward F = S·e^(rt), discounted back.
pub fn black76_forward_premium(
    spot: f64,
    strike: f64,
    time_years: f64,
    risk_free: f64,
    volatility: f64,
) -> Result<f64, MitredError> {
    let r_t = risk_free * time_years;
    if r_t.abs() >= 700.0 {
        return Err(MitredError::Economics(format!(
            "Black-76 overflow guard: r·t = {r_t}"
        )));
    }
    let forward = spot * r_t.exp();
    if !forward.is_finite() {
        return Err(MitredError::Economics(format!(
            "Black-76 forward non-finite (spot {spot}, r·t {r_t})"
        )));
    }
    if volatility <= 0.0 {
        // Zero-vol deterministic limit: discounted forward intrinsic.
        let intrinsic = (forward - strike).max(0.0) * (-r_t).exp();
        assert!(intrinsic.is_finite(), "zero-vol Black-76 premium");
        return Ok(intrinsic);
    }
    if strike <= 0.0 {
        return Err(MitredError::InvalidInput(
            "Black-76 needs a positive strike (mitigation cost)".to_string(),
        ));
    }
    let sqrt_t = time_years.sqrt();
    let d1 = ((forward / strike).ln() + 0.5 * volatility * volatility * time_years)
        / (volatility * sqrt_t);
    let d2 = d1 - volatility * sqrt_t;
    if !(d1.is_finite() && d2.is_finite()) {
        return Err(MitredError::Economics(
            "Black-76 d-terms non-finite".to_string(),
        ));
    }
    let premium = (-r_t).exp() * (forward * normal_cdf(d1) - strike * normal_cdf(d2));
    assert!(premium.is_finite(), "Black-76 premium stayed finite");
    Ok(premium)
}

/// Implied volatility from a premium by bisection — valid because the
/// premium is monotone in volatility (the proptest invariant).
///
/// Bounds: `[1e-9, 10.0]` annualized; the bracket is widened by
/// construction: premiums below the zero-vol floor cannot imply a
/// vol (the floor is exact), premiums above the σ = 10 cap are beyond
/// the modelled range → `None` with the reason recorded.
pub fn implied_volatility(
    premium_target: f64,
    spot: f64,
    strike: f64,
    time_years: f64,
    risk_free: f64,
) -> Result<Option<f64>, MitredError> {
    assert!(premium_target.is_finite(), "target premium finite");
    let floor = bsm_call_premium(spot, strike, time_years, risk_free, 0.0)?.0;
    if premium_target <= floor + 1e-9 {
        return Ok(None);
    }
    let cap_premium = bsm_call_premium(spot, strike, time_years, risk_free, 10.0)?.0;
    if premium_target > cap_premium + 1e-9 {
        return Ok(None);
    }
    let (mut lo, mut hi) = (1e-9_f64, 10.0_f64);
    for _ in 0..100 {
        // Bisection with a fixed iteration budget — an explicit bound,
        // not a while-true.
        let mid = 0.5 * (lo + hi);
        assert!(
            mid.is_finite() && mid > lo && mid < hi,
            "bisection stays in range"
        );
        let mid_premium = bsm_call_premium(spot, strike, time_years, risk_free, mid)?.0;
        if mid_premium < premium_target {
            lo = mid;
        } else {
            hi = mid;
        }
        if hi - lo < 1e-9 {
            break;
        }
    }
    let sigma = 0.5 * (lo + hi);
    assert!(
        (0.0..=10.0).contains(&sigma),
        "implied vol inside the bracket"
    );
    Ok(Some(sigma))
}

/// Price one surface's delay option end to end.
///
/// `spot` is the residual loss exposure, `strike` the mitigation cost,
/// `time_years` the horizon (quarter or the nearer binding deadline),
/// `volatility` the loss volatility estimated from the loss curve.
pub fn price_delay_option(
    surface_id: &str,
    spot: f64,
    strike: f64,
    time_years: f64,
    volatility: f64,
    assumptions: &PricingAssumptions,
) -> Result<BsmValuation, MitredError> {
    assumptions.validate()?;
    let greeks = bsm_call_greeks(
        spot,
        strike,
        time_years,
        assumptions.risk_free_proxy.rate,
        volatility,
    )?;
    let (premium, delta, vega) = (greeks.premium, greeks.delta, greeks.vega);
    let black76 = black76_forward_premium(
        spot,
        strike,
        time_years,
        assumptions.risk_free_proxy.rate,
        volatility,
    )?;
    let implied = implied_volatility(
        premium,
        spot,
        strike,
        time_years,
        assumptions.risk_free_proxy.rate,
    )?;
    Ok(BsmValuation {
        surface_id: surface_id.to_string(),
        premium,
        delta,
        vega,
        theta: greeks.theta,
        gamma: greeks.gamma,
        black76_premium: black76,
        implied_volatility: implied,
        input_volatility: volatility,
        time_years,
        spot,
        strike,
        provenance: Provenance::new(
            "Black-Scholes-Merton (1973) / Black-76 (1976) pricing analogy",
            "standard formulation",
            "declared assumptions only — lognormal loss process, quarter horizon, disclosed proxy; a decision lens, never a hedge instrument",
        ),
        disclosure: assumptions.disclosure_line(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_cdf_matches_known_values() {
        assert!((normal_cdf(0.0) - 0.5).abs() < 1e-12);
        assert!((normal_cdf(1.0) - 0.8413447).abs() < 1e-6);
        assert!((normal_cdf(-1.0) - 0.1586553).abs() < 1e-6);
        assert!((normal_cdf(2.5758293) - 0.995).abs() < 1e-6);
        // Machine-precision rows (the series/continued-fraction split):
        // Φ locked far beyond the pricing grid's needs.
        assert!((normal_cdf(2.0) - 0.977_249_868_051_820_8).abs() < 1e-12);
        assert!((normal_cdf(-2.5) - 0.006_209_665_325_776_132).abs() < 1e-12);
        assert!((normal_cdf(4.0) - 0.999_968_328_758_166_9).abs() < 1e-12);
        assert!((normal_cdf(-4.5) - 3.397_673_124_734_724_5e-6).abs() < 1e-14);
        // Monotone in the tail clamps too.
        assert_eq!(normal_cdf(-7.0), 0.0);
        assert_eq!(normal_cdf(7.0), 1.0);
        let mut prev = -1.0;
        let mut x = -6.0;
        for _ in 0..600 {
            let n = normal_cdf(x);
            assert!(n >= prev, "cdf monotone at {x}");
            prev = n;
            x += 0.02;
        }
    }

    #[test]
    fn zero_vol_collapses_to_the_deterministic_intrinsic() {
        // S − K e^(−rt), floored at zero — no d1/d2, no NaN.
        let (premium, delta, vega) =
            bsm_call_premium(100.0, 80.0, 0.25, 0.03, 0.0).expect("zero-vol ITM");
        let expected = 100.0 - 80.0 * (-0.03_f64 * 0.25).exp();
        assert!(
            (premium - expected).abs() < 1e-12,
            "{premium} vs {expected}"
        );
        assert_eq!(delta, 1.0);
        assert_eq!(vega, 0.0);
        let (otm, delta, _) = bsm_call_premium(50.0, 80.0, 0.25, 0.03, 0.0).expect("zero-vol OTM");
        assert_eq!(otm, 0.0);
        assert_eq!(delta, 0.0);
    }

    #[test]
    fn premiums_put_bounds_and_relate_to_black76() {
        let (premium, delta, _) =
            bsm_call_premium(10_000.0, 8_000.0, 0.25, 0.03, 0.4).expect("price");
        assert!(premium > 0.0 && premium <= 10_000.0);
        assert!((0.0..=1.0).contains(&delta), "delta in [0, 1]");
        let b76 = black76_forward_premium(10_000.0, 8_000.0, 0.25, 0.03, 0.4).expect("black76");
        assert!(
            b76 > 0.0 && b76 <= 10_000.0,
            "Black-76 premium inside the spot bound"
        );
        let zero_vol76 =
            black76_forward_premium(10_000.0, 8_000.0, 0.25, 0.03, 0.0).expect("76 zero-vol");
        let expected = ((10_000.0 * (0.03_f64 * 0.25).exp()) - 8_000.0) * (-0.03_f64 * 0.25).exp();
        assert!(
            (zero_vol76 - expected).abs() < 1e-9,
            "forward-carry zero-vol limit {zero_vol76} vs {expected}"
        );
    }

    #[test]
    fn invalid_inputs_are_typed_not_panics() {
        assert!(matches!(
            bsm_call_premium(0.0, 1.0, 0.25, 0.03, 0.4),
            Err(MitredError::InvalidInput(_))
        ));
        assert!(matches!(
            bsm_call_premium(1.0, -1.0, 0.25, 0.03, 0.4),
            Err(MitredError::InvalidInput(_))
        ));
        assert!(matches!(
            bsm_call_premium(1.0, 1.0, 0.0, 0.03, 0.4),
            Err(MitredError::InvalidInput(_))
        ));
        assert!(matches!(
            bsm_call_premium(1.0, 1.0, 0.25, 0.03, -0.1),
            Err(MitredError::InvalidInput(_))
        ));
        // Massive-but-finite inputs either stay finite or are refused
        // typed — never NaN, never panic.
        let huge = bsm_call_premium(1e308, 1e300, 0.25, 0.03, 0.4);
        if let Ok((p, _, _)) = huge {
            assert!(p.is_finite(), "guarded math keeps huge spots finite");
        }
        assert!(matches!(
            bsm_call_premium(1.0, 1.0, 1e12, 10.0, 0.4),
            Err(MitredError::Economics(_))
        ));
    }

    #[test]
    fn implied_vol_round_trips_through_the_premium() {
        // ATM parameters: the premium's time value must stay inside
        // f64 resolution for the round trip to be meaningful at all —
        // a deep-ITM, short-quarter pair (spot ≫ strike, σ√t ≪ 1)
        // rounds to the zero-vol floor and the honest answer is None,
        // not a recovered σ (the floor branch is asserted below).
        let spot = 30_000.0;
        let strike = 30_000.0;
        let t = 0.25;
        let r = 0.03;
        for sigma in [0.1_f64, 0.35, 0.9, 2.5] {
            let (premium, _, _) = bsm_call_premium(spot, strike, t, r, sigma).expect("premium");
            let implied = implied_volatility(premium, spot, strike, t, r)
                .expect("bracket")
                .expect("inside the model range");
            assert!(
                (implied - sigma).abs() < 1e-3,
                "implied {implied} recovers input {sigma}"
            );
        }
        // OTM-below-floor targets cannot imply a vol: honest None.
        let (floor, _, _) = bsm_call_premium(spot, strike, t, r, 0.0).expect("floor");
        assert!(
            implied_volatility(floor, spot, strike, t, r)
                .expect("bracket")
                .is_none()
        );
    }

    #[test]
    fn theta_and_gamma_match_finite_differences() {
        // Analytic Greeks cross-checked against central differences
        // of the premium/delta — the proving test for the new legs.
        for (spot, strike, t, r, sigma) in [
            (1_931_414.0, 2_000_000.0, 0.25, 0.03, 0.75),
            (30_000.0, 30_000.0, 0.25, 0.03, 0.35),
            (10_000.0, 8_000.0, 0.5, 0.04, 0.9),
        ] {
            let g = bsm_call_greeks(spot, strike, t, r, sigma).expect("greeks");
            let dt = 1e-5;
            let (later, _, _) =
                bsm_call_premium(spot, strike, t + dt, r, sigma).expect("later premium");
            let (earlier, _, _) =
                bsm_call_premium(spot, strike, t - dt, r, sigma).expect("earlier premium");
            // Theta is dV/d(elapsed) = −dV/dT.
            let fd_theta = -(later - earlier) / (2.0 * dt);
            assert!(
                (g.theta - fd_theta).abs() <= 1e-4 * fd_theta.abs().max(1.0),
                "theta {} vs finite-difference {fd_theta}",
                g.theta
            );
            assert!(g.theta < 0.0, "waiting option decays");
            let ds = spot * 1e-5;
            let (_, delta_up, _) =
                bsm_call_premium(spot + ds, strike, t, r, sigma).expect("delta up");
            let (_, delta_down, _) =
                bsm_call_premium(spot - ds, strike, t, r, sigma).expect("delta down");
            let fd_gamma = (delta_up - delta_down) / (2.0 * ds);
            assert!(
                (g.gamma - fd_gamma).abs() <= 1e-4 * fd_gamma.abs().max(1e-12),
                "gamma {} vs finite-difference {fd_gamma}",
                g.gamma
            );
            assert!(g.gamma > 0.0, "call gamma positive");
        }
        // Zero-vol: theta is the carry term in the money, 0 out.
        let itm = bsm_call_greeks(100.0, 80.0, 0.25, 0.03, 0.0).expect("zero-vol ITM greeks");
        let carry = -0.03 * 80.0 * (-0.03_f64 * 0.25).exp();
        assert!((itm.theta - carry).abs() < 1e-12);
        assert_eq!(itm.gamma, 0.0);
        let otm = bsm_call_greeks(50.0, 80.0, 0.25, 0.03, 0.0).expect("zero-vol OTM greeks");
        assert_eq!(otm.theta, 0.0);
    }

    #[test]
    fn undisclosed_assumptions_are_refused() {
        let undisclosed = PricingAssumptions::from_contract("BSM/Black-76", "quarter", 0.03, "");
        let refused = price_delay_option("s", 100.0, 50.0, 0.25, 0.4, &undisclosed);
        assert!(
            matches!(&refused, Err(MitredError::Economics(m)) if m.contains("undisclosed")),
            "undisclosed assumptions must be refused: {refused:?}"
        );
        let wrong_horizon =
            PricingAssumptions::from_contract("BSM/Black-76", "year", 0.03, "disclosed");
        let refused = price_delay_option("s", 100.0, 50.0, 0.25, 0.4, &wrong_horizon);
        assert!(
            matches!(&refused, Err(MitredError::Economics(m)) if m.contains("horizon")),
            "wrong-horizon assumptions must be refused: {refused:?}"
        );
    }

    proptest::proptest! {
        /// The premium is monotone non-decreasing in volatility — the
        /// contracted pricing invariant, sampled across the modelled
        /// range (spot/strike magnitudes the tenant scale produces).
        #[test]
        fn premium_monotone_in_volatility(
            spot in 1.0f64..=1e7,
            strike in 1.0f64..=1e7,
            t in 0.02f64..=2.0,
            r in 0.0f64..=0.2,
            sigma in 0.005f64..=5.0,
        ) {
            let (low, _, _) = bsm_call_premium(spot, strike, t, r, sigma)
                .map_err(|e| proptest::test_runner::TestCaseError::fail(format!("{e}")))?;
            let (high, _, _) = bsm_call_premium(spot, strike, t, r, sigma * 1.25 + 1e-6)
                .map_err(|e| proptest::test_runner::TestCaseError::fail(format!("{e}")))?;
            // The erf approximation (A&S 7.1.26, |ε| ≤ 1.5e-7) puts an
            // error budget on the N() inputs; the monotonicity check
            // tolerates it (scaled by the spot+strike mass) so a real
            // regression still fails loudly.
            let tol = 3.0e-7 * (spot + strike) + 1e-6;
            proptest::prop_assert!(high >= low - tol, "premium must not decrease in vol: {low} → {high}");
        }

        /// The premium is monotone non-decreasing in time (r ≥ 0).
        #[test]
        fn premium_monotone_in_time(
            spot in 1.0f64..=1e7,
            strike in 1.0f64..=1e7,
            t in 0.02f64..=2.0,
            r in 0.0f64..=0.2,
            sigma in 0.005f64..=5.0,
        ) {
            let (shorter, _, _) = bsm_call_premium(spot, strike, t, r, sigma)
                .map_err(|e| proptest::test_runner::TestCaseError::fail(format!("{e}")))?;
            let (longer, _, _) = bsm_call_premium(spot, strike, t * 1.25 + 1e-6, r, sigma)
                .map_err(|e| proptest::test_runner::TestCaseError::fail(format!("{e}")))?;
            let tol = 3.0e-7 * (spot + strike) + 1e-6;
            proptest::prop_assert!(longer >= shorter - tol, "premium must not decrease in time: {shorter} → {longer}");
        }

        /// Zero-vol behaves deterministically across the whole sampled
        /// box: the premium is the discounted forward intrinsic, Δ ∈
        /// {0,1}, and never NaN.
        #[test]
        fn zero_vol_deterministic(
            spot in 1.0f64..=1e7,
            strike in 0.0f64..=1e7,
            t in 0.01f64..=2.0,
            r in 0.0f64..=0.2,
        ) {
            let (premium, delta, vega) = bsm_call_premium(spot, strike, t, r, 0.0)
                .map_err(|e| proptest::test_runner::TestCaseError::fail(format!("{e}")))?;
            let expected = (spot - strike * (-r * t).exp()).max(0.0);
            proptest::prop_assert!((premium - expected).abs() < 1e-9);
            proptest::prop_assert!(delta == 0.0 || delta == 1.0);
            proptest::prop_assert_eq!(vega, 0.0);
        }

        /// Overflow hardening: extreme-but-finite inputs stay finite
        /// (or are typed errors) — never NaN, never a panic.
        #[test]
        fn extreme_inputs_stay_typed(
            spot in 0.0f64..=f64::MAX,
            strike in 0.0f64..=f64::MAX,
            t in 0.001f64..=1e100,
            r in 0.0f64..=100.0,
            sigma in 0.0f64..=1e12,
        ) {
            let out = bsm_call_premium(spot, strike, t, r, sigma);
            if let Ok((premium, delta, vega)) = out {
                proptest::prop_assert!(premium.is_finite());
                proptest::prop_assert!(premium >= 0.0);
                proptest::prop_assert!(delta.is_finite());
                proptest::prop_assert!(vega.is_finite());
            }
        }
    }
}
