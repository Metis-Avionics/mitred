//! Black–Scholes–Merton price + Greeks, and the implied-volatility
//! solver. Conventions match `mitred-economics::bsm` (verified in
//! source): European **call** on a lognormal loss process, S = residual
//! loss exposure ("spot"), K = mitigation cost ("strike"), T = horizon
//! in years (quarter convention upstream), r = disclosed risk-free
//! proxy, σ = loss volatility. Delta there is Φ(d1) and vega is
//! S·√T·φ(d1); gamma/theta/rho — absent upstream — are added here in
//! the standard analytic form:
//!
//! ```text
//! d1 = [ln(S/K) + (r + σ²/2)T] / (σ√T),   d2 = d1 − σ√T
//! price = S·Φ(d1) − K·e^(−rT)·Φ(d2)
//! delta = Φ(d1)                       (per unit S)
//! gamma = φ(d1) / (S·σ·√T)            (per unit S²)
//! vega  = S·φ(d1)·√T                  (per unit σ, i.e. per 100 vol pts)
//! theta = −S·φ(d1)·σ/(2√T) − r·K·e^(−rT)·Φ(d2)   (per year)
//! rho   = K·T·e^(−rT)·Φ(d2)           (per unit r, i.e. per 100 rate pts)
//! ```
//!
//! These are analytic functions of asserted inputs. They do not
//! self-calibrate by themselves; [`crate::state`] is the loop that can
//! move σ (and a hazard multiplier) from settled outcomes, and every
//! priced output carries the calibration state of the σ it used.

use crate::numeric::{normal_cdf, normal_pdf};
use crate::state::{CalibrationState, ParameterState};
use crate::{CalibrateError, invalid, require_finite};
use serde::{Deserialize, Serialize};

/// Modelled volatility cap for implied-vol inversion (same 10.0
/// annualised cap as mitred-economics).
pub const SIGMA_CAP: f64 = 10.0;

/// Price + the five Greeks for one set of inputs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Greeks {
    pub price: f64,
    pub delta: f64,
    pub gamma: f64,
    pub vega: f64,
    /// Per year (negative for a long call: waiting decays).
    pub theta: f64,
    pub rho: f64,
    /// Inputs echoed so the output is self-describing.
    pub spot: f64,
    pub strike: f64,
    pub time_years: f64,
    pub risk_free: f64,
    pub volatility: f64,
    /// Calibration state of the volatility that produced these numbers.
    /// `UNCALIBRATED` unless the σ came from a fitted/verified parameter.
    pub calibration_state: CalibrationState,
    /// Settled outcomes behind that σ (0 for an asserted input).
    pub evidence_count: u64,
}

fn validate(
    spot: f64,
    strike: f64,
    time_years: f64,
    risk_free: f64,
    vol: f64,
) -> Result<(), CalibrateError> {
    require_finite("spot", spot)?;
    require_finite("strike", strike)?;
    require_finite("time_years", time_years)?;
    require_finite("risk_free", risk_free)?;
    require_finite("volatility", vol)?;
    if spot <= 0.0 {
        return Err(invalid(format!(
            "spot (loss exposure) {spot} must be positive"
        )));
    }
    if strike <= 0.0 {
        return Err(invalid(format!(
            "strike (mitigation cost) {strike} must be positive"
        )));
    }
    if time_years <= 0.0 {
        return Err(invalid(format!("time_years {time_years} must be positive")));
    }
    if vol < 0.0 {
        return Err(invalid(format!("volatility {vol} must be non-negative")));
    }
    if (risk_free * time_years).abs() >= 700.0 {
        return Err(invalid("overflow guard: |r·t| ≥ 700"));
    }
    Ok(())
}

/// Price + Greeks from asserted inputs. The output is labelled
/// `UNCALIBRATED` with zero evidence — because it is.
pub fn price_and_greeks(
    spot: f64,
    strike: f64,
    time_years: f64,
    risk_free: f64,
    volatility: f64,
) -> Result<Greeks, CalibrateError> {
    price_inner(
        spot,
        strike,
        time_years,
        risk_free,
        volatility,
        CalibrationState::Uncalibrated,
        0,
    )
}

/// Price + Greeks using a calibrated volatility parameter. The Greeks
/// are recomputed from the parameter's current value and inherit its
/// calibration state and evidence count — this is the self-calibration
/// surface: settled outcomes move σ (see [`crate::state`]), and the
/// Greeks follow, labelled.
pub fn price_and_greeks_calibrated(
    spot: f64,
    strike: f64,
    time_years: f64,
    risk_free: f64,
    volatility: &ParameterState,
) -> Result<Greeks, CalibrateError> {
    price_inner(
        spot,
        strike,
        time_years,
        risk_free,
        volatility.value,
        volatility.calibration_state,
        volatility.evidence_count,
    )
}

fn price_inner(
    spot: f64,
    strike: f64,
    time_years: f64,
    risk_free: f64,
    volatility: f64,
    calibration_state: CalibrationState,
    evidence_count: u64,
) -> Result<Greeks, CalibrateError> {
    validate(spot, strike, time_years, risk_free, volatility)?;
    let discount = (-risk_free * time_years).exp();
    if volatility == 0.0 {
        // Deterministic limit: discounted forward intrinsic. Gamma/vega
        // vanish; theta/rho are the carry terms of the intrinsic.
        let intrinsic = (spot - strike * discount).max(0.0);
        let in_money = intrinsic > 0.0;
        return Ok(Greeks {
            price: intrinsic,
            delta: if in_money { 1.0 } else { 0.0 },
            gamma: 0.0,
            vega: 0.0,
            theta: if in_money {
                -risk_free * strike * discount
            } else {
                0.0
            },
            rho: if in_money {
                strike * time_years * discount
            } else {
                0.0
            },
            spot,
            strike,
            time_years,
            risk_free,
            volatility,
            calibration_state,
            evidence_count,
        });
    }
    let sqrt_t = time_years.sqrt();
    let d1 = ((spot / strike).ln() + (risk_free + 0.5 * volatility * volatility) * time_years)
        / (volatility * sqrt_t);
    let d2 = d1 - volatility * sqrt_t;
    if !(d1.is_finite() && d2.is_finite()) {
        return Err(invalid("d-terms non-finite for these inputs"));
    }
    let (n_d1, n_d2, pdf_d1) = (normal_cdf(d1), normal_cdf(d2), normal_pdf(d1));
    let g = Greeks {
        price: spot * n_d1 - strike * discount * n_d2,
        delta: n_d1,
        gamma: pdf_d1 / (spot * volatility * sqrt_t),
        vega: spot * pdf_d1 * sqrt_t,
        theta: -spot * pdf_d1 * volatility / (2.0 * sqrt_t) - risk_free * strike * discount * n_d2,
        rho: strike * time_years * discount * n_d2,
        spot,
        strike,
        time_years,
        risk_free,
        volatility,
        calibration_state,
        evidence_count,
    };
    if ![g.price, g.delta, g.gamma, g.vega, g.theta, g.rho]
        .iter()
        .all(|v| v.is_finite())
    {
        return Err(invalid(
            "Greeks non-finite for these inputs — guarded refusal",
        ));
    }
    Ok(g)
}

/// Implied volatility from an observed premium: Newton steps on vega,
/// bracketed by bisection on [1e-9, [`SIGMA_CAP`]] whenever Newton
/// leaves the bracket or vega vanishes. Fail-closed: a premium at/below
/// the zero-vol floor, at/above the spot bound (a call is worth less
/// than its underlying), or above the σ-cap premium has **no solution**
/// and returns [`CalibrateError::NoSolution`] — it is never clamped
/// into a plausible-looking σ.
///
/// Note the evidence caveat: inverting a premium this same model
/// produced recovers the input σ exactly and proves nothing about the
/// world. Implied vol is only calibration evidence when the premium is
/// observed independently (a settled outcome, a market quote).
pub fn implied_volatility(
    premium_target: f64,
    spot: f64,
    strike: f64,
    time_years: f64,
    risk_free: f64,
) -> Result<f64, CalibrateError> {
    require_finite("premium_target", premium_target)?;
    validate(spot, strike, time_years, risk_free, 0.0)?;
    let floor = price_and_greeks(spot, strike, time_years, risk_free, 0.0)?.price;
    if premium_target <= floor + 1e-12 {
        return Err(CalibrateError::NoSolution(format!(
            "premium {premium_target} at/below zero-vol floor {floor}: no positive σ implies it"
        )));
    }
    if premium_target >= spot {
        return Err(CalibrateError::NoSolution(format!(
            "premium {premium_target} at/above spot {spot}: a call cannot be worth its underlying"
        )));
    }
    let cap_premium = price_and_greeks(spot, strike, time_years, risk_free, SIGMA_CAP)?.price;
    if premium_target > cap_premium {
        return Err(CalibrateError::NoSolution(format!(
            "premium {premium_target} above σ={SIGMA_CAP} cap premium {cap_premium}: outside modelled range"
        )));
    }
    let (mut lo, mut hi) = (1e-9_f64, SIGMA_CAP);
    let mut sigma = 0.5_f64; // Newton start; bracket keeps it honest.
    for _ in 0..200 {
        let g = price_and_greeks(spot, strike, time_years, risk_free, sigma)?;
        let diff = g.price - premium_target;
        if diff.abs() < 1e-12 {
            return Ok(sigma);
        }
        if diff < 0.0 {
            lo = lo.max(sigma);
        } else {
            hi = hi.min(sigma);
        }
        // Newton step if vega is usable and the step stays in bracket;
        // otherwise bisect. Fixed budget, no while-true.
        let newton = if g.vega > 1e-12 {
            sigma - diff / g.vega
        } else {
            f64::NAN
        };
        sigma = if newton.is_finite() && newton > lo && newton < hi {
            newton
        } else {
            0.5 * (lo + hi)
        };
        if hi - lo < 1e-12 {
            return Ok(0.5 * (lo + hi));
        }
    }
    Err(CalibrateError::NoSolution(
        "implied-vol solver did not converge in 200 iterations".to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hand-computed canonical case S=K=100, T=1, r=0.05, σ=0.2:
    /// d1 = (0 + (0.05+0.02))/0.2 = 0.35, d2 = 0.15.
    /// Φ(0.35)=0.6368306512, Φ(0.15)=0.5596176924, φ(0.35)=0.3752403469,
    /// e^(−0.05)=0.9512294245. Values cross-checked by independent
    /// computation (Python math.erf) before being pinned here.
    #[test]
    fn greeks_match_hand_computed_values() {
        let g = price_and_greeks(100.0, 100.0, 1.0, 0.05, 0.2).unwrap();
        let tol = 1e-8;
        assert!((g.price - 10.4505835722).abs() < tol, "price {}", g.price);
        assert!((g.delta - 0.6368306512).abs() < tol, "delta {}", g.delta);
        assert!((g.gamma - 0.0187620173).abs() < tol, "gamma {}", g.gamma);
        assert!((g.vega - 37.5240346917).abs() < 1e-7, "vega {}", g.vega);
        assert!((g.theta - -6.4140275464).abs() < tol, "theta {}", g.theta);
        assert!((g.rho - 53.2324815454).abs() < 1e-7, "rho {}", g.rho);
        assert_eq!(g.calibration_state, CalibrationState::Uncalibrated);
        assert_eq!(g.evidence_count, 0);
    }

    #[test]
    fn greeks_agree_with_finite_differences() {
        // Independent check: analytic Greeks vs bumped re-pricing.
        let (s, k, t, r, v) = (120.0, 100.0, 0.25, 0.03, 0.45);
        let g = price_and_greeks(s, k, t, r, v).unwrap();
        let h = 1e-5;
        let fd = |a: f64, b: f64| (a - b) / (2.0 * h);
        let p = |s: f64, t: f64, r: f64, v: f64| price_and_greeks(s, k, t, r, v).unwrap().price;
        assert!((g.delta - fd(p(s + h, t, r, v), p(s - h, t, r, v))).abs() < 1e-6);
        assert!((g.vega - fd(p(s, t, r, v + h), p(s, t, r, v - h))).abs() < 1e-4);
        // theta = −∂price/∂T.
        assert!((g.theta + fd(p(s, t + h, r, v), p(s, t - h, r, v))).abs() < 1e-4);
        assert!((g.rho - fd(p(s, t, r + h, v), p(s, t, r - h, v))).abs() < 1e-4);
        // Second difference needs a wider bump (cancellation at h=1e-5).
        let hs = 1e-3;
        let gamma_fd = (p(s + hs, t, r, v) - 2.0 * g.price + p(s - hs, t, r, v)) / (hs * hs);
        assert!(
            (g.gamma - gamma_fd).abs() < 1e-5,
            "gamma {} vs {gamma_fd}",
            g.gamma
        );
    }

    #[test]
    fn implied_vol_round_trips_and_refuses_no_solution() {
        for sigma in [0.05, 0.2, 0.45, 1.2, 3.0] {
            let premium = price_and_greeks(100.0, 90.0, 0.25, 0.03, sigma)
                .unwrap()
                .price;
            let implied = implied_volatility(premium, 100.0, 90.0, 0.25, 0.03).unwrap();
            assert!(
                (implied - sigma).abs() < 1e-8,
                "σ {sigma} → implied {implied}"
            );
        }
        // At/below the zero-vol floor: no solution, not σ≈0.
        let floor = price_and_greeks(100.0, 90.0, 0.25, 0.03, 0.0)
            .unwrap()
            .price;
        assert!(matches!(
            implied_volatility(floor, 100.0, 90.0, 0.25, 0.03),
            Err(CalibrateError::NoSolution(_))
        ));
        // At/above spot: no solution.
        assert!(matches!(
            implied_volatility(100.0, 100.0, 90.0, 0.25, 0.03),
            Err(CalibrateError::NoSolution(_))
        ));
        // Negative premium: no solution.
        assert!(matches!(
            implied_volatility(-1.0, 100.0, 90.0, 0.25, 0.03),
            Err(CalibrateError::NoSolution(_))
        ));
    }

    #[test]
    fn zero_vol_and_invalid_inputs_are_fail_closed() {
        let g = price_and_greeks(100.0, 80.0, 0.25, 0.03, 0.0).unwrap();
        assert!((g.price - (100.0 - 80.0 * (-0.03_f64 * 0.25).exp())).abs() < 1e-12);
        assert_eq!((g.delta, g.gamma, g.vega), (1.0, 0.0, 0.0));
        assert!(price_and_greeks(0.0, 80.0, 0.25, 0.03, 0.2).is_err());
        assert!(price_and_greeks(100.0, 80.0, 0.0, 0.03, 0.2).is_err());
        assert!(price_and_greeks(100.0, 80.0, 0.25, 0.03, -0.1).is_err());
        assert!(price_and_greeks(f64::NAN, 80.0, 0.25, 0.03, 0.2).is_err());
    }
}
