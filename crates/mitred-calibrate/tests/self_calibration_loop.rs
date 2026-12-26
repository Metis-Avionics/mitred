//! End-to-end: settled outcomes move σ, Greeks recompute from the
//! moved σ carrying its calibration state, and the whole record
//! serialises. Synthetic data — mechanics only, no real-data claim.

use mitred_calibrate::bsm::{price_and_greeks, price_and_greeks_calibrated};
use mitred_calibrate::state::{
    CalibrationState, MIN_SETTLED_DEFAULT, ParameterState, SettledOutcome, calibrate_volatility,
};

#[test]
fn greeks_recompute_from_calibrated_sigma_with_state_attached() {
    let mut sigma = ParameterState::asserted("bsm_volatility", 0.4, 0.01, 3.0).unwrap();

    // Before: asserted σ, UNCALIBRATED Greeks.
    let before = price_and_greeks_calibrated(100.0, 90.0, 0.25, 0.03, &sigma).unwrap();
    assert_eq!(before.calibration_state, CalibrationState::Uncalibrated);
    assert_eq!(before.evidence_count, 0);

    // Settled batch: predicted 0.2, realised 0.5 (under-dispersed).
    let outcomes: Vec<SettledOutcome> = (0..100)
        .map(|i| SettledOutcome {
            predicted_probability: 0.2,
            occurred: i < 50,
        })
        .collect();
    calibrate_volatility(&mut sigma, &outcomes, MIN_SETTLED_DEFAULT, "2026-12-18").unwrap();
    assert!(sigma.value > 0.4);

    // After: Greeks recomputed at the new σ, labelled FITTED_UNVERIFIED
    // with the evidence count; higher σ ⇒ higher premium and vega>0.
    let after = price_and_greeks_calibrated(100.0, 90.0, 0.25, 0.03, &sigma).unwrap();
    assert_eq!(after.calibration_state, CalibrationState::FittedUnverified);
    assert_eq!(after.evidence_count, 100);
    assert!(
        after.price > before.price,
        "premium rises with calibrated σ"
    );
    assert_eq!(after.volatility, sigma.value);
    // Same numbers as pricing directly at that σ (only the label differs).
    let direct = price_and_greeks(100.0, 90.0, 0.25, 0.03, sigma.value).unwrap();
    assert_eq!(after.price, direct.price);
    assert_eq!(after.delta, direct.delta);

    // The record serialises with the state in shouting form.
    let json = serde_json::to_string(&after).unwrap();
    assert!(json.contains("FITTED_UNVERIFIED"), "{json}");
    let back: mitred_calibrate::bsm::Greeks = serde_json::from_str(&json).unwrap();
    assert_eq!(back.calibration_state, after.calibration_state);
    assert!((back.price - after.price).abs() < 1e-9);
}
