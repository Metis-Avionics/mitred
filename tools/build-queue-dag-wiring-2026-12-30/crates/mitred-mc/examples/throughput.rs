//! Throughput diagnostic (NOT assurance evidence — PR #9's policy:
//! `execution=throughput is diagnostic-only`). Measures serial vs
//! rayon-parallel wall time for the BSM delay-option distribution
//! at a stated path count, and asserts the two summaries are
//! bit-identical before printing any timing: a faster irreproducible
//! number would be a closure, not a result.
//!
//! Run: cargo run --release --example throughput
use mitred_mc::{BsmInputs, CalibrationState, McConfig, value_delay_option_distribution};
use std::time::Instant;

fn main() {
    let inputs = BsmInputs {
        spot: 100.0,
        strike: 100.0,
        time_years: 1.0,
        risk_free: 0.05,
        volatility: 0.2,
        vol_log_sd: 0.3,
        hazard_log_sd: 0.4,
        correlation: 0.35,
        calibration_state: CalibrationState::Uncalibrated,
    };
    // 8,192 pairs x 32 batches x 2 = 524,288 paths.
    let parallel = McConfig {
        seed: 42,
        pairs_per_batch: 8192,
        batches: 32,
        relative_tolerance: 0.001,
        parallel: true,
    };
    let serial = McConfig {
        parallel: false,
        ..parallel
    };
    let t = Instant::now();
    let a = value_delay_option_distribution(&inputs, &serial).expect("serial run");
    let serial_elapsed = t.elapsed();
    let t = Instant::now();
    let b = value_delay_option_distribution(&inputs, &parallel).expect("parallel run");
    let parallel_elapsed = t.elapsed();
    assert_eq!(a, b, "serial/parallel summaries must be bit-identical");
    println!(
        "paths={} mean={:.6} se={:.6} verdict={:?} calibration={}",
        a.diagnostics.paths_run,
        a.mean,
        a.diagnostics.standard_error,
        a.diagnostics.verdict,
        a.calibration_state.label()
    );
    println!(
        "serial={serial_elapsed:?} parallel={parallel_elapsed:?} threads={} (diagnostic only)",
        rayon::current_num_threads()
    );
}
