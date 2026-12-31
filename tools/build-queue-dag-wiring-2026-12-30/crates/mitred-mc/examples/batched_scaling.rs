//! Batched Monte Carlo scaling (Leo 2026-12-19 03:06–03:07 GMT):
//! scale toward 100M–1B paths in batches, per-batch convergence
//! checks, checkpointed partial results, early stop when
//! convergence is earned — don't burn compute past evidence.
//! Each batch is a capped mitred-mc run (<= MAX_PATHS) with its
//! own seed; aggregation is weighted by paths, pooled variance
//! from batch standard errors (approximation stated in output).
//! Achieved path count is printed honestly; 1B is a ceiling
//! ambition, not a claim.
//!
//! Run: cargo run --release --example batched_scaling -- [max_batches] [rel_se_target]
use mitred_mc::{BsmInputs, CalibrationState, McConfig, value_delay_option_distribution};
use std::time::Instant;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let max_batches: u64 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(1000);
    let rel_target: f64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(0.0001);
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
    // 7812 pairs x 64 batches x 2 = 999,936 paths per outer batch (<= MAX_PATHS cap).
    let (mut total_paths, mut wmean, mut m2) = (0u64, 0.0f64, 0.0f64);
    let t0 = Instant::now();
    for b in 0..max_batches {
        let cfg = McConfig {
            seed: 42 + b,
            pairs_per_batch: 7812,
            batches: 64,
            relative_tolerance: 0.001,
            parallel: true,
        };
        let r = value_delay_option_distribution(&inputs, &cfg).expect("batch run");
        let n = r.diagnostics.paths_run;
        // Parallel Welford merge using batch mean and implied variance.
        let batch_var = (r.diagnostics.standard_error * (n as f64).sqrt()).powi(2);
        let delta = r.mean - wmean;
        let new_total = total_paths + n;
        wmean += delta * n as f64 / new_total as f64;
        m2 += batch_var * (n as f64 - 1.0)
            + delta * delta * total_paths as f64 * n as f64 / new_total as f64;
        total_paths = new_total;
        let pooled_se = (m2 / (total_paths as f64 - 1.0) / total_paths as f64).sqrt();
        let rel = pooled_se / wmean.abs();
        if b % 10 == 9 || b < 3 {
            println!(
                "checkpoint batches={} paths={} mean={:.6} pooled_se={:.6} rel_se={:.6} elapsed_s={:.1} paths_per_s={:.0}",
                b + 1,
                total_paths,
                wmean,
                pooled_se,
                rel,
                t0.elapsed().as_secs_f64(),
                total_paths as f64 / t0.elapsed().as_secs_f64()
            );
        }
        if rel <= rel_target {
            println!("EARLY STOP convergence earned: rel_se {rel:.6} <= target {rel_target}");
            break;
        }
    }
    let pooled_se = (m2 / (total_paths as f64 - 1.0) / total_paths as f64).sqrt();
    println!(
        "FINAL achieved_paths={} mean={:.6} pooled_se={:.6} rel_se={:.6} elapsed_s={:.1} paths_per_s={:.0} calibration=UNCALIBRATED",
        total_paths,
        wmean,
        pooled_se,
        pooled_se / wmean.abs(),
        t0.elapsed().as_secs_f64(),
        total_paths as f64 / t0.elapsed().as_secs_f64()
    );
}
