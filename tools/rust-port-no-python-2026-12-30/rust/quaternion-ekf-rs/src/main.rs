//! Replay + benchmark driver for the Rust quaternion ESKF port.
//!
//! Modes:
//!   replay <trajectories.json> <out.json>
//!       Replay the recorded trajectories through both filters and emit
//!       per-trial RMSE / max error / divergence data (same fields as
//!       the Python replay harness).
//!   bench <trajectories.json> [repeats]
//!       Time ESKF predict + 2 vector updates per step over all recorded
//!       steps; report median µs/step across repeats.

use quaternion_ekf_rs::*;
use serde::Deserialize;
use std::time::Instant;

#[derive(Deserialize)]
struct Fixture {
    params: Params,
    trials: Vec<Trial>,
}

#[derive(Deserialize)]
struct Params {
    dt: f64,
    vec_noise_variance: f64,
    refs: Vec<Vec3>,
    bias_true: Vec3,
}

#[derive(Deserialize)]
struct Trial {
    seed: u32,
    q_init: Quat,
    steps: Vec<Step>,
}

#[derive(Deserialize)]
struct Step {
    gyro: Vec3,
    obs: Vec<Vec3>,
    q_true: Quat,
}

fn load(path: &str) -> Fixture {
    let text = std::fs::read_to_string(path).expect("read fixture file");
    serde_json::from_str(&text).expect("parse fixture JSON")
}

/// Euler initial angles from q_init, using run_trial's own formulas.
fn euler_init(q_init: &Quat) -> Vec3 {
    let r = qmat(q_init);
    let theta0 = (-r[2][0]).clamp(-1.0, 1.0).asin();
    let phi0 = r[2][1].atan2(r[2][2]);
    let psi0 = r[1][0].atan2(r[0][0]);
    [phi0, theta0, psi0]
}

fn replay_trial(trial: &Trial, params: &Params) -> serde_json::Value {
    let dt = params.dt;
    let noise = params.vec_noise_variance;
    let mut eskf = QuaternionEskf::new(&trial.q_init);
    let mut eekf = EulerEkf::new(&euler_init(&trial.q_init));
    let mut sum_q = 0.0f64;
    let mut sum_e = 0.0f64;
    let mut max_q = 0.0f64;
    let mut max_e = 0.0f64;
    for step in &trial.steps {
        eskf.predict(&step.gyro, dt);
        eekf.predict(&step.gyro, dt);
        for (r, o) in params.refs.iter().zip(step.obs.iter()) {
            eskf.update_vector(r, o, noise);
            eekf.update_vector(r, o, noise);
        }
        let eq = geodesic_deg(&eskf.q, &step.q_true);
        let ee = geodesic_deg(&eekf.q(), &step.q_true);
        sum_q += eq * eq;
        sum_e += ee * ee;
        max_q = max_q.max(eq);
        max_e = max_e.max(ee);
    }
    let n = trial.steps.len() as f64;
    serde_json::json!({
        "seed": trial.seed,
        "quat_rmse_deg": (sum_q / n).sqrt(),
        "euler_rmse_deg": (sum_e / n).sqrt(),
        "quat_max_deg": max_q,
        "euler_max_deg": max_e,
        "final_canonical_q": eskf.canonical_q(),
        "eskf_bias": eskf.bias,
        "bias_err": [
            eskf.bias[0] - params.bias_true[0],
            eskf.bias[1] - params.bias_true[1],
            eskf.bias[2] - params.bias_true[2],
        ],
    })
}

fn replay(path: &str, out_path: &str) {
    let fx = load(path);
    let trials: Vec<serde_json::Value> =
        fx.trials.iter().map(|t| replay_trial(t, &fx.params)).collect();
    let mean = |key: &str| -> f64 {
        trials.iter().map(|t| t[key].as_f64().unwrap()).sum::<f64>() / trials.len() as f64
    };
    let out = serde_json::json!({
        "trials": trials,
        "quat_rmse_deg_mean": mean("quat_rmse_deg"),
        "euler_rmse_deg_mean": mean("euler_rmse_deg"),
        "quat_diverged_trials_gt10deg": trials.iter().filter(|t| t["quat_max_deg"].as_f64().unwrap() > 10.0).count(),
        "euler_diverged_trials_gt10deg": trials.iter().filter(|t| t["euler_max_deg"].as_f64().unwrap() > 10.0).count(),
    });
    std::fs::write(out_path, serde_json::to_string_pretty(&out).unwrap()).expect("write output");
    println!(
        "quat_rmse_mean={} euler_rmse_mean={} quat_div={} euler_div={}",
        out["quat_rmse_deg_mean"], out["euler_rmse_deg_mean"],
        out["quat_diverged_trials_gt10deg"], out["euler_diverged_trials_gt10deg"]
    );
}

fn bench(path: &str, repeats: usize) {
    let fx = load(path);
    let dt = fx.params.dt;
    let noise = fx.params.vec_noise_variance;
    let total_steps: usize = fx.trials.iter().map(|t| t.steps.len()).sum();
    let one_pass = |sink: &mut f64| {
        for trial in &fx.trials {
            let mut eskf = QuaternionEskf::new(&trial.q_init);
            for step in &trial.steps {
                eskf.predict(&step.gyro, dt);
                for (r, o) in fx.params.refs.iter().zip(step.obs.iter()) {
                    eskf.update_vector(r, o, noise);
                }
            }
            *sink += eskf.q[0];
        }
    };
    let mut sink = 0.0f64;
    one_pass(&mut sink); // warmup
    let mut per_step_us: Vec<f64> = Vec::new();
    for _ in 0..repeats {
        let t0 = Instant::now();
        one_pass(&mut sink);
        let elapsed = t0.elapsed().as_secs_f64();
        per_step_us.push(elapsed * 1e6 / total_steps as f64);
    }
    per_step_us.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let median = per_step_us[per_step_us.len() / 2];
    println!("sink={sink}"); // keep the work observable
    println!(
        "ESKF predict+2updates: {} steps/pass, {} repeats, per-step us: {:?}",
        total_steps, repeats, per_step_us
    );
    println!("median_us_per_step={median:.4}");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("replay") => replay(&args[2], &args[3]),
        Some("bench") => {
            let repeats: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(7);
            bench(&args[2], repeats);
        }
        _ => {
            eprintln!("usage: quaternion-ekf-rs (replay <in.json> <out.json> | bench <in.json> [repeats])");
            std::process::exit(2);
        }
    }
}
