use matchgorithm_parallel_benchmark::*;
use std::time::Instant;

fn bench<T: PartialEq + std::fmt::Debug>(
    name: &str,
    reps: usize,
    serial: impl Fn() -> T,
    parallel: impl Fn() -> T,
    gpu_flops: f64,
    gpu_bytes: f64,
    gpu_dispatches: usize,
) -> String {
    let mut ts = Vec::new();
    let mut tp = Vec::new();
    let mut rs = None;
    let mut rp = None;
    for _ in 0..reps {
        let t = Instant::now();
        rs = Some(serial());
        ts.push(t.elapsed().as_secs_f64());
        let t = Instant::now();
        rp = Some(parallel());
        tp.push(t.elapsed().as_secs_f64());
    }
    assert_eq!(rs, rp, "{name}: serial != rayon (determinism broken)");
    ts.sort_by(|a, b| a.partial_cmp(b).unwrap());
    tp.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let (ms, mp) = (ts[ts.len() / 2], tp[tp.len() / 2]);
    let gpu = GPU_MODEL.seconds(gpu_flops, gpu_bytes, gpu_dispatches);
    println!(
        "{name:38} serial {:9.3} ms  rayon {:9.3} ms  speedup {:5.2}x  gpu-model {:9.3} ms",
        ms * 1e3,
        mp * 1e3,
        ms / mp,
        gpu * 1e3
    );
    format!("{{\"stage\":\"{name}\",\"serial_s\":{ms:.6},\"rayon_s\":{mp:.6},\"speedup\":{:.3},\"gpu_model_s\":{gpu:.6},\"bit_identical\":true}}",
        ms / mp)
}

fn main() {
    println!("threads={} chunk={}", rayon::current_num_threads(), CHUNK);
    let mut rows = Vec::new();
    for &n in &[1_000usize, 10_000, 100_000, 1_000_000] {
        let cs = gen_candidates(n, 42);
        let reps = if n >= 1_000_000 { 3 } else { 5 };
        rows.push(bench(
            &format!("ekf_features n={n}"),
            reps,
            || ekf_serial(&cs),
            || ekf_rayon(&cs),
            n as f64 * 400.0,
            n as f64 * 128.0,
            1,
        ));
    }
    for &n in &[10_000usize, 100_000, 1_000_000] {
        let cs = gen_candidates(n, 7);
        let x = ekf_serial(&cs);
        let labels: Vec<u8> = cs.iter().map(|c| c.label).collect();
        let epochs = 50;
        let reps = if n >= 1_000_000 { 3 } else { 5 };
        rows.push(bench(
            &format!("softmax_gd n={n} ep={epochs}"),
            reps,
            || softmax_train(&x, &labels, epochs, false),
            || softmax_train(&x, &labels, epochs, true),
            n as f64 * epochs as f64 * 120.0,
            n as f64 * epochs as f64 * 80.0,
            epochs,
        ));
    }
    for &n in &[10_000usize, 50_000] {
        let cs = gen_candidates(n, 9);
        let x = ekf_serial(&cs);
        let y: Vec<f64> = cs
            .iter()
            .map(|c| if c.label == 1 { 1.0 } else { 0.0 })
            .collect();
        let rounds = 200; // nominal corrections, lr 0.01
        rows.push(bench(
            &format!("boosting n={n} rounds={rounds}"),
            3,
            || boosting_train(&x, &y, rounds, 0.01, false),
            || boosting_train(&x, &y, rounds, 0.01, true),
            n as f64 * rounds as f64 * 135.0,
            n as f64 * rounds as f64 * 80.0,
            rounds,
        ));
    }
    for &pools_n in &[28usize, 140] {
        let cs = gen_candidates(pools_n * 28, 11);
        let pools: Vec<(Vec<f64>, Vec<f64>, Vec<f64>)> = cs
            .chunks(28)
            .map(|ch| {
                (
                    ch.iter()
                        .map(|c| c.severity + c.observed_coupling)
                        .collect(),
                    ch.iter().map(|c| 0.2 + c.privilege).collect(),
                    ch.iter().map(|c| c.cov_trace).collect(),
                )
            })
            .collect();
        rows.push(bench(
            &format!("cpsat_select pools={pools_n}x28"),
            3,
            || select_all(&pools, false),
            || select_all(&pools, true),
            pools_n as f64 * 28.0 * 28.0 * 10.0,
            pools_n as f64 * 28.0 * 24.0,
            1,
        ));
    }
    let util: Vec<f64> = (0..280).map(|i| (i % 17) as f64 / 17.0).collect();
    for &paths in &[100_000usize, 1_000_000, 10_000_000] {
        rows.push(bench(
            &format!("mc_robustness paths={paths}"),
            3,
            || mc_mean(&util, paths, false),
            || mc_mean(&util, paths, true),
            paths as f64 * 280.0 * 4.0,
            paths as f64 * 8.0,
            1,
        ));
    }
    // End-to-end pipeline at n=100k
    let cs = gen_candidates(50_000, 13);
    let labels: Vec<u8> = cs.iter().map(|c| c.label).collect();
    let y: Vec<f64> = cs
        .iter()
        .map(|c| if c.label == 1 { 1.0 } else { 0.0 })
        .collect();
    let pipeline = |parallel: bool| {
        let x = if parallel {
            ekf_rayon(&cs)
        } else {
            ekf_serial(&cs)
        };
        let w = softmax_train(&x, &labels, 50, parallel);
        let probs = softmax_probs(&x, &w, parallel);
        let stumps = boosting_train(&x, &y, 200, 0.01, parallel);
        let pools: Vec<(Vec<f64>, Vec<f64>, Vec<f64>)> = (0..28)
            .map(|pi| {
                let ch = &cs[pi * 28..(pi + 1) * 28];
                (
                    probs[pi * 28..(pi + 1) * 28].iter().map(|p| p[1]).collect(),
                    ch.iter().map(|c| 0.2 + c.privilege).collect(),
                    ch.iter().map(|c| c.cov_trace).collect(),
                )
            })
            .collect();
        let sel = select_all(&pools, parallel);
        let util: Vec<f64> = sel.iter().flatten().map(|&i| probs[i][1]).collect();
        let mc = mc_mean(&util, 1_000_000, parallel);
        (w, stumps.len(), sel, mc)
    };
    rows.push(bench(
        "pipeline_e2e n=50000",
        3,
        || pipeline(false),
        || pipeline(true),
        0.0,
        0.0,
        0,
    ));
    let json = format!(
        "{{\"threads\":{},\"rows\":[{}]}}\n",
        rayon::current_num_threads(),
        rows.join(",")
    );
    std::fs::write("evidence/run.json", json).unwrap();
    println!("evidence/run.json written");
}
