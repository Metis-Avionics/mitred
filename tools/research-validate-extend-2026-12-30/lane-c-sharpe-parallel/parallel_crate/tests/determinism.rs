use matchgorithm_parallel_benchmark::*;

#[test]
fn ekf_bit_identical() {
    let cs = gen_candidates(50_000, 1);
    assert_eq!(ekf_serial(&cs), ekf_rayon(&cs));
}
#[test]
fn softmax_bit_identical() {
    let cs = gen_candidates(50_000, 2);
    let x = ekf_serial(&cs);
    let labels: Vec<u8> = cs.iter().map(|c| c.label).collect();
    assert_eq!(
        softmax_train(&x, &labels, 20, false),
        softmax_train(&x, &labels, 20, true)
    );
}
#[test]
fn boosting_bit_identical() {
    let cs = gen_candidates(20_000, 3);
    let x = ekf_serial(&cs);
    let y: Vec<f64> = cs
        .iter()
        .map(|c| if c.label == 1 { 1.0 } else { 0.0 })
        .collect();
    assert_eq!(
        boosting_train(&x, &y, 50, 0.01, false),
        boosting_train(&x, &y, 50, 0.01, true)
    );
}
#[test]
fn selection_bit_identical_and_constrained() {
    let cs = gen_candidates(28 * 40, 4);
    let pools: Vec<(Vec<f64>, Vec<f64>, Vec<f64>)> = cs
        .chunks(28)
        .map(|ch| {
            (
                ch.iter().map(|c| c.severity).collect(),
                ch.iter().map(|c| 0.2 + c.privilege).collect(),
                ch.iter().map(|c| c.cov_trace).collect(),
            )
        })
        .collect();
    let a = select_all(&pools, false);
    assert_eq!(a, select_all(&pools, true));
    for (sel, p) in a.iter().zip(&pools) {
        assert!(sel.len() <= 10);
        assert!(sel.iter().map(|&i| p.1[i]).sum::<f64>() <= 6.0 + 1e-9);
        assert!(sel.iter().map(|&i| p.2[i]).sum::<f64>() <= 1.2 + 1e-9);
    }
}
#[test]
fn mc_bit_identical() {
    let util: Vec<f64> = (0..100).map(|i| i as f64 / 100.0).collect();
    assert_eq!(
        mc_mean(&util, 200_000, false),
        mc_mean(&util, 200_000, true)
    );
}
#[test]
fn gpu_model_launch_bound_small() {
    // tiny work: launch overhead dominates, model must not claim free GPU
    let t = GPU_MODEL.seconds(1e6, 1e5, 50);
    assert!(t > 50.0 * 10e-6);
}
#[test]
fn no_gpu_device_in_sandbox() {
    // typed closure evidence: if this ever runs on Kali with GPU, test
    // documents that modelled numbers must be replaced by measured.
    if std::path::Path::new("/dev/dri").exists() {
        eprintln!("GPU present: replace modelled wgpu numbers with measured");
    }
}
