//! Lane C: determinism re-checked at larger n than the original 2026-12-26
//! tests (original: ekf 50k, softmax 50k/20ep, boosting 20k/50r, mc 200k,
//! selection 40 pools). Scope: this file only, prototype crate scope.
use matchgorithm_parallel_benchmark::*;

#[test]
fn ekf_bit_identical_200k() {
    let cs = gen_candidates(200_000, 101);
    assert_eq!(ekf_serial(&cs), ekf_rayon(&cs));
}
#[test]
fn ekf_bit_identical_1m() {
    let cs = gen_candidates(1_000_000, 102);
    assert_eq!(ekf_serial(&cs), ekf_rayon(&cs));
}
#[test]
fn softmax_bit_identical_200k() {
    let cs = gen_candidates(200_000, 103);
    let x = ekf_serial(&cs);
    let labels: Vec<u8> = cs.iter().map(|c| c.label).collect();
    assert_eq!(
        softmax_train(&x, &labels, 20, false),
        softmax_train(&x, &labels, 20, true)
    );
}
#[test]
fn boosting_bit_identical_50k() {
    let cs = gen_candidates(50_000, 104);
    let x = ekf_serial(&cs);
    let y: Vec<f64> = cs.iter().map(|c| if c.label == 1 { 1.0 } else { 0.0 }).collect();
    assert_eq!(
        boosting_train(&x, &y, 50, 0.01, false),
        boosting_train(&x, &y, 50, 0.01, true)
    );
}
#[test]
fn mc_bit_identical_2m_paths() {
    let util: Vec<f64> = (0..280).map(|i| (i % 17) as f64 / 17.0).collect();
    assert_eq!(mc_mean(&util, 2_000_000, false), mc_mean(&util, 2_000_000, true));
}
#[test]
fn selection_bit_identical_140_pools() {
    let cs = gen_candidates(28 * 140, 105);
    let pools: Vec<(Vec<f64>, Vec<f64>, Vec<f64>)> = cs.chunks(28).map(|ch| {
        (ch.iter().map(|c| c.severity).collect(),
         ch.iter().map(|c| 0.2 + c.privilege).collect(),
         ch.iter().map(|c| c.cov_trace).collect())
    }).collect();
    assert_eq!(select_all(&pools, false), select_all(&pools, true));
}
#[test]
fn softmax_probs_bit_identical_200k() {
    let cs = gen_candidates(200_000, 106);
    let x = ekf_serial(&cs);
    let labels: Vec<u8> = cs.iter().map(|c| c.label).collect();
    let w = softmax_train(&x, &labels, 5, false);
    assert_eq!(softmax_probs(&x, &w, false), softmax_probs(&x, &w, true));
}
