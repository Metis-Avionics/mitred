//! Lane C extension tests: threshold policy boundaries + the policy never
//! changes an answer (bit-identical whichever branch it selects).
use matchgorithm_parallel_benchmark::*;

#[test]
fn policy_boundaries_match_measured_crossovers() {
    assert!(!parallel_recommended(Stage::Ekf, 4_000));
    assert!(parallel_recommended(Stage::Ekf, 8_000));
    assert!(!parallel_recommended(Stage::Mc, 16_384));
    assert!(parallel_recommended(Stage::Mc, 32_768));
    assert!(!parallel_recommended(Stage::Softmax, 50_000));
    assert!(parallel_recommended(Stage::Softmax, 200_000));
}
#[test]
fn policy_dispatch_ekf_bit_identical_both_sides() {
    for &n in &[1_000usize, 20_000] {
        let cs = gen_candidates(n, 201);
        let got = if parallel_recommended(Stage::Ekf, n) { ekf_rayon(&cs) } else { ekf_serial(&cs) };
        assert_eq!(got, ekf_serial(&cs));
    }
}
#[test]
fn policy_dispatch_mc_bit_identical_both_sides() {
    let util: Vec<f64> = (0..280).map(|i| (i % 17) as f64 / 17.0).collect();
    for &paths in &[8_192usize, 65_536] {
        let got = if parallel_recommended(Stage::Mc, paths) { mc_mean(&util, paths, true) } else { mc_mean(&util, paths, false) };
        assert_eq!(got, mc_mean(&util, paths, false));
    }
}
