use mitred_matchgorithm::bayes::tempering_sweep;
use mitred_matchgorithm::valley::{GdParams, Row, train_softmax_gd};
fn main() {
    let rows: Vec<Row> = (0..900)
        .map(|i| {
            let label = i % 2;
            let base = if label == 1 { 0.8 } else { -0.8 };
            Row {
                features: vec![
                    base + ((i * 53 % 17) as f64 - 8.0) * 0.18,
                    ((i * 29 % 11) as f64 - 5.0) * 0.12,
                ],
                label,
            }
        })
        .collect();
    let (train, rest) = rows.split_at(450);
    let (cal, held) = rest.split_at(225);
    let names = vec![
        "privilege_level".to_string(),
        "execution_context".to_string(),
    ];
    let model = train_softmax_gd(
        train,
        2,
        &names,
        &GdParams::build(400, 0.5, 0.01, 0.0, 0.25).unwrap(),
    )
    .unwrap();
    let r = tempering_sweep(
        &model,
        train,
        cal,
        held,
        &names,
        1.0,
        &[0.05, 0.2, 1.0, 5.0, 25.0],
        0.1,
        256,
        7,
    )
    .unwrap();
    println!("MAP heldout NLL {:.4}", r.map_heldout_nll);
    println!("beta regime calNLL heldNLL heldBrier heldECE covTrace logMarg conformalCov setSize");
    for p in &r.points {
        println!(
            "{} {} {:.4} {:.4} {:.4} {:.4} {:.5} {:.2} {:.3} {:.2}",
            p.beta,
            p.regime,
            p.calibration.nll,
            p.heldout.nll,
            p.heldout.brier,
            p.heldout.ece,
            p.covariance_trace,
            p.log_marginal_approx,
            p.conformal_coverage_heldout,
            p.conformal_mean_set_size_heldout
        );
    }
    println!(
        "selected_beta {} heldNLL {:.4}",
        r.selected_beta, r.selected_heldout.nll
    );
    println!(
        "valley trace {:.4} sharpness {:.4} corr_trace_nll {:?} corr_cov_nll {:?}",
        r.valley.hessian_trace,
        r.valley.sharpness_rho,
        r.trace_vs_heldout_nll_correlation,
        r.covariance_trace_vs_heldout_nll_correlation
    );
}
