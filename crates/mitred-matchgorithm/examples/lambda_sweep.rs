use mitred_matchgorithm::bayes::lambda_beta_sweep;
use mitred_matchgorithm::valley::{GdParams, Row};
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
    let params = GdParams::build(400, 0.5, 0.01, 0.0, 0.25).unwrap();
    let lambdas = [0.01, 0.1, 0.5, 1.0, 2.0, 5.0, 10.0, 25.0, 50.0];
    let betas = [0.05, 0.2, 1.0, 5.0, 25.0, 125.0, 625.0];
    let r = lambda_beta_sweep(
        train, cal, held, 2, &names, &params, &lambdas, &betas, 0.1, 128, 7,
    )
    .unwrap();
    println!("lambda beta calNLL heldNLL heldBrier heldECE logMarg covTrace conformalCov setSize");
    for p in &r.points {
        println!(
            "{} {} {:.4} {:.4} {:.4} {:.4} {:.2} {:.5} {:.3} {:.2}",
            p.lambda,
            p.beta,
            p.calibration.nll,
            p.heldout.nll,
            p.heldout.brier,
            p.heldout.ece,
            p.log_marginal_approx,
            p.covariance_trace,
            p.conformal_coverage_heldout,
            p.conformal_mean_set_size_heldout
        );
    }
    println!(
        "raw_argmin lambda={} beta={} on_boundary={}",
        r.raw_argmin_lambda, r.raw_argmin_beta, r.raw_argmin_on_boundary
    );
    println!(
        "selected lambda={} beta={} on_boundary={} eps={} heldNLL={:.4} mapHeldNLL={:.4}",
        r.selected_lambda,
        r.selected_beta,
        r.selected_on_boundary,
        r.selection_epsilon_nll,
        r.selected_heldout.nll,
        r.map_heldout_nll_at_selected_lambda
    );
    println!(
        "evidence_best_lambda_at_unit_beta={:?} on_boundary={:?}",
        r.evidence_best_lambda_at_unit_beta, r.evidence_best_lambda_on_boundary
    );
    println!(
        "centred_cov_trace={:.5} full_cov_trace={:.5} shift_var={} null_removed={}",
        r.centred_covariance_trace_selected,
        r.full_covariance_trace_selected,
        r.shift_mode_variance,
        r.null_directions_removed
    );
}
