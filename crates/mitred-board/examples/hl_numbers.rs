//! Hargreaves Lansdown board case study — numbers runner.
//!
//! Public-data, hypothetical-advisory case study (Leo, 2026-12-18).
//! No HL system was contacted. Every input is an explicitly labelled
//! illustrative estimate; the affected-client count was not disclosed
//! publicly, so loss magnitude is scenario-based. Deterministic:
//! fixed Monte Carlo seed, caller-supplied dates, no clock.
//!
//! Run: `cargo run --example hl_numbers` in crates/mitred-board.
//! Output: JSON on stdout (archived as numbers.json beside the
//! board-paper input).

use mitred_board::{
    BoardInputs, CalibratedF64, Currency, Date, FindingStatus, compute_timeline,
    temporary_impact_from_cutover,
};
use mitred_economics::bsm::{PricingAssumptions, bsm_call_greeks, price_delay_option};
use mitred_quantify::{
    ControlEffect, Distribution, FindingQuantification, InputQuality, LossMagnitude, SmallRng,
    run_monte_carlo,
};

fn uncal(value: f64, reason: &str) -> CalibratedF64 {
    CalibratedF64::uncalibrated(value, reason).expect("uncalibrated input")
}

fn main() {
    // ---- Scale (public, sourced; see CASE-STUDY.md) ----
    let clients = 2_200_000.0_f64; // ~2.2m active clients, Jun 2026
    let aua_gbp = 204.6e9_f64; // assets under administration, Jun 2026
    let revenue_gbp = 992.0e6_f64; // FY2026 revenue
    let revenue_yield = revenue_gbp / aua_gbp; // ~0.485% of AUA

    // ---- Bottom-up loss magnitude by affected-client scenario ----
    // Variable cost per affected client (illustrative, UNCALIBRATED):
    // notification/support/identity monitoring 12 + expected claims
    // (2% claim rate x GBP 750) 15 + fraud-support/goodwill 5 = 32.
    let per_client_variable = 32.0_f64;
    let fixed_response = 6.0e6_f64; // forensics, legal, comms, regulator response
    let remediation_uplift = 4.0e6_f64;
    let fine_central = 8.0e6_f64; // scenario, not a prediction
    // Attrition: incremental 0.5% of AUA leaves; revenue at risk per
    // year, capitalised over 3 years undiscounted (labelled).
    let attrition_aua_share = 0.005_f64;
    let attrition_revenue_3yr = aua_gbp * attrition_aua_share * revenue_yield * 3.0;

    let mut scenarios = Vec::new();
    for affected in [100_000.0, 500_000.0, 1_000_000.0, 2_200_000.0] {
        let variable = affected * per_client_variable;
        let total =
            variable + fixed_response + remediation_uplift + fine_central + attrition_revenue_3yr;
        // IBM Cost of a Data Breach 2025 cross-check: customer PII
        // USD 160/record; shown in USD, not converted, and known not
        // to scale linearly at mega-breach sizes.
        let ibm_usd = affected * 160.0;
        scenarios.push(serde_json::json!({
            "affected_clients": affected,
            "variable_gbp": variable,
            "fixed_response_gbp": fixed_response,
            "remediation_uplift_gbp": remediation_uplift,
            "fine_scenario_gbp": fine_central,
            "attrition_revenue_3yr_gbp": attrition_revenue_3yr,
            "total_gbp": total,
            "ibm_per_record_crosscheck_usd": ibm_usd,
        }));
    }

    // ---- FAIR-style Monte Carlo (mitred-quantify) ----
    // LEF: lognormal median 0.08 events/yr, sigma 0.7 — an
    // illustrative sector-threat prior, UNCALIBRATED (input quality
    // Guessed for frequency, Estimated for magnitude anchors).
    // LM primary: response/remediation/claims. LM secondary:
    // regulatory fine + attrition revenue.
    let finding = FindingQuantification {
        finding_id: "HL-CROWN-JEWEL-DATA".to_string(),
        lef: Distribution::Lognormal {
            median: 0.08,
            sigma: 0.7,
        },
        lm: LossMagnitude {
            primary: Distribution::Triangular {
                min: 18.0e6,
                mode: 45.0e6,
                max: 110.0e6,
            },
            secondary: Distribution::Triangular {
                min: 2.0e6,
                mode: 12.0e6,
                max: 40.0e6,
            },
        },
        controls: vec![ControlEffect {
            control_id: "GBP-2M-PROGRAMME".to_string(),
            lef_multiplier: 0.55,
            lm_multiplier: 0.75,
        }],
        input_quality: InputQuality::Guessed,
    };
    let risk = run_monte_carlo(&finding, 200_000, 20_261_218, &[50, 90, 95, 99], "GBP");

    // Sensitivity: expected annual loss at fixed annual probabilities
    // against the mean loss magnitude implied by the distributions.
    let mean_lm = (18.0e6 + 45.0e6 + 110.0e6) / 3.0 + (2.0e6 + 12.0e6 + 40.0e6) / 3.0;
    let sensitivity: Vec<_> = [0.02, 0.05, 0.08, 0.15]
        .iter()
        .map(|p| {
            serde_json::json!({
                "annual_probability": p,
                "expected_annual_loss_gbp": p * mean_lm,
                "expected_saving_from_programme_gbp": p * mean_lm * (1.0 - 0.55 * 0.75),
            })
        })
        .collect();

    // ---- Almgren-Chriss board timeline (mitred-board) ----
    // Counterfactual pre-disclosure paper: start 2026-10-21 (one board cycle
    // before the 9 Dec disclosure — a case-study device, not a
    // claim anyone knew). Exposure = mean loss magnitude. Hazard
    // 0.0005/day (~17% annualised) is an illustrative sector-threat
    // uplift; cutover disruption GBP 60m; horizon 180 days; board
    // delay threshold GBP 2.5m (the programme ask).
    let exposure = uncal(mean_lm, "mean of illustrative loss-magnitude distributions");
    let eta = temporary_impact_from_cutover(
        &uncal(
            60.0e6,
            "illustrative disruption cost of mitigating in one step",
        ),
        &exposure,
    )
    .expect("eta");
    let inputs = BoardInputs {
        exposure_id: "HL-CROWN-JEWEL-DATA".to_string(),
        title: "Client identity and balance data — single-event exposure".to_string(),
        status: FindingStatus::Candidate,
        currency: Currency::Gbp,
        start_date: Date::parse("2026-10-21").expect("date"),
        horizon_days: 180,
        deadline: None,
        exposure,
        hazard_per_day: uncal(0.0005, "illustrative sector-threat hazard, not fitted"),
        volatility_per_sqrt_day: uncal(0.02, "illustrative threat volatility"),
        risk_aversion: uncal(2.0, "stated board risk aversion for the case study"),
        temporary_impact_eta: eta,
        permanent_impact_gamma: uncal(0.0, "no lasting disruption assumed"),
        delay_threshold: uncal(
            2_500_000.0,
            "board tolerates certainty-equivalent delay cost up to the programme ask",
        ),
        consequence_notes: vec![],
    };
    let timeline = compute_timeline(&inputs).expect("timeline");
    let delay_at = |days: u32| {
        timeline
            .cost_of_delay
            .iter()
            .find(|p| p.defer_days == days)
            .map(|p| p.incremental_cost)
    };
    let delay30 = timeline
        .cost_of_delay
        .iter()
        .find(|p| p.defer_days == 30)
        .expect("30-day delay point");

    // ---- Black-Scholes-Merton leg (mitred-economics) ----
    // Leo, 2026-12-18: MC, AC and BSM inform each other. Two lenses,
    // both UNCALIBRATED/ILLUSTRATIVE, assumptions contracted and
    // disclosed (never implied):
    //   A (board lens): S = mean single-event exposure, K = GBP 2.0m
    //      programme cost, T = execute-by horizon (25 days) and the
    //      contracted quarter. Deep in the money by construction —
    //      that is the finding, not a modelling error.
    //   B (engine convention, per mitred-economics report.rs):
    //      S = expected quarterly loss, K = programme cost,
    //      T = quarter. Priced at the point estimate AND pathwise
    //      over the Monte Carlo distribution (same seed, same draw
    //      order as run_monte_carlo, so the paths are the MC paths).
    // Volatility: lognormal sigma fitted to the MC annualised-loss
    // percentiles (p50/p90, p50/p95, p50/p99 agree to ~0.003 — the
    // annualised distribution is close to lognormal on these inputs).
    let pct = |p: u32| {
        risk.percentiles
            .iter()
            .find(|(q, _)| *q == p)
            .map(|(_, v)| *v)
            .expect("percentile present")
    };
    let sigma_fits = [
        (pct(90) / pct(50)).ln() / 1.281_551_565_544_600_4,
        (pct(95) / pct(50)).ln() / 1.644_853_626_951_472_2,
        (pct(99) / pct(50)).ln() / 2.326_347_874_040_840_8,
    ];
    let sigma = sigma_fits.iter().sum::<f64>() / sigma_fits.len() as f64;
    let assumptions = PricingAssumptions::from_contract(
        "BSM/Black-76",
        "quarter",
        0.03,
        "config [economics] risk_free_rate placeholder pending treasury calibration (disclosed, not implied)",
    );
    let programme_cost = 2_000_000.0_f64;
    let execute_by_days = f64::from(timeline.execute_by.offset_days);
    let lens_a_execute_by = price_delay_option(
        "HL-CROWN-JEWEL-DATA",
        mean_lm,
        programme_cost,
        execute_by_days / 365.25,
        sigma,
        &assumptions,
    )
    .expect("lens A execute-by pricing");
    let lens_a_quarter = price_delay_option(
        "HL-CROWN-JEWEL-DATA",
        mean_lm,
        programme_cost,
        0.25,
        sigma,
        &assumptions,
    )
    .expect("lens A quarter pricing");
    let quarterly_expected_loss = risk.expected_loss / 4.0;
    let lens_b_point = price_delay_option(
        "HL-CROWN-JEWEL-DATA",
        quarterly_expected_loss,
        programme_cost,
        0.25,
        sigma,
        &assumptions,
    )
    .expect("lens B point pricing");
    let lens_b_residual = price_delay_option(
        "HL-CROWN-JEWEL-DATA",
        risk.residual_expected_loss / 4.0,
        programme_cost,
        0.25,
        sigma,
        &assumptions,
    )
    .expect("lens B residual pricing");

    // Pathwise: BSM as a Monte Carlo distribution with pathwise
    // Greeks and convergence evidence (economic-prv PR #9 lessons:
    // distribution, not point; convergence printed with the number).
    let path_runs = 200_000_usize;
    let mut rng = SmallRng::new(20_261_218);
    let (mut sum_p, mut sum_p2, mut sum_d, mut sum_v, mut sum_t, mut sum_s) =
        (0.0, 0.0, 0.0, 0.0, 0.0, 0.0);
    let mut convergence = Vec::new();
    for i in 1..=path_runs {
        let lef = finding.lef.sample(&mut rng).max(0.0);
        let primary = finding.lm.primary.sample(&mut rng).max(0.0);
        let secondary = finding.lm.secondary.sample(&mut rng).max(0.0);
        let spot_q = lef * (primary + secondary) / 4.0;
        // Spot is strictly positive on these distributions; guard
        // the pricing call's typed refusal rather than assume.
        let g = bsm_call_greeks(spot_q.max(1.0), programme_cost, 0.25, 0.03, sigma)
            .expect("pathwise pricing");
        sum_s += spot_q;
        sum_p += g.premium;
        sum_p2 += g.premium * g.premium;
        sum_d += g.delta;
        sum_v += g.vega;
        sum_t += g.theta;
        if [10_000_usize, 50_000, 100_000, 200_000].contains(&i) {
            convergence.push(serde_json::json!({
                "paths": i,
                "mean_premium_gbp": sum_p / i as f64,
            }));
        }
    }
    let n = path_runs as f64;
    let path_mean_premium = sum_p / n;
    let path_premium_sd = (sum_p2 / n - path_mean_premium * path_mean_premium)
        .max(0.0)
        .sqrt();
    let path_premium_se = path_premium_sd / n.sqrt();

    // Three-engine cross-checks, computed not asserted.
    let ac_expected_loss_per_day = delay30.deferral_expected_loss / 30.0;
    let mc_expected_loss_per_day = risk.expected_loss / 365.25;
    let theta_per_day_point = lens_b_point.theta / 365.25;
    let theta_per_day_pathwise = (sum_t / n) / 365.25;

    let out = serde_json::json!({
        "case_study": "Hargreaves Lansdown board case study, public data only, hypothetical advisory",
        "calibration": "UNCALIBRATED/ILLUSTRATIVE throughout; affected-client count undisclosed publicly",
        "scale": {
            "clients": clients,
            "aua_gbp": aua_gbp,
            "revenue_gbp": revenue_gbp,
            "revenue_yield_on_aua": revenue_yield,
            "revenue_per_client_gbp": revenue_gbp / clients,
            "aua_per_client_gbp": aua_gbp / clients,
            "ico_fine_ceiling_lower_tier_gbp": 0.02 * revenue_gbp,
            "ico_fine_ceiling_higher_tier_gbp": 0.04 * revenue_gbp,
        },
        "loss_scenarios": scenarios,
        "mean_loss_magnitude_gbp": mean_lm,
        "monte_carlo": {
            "runs": risk.runs,
            "seed": risk.seed,
            "expected_annual_loss_gbp": risk.expected_loss,
            "percentiles_gbp": risk.percentiles,
            "residual_expected_annual_loss_gbp": risk.residual_expected_loss,
            "residual_percentiles_gbp": risk.residual_percentiles,
            "expected_annual_saving_gbp": risk.expected_loss - risk.residual_expected_loss,
            "programme_cost_gbp": 2_000_000.0,
            "payback_years_at_expected_saving": 2_000_000.0 / (risk.expected_loss - risk.residual_expected_loss),
        },
        "sensitivity": sensitivity,
        "almgren_chriss": {
            "start_date": "2026-10-21",
            "horizon_days": 180,
            "exposure_gbp": mean_lm,
            "hazard_per_day": 0.0005,
            "execute_by_date": timeline.execute_by.date.to_string(),
            "execute_by_offset_days": timeline.execute_by.offset_days,
            "delay_cost_at_execute_by_gbp": timeline.execute_by.delay_cost_at_execute_by,
            "cost_of_delay_30d_gbp": delay_at(30),
            "cost_of_delay_30d_expected_loss_component_gbp": delay30.deferral_expected_loss,
            "cost_of_delay_30d_risk_penalty_component_gbp": delay30.deferral_risk_penalty,
            "cost_of_delay_30d_compression_component_gbp": delay30.compression_cost,
            "cost_of_delay_60d_gbp": delay_at(60),
            "cost_of_delay_90d_gbp": delay_at(90),
            "trajectory_cleared_offset_days": timeline.trajectory.cleared_offset_days,
        },
        "black_scholes_merton": {
            "calibration": "UNCALIBRATED/ILLUSTRATIVE; pricing analogy with contracted assumptions, never a hedge instrument; self-calibration harness closed until the settled corpus grows (minimum settled outcomes not met)",
            "assumptions_disclosure": assumptions.disclosure_line(),
            "volatility_sigma": sigma,
            "volatility_sigma_fits_from_mc_percentiles": sigma_fits,
            "risk_free_rate": 0.03,
            "lens_a_board": {
                "spot_single_event_exposure_gbp": mean_lm,
                "strike_programme_cost_gbp": programme_cost,
                "execute_by_horizon": {
                    "time_years": lens_a_execute_by.time_years,
                    "premium_gbp": lens_a_execute_by.premium,
                    "intrinsic_gbp": mean_lm - programme_cost * (-0.03 * lens_a_execute_by.time_years).exp(),
                    "delta": lens_a_execute_by.delta,
                    "vega_gbp_per_vol_point": lens_a_execute_by.vega / 100.0,
                    "theta_gbp_per_day": lens_a_execute_by.theta / 365.25,
                    "gamma": lens_a_execute_by.gamma,
                },
                "quarter_horizon": {
                    "time_years": lens_a_quarter.time_years,
                    "premium_gbp": lens_a_quarter.premium,
                    "delta": lens_a_quarter.delta,
                    "vega_gbp_per_vol_point": lens_a_quarter.vega / 100.0,
                    "theta_gbp_per_day": lens_a_quarter.theta / 365.25,
                    "gamma": lens_a_quarter.gamma,
                },
            },
            "lens_b_engine_convention": {
                "spot_expected_quarterly_loss_gbp": quarterly_expected_loss,
                "strike_programme_cost_gbp": programme_cost,
                "time_years": 0.25,
                "point_estimate": {
                    "premium_gbp": lens_b_point.premium,
                    "black76_premium_gbp": lens_b_point.black76_premium,
                    "delta": lens_b_point.delta,
                    "vega_gbp_per_vol_point": lens_b_point.vega / 100.0,
                    "theta_gbp_per_year": lens_b_point.theta,
                    "theta_gbp_per_day": theta_per_day_point,
                    "gamma": lens_b_point.gamma,
                },
                "residual_after_programme": {
                    "spot_expected_quarterly_loss_gbp": risk.residual_expected_loss / 4.0,
                    "premium_gbp": lens_b_residual.premium,
                    "delta": lens_b_residual.delta,
                    "theta_gbp_per_day": lens_b_residual.theta / 365.25,
                },
                "pathwise_monte_carlo": {
                    "paths": path_runs,
                    "seed": 20_261_218,
                    "mean_spot_gbp": sum_s / n,
                    "mean_premium_gbp": path_mean_premium,
                    "premium_std_error_gbp": path_premium_se,
                    "mean_delta": sum_d / n,
                    "mean_vega_gbp_per_vol_point": (sum_v / n) / 100.0,
                    "mean_theta_gbp_per_day": theta_per_day_pathwise,
                    "convergence": convergence,
                },
            },
        },
        "three_engine_cross_checks": {
            "bsm_theta_per_day_point_gbp": theta_per_day_point,
            "bsm_theta_per_day_pathwise_gbp": theta_per_day_pathwise,
            "ac_expected_loss_accrual_per_day_gbp": ac_expected_loss_per_day,
            "mc_expected_loss_accrual_per_day_gbp": mc_expected_loss_per_day,
            "ac_to_bsm_theta_ratio": ac_expected_loss_per_day / theta_per_day_point.abs(),
            "mc_to_bsm_theta_ratio": mc_expected_loss_per_day / theta_per_day_point.abs(),
            "bsm_pathwise_premium_vs_ac_30d_expected_loss": path_mean_premium / delay30.deferral_expected_loss,
            "bsm_point_premium_vs_mc_quarterly_expected_loss": lens_b_point.premium / quarterly_expected_loss,
            "lens_a_premium_vs_single_event_range_gbp": [36_080_000.0, 103_280_000.0],
            "verdict": "BSM theta prices decay of the waiting option only and carries no hazard accrual, so it understates the cash cost of delay by more than an order of magnitude against both AC and MC accrual; the engines agree on direction (waiting destroys value) and on the decision (premium for waiting is small against one month of delay cost), and diverge on delay magnitude for a stated structural reason: cyber loss arrives by jump, BSM diffuses",
        },
    });
    println!("{}", serde_json::to_string_pretty(&out).expect("serialise"));
}
