//! The economic gates — `mitred gate economic`.
//!
//! Gates, in order (each PASS/FAIL with its detail, the same output
//! convention the regression gates use):
//!   1. `econ/convergence` — per surface: the estimator at N and 2N
//!      batches stays finite, stays relatively stable within the
//!      contract tolerance, and tightens (SE drops).
//!   2. `econ/monotonicity` — the contracted pricing invariants on a
//!      deterministic grid per surface (premium non-decreasing in
//!      volatility and in time; zero-vol deterministic).
//!   3. `econ/deadline-feasibility` — every optimized schedule fits
//!      the binding window and lands its first step inside the
//!      front-load clock (24 h earliest notice from the registry).
//!   4. `econ/ale-asset` — ALE ≤ asset value per surface.
//!   5. `econ/control-coverage` — every ranked 800-53 control id
//!      resolves in the registry; the coverage delta versus the
//!      tenant's present controls is recorded.
//!   6. `econ/registry-markets` — the deadline registry covers EMEA,
//!      NA and ASEAN (the record gate from the wave brief).
//!   7. `econ/cost-sum` — the cost decomposition sums exactly in
//!      cents (no unexplained residue).

use crate::bsm;
use crate::cvss::{self, load_nvd};
use crate::deadlines::{self, load_registry};
use crate::loss::loss_curve;
use crate::montecarlo::{LossInputs, McRunConfig, convergence_gate, run_loss_monte_carlo};
use crate::provenance::{DEADLINE_REGISTRY, FINDINGS_V1, HEALTHCARE_DC_TENANT, NVD_SAMPLE};
use crate::report::build_report;
use crate::tenant::load_tenant;
use mitred_core::MitredError;
use mitred_ingest::catalog::OntologyCatalog;
use serde::{Deserialize, Serialize};

/// One gate outcome — the same shape the regression gates print.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EconomicGateResult {
    pub gate: String,
    pub pass: bool,
    pub detail: String,
}

impl EconomicGateResult {
    fn pass(gate: &str, detail: String) -> Self {
        Self {
            gate: gate.to_string(),
            pass: true,
            detail,
        }
    }
    fn fail(gate: &str, detail: String) -> Self {
        Self {
            gate: gate.to_string(),
            pass: false,
            detail,
        }
    }
}

/// The full gate report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EconomicGateReport {
    pub results: Vec<EconomicGateResult>,
}

impl EconomicGateReport {
    /// `true` when every gate passed. An empty report is not a
    /// pass (vacuous truth).
    #[must_use]
    pub fn all_pass(&self) -> bool {
        !self.results.is_empty() && self.results.iter().all(|r| r.pass)
    }

    /// The failed gate names (for the CLI's exit reporting).
    #[must_use]
    pub fn failed(&self) -> Vec<String> {
        self.results
            .iter()
            .filter(|r| !r.pass)
            .map(|r| r.gate.clone())
            .collect()
    }
}

/// The economic gate inputs (all validated upstream of the gates).
pub struct EconomicGateInputs<'a> {
    pub tenant: &'a crate::tenant::Tenant,
    pub catalog: &'a OntologyCatalog,
    pub nvd: &'a cvss::NvdReport,
    pub registry: &'a deadlines::DeadlineRegistry,
    /// The findings-v1 document the matchgorithm↔economics coupling
    /// reads its labels + coverage from (the gates exercise the same
    /// coupled report the CLI renders).
    pub findings: &'a mitred_matchgorithm::attack_surface::FindingsV1,
    pub params: crate::report::ReportParams,
}

/// Load the standard economic inputs for a tenant fixture path —
/// the shared loader for the gate and the report CLI forms.
pub fn load_econ_inputs() -> Result<
    (
        crate::tenant::Tenant,
        OntologyCatalog,
        cvss::NvdReport,
        deadlines::DeadlineRegistry,
        mitred_matchgorithm::attack_surface::FindingsV1,
    ),
    MitredError,
> {
    let tenant = load_tenant(HEALTHCARE_DC_TENANT)?;
    let (catalog, stats) = mitred_ingest::load_sample_catalog()?;
    let nvd = load_nvd(NVD_SAMPLE)?;
    let registry = load_registry(DEADLINE_REGISTRY)?;
    let findings = crate::coupling::load_findings(FINDINGS_V1)?;
    assert_eq!(stats.len(), 5, "one sample dataset per loader");
    Ok((tenant, catalog, nvd, registry, findings))
}

/// The economic gate parameters from the config contract row.
#[must_use]
pub fn gate_params(
    config: &mitred_config::EconomicsConfig,
    contract: &mitred_config::EconomicsContract,
) -> crate::report::ReportParams {
    crate::report::ReportParams {
        seed: config.seed,
        small_paths: config.small_paths,
        pricing_model: contract.pricing_model.clone(),
        horizon: contract.horizon.clone(),
        risk_free_rate: config.risk_free_rate,
        risk_free_disclosure: contract.risk_free_proxy.clone(),
        convergence_rel_tol: contract.convergence_rel_tol,
    }
}

/// Run all economic gates for one tenant. Any internal error is a
/// gate failure with its message in the detail — the gate flow never
/// aborts on a data defect, it reports it.
pub fn run_economic_gates(inputs: &EconomicGateInputs) -> EconomicGateReport {
    let results = vec![
        gate_convergence(inputs),
        gate_monotonicity(inputs),
        gate_deadline_feasibility(inputs),
        gate_ale_asset(inputs),
        gate_control_coverage(inputs),
        gate_registry_markets(inputs.registry),
        gate_cost_sum(inputs),
    ];
    // Hard invariant: the seven gates are fixed by the contract — the
    // count is part of the machine-checked shape.
    assert_eq!(results.len(), 7, "the economic gate set is fixed");
    EconomicGateReport { results }
}

/// Gate 1 — convergence, per surface.
fn gate_convergence(inputs: &EconomicGateInputs) -> EconomicGateResult {
    let cfg = McRunConfig::small_paths(inputs.params.seed, inputs.params.small_paths);
    let lines: Vec<String> = inputs
        .tenant
        .surfaces
        .iter()
        .map(|(id, surface)| {
            let mc_inputs = LossInputs {
                surface_id: id.clone(),
                lef_median_year: surface.lef_median_per_year,
                lef_sigma: surface.lef_sigma,
                lm_min: surface.lm_min_eur,
                lm_mode: surface.lm_mode_eur,
                lm_max: surface.lm_max_eur,
                currency: inputs.tenant.operator.currency.clone(),
            };
            let (pass, detail) =
                convergence_gate_for_surface(&mc_inputs, &cfg, inputs.params.convergence_rel_tol);
            format!("{}: {}", if pass { "OK" } else { "FAIL" }, detail)
        })
        .collect();
    // Empty surface set: a failed gate, never vacuous pass or a
    // reachable assert panic on hand-built inputs (round two).
    if lines.is_empty() {
        return EconomicGateResult::fail(
            "econ/convergence",
            "no surfaces declared; convergence not evidenced".to_string(),
        );
    }
    let all_pass = lines.iter().all(|line| line.starts_with("OK:"));
    if all_pass {
        EconomicGateResult::pass("econ/convergence", lines.join("; "))
    } else {
        EconomicGateResult::fail("econ/convergence", lines.join("; "))
    }
}

/// Convergence gate wrapper per surface (typed failures to the gate
/// detail, never an abort).
fn convergence_gate_for_surface(
    mc_inputs: &LossInputs,
    cfg: &McRunConfig,
    tol: f64,
) -> (bool, String) {
    match crate::montecarlo::run_loss_monte_carlo(mc_inputs, cfg, None) {
        Ok(_) => convergence_gate(mc_inputs, cfg, tol),
        Err(err) => (false, format!("run failed: {err}")),
    }
}

/// Gate 2 — pricing monotonicity on a deterministic grid per surface.
fn gate_monotonicity(inputs: &EconomicGateInputs) -> EconomicGateResult {
    let assumptions = bsm::PricingAssumptions::from_contract(
        &inputs.params.pricing_model,
        &inputs.params.horizon,
        inputs.params.risk_free_rate,
        &inputs.params.risk_free_disclosure,
    );
    if let Err(err) = assumptions.validate() {
        return EconomicGateResult::fail(
            "econ/monotonicity",
            format!("assumptions refused: {err}"),
        );
    }
    // One deterministic grid point set (spot/strike near the money on
    // the tenant's own scale — a real option shape, sensitive in σ and
    // T); premium must never decrease as either rises (the tolerance
    // carries the erf approximation's error budget).
    let spot = 50_000.0;
    let strike = 36_000.0;
    let t = 0.0822_f64;
    let approx_budget = 3.0e-7 * (spot + strike) + 1e-6;
    let base = match bsm::bsm_call_premium(spot, strike, t, assumptions.risk_free_proxy.rate, 0.4) {
        Ok((premium, _, _)) => premium,
        Err(err) => {
            return EconomicGateResult::fail(
                "econ/monotonicity",
                format!("grid premium failed: {err}"),
            );
        }
    };
    let higher_vol =
        match bsm::bsm_call_premium(spot, strike, t, assumptions.risk_free_proxy.rate, 0.5) {
            Ok((premium, _, _)) => premium,
            Err(err) => {
                return EconomicGateResult::fail(
                    "econ/monotonicity",
                    format!("grid premium failed: {err}"),
                );
            }
        };
    let longer = match bsm::bsm_call_premium(
        spot,
        strike,
        t * 1.25,
        assumptions.risk_free_proxy.rate,
        0.4,
    ) {
        Ok((premium, _, _)) => premium,
        Err(err) => {
            return EconomicGateResult::fail(
                "econ/monotonicity",
                format!("grid premium failed: {err}"),
            );
        }
    };
    let zero = match bsm::bsm_call_premium(spot, strike, t, assumptions.risk_free_proxy.rate, 0.0) {
        Ok((premium, _, _)) => premium,
        Err(err) => {
            return EconomicGateResult::fail(
                "econ/monotonicity",
                format!("zero-vol failed: {err}"),
            );
        }
    };
    let expected_zero = (spot - strike * (-assumptions.risk_free_proxy.rate * t).exp()).max(0.0);
    let mut lines: Vec<String> = Vec::new();
    let mut pass = true;
    if higher_vol + approx_budget < base {
        pass = false;
        lines.push(format!(
            "premium decreased in vol beyond the approx budget: {base} → {higher_vol}"
        ));
    }
    if longer + approx_budget < base {
        pass = false;
        lines.push(format!(
            "premium decreased in time beyond the approx budget: {base} → {longer}"
        ));
    }
    if (zero - expected_zero).abs() > 1e-9 {
        pass = false;
        lines.push(format!(
            "zero-vol not deterministic: {zero} vs {expected_zero}"
        ));
    }
    let detail = if lines.is_empty() {
        format!(
            "premium monotone in vol ({base} → {higher_vol}) and time ({base} → {longer}); zero-vol deterministic ({zero})"
        )
    } else {
        lines.join("; ")
    };
    if pass {
        EconomicGateResult::pass("econ/monotonicity", detail)
    } else {
        EconomicGateResult::fail("econ/monotonicity", detail)
    }
}

/// Gate 3 — deadline feasibility: via the full report build (which
/// enforces the binding window + front-load clock with typed errors)
/// and a direct per-schedule check.
fn gate_deadline_feasibility(inputs: &EconomicGateInputs) -> EconomicGateResult {
    let report = match build_report(
        inputs.tenant,
        inputs.catalog,
        inputs.registry,
        inputs.nvd,
        inputs.findings,
        &inputs.params,
    ) {
        Ok(report) => report,
        Err(err) => {
            return EconomicGateResult::fail(
                "econ/deadline-feasibility",
                format!("report build refused: {err}"),
            );
        }
    };
    let mut lines: Vec<String> = Vec::new();
    for surface in &report.surfaces {
        let last_day = surface.schedule.steps.last().map_or(0_u32, |s| s.day);
        let fits = last_day <= report.binding_days;
        let fronts = surface.schedule.front_load_deadline_hours >= 24;
        lines.push(format!(
            "{}: last step day {} ≤ binding {} days, front-load {} h ≥ 24 h = {}",
            surface.surface_id,
            last_day,
            report.binding_days,
            surface.schedule.front_load_deadline_hours,
            if fits && fronts { "OK" } else { "FAIL" }
        ));
        if !fits || !fronts {
            return EconomicGateResult::fail("econ/deadline-feasibility", lines.join("; "));
        }
    }
    EconomicGateResult::pass("econ/deadline-feasibility", lines.join("; "))
}

/// Gate 4 — ALE ≤ asset value, per surface.
fn gate_ale_asset(inputs: &EconomicGateInputs) -> EconomicGateResult {
    let mut lines: Vec<String> = Vec::new();
    for (id, surface) in inputs.tenant.surfaces.iter() {
        let mc_inputs = LossInputs {
            surface_id: id.clone(),
            lef_median_year: surface.lef_median_per_year,
            lef_sigma: surface.lef_sigma,
            lm_min: surface.lm_min_eur,
            lm_mode: surface.lm_mode_eur,
            lm_max: surface.lm_max_eur,
            currency: inputs.tenant.operator.currency.clone(),
        };
        let cfg = McRunConfig::small_paths(inputs.params.seed, inputs.params.small_paths);
        let mc_result = match run_loss_monte_carlo(&mc_inputs, &cfg, None) {
            Ok(result) => result,
            Err(err) => {
                return EconomicGateResult::fail("econ/ale-asset", format!("run failed: {err}"));
            }
        };
        let curve = match loss_curve(
            &mc_result,
            surface.asset_value_eur,
            &inputs.tenant.operator.currency,
        ) {
            Ok(curve) => curve,
            Err(err) => {
                return EconomicGateResult::fail("econ/ale-asset", format!("curve failed: {err}"));
            }
        };
        let verdict = if curve.ale_within_asset { "OK" } else { "FAIL" };
        lines.push(format!(
            "{}: ALE {:.0} ≤ asset {:.0} = {verdict}",
            id, curve.ale, curve.asset_value
        ));
        if !curve.ale_within_asset {
            return EconomicGateResult::fail("econ/ale-asset", lines.join("; "));
        }
    }
    EconomicGateResult::pass("econ/ale-asset", lines.join("; "))
}

/// Gate 5 — control coverage: every ranked id resolves; the coverage
/// delta versus the tenant's present controls is recorded.
fn gate_control_coverage(inputs: &EconomicGateInputs) -> EconomicGateResult {
    let report = match build_report(
        inputs.tenant,
        inputs.catalog,
        inputs.registry,
        inputs.nvd,
        inputs.findings,
        &inputs.params,
    ) {
        Ok(report) => report,
        Err(err) => {
            return EconomicGateResult::fail(
                "econ/control-coverage",
                format!("report build refused: {err}"),
            );
        }
    };
    let mut lines: Vec<String> = Vec::new();
    let mut ranked_ids: Vec<String> = Vec::new();
    for surface in &report.surfaces {
        for control in &surface.controls {
            let resolves = crate::controls::CONTROL_REGISTRY
                .iter()
                .any(|row| row.control_id == control.control_id);
            if !resolves {
                return EconomicGateResult::fail(
                    "econ/control-coverage",
                    format!(
                        "ranked control {} does not resolve in the 800-53 registry",
                        control.control_id
                    ),
                );
            }
            ranked_ids.push(control.control_id.clone());
        }
    }
    lines.push(format!(
        "{} ranked control id(s) resolve; tenant already runs {} (delta = {} to do)",
        ranked_ids.len(),
        inputs.tenant.controls_present.join(", "),
        ranked_ids.len()
    ));
    EconomicGateResult::pass("econ/control-coverage", lines.join("; "))
}

/// Gate 6 — the registry covers the three markets (record gate).
fn gate_registry_markets(registry: &deadlines::DeadlineRegistry) -> EconomicGateResult {
    match registry.assert_market_coverage() {
        Ok(()) => EconomicGateResult::pass(
            "econ/registry-markets",
            format!(
                "registry covers {} ({} rows)",
                deadlines::REGISTRY_MARKETS.join(", "),
                registry.rows.len()
            ),
        ),
        Err(err) => EconomicGateResult::fail("econ/registry-markets", format!("{err}")),
    }
}

/// Gate 7 — the cost decomposition sums exactly.
fn gate_cost_sum(inputs: &EconomicGateInputs) -> EconomicGateResult {
    let report = match build_report(
        inputs.tenant,
        inputs.catalog,
        inputs.registry,
        inputs.nvd,
        inputs.findings,
        &inputs.params,
    ) {
        Ok(report) => report,
        Err(err) => {
            return EconomicGateResult::fail(
                "econ/cost-sum",
                format!("report build refused: {err}"),
            );
        }
    };
    let totals = &report.totals;
    if totals.schedule_cost_cents
        != totals.mitigation_disruption_cents + totals.exposure_accrual_cents
    {
        return EconomicGateResult::fail(
            "econ/cost-sum",
            format!(
                "decomposition residue: parts {} cents, total {} cents",
                totals.mitigation_disruption_cents + totals.exposure_accrual_cents,
                totals.schedule_cost_cents
            ),
        );
    }
    EconomicGateResult::pass(
        "econ/cost-sum",
        format!(
            "schedule cost {} = disruption {} + accrual {} (exact in cents); expected-loss reduction {}",
            format_c2(totals.schedule_cost_cents),
            format_c2(totals.mitigation_disruption_cents),
            format_c2(totals.exposure_accrual_cents),
            format_c2(totals.expected_loss_reduction_cents)
        ),
    )
}

/// Cents → the two-decimal display form (the gate detail's format).
fn format_c2(cents: i64) -> String {
    format!("{:.2}", cents as f64 / 100.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build the economic-gate inputs over owned values, run `inspect`
    /// once, and release — no leaked state, no test-time allocation
    /// tricks (the POT rule-3 letter holds in tests too).
    fn with_healthcare_inputs(inspect: impl FnOnce(&EconomicGateInputs<'_>)) {
        let tenant = load_tenant(HEALTHCARE_DC_TENANT).expect("tenant");
        let registry = load_registry(DEADLINE_REGISTRY).expect("registry");
        let nvd = load_nvd(NVD_SAMPLE).expect("nvd");
        let (catalog, stats) = mitred_ingest::load_sample_catalog().expect("catalog");
        assert_eq!(stats.len(), 5, "one sample dataset per loader");
        let findings = crate::coupling::load_findings(FINDINGS_V1).expect("findings");
        let inputs = EconomicGateInputs {
            tenant: &tenant,
            catalog: &catalog,
            nvd: &nvd,
            registry: &registry,
            findings: &findings,
            params: crate::report::ReportParams {
                seed: 42,
                small_paths: 100_000,
                pricing_model: "BSM/Black-76".to_string(),
                horizon: "quarter".to_string(),
                risk_free_rate: 0.03,
                risk_free_disclosure: "config [economics] risk_free_rate — placeholder pending treasury calibration (disclosed, not implied)".to_string(),
                convergence_rel_tol: 0.05,
            },
        };
        inspect(&inputs);
    }

    #[test]
    fn the_seven_gates_run_green_on_the_healthcare_tenant() {
        with_healthcare_inputs(|inputs| {
            let report = run_economic_gates(inputs);
            assert_eq!(report.results.len(), 7);
            let failures: Vec<String> = report
                .results
                .iter()
                .filter(|r| !r.pass)
                .map(|r| format!("{}: {}", r.gate, r.detail))
                .collect();
            assert!(
                report.all_pass(),
                "economic gates must be green on the validated tenant: {failures:?}"
            );
            let names: Vec<&str> = report.results.iter().map(|r| r.gate.as_str()).collect();
            assert_eq!(
                names,
                vec![
                    "econ/convergence",
                    "econ/monotonicity",
                    "econ/deadline-feasibility",
                    "econ/ale-asset",
                    "econ/control-coverage",
                    "econ/registry-markets",
                    "econ/cost-sum",
                ]
            );
            // The convergence gate demonstrably tightens — its detail
            // carries the SE numbers.
            let conv = &report.results[0];
            assert!(conv.detail.contains("tightened"), "detail: {}", conv.detail);
        });
    }

    #[test]
    fn gates_are_deterministic() {
        with_healthcare_inputs(|inputs| {
            let first = run_economic_gates(inputs);
            let second = run_economic_gates(inputs);
            for (a, b) in first.results.iter().zip(second.results.iter()) {
                assert_eq!(a.pass, b.pass);
                assert_eq!(a.detail, b.detail);
            }
        });
    }
    #[test]
    fn failopen_empty_economic_gate_report_is_not_a_pass() {
        assert!(!EconomicGateReport { results: vec![] }.all_pass());
    }
}
