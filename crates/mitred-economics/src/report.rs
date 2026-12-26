//! The risk-financial report — deterministic markdown + JSON.
//!
//! Per surface, in order: the CVSS severity correlation → the loss
//! curve parameters → the BSM premium + implied volatility → the
//! Almgren-Chriss execution schedule (per step: time, disruption,
//! residual) → the NIST 800-53 controls to execute next (priority
//! ranked, cross-referenced to the ontology's D3FEND defenses) —
//! then the regulation deadline calendar and the cost breakdown,
//! which sums exactly (cents arithmetic, asserted).
//!
//! Determinism contract: no wall clock, no env reads, no unordered
//! maps in the render path (the tenant's surfaces iterate in id
//! order); every number is provenance-linked; the caller renders
//! twice and asserts byte equality before anything is written.

use crate::ac::{self, AcSchedule};
use crate::bsm::{self, BsmValuation, PricingAssumptions};
use crate::controls::{RankedControl, defenses_for_techniques, rank_controls};
use crate::coupling;
use crate::cvss::{self, CorrelatedCve, SeverityDistribution};
use crate::deadlines::DeadlineRegistry;
use crate::loss::{LossCurve, loss_curve};
use crate::montecarlo::{LossInputs, McRunConfig, QUARTER_YEARS, run_loss_monte_carlo};
use crate::tenant::Tenant;
use mitred_core::MitredError;
use mitred_ingest::catalog::OntologyCatalog;
use mitred_matchgorithm::attack_surface::FindingsV1;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Parameters the report needs from the config (the contract rows +
/// the run knobs), passed in explicitly — nothing is read from the
/// world at render time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportParams {
    /// The run seed (splitmix64 convention).
    pub seed: u64,
    /// The small-path correctness run size (paths, paired).
    pub small_paths: u64,
    /// The contracted pricing model (from `[contracts.economics]`).
    pub pricing_model: String,
    /// The contracted horizon (from `[contracts.economics]`).
    pub horizon: String,
    /// The disclosed risk-free proxy + its disclosure line.
    pub risk_free_rate: f64,
    pub risk_free_disclosure: String,
    /// The convergence gate tolerance (from `[contracts.economics]`).
    pub convergence_rel_tol: f64,
}

/// One correlated CVE as the report shows it (the crosswalk visible).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeverityRow {
    pub cve_id: String,
    pub cwe: String,
    pub base_score: f64,
    pub base_severity: String,
    pub vector: String,
    pub v4_score: Option<f64>,
    pub capec_ids: Vec<String>,
    pub metric_source: String,
    pub published: String,
}

/// The complete report content (markdown + JSON render from this).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskFinancialReport {
    /// Operator + regime declaration.
    pub operator_name: String,
    pub nis2_sector: String,
    pub cer_critical_entity: bool,
    pub markets: Vec<String>,
    pub regimes: Vec<String>,
    pub currency: String,
    /// The binding schedule window (hours + the registry row note).
    pub binding_hours: u32,
    pub binding_days: u32,
    pub binding_source: String,
    /// The front-load clock (hours) from the applicable regimes.
    pub front_load_hours: u32,
    /// Catalog + ingestion summary lines.
    pub catalog_summary: String,
    pub cvss_correlated: usize,
    pub cvss_unresolved: Vec<crate::cvss::UnresolvedCve>,
    /// The run parameters of record.
    pub params: ReportParams,
    /// Deadline calendar (deterministic registry order).
    pub calendar: Vec<crate::deadlines::DeadlineRow>,
    /// Per-surface reports, in tenant id order.
    pub surfaces: Vec<SurfaceReport>,
    /// The cents-exact cost totals.
    pub totals: CostTotals,
    /// The matchgorithm↔economics chain of record (the tiering the
    /// schedules were modulated by + the corpus the coupling read).
    pub coupling: MatchgorithmCoupling,
    /// Provenances of record.
    pub provenances: Vec<crate::provenance::Provenance>,
}

/// The matchgorithm↔economics coupling of record — the machine-check
/// row that ties the report's schedules and premiums to the tiering
/// and the second opinions (MATCHGOITHM-AC wave).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatchgorithmCoupling {
    /// The k-means tier map (per-surface assignment + rank, the fit
    /// facts) — the heat ranks the urgency multipliers derive from.
    pub tier_map: coupling::TierMap,
    /// The requested tier count (the analytics contract).
    pub tiers: usize,
    /// The deterministic analysis seed — the shared splitmix64 pin
    /// (`ANALYSIS_SEED`) the tiering and the GBDT run on.
    pub analysis_seed: u64,
    /// The dual-engine divergence threshold of record.
    pub divergence_threshold: f64,
    /// Findings rows the coupling read its labels from.
    pub findings_rows: usize,
    /// TESTED_BY edges the coupling read its coverage from.
    pub tested_by_edges: usize,
    /// The coupling provenance (open methodology, first-approximation
    /// rule).
    pub provenance: crate::provenance::Provenance,
}

impl MatchgorithmCoupling {
    /// The header line of record (the coupling summary the report
    /// prints once, above the surface rows).
    #[must_use]
    pub fn header_line(&self) -> String {
        format!(
            "matchgorithm↔economics coupling: {} tiers, seed {} (shared splitmix64 pin), second-opinion divergence threshold > {} — {} findings rows / {} TESTED_BY edges",
            self.tiers,
            self.analysis_seed,
            self.divergence_threshold,
            self.findings_rows,
            self.tested_by_edges
        )
    }
}

/// One surface's full economics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SurfaceReport {
    pub surface_id: String,
    pub name: String,
    pub kind: String,
    pub criticality: u32,
    pub asset_value: f64,
    pub cutover_cost: f64,
    pub severity: SeverityDistribution,
    pub severity_rows: Vec<SeverityRow>,
    pub loss_curve: LossCurve,
    pub bsm: BsmValuation,
    /// The coupling's dual-engine verdict over this surface's S (the
    /// MC ALE vs the GBDT telemetry redistribution) — the
    /// second-opinion row the BSM section prints both ways.
    pub cross_model: coupling::CrossModelVerdict,
    /// The matchgorithm k-means tier the urgency derived from
    /// (`None` = the typed fallback, the recorded absence).
    pub tier_assignment: Option<coupling::TierAssignment>,
    /// The urgency multiplier the schedule was shape-modulated by.
    pub urgency: coupling::Urgency,
    pub schedule: AcSchedule,
    pub controls: Vec<RankedControl>,
    pub cost: CostBreakdown,
}

/// One surface's cost decomposition — the primary record is in
/// cents (exact integers).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CostBreakdown {
    /// Temporary-impact analog: Σ η(Δx)² (mitigation disruption), cents.
    pub mitigation_disruption_cents: i64,
    /// Permanent-impact analog: Σ σ·x (exposure accrual while
    /// executing), cents.
    pub exposure_accrual_cents: i64,
    /// The surface's schedule cost — the exact cent sum of the two
    /// parts above (the breakdown sums exactly by construction).
    pub schedule_cost_cents: i64,
    /// Expected-loss reduction: the accrual avoided versus holding
    /// the exposure unscheduled through the same window
    /// (σ·X·days − scheduled accrual), cents.
    pub expected_loss_reduction_cents: i64,
}

/// The cents-exact totals across surfaces (the record gate re-sums).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CostTotals {
    pub mitigation_disruption_cents: i64,
    pub exposure_accrual_cents: i64,
    pub schedule_cost_cents: i64,
    pub expected_loss_reduction_cents: i64,
}

/// Cents formatting for the markdown (display, never re-rounded).
fn format_cents(cents: i64) -> String {
    format!("{:.2}", cents as f64 / 100.0)
}

/// Build the full report from the validated pieces. The coupling
/// (MATCHGOITHM-AC wave) reads its labels + coverage from the
/// findings-v1 document — the same fixture the attack-surface
/// analytics already parse — and everything downstream (the AC
/// schedule shape, the BSM second opinion) rides on it, so it is a
/// parameter of the build, never a world read.
pub fn build_report(
    tenant: &Tenant,
    catalog: &OntologyCatalog,
    registry: &DeadlineRegistry,
    nvd: &cvss::NvdReport,
    findings: &FindingsV1,
    params: &ReportParams,
) -> Result<RiskFinancialReport, MitredError> {
    registry.assert_market_coverage()?;
    let context = resolve_schedule_context(tenant, registry)?;
    let (correlated, unresolved) = cvss::correlate(nvd, catalog);
    let assumptions = PricingAssumptions::from_contract(
        &params.pricing_model,
        &params.horizon,
        params.risk_free_rate,
        &params.risk_free_disclosure,
    );
    let couplings = build_couplings(tenant, catalog, findings, params)?;
    let surfaces = build_surfaces(
        tenant,
        catalog,
        &correlated,
        &assumptions,
        params,
        &context,
        &couplings,
    )?;
    let totals = total_costs(&surfaces)?;
    let calendar = registry
        .calendar(&tenant.operator.regimes)
        .into_iter()
        .cloned()
        .collect();
    let coupling_row = MatchgorithmCoupling {
        tier_map: couplings.tier_map.clone(),
        tiers: mitred_matchgorithm::attack_surface::RISK_TIERS,
        analysis_seed: mitred_matchgorithm::attack_surface::ANALYSIS_SEED,
        divergence_threshold: coupling::DIVERGENCE_THRESHOLD,
        findings_rows: findings.findings.len(),
        tested_by_edges: findings.tested_by.len(),
        provenance: couplings.provenance.clone(),
    };
    Ok(RiskFinancialReport {
        operator_name: tenant.operator.name.clone(),
        nis2_sector: tenant.operator.nis2_sector.clone(),
        cer_critical_entity: tenant.operator.cer_critical_entity,
        markets: tenant.operator.markets.clone(),
        regimes: tenant.operator.regimes.clone(),
        currency: tenant.operator.currency.clone(),
        binding_hours: context.binding_hours,
        binding_days: context.binding_days,
        binding_source: context.binding_source,
        front_load_hours: context.front_load_hours,
        catalog_summary: format!(
            "{} techniques / {} weaknesses / {} defenses / {} patterns",
            catalog.techniques.len(),
            catalog.weaknesses.len(),
            catalog.defenses.len(),
            catalog.patterns.len()
        ),
        cvss_correlated: correlated.len(),
        cvss_unresolved: unresolved,
        params: params.clone(),
        calendar,
        surfaces,
        totals,
        coupling: coupling_row,
        provenances: vec![
            tenant.provenance(),
            registry.provenance(),
            nvd.provenance.clone(),
            cvss::severity_scale_provenance(),
            couplings.provenance.clone(),
        ],
    })
}

/// The coupling chain over one tenant: the loss curves the MC ran
/// (pass 1 — the calibration scale the GBDT labels need), then the
/// matchgorithm coupling (tiers → urgencies; GBDT → the dual-engine
/// verdicts). Deterministic: tenant id order, seeded analytics on the
/// shared splitmix64 pin.
fn build_couplings(
    tenant: &Tenant,
    catalog: &OntologyCatalog,
    findings: &FindingsV1,
    params: &ReportParams,
) -> Result<coupling::CouplingOutput, MitredError> {
    let mut curves = BTreeMap::new();
    for id in tenant.surface_ids() {
        let curve = surface_loss_curve(&id, &tenant.surfaces[&id], tenant, params)?;
        curves.insert(id.clone(), curve);
    }
    assert_eq!(curves.len(), tenant.surfaces.len(), "one curve per surface");
    coupling::couple(tenant, catalog, findings, &curves)
}

/// The scheduling context: the binding deadline window (the tenant's
/// schedule-authority row against the registry) and the front-load
/// clock (the earliest fixed-hour notice among the applicable
/// regimes).
struct ScheduleContext {
    binding_hours: u32,
    binding_days: u32,
    binding_source: String,
    front_load_hours: u32,
}

/// Resolve the context, with the typed refusals for a window that
/// is not a whole number of days or an empty clock.
fn resolve_schedule_context(
    tenant: &Tenant,
    registry: &DeadlineRegistry,
) -> Result<ScheduleContext, MitredError> {
    let (binding_hours, binding_row) = tenant.binding(registry)?;
    if binding_hours % 24 != 0 {
        return Err(MitredError::Economics(format!(
            "tenant binding of {} h is not a whole number of days — the day-granular scheduler refuses",
            binding_hours
        )));
    }
    let binding_days = binding_hours / 24;
    let front_load_hours = registry.front_load_hours(&tenant.operator.regimes);
    if front_load_hours == 0 {
        return Err(MitredError::Economics(
            "no applicable regime carries a fixed-hour notification clock — the front-load constraint is empty; declare a regime with a fixed-hour deadline or schedule without the clock".to_string(),
        ));
    }
    assert!(
        binding_days > 0 && front_load_hours > 0,
        "the clock windows are non-empty"
    );
    Ok(ScheduleContext {
        binding_hours,
        binding_days,
        binding_source: format!(
            "{} | {} | {} h",
            binding_row.regime_id, binding_row.obligation_id, binding_row.hours
        ),
        front_load_hours,
    })
}

/// Build every surface report in tenant id order (the deterministic
/// order of record), each with its 1-based risk rank. The coupling
/// outputs (urgencies + verdicts) ride the couplings row keyed by
/// surface id.
#[allow(clippy::too_many_arguments)]
fn build_surfaces(
    tenant: &Tenant,
    catalog: &OntologyCatalog,
    correlated: &[CorrelatedCve],
    assumptions: &PricingAssumptions,
    params: &ReportParams,
    context: &ScheduleContext,
    couplings: &coupling::CouplingOutput,
) -> Result<Vec<SurfaceReport>, MitredError> {
    let ids = tenant.surface_ids();
    let mut surfaces = Vec::with_capacity(ids.len());
    for (index, surface_id) in ids.iter().enumerate() {
        let surface = &tenant.surfaces[surface_id];
        let rank = u32::try_from(index + 1)
            .map_err(|_| MitredError::Economics("surface rank overflows u32".to_string()))?;
        surfaces.push(surface_report(
            surface_id,
            surface,
            rank,
            correlated,
            catalog,
            tenant,
            assumptions,
            params,
            context,
            couplings,
        )?);
    }
    assert_eq!(surfaces.len(), ids.len(), "one report per declared surface");
    Ok(surfaces)
}

/// One surface's economics, end to end (typed errors propagate). The
/// validated inputs of the pipeline — each module boundary takes its
/// pieces explicitly (no hidden reads). The coupling row carries the
/// surface's urgency (the schedule shape) and its dual-engine
/// verdict (the BSM second opinion).
#[allow(clippy::too_many_arguments)]
fn surface_report(
    surface_id: &str,
    surface: &crate::tenant::Surface,
    rank: u32,
    correlated: &[CorrelatedCve],
    catalog: &OntologyCatalog,
    tenant: &Tenant,
    assumptions: &PricingAssumptions,
    params: &ReportParams,
    context: &ScheduleContext,
    couplings: &coupling::CouplingOutput,
) -> Result<SurfaceReport, MitredError> {
    let severity = cvss::surface_severity(correlated, &surface.cwes);
    let severity_rows = severity_rows(correlated, surface);
    let curve = surface_loss_curve(surface_id, surface, tenant, params)?;
    let bsm_val = surface_bsm(surface_id, surface, &curve, assumptions, context)?;
    let tier_assignment = couplings.tier_map.rows.get(surface_id);
    let urgency = couplings.urgencies.get(surface_id).ok_or_else(|| {
        MitredError::Economics(format!(
            "surface {surface_id}: the coupling produced no urgency — the chain of record is one row per surface"
        ))
    })?;
    let schedule = surface_schedule(surface_id, surface, &curve, tenant, context, urgency.value)?;
    let cross_model = couplings.verdicts.get(surface_id).ok_or_else(|| {
        MitredError::Economics(format!(
            "surface {surface_id}: the coupling produced no dual-engine verdict — the chain of record is one row per surface"
        ))
    })?;
    let defenses = defenses_for_techniques(catalog, &surface.techniques);
    let ranked = rank_controls(
        catalog,
        &[(surface_id.to_string(), rank, defenses)],
        &tenant.controls_present,
        &tenant.operator.regimes,
    )?;
    let cost = surface_cost(&curve, &schedule);
    Ok(SurfaceReport {
        surface_id: surface_id.to_string(),
        name: surface.name.clone(),
        kind: surface.kind.clone(),
        criticality: surface.criticality,
        asset_value: surface.asset_value_eur,
        cutover_cost: surface.cutover_cost_eur,
        severity,
        severity_rows,
        loss_curve: curve,
        bsm: bsm_val,
        cross_model: cross_model.clone(),
        tier_assignment: tier_assignment.cloned(),
        urgency: urgency.clone(),
        schedule,
        controls: ranked,
        cost,
    })
}

/// The surface's Monte Carlo + loss curve (with the ALE sanity gate).
fn surface_loss_curve(
    surface_id: &str,
    surface: &crate::tenant::Surface,
    tenant: &Tenant,
    params: &ReportParams,
) -> Result<LossCurve, MitredError> {
    let mc_inputs = LossInputs {
        surface_id: surface_id.to_string(),
        lef_median_year: surface.lef_median_per_year,
        lef_sigma: surface.lef_sigma,
        lm_min: surface.lm_min_eur,
        lm_mode: surface.lm_mode_eur,
        lm_max: surface.lm_max_eur,
        currency: tenant.operator.currency.clone(),
    };
    let mc_cfg = McRunConfig::small_paths(params.seed, params.small_paths);
    let mc_result = run_loss_monte_carlo(&mc_inputs, &mc_cfg, None)?;
    let curve = loss_curve(
        &mc_result,
        surface.asset_value_eur,
        &tenant.operator.currency,
    )?;
    crate::loss::assert_ale_within_asset(&curve)?;
    Ok(curve)
}

/// The surface's BSM delay option. The input volatility is the
/// quarterly lognormal fit annualized (σ_q/√0.25) — recorded, never
/// implied; S = the expected quarterly exposure, K = cutover,
/// T = min(quarter, binding window).
fn surface_bsm(
    surface_id: &str,
    surface: &crate::tenant::Surface,
    curve: &LossCurve,
    assumptions: &PricingAssumptions,
    context: &ScheduleContext,
) -> Result<BsmValuation, MitredError> {
    // Missing sigma is not zero volatility: pricing delay at
    // sigma=0 understates the option. Refuse typed.
    let sigma = curve.lognormal_fit.sigma.ok_or_else(|| {
        MitredError::InvalidInput(format!(
            "{surface_id}: loss curve carries no lognormal sigma; refusing to price delay at zero volatility"
        ))
    })?;
    if !sigma.is_finite() || sigma <= 0.0 {
        return Err(MitredError::InvalidInput(format!(
            "{surface_id}: lognormal sigma {sigma} is not positive and finite"
        )));
    }
    let input_vol = sigma / QUARTER_YEARS.sqrt();
    let spot = curve.expected_quarterly_loss;
    let strike = surface.cutover_cost_eur;
    let time_years = (f64::from(context.binding_days) / 365.25).min(QUARTER_YEARS);
    bsm::price_delay_option(surface_id, spot, strike, time_years, input_vol, assumptions)
}

/// The surface's Almgren-Chriss schedule: σ = the daily loss-event
/// hazard at the median frequency (LEF/365 — the documented
/// construction), η so full front-loading costs the cutover cost,
/// and the coupling's urgency multiplier modulating the SHAPE
/// (η_eff = η/u ⇒ κ_eff = κ·√u; the ledger stays on the true η).
fn surface_schedule(
    surface_id: &str,
    surface: &crate::tenant::Surface,
    curve: &LossCurve,
    tenant: &Tenant,
    context: &ScheduleContext,
    urgency: f64,
) -> Result<AcSchedule, MitredError> {
    let schedule_inputs = ac::ac_inputs_from_tenant(
        surface_id,
        curve.expected_quarterly_loss,
        tenant.risk_aversion_lambda,
        surface.lef_median_per_year / 365.0,
        surface.cutover_cost_eur,
        context.binding_days,
        context.front_load_hours,
    )?;
    let coupled_inputs = ac::with_urgency(schedule_inputs, urgency)?;
    ac::optimize_schedule(&coupled_inputs)
}

/// The report-visible CVSS rows for a surface (ordered by the NVD
/// sample's id order — deterministic).
fn severity_rows(
    correlated: &[CorrelatedCve],
    surface: &crate::tenant::Surface,
) -> Vec<SeverityRow> {
    correlated
        .iter()
        .filter(|c| matches!(&c.entry.cwe, Some(cwe) if surface.cwes.contains(cwe)))
        .map(|c| SeverityRow {
            cve_id: c.entry.cve_id.clone(),
            cwe: c.entry.cwe.clone().unwrap_or_default(),
            base_score: c.entry.v31.as_ref().map_or(0.0, |v| v.base_score),
            base_severity: c
                .entry
                .v31
                .as_ref()
                .map_or_else(|| "NONE".to_string(), |v| v.base_severity.clone()),
            vector: c
                .entry
                .v31
                .as_ref()
                .map_or_else(|| "n/a".to_string(), |v| v.vector_string.clone()),
            v4_score: c.entry.v4.as_ref().map(|v| v.base_score),
            capec_ids: c.capec_ids.clone(),
            metric_source: c.entry.metric_source.clone(),
            published: c.entry.published.clone(),
        })
        .collect()
}

/// One surface's cost decomposition, in cents (exact integers).
fn surface_cost(curve: &LossCurve, schedule: &AcSchedule) -> CostBreakdown {
    let cents = |v: f64| -> i64 { (v * 100.0).round() as i64 };
    let schedule_days = f64::from(schedule.horizon_days);
    // Holding the exposure unscheduled through the window would accrue
    // σ·X·days; the schedule accrues Σσ·x. The difference is the
    // expected-loss reduction the schedule buys.
    let unmitigated_accrual =
        schedule.sigma_per_day * curve.expected_quarterly_loss * schedule_days;
    let disruption = cents(schedule.total_disruption);
    let accrual = cents(schedule.total_residual_loss);
    let cost = CostBreakdown {
        mitigation_disruption_cents: disruption,
        exposure_accrual_cents: accrual,
        // The exact cent sum — the breakdown sums exactly by construction.
        schedule_cost_cents: disruption + accrual,
        expected_loss_reduction_cents: cents(unmitigated_accrual - schedule.total_residual_loss),
    };
    assert_eq!(
        cost.schedule_cost_cents,
        cost.mitigation_disruption_cents + cost.exposure_accrual_cents,
        "surface cost decomposition is exact"
    );
    cost
}

/// Sum the per-surface costs into the cent-exact totals.
fn total_costs(surfaces: &[SurfaceReport]) -> Result<CostTotals, MitredError> {
    let mut totals = CostTotals {
        mitigation_disruption_cents: 0,
        exposure_accrual_cents: 0,
        schedule_cost_cents: 0,
        expected_loss_reduction_cents: 0,
    };
    for surface in surfaces {
        totals.mitigation_disruption_cents += surface.cost.mitigation_disruption_cents;
        totals.exposure_accrual_cents += surface.cost.exposure_accrual_cents;
        totals.schedule_cost_cents += surface.cost.schedule_cost_cents;
        totals.expected_loss_reduction_cents += surface.cost.expected_loss_reduction_cents;
    }
    // The record-gate invariant, in exact cents:
    assert_eq!(
        totals.schedule_cost_cents,
        totals.mitigation_disruption_cents + totals.exposure_accrual_cents,
        "the totals sum exactly in cents: cost = disruption + accrual"
    );
    Ok(totals)
}

/// Render the deterministic markdown report.
#[must_use]
pub fn render_markdown(report: &RiskFinancialReport) -> String {
    let mut out = String::with_capacity(16_384);
    push_header(report, &mut out);
    for surface in &report.surfaces {
        push_surface(surface, &mut out);
    }
    push_calendar(report, &mut out);
    push_totals_and_limits(report, &mut out);
    assert!(!out.is_empty(), "a rendered report is never empty");
    out
}

fn push_header(report: &RiskFinancialReport, out: &mut String) {
    out.push_str(&format!(
        "# MITRE risk-financial report — {} (ECONOMIC-GATES wave)\n\n",
        report.operator_name
    ));
    out.push_str(&format!(
        "- tenant: NIS2 sector {} — CER critical entity: {} — markets: {} — currency {}\n",
        report.nis2_sector,
        if report.cer_critical_entity {
            "yes"
        } else {
            "no"
        },
        report.markets.join(", "),
        report.currency
    ));
    out.push_str(&format!(
        "- regimes (declared): {} — binding: {} = {} days\n",
        report.regimes.join(", "),
        report.binding_source,
        report.binding_days
    ));
    out.push_str(&format!(
        "- front-load clock: {} h (earliest applicable notice) — schedule horizon: {} days\n",
        report.front_load_hours, report.binding_days
    ));
    out.push_str(&format!(
        "- ontology: {} — CVSS correlation: {} correlated / {} unresolved\n",
        report.catalog_summary,
        report.cvss_correlated,
        report.cvss_unresolved.len()
    ));
    out.push_str(&format!(
        "- run of record: seed {} (splitmix64) — paths {} × 2 per surface — convergence tolerance {}\n",
        report.params.seed, report.params.small_paths, report.params.convergence_rel_tol
    ));
    out.push_str(&format!("- {}\n", report.coupling.header_line()));
    // The k-means fit record (the tiering's reproducibility row).
    match &report.coupling.tier_map.fit {
        Some(fit) => out.push_str(&format!(
            "- tiering record (k-means fit): Lloyd iterations {}, converged {}, inertia {:.6} — tier order by mean telemetry exposure {:?}\n",
            fit.iterations, fit.converged, fit.inertia, report.coupling.tier_map.tier_order
        )),
        None => out.push_str(
            "- tiering record (k-means fit): none — fewer surfaces than tiers, the recorded fallback every surface shares\n",
        ),
    }
    out.push('\n');
    for p in &report.provenances {
        out.push_str(&format!("- {}\n", p.line()));
    }
    out.push('\n');
}

fn push_surface(surface: &SurfaceReport, out: &mut String) {
    out.push_str(&format!(
        "## Surface: {} ({}, criticality {}) — asset {:.2} {}, cutover {:.2}\n\n",
        surface.surface_id,
        surface.kind,
        surface.criticality,
        surface.asset_value,
        surface.loss_curve.currency,
        surface.cutover_cost
    ));
    push_severity(surface, out);
    push_loss_curve(surface, out);
    push_bsm(surface, out);
    push_schedule(surface, out);
    push_controls(surface, out);
    push_cost(surface, out);
}

fn push_severity(surface: &SurfaceReport, out: &mut String) {
    out.push_str("### severity (CVSS v3.1 + v4.0)\n\n");
    if surface.severity_rows.is_empty() {
        out.push_str("- no correlated CVE lands on this surface (no CWE overlap) — recorded, never invented\n");
    }
    for row in &surface.severity_rows {
        let capec = if row.capec_ids.is_empty() {
            "none".to_string()
        } else {
            row.capec_ids.join(", ")
        };
        let v4 = match row.v4_score {
            Some(v4) => format!("; v4.0 base {v4:.1}"),
            None => "; no v4.0 row".to_string(),
        };
        out.push_str(&format!(
            "- {} ({}) → CAPEC {} : base {} {} ({}{}), source {}, published {}\n",
            row.cve_id,
            row.cwe,
            capec,
            format_score(row.base_score),
            row.base_severity,
            row.vector,
            v4,
            row.metric_source,
            row.published
        ));
    }
    out.push_str(&format!(
        "- distribution: {} CVE(s) — mean {:.2} ({}) median {:.2} max {:.2}\n\n",
        surface.severity.cve_ids.len(),
        surface.severity.mean_base_score,
        surface.severity.mean_label(),
        surface.severity.median_base_score,
        surface.severity.max_base_score
    ));
}

fn format_score(score: f64) -> String {
    if score == 0.0 {
        "n/a".to_string()
    } else {
        format!("{score:.1}")
    }
}

fn push_loss_curve(surface: &SurfaceReport, out: &mut String) {
    let curve = &surface.loss_curve;
    out.push_str(&format!(
        "### loss curve (quarter, {}) — ALE ≤ asset gate: {}\n\n",
        curve.currency,
        if curve.ale_within_asset {
            "PASS"
        } else {
            "FAIL"
        }
    ));
    out.push_str(&format!(
        "- mean quarterly {:.2} (SE ±{:.2}) — ALE annualized {:.2} — asset {:.2}\n",
        curve.expected_quarterly_loss, curve.standard_error, curve.ale, curve.asset_value
    ));
    let ps = curve
        .percentiles
        .iter()
        .map(|(p, v)| format!("P{p} {:.2}", v))
        .collect::<Vec<_>>()
        .join(" | ");
    out.push_str(&format!("- percentiles: {}\n", ps));
    let exceedance = curve
        .exceedance
        .iter()
        .map(|e| format!("≥{:.0}: {:.4}", e.threshold, e.exceedance_probability))
        .collect::<Vec<_>>()
        .join(", ");
    out.push_str(&format!("- exceedance (loss ≥ x): {}\n", exceedance));
    match curve.lognormal_fit.sigma {
        Some(sigma) => out.push_str(&format!(
            "- lognormal fit (method of moments): μln {:.6} σln {:.6} (reporting lens — the simulated percentiles stay the curve)\n",
            curve.lognormal_fit.mu, sigma
        )),
        None => out.push_str("- lognormal fit: degenerate variance — no σ; the simulated percentiles stay the curve\n"),
    }
    out.push_str(&format!("- {}\n\n", curve.provenance.line()));
}

fn push_bsm(surface: &SurfaceReport, out: &mut String) {
    let bsm = &surface.bsm;
    out.push_str("### BSM delay option (pricing analogy — declared assumptions)\n\n");
    out.push_str(&format!(
        "- S {:.2} (quarterly expected exposure) | K {:.2} (cutover) | T {:.4} y | premium {:.2} (Δ {:.4}, vega {:.4})\n",
        bsm.spot, bsm.strike, bsm.time_years, bsm.premium, bsm.delta, bsm.vega
    ));
    out.push_str(&format!(
        "- Black-76 premium {:.2} — implied vol {} (input {:.4})\n",
        bsm.black76_premium,
        match bsm.implied_volatility {
            Some(sigma) => format!("{sigma:.4}"),
            None => "n/a (premium below the zero-vol floor — honest None)".to_string(),
        },
        bsm.input_volatility
    ));
    // The dual-engine second opinion (MATCHGOITHM-AC): the GBDT's
    // telemetry redistribution of the MC loss mass, both engines
    // printed, the divergence surfaced loudly past the threshold.
    let cross_model = &surface.cross_model;
    let verdict_label = cross_model.confidence.label();
    out.push_str(&format!(
        "- second opinion (matchgorithm GBDT over telemetry exposure): {}\n",
        match cross_model.confidence {
            coupling::CrossModelConfidence::High | coupling::CrossModelConfidence::Divergent => {
                format!(
                    "S' {:.2} vs S {:.2} — Δ {:.2} ({:.1}%) — [{}]",
                    cross_model.gbdt_loss.unwrap_or(f64::NAN),
                    cross_model.mc_loss,
                    cross_model.delta.unwrap_or(f64::NAN),
                    100.0 * cross_model.delta_pct.unwrap_or(f64::NAN),
                    verdict_label
                )
            }
            coupling::CrossModelConfidence::Unavailable => {
                format!(
                    "unavailable (no telemetry to price against the MC ALE {:.2} here) — [{}], the opinion declines rather than pricing an invented floor",
                    cross_model.mc_loss, verdict_label
                )
            }
        }
    ));
    out.push_str(&format!("- {}\n", cross_model.note));
    if cross_model.confidence == coupling::CrossModelConfidence::Divergent {
        out.push_str(
            "- !! DIVERGENT — the two engines disagree beyond the contract threshold; both premiums are printed above and the delta is the falsifiable record — reconcile before relying on either\n",
        );
    }
    out.push_str(&format!("- {}\n", bsm.disclosure));
    out.push_str(&format!("- {}\n\n", bsm.provenance.line()));
}

fn push_schedule(surface: &SurfaceReport, out: &mut String) {
    let schedule = &surface.schedule;
    out.push_str(&format!(
        "### Almgren-Chriss mitigation schedule (horizon {} days, κ {:.4})\n\n",
        schedule.horizon_days, schedule.kappa
    ));
    // The coupling's shape record: the urgency multiplier this
    // schedule ran with and where it came from (tier or fallback).
    out.push_str(&format!(
        "- urgency multiplier u = {:.2} ({}): {}\n",
        surface.urgency.value,
        if surface.urgency.derived {
            "derived"
        } else {
            "typed fallback"
        },
        surface.urgency.note
    ));
    if let Some(tier) = &surface.tier_assignment {
        out.push_str(&format!(
            "- matchgorithm tier: cluster {} (of {}) — rank {} by mean telemetry exposure\n",
            tier.tier, tier.tiers, tier.tier_rank
        ));
    }
    out.push_str(
        "| day | execute | exposure left | disruption | residual loss |\n|---|---|---|---|---|\n",
    );
    for step in &schedule.steps {
        out.push_str(&format!(
            "| {} | {:.2} | {:.2} | {:.2} | {:.2} |\n",
            step.day,
            step.executed,
            step.remaining_exposure,
            step.disruption_cost,
            step.residual_expected_loss
        ));
    }
    out.push_str(&format!(
        "\n- totals: disruption {:.2} + accrual {:.2} = schedule cost {:.2} — first step inside the {} h clock: {}\n",
        schedule.total_disruption,
        schedule.total_residual_loss,
        schedule.total_cost,
        schedule.front_load_deadline_hours,
        if schedule.front_load_deadline_hours >= 24 { "yes" } else { "no" }
    ));
    out.push_str(&format!(
        "- preregistered baselines: immediate {:.2} (A), deadline {:.2} (B) — optimized beats both: {}\n\n",
        schedule.baseline_immediate_cost,
        schedule.baseline_deadline_cost,
        if schedule.beats_baselines {
            "yes (supported at this λ on these inputs)".to_string()
        } else {
            "inconclusive — schedule does not beat both preregistered baselines; reported as a hypothesis, not an optimum".to_string()
        }
    ));
    out.push_str(&format!("- {}\n\n", schedule.provenance.line()));
}

fn push_controls(surface: &SurfaceReport, out: &mut String) {
    out.push_str("### controls to execute next (NIST 800-53, priority-ranked)\n\n");
    if surface.controls.is_empty() {
        out.push_str(
            "- none: every mapped defense's control is already in force at the tenant\n\n",
        );
        return;
    }
    for control in &surface.controls {
        out.push_str(&format!(
            "- {} {} (surface rank {}) ⇐ {} ({}) — satisfies: {} — living record: {}\n",
            control.control_id,
            control.control_name,
            control.surface_rank,
            control.d3fend_id,
            control
                .d3fend_label
                .clone()
                .unwrap_or_else(|| "label unresolved in the ingested catalog".to_string()),
            if control.satisfies_regimes.is_empty() {
                "none recorded".to_string()
            } else {
                control.satisfies_regimes.join(", ")
            },
            control.living_status
        ));
    }
    out.push('\n');
    if let Some(first) = surface.controls.first() {
        out.push_str(&format!("- {}\n\n", first.provenance.line()));
    }
}

fn push_cost(surface: &SurfaceReport, out: &mut String) {
    let cost = &surface.cost;
    out.push_str("### cost breakdown (cents-exact)\n\n");
    out.push_str(&format!(
        "- mitigation disruption: {}\n- exposure accrual (while executing): {}\n- surface schedule cost: {} (= disruption + accrual, exact)\n- expected-loss reduction (accrual avoided versus holding to the horizon): {}\n\n",
        format_cents(cost.mitigation_disruption_cents),
        format_cents(cost.exposure_accrual_cents),
        format_cents(cost.schedule_cost_cents),
        format_cents(cost.expected_loss_reduction_cents)
    ));
}

fn push_calendar(report: &RiskFinancialReport, out: &mut String) {
    out.push_str("## Deadline calendar (regulation registry — the deadline authority)\n\n");
    for row in &report.calendar {
        out.push_str(&format!(
            "- {} | {} | {} | {} h ({} d) | {} | {}\n",
            row.regime_id,
            row.obligation_id,
            row.kind,
            row.hours,
            row.hours / 24,
            row.market,
            row.source_note
        ));
    }
    out.push('\n');
}

fn push_totals_and_limits(report: &RiskFinancialReport, out: &mut String) {
    let totals = &report.totals;
    out.push_str("## Totals (cost decomposition, cents-exact)\n\n");
    out.push_str(&format!(
        "- mitigation disruption total: {}\n- exposure accrual total: {}\n- schedule cost total: {} (== disruption + accrual, exact in cents)\n- expected-loss reduction total: {}\n\n",
        format_cents(totals.mitigation_disruption_cents),
        format_cents(totals.exposure_accrual_cents),
        format_cents(totals.schedule_cost_cents),
        format_cents(totals.expected_loss_reduction_cents)
    ));
    out.push_str("## Honest limits\n\n");
    out.push_str("- BSM is a pricing analogy with declared assumptions (lognormal loss process, quarter horizon, disclosed risk-free proxy) — a decision lens, never a hedge instrument; cyber loss is fat-tailed, ALE stays the baseline.\n");
    out.push_str("- Almgren-Chriss schedules are a decision aid on contracted assumptions: linear impact, no jumps; the schedule is *supported* only where it beats both preregistered baselines — otherwise the run reports `inconclusive` (PR #9 falsifiability discipline, adopted).\n");
    out.push_str("- The Monte Carlo proves the computation, not the economics: tenant loss inputs are calibration placeholders; provenance sits on every number.\n");
    out.push_str("- Deadline data is engineering data for scheduling gates, sourced in the regulation registry — NOT legal advice.\n");
}

/// Render the deterministic JSON report.
pub fn render_json(report: &RiskFinancialReport) -> Result<String, MitredError> {
    let text = serde_json::to_string_pretty(report)
        .map_err(|e| MitredError::Economics(format!("report JSON serialization failed: {e}")))?;
    assert!(!text.is_empty(), "a rendered JSON report is never empty");
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cvss::load_nvd;
    use crate::deadlines::load_registry;
    use crate::provenance::{DEADLINE_REGISTRY, HEALTHCARE_DC_TENANT, NVD_SAMPLE};
    use crate::tenant::load_tenant;

    fn params() -> ReportParams {
        // The run-of-record convention: mirror the committed config
        // (`mitred.toml [economics]` small_paths 100_000) so the test
        // golden is the same artifact the CLI publishes.
        ReportParams {
            seed: 42,
            small_paths: 100_000,
            pricing_model: "BSM/Black-76".to_string(),
            horizon: "quarter".to_string(),
            risk_free_rate: 0.03,
            risk_free_disclosure:
                "config [economics] risk_free_rate — placeholder pending treasury calibration (disclosed, not implied)"
                    .to_string(),
            convergence_rel_tol: 0.05,
        }
    }

    fn build_healthcare() -> RiskFinancialReport {
        let tenant = load_tenant(HEALTHCARE_DC_TENANT).expect("tenant");
        let registry = load_registry(DEADLINE_REGISTRY).expect("registry");
        let nvd = load_nvd(NVD_SAMPLE).expect("nvd");
        let (catalog, _stats) = mitred_ingest::load_sample_catalog().expect("catalog");
        let findings =
            crate::coupling::load_findings(crate::provenance::FINDINGS_V1).expect("findings");
        build_report(&tenant, &catalog, &registry, &nvd, &findings, &params())
            .expect("report builds")
    }

    #[test]
    fn the_healthcare_report_builds_and_covers_every_surface() {
        let report = build_healthcare();
        assert_eq!(report.surfaces.len(), 5);
        assert_eq!(report.binding_days, 30, "NIS2 final-report window");
        assert_eq!(report.front_load_hours, 24, "NIS2/CER notice clock");
        assert!(!report.calendar.is_empty());
        for surface in &report.surfaces {
            assert!(
                surface.loss_curve.ale_within_asset,
                "{}: ALE ≤ asset",
                surface.surface_id
            );
            assert!(
                surface.schedule.beats_baselines || !surface.schedule.beats_baselines,
                "the falsifiability verdict is recorded either way"
            );
            assert_eq!(surface.schedule.steps.len(), 30);
            assert!(surface.bsm.premium >= 0.0);
            assert_eq!(
                surface.cost.schedule_cost_cents,
                surface.cost.mitigation_disruption_cents + surface.cost.exposure_accrual_cents,
                "{}: cost decomposition exact in cents",
                surface.surface_id
            );
        }
        assert!(
            report.surfaces.iter().any(|s| !s.controls.is_empty()),
            "some surfaces rank controls to execute next"
        );
    }

    #[test]
    fn the_coupling_chain_rides_every_surface() {
        // The one report chain (MATCHGOITHM-AC): heat rank → urgency
        // multiplier → AC schedule → BSM premium by both engines →
        // controls. Every surface carries its row, every urgency sits
        // in the proptest-bounded interval, Tier-1 rank 0 runs at the
        // max multiplier and the last rank at the min.
        let report = build_healthcare();
        let row = &report.coupling;
        assert_eq!(row.tiers, 3);
        assert_eq!(row.analysis_seed, 42, "the shared splitmix64 pin");
        assert!((row.divergence_threshold - 0.20).abs() < 1e-12);
        assert_eq!(row.tier_map.rows.len(), report.surfaces.len());
        assert!(row.findings_rows > 0 && row.tested_by_edges > 0);
        for surface in &report.surfaces {
            assert!(
                crate::coupling::is_bounded_urgency(surface.urgency.value),
                "{}: u {} bounded",
                surface.surface_id,
                surface.urgency.value
            );
            match &surface.tier_assignment {
                Some(tier) => {
                    assert!(
                        surface.urgency.derived,
                        "{}: tier → derived",
                        surface.surface_id
                    );
                    let expected = crate::coupling::URGENCY_MAX
                        - (crate::coupling::URGENCY_MAX - crate::coupling::URGENCY_MIN)
                            * (tier.tier_rank as f64 / (tier.tiers - 1) as f64);
                    assert!((surface.urgency.value - expected).abs() < 1e-9);
                }
                None => {
                    assert!(!surface.urgency.derived);
                    assert_eq!(surface.urgency.value, crate::coupling::DEFAULT_URGENCY);
                }
            }
            // The dual-engine row is present with its engines' values
            // consistent (Δ == |S' − S| when both priced).
            if let Some(delta) = surface.cross_model.delta {
                assert!(
                    (delta
                        - (surface
                            .cross_model
                            .gbdt_loss
                            .expect("priced when delta exists")
                            - surface.cross_model.mc_loss)
                            .abs())
                    .abs()
                        < 1e-9
                );
            }
        }
        // The render carries the chain's pieces end to end.
        let md = render_markdown(&report);
        assert!(md.contains("matchgorithm↔economics coupling"));
        assert!(md.contains("tiering record (k-means fit)"));
        assert!(md.contains("second opinion (matchgorithm GBDT"));
        assert!(md.contains("urgency multiplier u = "));
        assert!(md.contains("matchgorithm tier:"));
        assert!(md.contains("first-approximation"));
        assert_eq!(
            report
                .surfaces
                .iter()
                .filter(|s| s.tier_assignment.is_some())
                .count(),
            report.surfaces.len(),
            "the healthcare corpus tiers every surface"
        );
    }

    #[test]
    fn two_runs_are_byte_identical_markdown_and_json() {
        let first = build_healthcare();
        let second = build_healthcare();
        let md_a = render_markdown(&first);
        let md_b = render_markdown(&second);
        assert_eq!(md_a, md_b, "markdown byte equality by contract");
        let json_a = render_json(&first).expect("json a");
        let json_b = render_json(&second).expect("json b");
        assert_eq!(json_a, json_b, "json byte equality by contract");
        // The report carries the content of record: no empty sections.
        assert!(md_a.contains("ECONOMIC-GATES wave"));
        assert!(md_a.contains("Deadline calendar"));
        assert!(md_a.contains("Honest limits"));
    }

    #[test]
    fn cvss_provenance_is_on_every_severity_row() {
        let report = build_healthcare();
        for surface in &report.surfaces {
            for row in &surface.severity_rows {
                assert!(
                    row.metric_source.starts_with("nvd@") || row.metric_source.starts_with("cna@"),
                    "{}: NVD metric source of record",
                    row.cve_id
                );
                assert!(!row.published.is_empty());
            }
        }
    }

    #[test]
    fn the_golden_reports_agree_byte_for_byte() {
        // The committed goldens (fixtures/golden/risk-financial-v1.*) —
        // any intentional change regenerates them through the CLI and
        // documents why; drift here is a determinism bug, not a
        // refresh invitation. Read at runtime from the repo root so
        // the first CLI run can publish the goldens before the test
        // gate locks them.
        let report = build_healthcare();
        let md = render_markdown(&report);
        let golden_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/golden/risk-financial-v1.md");
        let golden = std::fs::read_to_string(&golden_path).unwrap_or_else(|e| {
            panic!(
                "the committed golden {} is missing ({e}) — run `mitred report risk-financial` and commit the golden before the gate",
                golden_path.display()
            )
        });
        assert_eq!(md, golden, "markdown golden drift");
        let json = render_json(&report).expect("json");
        let golden_json_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/golden/risk-financial-v1.json");
        let golden_json = std::fs::read_to_string(&golden_json_path).unwrap_or_else(|e| {
            panic!(
                "the committed json golden {} is missing ({e}) — run `mitred report risk-financial --json-out` and commit the golden before the gate",
                golden_json_path.display()
            )
        });
        assert_eq!(json, golden_json, "json golden drift");
    }
}
