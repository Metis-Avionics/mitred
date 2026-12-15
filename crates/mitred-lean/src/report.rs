//! Deterministic markdown reports for DMAIC / DMADV projects.
//!
//! Render rules: fixed headers, `{:?}` for recorded strings, `{:.4}` for
//! every float, no clocks anywhere (the header carries the phase and the
//! project name, never a timestamp). Same inputs in, same bytes out — the
//! golden tests assert it twice and against the committed fixture.

#![forbid(unsafe_code)]

use crate::dmadv::DmadvProject;
use crate::dmaic::DmaicProject;

/// Render the DMAIC golden report.
#[must_use]
pub fn render_dmaic(project: &DmaicProject) -> String {
    let mut out = String::new();
    out.push_str("# DMAIC report — ");
    out.push_str(&project.name);
    out.push_str("\n\n");
    out.push_str(&format!(
        "- phase: {} · closed: {}\n- GRC linkage: client {} / process {}\n",
        project.phase.as_str(),
        project.closed,
        project.grc.client_id,
        project.grc.process_id
    ));
    out.push_str(&format!(
        "- honest Black Belt chain: Measure SPC baseline {} · MSA PASS {}\n",
        project.measure.is_some(),
        project.measure.as_ref().is_some_and(|m| m.msa.passed())
    ));
    out.push_str("\n## Define\n\n");
    out.push_str(&format!("- problem: {}\n", project.define.charter.problem));
    out.push_str(&format!("- goal: {}\n", project.define.charter.goal));
    out.push_str(&format!(
        "- in scope: {}\n",
        project.define.charter.in_scope.join(", ")
    ));
    out.push_str(&format!(
        "- out of scope: {}\n",
        project.define.charter.out_of_scope.join(", ")
    ));
    out.push_str(&format!("- CTQ root: {}\n", project.define.ctq_tree.root));
    for branch in &project.define.ctq_tree.branches {
        out.push_str(&format!(
            "  - {} -> {} (target {:.4} {})\n",
            branch.driver, branch.metric, branch.target_value, branch.unit
        ));
    }
    for stakeholder in &project.define.stakeholders {
        out.push_str(&format!(
            "- stakeholder: {} ({}) in-scope={}\n",
            stakeholder.name, stakeholder.role, stakeholder.in_scope
        ));
    }
    // Measure
    match &project.measure {
        Some(measure) => {
            out.push_str("\n## Measure\n\n");
            out.push_str(&format!(
                "- SPC baseline: {} on {} [{}]\n",
                measure.spc_baseline.chart.kind_label(),
                measure.spc_baseline.metric,
                measure.spc_baseline.unit
            ));
            match &measure.spc_baseline.chart {
                crate::dmaic::BaselineChart::Imr(chart) => {
                    out.push_str(&format!(
                        "  - center {:.4}, UCL {:.4}, LCL {:.4}, sigma {:.4}\n",
                        chart.i_limits.center,
                        chart.i_limits.ucl,
                        chart.i_limits.lcl,
                        chart.i_limits.sigma
                    ));
                    out.push_str(&format!(
                        "  - violations: {} point(s) flagged\n",
                        chart.violations.len()
                    ));
                }
                _ => out.push_str(
                    "  - baseline chart rendered by kind (limits in the chart of record)\n",
                ),
            }
            out.push_str(&format!("- MSA: {}\n", measure.msa.verdict_line()));
            out.push_str(&format!(
                "- MSA PASS (machine-checked): {}\n",
                measure.msa.passed()
            ));
            out.push_str(&format!("- data provenance: {}\n", measure.data_provenance));
        }
        None => out.push_str("\n## Measure\n\n- (no Measure artifacts on the record yet)\n"),
    }
    // Analyze
    match &project.analyze {
        Some(analyze) => {
            out.push_str("\n## Analyze\n\n");
            out.push_str("- Pareto (deterministic sort, cumulative shares):\n");
            for row in &analyze.pareto.rows {
                out.push_str(&format!(
                    "  - {}: {:.4} ({:.1}% cumulative)\n",
                    row.label,
                    row.value,
                    row.cumulative_share * 100.0
                ));
            }
            for (category, causes) in &analyze.fishbone.categories {
                out.push_str(&format!("- fishbone {}: {}\n", category, causes.join("; ")));
            }
            if let Some(h) = &analyze.hypothesis {
                out.push_str(&format!(
                    "- hypothesis {}: statistic {:.4}, p {:.6} (alpha {:.2}, reject null = {})\n",
                    h.name, h.statistic, h.p_value, h.alpha, h.reject_null
                ));
            }
            for cause in &analyze.root_causes {
                out.push_str(&format!(
                    "- root cause: {} (evidence: {})\n",
                    cause.statement, cause.evidence
                ));
            }
        }
        None => out.push_str("\n## Analyze\n\n- (no Analyze artifacts on the record yet)\n"),
    }
    // Improve
    match &project.improve {
        Some(improve) => {
            out.push_str("\n## Improve\n\n");
            out.push_str(&format!(
                "- decision criteria: {}\n",
                improve
                    .selection
                    .criteria
                    .iter()
                    .map(|(c, w)| format!("{c} x{w}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
            for (name, total) in &improve.selection.ranking {
                out.push_str(&format!(
                    "  - solution {name}: weighted total {:.4}\n",
                    total
                ));
            }
            out.push_str(&format!("- selected: {}\n", improve.selection.selected));
            if let Some(pilot) = &improve.pilot {
                out.push_str(&format!("- pilot design: {}\n", pilot.design_label));
                for (term, estimate, p) in &pilot.significant_terms {
                    let p_line = p
                        .map(|p_val| format!("p {:.6}", p_val))
                        .unwrap_or_else(|| "p n/a (no error df)".to_string());
                    out.push_str("  - ");
                    out.push_str(&format!("{term}: effect {estimate:.4}, {p_line}\n"));
                }
                out.push_str(&format!("- chosen setting: {}\n", pilot.chosen_setting));
            } else {
                out.push_str("- pilot: (no pilot DOE recorded)\n");
            }
        }
        None => out.push_str("\n## Improve\n\n- (no Improve artifacts on the record yet)\n"),
    }
    // Control
    match &project.control {
        Some(control) => {
            out.push_str("\n## Control\n\n");
            for row in &control.control_plan {
                out.push_str(&format!(
                    "- control {}: {} -> {} (GRC task {})\n",
                    row.metric, row.method, row.reaction, row.grc_task
                ));
            }
            out.push_str(&format!(
                "- monitoring: {} chart on {} ({} violations)\n",
                control.monitoring.chart.kind_label(),
                control.monitoring.metric,
                control.monitoring.chart.violation_count()
            ));
            for rule in &control.ocap {
                out.push_str(&format!(
                    "- OCAP: on '{}' -> {}\n",
                    rule.trigger, rule.action
                ));
            }
        }
        None => out.push_str("\n## Control\n\n- (no Control artifacts on the record yet)\n"),
    }
    out.push_str(&format!(
        "\n## Transition record\n\n{}\n",
        project
            .history
            .iter()
            .map(|t| format!("- {} -> {} ({})", t.from, t.to, t.verified))
            .collect::<Vec<_>>()
            .join("\n")
    ));
    out
}

/// Render the DMADV golden report.
#[must_use]
pub fn render_dmadv(project: &DmadvProject) -> String {
    let mut out = String::new();
    out.push_str("# DMADV report — ");
    out.push_str(&project.name);
    out.push_str("\n\n");
    out.push_str(&format!("- phase: {}\n", project.phase.as_str()));
    match &project.define {
        Some(define) => {
            out.push_str("\n## Define\n\n");
            out.push_str(&format!("- opportunity: {}\n", define.opportunity));
            for row in &define.qfd {
                out.push_str(&format!(
                    "- requirement '{}' -> metric {} target {} (traced: {})\n",
                    row.requirement,
                    row.metric,
                    row.target,
                    row.traced_to.join(", ")
                ));
            }
            out.push_str(&format!(
                "- stakeholders: {}\n",
                define.stakeholders.join(", ")
            ));
            out.push_str(&format!(
                "- GRC linkage: client {} / process {}\n",
                define.grc.client_id, define.grc.process_id
            ));
        }
        None => out.push_str("\n## Define\n\n- (no Define record yet)\n"),
    }
    match &project.measure {
        Some(measure) => {
            out.push_str("\n## Measure\n\n");
            out.push_str(&format!(
                "- baseline: {} [{}] n={}\n",
                measure.baseline.metric,
                measure.baseline.unit,
                measure.baseline.values.len()
            ));
            out.push_str(&format!("- MSA: {}\n", measure.msa.verdict_line()));
        }
        None => out.push_str("\n## Measure\n\n- (no Measure record yet)\n"),
    }
    match &project.analyze {
        Some(analyze) => {
            out.push_str("\n## Analyze\n\n");
            for (concept, risk) in &analyze.concepts {
                out.push_str(&format!("- concept {}: {}\n", concept, risk));
            }
            out.push_str(&format!("- direction: {}\n", analyze.direction));
        }
        None => out.push_str("\n## Analyze\n\n- (no Analyze record yet)\n"),
    }
    match &project.design {
        Some(design) => {
            out.push_str("\n## Design\n\n");
            let total: f64 = design.scorecard.iter().map(|r| r.weight * r.score).sum();
            for row in &design.scorecard {
                out.push_str(&format!(
                    "- scorecard {}: weight {:.2} score {:.2} -> weighted {:.4}\n",
                    row.criterion,
                    row.weight,
                    row.score,
                    row.weight * row.score
                ));
            }
            out.push_str(&format!("- scorecard total (weighted): {:.4}\n", total));
            for t in &design.tolerances {
                out.push_str(&format!(
                    "- tolerance {}: {} ({})\n",
                    t.component, t.tolerance, t.reason
                ));
            }
        }
        None => out.push_str("\n## Design\n\n- (no Design record yet)\n"),
    }
    match &project.verify {
        Some(verify) => {
            out.push_str("\n## Verify\n\n");
            out.push_str(&format!(
                "- capability: Cp {:.4}, Cpk {:.4} (CI [{:.4}, {:.4}]), Pp {:.4}, Ppk {:.4}, sigma level {:.4}\n",
                verify.capability.cp,
                verify.capability.cpk,
                verify.capability.cpk_ci.0,
                verify.capability.cpk_ci.1,
                verify.capability.pp,
                verify.capability.ppk,
                verify.capability.sigma_level
            ));
            out.push_str(&format!(
                "- criterion: {} -> PASS {}\n",
                verify.criterion.as_str(),
                verify.criterion.passed(&verify.capability)
            ));
            out.push_str(&format!("- derivation: {}\n", verify.capability.derivation));
        }
        None => out.push_str("\n## Verify\n\n- (no Verify record yet)\n"),
    }
    out.push_str(&format!(
        "\n## Transition record\n\n{}\n",
        project
            .history
            .iter()
            .map(|t| format!("- {} -> {} ({})", t.from, t.to, t.verified))
            .collect::<Vec<_>>()
            .join("\n")
    ));
    out
}
