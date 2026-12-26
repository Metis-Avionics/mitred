//! The board artefact: one page per material exposure, in the
//! validated dictionary's common language, with engineering detail
//! beneath the decision rather than instead of it.
//!
//! Type enforcement, not editorial discipline:
//!
//! - [`BoardSection`] has private fields and exactly one
//!   constructor, [`build_board_section`], which computes the
//!   timeline and derives the calibration banner from the combined
//!   input calibration. There is no constructor, field, or
//!   deserialization path that produces a section without its
//!   banner — `BoardSection` deliberately does not implement
//!   `Deserialize`, so a bannerless section cannot be forged from
//!   JSON either.
//! - If any input is `Uncalibrated`, the banner says so in the
//!   dictionary's own terms (`[[uncalibrated]]`) and states the
//!   figures must not be quoted as loss estimates. If every input
//!   is `Calibrated`, the banner names the evidence. A `Refused`
//!   input never reaches the renderer: computation refuses first.
//! - Every figure in the markdown carries its calibration label
//!   (inline, or in its table column header where the banner above
//!   carries the full justification); every figure in the JSON
//!   carries a `calibration` field.
//! - Dictionary references `[[term-id]]` are emitted only for term
//!   ids that exist in `mitred-pdf` dictionary v1.0.0
//!   ([`KNOWN_DICTIONARY_TERMS`], pinned by test). Terms this
//!   artefact needs but the dictionary does not yet have are listed
//!   in [`PROPOSED_DICTIONARY_TERMS`] as a proposal for the
//!   dictionary's owner — they are written as plain words in the
//!   artefact, never as `[[...]]` references the PDF builder would
//!   (correctly) refuse.

use serde::Serialize;

use crate::BoardError;
use crate::calibration::CalibrationState;
use crate::model::{BindingConstraint, BoardInputs, BoardTimeline, compute_timeline};

/// Dictionary version these term ids were checked against
/// (`mitred-pdf` `DICTIONARY_VERSION`, read 2026-12-18). If the
/// dictionary moves, this list must be re-checked — the test that
/// scans rendered output against it will not catch dictionary-side
/// renames on its own.
pub const DICTIONARY_VERSION_CHECKED: &str = "1.0.0";

/// Every term id in `mitred-pdf` dictionary v1.0.0 (43 terms).
/// Rendered output may reference only these.
pub const KNOWN_DICTIONARY_TERMS: &[&str] = &[
    "finding",
    "candidate",
    "verified",
    "inconclusive",
    "privilege-escalation",
    "authorisation",
    "attack-surface",
    "severity",
    "residual",
    "regression-gate",
    "mitre-attack",
    "mitre-d3fend",
    "mitre-atlas",
    "capec",
    "cwe",
    "framework-id",
    "known-vulnerability",
    "posterior",
    "prior",
    "bayesian-eval-loop",
    "oracle",
    "golden-parity",
    "fixture",
    "evidence-reference",
    "provenance",
    "exposure",
    "expected-loss",
    "calibration",
    "uncalibrated",
    "company-size-scaling",
    "quantified-risk",
    "knowledge-ontology",
    "named-graph",
    "live-graph",
    "strangler-fig",
    "mitred-watch",
    "readout",
    "gnn",
    "capability-seam",
    "fail-closed",
    "grc-register",
    "control-objective",
    "sample",
];

/// Terms the board timeline needs that dictionary v1.0.0 does not
/// have. **Proposal only** — this crate does not edit `mitred-pdf`.
/// Each entry: `(proposed id, display term, draft plain definition)`
/// in the dictionary's house style, for its owner to adopt, amend,
/// or reject. Until adopted, the artefact uses these as plain words.
pub const PROPOSED_DICTIONARY_TERMS: &[(&str, &str, &str)] = &[
    (
        "execute-by-date",
        "Execute-by date",
        "The last date the board can choose to start mitigating an exposure without the expected cost of delay crossing the threshold the board itself set, or missing a stated deadline. It is derived from stated inputs, never picked.",
    ),
    (
        "cost-of-delay",
        "Cost of delay",
        "What waiting costs: the expected loss while the exposure stays fully open, plus the extra disruption of doing the same mitigation work in fewer days. Shown as a curve so the board can see the price of each week of deferral.",
    ),
    (
        "mitigation-trajectory",
        "Mitigation trajectory",
        "The planned pace of closing an exposure: how much is mitigated by each date. Fast closure means rushed-change disruption; slow closure means longer exposure. The trajectory is the pace that balances the two on stated assumptions.",
    ),
    (
        "disruption-cost",
        "Disruption cost (market impact)",
        "The operational cost of changing a system quickly: rushed releases, downtime windows, regression risk. It grows faster than the pace — doubling the speed more than doubles the disruption — which is why 'fix everything tomorrow' is rarely the cheapest safe option.",
    ),
    (
        "volatility",
        "Volatility (threat dynamics)",
        "How violently loss can arrive while an exposure is open, as opposed to its average rate. High volatility means a bad week can be far worse than the average week, which argues for closing exposure earlier even when the average looks tolerable.",
    ),
    (
        "hazard-rate",
        "Hazard rate",
        "The rate at which an open exposure turns into an incident, per day. A hazard rate of 0.01 per day means roughly a 26% chance of an incident over 30 days if nothing is done.",
    ),
    (
        "risk-aversion",
        "Risk aversion",
        "How much the board is willing to pay, in disruption and effort, to reduce the chance of a bad outcome rather than merely its average cost. It is a board preference, stated explicitly, not a measurement.",
    ),
];

/// A rendered board section. Private fields, one constructor, no
/// `Deserialize`: the calibration banner cannot be omitted.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BoardSection {
    /// The calibration banner. Always present; derived from the
    /// combined input calibration at construction.
    banner: String,
    /// Plain-language consequences of inaction, dictionary-referenced.
    consequences: Vec<String>,
    timeline: BoardTimeline,
}

/// Build the board section for one exposure: compute the timeline,
/// derive the banner and consequences. Refuses (typed) on any
/// invalid or refused input — there is no partial page.
pub fn build_board_section(inputs: &BoardInputs) -> Result<BoardSection, BoardError> {
    let timeline = compute_timeline(inputs)?;
    let banner = banner_for(&timeline.calibration);
    let mut consequences = consequences_for(&timeline);
    for note in &inputs.consequence_notes {
        validate_dictionary_refs(note)?;
        if note.trim().is_empty() {
            return Err(BoardError::InvalidText {
                field: "consequence_notes",
                reason: "notes must be non-empty".to_string(),
            });
        }
        consequences.push(note.trim().to_string());
    }
    Ok(BoardSection {
        banner,
        consequences,
        timeline,
    })
}

fn banner_for(calibration: &CalibrationState) -> String {
    match calibration {
        CalibrationState::Uncalibrated { reason } => format!(
            "> **[[uncalibrated]] — read this first.** Every figure on this page is \
             UNCALIBRATED ({reason}). Uncalibrated figures order the work and show the \
             shape of the decision; they must not be quoted to a board, insurer or \
             regulator as loss estimates. See [[calibration]]."
        ),
        CalibrationState::Calibrated { evidence } => format!(
            "> **[[calibration]]:** every figure on this page is CALIBRATED against \
             named evidence ({evidence})."
        ),
        // Unreachable: compute_timeline refuses refused inputs. The
        // arm exists so the banner derivation is total, fail-closed.
        CalibrationState::Refused { reason } => {
            format!("> **REFUSED ({reason}).** This page must not be used.")
        }
    }
}

fn money(currency_code: &str, value: f64, calibration: &CalibrationState) -> String {
    format!(
        "{} {} [{}]",
        currency_code,
        grouped(value),
        calibration.short_label()
    )
}

/// Thousands-grouped, deterministic: no decimals at or above 100,
/// two below. Negative values keep their sign.
fn grouped(value: f64) -> String {
    let sign = if value < 0.0 { "-" } else { "" };
    let abs = value.abs();
    let text = if abs == 0.0 {
        "0".to_string()
    } else if abs >= 100.0 {
        format!("{abs:.0}")
    } else {
        format!("{abs:.2}")
    };
    let (int_part, frac_part) = match text.split_once('.') {
        Some((i, f)) => (i.to_string(), Some(f.to_string())),
        None => (text, None),
    };
    let mut grouped_int = String::new();
    for (i, ch) in int_part.chars().enumerate() {
        if i > 0 && (int_part.len() - i) % 3 == 0 {
            grouped_int.push(',');
        }
        grouped_int.push(ch);
    }
    match frac_part {
        Some(frac) => format!("{sign}{grouped_int}.{frac}"),
        None => format!("{sign}{grouped_int}"),
    }
}

fn consequences_for(timeline: &BoardTimeline) -> Vec<String> {
    let inputs = &timeline.inputs;
    let cal = &timeline.calibration;
    let code = timeline.currency.code();
    let x = inputs.exposure.value;
    let h = inputs.hazard_per_day.value;
    let n = timeline.horizon_days;
    let p_incident = 1.0 - (-h * f64::from(n)).exp();
    let mut out = vec![format!(
        "If nothing is done over the next {n} days, the chance this [[exposure]] turns \
         into an incident is {:.1}% [{}], an [[expected-loss]] of {}. The exposure does \
         not decay on its own; it stays a [[residual]] until mitigated or formally accepted.",
        100.0 * p_incident,
        cal.short_label(),
        money(code, x * p_incident, cal),
    )];
    let execute_by = &timeline.execute_by;
    match execute_by.binding {
        BindingConstraint::CostThreshold => {
            let next = execute_by
                .delay_cost_next_day
                .expect("threshold binding implies a next day");
            out.push(format!(
                "Starting after {} crosses the board's own delay threshold: the cost of \
                 delay rises from {} to {} [{}], above the stated threshold of {}. Each \
                 further day of deferral costs more than the last — see the cost-of-delay \
                 curve below.",
                execute_by.date,
                money(code, execute_by.delay_cost_at_execute_by, cal),
                grouped(next),
                cal.short_label(),
                money(code, execute_by.threshold, cal),
            ));
        }
        BindingConstraint::Deadline => {
            let basis = timeline
                .deadline
                .as_ref()
                .map(|d| d.basis.as_str())
                .unwrap_or("stated deadline");
            out.push(format!(
                "Starting after {} leaves no execution day inside the stated deadline \
                 ({}; basis: {basis}). Missing that deadline is a compliance and \
                 governance consequence this model does not price in money — it is \
                 stated here so it is not silently traded away.",
                execute_by.date,
                timeline
                    .deadline_date
                    .map(|d| d.to_string())
                    .unwrap_or_default(),
            ));
        }
        BindingConstraint::Horizon => {
            out.push(format!(
                "Starting after {} leaves no execution day inside the planned {n}-day \
                 window. The cost of delay has not crossed the board threshold by then \
                 ({} against a threshold of {}), so the window — not the money — is \
                 what binds. Extending the window is a board decision that re-opens \
                 this derivation; it does not extend the execute-by date by itself.",
                execute_by.date,
                money(code, execute_by.delay_cost_at_execute_by, cal),
                money(code, execute_by.threshold, cal),
            ));
        }
    }
    if timeline.status != crate::model::FindingStatus::Verified {
        out.push(format!(
            "This [[finding]] is [[{}]]: the timeline prices the exposure as stated, \
             but the underlying flaw is not yet proven. Mitigating a candidate is \
             buying down a suspicion; verifying it first is the cheaper question \
             where verification is quick.",
            timeline.status.dictionary_term()
        ));
    }
    out
}

impl BoardSection {
    #[must_use]
    pub fn banner(&self) -> &str {
        &self.banner
    }

    #[must_use]
    pub fn consequences(&self) -> &[String] {
        &self.consequences
    }

    #[must_use]
    pub fn timeline(&self) -> &BoardTimeline {
        &self.timeline
    }

    /// The JSON artefact: banner, consequences, and the full
    /// timeline with a `calibration` field on every figure.
    pub fn to_json(&self) -> Result<String, BoardError> {
        serde_json::to_string_pretty(self).map_err(|e| BoardError::RenderRefused {
            reason: format!("JSON serialization failed: {e}"),
        })
    }

    /// The markdown board page: decision first, engineering beneath.
    #[must_use]
    pub fn to_markdown(&self) -> String {
        let t = &self.timeline;
        let inputs = &t.inputs;
        let cal = &t.calibration;
        let short = cal.short_label();
        let code = t.currency.code();
        let mut md = String::new();

        md.push_str(&format!("# {}\n\n", t.title));
        md.push_str(&format!(
            "**{}** · [[finding]] `{}` · status [[{}]] · start {} · window {} days\n\n",
            t.status.label(),
            t.exposure_id,
            t.status.dictionary_term(),
            t.start_date,
            t.horizon_days,
        ));
        // The banner: always present, directly under the headline.
        md.push_str(&self.banner);
        md.push_str("\n\n");

        // Decision box.
        md.push_str("## The decision\n\n");
        md.push_str(&format!(
            "- **Execute by {}** ({} days from start; binding constraint: {}) [{}]. \
             Starting on or before this date keeps the cost of delay within the \
             board's stated threshold of {}.\n",
            t.execute_by.date,
            t.execute_by.offset_days,
            t.execute_by.binding.label(),
            short,
            money(code, t.execute_by.threshold, cal),
        ));
        md.push_str(&format!(
            "- **[[exposure]] at stake:** {}.\n",
            money(code, inputs.exposure.value, cal)
        ));
        md.push_str(&format!(
            "- **Planned pace clears the exposure by {}** (day {} of {}), balancing \
             disruption cost against [[expected-loss]] accrual and volatility on the \
             stated inputs.\n",
            t.trajectory.cleared_date, t.trajectory.cleared_offset_days, t.horizon_days,
        ));
        if let (Some(deadline), Some(deadline_date)) = (&t.deadline, t.deadline_date) {
            md.push_str(&format!(
                "- **Stated deadline:** complete by {deadline_date} (basis: {}).\n",
                deadline.basis
            ));
        }
        md.push('\n');

        // Trajectory table (sampled to one page; full path in JSON).
        md.push_str("## Mitigation trajectory — the planned pace\n\n");
        md.push_str(
            "How much [[exposure]] remains open on each date if the plan is followed. \
             Mitigating faster raises disruption cost (rushed change); mitigating \
             slower leaves exposure open longer. This pace is the balance point on \
             the stated inputs.\n\n",
        );
        md.push_str(&format!(
            "| Date | Day | Remaining [{short}] | Remaining % [{short}] | Action |\n\
             |---|---:|---:|---:|---|\n"
        ));
        for point in sampled_trajectory(t) {
            md.push_str(&format!(
                "| {} | {} | {} {} | {:.1}% | {} |\n",
                point.date,
                point.offset_days,
                code,
                grouped(point.remaining_exposure),
                point.remaining_pct,
                point.action,
            ));
        }
        md.push('\n');

        // Cost of delay.
        md.push_str("## Cost of delay — the price of waiting\n\n");
        md.push_str(
            "Each row is the extra certainty-equivalent cost of starting that many \
             days late, against the same completion window: [[expected-loss]] while \
             fully exposed, plus the variance penalty, plus the disruption of \
             compressing the same work into fewer days. [[quantified-risk]] in the \
             board's own currency, not colours.\n\n",
        );
        md.push_str(&format!(
            "| Start deferred by | Start date | Cost of delay [{short}] |\n|---:|---|---:|\n"
        ));
        for point in sampled_delay(t) {
            let marker = if point.defer_days == t.execute_by.offset_days {
                " ← execute-by"
            } else {
                ""
            };
            md.push_str(&format!(
                "| {} {} | {} | {} {}{} |\n",
                point.defer_days,
                if point.defer_days == 1 { "day" } else { "days" },
                point.start_date,
                code,
                grouped(point.incremental_cost),
                marker,
            ));
        }
        md.push('\n');

        // Consequences.
        md.push_str("## Consequences of inaction\n\n");
        for consequence in &self.consequences {
            md.push_str(&format!("- {consequence}\n"));
        }
        md.push('\n');

        // What would change this advice.
        md.push_str("## What would change this advice\n\n");
        md.push_str(&format!(
            "| Scenario | Execute by [{short}] | Binding constraint |\n|---|---|---|\n"
        ));
        for row in &t.sensitivity {
            md.push_str(&format!(
                "| {} | {} (day {}) | {} |\n",
                row.scenario,
                row.execute_by_date,
                row.execute_by_offset_days,
                row.binding.label(),
            ));
        }
        md.push_str(
            "\nHigher volatility (threat dynamics) or a higher hazard rate pulls the \
             execute-by date earlier; lower values relax it. Calibrated inputs — \
             fitted against named evidence, see [[calibration]] — would replace the \
             banner above and could move every figure on this page. A different \
             stated deadline or board threshold re-derives the date from the same \
             curve; the date is never moved by assertion.\n\n",
        );

        // Engineering beneath: inputs, derivation, baselines.
        md.push_str("## Inputs and derivation (engineering detail)\n\n");
        md.push_str(
            "Almgren-Chriss optimal execution, repurposed: position is open \
             [[exposure]]; temporary impact is disruption cost of pace; permanent \
             impact is lasting disruption; volatility is threat dynamics over the \
             exposure window. Objective minimised over one-day steps: \
             Σ [η·n² + h·x + (λσ²/X)·x²] + (γ/2)·X², where x is remaining exposure, \
             n the amount mitigated that day, h the hazard rate, σ volatility, \
             λ risk aversion. Permanent impact (γ/2)·X² is schedule-independent: it \
             prices mitigating at all, not the pace. Cost of delay Δ(t) = \
             X·(1−e^(−ht)) + λσ²·X·t + J*(N−t) − J*(N); execute-by is the largest t \
             with Δ(t) within the stated threshold, capped by the window/deadline. \
             Every date is the caller-supplied start date plus a derived offset; \
             no clock is read. [[provenance]]: inputs below, exactly as stated.\n\n",
        );
        md.push_str("| Input | Value | [[calibration]] |\n|---|---:|---|\n");
        let rows: [(&str, String, &CalibrationState); 7] = [
            (
                "Exposure X",
                format!("{} {}", code, grouped(inputs.exposure.value)),
                &inputs.exposure.calibration,
            ),
            (
                "Hazard rate h (per day)",
                format!("{:.6}", inputs.hazard_per_day.value),
                &inputs.hazard_per_day.calibration,
            ),
            (
                "Volatility σ (per √day)",
                format!("{:.6}", inputs.volatility_per_sqrt_day.value),
                &inputs.volatility_per_sqrt_day.calibration,
            ),
            (
                "Risk aversion λ",
                format!("{:.6}", inputs.risk_aversion.value),
                &inputs.risk_aversion.calibration,
            ),
            (
                "Temporary impact η (per currency)",
                format!("{:.6e}", inputs.temporary_impact_eta.value),
                &inputs.temporary_impact_eta.calibration,
            ),
            (
                "Permanent impact γ (per currency)",
                format!("{:.6e}", inputs.permanent_impact_gamma.value),
                &inputs.permanent_impact_gamma.calibration,
            ),
            (
                "Board delay threshold",
                format!("{} {}", code, grouped(inputs.delay_threshold.value)),
                &inputs.delay_threshold.calibration,
            ),
        ];
        for (name, value, input_cal) in rows {
            md.push_str(&format!("| {name} | {value} | {} |\n", input_cal.label()));
        }
        md.push_str(&format!(
            "\nPlanned-pace cost decomposition [{short}]: disruption {} {}, \
             [[expected-loss]] accrual {} {}, variance penalty {} {}, permanent \
             impact {} {} — certainty-equivalent total {} {}. Baselines priced on \
             the same objective: mitigate everything on day 1, {} {}; hold until \
             the last day, {} {}.{}\n",
            code,
            grouped(t.trajectory.total_disruption),
            code,
            grouped(t.trajectory.total_expected_loss_accrual),
            code,
            grouped(t.trajectory.total_risk_penalty),
            code,
            grouped(t.trajectory.permanent_impact),
            code,
            grouped(t.trajectory.total_cost),
            code,
            grouped(t.trajectory.baseline_immediate_cost),
            code,
            grouped(t.trajectory.baseline_at_deadline_cost),
            if t.trajectory.beats_baselines {
                " The planned pace beats both baselines on the stated inputs."
            } else {
                " The planned pace does **not** strictly beat both baselines on the \
                 stated inputs: the schedule shape is [[inconclusive]] and the \
                 simpler baseline should be preferred until inputs improve."
            },
        ));
        md
    }
}

/// Trajectory rows for the one-page table: at most ~16 rows,
/// always including start, clearing day, and horizon. The full
/// daily path is in the JSON.
fn sampled_trajectory(t: &BoardTimeline) -> Vec<&crate::model::TrajectoryPoint> {
    let n = t.horizon_days;
    let step = (n / 14).max(1);
    let mut offsets: Vec<u32> = (0..=n).step_by(step as usize).collect();
    for required in [t.trajectory.cleared_offset_days, n] {
        if !offsets.contains(&required) {
            offsets.push(required);
        }
    }
    offsets.sort_unstable();
    offsets.dedup();
    offsets
        .into_iter()
        .map(|offset| &t.trajectory.points[offset as usize])
        .collect()
}

/// Cost-of-delay rows for the one-page table: fixed landmarks plus
/// the execute-by point and the window cap. Full curve in JSON.
fn sampled_delay(t: &BoardTimeline) -> Vec<&crate::model::CostOfDelayPoint> {
    let cap = t.cost_of_delay.len() as u32 - 1;
    let mut offsets: Vec<u32> = [0, 1, 3, 7, 14, 30, 60, 90, 180, 365]
        .into_iter()
        .filter(|&offset| offset <= cap)
        .collect();
    for required in [t.execute_by.offset_days, cap] {
        if !offsets.contains(&required) {
            offsets.push(required);
        }
    }
    offsets.sort_unstable();
    offsets.dedup();
    offsets
        .into_iter()
        .map(|offset| &t.cost_of_delay[offset as usize])
        .collect()
}

/// Every `[[term-id]]` reference in `text` must exist in the checked
/// dictionary version; an unknown reference is a typed refusal (the
/// same gate the `mitred-pdf` builder applies), never passed through
/// to break a downstream build.
pub fn validate_dictionary_refs(text: &str) -> Result<(), BoardError> {
    let mut rest = text;
    while let Some(start) = rest.find("[[") {
        let after = &rest[start + 2..];
        let Some(end) = after.find("]]") else {
            return Err(BoardError::InvalidText {
                field: "dictionary reference",
                reason: format!("unterminated [[ in {text:?}"),
            });
        };
        let term = &after[..end];
        if !KNOWN_DICTIONARY_TERMS.contains(&term) {
            return Err(BoardError::InvalidText {
                field: "dictionary reference",
                reason: format!(
                    "[[{term}]] is not in mitred-pdf dictionary v{DICTIONARY_VERSION_CHECKED}; \
                     proposed terms are listed in PROPOSED_DICTIONARY_TERMS, not emitted"
                ),
            });
        }
        rest = &after[end + 2..];
    }
    Ok(())
}
