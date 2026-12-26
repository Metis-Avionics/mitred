//! The I/O-validated report schema.
//!
//! [`ReportInput`] is plain data (JSON in, PDF out). Validation is
//! fail-closed and typed: a missing evidence reference, an unknown
//! glossary term, a status/posterior inconsistency, or a malformed
//! framework ID refuses the whole report rather than rendering a
//! document that overclaims. Two honesty rules are enforced by type,
//! not by convention:
//!
//! - A money figure only exists inside [`ExposureFigure`], which
//!   cannot be constructed (or deserialised) without a
//!   [`CalibrationState`]. There is no representation of "a number
//!   with no calibration label".
//! - [`FindingStatus::Verified`] requires a named verification
//!   reference; a verified finding with a low posterior is refused as
//!   inconsistent, because the two claims contradict each other.

use crate::ReportError;
use crate::dictionary;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Schema version this crate renders. Inputs pinning another version
/// are refused, not silently reinterpreted.
pub const SCHEMA_VERSION: &str = "mitred.report/v1";

/// Posterior at or above which a `Verified` status is consistent.
/// Below it, "verified" and the probability contradict each other.
pub const VERIFIED_POSTERIOR_FLOOR: f64 = 0.90;
/// An `Inconclusive` verdict with a posterior outside
/// `[INCONCLUSIVE_POSTERIOR_LOW, INCONCLUSIVE_POSTERIOR_HIGH]` is
/// refused: the evidence has in fact settled the question.
pub const INCONCLUSIVE_POSTERIOR_LOW: f64 = 0.05;
pub const INCONCLUSIVE_POSTERIOR_HIGH: f64 = 0.95;

/// Everything one report renders. Text fields may reference dictionary
/// terms as `[[term-id]]`; unknown ids refuse the build.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportInput {
    pub schema_version: String,
    /// True prints the SAMPLE banner, footer label and cover notice.
    pub sample: bool,
    pub client: Client,
    pub engagement: Engagement,
    /// Reporter credit block (name/title + GitHub handle), rendered
    /// on the cover. Optional for legacy inputs; when present both
    /// fields are validated non-empty and the handle format checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reporter: Option<Reporter>,
    pub provenance: Provenance,
    /// Executive-summary paragraphs (dictionary references allowed).
    pub executive_summary: Vec<String>,
    /// Board layer: the first thing a director reads (decisions and
    /// recommended actions before method). Required — a report
    /// without it is refused, so every generated report is
    /// board-first by construction (client feedback, 2026-12-18:
    /// "executive summary needs solution before the 'how'").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board: Option<BoardLayer>,
    /// Security-lead triage layer: the 90-second first pass for a
    /// security team lead, rendered before the board layer. Order is
    /// structural (finding, severity, reproduction, mechanism, fix,
    /// exposure, disclosure, caveats). Optional for legacy inputs;
    /// when present every element is obligatory, and the
    /// security-lead audience gate refuses a report without it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_lead: Option<SecurityLeadLayer>,
    /// Methodology sections, in order.
    pub methodology: Vec<Section>,
    pub findings: Vec<Finding>,
    /// Quantified-exposure section; `None` renders an explicit
    /// "not quantified" statement, never a silent omission.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exposure: Option<ExposureSection>,
    /// Verification & honesty paragraphs.
    pub verification: Vec<String>,
    /// Optional worked example: a hypothetical scenario (board
    /// question, execution timeline, cost of delay, consequences of
    /// inaction) worked through with stated assumptions. Always
    /// illustrative; the honesty label is mandatory and validated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worked_example: Option<WorkedExample>,
    /// Estimate provenance records from the self-healing estimation
    /// loop (escalation rounds, triangulation divergences,
    /// calibration state). Rendered in Annex C only — the board
    /// layer carries the decision in executive language, technique
    /// names never reach it. Empty renders nothing, so existing
    /// reports are byte-identical.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub estimate_provenance: Vec<EstimateProvenanceRecord>,
    /// References / evidence index lines.
    pub references: Vec<String>,
}

/// The board layer: pages 1–2 of the report, in director language.
/// Solution before how — verdict, recommended actions ranked by
/// expected loss (or stated ranking basis where money is not
/// defensibly quantified), cost of delay, consequences of inaction,
/// and what is already fixed versus still open, with honesty labels
/// preserved. Technical substantiation follows as annexes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoardLayer {
    /// One paragraph a director understands: what was found, what it
    /// means, what is being asked. Dictionary references allowed.
    pub verdict: String,
    /// Recommended actions, in rank order (rank 1 first). Where
    /// every action carries an expected-loss figure in one currency,
    /// validation enforces non-increasing order.
    pub actions: Vec<BoardAction>,
    /// Cost of delay in money and time, calibration explicit. A
    /// statement is required even when no figure is defensible:
    /// silence about delay is not an option.
    pub delay: BoardDelay,
    /// Consequences of inaction, one per entry, plainly stated.
    pub consequences_of_inaction: Vec<String>,
    /// What is already fixed, stated as done with its evidence shape.
    #[serde(default)]
    pub already_fixed: Vec<String>,
    /// What remains candidate, inconclusive or residual. Honesty
    /// labels are part of the text and are never buried.
    #[serde(default)]
    pub still_open: Vec<String>,
}

/// The security-lead triage layer (Leo, 2026-12-19): what a
/// security team lead needs in a 90-second first pass, in triage
/// order. Framework IDs are native language at this altitude and
/// belong here; board budget language does not lead.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityLeadLayer {
    /// The finding, one or two sentences, with its ID.
    pub finding: String,
    /// Severity with CVSS score/vector argued, not just asserted.
    pub severity: String,
    /// Reproduction conditions, one per entry.
    pub reproduction: Vec<String>,
    /// Mechanism: why it breaks, named from evidence.
    pub mechanism: String,
    /// Fix direction, including interim containment.
    pub fix_direction: String,
    /// Exposure and cost of delay, calibration labelled.
    pub exposure: String,
    /// Disclosure timeline and credit requested.
    pub disclosure: String,
    /// Caveats declared up front, one per entry.
    pub caveats: Vec<String>,
}

/// One recommended action, written as a decision: the solution
/// first, the evidence beneath it in the annexes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoardAction {
    /// Decision-shaped title ("Merge the verified fixes", not
    /// "IP access bypass analysis").
    pub title: String,
    /// The decision being recommended, in one or two sentences.
    pub decision: String,
    /// Accountable owner (role is enough; a name is better).
    pub owner: String,
    /// ISO date `YYYY-MM-DD` by which to execute.
    pub execute_by: String,
    /// How the execute-by date was derived. A date without a basis
    /// is refused.
    pub execute_by_basis: String,
    /// Expected loss this action removes, calibration welded on.
    /// `None` where no defensible figure exists; the ranking basis
    /// must then say what the order rests on instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_loss: Option<ExposureFigure>,
    /// Why this action sits at this rank.
    pub ranking_basis: String,
    /// Findings this action settles or advances; must exist.
    pub finding_ids: Vec<String>,
}

/// Cost of delay for the board layer. Figures are optional because
/// an unmeasured delay must not be priced by invention; the plain
/// statement is mandatory either way.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoardDelay {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per_week: Option<ExposureFigure>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per_month: Option<ExposureFigure>,
    /// Plain-language statement of what waiting costs, including
    /// "not quantified" honesty where that is the truth.
    pub statement: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Client {
    /// Who the report is about. For the sample this is the author's
    /// own product; no third-party client is implied.
    pub name: String,
    pub descriptor: String,
}

/// Reporter credit: who found and reported the issue, as they wish
/// to be credited, plus their GitHub handle for the public record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reporter {
    /// Credit line, e.g. "Rayan Aliane, CTO @ DeGoyle, Quantitative
    /// Cybersecurity Risk Engineer".
    pub credit: String,
    /// GitHub handle without the @, e.g. "RAliane-REBORN".
    pub github_handle: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Engagement {
    pub title: String,
    /// ISO date `YYYY-MM-DD`; the renderer reads no clock.
    pub date: String,
    pub reference: String,
    pub scope: String,
    /// Issuing organisation, printed in the header.
    pub issuer: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    /// Caller-supplied generation date/instant string.
    pub generated_at: String,
    pub tool: String,
    /// Version pins by name (sorted map: deterministic).
    #[serde(default)]
    pub versions: BTreeMap<String, String>,
    /// Named sources the facts came from. Must be non-empty: a report
    /// without provenance is refused.
    pub sources: Vec<String>,
}

/// One estimate's provenance from the self-healing estimation loop:
/// the best-effort number, its interval, labelled confidence,
/// calibration state, escalation evidence and named divergences.
/// Plain data mirroring `mitred-mc`'s `EstimateProvenance` (no
/// sibling dependency); validation refuses unlabelled records, so a
/// bare "inconclusive" cannot be represented — an inconclusive
/// estimate arrives as a value with BEST_EFFORT_INCONCLUSIVE
/// confidence, its rounds, and what would settle it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EstimateProvenanceRecord {
    pub quantity: String,
    pub value: f64,
    pub unit: String,
    pub ci95_low: f64,
    pub ci95_high: f64,
    /// CONVERGED or BEST_EFFORT_INCONCLUSIVE (validated).
    pub confidence: String,
    /// Calibration label with justification, e.g.
    /// "UNCALIBRATED — frequency inputs asserted, no settled
    /// outcomes yet". Escalation and cross-engine agreement never
    /// raise this; only settled outcomes do.
    pub calibration: String,
    /// Engines that priced the quantity (annex vocabulary; never
    /// printed in the board layer).
    pub engines: Vec<String>,
    /// Escalation evidence lines (round, paths, verdict).
    #[serde(default)]
    pub escalation: Vec<String>,
    /// Named cross-engine divergences with owning engine.
    #[serde(default)]
    pub divergences: Vec<DivergenceRecord>,
    /// What empirical evidence would settle this estimate.
    pub settles_with: String,
}

/// A named cross-engine divergence: a finding with an owning engine
/// whose figure stands. Never averaged into a blended number.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DivergenceRecord {
    pub name: String,
    pub owning_engine: String,
    pub owner_value: f64,
    pub challenger_engine: String,
    pub challenger_value: f64,
    /// Larger / smaller; must exceed 1 (validated).
    pub ratio: f64,
    pub explanation: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Section {
    pub heading: String,
    pub paragraphs: Vec<String>,
    #[serde(default)]
    pub bullets: Vec<String>,
}

/// Verification status of a finding. `Candidate` is the default state
/// of recorded suspicions; only a direct check promotes to `Verified`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FindingStatus {
    Candidate,
    Verified,
    Inconclusive,
}

impl FindingStatus {
    pub fn label(self) -> &'static str {
        match self {
            FindingStatus::Candidate => "CANDIDATE — UNVERIFIED",
            FindingStatus::Verified => "VERIFIED",
            FindingStatus::Inconclusive => "INCONCLUSIVE",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Informational,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Critical => "Critical",
            Severity::High => "High",
            Severity::Medium => "Medium",
            Severity::Low => "Low",
            Severity::Informational => "Informational",
        }
    }
}

/// Framework catalogue IDs for a finding, verbatim. For a verified
/// finding above informational severity every list is obligatory
/// (Leo, 2026-12-19: framework mapping and defence are not optional —
/// an agent that finds something logs it where relevant, fail-closed
/// rather than fail-open). ATLAS alone may be satisfied by an
/// explicit not-applicable reason instead of IDs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrameworkIds {
    #[serde(default)]
    pub attack: Vec<String>,
    #[serde(default)]
    pub d3fend: Vec<String>,
    #[serde(default)]
    pub atlas: Vec<String>,
    /// Why ATLAS does not apply (no AI/ML surface). Required when
    /// `atlas` is empty on a verified finding; empty/whitespace is
    /// refused — not-applicable must be argued, not asserted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub atlas_not_applicable_reason: Option<String>,
    #[serde(default)]
    pub capec: Vec<String>,
    #[serde(default)]
    pub cwe: Vec<String>,
}

/// How the attack surface is defended, per verified finding.
/// Obligatory above informational severity: detection, prevention,
/// mitigation/containment, recovery and validation, each non-empty.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefenceSection {
    #[serde(default)]
    pub detection: Vec<String>,
    #[serde(default)]
    pub prevention: Vec<String>,
    #[serde(default)]
    pub mitigation: Vec<String>,
    #[serde(default)]
    pub recovery: Vec<String>,
    #[serde(default)]
    pub validation: Vec<String>,
}

/// Calibration state of a figure, mirroring mitred-hybrid discipline.
/// `Calibrated` demands named evidence; `Refused` figures are never
/// printed as numbers (the build refuses).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum CalibrationState {
    Calibrated { evidence: String },
    Uncalibrated { reason: String },
    Refused { reason: String },
}

impl CalibrationState {
    /// The label printed adjacent to every figure.
    pub fn label(&self) -> String {
        match self {
            CalibrationState::Calibrated { evidence } => {
                format!("CALIBRATED (evidence: {evidence})")
            }
            CalibrationState::Uncalibrated { reason } => {
                format!("UNCALIBRATED — {reason}")
            }
            CalibrationState::Refused { reason } => format!("REFUSED — {reason}"),
        }
    }

    fn validate(&self, field: &str) -> Result<(), ReportError> {
        let text = match self {
            CalibrationState::Calibrated { evidence } => evidence,
            CalibrationState::Uncalibrated { reason } => reason,
            CalibrationState::Refused { reason } => reason,
        };
        if text.trim().is_empty() {
            return Err(ReportError::InvalidInput {
                field: field.to_string(),
                reason: "calibration state carries an empty justification; \
                         an unlabelled figure is not representable"
                    .to_string(),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Currency {
    EUR,
    USD,
    GBP,
    SGD,
}

impl Currency {
    pub fn code(self) -> &'static str {
        match self {
            Currency::EUR => "EUR",
            Currency::USD => "USD",
            Currency::GBP => "GBP",
            Currency::SGD => "SGD",
        }
    }
}

/// A money figure with its calibration state welded on. The amount
/// has no existence outside this struct, so an unlabelled figure
/// cannot reach the page.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExposureFigure {
    pub amount: f64,
    pub currency: Currency,
    /// What the figure represents and how it was derived.
    pub basis: String,
    pub calibration: CalibrationState,
    /// Uncertainty interval [low, high] around `amount`. Obligatory
    /// (Leo, 2026-12-19): a financial quantity without an interval is
    /// refused — a point estimate with no spread is false precision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval: Option<(f64, f64)>,
    /// Where the number came from: engine, inputs, run. Obligatory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<String>,
    /// Named assumptions. Obligatory for assumption-driven
    /// (uncalibrated) quantities; each entry names one assumption.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assumptions: Vec<String>,
}

impl ExposureFigure {
    /// Printed form: amount and calibration label, always together.
    pub fn render(&self) -> String {
        format!(
            "{} {} [{}]",
            self.currency.code(),
            format_amount(self.amount),
            self.calibration.label()
        )
    }
}

/// Deterministic thousands-separated amount, no decimals for whole
/// amounts, two decimals otherwise.
pub fn format_amount(amount: f64) -> String {
    let negative = amount < 0.0;
    let abs = amount.abs();
    let whole = abs.trunc() as u64;
    let cents = ((abs - whole as f64) * 100.0).round() as u64;
    let (whole, cents) = if cents == 100 {
        (whole + 1, 0)
    } else {
        (whole, cents)
    };
    let digits = whole.to_string();
    let mut grouped = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            grouped.push(',');
        }
        grouped.push(c);
    }
    let sign = if negative { "-" } else { "" };
    if cents == 0 {
        format!("{sign}{grouped}")
    } else {
        format!("{sign}{grouped}.{cents:02}")
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub id: String,
    pub title: String,
    pub status: FindingStatus,
    pub severity: Severity,
    /// Plain-language summary; dictionary references allowed and
    /// expected for every technical term used.
    pub plain_summary: String,
    /// Technical detail for engineering readers.
    pub detail: String,
    pub framework_ids: FrameworkIds,
    /// Defence guidance. Required (all five categories non-empty)
    /// for verified findings above informational severity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub defence: Option<DefenceSection>,
    /// Posterior probability the candidate is real, in the open
    /// interval (0, 1). `None` renders "not quantified".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub posterior: Option<f64>,
    /// Basis/calibration note for the posterior, required with it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub posterior_basis: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exposure: Option<ExposureFigure>,
    /// Known-vulnerability reference (CVE/KEV) or an explicit
    /// "none recorded" statement. Required: silence is not an option.
    pub vulnerability_reference: String,
    /// Named evidence. Must be non-empty.
    pub evidence_refs: Vec<String>,
    /// Required iff status is Verified: the check that proved it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_reference: Option<String>,
    /// Dictionary term ids this finding relies on (validated).
    #[serde(default)]
    pub glossary_terms: Vec<String>,
    pub recommendation: String,
}

/// One company-size band row of the illustrative scaling table.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SizeBandRow {
    pub band: String,
    pub headcount: String,
    pub multiplier: f64,
    pub figure: ExposureFigure,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExposureSection {
    pub paragraphs: Vec<String>,
    /// Headline expected-loss figure (calibration label welded on).
    pub headline: ExposureFigure,
    /// How the headline was derived, in words and arithmetic.
    pub derivation: String,
    #[serde(default)]
    pub size_bands: Vec<SizeBandRow>,
}

/// One independent record in a worked-example scenario: who says
/// what, and what it means. The disagreement between records is
/// usually the finding.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub source: String,
    pub record: String,
    pub meaning: String,
}

/// One labelled component of a worked example's exposure build-up.
/// Components must sum to the headline figure (validated), so the
/// build-up cannot quietly disagree with the number it explains.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExposureComponent {
    pub label: String,
    pub figure: ExposureFigure,
}

/// One point on a mitigation trajectory: exposure still open on a
/// stated date.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrajectoryPoint {
    pub day_offset: u32,
    /// ISO date `YYYY-MM-DD`.
    pub date: String,
    pub remaining: ExposureFigure,
    /// Percentage of the exposure mitigated by this date, 0..=100.
    pub mitigated_percent: f64,
}

/// One point on a cost-of-delay curve. The three components must
/// sum to the total (validated, rounding tolerance): expected loss
/// while fully exposed, variance (risk) penalty while fully
/// exposed, and compression cost of doing the same work in fewer
/// days. Every component is an [`ExposureFigure`], so every number
/// carries its calibration state in the data even where a table
/// header carries the printed label for the column.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelayPoint {
    pub day_offset: u32,
    /// ISO date `YYYY-MM-DD` (start date plus `day_offset`).
    pub date: String,
    pub total: ExposureFigure,
    pub expected_loss: ExposureFigure,
    pub variance_penalty: ExposureFigure,
    pub compression: ExposureFigure,
    /// Chance an incident has arrived by this date at the stated
    /// hazard rate, as a percentage 0..=100.
    pub incident_probability_percent: f64,
}

/// The execution-timeline summary of a worked example: stated
/// inputs, the mitigation trajectory, the execute-by date and the
/// cost-of-delay curve. Figures arrive as plain input data with
/// provenance (today: computed for the sample from stated
/// illustrative inputs; when mitred-board is integrated its output
/// maps into this shape at the call site).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimelineSummary {
    /// ISO date the timeline starts from.
    pub start_date: String,
    /// Mitigation window in days (the execution horizon).
    pub horizon_days: u32,
    /// ISO date by which mitigation must start.
    pub execute_by_date: String,
    /// How the execute-by date was derived (threshold, binding
    /// constraint). A date without a derivation is refused.
    pub execute_by_basis: String,
    /// ISO date the trajectory clears the exposure, if started on
    /// the start date.
    pub clears_by_date: String,
    /// Stated model inputs as (name, value-with-basis) pairs.
    pub inputs: Vec<(String, String)>,
    pub trajectory: Vec<TrajectoryPoint>,
    pub delay_points: Vec<DelayPoint>,
}

/// A worked example: a hypothetical scenario answering a board
/// question ("what if we do nothing for a month?") in dictionary
/// language, tied to a finding entry, with quantified exposure, an
/// execution timeline and stated consequences of inaction. It is
/// illustrative by construction: `honesty_label` must say so, and
/// validation refuses a worked example that does not.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkedExample {
    pub title: String,
    /// Mandatory honesty label; must contain "ILLUSTRATIVE".
    pub honesty_label: String,
    /// The board question this example answers.
    pub board_question: String,
    /// The finding entry this example works through; must name a
    /// finding in the same report.
    pub finding_id: String,
    /// Scenario paragraphs (dictionary references allowed).
    pub scenario: Vec<String>,
    /// The independent records that disagree, where applicable.
    #[serde(default)]
    pub observations: Vec<Observation>,
    /// Why this failure mode matters, in common language.
    pub boundary_failure: String,
    /// Exposure build-up; components sum to the headline.
    pub exposure_components: Vec<ExposureComponent>,
    pub exposure_headline: ExposureFigure,
    /// How the headline and timeline figures were derived.
    pub derivation: String,
    pub timeline: TimelineSummary,
    /// Consequences of inaction, one per entry.
    pub consequences: Vec<String>,
    /// The decision the example supports.
    pub decision: String,
}

fn non_empty(field: &str, value: &str) -> Result<(), ReportError> {
    if value.trim().is_empty() {
        return Err(ReportError::InvalidInput {
            field: field.to_string(),
            reason: "required text is empty".to_string(),
        });
    }
    Ok(())
}

fn valid_date(value: &str) -> bool {
    let parts: Vec<&str> = value.split('-').collect();
    if parts.len() != 3 {
        return false;
    }
    let (y, m, d) = (parts[0], parts[1], parts[2]);
    y.len() == 4
        && m.len() == 2
        && d.len() == 2
        && y.bytes().all(|b| b.is_ascii_digit())
        && m.parse::<u32>().is_ok_and(|m| (1..=12).contains(&m))
        && d.parse::<u32>().is_ok_and(|d| (1..=31).contains(&d))
}

fn framework_id_ok(kind: &str, id: &str) -> bool {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    match kind {
        "cwe" => id.strip_prefix("CWE-").is_some_and(digits),
        "capec" => id.strip_prefix("CAPEC-").is_some_and(digits),
        "attack" => {
            // T1068 or T1059.001; TA0004 (tactic) also accepted.
            let body = id.strip_prefix('T').unwrap_or("");
            let body = body.strip_prefix('A').unwrap_or(body);
            match body.split_once('.') {
                Some((a, b)) => a.len() == 4 && digits(a) && b.len() == 3 && digits(b),
                None => body.len() == 4 && digits(body),
            }
        }
        "atlas" => {
            // AML.T0051 / AML.TA0001 shapes.
            let Some(rest) = id.strip_prefix("AML.") else {
                return false;
            };
            framework_id_ok("attack", rest)
        }
        "d3fend" => {
            // D3-XXX catalogue shape (letters/digits after the prefix).
            id.strip_prefix("D3-").is_some_and(|rest| {
                !rest.is_empty()
                    && rest
                        .chars()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
            })
        }
        _ => false,
    }
}

fn validate_figure(field: &str, figure: &ExposureFigure) -> Result<(), ReportError> {
    if !figure.amount.is_finite() || figure.amount < 0.0 {
        return Err(ReportError::InvalidInput {
            field: field.to_string(),
            reason: format!(
                "amount {} is not a finite non-negative figure",
                figure.amount
            ),
        });
    }
    non_empty(field, &figure.basis)?;
    figure.calibration.validate(field)?;
    // Fail-closed on uncalibrated numbers (Leo, 2026-12-19): every
    // financial quantity carries per-quantity calibration state +
    // interval + provenance, or the render is refused typed.
    match figure.interval {
        None => {
            return Err(ReportError::InvalidInput {
                field: field.to_string(),
                reason: "financial quantity without an uncertainty interval \
                         is refused; state [low, high] around the amount"
                    .to_string(),
            });
        }
        Some((low, high)) => {
            if !low.is_finite() || !high.is_finite() || low < 0.0 || high < low {
                return Err(ReportError::InvalidInput {
                    field: field.to_string(),
                    reason: format!(
                        "interval [{low}, {high}] is not a finite ordered non-negative range"
                    ),
                });
            }
            if figure.amount < low || figure.amount > high {
                return Err(ReportError::InvalidInput {
                    field: field.to_string(),
                    reason: format!(
                        "amount {} lies outside its stated interval [{low}, {high}]",
                        figure.amount
                    ),
                });
            }
        }
    }
    match &figure.provenance {
        Some(p) if !p.trim().is_empty() => {}
        _ => {
            return Err(ReportError::InvalidInput {
                field: field.to_string(),
                reason: "financial quantity without provenance is refused; \
                         name the engine, inputs and run that produced it"
                    .to_string(),
            });
        }
    }
    if let CalibrationState::Uncalibrated { reason } = &figure.calibration {
        // Blanket labels refused: the reason must be per-quantity,
        // naming which component is assumption-driven and why. A
        // generic stamp applied to evidence-backed quantities hides
        // what is actually known.
        const BLANKET: &[&str] = &[
            "illustrative structured estimate",
            "illustrative placeholder",
            "not fitted to loss data",
            "not fitted to deployment loss data",
            "not fitted to installation loss data",
        ];
        let lower = reason.to_lowercase();
        let per_quantity = lower.contains("component")
            || lower.contains("assumption")
            || lower.contains("argued")
            || lower.contains("evidence");
        if BLANKET.iter().any(|b| lower.contains(b)) && !per_quantity {
            return Err(ReportError::InvalidInput {
                field: field.to_string(),
                reason: "blanket UNCALIBRATED label refused; state the \
                         per-quantity calibration state — which component \
                         is evidence-backed, which is assumption-driven"
                    .to_string(),
            });
        }
        if figure.assumptions.is_empty() || figure.assumptions.iter().any(|a| a.trim().is_empty()) {
            return Err(ReportError::InvalidInput {
                field: field.to_string(),
                reason: "assumption-driven quantity must name its assumptions; \
                         an uncalibrated figure with unnamed assumptions is refused"
                    .to_string(),
            });
        }
    }
    if let CalibrationState::Refused { reason } = &figure.calibration {
        return Err(ReportError::RefusedFigure {
            field: field.to_string(),
            reason: reason.clone(),
        });
    }
    Ok(())
}

/// Validate one estimate-provenance record: labelled confidence and
/// calibration are mandatory, divergences are named with an owning
/// engine, and no figure is non-finite. A bare "inconclusive" with
/// no number, interval or remedy is not representable.
fn validate_estimate_provenance(record: &EstimateProvenanceRecord) -> Result<(), ReportError> {
    let field = "estimate_provenance";
    non_empty(field, &record.quantity)?;
    non_empty(field, &record.unit)?;
    non_empty(field, &record.calibration)?;
    non_empty(field, &record.settles_with)?;
    if !matches!(
        record.confidence.as_str(),
        "CONVERGED" | "BEST_EFFORT_INCONCLUSIVE"
    ) {
        return Err(ReportError::InvalidInput {
            field: field.to_string(),
            reason: format!(
                "confidence {:?} is not a labelled confidence (CONVERGED or BEST_EFFORT_INCONCLUSIVE); a bare inconclusive is refused",
                record.confidence
            ),
        });
    }
    for (name, value) in [
        ("value", record.value),
        ("ci95_low", record.ci95_low),
        ("ci95_high", record.ci95_high),
    ] {
        if !value.is_finite() {
            return Err(ReportError::InvalidInput {
                field: field.to_string(),
                reason: format!("{name} {value} is not finite"),
            });
        }
    }
    if record.ci95_high < record.ci95_low {
        return Err(ReportError::InvalidInput {
            field: field.to_string(),
            reason: "ci95_high below ci95_low".to_string(),
        });
    }
    if record.engines.is_empty() || record.engines.iter().any(|e| e.trim().is_empty()) {
        return Err(ReportError::MissingReference {
            field: "estimate_provenance.engines".to_string(),
        });
    }
    for d in &record.divergences {
        non_empty(field, &d.name)?;
        non_empty(field, &d.owning_engine)?;
        non_empty(field, &d.challenger_engine)?;
        non_empty(field, &d.explanation)?;
        if !d.ratio.is_finite() || d.ratio <= 1.0 {
            return Err(ReportError::InvalidInput {
                field: field.to_string(),
                reason: format!(
                    "divergence {} ratio {} must be finite and > 1",
                    d.name, d.ratio
                ),
            });
        }
        if !d.owner_value.is_finite() || !d.challenger_value.is_finite() {
            return Err(ReportError::InvalidInput {
                field: field.to_string(),
                reason: format!("divergence {} carries a non-finite figure", d.name),
            });
        }
    }
    Ok(())
}

/// Validate a whole report input, collecting the dictionary terms it
/// uses (for the glossary appendix) as a side product. Any refusal is
/// typed and names the offending field/finding.
pub fn validate(input: &ReportInput) -> Result<BTreeSet<String>, ReportError> {
    dictionary::validate_dictionary()?;
    if input.schema_version != SCHEMA_VERSION {
        return Err(ReportError::InvalidInput {
            field: "schema_version".to_string(),
            reason: format!(
                "expected {SCHEMA_VERSION:?}, got {:?}; refusing to reinterpret",
                input.schema_version
            ),
        });
    }
    non_empty("client.name", &input.client.name)?;
    non_empty("client.descriptor", &input.client.descriptor)?;
    non_empty("engagement.title", &input.engagement.title)?;
    non_empty("engagement.reference", &input.engagement.reference)?;
    non_empty("engagement.scope", &input.engagement.scope)?;
    non_empty("engagement.issuer", &input.engagement.issuer)?;
    if let Some(reporter) = &input.reporter {
        non_empty("reporter.credit", &reporter.credit)?;
        non_empty("reporter.github_handle", &reporter.github_handle)?;
        let handle = reporter.github_handle.trim();
        if handle.starts_with('@')
            || handle.len() > 39
            || !handle
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
            || handle.starts_with('-')
            || handle.ends_with('-')
        {
            return Err(ReportError::InvalidInput {
                field: "reporter.github_handle".to_string(),
                reason: format!("{handle:?} is not a valid GitHub handle"),
            });
        }
    }
    if !valid_date(&input.engagement.date) {
        return Err(ReportError::InvalidInput {
            field: "engagement.date".to_string(),
            reason: format!("{:?} is not a YYYY-MM-DD date", input.engagement.date),
        });
    }
    non_empty("provenance.generated_at", &input.provenance.generated_at)?;
    non_empty("provenance.tool", &input.provenance.tool)?;
    if input.provenance.sources.is_empty()
        || input.provenance.sources.iter().any(|s| s.trim().is_empty())
    {
        return Err(ReportError::MissingReference {
            field: "provenance.sources".to_string(),
        });
    }
    if input.executive_summary.is_empty() {
        return Err(ReportError::InvalidInput {
            field: "executive_summary".to_string(),
            reason: "a report without an executive summary is refused".to_string(),
        });
    }
    if input.findings.is_empty() {
        return Err(ReportError::InvalidInput {
            field: "findings".to_string(),
            reason: "a report with no findings section content is refused; \
                     record 'none' as an explicit finding instead"
                .to_string(),
        });
    }
    if input.references.is_empty() {
        return Err(ReportError::MissingReference {
            field: "references".to_string(),
        });
    }
    for record in &input.estimate_provenance {
        validate_estimate_provenance(record)?;
    }

    // Dictionary references across every text field.
    let mut used_terms = BTreeSet::new();
    fn scan(text: &str, used_terms: &mut BTreeSet<String>) -> Result<(), ReportError> {
        for id in dictionary::extract_references(text)? {
            if dictionary::lookup(&id).is_none() {
                return Err(ReportError::UnknownTerm { id });
            }
            used_terms.insert(id);
        }
        Ok(())
    }
    for p in &input.executive_summary {
        scan(p, &mut used_terms)?;
    }
    for s in &input.methodology {
        non_empty("methodology.heading", &s.heading)?;
        for p in s.paragraphs.iter().chain(&s.bullets) {
            scan(p, &mut used_terms)?;
        }
    }
    for p in &input.verification {
        scan(p, &mut used_terms)?;
    }
    if let Some(exposure) = &input.exposure {
        for p in &exposure.paragraphs {
            scan(p, &mut used_terms)?;
        }
        scan(&exposure.derivation, &mut used_terms)?;
        validate_figure("exposure.headline", &exposure.headline)?;
        for row in &exposure.size_bands {
            non_empty("exposure.size_bands.band", &row.band)?;
            if !row.multiplier.is_finite() || row.multiplier <= 0.0 {
                return Err(ReportError::InvalidInput {
                    field: "exposure.size_bands.multiplier".to_string(),
                    reason: format!("multiplier {} is not positive and finite", row.multiplier),
                });
            }
            validate_figure("exposure.size_bands.figure", &row.figure)?;
        }
    }

    let mut finding_ids = BTreeSet::new();
    for f in &input.findings {
        non_empty("finding.id", &f.id)?;
        if !finding_ids.insert(f.id.clone()) {
            return Err(ReportError::InvalidInput {
                field: "finding.id".to_string(),
                reason: format!("duplicate finding id {:?}", f.id),
            });
        }
        non_empty("finding.title", &f.title)?;
        non_empty("finding.plain_summary", &f.plain_summary)?;
        non_empty("finding.detail", &f.detail)?;
        non_empty("finding.recommendation", &f.recommendation)?;
        non_empty(
            "finding.vulnerability_reference",
            &f.vulnerability_reference,
        )?;
        if f.evidence_refs.is_empty() || f.evidence_refs.iter().any(|e| e.trim().is_empty()) {
            return Err(ReportError::MissingReference {
                field: format!("finding {:?} evidence_refs", f.id),
            });
        }
        for id in &f.glossary_terms {
            if dictionary::lookup(id).is_none() {
                return Err(ReportError::UnknownTerm { id: id.clone() });
            }
            used_terms.insert(id.clone());
        }
        scan(&f.plain_summary, &mut used_terms)?;
        scan(&f.detail, &mut used_terms)?;
        scan(&f.recommendation, &mut used_terms)?;

        for (kind, ids) in [
            ("attack", &f.framework_ids.attack),
            ("d3fend", &f.framework_ids.d3fend),
            ("atlas", &f.framework_ids.atlas),
            ("capec", &f.framework_ids.capec),
            ("cwe", &f.framework_ids.cwe),
        ] {
            for id in ids {
                if !framework_id_ok(kind, id) {
                    return Err(ReportError::InvalidInput {
                        field: format!("finding {:?} framework_ids.{kind}", f.id),
                        reason: format!("{id:?} is not a well-formed {kind} catalogue ID"),
                    });
                }
            }
        }

        // Obligatory mapping + defence gate (Leo, 2026-12-19): a
        // verified finding above informational severity refuses to
        // render without ATT&CK/CAPEC/CWE/D3FEND mapping, ATLAS IDs
        // or an argued not-applicable reason, and a full defence
        // section. Typed refusal names every missing field.
        if f.status == FindingStatus::Verified && f.severity != Severity::Informational {
            let mut missing: Vec<String> = Vec::new();
            for (kind, ids) in [
                ("attack", &f.framework_ids.attack),
                ("d3fend", &f.framework_ids.d3fend),
                ("capec", &f.framework_ids.capec),
                ("cwe", &f.framework_ids.cwe),
            ] {
                if ids.is_empty() {
                    missing.push(format!("framework_ids.{kind}"));
                }
            }
            if f.framework_ids.atlas.is_empty() {
                match &f.framework_ids.atlas_not_applicable_reason {
                    Some(reason) if !reason.trim().is_empty() => {}
                    _ => missing.push(
                        "framework_ids.atlas (or atlas_not_applicable_reason with a reason)"
                            .to_string(),
                    ),
                }
            }
            match &f.defence {
                None => missing.push("defence".to_string()),
                Some(d) => {
                    for (name, items) in [
                        ("detection", &d.detection),
                        ("prevention", &d.prevention),
                        ("mitigation", &d.mitigation),
                        ("recovery", &d.recovery),
                        ("validation", &d.validation),
                    ] {
                        if items.is_empty() || items.iter().any(|i| i.trim().is_empty()) {
                            missing.push(format!("defence.{name}"));
                        }
                    }
                }
            }
            if !missing.is_empty() {
                return Err(ReportError::InvalidInput {
                    field: format!("finding {:?} framework/defence gate", f.id),
                    reason: format!(
                        "verified finding lacks obligatory framework mapping/defence: {}; \
                         mapping and defence are not optional (fail-closed)",
                        missing.join(", ")
                    ),
                });
            }
        }
        // A stated not-applicable reason must carry a reason at any status.
        if let Some(reason) = &f.framework_ids.atlas_not_applicable_reason
            && reason.trim().is_empty()
        {
            return Err(ReportError::InvalidInput {
                field: format!(
                    "finding {:?} framework_ids.atlas_not_applicable_reason",
                    f.id
                ),
                reason: "not-applicable without a reason is refused; argue it or map ATLAS"
                    .to_string(),
            });
        }
        if let Some(d) = &f.defence {
            for items in [
                &d.detection,
                &d.prevention,
                &d.mitigation,
                &d.recovery,
                &d.validation,
            ] {
                for item in items {
                    scan(item, &mut used_terms)?;
                }
            }
        }

        if let Some(p) = f.posterior {
            if !p.is_finite() || p <= 0.0 || p >= 1.0 {
                return Err(ReportError::InvalidInput {
                    field: format!("finding {:?} posterior", f.id),
                    reason: format!(
                        "posterior {p} is outside the open interval (0, 1); \
                         certainty is not a claim an evidence loop may make"
                    ),
                });
            }
            match &f.posterior_basis {
                Some(basis) if !basis.trim().is_empty() => {}
                _ => {
                    return Err(ReportError::MissingReference {
                        field: format!("finding {:?} posterior_basis", f.id),
                    });
                }
            }
        }
        match f.status {
            FindingStatus::Verified => {
                match &f.verification_reference {
                    Some(v) if !v.trim().is_empty() => {}
                    _ => {
                        return Err(ReportError::MissingReference {
                            field: format!("finding {:?} verification_reference", f.id),
                        });
                    }
                }
                if let Some(p) = f.posterior
                    && p < VERIFIED_POSTERIOR_FLOOR
                {
                    return Err(ReportError::StatusPosteriorInconsistent {
                        finding: f.id.clone(),
                        status: f.status.label().to_string(),
                        posterior: p,
                    });
                }
            }
            FindingStatus::Inconclusive => {
                if let Some(p) = f.posterior
                    && !(INCONCLUSIVE_POSTERIOR_LOW..=INCONCLUSIVE_POSTERIOR_HIGH).contains(&p)
                {
                    return Err(ReportError::StatusPosteriorInconsistent {
                        finding: f.id.clone(),
                        status: f.status.label().to_string(),
                        posterior: p,
                    });
                }
            }
            FindingStatus::Candidate => {}
        }
        if let Some(figure) = &f.exposure {
            validate_figure(&format!("finding {:?} exposure", f.id), figure)?;
        }
    }
    if let Some(triage) = &input.security_lead {
        for (field, text) in [
            ("security_lead.finding", &triage.finding),
            ("security_lead.severity", &triage.severity),
            ("security_lead.mechanism", &triage.mechanism),
            ("security_lead.fix_direction", &triage.fix_direction),
            ("security_lead.exposure", &triage.exposure),
            ("security_lead.disclosure", &triage.disclosure),
        ] {
            non_empty(field, text)?;
            scan(text, &mut used_terms)?;
        }
        for (field, items) in [
            ("security_lead.reproduction", &triage.reproduction),
            ("security_lead.caveats", &triage.caveats),
        ] {
            if items.is_empty() || items.iter().any(|i| i.trim().is_empty()) {
                return Err(ReportError::InvalidInput {
                    field: field.to_string(),
                    reason: "security-lead triage element is empty; triage                              without it fails its reader (fail-closed)"
                        .to_string(),
                });
            }
            for item in items {
                scan(item, &mut used_terms)?;
            }
        }
    }
    match &input.board {
        Some(board) => validate_board(board, &finding_ids, &mut used_terms)?,
        None => {
            return Err(ReportError::InvalidInput {
                field: "board".to_string(),
                reason: "board layer is required: every report opens with decisions \
                         and recommended actions before method (solution before how)"
                    .to_string(),
            });
        }
    }
    // Hard rule (Leo, 2026-12-18): the board layer does not name
    // techniques — BSM, AC, MC, Black-Scholes-Merton, Almgren-Chriss,
    // Monte Carlo, Bayesian, GNN, framework names, technique IDs.
    // Executive language only; methods belong in the annexes.
    let board_texts = crate::clarity::report_board_texts(input);
    let techniques = crate::clarity::technique_names(&board_texts);
    if !techniques.is_empty() {
        let named: Vec<String> = techniques
            .iter()
            .map(|(term, count)| format!("{term:?}×{count}"))
            .collect();
        return Err(ReportError::InvalidInput {
            field: "board".to_string(),
            reason: format!(
                "board-no-technique-names: technique name(s) {} at board altitude; dumb it down to executive language or move it to the annex",
                named.join(", ")
            ),
        });
    }
    if let Some(example) = &input.worked_example {
        validate_worked_example(example, &finding_ids, &mut used_terms)?;
    }
    Ok(used_terms)
}

/// Validate the board layer: verdict and consequences stated,
/// actions ranked with owners, execute-by dates with bases, finding
/// cross-references real, figures calibration-labelled, and — where
/// adjacent actions both carry expected loss in one currency —
/// non-increasing order, so "ranked by expected loss" is enforced,
/// not asserted.
fn validate_board(
    board: &BoardLayer,
    finding_ids: &BTreeSet<String>,
    used_terms: &mut BTreeSet<String>,
) -> Result<(), ReportError> {
    fn scan(text: &str, used_terms: &mut BTreeSet<String>) -> Result<(), ReportError> {
        for id in dictionary::extract_references(text)? {
            if dictionary::lookup(&id).is_none() {
                return Err(ReportError::UnknownTerm { id });
            }
            used_terms.insert(id);
        }
        Ok(())
    }
    fn invalid(field: &str, reason: String) -> ReportError {
        ReportError::InvalidInput {
            field: field.to_string(),
            reason,
        }
    }
    non_empty("board.verdict", &board.verdict)?;
    scan(&board.verdict, used_terms)?;
    if board.actions.is_empty() {
        return Err(invalid(
            "board.actions",
            "a board layer without recommended actions answers nothing".to_string(),
        ));
    }
    if board.consequences_of_inaction.is_empty() {
        return Err(invalid(
            "board.consequences_of_inaction",
            "consequences of inaction must be stated; deferral is a decision \
             with a price, not a default"
                .to_string(),
        ));
    }
    for text in board
        .consequences_of_inaction
        .iter()
        .chain(&board.already_fixed)
        .chain(&board.still_open)
    {
        non_empty("board", text)?;
        scan(text, used_terms)?;
    }
    non_empty("board.delay.statement", &board.delay.statement)?;
    scan(&board.delay.statement, used_terms)?;
    if let Some(figure) = &board.delay.per_week {
        validate_figure("board.delay.per_week", figure)?;
    }
    if let Some(figure) = &board.delay.per_month {
        validate_figure("board.delay.per_month", figure)?;
    }
    if let (Some(week), Some(month)) = (&board.delay.per_week, &board.delay.per_month)
        && week.currency == month.currency
        && month.amount < week.amount
    {
        return Err(invalid(
            "board.delay",
            "monthly cost of delay cannot be less than weekly".to_string(),
        ));
    }

    let mut previous: Option<&BoardAction> = None;
    for (index, action) in board.actions.iter().enumerate() {
        let field = format!("board.actions[{index}]");
        non_empty(&field, &action.title)?;
        non_empty(&field, &action.decision)?;
        non_empty(&field, &action.owner)?;
        non_empty(&field, &action.execute_by_basis)?;
        non_empty(&field, &action.ranking_basis)?;
        if !valid_date(&action.execute_by) {
            return Err(invalid(
                &field,
                format!(
                    "execute_by {:?} is not a YYYY-MM-DD date",
                    action.execute_by
                ),
            ));
        }
        if action.finding_ids.is_empty() {
            return Err(invalid(
                &field,
                "every recommended action must name the findings it settles".to_string(),
            ));
        }
        for id in &action.finding_ids {
            if !finding_ids.contains(id) {
                return Err(invalid(
                    &field,
                    format!("finding {id:?} does not exist in this report"),
                ));
            }
        }
        if let Some(figure) = &action.expected_loss {
            validate_figure(&format!("{field} expected_loss"), figure)?;
        }
        if let Some(prev) = previous
            && let (Some(prev_loss), Some(loss)) = (&prev.expected_loss, &action.expected_loss)
            && prev_loss.currency == loss.currency
            && loss.amount > prev_loss.amount
        {
            return Err(invalid(
                "board.actions",
                format!(
                    "actions are not ranked by expected loss: {:?} ({}) follows {:?} ({})",
                    action.title,
                    loss.render(),
                    prev.title,
                    prev_loss.render()
                ),
            ));
        }
        for text in [
            &action.title,
            &action.decision,
            &action.execute_by_basis,
            &action.ranking_basis,
        ] {
            scan(text, used_terms)?;
        }
        previous = Some(action);
    }
    Ok(())
}

/// Validate a worked example: honesty label present and
/// illustrative, finding cross-reference real, every figure
/// calibration-labelled (refused figures refuse), exposure
/// components sum to the headline, trajectory non-increasing,
/// cost-of-delay non-decreasing with components summing to each
/// total, and every date well-formed and in order. A worked
/// example that contradicts itself is refused, not printed.
fn validate_worked_example(
    example: &WorkedExample,
    finding_ids: &BTreeSet<String>,
    used_terms: &mut BTreeSet<String>,
) -> Result<(), ReportError> {
    fn scan(text: &str, used_terms: &mut BTreeSet<String>) -> Result<(), ReportError> {
        for id in dictionary::extract_references(text)? {
            if dictionary::lookup(&id).is_none() {
                return Err(ReportError::UnknownTerm { id });
            }
            used_terms.insert(id);
        }
        Ok(())
    }
    fn invalid(field: &str, reason: String) -> ReportError {
        ReportError::InvalidInput {
            field: field.to_string(),
            reason,
        }
    }
    non_empty("worked_example.title", &example.title)?;
    non_empty("worked_example.board_question", &example.board_question)?;
    non_empty("worked_example.boundary_failure", &example.boundary_failure)?;
    non_empty("worked_example.derivation", &example.derivation)?;
    non_empty("worked_example.decision", &example.decision)?;
    if !example.honesty_label.contains("ILLUSTRATIVE") {
        return Err(invalid(
            "worked_example.honesty_label",
            "a worked example must label itself ILLUSTRATIVE;              a hypothetical scenario must never read as a client finding"
                .to_string(),
        ));
    }
    if !finding_ids.contains(&example.finding_id) {
        return Err(invalid(
            "worked_example.finding_id",
            format!(
                "finding {:?} does not exist in this report",
                example.finding_id
            ),
        ));
    }
    if example.scenario.is_empty() || example.consequences.is_empty() {
        return Err(invalid(
            "worked_example",
            "scenario and consequences must both be stated;              an example without consequences of inaction answers nothing"
                .to_string(),
        ));
    }
    for text in example.scenario.iter().chain(&example.consequences).chain([
        &example.board_question,
        &example.boundary_failure,
        &example.derivation,
        &example.decision,
    ]) {
        scan(text, used_terms)?;
    }
    for observation in &example.observations {
        non_empty("worked_example.observations.source", &observation.source)?;
        non_empty("worked_example.observations.record", &observation.record)?;
        non_empty("worked_example.observations.meaning", &observation.meaning)?;
        scan(&observation.meaning, used_terms)?;
    }

    validate_figure(
        "worked_example.exposure_headline",
        &example.exposure_headline,
    )?;
    if example.exposure_components.is_empty() {
        return Err(invalid(
            "worked_example.exposure_components",
            "exposure build-up must show its components".to_string(),
        ));
    }
    let mut component_sum = 0.0;
    for component in &example.exposure_components {
        non_empty("worked_example.exposure_components.label", &component.label)?;
        validate_figure(
            "worked_example.exposure_components.figure",
            &component.figure,
        )?;
        component_sum += component.figure.amount;
    }
    if (component_sum - example.exposure_headline.amount).abs() > 1.0 {
        return Err(invalid(
            "worked_example.exposure_components",
            format!(
                "components sum to {component_sum} but headline is {};                  the build-up must agree with the number it explains",
                example.exposure_headline.amount
            ),
        ));
    }

    let timeline = &example.timeline;
    for (field, date) in [
        ("worked_example.timeline.start_date", &timeline.start_date),
        (
            "worked_example.timeline.execute_by_date",
            &timeline.execute_by_date,
        ),
        (
            "worked_example.timeline.clears_by_date",
            &timeline.clears_by_date,
        ),
    ] {
        if !valid_date(date) {
            return Err(invalid(field, format!("{date:?} is not a YYYY-MM-DD date")));
        }
    }
    if timeline.execute_by_date < timeline.start_date
        || timeline.clears_by_date < timeline.start_date
    {
        return Err(invalid(
            "worked_example.timeline",
            "execute-by and clears-by dates must not precede the start date".to_string(),
        ));
    }
    non_empty(
        "worked_example.timeline.execute_by_basis",
        &timeline.execute_by_basis,
    )?;
    scan(&timeline.execute_by_basis, used_terms)?;
    if timeline.horizon_days == 0 || timeline.inputs.is_empty() {
        return Err(invalid(
            "worked_example.timeline",
            "horizon and stated model inputs are required;              a timeline without stated inputs is a fabricated date"
                .to_string(),
        ));
    }
    for (name, value) in &timeline.inputs {
        non_empty("worked_example.timeline.inputs", name)?;
        non_empty("worked_example.timeline.inputs", value)?;
        scan(value, used_terms)?;
    }

    if timeline.trajectory.len() < 2 {
        return Err(invalid(
            "worked_example.timeline.trajectory",
            "trajectory needs at least a start and an end point".to_string(),
        ));
    }
    let mut previous: Option<&TrajectoryPoint> = None;
    for point in &timeline.trajectory {
        if !valid_date(&point.date) {
            return Err(invalid(
                "worked_example.timeline.trajectory.date",
                format!("{:?} is not a YYYY-MM-DD date", point.date),
            ));
        }
        validate_figure(
            "worked_example.timeline.trajectory.remaining",
            &point.remaining,
        )?;
        if !(0.0..=100.0).contains(&point.mitigated_percent) {
            return Err(invalid(
                "worked_example.timeline.trajectory.mitigated_percent",
                format!("{} is outside 0..=100", point.mitigated_percent),
            ));
        }
        if let Some(prev) = previous
            && (point.day_offset <= prev.day_offset
                || point.remaining.amount > prev.remaining.amount
                || point.mitigated_percent < prev.mitigated_percent)
        {
            return Err(invalid(
                    "worked_example.timeline.trajectory",
                    "trajectory must move forward in time with exposure                      non-increasing and mitigation non-decreasing"
                        .to_string(),
                ));
        }
        previous = Some(point);
    }

    if timeline.delay_points.len() < 2 {
        return Err(invalid(
            "worked_example.timeline.delay_points",
            "cost-of-delay curve needs at least two points".to_string(),
        ));
    }
    let mut previous: Option<&DelayPoint> = None;
    for point in &timeline.delay_points {
        if !valid_date(&point.date) {
            return Err(invalid(
                "worked_example.timeline.delay_points.date",
                format!("{:?} is not a YYYY-MM-DD date", point.date),
            ));
        }
        validate_figure("worked_example.timeline.delay_points.total", &point.total)?;
        validate_figure(
            "worked_example.timeline.delay_points.expected_loss",
            &point.expected_loss,
        )?;
        validate_figure(
            "worked_example.timeline.delay_points.variance_penalty",
            &point.variance_penalty,
        )?;
        validate_figure(
            "worked_example.timeline.delay_points.compression",
            &point.compression,
        )?;
        let component_sum =
            point.expected_loss.amount + point.variance_penalty.amount + point.compression.amount;
        if (component_sum - point.total.amount).abs() > 2.0 {
            return Err(invalid(
                "worked_example.timeline.delay_points",
                format!(
                    "day {} components sum to {component_sum} but total is {};                      the curve must agree with its own derivation",
                    point.day_offset, point.total.amount
                ),
            ));
        }
        if !(0.0..=100.0).contains(&point.incident_probability_percent) {
            return Err(invalid(
                "worked_example.timeline.delay_points.incident_probability_percent",
                format!("{} is outside 0..=100", point.incident_probability_percent),
            ));
        }
        if let Some(prev) = previous
            && (point.day_offset <= prev.day_offset || point.total.amount < prev.total.amount)
        {
            return Err(invalid(
                "worked_example.timeline.delay_points",
                "cost of delay must move forward in time and never decrease".to_string(),
            ));
        }
        previous = Some(point);
    }
    Ok(())
}
