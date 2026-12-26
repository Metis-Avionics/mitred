//! Deterministic readout renderer — the rolling-readout document the
//! hands-off loop records (markdown + JSON twin).
//!
//! The readout is the human/machine record of one loop run: findings
//! summary, framework coverage for all five frameworks (ATT&CK,
//! D3FEND, CAPEC, CWE, MITRE ATLAS), known-vuln intel verdicts,
//! Bayesian eval posteriors/verdicts, verification verdicts, and a
//! provenance block. It exists because the directus-rs rolling
//! readout's weakness was silent absence: CAPEC/CWE sections simply
//! did not appear when empty, so "none recorded" and "not looked"
//! were indistinguishable. Here every section is always present and
//! an empty section renders as an explicit `none recorded` line —
//! never omitted, never implied.
//!
//! Honesty rules baked into the renderer:
//! - **No wall clock.** The timestamp (and every version string) is
//!   supplied by the caller in [`Provenance`]; the renderer reads no
//!   clock, no environment, no filesystem. Same input → byte-identical
//!   output (asserted in tests).
//! - **Inconclusive is a verdict, not a gap.** Eval and verification
//!   rows with an inconclusive outcome render in place, labelled
//!   `inconclusive` — never filtered, never rounded into a pass/fail.
//! - **NoMatch is evidence.** An intel lookup that found nothing
//!   renders as a recorded no-match line stating that absence of a
//!   known-vuln match is not absence of risk.
//! - **Unresolved stays unresolved.** A framework entry with no
//!   catalog name renders as `unresolved`, never with an invented
//!   name; derived entries stay labelled `derived`.
//! - **Fail-closed inputs.** Empty title/timestamp and non-finite or
//!   out-of-range probabilities are typed errors, not rendered.
//!
//! Input types are plain structs defined in this crate on purpose:
//! producers (scanners ontology emission, intel, eval, verification)
//! map their own types into these at the call site, so the renderer
//! has no dependency on any producer crate's internals.

use mitred_core::MitredError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Caller-supplied provenance. The renderer never invents any of it:
/// `generated_at` is the caller's instant string, versions are the
/// caller's pins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    /// Caller-supplied instant (e.g. `2026-12-18T00:00:00Z`). Required.
    pub generated_at: String,
    /// Renderer/tool version string, caller-supplied.
    pub tool_version: String,
    /// Scanned target reference, when the run had one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_ref: Option<String>,
    /// Source commit the run scanned, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    /// Schema/dataset version pins by name (sorted map: deterministic).
    #[serde(default)]
    pub versions: BTreeMap<String, String>,
}

/// Findings counts for the run. Plain counts the caller computed;
/// the renderer does not recount or re-derive them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingsSummary {
    /// Total observations/findings recorded.
    pub total: usize,
    /// Count by severity label (sorted map: deterministic).
    #[serde(default)]
    pub by_severity: BTreeMap<String, usize>,
    /// Findings that passed the exploit gate and anchored an edge.
    pub exploit_qualified: usize,
    /// TESTED_BY (scan-ran) rows recorded.
    pub tested_by: usize,
}

/// One framework-coverage row: an id the run recorded, how often, and
/// whether the catalog resolved it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameworkEntry {
    /// Framework id verbatim, e.g. `T1059.001`, `CAPEC-66`, `CWE-89`,
    /// `AML.T0051`.
    pub id: String,
    /// Catalog name when resolved; `None` renders as `unresolved`
    /// (never an invented name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// True when the loaded catalog knows the id.
    pub known: bool,
    /// True when derived by a documented cross-walk, not carried by
    /// the tool. Derived rows stay labelled.
    pub derived: bool,
    /// How many findings referenced the id.
    pub count: usize,
}

/// Coverage for all five frameworks. Every list may be empty; empty
/// renders as an explicit `none recorded` section, never omitted.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameworkCoverage {
    pub attack: Vec<FrameworkEntry>,
    pub d3fend: Vec<FrameworkEntry>,
    pub capec: Vec<FrameworkEntry>,
    pub cwe: Vec<FrameworkEntry>,
    pub atlas: Vec<FrameworkEntry>,
}

/// Outcome of one known-vuln intel lookup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "outcome")]
pub enum IntelOutcome {
    /// A known-vuln record matched; `reference` is its id (CVE/KEV/…).
    Matched { reference: String },
    /// The lookup ran and found nothing. Recorded as evidence:
    /// absence of a match is not absence of risk.
    NoMatch,
    /// The lookup could not decide (source error, ambiguous match).
    Inconclusive { reason: String },
    /// The lookup was not run; the reason is recorded, not silent.
    NotQueried { reason: String },
}

/// One intel verdict row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntelVerdict {
    /// What was looked up (finding id, component, CVE candidate…).
    pub subject: String,
    /// Intel source consulted (e.g. `cisa-kev`, `osv`, `nvd`).
    pub source: String,
    pub outcome: IntelOutcome,
}

/// Eval verdict for one hypothesis. `Inconclusive` is a first-class
/// outcome and renders as such.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EvalOutcome {
    Supported,
    Refuted,
    Inconclusive,
}

impl EvalOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Supported => "supported",
            Self::Refuted => "refuted",
            Self::Inconclusive => "inconclusive",
        }
    }
}

/// One Bayesian eval row: prior → posterior under the recorded
/// evidence, with the verdict the loop reached.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvalVerdict {
    /// Hypothesis/finding id.
    pub hypothesis: String,
    /// Prior probability in `[0, 1]`.
    pub prior: f64,
    /// Posterior probability in `[0, 1]`.
    pub posterior: f64,
    pub outcome: EvalOutcome,
    /// Evidence items folded into the posterior.
    pub evidence_count: usize,
}

/// Verification outcome for one candidate. `Inconclusive` renders in
/// place — a candidate is not a verified finding until this says so.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VerificationOutcome {
    Verified,
    Refuted,
    Inconclusive,
}

impl VerificationOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Refuted => "refuted",
            Self::Inconclusive => "inconclusive",
        }
    }
}

/// One cross-check/verification row (oracle-vs-port differential).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationVerdict {
    /// Candidate/finding id checked.
    pub candidate: String,
    pub outcome: VerificationOutcome,
    /// Oracle/ground-truth reference the check ran against.
    pub oracle: String,
    /// One-line detail (capture reference, divergence summary…).
    pub detail: String,
}

/// Everything one readout renders. Plain data; producers map into it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReadoutInput {
    /// Readout title, e.g. `mitred live-loop readout`.
    pub title: String,
    pub provenance: Provenance,
    pub findings: FindingsSummary,
    pub frameworks: FrameworkCoverage,
    #[serde(default)]
    pub intel: Vec<IntelVerdict>,
    #[serde(default)]
    pub eval: Vec<EvalVerdict>,
    #[serde(default)]
    pub verification: Vec<VerificationVerdict>,
}

/// The explicit empty-section line. A section with nothing recorded
/// says so; it is never omitted.
pub const NONE_RECORDED: &str = "- none recorded";

/// Validate + normalize (sort every row list deterministically).
/// Sorting is by id/subject/hypothesis/candidate, so producer order
/// cannot leak into the rendered bytes.
fn normalized(input: &ReadoutInput) -> Result<ReadoutInput, MitredError> {
    if input.title.trim().is_empty() {
        return Err(MitredError::InvalidInput(
            "readout: title is empty".to_string(),
        ));
    }
    if input.provenance.generated_at.trim().is_empty() {
        return Err(MitredError::InvalidInput(
            "readout: provenance.generated_at is empty (caller supplies the instant; the renderer reads no clock)"
                .to_string(),
        ));
    }
    // Counts must cohere: a readout whose severity rows do not
    // sum to the total (or whose exploit-qualified exceeds it)
    // is a claim without evidence.
    let severity_sum: usize = input.findings.by_severity.values().sum();
    if severity_sum != input.findings.total {
        return Err(MitredError::InvalidInput(format!(
            "readout: by_severity sums to {severity_sum} but total is {}",
            input.findings.total
        )));
    }
    if input.findings.exploit_qualified > input.findings.total {
        return Err(MitredError::InvalidInput(format!(
            "readout: exploit_qualified {} exceeds total {}",
            input.findings.exploit_qualified, input.findings.total
        )));
    }
    for row in &input.verification {
        if row.oracle.trim().is_empty() || row.detail.trim().is_empty() {
            return Err(MitredError::InvalidInput(format!(
                "readout: verification {} carries an empty oracle/detail",
                row.candidate
            )));
        }
    }
    for row in &input.intel {
        let empty_reason = match &row.outcome {
            IntelOutcome::Matched { reference } => reference.trim().is_empty(),
            IntelOutcome::Inconclusive { reason } | IntelOutcome::NotQueried { reason } => {
                reason.trim().is_empty()
            }
            IntelOutcome::NoMatch => false,
        };
        if empty_reason {
            return Err(MitredError::InvalidInput(format!(
                "readout: intel {} outcome carries an empty reference/reason",
                row.subject
            )));
        }
    }
    for row in &input.eval {
        for (field, value) in [("prior", row.prior), ("posterior", row.posterior)] {
            if !value.is_finite() || !(0.0..=1.0).contains(&value) {
                return Err(MitredError::InvalidInput(format!(
                    "readout: eval {} {field} {value} is not a probability in [0, 1]",
                    row.hypothesis
                )));
            }
        }
    }
    let mut out = input.clone();
    let by_id = |a: &FrameworkEntry, b: &FrameworkEntry| a.id.cmp(&b.id);
    out.frameworks.attack.sort_by(by_id);
    out.frameworks.d3fend.sort_by(by_id);
    out.frameworks.capec.sort_by(by_id);
    out.frameworks.cwe.sort_by(by_id);
    out.frameworks.atlas.sort_by(by_id);
    out.intel
        .sort_by(|a, b| (&a.subject, &a.source).cmp(&(&b.subject, &b.source)));
    out.eval.sort_by(|a, b| a.hypothesis.cmp(&b.hypothesis));
    out.verification
        .sort_by(|a, b| a.candidate.cmp(&b.candidate));
    Ok(out)
}

/// Render the readout as deterministic markdown.
///
/// Every framework section (ATT&CK / D3FEND / CAPEC / CWE / ATLAS) is
/// always present; empty sections render [`NONE_RECORDED`].
pub fn render_markdown(input: &ReadoutInput) -> Result<String, MitredError> {
    let input = normalized(input)?;
    let mut out = String::new();
    let _ = writeln!(out, "# {}", input.title);
    out.push('\n');

    let _ = writeln!(out, "## Provenance");
    let _ = writeln!(out, "- generated_at: {}", input.provenance.generated_at);
    let _ = writeln!(out, "- tool_version: {}", input.provenance.tool_version);
    if let Some(target) = &input.provenance.target_ref {
        let _ = writeln!(out, "- target_ref: {target}");
    }
    if let Some(commit) = &input.provenance.commit {
        let _ = writeln!(out, "- commit: {commit}");
    }
    for (name, version) in &input.provenance.versions {
        let _ = writeln!(out, "- version[{name}]: {version}");
    }
    out.push('\n');

    let _ = writeln!(out, "## Findings summary");
    let _ = writeln!(out, "- total: {}", input.findings.total);
    for (severity, count) in &input.findings.by_severity {
        let _ = writeln!(out, "- severity[{severity}]: {count}");
    }
    let _ = writeln!(
        out,
        "- exploit_qualified: {}",
        input.findings.exploit_qualified
    );
    let _ = writeln!(out, "- tested_by: {}", input.findings.tested_by);
    out.push('\n');

    let _ = writeln!(out, "## Framework coverage");
    out.push('\n');
    for (heading, entries) in [
        ("ATT&CK", &input.frameworks.attack),
        ("D3FEND", &input.frameworks.d3fend),
        ("CAPEC", &input.frameworks.capec),
        ("CWE", &input.frameworks.cwe),
        ("ATLAS", &input.frameworks.atlas),
    ] {
        let _ = writeln!(out, "### {heading}");
        if entries.is_empty() {
            let _ = writeln!(out, "{NONE_RECORDED}");
        }
        for entry in entries {
            let name = entry.name.as_deref().unwrap_or("unresolved");
            let known = if entry.known { "known" } else { "unknown" };
            let derived = if entry.derived { ", derived" } else { "" };
            let _ = writeln!(
                out,
                "- {} — {} ({known}{derived}, count {})",
                entry.id, name, entry.count
            );
        }
        out.push('\n');
    }

    let _ = writeln!(out, "## Intel verdicts");
    if input.intel.is_empty() {
        let _ = writeln!(out, "{NONE_RECORDED}");
    }
    for row in &input.intel {
        match &row.outcome {
            IntelOutcome::Matched { reference } => {
                let _ = writeln!(
                    out,
                    "- {} — matched in {}: {}",
                    row.subject, row.source, reference
                );
            }
            IntelOutcome::NoMatch => {
                let _ = writeln!(
                    out,
                    "- {} — no match in {} (recorded as evidence: absence of a known-vuln match is not absence of risk)",
                    row.subject, row.source
                );
            }
            IntelOutcome::Inconclusive { reason } => {
                let _ = writeln!(
                    out,
                    "- {} — inconclusive in {}: {}",
                    row.subject, row.source, reason
                );
            }
            IntelOutcome::NotQueried { reason } => {
                let _ = writeln!(
                    out,
                    "- {} — not queried in {}: {}",
                    row.subject, row.source, reason
                );
            }
        }
    }
    out.push('\n');

    let _ = writeln!(out, "## Eval verdicts");
    if input.eval.is_empty() {
        let _ = writeln!(out, "{NONE_RECORDED}");
    }
    // Counts must cohere: a readout whose severity rows do not
    // sum to the total (or whose exploit-qualified exceeds it)
    // is a claim without evidence.
    let severity_sum: usize = input.findings.by_severity.values().sum();
    if severity_sum != input.findings.total {
        return Err(MitredError::InvalidInput(format!(
            "readout: by_severity sums to {severity_sum} but total is {}",
            input.findings.total
        )));
    }
    if input.findings.exploit_qualified > input.findings.total {
        return Err(MitredError::InvalidInput(format!(
            "readout: exploit_qualified {} exceeds total {}",
            input.findings.exploit_qualified, input.findings.total
        )));
    }
    for row in &input.verification {
        if row.oracle.trim().is_empty() || row.detail.trim().is_empty() {
            return Err(MitredError::InvalidInput(format!(
                "readout: verification {} carries an empty oracle/detail",
                row.candidate
            )));
        }
    }
    for row in &input.intel {
        let empty_reason = match &row.outcome {
            IntelOutcome::Matched { reference } => reference.trim().is_empty(),
            IntelOutcome::Inconclusive { reason } | IntelOutcome::NotQueried { reason } => {
                reason.trim().is_empty()
            }
            IntelOutcome::NoMatch => false,
        };
        if empty_reason {
            return Err(MitredError::InvalidInput(format!(
                "readout: intel {} outcome carries an empty reference/reason",
                row.subject
            )));
        }
    }
    for row in &input.eval {
        let _ = writeln!(
            out,
            "- {} — {} (prior {:.4} → posterior {:.4}, evidence {})",
            row.hypothesis,
            row.outcome.as_str(),
            row.prior,
            row.posterior,
            row.evidence_count
        );
    }
    out.push('\n');

    let _ = writeln!(out, "## Verification verdicts");
    if input.verification.is_empty() {
        let _ = writeln!(out, "{NONE_RECORDED}");
    }
    for row in &input.verification {
        let _ = writeln!(
            out,
            "- {} — {} (oracle: {}; {})",
            row.candidate,
            row.outcome.as_str(),
            row.oracle,
            row.detail
        );
    }
    Ok(out)
}

/// Render the readout as deterministic JSON (the markdown's twin:
/// same normalized input, pretty-printed, trailing newline). Empty
/// framework sections serialize as explicit empty arrays — present,
/// never omitted.
pub fn render_json(input: &ReadoutInput) -> Result<String, MitredError> {
    let input = normalized(input)?;
    let mut text = serde_json::to_string_pretty(&input)
        .map_err(|e| MitredError::InvalidInput(format!("readout JSON render failed: {e}")))?;
    text.push('\n');
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> ReadoutInput {
        ReadoutInput {
            title: "mitred live-loop readout".to_string(),
            provenance: Provenance {
                generated_at: "2026-12-18T00:00:00Z".to_string(),
                tool_version: "mitred 0.1.0".to_string(),
                target_ref: Some("http://127.0.0.1:8057".to_string()),
                commit: Some("64a4e5d".to_string()),
                versions: BTreeMap::from([
                    ("attack".to_string(), "20.1".to_string()),
                    ("findings".to_string(), "mitred.findings/v1".to_string()),
                ]),
            },
            findings: FindingsSummary {
                total: 3,
                by_severity: BTreeMap::from([("high".to_string(), 2), ("medium".to_string(), 1)]),
                exploit_qualified: 1,
                tested_by: 4,
            },
            frameworks: FrameworkCoverage {
                attack: vec![FrameworkEntry {
                    id: "T1068".to_string(),
                    name: Some("Exploitation for Privilege Escalation".to_string()),
                    known: true,
                    derived: false,
                    count: 1,
                }],
                d3fend: vec![],
                capec: vec![],
                cwe: vec![FrameworkEntry {
                    id: "CWE-862".to_string(),
                    name: None,
                    known: false,
                    derived: false,
                    count: 1,
                }],
                atlas: vec![FrameworkEntry {
                    id: "AML.T0051".to_string(),
                    name: None,
                    known: false,
                    derived: false,
                    count: 1,
                }],
            },
            intel: vec![IntelVerdict {
                subject: "grc2-create-gate".to_string(),
                source: "cisa-kev".to_string(),
                outcome: IntelOutcome::NoMatch,
            }],
            eval: vec![EvalVerdict {
                hypothesis: "grc2-create-gate".to_string(),
                prior: 0.3,
                posterior: 0.55,
                outcome: EvalOutcome::Inconclusive,
                evidence_count: 2,
            }],
            verification: vec![VerificationVerdict {
                candidate: "grc2-create-gate".to_string(),
                outcome: VerificationOutcome::Inconclusive,
                oracle: "node-directus-fork".to_string(),
                detail: "capture rows 37-49 pending re-check".to_string(),
            }],
        }
    }

    #[test]
    fn golden_markdown_for_fixture_input() {
        let expected = "\
# mitred live-loop readout

## Provenance
- generated_at: 2026-12-18T00:00:00Z
- tool_version: mitred 0.1.0
- target_ref: http://127.0.0.1:8057
- commit: 64a4e5d
- version[attack]: 20.1
- version[findings]: mitred.findings/v1

## Findings summary
- total: 3
- severity[high]: 2
- severity[medium]: 1
- exploit_qualified: 1
- tested_by: 4

## Framework coverage

### ATT&CK
- T1068 — Exploitation for Privilege Escalation (known, count 1)

### D3FEND
- none recorded

### CAPEC
- none recorded

### CWE
- CWE-862 — unresolved (unknown, count 1)

### ATLAS
- AML.T0051 — unresolved (unknown, count 1)

## Intel verdicts
- grc2-create-gate — no match in cisa-kev (recorded as evidence: absence of a known-vuln match is not absence of risk)

## Eval verdicts
- grc2-create-gate — inconclusive (prior 0.3000 → posterior 0.5500, evidence 2)

## Verification verdicts
- grc2-create-gate — inconclusive (oracle: node-directus-fork; capture rows 37-49 pending re-check)
";
        assert_eq!(render_markdown(&fixture()).unwrap(), expected);
    }

    #[test]
    fn rendering_is_byte_identical_and_order_independent() {
        let a = fixture();
        let mut b = fixture();
        // Producer order must not leak into the bytes.
        b.frameworks.attack.push(FrameworkEntry {
            id: "T1059".to_string(),
            name: None,
            known: false,
            derived: true,
            count: 2,
        });
        let mut c = b.clone();
        c.frameworks.attack.reverse();
        assert_eq!(render_markdown(&b).unwrap(), render_markdown(&c).unwrap());
        assert_eq!(render_json(&b).unwrap(), render_json(&c).unwrap());
        assert_eq!(render_markdown(&a).unwrap(), render_markdown(&a).unwrap());
        assert_eq!(render_json(&a).unwrap(), render_json(&a).unwrap());
    }

    #[test]
    fn empty_framework_sections_are_present_never_omitted() {
        // The directus readout weakness: empty CAPEC/CWE (and ATLAS)
        // sections vanished. Here all five headings render, each with
        // the explicit none-recorded line, in markdown and JSON alike.
        let mut input = fixture();
        input.frameworks = FrameworkCoverage::default();
        input.intel.clear();
        input.eval.clear();
        input.verification.clear();
        let md = render_markdown(&input).unwrap();
        for heading in [
            "### ATT&CK",
            "### D3FEND",
            "### CAPEC",
            "### CWE",
            "### ATLAS",
        ] {
            assert!(
                md.contains(&format!("{heading}\n{NONE_RECORDED}")),
                "{heading} present with none-recorded:\n{md}"
            );
        }
        for heading in [
            "## Intel verdicts",
            "## Eval verdicts",
            "## Verification verdicts",
        ] {
            assert!(
                md.contains(&format!("{heading}\n{NONE_RECORDED}")),
                "{heading}"
            );
        }
        let json = render_json(&input).unwrap();
        for key in [
            "\"attack\": []",
            "\"capec\": []",
            "\"cwe\": []",
            "\"atlas\": []",
        ] {
            assert!(json.contains(key), "JSON keeps empty {key}:\n{json}");
        }
    }

    #[test]
    fn inconclusive_and_nomatch_render_not_hidden() {
        let md = render_markdown(&fixture()).unwrap();
        assert!(
            md.contains("grc2-create-gate — inconclusive (prior"),
            "{md}"
        );
        assert!(
            md.contains("grc2-create-gate — inconclusive (oracle:"),
            "{md}"
        );
        assert!(
            md.contains("no match in cisa-kev (recorded as evidence"),
            "NoMatch-as-evidence line renders: {md}"
        );
        let json = render_json(&fixture()).unwrap();
        assert!(json.contains("\"outcome\": \"inconclusive\""), "{json}");
        assert!(json.contains("\"outcome\": \"no-match\""), "{json}");
    }

    #[test]
    fn invalid_inputs_fail_closed() {
        let mut input = fixture();
        input.provenance.generated_at.clear();
        assert!(
            render_markdown(&input).is_err(),
            "no caller instant, no render"
        );
        let mut input = fixture();
        input.eval[0].posterior = 1.5;
        assert!(
            render_json(&input).is_err(),
            "posterior out of range rejected"
        );
        let mut input = fixture();
        input.eval[0].prior = f64::NAN;
        assert!(render_markdown(&input).is_err(), "NaN prior rejected");
    }
}
