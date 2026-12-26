//! Audience-suitability verification gate.
//!
//! Leo, 2026-12-18: "we need a verification pipeline if it is
//! suitable to the audience member it is presented to." Bao-Y's
//! round-two feedback is the worked example: a technically excellent
//! report failed its audience because operational items were
//! presented to a board. Suitability is therefore verified, not
//! asserted — each audience profile carries machine-checkable rules,
//! an artefact declares its audience, and rendering refuses typed
//! with named violations when the artefact fails its own audience.
//! Same fail-closed discipline as the required board layer: a report
//! without a board layer does not render; a board paper that leads
//! with operations does not render either.
//!
//! Enforced today (this module, over `BoardPaperInput`):
//! - Board: decision/budget ask present; decision line within the
//!   one-line cap; no operational lead (merge/patch/ticket vocabulary
//!   in the decision line or recommendation); quantified do-nothing
//!   consequence; risk-appetite position stated; reading-time bound
//!   for the deck item + risk paper; solution-before-how (decision
//!   precedes methodology in the artefact structure); calibration
//!   label on the budget and in the exposure notes when figures are
//!   uncalibrated; dictionary-bound text; unknowns stated.
//! - Executive: everything board checks, relaxed reading bound,
//!   roadmap outcomes with owners and dates mandatory.
//! - Management: roadmap outcomes/owners/dates mandatory, options
//!   with costs mandatory; decision line may be operational.
//! - Technical: evidence references and framework identifiers
//!   mandatory — a board paper fails this by design, which is the
//!   point: suitability is audience-relative, and the gate proves a
//!   board artefact is not a technical artefact and vice versa.
//! - Security lead (Leo, 2026-12-19): triage altitude over a client
//!   report — finding, severity (CVSS argued), reproduction,
//!   mechanism, fix direction, exposure/cost-of-delay, disclosure
//!   timeline/credit, caveats declared, in that order, findable in
//!   a 90-second first pass (450-word triage bound). Framework IDs
//!   are native language here; board budget language must not lead.
//!   Verified by `verify_security_lead_report`; a report without a
//!   triage layer fails this audience however good its board layer.
//!
//! Specified, not yet enforced (recorded closures): sentence-length
//! and reading-grade scoring; per-audience dictionary subsets (board
//! text restricted to board-altitude terms); visual density checks
//! (tables per page); executive/management/technical renderers (the
//! gate profiles exist, the artefacts they gate are the board paper
//! today and the client report for technical); audience verification
//! over `ReportInput` findings (evidence/framework presence is
//! already schema-enforced there).

use crate::board_paper::BoardPaperInput;
use crate::dictionary;
use crate::schema::{CalibrationState, ReportInput};
use serde::{Deserialize, Serialize};

/// Who the artefact is presented to. Declared in the input; the gate
/// verifies suitability for that audience, not for an imagined one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Audience {
    Board,
    Executive,
    Management,
    Technical,
    SecurityLead,
}

impl Audience {
    pub fn label(self) -> &'static str {
        match self {
            Audience::Board => "Board",
            Audience::Executive => "Executive",
            Audience::Management => "Management",
            Audience::Technical => "Technical",
            Audience::SecurityLead => "Security lead",
        }
    }

    /// Reading-time bound in words for the decision-bearing part of
    /// the artefact (deck item + risk paper). A board reads the deck
    /// item in the meeting and the paper before it; both are bounded.
    fn word_bound(self) -> usize {
        match self {
            Audience::Board => 1_800,
            Audience::Executive => 3_000,
            Audience::Management => 5_000,
            Audience::Technical => usize::MAX,
            // 90-second first pass at skim speed.
            Audience::SecurityLead => 450,
        }
    }
}

/// One named suitability violation. The gate returns all of them;
/// rendering refuses if the list is non-empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudienceViolation {
    pub rule: &'static str,
    pub detail: String,
}

fn violation(rule: &'static str, detail: impl Into<String>) -> AudienceViolation {
    AudienceViolation {
        rule,
        detail: detail.into(),
    }
}

/// Operational vocabulary that must not lead a board artefact.
/// "For you to merge 11 vulnerabilities I couldn't care any less as
/// the board — that's your job." (Bao-Y, 2026-12-18.)
const OPERATIONAL_LEAD_TERMS: &[&str] = &[
    "merge",
    "patch",
    "ticket",
    "pull request",
    "commit",
    "deploy",
    "scanner",
    "vulnerabilities fixed",
    "regression test",
];

fn word_count(texts: &[&str]) -> usize {
    texts.iter().map(|t| t.split_whitespace().count()).sum()
}

fn all_text(input: &BoardPaperInput) -> Vec<&str> {
    let deck = &input.deck_item;
    let paper = &input.risk_paper;
    let mut texts = vec![
        deck.decision_line.as_str(),
        deck.recommendation.as_str(),
        deck.execute_by_basis.as_str(),
        deck.risk_appetite.as_str(),
        deck.if_we_do_nothing.as_str(),
        deck.owner.as_str(),
        deck.reporting_back.as_str(),
        paper.purpose.as_str(),
    ];
    texts.extend(paper.position.iter().map(String::as_str));
    texts.extend(paper.vulnerability.iter().map(String::as_str));
    texts.extend(paper.exposure_notes.iter().map(String::as_str));
    texts.extend(paper.consequences_of_inaction.iter().map(String::as_str));
    texts
}

/// Verify a board paper against its declared audience. Returns every
/// violation found; empty means suitable. Fail-closed: unknown
/// dictionary terms and missing labels are violations, not warnings.
pub fn verify_audience(input: &BoardPaperInput) -> Vec<AudienceViolation> {
    let audience = input.audience;
    let deck = &input.deck_item;
    let paper = &input.risk_paper;
    let mut violations = Vec::new();

    // Dictionary-bound text, every audience.
    for text in all_text(input) {
        if let Err(error) = dictionary::resolve_references(text) {
            violations.push(violation("dictionary-bound", error.to_string()));
            break;
        }
    }

    // Unknowns stated, every audience: unknown stays labelled unknown.
    if input.annex.unknowns.is_empty() {
        violations.push(violation(
            "unknowns-stated",
            "the artefact must state what is not known",
        ));
    }

    match audience {
        Audience::Board | Audience::Executive => {
            // A decision/budget ask or catastrophic-risk acceptance.
            let decision = deck.decision_line.to_lowercase();
            let has_ask = ["approve", "accept", "authorise", "authorize"]
                .iter()
                .any(|verb| decision.contains(verb));
            if !has_ask || deck.budget.amount <= 0.0 {
                violations.push(violation(
                    "board-decision-ask",
                    "a board artefact must ask for a decision: approve a budget or accept a quantified risk",
                ));
            }
            // No operational lead.
            let lead = format!(
                "{} {}",
                deck.decision_line.to_lowercase(),
                deck.recommendation.to_lowercase()
            );
            for term in OPERATIONAL_LEAD_TERMS {
                if lead.contains(term) {
                    violations.push(violation(
                        "board-no-operational-lead",
                        format!(
                            "operational term {term:?} leads the artefact; that is management's job, not board material"
                        ),
                    ));
                }
            }
            // Quantified do-nothing consequence: must carry a figure.
            if !deck.if_we_do_nothing.chars().any(|c| c.is_ascii_digit()) {
                violations.push(violation(
                    "board-do-nothing-quantified",
                    "the do-nothing consequence must be quantified, not asserted",
                ));
            }
            // Risk-appetite position stated.
            if deck.risk_appetite.trim().is_empty() {
                violations.push(violation(
                    "board-risk-appetite",
                    "position against risk appetite must be stated",
                ));
            }
            // Calibration labels present where figures are uncalibrated.
            if matches!(
                deck.budget.calibration,
                CalibrationState::Uncalibrated { .. }
            ) && !paper
                .exposure_notes
                .iter()
                .any(|note| note.to_uppercase().contains("UNCALIBRATED"))
            {
                violations.push(violation(
                    "calibration-labels-present",
                    "uncalibrated figures must carry their label in the exposure notes",
                ));
            }
            // Solution before how: the decision line must not lead
            // with method vocabulary; methodology lives in the annex.
            if decision.contains("methodology") || decision.contains("we scanned") {
                violations.push(violation(
                    "solution-before-how",
                    "the decision line leads with method; solution before the how",
                ));
            }
            // Hard rule (Leo, 2026-12-18): board reporting does not
            // name techniques — BSM, AC, MC, Black-Scholes-Merton,
            // Almgren-Chriss, Monte Carlo, Bayesian, GNN, framework
            // names, technique IDs. Executive language only; the
            // annex may name methods, the board layer may not.
            // Default banned; direct relevance to the decision must
            // be explicit, and no artefact has needed the exception.
            if audience == Audience::Board {
                let texts = crate::clarity::board_paper_texts(input);
                for (term, count) in crate::clarity::technique_names(&texts) {
                    violations.push(violation(
                        "board-no-technique-names",
                        format!(
                            "technique name {term:?} appears {count} time(s) at board altitude; dumb it down to executive language or move it to the annex"
                        ),
                    ));
                }
            }
        }
        Audience::Management => {
            if paper.options.iter().any(|o| o.cost.trim().is_empty()) {
                violations.push(violation(
                    "management-options-costed",
                    "every option must carry a cost for a management audience",
                ));
            }
        }
        Audience::SecurityLead => {
            violations.push(violation(
                "security-lead-triage-required",
                "a security lead needs a triage layer (finding, severity, reproduction, mechanism, fix, exposure, disclosure, caveats); a board paper leads with a budget ask — use the client report artefact",
            ));
        }
        Audience::Technical => {
            // A board paper carries no evidence references or
            // framework identifiers; presenting it to a technical
            // audience as substantiation would fail them. The gate
            // says so rather than letting altitude be mistaken for
            // evidence.
            violations.push(violation(
                "technical-evidence-required",
                "a technical audience requires evidence references and framework identifiers; a board paper annexes or omits them by design — use the client report artefact",
            ));
        }
    }

    // Roadmap outcomes with owners and dates: executive and below
    // need delivery accountability; the board sees outcomes too.
    if paper.roadmap.iter().any(|item| {
        item.owner.trim().is_empty() || item.by.trim().is_empty() || item.outcome.trim().is_empty()
    }) {
        violations.push(violation(
            "roadmap-outcomes-owned",
            "every roadmap item needs an owner, a date and a board-visible outcome",
        ));
    }

    // Reading-time bound for the decision-bearing part.
    let words = word_count(&all_text(input));
    if words > audience.word_bound() {
        violations.push(violation(
            "reading-time-bound",
            format!(
                "{words} words exceeds the {}-word bound for a {} audience; summarise to what is relevant to the listener's role",
                audience.word_bound(),
                audience.label()
            ),
        ));
    }

    // QCA clarity pipeline: ranked for the declared audience,
    // fail-closed below threshold. The score's named deductions
    // ride along so the refusal says what to fix.
    let clarity = crate::clarity::score_board_paper(input, audience);
    if !clarity.suitable {
        let named: Vec<String> = clarity
            .deductions
            .iter()
            .map(|d| format!("{} −{} ({})", d.rule, d.points, d.detail))
            .collect();
        violations.push(violation(
            "clarity-below-threshold",
            format!(
                "clarity score {} is below the {} threshold for a {} audience: {}",
                clarity.score,
                clarity.threshold,
                audience.label(),
                named.join("; ")
            ),
        ));
    }

    violations
}

/// Triage word bound: a 90-second first pass.
pub const SECURITY_LEAD_WORD_BOUND: usize = 450;

/// Verify a client report for a security team lead. Fail-closed:
/// no triage layer, a missing triage element, board budget language
/// leading, unargued severity, or an over-length triage layer are
/// named violations, not warnings. Element order is structural in
/// `SecurityLeadLayer` (finding → severity → reproduction →
/// mechanism → fix → exposure → disclosure → caveats) and the
/// renderer emits it before the board layer, so order and
/// findability hold by construction once the layer exists.
pub fn verify_security_lead_report(input: &ReportInput) -> Vec<AudienceViolation> {
    let mut violations = Vec::new();
    let Some(triage) = &input.security_lead else {
        violations.push(violation(
            "security-lead-triage-missing",
            "no security-lead triage layer: the first thing this reader meets is the board layer, and finding/severity/reproduction are not findable in a 90-second first pass",
        ));
        return violations;
    };
    for (rule, name, text) in [
        ("security-lead-finding", "finding", &triage.finding),
        ("security-lead-severity", "severity", &triage.severity),
        ("security-lead-mechanism", "mechanism", &triage.mechanism),
        ("security-lead-fix", "fix direction", &triage.fix_direction),
        (
            "security-lead-exposure",
            "exposure/cost-of-delay",
            &triage.exposure,
        ),
        (
            "security-lead-disclosure",
            "disclosure timeline/credit",
            &triage.disclosure,
        ),
    ] {
        if text.trim().is_empty() {
            violations.push(violation(
                rule,
                format!("triage {name} is empty; a security lead cannot triage without it"),
            ));
        }
    }
    if triage.reproduction.is_empty() || triage.reproduction.iter().any(|r| r.trim().is_empty()) {
        violations.push(violation(
            "security-lead-reproduction",
            "triage reproduction conditions are missing; severity without reproduction is an assertion",
        ));
    }
    if triage.caveats.is_empty() || triage.caveats.iter().any(|c| c.trim().is_empty()) {
        violations.push(violation(
            "security-lead-caveats",
            "caveats must be declared up front, not discovered in an annex",
        ));
    }
    // Severity argued: CVSS named with a score, not a bare adjective.
    let severity = triage.severity.to_uppercase();
    if !severity.contains("CVSS") || !severity.chars().any(|c| c.is_ascii_digit()) {
        violations.push(violation(
            "security-lead-severity-argued",
            "severity must carry an argued CVSS score/vector, not a bare rating",
        ));
    }
    // Reproduction must be concrete: conditions carry figures.
    if !triage
        .reproduction
        .iter()
        .any(|r| r.chars().any(|c| c.is_ascii_digit()))
    {
        violations.push(violation(
            "security-lead-reproduction-concrete",
            "reproduction conditions carry no figures (version, concurrency, timing); triage cannot assign an engineer from adjectives",
        ));
    }
    // No board budget language leading: the ask to directors is not
    // this reader's first paragraph.
    let lead = format!("{} {}", triage.finding, triage.severity).to_lowercase();
    let lead_words: Vec<&str> = lead.split_whitespace().take(30).collect();
    if lead_words
        .iter()
        .any(|w| matches!(*w, "approve" | "budget" | "authorise" | "authorize"))
    {
        violations.push(violation(
            "security-lead-no-board-lead",
            "board budget language leads the triage layer; finding and severity lead for this audience",
        ));
    }
    // Framework IDs are native language at this altitude and at
    // least one must place the finding in the reader's catalogues.
    let triage_text = format!(
        "{} {} {} {} {} {} {} {}",
        triage.finding,
        triage.severity,
        triage.reproduction.join(" "),
        triage.mechanism,
        triage.fix_direction,
        triage.exposure,
        triage.disclosure,
        triage.caveats.join(" ")
    );
    let has_framework_id = ["CWE-", "CAPEC-", "T1499", "D3-"]
        .iter()
        .any(|prefix| triage_text.contains(prefix))
        || crate::clarity::technique_names(&[triage_text.as_str()])
            .iter()
            .any(|(term, _)| term.starts_with("technique-id"));
    if !has_framework_id {
        violations.push(violation(
            "security-lead-framework-ids",
            "no framework identifier (ATT&CK/CAPEC/CWE/D3FEND) in the triage layer; this reader places findings by catalogue ID",
        ));
    }
    // Exposure quantified or explicitly unquantified, never vague.
    if !triage.exposure.chars().any(|c| c.is_ascii_digit()) {
        violations.push(violation(
            "security-lead-exposure-quantified",
            "exposure/cost-of-delay carries no figure; state the number with its calibration or state it is unquantified",
        ));
    }
    // Reading-time bound for the triage layer.
    let words = triage_text.split_whitespace().count();
    if words > SECURITY_LEAD_WORD_BOUND {
        violations.push(violation(
            "security-lead-reading-time-bound",
            format!(
                "triage layer is {words} words against a {SECURITY_LEAD_WORD_BOUND}-word bound for a 90-second first pass"
            ),
        ));
    }
    violations
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::board_paper::tests::fixture;

    #[test]
    fn board_fixture_is_suitable_for_board() {
        let input = fixture();
        assert_eq!(verify_audience(&input), Vec::new());
    }

    #[test]
    fn operational_lead_fails_board_gate() {
        let mut input = fixture();
        input.deck_item.decision_line =
            "Merge the 11 vulnerabilities fixed and patch the scanner tickets.".to_string();
        let violations = verify_audience(&input);
        assert!(
            violations
                .iter()
                .any(|v| v.rule == "board-no-operational-lead"),
            "{violations:?}"
        );
        assert!(
            violations.iter().any(|v| v.rule == "board-decision-ask"),
            "{violations:?}"
        );
    }

    #[test]
    fn board_artefact_fails_technical_gate_by_design() {
        let mut input = fixture();
        input.audience = Audience::Technical;
        let violations = verify_audience(&input);
        assert!(
            violations
                .iter()
                .any(|v| v.rule == "technical-evidence-required"),
            "{violations:?}"
        );
    }

    #[test]
    fn technique_names_fail_board_gate_but_annex_is_exempt() {
        let mut input = fixture();
        // Annex names methods freely (fixture annex already does).
        assert_eq!(verify_audience(&input), Vec::new());
        input.risk_paper.exposure_notes =
            vec!["UNCALIBRATED. The Monte Carlo and BSM agree.".to_string()];
        let violations = verify_audience(&input);
        assert!(
            violations
                .iter()
                .any(|v| v.rule == "board-no-technique-names"),
            "{violations:?}"
        );
    }

    #[test]
    fn unquantified_do_nothing_fails() {
        let mut input = fixture();
        input.deck_item.if_we_do_nothing = "Things stay risky.".to_string();
        assert!(
            verify_audience(&input)
                .iter()
                .any(|v| v.rule == "board-do-nothing-quantified")
        );
    }

    fn triage_fixture() -> crate::schema::ReportInput {
        let mut input = crate::sample::sample_input();
        input.security_lead = Some(crate::schema::SecurityLeadLayer {
            finding: "D-01 verified: 64 concurrent authenticated POST /collections requests wedge the collections surface, 100% errors, no recovery in 20s. ATT&CK T1499.003, CWE-400.".to_string(),
            severity: "CVSS v4.0 7.1 High (AV:N/AC:L/PR:L/UI:N/VA:H): network-reachable, low complexity, low privilege, availability total; no confidentiality or integrity impact evidenced.".to_string(),
            reproduction: vec![
                "Directus 11.17.4, Node 22, SQLite, loopback, fresh fixture, admin token.".to_string(),
                "Ramp POST /collections concurrency 1/16/64/128/256; onset 64, 100% transport errors, no recovery in 20s.".to_string(),
                "Control: GET /collections zero errors to concurrency 256.".to_string(),
            ],
            mechanism: "Schema re-reads collide with schema writes during concurrent creation; server log records hit infinite loop through CollectionsService.createOne.".to_string(),
            fix_direction: "Serialise schema mutation behind a bounded queue with typed 429 backpressure; single-flight scoped schema refresh; interim concurrency cap on schema-mutating endpoints.".to_string(),
            exposure: "Single incident EUR 269,000 at large scale, EUR 40,000 medium; cost of delay about EUR 1,661 per month large scale, calibration per component in annex.".to_string(),
            disclosure: "Reported privately to vendor security team 2026-12-19; no publication before fix or agreed timeline; credit requested for the reporter.".to_string(),
            caveats: vec![
                "SQLite, single process, loopback; Postgres/clustered behaviour may differ.".to_string(),
                "Rate limiter disabled in fixture, declared; may mitigate some deployments.".to_string(),
            ],
        });
        input
    }

    #[test]
    fn security_lead_compliant_report_passes_gate() {
        let input = triage_fixture();
        assert_eq!(verify_security_lead_report(&input), Vec::new());
        let score = crate::clarity::score_security_lead(&input);
        assert!(score.suitable, "{score:?}");
    }

    #[test]
    fn security_lead_missing_triage_layer_is_refused() {
        let input = crate::sample::sample_input();
        let violations = verify_security_lead_report(&input);
        assert!(
            violations
                .iter()
                .any(|v| v.rule == "security-lead-triage-missing"),
            "{violations:?}"
        );
        assert!(!crate::clarity::score_security_lead(&input).suitable);
    }

    #[test]
    fn security_lead_missing_reproduction_severity_or_fix_is_refused() {
        for mutate in [
            |i: &mut crate::schema::ReportInput| {
                i.security_lead.as_mut().unwrap().reproduction.clear()
            },
            |i: &mut crate::schema::ReportInput| i.security_lead.as_mut().unwrap().severity.clear(),
            |i: &mut crate::schema::ReportInput| {
                i.security_lead.as_mut().unwrap().fix_direction.clear()
            },
        ] {
            let mut input = triage_fixture();
            mutate(&mut input);
            assert!(
                !verify_security_lead_report(&input).is_empty(),
                "missing triage element must refuse"
            );
            assert!(!crate::clarity::score_security_lead(&input).suitable);
        }
    }

    #[test]
    fn security_lead_board_altitude_lead_is_refused() {
        let mut input = triage_fixture();
        input.security_lead.as_mut().unwrap().finding =
            "Approve the budget for the fix programme below by 15 January 2027.".to_string();
        let violations = verify_security_lead_report(&input);
        assert!(
            violations
                .iter()
                .any(|v| v.rule == "security-lead-no-board-lead"),
            "{violations:?}"
        );
    }
}
