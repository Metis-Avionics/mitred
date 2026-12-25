//! QCA clarity pipeline — quality/clarity assessment per audience.
//!
//! Leo, 2026-12-18: "we also need a QCA pipeline to rank our
//! documentation for clarity per each audience member, if it drives
//! the point according to said audience... If we gonna be doing
//! reporting to the board we can't be naming the techniques like
//! BSM, AC, MC, or any other techniques which would not be directly
//! relevant."
//!
//! Two readings of QCA, both served: the Quoted Companies Alliance
//! Corporate Governance Code is source material for what board
//! reporting owes its readers (see
//! `BOARD-MATERIALS-REFERENCE-2026-12-18.md` in the finish record);
//! this module is the quality/clarity assessment pipeline that
//! ranks an artefact for each audience and refuses, fail-closed,
//! below threshold for the declared audience.
//!
//! Scoring is machine-checkable and deterministic: decision
//! presence and position, money/date/owner presence, reading time,
//! sentence length, jargon density, operational-vocabulary leakage,
//! technique-name leakage, solution-before-how ordering, and
//! calibration labels. Every point lost is a named deduction; a
//! score without its deductions is not a verdict anyone can act on.
//!
//! Hard rule (Leo): board reporting does not name techniques.
//! BSM, AC, MC, Black-Scholes-Merton, Almgren-Chriss, Monte Carlo,
//! Bayesian, GNN, framework names and technique identifiers are
//! banned at board altitude unless directly relevant to the
//! decision — default banned, relevance must be explicit, and no
//! artefact to date has needed the exception. Annexes may name
//! techniques freely; the board layer may not. Enforced as named
//! `board-no-technique-names` violations in the audience gate and
//! as heavy clarity deductions, so the ranking and the gate agree.

use crate::audience::Audience;
use crate::board_paper::BoardPaperInput;
use crate::schema::ReportInput;

/// Technique / method names banned at board altitude. Matched
/// case-insensitively on word boundaries after normalising hyphens
/// and dictionary references (`[[almgren-chriss]]` is a technique
/// name wearing a dictionary badge; it still counts).
const TECHNIQUE_TERMS: &[&str] = &[
    "black scholes",
    "black scholes merton",
    "almgren chriss",
    "monte carlo",
    "bayesian",
    "graph neural",
    "gnn",
    "bsm",
    "att&ck",
    "d3fend",
    "capec",
    "cwe",
    "atlas",
    "greeks",
    "theta",
    "vega",
    "sharpe",
    "sortino",
    "kelly criterion",
    "six sigma",
    "lean six",
    "posterior",
    "likelihood ratio",
    "confusion matrix",
    "false positive",
    "false negative",
];

/// Abbreviations banned only in their capitalised form, because the
/// lowercase words are ordinary English ("ac" is not a word, but
/// "mc" appears in names; case is the signal the author meant the
/// technique).
const TECHNIQUE_ABBREVIATIONS: &[&str] = &["AC", "MC", "BSM", "GNN", "FAIR", "ALE"];

/// Method vocabulary: naming the how before the solution.
const METHOD_TERMS: &[&str] = &[
    "methodology",
    "we scanned",
    "we ran",
    "simulation",
    "modelled",
    "modeled",
    "algorithm",
    "pipeline",
    "heuristic",
];

/// Operational vocabulary (mirrors the audience gate's lead terms,
/// widened for density scoring over the whole board layer).
const OPERATIONAL_TERMS: &[&str] = &[
    "merge",
    "patch",
    "ticket",
    "pull request",
    "commit",
    "deploy",
    "scanner",
    "regression test",
    "branch",
    "vulnerabilities fixed",
    "backlog",
    "sprint",
];

const DECISION_VERBS: &[&str] = &[
    "approve",
    "accept",
    "authorise",
    "authorize",
    "decide",
    "agree",
    "note",
];

fn normalise(text: &str) -> String {
    // Every non-alphanumeric separator (hyphen, en/em dash, slash,
    // newline, dictionary brackets, runs of spaces) collapses to one
    // space, so spelling variants cannot smuggle a technique name
    // past the board gate ("Black\u{2013}Scholes", "Monte  Carlo").
    // `&` survives for ATT&CK.
    text.to_lowercase()
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '&' {
                c
            } else {
                ' '
            }
        })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Count word-boundary occurrences of `term` in normalised text.
fn count_term(normalised: &str, term: &str) -> usize {
    let mut count = 0;
    let mut rest = normalised;
    while let Some(pos) = rest.find(term) {
        let before_ok = pos == 0
            || !rest[..pos]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_alphanumeric());
        let after = &rest[pos + term.len()..];
        let after_ok =
            after.is_empty() || !after.chars().next().is_some_and(|c| c.is_alphanumeric());
        if before_ok && after_ok {
            count += 1;
        }
        rest = &rest[pos + term.len()..];
    }
    count
}

/// Technique identifiers such as T1068 or T1059.001 (ATT&CK shape).
fn count_technique_ids(text: &str) -> usize {
    let bytes = text.as_bytes();
    let mut count = 0;
    let mut i = 0;
    while i + 4 < bytes.len() {
        if bytes[i] == b'T'
            && bytes[i + 1..i + 5].iter().all(|b| b.is_ascii_digit())
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            count += 1;
            i += 5;
        } else {
            i += 1;
        }
    }
    count
}

/// Every technique name found in `texts`, as (term, occurrences).
/// This is the hard-rule detector the audience gate enforces.
pub fn technique_names(texts: &[&str]) -> Vec<(String, usize)> {
    let mut found: Vec<(String, usize)> = Vec::new();
    for text in texts {
        let normalised = normalise(text);
        for term in TECHNIQUE_TERMS {
            let n = count_term(&normalised, term);
            if n > 0 {
                match found.iter_mut().find(|(t, _)| t == term) {
                    Some(entry) => entry.1 += n,
                    None => found.push((term.to_string(), n)),
                }
            }
        }
        for abbr in TECHNIQUE_ABBREVIATIONS {
            // Capitalised-form match on the original text, skipping
            // terms already counted case-insensitively above.
            if TECHNIQUE_TERMS.contains(&abbr.to_lowercase().as_str()) {
                continue;
            }
            let n = count_term(text, abbr);
            if n > 0 {
                match found.iter_mut().find(|(t, _)| t == abbr) {
                    Some(entry) => entry.1 += n,
                    None => found.push((abbr.to_string(), n)),
                }
            }
        }
        let ids = count_technique_ids(text);
        if ids > 0 {
            match found.iter_mut().find(|(t, _)| t == "technique-id (T####)") {
                Some(entry) => entry.1 += ids,
                None => found.push(("technique-id (T####)".to_string(), ids)),
            }
        }
    }
    found.sort();
    found
}

fn count_terms(texts: &[&str], terms: &[&str]) -> usize {
    texts
        .iter()
        .map(|text| {
            let normalised = normalise(text);
            terms
                .iter()
                .map(|t| count_term(&normalised, t))
                .sum::<usize>()
        })
        .sum()
}

fn has_money(texts: &[&str]) -> bool {
    texts.iter().any(|text| {
        let has_symbol = text.contains('£') || text.contains('€') || text.contains('$');
        let has_code = ["GBP", "EUR", "USD"]
            .iter()
            .any(|c| count_term(text, c) > 0);
        (has_symbol || has_code) && text.chars().any(|c| c.is_ascii_digit())
    })
}

fn has_date(texts: &[&str]) -> bool {
    const MONTHS: &[&str] = &[
        "january",
        "february",
        "march",
        "april",
        "may",
        "june",
        "july",
        "august",
        "september",
        "october",
        "november",
        "december",
    ];
    texts.iter().any(|text| {
        let normalised = normalise(text);
        MONTHS.iter().any(|m| count_term(&normalised, m) > 0)
            || text
                .split(|c: char| !c.is_ascii_digit() && c != '-')
                .any(|tok| {
                    tok.len() == 10
                        && tok.as_bytes().get(4) == Some(&b'-')
                        && tok.as_bytes().get(7) == Some(&b'-')
                })
    })
}

fn sentences(texts: &[&str]) -> Vec<usize> {
    let mut lengths = Vec::new();
    for text in texts {
        for part in text.split(['.', '!', '?', ';']) {
            let words = part.split_whitespace().count();
            if words >= 3 {
                lengths.push(words);
            }
        }
    }
    lengths
}

/// One named deduction: rule, points lost, and why in plain words.
#[derive(Debug, Clone, PartialEq)]
pub struct Deduction {
    pub rule: &'static str,
    pub points: u32,
    pub detail: String,
}

/// A per-audience clarity ranking. `score` is 0–100; `suitable`
/// is score at or above the audience threshold. Fail-closed: an
/// artefact below threshold for its declared audience does not
/// render.
#[derive(Debug, Clone, PartialEq)]
pub struct ClarityScore {
    pub audience: Audience,
    pub score: u32,
    pub threshold: u32,
    pub suitable: bool,
    pub words: usize,
    pub deductions: Vec<Deduction>,
}

impl Audience {
    /// Minimum clarity score to be presented to this audience.
    pub fn clarity_threshold(self) -> u32 {
        match self {
            Audience::Board => 80,
            Audience::Executive => 75,
            Audience::Management => 70,
            Audience::Technical => 60,
            Audience::SecurityLead => 80,
        }
    }

    fn clarity_word_bound(self) -> usize {
        match self {
            Audience::Board => 1_800,
            Audience::Executive => 3_000,
            Audience::Management => 5_000,
            Audience::Technical => usize::MAX,
            Audience::SecurityLead => crate::audience::SECURITY_LEAD_WORD_BOUND,
        }
    }
}

/// The signals clarity is scored from, extracted per artefact kind.
pub struct ClaritySignals<'a> {
    /// The lead: decision line, or verdict plus first action. The
    /// point must be driven here, not on page four.
    pub lead: Vec<&'a str>,
    /// The whole decision-bearing layer (annex excluded).
    pub body: Vec<&'a str>,
    pub owner_present: bool,
    /// Money is present and its calibration state is labelled.
    pub calibration_labelled: bool,
    /// Evidence/framework substantiation present (technical point).
    pub evidence_present: bool,
}

pub fn score(audience: Audience, signals: &ClaritySignals) -> ClarityScore {
    let mut deductions: Vec<Deduction> = Vec::new();
    let mut deduct = |rule: &'static str, points: u32, detail: String| {
        if points > 0 {
            deductions.push(Deduction {
                rule,
                points,
                detail,
            });
        }
    };

    let words: usize = signals
        .body
        .iter()
        .map(|t| t.split_whitespace().count())
        .sum();
    let lead_normalised = normalise(&signals.lead.join(" "));

    // Decision presence and position: does it drive the point?
    let decision_word_index = lead_normalised
        .split_whitespace()
        .position(|w| DECISION_VERBS.contains(&w.trim_matches(|c: char| !c.is_alphabetic())));
    match (audience, decision_word_index) {
        (Audience::Technical | Audience::SecurityLead, _) => {}
        (_, None) => deduct(
            "decision-absent",
            25,
            "no decision verb (approve/accept/authorise) in the lead; the reader is not told what is being asked".to_string(),
        ),
        (_, Some(idx)) if idx > 30 => deduct(
            "decision-late",
            10,
            format!("the ask arrives {idx} words into the lead; a director who reads the first paragraph must already know it"),
        ),
        _ => {}
    }

    // Money, date, owner: the board triad.
    if !has_money(&signals.body) {
        let points = match audience {
            Audience::Board | Audience::Executive => 15,
            Audience::Management => 8,
            Audience::Technical | Audience::SecurityLead => 0,
        };
        deduct(
            "money-absent",
            points,
            "no money figure in the decision-bearing layer".to_string(),
        );
    } else if !signals.calibration_labelled {
        deduct(
            "calibration-unlabelled",
            10,
            "money figures present without a calibration label".to_string(),
        );
    }
    if !has_date(&signals.body) {
        let points = match audience {
            Audience::Board | Audience::Executive => 10,
            Audience::Management => 8,
            Audience::Technical | Audience::SecurityLead => 0,
        };
        deduct(
            "date-absent",
            points,
            "no date by which anything must happen".to_string(),
        );
    }
    if !signals.owner_present {
        let points = match audience {
            Audience::Technical | Audience::SecurityLead => 0,
            _ => 10,
        };
        deduct(
            "owner-absent",
            points,
            "no accountable owner named".to_string(),
        );
    }

    // Reading time.
    let bound = audience.clarity_word_bound();
    if words > bound {
        let over = (words - bound) as f64 / bound as f64;
        let points = ((over * 30.0).ceil() as u32).min(15);
        deduct(
            "reading-time",
            points,
            format!(
                "{words} words against a {bound}-word bound for a {} audience",
                audience.label()
            ),
        );
    }

    // Sentence length: executive language is short sentences.
    let lengths = sentences(&signals.body);
    if !lengths.is_empty() {
        let avg = lengths.iter().sum::<usize>() as f64 / lengths.len() as f64;
        let limit = match audience {
            Audience::Board => 22.0,
            Audience::Executive => 25.0,
            Audience::Management => 28.0,
            Audience::Technical => 35.0,
            Audience::SecurityLead => 28.0,
        };
        if avg > limit {
            let points = (((avg - limit) * 1.5).ceil() as u32).min(10);
            deduct(
                "sentence-length",
                points,
                format!(
                    "average sentence {avg:.1} words against a {limit:.0}-word {} limit",
                    audience.label()
                ),
            );
        }
        let long_share = lengths.iter().filter(|&&l| l > 40).count() as f64 / lengths.len() as f64;
        if long_share > 0.15 {
            deduct(
                "long-sentences",
                5,
                format!("{:.0}% of sentences exceed 40 words", long_share * 100.0),
            );
        }
    }

    // Technique names: banned at board altitude (hard rule),
    // penalised for executives, expected for technical readers.
    let techniques = technique_names(&signals.body);
    let technique_hits: usize = techniques.iter().map(|(_, n)| n).sum();
    if technique_hits > 0 {
        let (per_hit, cap) = match audience {
            Audience::Board => (8, 24),
            Audience::Executive => (3, 12),
            Audience::Management => (1, 4),
            // Framework/technique IDs are native language here.
            Audience::Technical | Audience::SecurityLead => (0, 0),
        };
        let named: Vec<String> = techniques.iter().map(|(t, n)| format!("{t}×{n}")).collect();
        deduct(
            "technique-names",
            (technique_hits as u32 * per_hit).min(cap),
            format!(
                "technique names in the {} layer: {}; methods belong in the annex, executive language only",
                audience.label(),
                named.join(", ")
            ),
        );
    }

    // Operational leakage: management's job presented upwards.
    let operational_hits = count_terms(&signals.body, OPERATIONAL_TERMS);
    if operational_hits > 0 {
        let (per_hit, cap) = match audience {
            Audience::Board => (4, 16),
            Audience::Executive => (2, 8),
            Audience::Management | Audience::Technical | Audience::SecurityLead => (0, 0),
        };
        deduct(
            "operational-leakage",
            (operational_hits as u32 * per_hit).min(cap),
            format!(
                "{operational_hits} operational term(s) in the {} layer",
                audience.label()
            ),
        );
    }

    // Solution before how: method vocabulary in the lead.
    let method_in_lead = count_terms(&signals.lead, METHOD_TERMS);
    if method_in_lead > 0 && !matches!(audience, Audience::Technical | Audience::SecurityLead) {
        deduct(
            "solution-before-how",
            10,
            "the lead names the method before the solution; opposite to academia".to_string(),
        );
    }

    // Technical readers are failed by altitude without evidence.
    if audience == Audience::Technical && !signals.evidence_present {
        deduct(
            "evidence-absent",
            25,
            "no evidence references or framework identifiers; a technical audience cannot verify anything here".to_string(),
        );
    }

    let lost: u32 = deductions.iter().map(|d| d.points).sum();
    let score = 100u32.saturating_sub(lost);
    let threshold = audience.clarity_threshold();
    ClarityScore {
        audience,
        score,
        threshold,
        suitable: score >= threshold,
        words,
        deductions,
    }
}

/// Board-facing texts of a board paper: deck item, risk paper and
/// reality check. The annex is exempt — techniques live there.
pub fn board_paper_texts(input: &BoardPaperInput) -> Vec<&str> {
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
    texts.extend(paper.exposure_table.headers.iter().map(String::as_str));
    texts.extend(
        paper
            .exposure_table
            .rows
            .iter()
            .flat_map(|row| row.iter().map(String::as_str)),
    );
    texts.extend(paper.exposure_notes.iter().map(String::as_str));
    for item in &paper.roadmap {
        texts.push(item.item.as_str());
        texts.push(item.by.as_str());
        texts.push(item.outcome.as_str());
    }
    for option in &paper.options {
        texts.push(option.option.as_str());
        texts.push(option.cost.as_str());
        texts.push(option.consequence.as_str());
    }
    texts.extend(paper.consequences_of_inaction.iter().map(String::as_str));
    if let Some(reality) = &input.reality_check {
        texts.push(reality.title.as_str());
        texts.extend(reality.paragraphs.iter().map(String::as_str));
        texts.extend(reality.bullets.iter().map(String::as_str));
    }
    texts
}

pub fn score_board_paper(input: &BoardPaperInput, audience: Audience) -> ClarityScore {
    let deck = &input.deck_item;
    let body = board_paper_texts(input);
    let calibration_labelled = body.iter().any(|t| {
        t.to_uppercase().contains("UNCALIBRATED") || t.to_uppercase().contains("CALIBRATED")
    });
    score(
        audience,
        &ClaritySignals {
            lead: vec![deck.decision_line.as_str(), deck.recommendation.as_str()],
            body,
            owner_present: !deck.owner.trim().is_empty(),
            calibration_labelled,
            evidence_present: false,
        },
    )
}

/// Board-layer texts of a client report. Findings, methodology and
/// annexes are exempt from the technique ban; the board layer is not.
pub fn report_board_texts(input: &ReportInput) -> Vec<&str> {
    let mut texts = Vec::new();
    if let Some(board) = &input.board {
        texts.push(board.verdict.as_str());
        for action in &board.actions {
            texts.push(action.title.as_str());
            texts.push(action.decision.as_str());
            texts.push(action.execute_by.as_str());
            texts.push(action.execute_by_basis.as_str());
            texts.push(action.ranking_basis.as_str());
        }
        texts.push(board.delay.statement.as_str());
        texts.extend(board.consequences_of_inaction.iter().map(String::as_str));
        texts.extend(board.already_fixed.iter().map(String::as_str));
        texts.extend(board.still_open.iter().map(String::as_str));
    }
    texts
}

pub fn score_report(input: &ReportInput, audience: Audience) -> ClarityScore {
    if audience == Audience::SecurityLead {
        return score_security_lead(input);
    }
    let body = report_board_texts(input);
    let (lead, owner_present) = match &input.board {
        Some(board) => {
            let mut lead = vec![board.verdict.as_str()];
            if let Some(first) = board.actions.first() {
                lead.push(first.title.as_str());
                lead.push(first.decision.as_str());
            }
            let owners = !board.actions.is_empty()
                && board.actions.iter().all(|a| !a.owner.trim().is_empty());
            (lead, owners)
        }
        None => (Vec::new(), false),
    };
    let calibration_labelled = body.iter().any(|t| {
        t.to_uppercase().contains("UNCALIBRATED") || t.to_uppercase().contains("CALIBRATED")
    });
    score(
        audience,
        &ClaritySignals {
            lead,
            body,
            owner_present,
            calibration_labelled,
            evidence_present: !input.findings.is_empty(),
        },
    )
}

/// Security-lead triage clarity (Leo, 2026-12-19): scored over the
/// triage layer only, because the first pass is the artefact for
/// this reader. Missing elements and board-budget lead are named
/// deductions; framework IDs cost nothing here.
pub fn score_security_lead(input: &ReportInput) -> ClarityScore {
    let audience = Audience::SecurityLead;
    let threshold = audience.clarity_threshold();
    let mut deductions: Vec<Deduction> = Vec::new();
    let mut deduct = |rule: &'static str, points: u32, detail: &str| {
        deductions.push(Deduction {
            rule,
            points,
            detail: detail.to_string(),
        });
    };
    let Some(triage) = &input.security_lead else {
        deduct(
            "triage-layer-absent",
            25,
            "no security-lead triage layer; finding/severity/reproduction are scattered past the board layer",
        );
        deduct(
            "board-budget-lead",
            20,
            "the first thing this reader meets is a board budget ask, not the finding",
        );
        deduct(
            "severity-not-in-first-pass",
            15,
            "argued CVSS severity is not findable in a 90-second first pass",
        );
        deduct(
            "reproduction-not-in-first-pass",
            15,
            "reproduction conditions are not findable in a 90-second first pass",
        );
        deduct(
            "mechanism-not-in-first-pass",
            5,
            "mechanism is not stated in the first pass",
        );
        deduct(
            "fix-not-in-first-pass",
            10,
            "fix direction is not stated in the first pass",
        );
        deduct(
            "disclosure-not-in-first-pass",
            5,
            "disclosure timeline/credit is not stated in the first pass",
        );
        deduct(
            "caveats-not-declared-up-front",
            5,
            "caveats are not declared up front",
        );
        return ClarityScore {
            audience,
            score: 0,
            threshold,
            suitable: false,
            words: 0,
            deductions,
        };
    };
    let texts: Vec<&str> = vec![
        triage.finding.as_str(),
        triage.severity.as_str(),
        triage.mechanism.as_str(),
        triage.fix_direction.as_str(),
        triage.exposure.as_str(),
        triage.disclosure.as_str(),
    ];
    let mut all: Vec<&str> = texts.clone();
    all.extend(triage.reproduction.iter().map(String::as_str));
    all.extend(triage.caveats.iter().map(String::as_str));
    let words: usize = all.iter().map(|t| t.split_whitespace().count()).sum();

    for (rule, points, name, text) in [
        ("finding-absent", 20, "finding", &triage.finding),
        ("severity-absent", 25, "severity", &triage.severity),
        ("mechanism-absent", 10, "mechanism", &triage.mechanism),
        ("fix-absent", 25, "fix direction", &triage.fix_direction),
        (
            "exposure-absent",
            10,
            "exposure/cost-of-delay",
            &triage.exposure,
        ),
        (
            "disclosure-absent",
            5,
            "disclosure timeline/credit",
            &triage.disclosure,
        ),
    ] {
        if text.trim().is_empty() {
            deduct(rule, points, &format!("triage {name} is empty"));
        }
    }
    if triage.reproduction.is_empty() {
        deduct(
            "reproduction-absent",
            25,
            "reproduction conditions missing from triage",
        );
    }
    if triage.caveats.is_empty() {
        deduct("caveats-absent", 5, "caveats not declared up front");
    }
    let severity = triage.severity.to_uppercase();
    if !triage.severity.trim().is_empty()
        && (!severity.contains("CVSS") || !severity.chars().any(|c| c.is_ascii_digit()))
    {
        deduct(
            "severity-unargued",
            10,
            "severity carries no argued CVSS score/vector",
        );
    }
    let lead = format!("{} {}", triage.finding, triage.severity).to_lowercase();
    if lead
        .split_whitespace()
        .take(30)
        .any(|w| matches!(w, "approve" | "budget" | "authorise" | "authorize"))
    {
        deduct(
            "board-budget-lead",
            20,
            "board budget language leads the triage layer",
        );
    }
    let joined = all.join(" ");
    let has_framework_id = ["CWE-", "CAPEC-", "D3-"]
        .iter()
        .any(|prefix| joined.contains(prefix))
        || technique_names(&[joined.as_str()])
            .iter()
            .any(|(term, _)| term.starts_with("technique-id"));
    if !has_framework_id {
        deduct(
            "framework-ids-absent",
            10,
            "no ATT&CK/CAPEC/CWE/D3FEND identifier in triage",
        );
    }
    if words > crate::audience::SECURITY_LEAD_WORD_BOUND {
        deduct(
            "reading-time",
            15,
            &format!(
                "triage layer {words} words exceeds the {}-word 90-second bound",
                crate::audience::SECURITY_LEAD_WORD_BOUND
            ),
        );
    }
    let lengths = sentences(&all);
    if !lengths.is_empty() {
        let avg = lengths.iter().sum::<usize>() as f64 / lengths.len() as f64;
        if avg > 28.0 {
            deduct(
                "sentence-length",
                (((avg - 28.0) * 1.5).ceil() as u32).min(10),
                &format!("average sentence {avg:.1} words against a 28-word security-lead limit"),
            );
        }
    }
    let lost: u32 = deductions.iter().map(|d| d.points).sum();
    let score = 100u32.saturating_sub(lost);
    ClarityScore {
        audience,
        score,
        threshold,
        suitable: score >= threshold,
        words,
        deductions,
    }
}

/// Rank an artefact for every audience, best first.
pub fn rank_all(scores: Vec<ClarityScore>) -> Vec<ClarityScore> {
    let mut scores = scores;
    scores.sort_by_key(|s| std::cmp::Reverse(s.score));
    scores
}

pub const ALL_AUDIENCES: [Audience; 5] = [
    Audience::Board,
    Audience::Executive,
    Audience::Management,
    Audience::Technical,
    Audience::SecurityLead,
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::board_paper::tests::fixture;

    #[test]
    fn technique_names_detected_including_dictionary_refs_and_ids() {
        let found = technique_names(&[
            "The [[almgren-chriss]] derivation and Monte Carlo agree with BSM; see T1068.",
        ]);
        let terms: Vec<&str> = found.iter().map(|(t, _)| t.as_str()).collect();
        assert!(terms.contains(&"almgren chriss"), "{found:?}");
        assert!(terms.contains(&"monte carlo"), "{found:?}");
        assert!(terms.contains(&"bsm"), "{found:?}");
        assert!(terms.contains(&"technique-id (T####)"), "{found:?}");
    }

    #[test]
    fn ordinary_words_are_not_techniques() {
        // "ac" lowercase, "atlas" as a book of maps is still banned
        // at board altitude by design; ordinary prose is clean.
        let found =
            technique_names(&["Approve the budget by November or accept the exposure in full."]);
        assert!(found.is_empty(), "{found:?}");
    }

    #[test]
    fn board_fixture_scores_suitable_for_board() {
        let input = fixture();
        let result = score_board_paper(&input, Audience::Board);
        assert!(result.suitable, "{result:?}");
    }

    #[test]
    fn technique_names_sink_board_score() {
        let mut input = fixture();
        input.risk_paper.exposure_notes = vec![
            "UNCALIBRATED. Monte Carlo and Black-Scholes-Merton and Bayesian GNN agree."
                .to_string(),
        ];
        let result = score_board_paper(&input, Audience::Board);
        assert!(
            result
                .deductions
                .iter()
                .any(|d| d.rule == "technique-names" && d.points >= 16),
            "{result:?}"
        );
    }

    #[test]
    fn operational_report_scores_higher_for_management_than_board() {
        let mut input = fixture();
        input.deck_item.decision_line =
            "Merge the branch, patch the scanner tickets and deploy the commit.".to_string();
        let board = score_board_paper(&input, Audience::Board);
        let management = score_board_paper(&input, Audience::Management);
        assert!(
            management.score > board.score,
            "{board:?} vs {management:?}"
        );
        assert!(!board.suitable, "{board:?}");
    }
}
