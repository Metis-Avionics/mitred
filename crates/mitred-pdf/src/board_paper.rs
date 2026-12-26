//! Board paper — the artefact a board actually reads.
//!
//! Client feedback (Bao-Y, 2026-12-18, round two): "It's not a board
//! report because the items are all operational. The board cares about
//! really high level decisions... it would be a board matter if there
//! is immediate threat and cyber needs 2m new budget. Otherwise the
//! risk is catastrophic. For you to merge 11 vulnerabilities I
//! couldn't care any less as the board — that's your job." Properly
//! addressed before an incident, a material cyber risk reaches the
//! board as either (1) one line in the board deck requiring approval
//! for budget, or (2) a risk assessment saying data is vulnerable,
//! with a roadmap to fix it and the budget required.
//!
//! This module renders exactly that shape and refuses anything else:
//! a one-page deck item (single decision line, budget, execute-by,
//! risk-appetite statement, quantified do-nothing consequence), a
//! short risk-assessment paper (vulnerability, quantified exposure,
//! roadmap, options including do-nothing), an optional reality-check
//! section for case studies written after an event, and an annex
//! carrying numbers, sources, methodology and unknowns. Operational
//! detail is annexed or omitted — by validation, not by taste:
//! the decision line is length-capped, a do-nothing option is
//! mandatory, money carries its calibration state, and a
//! hypothetical case study must label itself one.
//!
//! Modelled on public board-material formats: decision-first board
//! papers (title/meeting/author/for-decision header, recommendation
//! before position, decisions-and-costs table), CISO-to-board
//! reporting (posture against appetite, top scenarios in business
//! language, decisions required with the risk accepted if the board
//! chooses otherwise), and the UK Cyber Governance Code of Practice
//! (DSIT/NCSC, April 2025: risk management, strategy, people,
//! incident planning, assurance and oversight).

use crate::ReportError;
use crate::audience::{Audience, verify_audience};
use crate::dictionary;
use crate::pdf::{Block, Cover, Document, Tone, render_pdf};
use crate::schema::{CalibrationState, ExposureFigure, format_amount};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const BOARD_PAPER_SCHEMA_VERSION: &str = "mitred.board-paper/v1";

/// Maximum length of the single decision line. A board deck item is
/// one line; anything longer is a paper, not a deck item.
pub const DECISION_LINE_MAX_CHARS: usize = 320;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoardPaperInput {
    pub schema_version: String,
    /// True for a hypothetical / public-data case study. The label
    /// must then say so, and the cover is marked SAMPLE.
    pub hypothetical: bool,
    /// Printed on the cover, e.g. "CASE STUDY — HYPOTHETICAL
    /// ADVISORY BASED ON PUBLIC DATA ONLY".
    pub label: String,
    pub issuer: String,
    pub title: String,
    pub subtitle: String,
    /// `YYYY-MM-DD`, caller-supplied; the renderer reads no clock.
    pub date: String,
    pub reference: String,
    /// Declared audience; the suitability gate verifies the
    /// artefact against this profile and refuses on violation.
    /// Declared audience — required. Defaulting a missing
    /// declaration to Board would falsify the artefact's stated
    /// audience (fail-open sweep 2026-12-19).
    pub audience: Audience,
    pub prepared_for: String,
    pub prepared_by: String,
    pub deck_item: DeckItem,
    pub risk_paper: RiskPaper,
    /// Optional post-event reality check (case studies): what
    /// actually happened, against the paper that should have existed.
    #[serde(default)]
    pub reality_check: Option<RealityCheck>,
    pub annex: Annex,
}

/// The one-page board deck item: the single decision.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeckItem {
    /// The one line. Length-capped by validation.
    pub decision_line: String,
    pub recommendation: String,
    pub budget: ExposureFigure,
    /// `YYYY-MM-DD`.
    pub execute_by: String,
    pub execute_by_basis: String,
    /// Position against the board's stated risk appetite.
    pub risk_appetite: String,
    /// Quantified consequence of doing nothing. Mandatory.
    pub if_we_do_nothing: String,
    pub owner: String,
    /// How and when the board hears back (assurance cadence).
    pub reporting_back: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RiskPaper {
    pub purpose: String,
    /// The position in board language: what is at stake, at what scale.
    pub position: Vec<String>,
    /// The vulnerability, stated as a business exposure, not a
    /// technical finding list.
    pub vulnerability: Vec<String>,
    pub exposure_table: PaperTable,
    pub exposure_notes: Vec<String>,
    pub roadmap: Vec<RoadmapItem>,
    /// Options considered. Must include a do-nothing option.
    pub options: Vec<PaperOption>,
    pub consequences_of_inaction: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaperTable {
    pub headers: Vec<String>,
    pub rows: Vec<Vec<String>>,
    /// Relative column widths; must match the header count.
    pub widths: Vec<f32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoadmapItem {
    pub item: String,
    pub owner: String,
    /// `YYYY-MM-DD` or a stated quarter.
    pub by: String,
    /// The board-visible outcome, not the engineering task.
    pub outcome: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaperOption {
    pub option: String,
    pub cost: String,
    pub consequence: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealityCheck {
    pub title: String,
    pub paragraphs: Vec<String>,
    pub bullets: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Annex {
    pub numbers: Vec<String>,
    pub methodology: Vec<String>,
    /// What is not known. Mandatory and non-empty: unknown stays
    /// labelled unknown.
    pub unknowns: Vec<String>,
    pub sources: Vec<String>,
}

fn invalid(field: &str, reason: &str) -> ReportError {
    ReportError::InvalidInput {
        field: field.to_string(),
        reason: reason.to_string(),
    }
}

fn require(field: &str, text: &str) -> Result<(), ReportError> {
    if text.trim().is_empty() {
        return Err(invalid(field, "must not be empty"));
    }
    Ok(())
}

fn require_paras(field: &str, paras: &[String]) -> Result<(), ReportError> {
    if paras.is_empty() {
        return Err(invalid(field, "must contain at least one paragraph"));
    }
    for para in paras {
        require(field, para)?;
    }
    Ok(())
}

fn require_date(field: &str, text: &str) -> Result<(), ReportError> {
    let bytes = text.as_bytes();
    let shape_ok = bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit());
    if !shape_ok {
        return Err(invalid(field, "must be a YYYY-MM-DD date"));
    }
    Ok(())
}

/// Fail-closed validation. A board paper that buries the decision,
/// omits the do-nothing consequence, prints unlabelled money or
/// disguises a hypothetical as an engagement does not render.
pub fn validate_board_paper(input: &BoardPaperInput) -> Result<(), ReportError> {
    if input.schema_version != BOARD_PAPER_SCHEMA_VERSION {
        return Err(invalid("schema_version", "must be mitred.board-paper/v1"));
    }
    require("label", &input.label)?;
    if input.hypothetical {
        let label = input.label.to_uppercase();
        if !label.contains("CASE STUDY") || !label.contains("PUBLIC DATA") {
            return Err(invalid(
                "label",
                "a hypothetical board paper must label itself a case study based on public data",
            ));
        }
    }
    require("issuer", &input.issuer)?;
    require("title", &input.title)?;
    require("subtitle", &input.subtitle)?;
    require_date("date", &input.date)?;
    require("reference", &input.reference)?;
    require("prepared_for", &input.prepared_for)?;
    require("prepared_by", &input.prepared_by)?;

    let deck = &input.deck_item;
    require("deck_item.decision_line", &deck.decision_line)?;
    if deck.decision_line.chars().count() > DECISION_LINE_MAX_CHARS {
        return Err(invalid(
            "deck_item.decision_line",
            "a board deck item is one line; shorten it or move detail to the risk paper",
        ));
    }
    require("deck_item.recommendation", &deck.recommendation)?;
    if deck.budget.amount <= 0.0 || !deck.budget.amount.is_finite() {
        return Err(invalid(
            "deck_item.budget",
            "the budget ask must be a positive, finite figure",
        ));
    }
    require("deck_item.budget.basis", &deck.budget.basis)?;
    if let CalibrationState::Refused { reason } = &deck.budget.calibration {
        return Err(ReportError::RefusedFigure {
            field: "deck_item.budget".to_string(),
            reason: reason.clone(),
        });
    }
    require_date("deck_item.execute_by", &deck.execute_by)?;
    require("deck_item.execute_by_basis", &deck.execute_by_basis)?;
    require("deck_item.risk_appetite", &deck.risk_appetite)?;
    require("deck_item.if_we_do_nothing", &deck.if_we_do_nothing)?;
    require("deck_item.owner", &deck.owner)?;
    require("deck_item.reporting_back", &deck.reporting_back)?;

    let paper = &input.risk_paper;
    require("risk_paper.purpose", &paper.purpose)?;
    require_paras("risk_paper.position", &paper.position)?;
    require_paras("risk_paper.vulnerability", &paper.vulnerability)?;
    if paper.exposure_table.headers.is_empty()
        || paper.exposure_table.widths.len() != paper.exposure_table.headers.len()
        || paper.exposure_table.rows.is_empty()
        || paper
            .exposure_table
            .rows
            .iter()
            .any(|row| row.len() != paper.exposure_table.headers.len())
    {
        return Err(invalid(
            "risk_paper.exposure_table",
            "headers, widths and every row must agree and be non-empty",
        ));
    }
    require_paras("risk_paper.exposure_notes", &paper.exposure_notes)?;
    if paper.roadmap.is_empty() {
        return Err(invalid("risk_paper.roadmap", "must not be empty"));
    }
    for item in &paper.roadmap {
        require("risk_paper.roadmap.item", &item.item)?;
        require("risk_paper.roadmap.owner", &item.owner)?;
        require("risk_paper.roadmap.by", &item.by)?;
        require("risk_paper.roadmap.outcome", &item.outcome)?;
    }
    if paper.options.len() < 2
        || !paper
            .options
            .iter()
            .any(|o| o.option.to_lowercase().contains("nothing"))
    {
        return Err(invalid(
            "risk_paper.options",
            "options must include an explicit do-nothing option with its consequence",
        ));
    }
    for option in &paper.options {
        require("risk_paper.options.option", &option.option)?;
        require("risk_paper.options.cost", &option.cost)?;
        require("risk_paper.options.consequence", &option.consequence)?;
    }
    require_paras(
        "risk_paper.consequences_of_inaction",
        &paper.consequences_of_inaction,
    )?;

    if let Some(reality) = &input.reality_check {
        require("reality_check.title", &reality.title)?;
        require_paras("reality_check.paragraphs", &reality.paragraphs)?;
        require_paras("reality_check.bullets", &reality.bullets)?;
    }

    require_paras("annex.numbers", &input.annex.numbers)?;
    require_paras("annex.methodology", &input.annex.methodology)?;
    require_paras("annex.unknowns", &input.annex.unknowns)?;
    if input.annex.sources.len() < 3 {
        return Err(invalid(
            "annex.sources",
            "at least three sources are required; a board paper states its evidence",
        ));
    }
    require_paras("annex.sources", &input.annex.sources)?;
    Ok(())
}

fn resolve(text: &str, used: &mut BTreeSet<String>) -> Result<String, ReportError> {
    let (printed, terms) = dictionary::resolve_references(text)?;
    used.extend(terms);
    Ok(printed)
}

fn paras(
    blocks: &mut Vec<Block>,
    texts: &[String],
    used: &mut BTreeSet<String>,
) -> Result<(), ReportError> {
    for text in texts {
        blocks.push(Block::Para(resolve(text, used)?));
    }
    Ok(())
}

/// Render a validated board paper to deterministic PDF bytes.
pub fn render_board_paper(input: &BoardPaperInput) -> Result<Vec<u8>, ReportError> {
    validate_board_paper(input)?;
    let violations = verify_audience(input);
    if !violations.is_empty() {
        let named: Vec<String> = violations
            .iter()
            .map(|v| format!("{}: {}", v.rule, v.detail))
            .collect();
        return Err(invalid(
            "audience",
            &format!(
                "artefact is not suitable for its declared {} audience — {}",
                input.audience.label(),
                named.join("; ")
            ),
        ));
    }
    dictionary::validate_dictionary()?;
    let mut used = BTreeSet::new();
    let deck = &input.deck_item;
    let paper = &input.risk_paper;

    let mut blocks = Vec::new();

    // ---- 1. The board deck item (one page by construction) ----
    blocks.push(Block::H1(
        "1  Board deck item — decision required".to_string(),
    ));
    blocks.push(Block::KeyValues(vec![
        ("For".to_string(), "Decision".to_string()),
        (
            "Prepared for".to_string(),
            resolve(&input.prepared_for, &mut used)?,
        ),
        (
            "Prepared by".to_string(),
            resolve(&input.prepared_by, &mut used)?,
        ),
        ("Date".to_string(), input.date.clone()),
        ("Reference".to_string(), input.reference.clone()),
    ]));
    blocks.push(Block::Callout {
        title: "The decision".to_string(),
        body: resolve(&deck.decision_line, &mut used)?,
        tone: Tone::Warn,
    });
    blocks.push(Block::Para(resolve(&deck.recommendation, &mut used)?));
    blocks.push(Block::KeyValues(vec![
        (
            "Budget requested".to_string(),
            format!(
                "{} {} — {} ({})",
                deck.budget.currency.code(),
                format_amount(deck.budget.amount),
                resolve(&deck.budget.basis, &mut used)?,
                deck.budget.calibration.label()
            ),
        ),
        (
            "Execute by".to_string(),
            format!(
                "{} — {}",
                deck.execute_by,
                resolve(&deck.execute_by_basis, &mut used)?
            ),
        ),
        (
            "Risk appetite".to_string(),
            resolve(&deck.risk_appetite, &mut used)?,
        ),
        ("Owner".to_string(), resolve(&deck.owner, &mut used)?),
        (
            "Reporting back".to_string(),
            resolve(&deck.reporting_back, &mut used)?,
        ),
    ]));
    blocks.push(Block::Callout {
        title: "If we do nothing".to_string(),
        body: resolve(&deck.if_we_do_nothing, &mut used)?,
        tone: Tone::Danger,
    });
    blocks.push(Block::Para(
        "Below this page: the supporting risk assessment. The board \
         decides the line above; delivery is management's job."
            .to_string(),
    ));

    // ---- 2. Risk assessment paper ----
    blocks.push(Block::PageBreak);
    blocks.push(Block::H1("2  Risk assessment".to_string()));
    blocks.push(Block::H2("Purpose".to_string()));
    blocks.push(Block::Para(resolve(&paper.purpose, &mut used)?));
    blocks.push(Block::H2("The position".to_string()));
    paras(&mut blocks, &paper.position, &mut used)?;
    blocks.push(Block::H2("The vulnerability".to_string()));
    paras(&mut blocks, &paper.vulnerability, &mut used)?;
    blocks.push(Block::H2("Quantified exposure".to_string()));
    let mut headers = Vec::new();
    for header in &paper.exposure_table.headers {
        headers.push(resolve(header, &mut used)?);
    }
    let mut rows = Vec::new();
    for row in &paper.exposure_table.rows {
        let mut printed = Vec::new();
        for cell in row {
            printed.push(resolve(cell, &mut used)?);
        }
        rows.push(printed);
    }
    blocks.push(Block::Table {
        headers,
        rows,
        widths: paper.exposure_table.widths.clone(),
    });
    paras(&mut blocks, &paper.exposure_notes, &mut used)?;
    blocks.push(Block::H2(
        "Roadmap — outcomes the board will see".to_string(),
    ));
    let mut roadmap_rows = Vec::new();
    for item in &paper.roadmap {
        roadmap_rows.push(vec![
            resolve(&item.item, &mut used)?,
            resolve(&item.owner, &mut used)?,
            resolve(&item.by, &mut used)?,
            resolve(&item.outcome, &mut used)?,
        ]);
    }
    blocks.push(Block::Table {
        headers: vec![
            "Item".to_string(),
            "Owner".to_string(),
            "By".to_string(),
            "Board-visible outcome".to_string(),
        ],
        rows: roadmap_rows,
        widths: vec![1.4, 0.8, 0.7, 2.1],
    });
    blocks.push(Block::H2("Options".to_string()));
    let mut option_rows = Vec::new();
    for option in &paper.options {
        option_rows.push(vec![
            resolve(&option.option, &mut used)?,
            resolve(&option.cost, &mut used)?,
            resolve(&option.consequence, &mut used)?,
        ]);
    }
    blocks.push(Block::Table {
        headers: vec![
            "Option".to_string(),
            "Cost".to_string(),
            "Consequence".to_string(),
        ],
        rows: option_rows,
        widths: vec![1.2, 0.9, 2.9],
    });
    blocks.push(Block::H2("Consequences of inaction".to_string()));
    for text in &paper.consequences_of_inaction {
        blocks.push(Block::Bullet(resolve(text, &mut used)?));
    }

    // ---- 3. Reality check (case studies) ----
    if let Some(reality) = &input.reality_check {
        blocks.push(Block::PageBreak);
        blocks.push(Block::H1(format!(
            "3  {}",
            resolve(&reality.title, &mut used)?
        )));
        paras(&mut blocks, &reality.paragraphs, &mut used)?;
        for bullet in &reality.bullets {
            blocks.push(Block::Bullet(resolve(bullet, &mut used)?));
        }
    }

    // ---- Annex ----
    blocks.push(Block::PageBreak);
    blocks.push(Block::H1(
        "Annex  Numbers, methodology, unknowns, sources".to_string(),
    ));
    blocks.push(Block::H2("A.1  Numbers and their basis".to_string()));
    paras(&mut blocks, &input.annex.numbers, &mut used)?;
    blocks.push(Block::H2("A.2  Methodology".to_string()));
    paras(&mut blocks, &input.annex.methodology, &mut used)?;
    blocks.push(Block::H2("A.3  What is not known".to_string()));
    for text in &input.annex.unknowns {
        blocks.push(Block::Bullet(resolve(text, &mut used)?));
    }
    blocks.push(Block::H2("A.4  Sources".to_string()));
    for source in &input.annex.sources {
        blocks.push(Block::Bullet(resolve(source, &mut used)?));
    }
    if !used.is_empty() {
        blocks.push(Block::H2("A.5  Glossary".to_string()));
        let mut rows = Vec::new();
        for id in &used {
            if let Some(term) = dictionary::lookup(id) {
                rows.push(vec![term.term.to_string(), term.plain.to_string()]);
            }
        }
        blocks.push(Block::Table {
            headers: vec!["Term".to_string(), "Meaning".to_string()],
            rows,
            widths: vec![1.2, 3.8],
        });
    }

    let document = Document {
        cover: Some(Cover {
            issuer: input.issuer.clone(),
            issuer_sub: "Quantified cyber risk — board reporting".to_string(),
            title: input.title.clone(),
            subtitle: input.subtitle.clone(),
            sample: input.hypothetical,
            meta: vec![
                ("Label".to_string(), input.label.clone()),
                ("Date".to_string(), input.date.clone()),
                ("Reference".to_string(), input.reference.clone()),
                ("Prepared for".to_string(), input.prepared_for.clone()),
                ("Audience".to_string(), input.audience.label().to_string()),
            ],
            notice: if input.hypothetical {
                "CASE STUDY. Hypothetical advisory prepared from public data only. \
                 No system of the named organisation was probed, scanned or contacted. \
                 Figures are illustrative and carry their calibration state; \
                 they are not a statement about the organisation's actual \
                 internal position, controls or losses."
                    .to_string()
            } else {
                "Board paper. Figures carry their calibration state; \
                 uncalibrated figures are illustrative, not measured losses."
                    .to_string()
            },
        }),
        blocks,
        header_left: input.issuer.clone(),
        header_right: input.reference.clone(),
        footer_left: input.label.clone(),
        title: input.title.clone(),
        author: input.issuer.clone(),
        subject: input.subtitle.clone(),
        date: input.date.clone(),
    };
    render_pdf(&document)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::schema::Currency;

    pub(crate) fn fixture() -> BoardPaperInput {
        BoardPaperInput {
            schema_version: BOARD_PAPER_SCHEMA_VERSION.to_string(),
            hypothetical: true,
            label: "CASE STUDY — HYPOTHETICAL ADVISORY BASED ON PUBLIC DATA ONLY".to_string(),
            issuer: "Mētis Avionics".to_string(),
            title: "Test board paper".to_string(),
            subtitle: "Decision first".to_string(),
            date: "2026-12-18".to_string(),
            reference: "TEST-1".to_string(),
            audience: Audience::Board,
            prepared_for: "The board (case study)".to_string(),
            prepared_by: "Mētis Avionics".to_string(),
            deck_item: DeckItem {
                decision_line: "Approve GBP 2,000,000 by 2026-11-15 to reduce a \
                                quantified client-data exposure, or accept it."
                    .to_string(),
                recommendation: "Approve the budget; management owns delivery.".to_string(),
                budget: ExposureFigure {
                    amount: 2_000_000.0,
                    currency: Currency::GBP,
                    basis: "12-month programme".to_string(),
                    calibration: CalibrationState::Uncalibrated {
                        reason: "per-quantity: budget component assumption-driven, \
                                 argued programme cost"
                            .to_string(),
                    },
                    interval: Some((1_500_000.0, 2_500_000.0)),
                    provenance: Some("board paper test fixture".to_string()),
                    assumptions: vec!["programme scope as stated".to_string()],
                },
                execute_by: "2026-11-15".to_string(),
                execute_by_basis: "cost-of-delay derivation in the annex".to_string(),
                risk_appetite: "Outside appetite.".to_string(),
                if_we_do_nothing: "Expected loss continues at about GBP 7m a year.".to_string(),
                owner: "Chief executive".to_string(),
                reporting_back: "Quarterly, against outcomes.".to_string(),
            },
            risk_paper: RiskPaper {
                purpose: "To ask for a decision.".to_string(),
                position: vec!["Client data is the crown jewel.".to_string()],
                vulnerability: vec!["One event exposes identity plus balances.".to_string()],
                exposure_table: PaperTable {
                    headers: vec!["Scenario".to_string(), "Loss".to_string()],
                    rows: vec![vec!["Central".to_string(), "GBP 49m".to_string()]],
                    widths: vec![1.0, 1.0],
                },
                exposure_notes: vec!["UNCALIBRATED/ILLUSTRATIVE.".to_string()],
                roadmap: vec![RoadmapItem {
                    item: "Segment crown-jewel data".to_string(),
                    owner: "CISO".to_string(),
                    by: "2027-Q2".to_string(),
                    outcome: "Bulk export impossible by design.".to_string(),
                }],
                options: vec![
                    PaperOption {
                        option: "Approve the programme".to_string(),
                        cost: "GBP 2m".to_string(),
                        consequence: "Exposure reduced.".to_string(),
                    },
                    PaperOption {
                        option: "Do nothing".to_string(),
                        cost: "GBP 0 now".to_string(),
                        consequence: "Exposure accepted in full.".to_string(),
                    },
                ],
                consequences_of_inaction: vec!["Regulatory and client harm.".to_string()],
            },
            reality_check: None,
            annex: Annex {
                numbers: vec!["Basis stated.".to_string()],
                methodology: vec!["Monte Carlo, seeded.".to_string()],
                unknowns: vec!["Affected count undisclosed.".to_string()],
                sources: vec![
                    "Source one".to_string(),
                    "Source two".to_string(),
                    "Source three".to_string(),
                ],
            },
        }
    }

    #[test]
    fn valid_board_paper_renders_deterministically() {
        let input = fixture();
        let a = render_board_paper(&input).expect("render");
        let b = render_board_paper(&input).expect("render");
        assert_eq!(a, b);
        let info = crate::validate_pdf(&a).expect("valid pdf");
        assert!(info.pages >= 4, "pages {}", info.pages);
        let text = crate::extract_text(&a);
        assert!(text.contains("decision required"), "deck item present");
        assert!(text.contains("If we do nothing"), "do-nothing present");
    }

    #[test]
    fn hypothetical_without_case_study_label_refused() {
        let mut input = fixture();
        input.label = "Board paper".to_string();
        assert!(render_board_paper(&input).is_err());
    }

    #[test]
    fn missing_do_nothing_option_refused() {
        let mut input = fixture();
        input.risk_paper.options[1].option = "Defer".to_string();
        assert!(render_board_paper(&input).is_err());
    }

    #[test]
    fn overlong_decision_line_refused() {
        let mut input = fixture();
        input.deck_item.decision_line = "x".repeat(DECISION_LINE_MAX_CHARS + 1);
        assert!(render_board_paper(&input).is_err());
    }

    #[test]
    fn refused_budget_figure_refused() {
        let mut input = fixture();
        input.deck_item.budget.calibration = CalibrationState::Refused {
            reason: "no basis".to_string(),
        };
        assert!(render_board_paper(&input).is_err());
    }
}
