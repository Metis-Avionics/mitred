//! ReportInput → branded document layout.
//!
//! Board-first by construction (client feedback, 2026-12-18:
//! "executive summary needs solution before the 'how', opposite to
//! academia"). Fixed template: cover, 1 decisions required (board
//! layer), 2 what we found, 3 findings solution-first, 4 quantified
//! exposure, 5 worked example, then annexes — how to read,
//! methodology, verification & honesty, glossary, references. The
//! honesty furniture never moves: status labels, calibration
//! labels, "none recorded" framework rows, SAMPLE marking, page
//! numbers, glossary of exactly the terms used.

use crate::ReportError;
use crate::dictionary;
use crate::pdf::{Block, Cover, Document, Tone};
use crate::schema::{
    BoardLayer, ExposureFigure, Finding, FindingStatus, ReportInput, SecurityLeadLayer,
    WorkedExample, format_amount,
};
use std::collections::BTreeSet;

fn resolve(text: &str, used: &mut BTreeSet<String>) -> Result<String, ReportError> {
    let (printed, terms) = dictionary::resolve_references(text)?;
    used.extend(terms);
    Ok(printed)
}

/// Amount with currency code, without the calibration label (table
/// headers and surrounding callouts carry the label; the figure in
/// the data always carries its own calibration state).
fn money(figure: &ExposureFigure) -> String {
    format!(
        "{} {}",
        figure.currency.code(),
        format_amount(figure.amount)
    )
}

fn framework_line(ids: &[String]) -> String {
    if ids.is_empty() {
        "none recorded".to_string()
    } else {
        ids.join(", ")
    }
}

/// Security-lead triage: rendered before the board layer so the
/// 90-second first pass meets finding/severity/reproduction first.
/// Element order is the triage order, structural in the schema.
fn security_lead_blocks(
    triage: &SecurityLeadLayer,
    used: &mut BTreeSet<String>,
) -> Result<Vec<Block>, ReportError> {
    let mut blocks = vec![
        Block::H1("Security lead triage — 90-second read".to_string()),
        Block::Para(format!("**Finding.** {}", resolve(&triage.finding, used)?)),
        Block::Para(format!(
            "**Severity.** {}",
            resolve(&triage.severity, used)?
        )),
        Block::H2("Reproduction conditions".to_string()),
    ];
    for item in &triage.reproduction {
        blocks.push(Block::Bullet(resolve(item, used)?));
    }
    blocks.push(Block::Para(format!(
        "**Mechanism.** {}",
        resolve(&triage.mechanism, used)?
    )));
    blocks.push(Block::Para(format!(
        "**Fix direction.** {}",
        resolve(&triage.fix_direction, used)?
    )));
    blocks.push(Block::Para(format!(
        "**Exposure and cost of delay.** {}",
        resolve(&triage.exposure, used)?
    )));
    blocks.push(Block::Para(format!(
        "**Disclosure timeline and credit.** {}",
        resolve(&triage.disclosure, used)?
    )));
    blocks.push(Block::H2("Caveats, declared up front".to_string()));
    for item in &triage.caveats {
        blocks.push(Block::Bullet(resolve(item, used)?));
    }
    blocks.push(Block::Para(
        "Security leads can assign from here; the board layer and annexes carry          the decision, evidence and definitions behind this page."
            .to_string(),
    ));
    Ok(blocks)
}

/// Section 1: the board layer. Verdict, recommended actions ranked
/// with owners and execute-by dates, cost of delay, consequences of
/// inaction, already-fixed versus still-open. Decisions first;
/// method and evidence live in the annexes.
fn board_blocks(
    board: &BoardLayer,
    used: &mut BTreeSet<String>,
) -> Result<Vec<Block>, ReportError> {
    let mut blocks = vec![
        Block::H1("1  Decisions required".to_string()),
        Block::Para(resolve(&board.verdict, used)?),
        Block::H2("Recommended actions, in order".to_string()),
    ];
    blocks.push(Block::Para(resolve(
        "Each [[recommended-action]] is stated as a decision, ranked by \
         [[expected-loss]] where money is defensibly quantified and by stated basis \
         where it is not. Detail and evidence follow in sections 2–4 and the annexes.",
        used,
    )?));
    let rows: Vec<Vec<String>> = board
        .actions
        .iter()
        .enumerate()
        .map(|(i, a)| {
            vec![
                format!("{}", i + 1),
                a.title.clone(),
                a.owner.clone(),
                a.execute_by.clone(),
                match &a.expected_loss {
                    Some(figure) => figure.render(),
                    None => "not quantified".to_string(),
                },
            ]
        })
        .collect();
    blocks.push(Block::Table {
        headers: vec![
            "#".to_string(),
            "Action".to_string(),
            "Owner".to_string(),
            "Execute by".to_string(),
            "Expected loss removed".to_string(),
        ],
        rows,
        widths: vec![0.35, 2.7, 1.35, 1.05, 2.25],
    });
    for (i, action) in board.actions.iter().enumerate() {
        blocks.push(Block::Bullet(format!(
            "**{}. {}** — {} Owner: {}. Execute by {} ({}). Ranked here: {}.              Findings: {}.",
            i + 1,
            action.title,
            resolve(&action.decision, used)?,
            action.owner,
            action.execute_by,
            resolve(&action.execute_by_basis, used)?,
            resolve(&action.ranking_basis, used)?,
            action.finding_ids.join(", ")
        )));
    }

    blocks.push(Block::H2("What waiting costs".to_string()));
    let mut delay_body = resolve(&board.delay.statement, used)?;
    if let Some(week) = &board.delay.per_week {
        delay_body.push_str(&format!(" Per week of delay: {}.", week.render()));
    }
    if let Some(month) = &board.delay.per_month {
        delay_body.push_str(&format!(" Per month of delay: {}.", month.render()));
    }
    blocks.push(Block::Callout {
        title: "Cost of delay".to_string(),
        body: delay_body,
        tone: Tone::Warn,
    });
    blocks.push(Block::H2("Consequences of inaction".to_string()));
    for consequence in &board.consequences_of_inaction {
        blocks.push(Block::Bullet(resolve(consequence, used)?));
    }

    blocks.push(Block::H2("Already fixed".to_string()));
    if board.already_fixed.is_empty() {
        blocks.push(Block::Para(
            "None recorded as fixed in this engagement.".to_string(),
        ));
    } else {
        for item in &board.already_fixed {
            blocks.push(Block::Bullet(resolve(item, used)?));
        }
    }
    blocks.push(Block::H2(
        "Still open — honesty labels preserved".to_string(),
    ));
    if board.still_open.is_empty() {
        blocks.push(Block::Para(
            "Nothing carried open: every item is verified or formally accepted.".to_string(),
        ));
    } else {
        for item in &board.still_open {
            blocks.push(Block::Bullet(resolve(item, used)?));
        }
    }
    blocks.push(Block::Para(
        "Directors can stop here. Sections 2–4 state what was found and what it is \
         worth; the annexes carry method, verification evidence and definitions for \
         any reader who wants to pull the thread."
            .to_string(),
    ));
    Ok(blocks)
}

fn finding_blocks(f: &Finding, used: &mut BTreeSet<String>) -> Result<Vec<Block>, ReportError> {
    let mut blocks = Vec::new();
    blocks.push(Block::H2(format!("{} — {}", f.id, f.title)));
    let (tone, status_body) = match f.status {
        FindingStatus::Candidate => (
            Tone::Warn,
            "This is a recorded candidate, not a verified finding. The evidence below \
             supports taking it seriously; it does not yet prove the flaw. Do not quote \
             it externally as a confirmed vulnerability."
                .to_string(),
        ),
        FindingStatus::Verified => (
            Tone::Good,
            format!(
                "Proven by direct check. Verification reference: {}",
                f.verification_reference.as_deref().unwrap_or("")
            ),
        ),
        FindingStatus::Inconclusive => (
            Tone::Info,
            "The available evidence does not settle this item either way. It is carried \
             as an open question, not rounded into a pass or a failure."
                .to_string(),
        ),
    };
    blocks.push(Block::Callout {
        title: format!(
            "Status: {}  ·  Severity: {}",
            f.status.label(),
            f.severity.label()
        ),
        body: status_body,
        tone,
    });
    // Solution before how: the fix leads, evidence beneath it.
    blocks.push(Block::H3("Solution".to_string()));
    blocks.push(Block::Para(resolve(&f.recommendation, used)?));
    blocks.push(Block::H3("What this means".to_string()));
    blocks.push(Block::Para(resolve(&f.plain_summary, used)?));
    blocks.push(Block::H3("Technical detail".to_string()));
    blocks.push(Block::Para(resolve(&f.detail, used)?));

    let posterior = match (f.posterior, &f.posterior_basis) {
        (Some(p), Some(basis)) => format!("{p:.2} — {basis}"),
        (Some(p), None) => format!("{p:.2}"),
        _ => "not quantified".to_string(),
    };
    let exposure = match &f.exposure {
        Some(figure) => format!("{} — {}", figure.render(), figure.basis),
        None => "not quantified".to_string(),
    };
    blocks.push(Block::KeyValues(vec![
        (
            "MITRE ATT&CK".to_string(),
            framework_line(&f.framework_ids.attack),
        ),
        (
            "MITRE D3FEND".to_string(),
            framework_line(&f.framework_ids.d3fend),
        ),
        (
            "MITRE ATLAS".to_string(),
            if f.framework_ids.atlas.is_empty() {
                match &f.framework_ids.atlas_not_applicable_reason {
                    Some(reason) => format!("not applicable — {reason}"),
                    None => framework_line(&f.framework_ids.atlas),
                }
            } else {
                framework_line(&f.framework_ids.atlas)
            },
        ),
        ("CAPEC".to_string(), framework_line(&f.framework_ids.capec)),
        ("CWE".to_string(), framework_line(&f.framework_ids.cwe)),
        ("Posterior".to_string(), posterior),
        ("Exposure".to_string(), exposure),
        (
            "Known vulnerability".to_string(),
            f.vulnerability_reference.clone(),
        ),
        ("Evidence".to_string(), f.evidence_refs.join("; ")),
    ]));
    if let Some(d) = &f.defence {
        blocks.push(Block::H3("How this surface is defended".to_string()));
        for (name, items) in [
            ("Detection", &d.detection),
            ("Prevention", &d.prevention),
            ("Mitigation and containment", &d.mitigation),
            ("Recovery", &d.recovery),
            ("Validation", &d.validation),
        ] {
            if items.is_empty() {
                continue;
            }
            blocks.push(Block::Para(format!("{name}:")));
            for item in items {
                blocks.push(Block::Bullet(resolve(item, used)?));
            }
        }
    }
    Ok(blocks)
}

/// Section 5: the worked example. Board question first, honesty
/// label in a callout that cannot be missed, then scenario, the
/// disagreeing records, exposure build-up, execution timeline,
/// cost-of-delay curve and consequences of inaction. Table money
/// columns carry the calibration label in the column header, with
/// the full label repeated in the surrounding callouts; every
/// figure in the data carries its own calibration state regardless.
fn worked_example_blocks(
    example: &WorkedExample,
    input: &ReportInput,
    used: &mut BTreeSet<String>,
) -> Result<Vec<Block>, ReportError> {
    let mut blocks = Vec::new();
    blocks.push(Block::H1(format!("5  Worked example — {}", example.title)));
    blocks.push(Block::Callout {
        title: example.honesty_label.clone(),
        body: format!(
            "Board question: {} This section works a hypothetical scenario through              with stated assumptions so the board can see the shape of the decision.              It is not a finding about any real client system, and no figure here is              a measured loss.",
            resolve(&example.board_question, used)?
        ),
        tone: Tone::Warn,
    });

    blocks.push(Block::H2("The scenario".to_string()));
    for paragraph in &example.scenario {
        blocks.push(Block::Para(resolve(paragraph, used)?));
    }
    if !example.observations.is_empty() {
        blocks.push(Block::Table {
            headers: vec![
                "Record".to_string(),
                "What it says".to_string(),
                "What it means".to_string(),
            ],
            rows: example
                .observations
                .iter()
                .map(|o| {
                    Ok(vec![
                        o.source.clone(),
                        o.record.clone(),
                        resolve(&o.meaning, used)?,
                    ])
                })
                .collect::<Result<Vec<_>, ReportError>>()?,
            widths: vec![1.7, 2.4, 3.2],
        });
    }
    blocks.push(Block::Callout {
        title: "Why half-open is the boundary failure".to_string(),
        body: resolve(&example.boundary_failure, used)?,
        tone: Tone::Warn,
    });

    if let Some(finding) = input.findings.iter().find(|f| f.id == example.finding_id) {
        blocks.push(Block::H2(format!(
            "Finding entry {} — {}",
            finding.id, finding.title
        )));
        blocks.push(Block::Para(format!(
            "Status: **{}** · Severity: {}. The full entry is in section 3; this              section quantifies it. The status is stated honestly: an illustrative              scenario is a candidate worked example, never a verified client finding.",
            finding.status.label(),
            finding.severity.label()
        )));
    }

    blocks.push(Block::H2(
        "Exposure, quantified with its calibration state".to_string(),
    ));
    blocks.push(Block::Callout {
        title: format!("Exposure at stake: {}", example.exposure_headline.render()),
        body: format!(
            "{} Basis: {}",
            resolve(&example.derivation, used)?,
            example.exposure_headline.basis
        ),
        tone: Tone::Warn,
    });
    blocks.push(Block::Table {
        headers: vec![
            "Exposure component (illustrative)".to_string(),
            "Mean if it crystallises [UNCALIBRATED]".to_string(),
        ],
        rows: example
            .exposure_components
            .iter()
            .map(|c| {
                vec![
                    c.label.clone(),
                    format!(
                        "{} {}",
                        c.figure.currency.code(),
                        format_amount(c.figure.amount)
                    ),
                ]
            })
            .collect(),
        widths: vec![4.6, 2.7],
    });
    blocks.push(Block::Para(
        "Components sum to the headline exposure; the builder refuses the report if          they do not. Every component is UNCALIBRATED on the same basis as the          headline — the column header carries the label, and each figure carries it          in the underlying data."
            .to_string(),
    ));

    let timeline = &example.timeline;
    blocks.push(Block::H2(
        "Execution timeline (Almgren-Chriss, in common language)".to_string(),
    ));
    blocks.push(Block::Para(resolve(
        "The [[almgren-chriss]] timeline balances two costs: closing the exposure          fast causes [[disruption-cost]] (rushed change, downtime windows,          regression risk), while closing it slowly leaves the [[exposure]] open          to a [[hazard-rate]] of incident arrival with [[volatility]] in how          badly it lands. The [[mitigation-trajectory]] below is the pace that          balances those costs on the stated inputs — front-loaded, because the          risk of staying open outweighs the disruption of moving early. Inputs          are stated, not hidden; change an input and the dates move.",
        used,
    )?));
    blocks.push(Block::KeyValues(
        timeline
            .inputs
            .iter()
            .map(|(name, value)| Ok((name.clone(), resolve(value, used)?)))
            .collect::<Result<Vec<_>, ReportError>>()?,
    ));
    blocks.push(Block::Callout {
        title: format!(
            "Execute-by date: {} (start {})",
            timeline.execute_by_date, timeline.start_date
        ),
        body: format!(
            "{} Started on {}, the trajectory clears the exposure by {}.",
            resolve(&timeline.execute_by_basis, used)?,
            timeline.start_date,
            timeline.clears_by_date
        ),
        tone: Tone::Info,
    });
    blocks.push(Block::Table {
        headers: vec![
            "Day".to_string(),
            "Date".to_string(),
            "Exposure still open [UNCALIBRATED]".to_string(),
            "Mitigated".to_string(),
        ],
        rows: timeline
            .trajectory
            .iter()
            .map(|point| {
                vec![
                    format!("{}", point.day_offset),
                    point.date.clone(),
                    format!(
                        "{} {}",
                        point.remaining.currency.code(),
                        format_amount(point.remaining.amount)
                    ),
                    format!("{:.0}%", point.mitigated_percent),
                ]
            })
            .collect(),
        widths: vec![0.8, 1.4, 3.2, 1.9],
    });

    blocks.push(Block::H2("What a month of delay costs".to_string()));
    blocks.push(Block::Para(resolve(
        "The [[cost-of-delay]] curve prices deferral day by day: [[expected-loss]]          while the exposure sits fully open, plus a variance penalty for the          [[volatility]] of that wait at the board's stated [[risk-aversion]], plus          compression — the extra [[disruption-cost]] of doing the same mitigation          work in the days that remain. All figures UNCALIBRATED; the curve's shape          and the execute-by date are the decision content, not a loss forecast.",
        used,
    )?));
    blocks.push(Block::Table {
        headers: vec![
            "Delay".to_string(),
            "Start date".to_string(),
            "Cost of delay [UNCALIBRATED]".to_string(),
            "of which expected loss".to_string(),
            "Incident chance by then".to_string(),
        ],
        rows: timeline
            .delay_points
            .iter()
            .map(|point| {
                vec![
                    format!("{} days", point.day_offset),
                    point.date.clone(),
                    format!(
                        "{} {}",
                        point.total.currency.code(),
                        format_amount(point.total.amount)
                    ),
                    format!(
                        "{} {}",
                        point.expected_loss.currency.code(),
                        format_amount(point.expected_loss.amount)
                    ),
                    format!("{:.1}%", point.incident_probability_percent),
                ]
            })
            .collect(),
        widths: vec![1.0, 1.3, 2.2, 1.8, 1.6],
    });
    if let Some(month) = timeline.delay_points.last() {
        blocks.push(Block::Para(format!(
            "Reading the curve: waiting {} days (starting {}) carries a cost of              delay of {} — {} of it expected loss while fully exposed, {} variance              penalty, {} compression — against an incident chance of {:.1}% over              that month at the stated hazard rate. The execute-by date of {} is the              last start that keeps the cost of delay within the board's stated              threshold.",
            month.day_offset,
            month.date,
            month.total.render(),
            money(&month.expected_loss),
            money(&month.variance_penalty),
            money(&month.compression),
            month.incident_probability_percent,
            timeline.execute_by_date
        )));
    }

    blocks.push(Block::H2("Consequences of inaction".to_string()));
    for consequence in &example.consequences {
        blocks.push(Block::Bullet(resolve(consequence, used)?));
    }
    blocks.push(Block::Callout {
        title: "Decision this example supports".to_string(),
        body: resolve(&example.decision, used)?,
        tone: Tone::Good,
    });
    Ok(blocks)
}

/// Validate `input` and render the branded PDF. Output bytes are
/// validated before return; a failure anywhere is a typed refusal,
/// never a partial document.
pub fn render_report(input: &ReportInput) -> Result<Vec<u8>, ReportError> {
    let mut used = crate::schema::validate(input)?;
    // Security-lead profile gate: a triage layer that is present
    // must satisfy its audience rules (CVSS-argued severity,
    // concrete reproduction, framework placement) — presence
    // without enforcement would render an unsuitable artefact.
    if input.security_lead.is_some() {
        let violations = crate::audience::verify_security_lead_report(input);
        if !violations.is_empty() {
            let named: Vec<String> = violations
                .iter()
                .map(|v| format!("{}: {}", v.rule, v.detail))
                .collect();
            return Err(ReportError::InvalidInput {
                field: "security_lead".to_string(),
                reason: format!(
                    "security-lead triage is not suitable for its audience — {}",
                    named.join("; ")
                ),
            });
        }
    }
    let eng = &input.engagement;
    let sample_tag = if input.sample { "SAMPLE — " } else { "" };

    let mut meta = vec![
        ("Client / system".to_string(), input.client.name.clone()),
        ("Engagement".to_string(), eng.reference.clone()),
        ("Date".to_string(), eng.date.clone()),
        ("Scope".to_string(), eng.scope.clone()),
    ];
    if let Some(reporter) = &input.reporter {
        meta.push(("Reporter".to_string(), reporter.credit.clone()));
        meta.push((
            "GitHub".to_string(),
            format!("@{}", reporter.github_handle.trim()),
        ));
    }
    meta.push((
        "Dictionary".to_string(),
        format!("controlled vocabulary v{}", dictionary::DICTIONARY_VERSION),
    ));
    meta.push(("Schema".to_string(), input.schema_version.clone()));

    let cover = Cover {
        issuer: eng.issuer.clone(),
        issuer_sub: "Quantitative cyber risk  ·  mitred security reporting".to_string(),
        title: eng.title.clone(),
        subtitle: format!("{} — {}", input.client.name, input.client.descriptor),
        sample: input.sample,
        meta,
        notice: if input.sample {
            "SAMPLE REPORT. This document demonstrates the mitred report format on the \
             author's own system; no third-party client is implied. Findings are stated \
             with their verification status, and every money figure carries its \
             calibration label — illustrative figures are marked UNCALIBRATED and must \
             not be quoted as measured risk."
                .to_string()
        } else {
            "Findings are stated with their verification status, and every money figure \
             carries its calibration label. Uncalibrated figures rank the work; they are \
             not loss estimates."
                .to_string()
        },
    };

    let mut blocks: Vec<Block> = Vec::new();

    // 0. Security-lead triage, before the board layer: this reader
    // meets finding/severity/reproduction in the first pass.
    if let Some(triage) = &input.security_lead {
        blocks.extend(security_lead_blocks(triage, &mut used)?);
    }

    // 1. Decisions required (board layer).
    if let Some(board) = &input.board {
        blocks.extend(board_blocks(board, &mut used)?);
    }

    // 2. What we found.
    blocks.push(Block::H1("2  What we found".to_string()));
    for p in &input.executive_summary {
        blocks.push(Block::Para(resolve(p, &mut used)?));
    }
    blocks.push(Block::H2("Findings at a glance".to_string()));
    let rows: Vec<Vec<String>> = input
        .findings
        .iter()
        .map(|f| {
            vec![
                f.id.clone(),
                f.title.clone(),
                f.status.label().to_string(),
                f.severity.label().to_string(),
                match f.posterior {
                    Some(p) => format!("{p:.2}"),
                    None => "not quantified".to_string(),
                },
            ]
        })
        .collect();
    blocks.push(Block::Table {
        headers: vec![
            "ID".to_string(),
            "Finding".to_string(),
            "Status".to_string(),
            "Severity".to_string(),
            "Posterior".to_string(),
        ],
        rows,
        widths: vec![1.1, 3.1, 2.0, 1.35, 1.15],
    });
    blocks.push(Block::Para(
        "Status is the honesty column: **CANDIDATE — UNVERIFIED** means recorded and \
         evidenced but not yet proven; **VERIFIED** means proven by a named direct check; \
         **INCONCLUSIVE** means the evidence does not settle it. Annex A explains how \
         to read these labels, and Annex D defines every technical term used."
            .to_string(),
    ));

    // 3. Findings, solution first.
    blocks.push(Block::H1("3  Findings — solution first".to_string()));
    blocks.push(Block::Para(
        "Each finding leads with the solution, then what it means in plain language, \
         the technical detail, its framework mapping, how sure we are, what is at \
         stake, and the evidence behind it. Open items stay listed as open."
            .to_string(),
    ));
    for f in &input.findings {
        blocks.extend(finding_blocks(f, &mut used)?);
    }

    // 4. Quantified exposure.
    blocks.push(Block::H1(
        "4  Quantified exposure and risk, explained".to_string(),
    ));
    match &input.exposure {
        Some(exposure) => {
            for p in &exposure.paragraphs {
                blocks.push(Block::Para(resolve(p, &mut used)?));
            }
            blocks.push(Block::Callout {
                title: format!("Headline expected loss: {}", exposure.headline.render()),
                body: format!(
                    "{} Basis: {}",
                    resolve(&exposure.derivation, &mut used)?,
                    exposure.headline.basis
                ),
                tone: Tone::Warn,
            });
            if !exposure.size_bands.is_empty() {
                blocks.push(Block::H2(
                    "How the figure scales with company size (illustrative)".to_string(),
                ));
                blocks.push(Block::Para(resolve(
                    "[[company-size-scaling]] adjusts exposure for organisation size: cost \
                     grows with headcount, but slower than headcount. The multipliers below \
                     are placeholders with that shape, not fitted to loss data — which is \
                     why every row is labelled [[uncalibrated]].",
                    &mut used,
                )?));
                let rows: Vec<Vec<String>> = exposure
                    .size_bands
                    .iter()
                    .map(|row| {
                        vec![
                            row.band.clone(),
                            row.headcount.clone(),
                            format!("×{:.2}", row.multiplier),
                            row.figure.render(),
                        ]
                    })
                    .collect();
                blocks.push(Block::Table {
                    headers: vec![
                        "Company size".to_string(),
                        "Headcount".to_string(),
                        "Multiplier".to_string(),
                        "Expected loss (illustrative)".to_string(),
                    ],
                    rows,
                    widths: vec![1.4, 1.2, 1.0, 4.2],
                });
            }
        }
        None => {
            blocks.push(Block::Callout {
                title: "Not quantified".to_string(),
                body: "No exposure figure is presented for this engagement. An absent \
                       number is stated explicitly rather than filled with a fabricated \
                       one; quantification requires a stated basis and a calibration state."
                    .to_string(),
                tone: Tone::Info,
            });
        }
    }

    // 5. Worked example (optional; illustrative by construction).
    if let Some(example) = &input.worked_example {
        blocks.extend(worked_example_blocks(example, input, &mut used)?);
    }

    // Annex A. How to read.
    blocks.push(Block::H1("Annex A  How to read this report".to_string()));
    blocks.push(Block::Para(resolve(
        "This report is written to be read across departments. Executives can stop at \
         section 1 (decisions required) and the quantified-exposure section; finance readers get \
         money figures with their [[calibration]] state printed next to every number; \
         engineering readers get [[framework-id]]s and [[evidence-reference]]s they can \
         check; legal and compliance readers get [[provenance]] and an explicit list of \
         what remains open. Every technical term is defined once, in plain language, in \
         the [[knowledge-ontology]] of terms at Annex D — the controlled dictionary \
         this report was rendered against. If a term is not in the dictionary, the \
         report builder refuses to print it.",
        &mut used,
    )?));
    blocks.push(Block::Table {
        headers: vec![
            "Label".to_string(),
            "What it means".to_string(),
            "How to use it".to_string(),
        ],
        rows: vec![
            vec![
                "CANDIDATE — UNVERIFIED".to_string(),
                "A recorded possible flaw with evidence attached, not yet proven.".to_string(),
                "Plan the verification check; do not quote externally as confirmed.".to_string(),
            ],
            vec![
                "VERIFIED".to_string(),
                "Proven by a direct check against a reference, evidence named.".to_string(),
                "Quote as a confirmed finding; fix and gate it.".to_string(),
            ],
            vec![
                "INCONCLUSIVE".to_string(),
                "Checked, but the evidence settles nothing either way.".to_string(),
                "Carry as an open question with a named next step.".to_string(),
            ],
            vec![
                "UNCALIBRATED".to_string(),
                "A figure with the right shape, not yet validated against real outcomes."
                    .to_string(),
                "Use to rank work; never present as a loss estimate.".to_string(),
            ],
            vec![
                "none recorded".to_string(),
                "That framework or check produced no entries in this engagement.".to_string(),
                "Read as explicit absence of evidence, not evidence of absence.".to_string(),
            ],
        ],
        widths: vec![1.8, 3.0, 2.6],
    });

    // Annex B. Methodology.
    blocks.push(Block::H1("Annex B  Methodology".to_string()));
    for section in &input.methodology {
        blocks.push(Block::H2(section.heading.clone()));
        for p in &section.paragraphs {
            blocks.push(Block::Para(resolve(p, &mut used)?));
        }
        for b in &section.bullets {
            blocks.push(Block::Bullet(resolve(b, &mut used)?));
        }
    }
    blocks.push(Block::H2("The five framework maps".to_string()));
    blocks.push(Block::Para(resolve(
        "Findings are mapped onto public catalogues so any security team can place them \
         without our tooling: [[mitre-attack]] for attacker techniques, [[mitre-d3fend]] \
         for countermeasures, [[mitre-atlas]] for attacks on AI systems, [[capec]] for \
         attack patterns, and [[cwe]] for the class of coding mistake. All five are \
         recorded for every finding, including where the honest entry is 'none recorded'.",
        &mut used,
    )?));
    blocks.push(Block::Table {
        headers: vec![
            "Framework".to_string(),
            "Question it answers".to_string(),
            "Example ID".to_string(),
        ],
        rows: vec![
            vec![
                "MITRE ATT&CK".into(),
                "What would an attacker do?".into(),
                "T1068".into(),
            ],
            vec![
                "MITRE D3FEND".into(),
                "What stops or detects it?".into(),
                "D3-… (countermeasure)".into(),
            ],
            vec![
                "MITRE ATLAS".into(),
                "How are AI systems attacked?".into(),
                "AML.T0051".into(),
            ],
            vec![
                "CAPEC".into(),
                "What shape does the attack take?".into(),
                "CAPEC-1".into(),
            ],
            vec![
                "CWE".into(),
                "What class of mistake is in the code?".into(),
                "CWE-862".into(),
            ],
        ],
        widths: vec![1.8, 3.4, 2.0],
    });

    // Annex C. Verification & honesty.
    blocks.push(Block::H1("Annex C  Verification and honesty".to_string()));
    blocks.push(Block::H2("How this report was written".to_string()));
    blocks.push(Block::Para(resolve(
        "This report wrote itself. It was generated deterministically from \
         structured evidence — the findings register, [[posterior]]s, execution \
         timeline, known-vulnerability intelligence and the validated dictionary — \
         under the mitred.report/v1 schema, with every number traced to its basis \
         and [[calibration]] state, and schema validation on the output. No AI \
         agent wrote, edited or approved any wording in this document. An agent \
         layer, if ever added, is narrative polish only, gated: dictionary-bound \
         wording, candidate and calibration labels immutable by the agent, schema \
         validation rejecting any output that breaks them, and human approval \
         before sending. An agent may make a report sing; it must never be what \
         makes it true.",
        &mut used,
    )?));
    for p in &input.verification {
        blocks.push(Block::Para(resolve(p, &mut used)?));
    }
    if !input.estimate_provenance.is_empty() {
        blocks.push(Block::H2(
            "Estimate provenance — self-healing estimation".to_string(),
        ));
        blocks.push(Block::Para(resolve(
            "Where an estimate was inconclusive, unsupported by one engine, or \
             [[calibration]], the estimation loop escalated evidence \
             automatically under a bounded budget and produced a best-effort figure \
             with labelled confidence rather than a bare inconclusive. Escalation \
             and cross-engine agreement validate the computation; they do not \
             calibrate it. [[calibration]] upgrades only on settled outcomes. \
             Cross-engine divergences are named findings with an owning engine, \
             never averaged into a blended figure.",
            &mut used,
        )?));
        for record in &input.estimate_provenance {
            blocks.push(Block::Bullet(format!(
                "**{}**: {:.2} {} (95% interval {:.2} to {:.2}); confidence {}; {}; engines: {}; settles with: {}",
                record.quantity,
                record.value,
                record.unit,
                record.ci95_low,
                record.ci95_high,
                record.confidence,
                record.calibration,
                record.engines.join(", "),
                record.settles_with
            )));
            for line in &record.escalation {
                blocks.push(Block::Bullet(format!("Escalation: {line}")));
            }
            for d in &record.divergences {
                blocks.push(Block::Bullet(format!(
                    "Divergence **{}**: owning engine {} at {:.2}, challenger {} at {:.2}, ratio {:.1}x. {}",
                    d.name,
                    d.owning_engine,
                    d.owner_value,
                    d.challenger_engine,
                    d.challenger_value,
                    d.ratio,
                    d.explanation
                )));
            }
        }
    }
    blocks.push(Block::H2("What remains open".to_string()));
    let open: Vec<&Finding> = input
        .findings
        .iter()
        .filter(|f| f.status != FindingStatus::Verified)
        .collect();
    if open.is_empty() {
        blocks.push(Block::Para(
            "No open findings: every finding in this report is verified. Residual risks \
             outside the engagement scope are listed under provenance and scope."
                .to_string(),
        ));
    } else {
        for f in open {
            blocks.push(Block::Bullet(format!(
                "**{}** ({}) — {}: {}",
                f.id,
                f.status.label(),
                f.title,
                resolve(&f.recommendation, &mut used)?
            )));
        }
    }

    // Annex D: glossary of terms actually used.
    blocks.push(Block::PageBreak);
    blocks.push(Block::H1(
        "Annex D  Glossary — the controlled dictionary".to_string(),
    ));
    blocks.push(Block::Para(format!(
        "Dictionary version {}. Only the terms this report uses are printed; the builder \
         refuses any term reference that is not defined in the dictionary, so this \
         appendix is complete by construction.",
        dictionary::DICTIONARY_VERSION
    )));
    let mut glossary: Vec<&dictionary::Term> = used
        .iter()
        .filter_map(|id| dictionary::lookup(id))
        .collect();
    glossary.sort_by_key(|a| a.term.to_lowercase());
    let rows: Vec<Vec<String>> = glossary
        .iter()
        .map(|t| vec![t.term.to_string(), t.plain.to_string()])
        .collect();
    blocks.push(Block::Table {
        headers: vec!["Term".to_string(), "Plain-language definition".to_string()],
        rows,
        widths: vec![1.9, 5.4],
    });

    // Annex E: references & provenance.
    blocks.push(Block::H1("Annex E  References and provenance".to_string()));
    let mut kv = vec![
        (
            "Generated".to_string(),
            input.provenance.generated_at.clone(),
        ),
        ("Tool".to_string(), input.provenance.tool.clone()),
        ("Schema".to_string(), input.schema_version.clone()),
        (
            "Dictionary".to_string(),
            format!("controlled vocabulary v{}", dictionary::DICTIONARY_VERSION),
        ),
    ];
    if let Some(reporter) = &input.reporter {
        kv.push(("Reporter".to_string(), reporter.credit.clone()));
        kv.push((
            "Reporter GitHub".to_string(),
            format!("@{}", reporter.github_handle.trim()),
        ));
    }
    for (name, version) in &input.provenance.versions {
        kv.push((name.clone(), version.clone()));
    }
    blocks.push(Block::KeyValues(kv));
    blocks.push(Block::H2("Sources".to_string()));
    for source in &input.provenance.sources {
        blocks.push(Block::Bullet(source.clone()));
    }
    blocks.push(Block::H2("References".to_string()));
    for reference in &input.references {
        blocks.push(Block::Bullet(reference.clone()));
    }

    let doc = Document {
        cover: Some(cover),
        blocks,
        header_left: format!("{}  ·  mitred security report", eng.issuer.to_uppercase()),
        header_right: eng.reference.clone(),
        footer_left: format!("{sample_tag}{}  ·  {}", eng.issuer, eng.date),
        title: format!("{sample_tag}{} — {}", eng.title, input.client.name),
        author: match &input.reporter {
            Some(reporter) => format!(
                "{} (GitHub @{})",
                reporter.credit,
                reporter.github_handle.trim()
            ),
            None => eng.issuer.clone(),
        },
        subject: format!("{} ({})", eng.title, eng.reference),
        date: eng.date.clone(),
    };
    let bytes = crate::pdf::render_pdf(&doc)?;
    crate::pdf::validate_pdf(&bytes)?;
    Ok(bytes)
}
