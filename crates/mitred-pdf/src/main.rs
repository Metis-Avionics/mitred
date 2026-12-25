//! mitred-pdf CLI: render the sample report, or a report from JSON.
//!
//! Usage:
//!   mitred-pdf sample <out.pdf>
//!   mitred-pdf sample-json <out.json>
//!   mitred-pdf render <input.json> <out.pdf>
//!   mitred-pdf board-paper <input.json> <out.pdf>
//!   mitred-pdf audience-check <input.json>
//!   mitred-pdf clarity-check <input.json> [board|executive|management|technical]

use std::process::ExitCode;

fn run() -> Result<String, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, out] if cmd == "sample" => {
            let input = mitred_pdf::sample::sample_input();
            let bytes = mitred_pdf::render_report(&input).map_err(|e| e.to_string())?;
            let info = mitred_pdf::validate_pdf(&bytes).map_err(|e| e.to_string())?;
            std::fs::write(out, &bytes).map_err(|e| format!("write {out}: {e}"))?;
            Ok(format!(
                "wrote {out}: {} bytes, {} pages, {} text ops",
                info.bytes, info.pages, info.text_show_ops
            ))
        }
        [cmd, out] if cmd == "sample-json" => {
            let input = mitred_pdf::sample::sample_input();
            let json = serde_json::to_string_pretty(&input).map_err(|e| e.to_string())?;
            std::fs::write(out, json).map_err(|e| format!("write {out}: {e}"))?;
            Ok(format!("wrote {out}"))
        }
        [cmd, input_path, out] if cmd == "render" => {
            let text = std::fs::read_to_string(input_path)
                .map_err(|e| format!("read {input_path}: {e}"))?;
            let input: mitred_pdf::ReportInput =
                serde_json::from_str(&text).map_err(|e| format!("parse {input_path}: {e}"))?;
            let bytes = mitred_pdf::render_report(&input).map_err(|e| e.to_string())?;
            let info = mitred_pdf::validate_pdf(&bytes).map_err(|e| e.to_string())?;
            std::fs::write(out, &bytes).map_err(|e| format!("write {out}: {e}"))?;
            Ok(format!(
                "wrote {out}: {} bytes, {} pages, {} text ops",
                info.bytes, info.pages, info.text_show_ops
            ))
        }
        [cmd, input_path, out] if cmd == "board-paper" => {
            let text = std::fs::read_to_string(input_path)
                .map_err(|e| format!("read {input_path}: {e}"))?;
            let input: mitred_pdf::BoardPaperInput =
                serde_json::from_str(&text).map_err(|e| format!("parse {input_path}: {e}"))?;
            let bytes = mitred_pdf::render_board_paper(&input).map_err(|e| e.to_string())?;
            let info = mitred_pdf::validate_pdf(&bytes).map_err(|e| e.to_string())?;
            std::fs::write(out, &bytes).map_err(|e| format!("write {out}: {e}"))?;
            Ok(format!(
                "wrote {out}: {} bytes, {} pages, {} text ops",
                info.bytes, info.pages, info.text_show_ops
            ))
        }
        [cmd, input_path] if cmd == "audience-check" => {
            let text = std::fs::read_to_string(input_path)
                .map_err(|e| format!("read {input_path}: {e}"))?;
            let input: mitred_pdf::BoardPaperInput =
                serde_json::from_str(&text).map_err(|e| format!("parse {input_path}: {e}"))?;
            mitred_pdf::validate_board_paper(&input).map_err(|e| e.to_string())?;
            let violations = mitred_pdf::verify_audience(&input);
            if violations.is_empty() {
                Ok(format!(
                    "audience-check: suitable for declared {} audience (0 violations)",
                    input.audience.label()
                ))
            } else {
                let named: Vec<String> = violations
                    .iter()
                    .map(|v| format!("{}: {}", v.rule, v.detail))
                    .collect();
                Err(format!(
                    "audience-check: NOT suitable for declared {} audience — {}",
                    input.audience.label(),
                    named.join("; ")
                ))
            }
        }
        [cmd, input_path, rest @ ..] if cmd == "clarity-check" => {
            // QCA clarity pipeline: rank the artefact for every
            // audience; exit non-zero when it falls below threshold
            // for the declared (or named) audience. Fail-closed.
            let text = std::fs::read_to_string(input_path)
                .map_err(|e| format!("read {input_path}: {e}"))?;
            let named_audience = match rest {
                [] => None,
                [name] => Some(match name.as_str() {
                    "board" => mitred_pdf::Audience::Board,
                    "executive" => mitred_pdf::Audience::Executive,
                    "management" => mitred_pdf::Audience::Management,
                    "technical" => mitred_pdf::Audience::Technical,
                    "security-lead" => mitred_pdf::Audience::SecurityLead,
                    other => return Err(format!("unknown audience {other:?}")),
                }),
                _ => {
                    return Err(
                        "usage: mitred-pdf clarity-check <input.json> [audience]".to_string()
                    );
                }
            };
            // Discriminate on the declared schema_version, never
            // by parse-sniffing: a malformed board paper must not
            // be silently reinterpreted as a report (or scored
            // without validation).
            let probe: serde_json::Value =
                serde_json::from_str(&text).map_err(|e| format!("parse {input_path}: {e}"))?;
            let schema = probe
                .get("schema_version")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| format!("{input_path}: no schema_version discriminator"))?;
            let (scores, declared) = match schema {
                mitred_pdf::BOARD_PAPER_SCHEMA_VERSION => {
                    let input: mitred_pdf::BoardPaperInput = serde_json::from_str(&text)
                        .map_err(|e| format!("parse {input_path}: {e}"))?;
                    mitred_pdf::validate_board_paper(&input).map_err(|e| e.to_string())?;
                    let scores = mitred_pdf::ALL_AUDIENCES
                        .iter()
                        .map(|a| mitred_pdf::score_board_paper(&input, *a))
                        .collect::<Vec<_>>();
                    (scores, input.audience)
                }
                mitred_pdf::SCHEMA_VERSION => {
                    let input: mitred_pdf::ReportInput = serde_json::from_str(&text)
                        .map_err(|e| format!("parse {input_path}: {e}"))?;
                    mitred_pdf::schema::validate(&input).map_err(|e| e.to_string())?;
                    let scores = mitred_pdf::ALL_AUDIENCES
                        .iter()
                        .map(|a| mitred_pdf::score_report(&input, *a))
                        .collect::<Vec<_>>();
                    // A client report's board layer is board altitude
                    // by construction.
                    (scores, mitred_pdf::Audience::Board)
                }
                other => {
                    return Err(format!(
                        "{input_path}: schema_version {other:?} is neither {} nor {}; refusing to reinterpret",
                        mitred_pdf::BOARD_PAPER_SCHEMA_VERSION,
                        mitred_pdf::SCHEMA_VERSION
                    ));
                }
            };
            let judged = named_audience.unwrap_or(declared);
            let mut lines = vec![format!(
                "clarity-check {input_path}: ranked per audience (declared {}, judged {})",
                declared.label(),
                judged.label()
            )];
            let mut judged_suitable = false;
            for score in mitred_pdf::rank_all(scores) {
                if score.audience == judged {
                    judged_suitable = score.suitable;
                }
                lines.push(format!(
                    "  {:<10} {:>3}/100  threshold {}  {}  ({} words)",
                    score.audience.label(),
                    score.score,
                    score.threshold,
                    if score.suitable {
                        "SUITABLE"
                    } else {
                        "BELOW THRESHOLD"
                    },
                    score.words
                ));
                for deduction in &score.deductions {
                    lines.push(format!(
                        "      −{} {}: {}",
                        deduction.points, deduction.rule, deduction.detail
                    ));
                }
            }
            let report = lines.join("\n");
            if judged_suitable {
                Ok(report)
            } else {
                Err(format!(
                    "{report}\nclarity-check: NOT suitable for {} audience — fail-closed",
                    judged.label()
                ))
            }
        }
        _ => Err(
            "usage: mitred-pdf sample <out.pdf> | sample-json <out.json> | \
             render <input.json> <out.pdf> | board-paper <input.json> <out.pdf>"
                .to_string(),
        ),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(message) => {
            println!("{message}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("mitred-pdf: {message}");
            ExitCode::FAILURE
        }
    }
}
