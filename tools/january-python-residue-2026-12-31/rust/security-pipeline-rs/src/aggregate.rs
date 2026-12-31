//! Port of aggregate_findings.py — merge per-tool findings artifacts into
//! one mitred.findings/v1 document + CI summary table. Follows the Python
//! code (not its docstring): the --schema argument is accepted but never
//! read; per-artifact checks are the schema pin and the tool allowlist.

use pyjson::{Json, dumps_pretty, parse, py_repr};

use crate::argparse::{Opt, Spec, parse as parse_args};
use crate::help::{AGGREGATE_HELP, AGGREGATE_USAGE};
use crate::util::{now_utc, read_text};

const TOOL_ORDER: [&str; 4] = ["nuclei", "zap", "sqlmap", "native"];
const SEVERITY_ORDER: [&str; 6] = ["critical", "high", "medium", "low", "info", "unknown"];

const SPEC: Spec = Spec {
    prog: "aggregate_findings.py",
    usage: AGGREGATE_USAGE,
    help: AGGREGATE_HELP,
    opts: &[
        Opt { name: "--schema", choices: None, required: true, is_flag: false, default: None },
        Opt { name: "--findings-dir", choices: None, required: true, is_flag: false, default: None },
        Opt { name: "--output", choices: None, required: true, is_flag: false, default: None },
        Opt { name: "--step-summary", choices: None, required: false, is_flag: true, default: None },
    ],
    positional: None,
};

fn file_name_of(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

pub fn run(args: &[String]) -> i32 {
    let parsed = parse_args(&SPEC, args);
    let _schema = parsed.get("--schema").expect("required");
    let findings_dir = parsed.get("--findings-dir").expect("required").to_string();
    let output = parsed.get("--output").expect("required").to_string();
    let step_summary = parsed.flag("--step-summary");

    // sorted(directory.glob("findings-*.json")) — full-path sort, same order
    // as name sort within one directory.
    let mut names: Vec<String> = Vec::new();
    match std::fs::read_dir(&findings_dir) {
        Ok(read) => {
            for entry in read.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with("findings-") && name.ends_with(".json") {
                    names.push(name);
                }
            }
        }
        Err(error) => {
            // Python: glob on a missing directory yields nothing (no error).
            let _ = error;
        }
    }
    names.sort();
    let dir_prefix = findings_dir.trim_end_matches('/');
    let output_name = file_name_of(&output).to_string();

    // artifacts: insertion-ordered map tool -> (path, document)
    let mut artifacts: Vec<(String, String, Json)> = Vec::new();
    for name in &names {
        if *name == output_name {
            continue;
        }
        let display_path = format!("{}/{}", dir_prefix, name);
        let document = match read_text(&display_path) {
            Ok(text) => match parse(&text) {
                Ok(document) => document,
                Err(error) => {
                    eprintln!(
                        "aggregate_findings: {}: unreadable — {}",
                        display_path,
                        error.display()
                    );
                    return 1;
                }
            },
            Err(error) => {
                eprintln!("aggregate_findings: {}: unreadable — {}", display_path, error);
                return 1;
            }
        };
        let schema_value = document.get("schema").cloned().unwrap_or(Json::Null);
        if !schema_value.py_eq(&Json::Str("mitred.findings/v1".to_string())) {
            eprintln!(
                "aggregate_findings: {}: schema {} is not mitred.findings/v1 — refusing to ingest (ontology contract)",
                display_path,
                py_repr(&schema_value)
            );
            return 1;
        }
        let tool = document.get("tool").cloned().unwrap_or(Json::Null);
        if tool.py_eq(&Json::Str("aggregate".to_string())) {
            continue; // never re-aggregate
        }
        let tool_name = match &tool {
            Json::Str(s) if TOOL_ORDER.contains(&s.as_str()) => s.clone(),
            _ => {
                eprintln!(
                    "aggregate_findings: {}: unknown tool {} (allowed: nuclei, zap, sqlmap, native, aggregate)",
                    display_path,
                    py_repr(&tool)
                );
                return 1;
            }
        };
        if let Some(slot) = artifacts.iter_mut().find(|(t, _, _)| *t == tool_name) {
            slot.1 = display_path;
            slot.2 = document;
        } else {
            artifacts.push((tool_name, display_path, document));
        }
    }

    let mut observations: Vec<Json> = Vec::new();
    // per_tool_summary: (tool, Option<scan_kind>, count, Option<histogram>, missing)
    // Python's row rendering keys off `kind is None`, while its missing list
    // keys off the separate "MISSING" state — both are kept, as in the
    // original (a present tool without scan_kind renders as a MISSING row
    // but is not listed in missing_tools).
    let mut per_tool_summary: Vec<(
        String,
        Option<Json>,
        usize,
        Option<Vec<(String, usize)>>,
        bool,
    )> = Vec::new();
    for tool in TOOL_ORDER {
        match artifacts.iter().find(|(t, _, _)| t == tool) {
            None => per_tool_summary.push((tool.to_string(), None, 0, None, true)),
            Some((_, _, document)) => {
                let doc_observations = document
                    .get("observations")
                    .cloned()
                    .unwrap_or(Json::Arr(vec![]));
                let items = match &doc_observations {
                    Json::Arr(items) => items.clone(),
                    _ => vec![],
                };
                for observation in &items {
                    observations.push(observation.clone());
                }
                let mut histogram: Vec<(String, usize)> = Vec::new();
                for observation in &items {
                    let severity = observation
                        .get("severity")
                        .map(pyjson::py_str)
                        .unwrap_or_else(|| "None".into());
                    if let Some(slot) = histogram.iter_mut().find(|(k, _)| *k == severity) {
                        slot.1 += 1;
                    } else {
                        histogram.push((severity, 1));
                    }
                }
                per_tool_summary.push((
                    tool.to_string(),
                    document.get("scan_kind").cloned(),
                    items.len(),
                    Some(histogram),
                    false,
                ));
            }
        }
    }

    let missing: Vec<&str> = per_tool_summary
        .iter()
        .filter(|(_, _, _, _, missing)| *missing)
        .map(|(tool, _, _, _, _)| tool.as_str())
        .collect();

    let target_ref = artifacts
        .first()
        .and_then(|(_, _, document)| document.get("target_ref").cloned())
        .unwrap_or(Json::Str("http://127.0.0.1:8057".to_string()));
    let contributing = artifacts
        .iter()
        .map(|(_, path, _)| file_name_of(path).to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let scan_kind = if artifacts
        .iter()
        .any(|(_, _, document)| matches!(document.get("scan_kind"), Some(Json::Str(s)) if s == "active"))
    {
        "active"
    } else {
        "passive"
    };

    let aggregate = Json::Obj(vec![
        ("schema".into(), Json::Str("mitred.findings/v1".into())),
        ("generated_at".into(), Json::Str(now_utc())),
        ("tool".into(), Json::Str("aggregate".into())),
        ("scan_kind".into(), Json::Str(scan_kind.into())),
        ("target_ref".into(), target_ref),
        (
            "scan_meta".into(),
            Json::Obj(vec![
                (
                    "contributing_files".into(),
                    Json::Str(if contributing.is_empty() { "none".into() } else { contributing }),
                ),
                (
                    "missing_tools".into(),
                    Json::Str(if missing.is_empty() {
                        "none".into()
                    } else {
                        missing.join(", ")
                    }),
                ),
            ]),
        ),
        ("observations".into(), Json::Arr(observations.clone())),
    ]);

    let out_path = std::path::Path::new(&output);
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    if let Err(error) = std::fs::write(out_path, format!("{}\n", dumps_pretty(&aggregate, 2))) {
        eprintln!(
            "aggregate_findings: {}",
            crate::util::os_error_display(&error, &output)
        );
        return 1;
    }

    // Summary table.
    let mut histogram: Vec<(String, usize)> =
        SEVERITY_ORDER.iter().map(|s| (s.to_string(), 0)).collect();
    for observation in &observations {
        let severity = observation
            .get("severity")
            .map(pyjson::py_str)
            .unwrap_or_else(|| "None".into());
        match histogram.iter_mut().find(|(k, _)| *k == severity) {
            Some(slot) => slot.1 += 1,
            None => {
                // Python: histogram[severity] += 1 on a missing key raises
                // KeyError (uncaught). Named divergence class; fail loudly.
                eprintln!("aggregate_findings: KeyError: {}", py_repr(&Json::Str(severity)));
                return 1;
            }
        }
    }

    let mut lines: Vec<String> = vec![
        "## Security scanning findings (mitred.findings/v1)".into(),
        "".into(),
        "| tool | scan_kind | observations | severity histogram |".into(),
        "|------|-----------|--------------|-------------------|".into(),
    ];
    for (tool, kind, count, hist, _) in &per_tool_summary {
        let rendered = match kind {
            None => "MISSING (job skipped or no artifact)".to_string(),
            Some(_) => {
                let hist = hist.clone().unwrap_or_default();
                let dict = Json::Obj(
                    hist.iter()
                        .map(|(k, v)| (k.clone(), Json::Int(*v as i64)))
                        .collect(),
                );
                py_repr(&dict)
            }
        };
        lines.push(format!(
            "| {} | {} | {} | {} |",
            tool,
            kind.as_ref().map(pyjson::py_str).unwrap_or_else(|| "-".into()),
            if kind.is_none() { 0 } else { *count },
            rendered
        ));
    }
    if artifacts.is_empty() {
        lines.push("".into());
        lines.push("**No findings artifacts were ingested.** If scan jobs ran, this is a pipeline defect (findings-*.json upload failed); if jobs were skipped for the event, this is the documented loud-skip. Never a silent pass.".into());
    } else {
        lines.push("".into());
        let parts: Vec<String> = histogram
            .iter()
            .filter(|(_, count)| *count > 0)
            .map(|(sev, count)| format!("{}={}", sev, count))
            .collect();
        let total: usize = histogram.iter().map(|(_, count)| count).sum();
        lines.push(format!(
            "Aggregate severity histogram: {}{}",
            parts.join(", "),
            if total == 0 { " (clean)" } else { "" }
        ));
    }
    lines.push("".into());
    let text = lines.join("\n");
    println!("{}", text);

    if step_summary {
        match std::env::var("GITHUB_STEP_SUMMARY") {
            Ok(path) if !path.is_empty() => {
                use std::io::Write as _;
                if let Ok(mut handle) = std::fs::OpenOptions::new().append(true).create(true).open(&path) {
                    let _ = handle.write_all(format!("{}\n", text).as_bytes());
                }
            }
            _ => {
                println!("aggregate_findings: GITHUB_STEP_SUMMARY not set — table printed above only");
            }
        }
    }

    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    fn write_fixture(dir: &std::path::Path, name: &str, body: &str) {
        let mut f = std::fs::File::create(dir.join(name)).unwrap();
        f.write_all(body.as_bytes()).unwrap();
    }

    #[test]
    fn aggregate_orders_and_reports_missing() {
        let dir = std::env::temp_dir().join(format!("agg-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        write_fixture(
            &dir,
            "findings-zap.json",
            r#"{"schema": "mitred.findings/v1", "generated_at": "2026-01-01T00:00:00Z", "tool": "zap", "scan_kind": "passive", "target_ref": "http://127.0.0.1:8057", "observations": [{"id": "zap-1", "title": "t", "tool_id": "1", "severity": "low", "confidence": "low"}]}"#,
        );
        let out = dir.join("findings-all.json");
        let rc = run(&[
            "--schema".into(),
            "schema.json".into(),
            "--findings-dir".into(),
            dir.to_string_lossy().into_owned(),
            "--output".into(),
            out.to_string_lossy().into_owned(),
        ]);
        assert_eq!(rc, 0);
        let text = std::fs::read_to_string(&out).unwrap();
        let doc = parse(&text).unwrap();
        assert_eq!(doc.get("tool").and_then(|v| v.as_str()), Some("aggregate"));
        assert_eq!(
            doc.get("scan_meta").and_then(|m| m.get("missing_tools")).and_then(|v| v.as_str()),
            Some("nuclei, sqlmap, native")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
