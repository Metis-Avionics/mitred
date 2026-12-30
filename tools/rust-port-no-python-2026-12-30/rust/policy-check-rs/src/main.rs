//! CLI port of policy_check.py main():
//!   policy-check-rs --repo-path PATH --repo-name NAME \
//!       --evidence evidence/<repo>.evidence.json --pack PACK_ROOT
//! Emits <repo>.report.json / .md into PACK/reports/, appends a
//! maintenance-ledger entry, and issues or refuses the certificate.

use policy_check_rs::*;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn arg_value(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let repo_name = match arg_value(&args, "--repo-name") {
        Some(v) => v,
        None => {
            eprintln!("--repo-name is required");
            return ExitCode::from(2);
        }
    };
    let evidence_path = match arg_value(&args, "--evidence") {
        Some(v) => v,
        None => {
            eprintln!("--evidence is required");
            return ExitCode::from(2);
        }
    };
    let pack = match arg_value(&args, "--pack") {
        Some(v) => PathBuf::from(v),
        None => {
            eprintln!("--pack is required");
            return ExitCode::from(2);
        }
    };
    let repo_path = arg_value(&args, "--repo-path").map(PathBuf::from);

    let spec = match load_spec(&pack, repo_path.as_deref(), &repo_name) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    let evidence: Value = if Path::new(&evidence_path).exists() {
        match std::fs::read_to_string(&evidence_path)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
        {
            Some(v) => v,
            None => json!({}),
        }
    } else {
        json!({})
    };
    let ledger = pack.join("maintenance-ledger.jsonl");
    let mut report = evaluate(&repo_name, repo_path.as_deref(), &spec, &evidence, &ledger);
    let entry = append_ledger(&ledger, &report, &spec);
    report["ledger_entry"] = entry["entry_hash"].clone();
    let spec_bytes =
        std::fs::read(pack.join("spec").join("org-baseline.spec.toml")).unwrap_or_default();
    let cert_dir = pack.join("certificates");
    let cert = issue_certificate(&report, &spec_bytes, &cert_dir);
    report["certificate"] = cert["certificate"].clone();

    let reports_dir = pack.join("reports");
    let _ = std::fs::create_dir_all(&reports_dir);
    let pretty = serde_json::to_string_pretty(&sort_value(&report)).unwrap_or_default();
    let _ = std::fs::write(
        reports_dir.join(format!("{repo_name}.report.json")),
        format!("{pretty}\n"),
    );

    let commit = report["commit"].as_str().unwrap_or("");
    let commit12: String = commit.chars().take(12).collect();
    // Python f-string renders None as "None".
    let version = match &report["version"] {
        Value::String(s) => s.as_str(),
        _ => "None",
    };
    let mut lines = vec![
        format!("# {repo_name} — policy/Power-of-Ten evidence report"),
        format!(
            "commit `{commit12}` · version `{version}` · checker `{CHECKER_VERSION}` · verdict **{}** (certificate {})",
            report["verdict"].as_str().unwrap_or(""),
            cert["certificate"].as_str().unwrap_or("")
        ),
        String::new(),
        "| Rule | Status | Decidability | Detail |".to_string(),
        "|---|---|---|---|".to_string(),
    ];
    if let Some(rules) = report["rules"].as_object() {
        let mut ids: Vec<&String> = rules.keys().collect();
        ids.sort();
        for rid in ids {
            let v = &rules[rid];
            lines.push(format!(
                "| {} | {} | {} | {} |",
                rid,
                v["status"].as_str().unwrap_or(""),
                v["decidability"].as_str().unwrap_or(""),
                v["detail"].as_str().unwrap_or("")
            ));
        }
    }
    let _ = std::fs::write(
        reports_dir.join(format!("{repo_name}.report.md")),
        lines.join("\n") + "\n",
    );
    // Python prints the list repr: ['a', 'b'] with single quotes.
    let blocking_repr = report["blocking"]
        .as_array()
        .map(|a| {
            let items: Vec<String> = a
                .iter()
                .map(|x| format!("'{}'", x.as_str().unwrap_or("")))
                .collect();
            format!("[{}]", items.join(", "))
        })
        .unwrap_or_else(|| "[]".to_string());
    println!(
        "{}: {} blocking={}",
        repo_name,
        report["verdict"].as_str().unwrap_or(""),
        blocking_repr
    );
    ExitCode::SUCCESS
}
