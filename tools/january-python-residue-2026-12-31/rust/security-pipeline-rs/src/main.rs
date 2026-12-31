//! security-pipeline-rs — one binary, five subcommands (the ports of the
//! Python security-pipeline scripts), plus dispatch on the invoked file
//! name so a copy/symlink named after a script behaves like the script:
//!
//!   security-pipeline-rs validate-findings --schema S findings.json...
//!   security-pipeline-rs normalize-findings --tool zap --input R ...
//!   security-pipeline-rs aggregate-findings --schema S --findings-dir D ...
//!   security-pipeline-rs baseline-diff --baseline B --findings F
//!   security-pipeline-rs sqlmap-targets --manifest M --base URL ...

use security_pipeline_rs::{aggregate, baseline, normalize, sqlmap_targets, validate};

fn script_stem(argv0: &str) -> String {
    let base = argv0.rsplit('/').next().unwrap_or(argv0);
    base.strip_suffix(".py").unwrap_or(base).replace('_', "-")
}

fn main() {
    let argv: Vec<String> = std::env::args().collect();
    let argv0 = argv.first().cloned().unwrap_or_default();
    let rest: Vec<String> = argv.iter().skip(1).cloned().collect();

    let stem = script_stem(&argv0);
    let (command, args): (String, Vec<String>) = match stem.as_str() {
        "validate-findings" | "normalize-findings" | "aggregate-findings" | "baseline-diff"
        | "sqlmap-targets" => (stem.clone(), rest.clone()),
        _ => {
            if rest.is_empty() {
                eprintln!(
                    "security-pipeline-rs: expected a subcommand (validate-findings | normalize-findings | aggregate-findings | baseline-diff | sqlmap-targets)"
                );
                std::process::exit(2);
            }
            (rest[0].clone(), rest[1..].to_vec())
        }
    };

    let code = match command.as_str() {
        "validate-findings" | "validate_findings" => validate::run(&args),
        "normalize-findings" | "normalize_findings" => normalize::run(&args),
        "aggregate-findings" | "aggregate_findings" => aggregate::run(&args),
        "baseline-diff" | "baseline_diff" => baseline::run(&args),
        "sqlmap-targets" | "sqlmap_targets" => sqlmap_targets::run(&args),
        other => {
            eprintln!("security-pipeline-rs: unknown subcommand {:?}", other);
            2
        }
    };
    std::process::exit(code);
}
