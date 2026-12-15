//! mitred — high-performance pentesting and automated security reporting.
//!
//! The CLI pipeline, in order (Leo's operating model, 2026-12-10):
//!
//! ```text
//! enumerate → assess (graph, analyse) → pentest (scan, prove)
//!   → report (quantify, economics, teams, report, disclose)
//! ```
//!
//! `osint` feeds `enumerate`; `ingest` prepares the MITRE datasets
//! the assess stage builds from; `scope` is the fail-closed gate
//! and works today. Every other subcommand is a scaffold: it loads
//! the config (fail-closed), calls its crate, prints the scaffold
//! notice and exits non-zero. Nothing here pretends to pentest
//! anything yet.
//!
//! Exit codes: 0 = done (including all gates passing), 1 =
//! config/scope/usage error or a failed regression gate, 2 =
//! scaffold (the command is designed, not implemented).

#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use mitred_config::load_config;
use mitred_core::MitredError;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "mitred",
    version,
    about = "mitred — high-performance pentesting and automated security reporting (MITRE + Maître d')"
)]
struct Cli {
    /// Path to mitred.toml.
    #[arg(long, global = true, default_value = "mitred.toml")]
    config: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Enumerate client codebases and databases (stage 1: enumerate).
    Enumerate,
    /// OSINT candidate entities — feeds enumerate (see `mitred osint --help`).
    Osint {
        #[command(subcommand)]
        command: OsintCommands,
    },
    /// Fetch + normalize the pinned MITRE datasets (assess prerequisite).
    Ingest,
    /// Build the threat graph from the enumeration (stage 2: assess).
    Graph,
    /// AST hypergraph, fan-in/fan-out, clusters, DB schemas (stage 2: assess).
    Analyse,
    /// Scanner gates: sqlmap, OWASP ZAP, Nuclei (stage 3: pentest).
    Scan,
    /// Run the regression gates (G1-G6) — the CI gate. Exits 0 when
    /// all gates pass, 1 when any gate fails. Reads the pipeline
    /// artifacts, compares with gates/baseline.json, writes
    /// gates/last-run.json.
    Gate {
        /// Directory with the pipeline artifacts (default: graph).
        #[arg(long, default_value = "graph")]
        artifacts_dir: String,
        /// Directory with baseline.json / last-run.json (default: gates).
        #[arg(long, default_value = "gates")]
        gates_dir: String,
        /// Re-record the baseline from this run.
        #[arg(long)]
        record_baseline: bool,
    },
    /// Proof-of-concept exploitation, proof-not-harm (stage 3: pentest).
    Prove,
    /// FAIR-style quantified risk per finding (feeds the report).
    Quantify,
    /// Almgren-Chriss governor, BSM, DCF/NPV, three-statement (feeds the report).
    Economics,
    /// White-box / black-box / red / blue / purple synthesis (feeds the report).
    Teams,
    /// Render the whitehat report (stage 4: report) — or an inner
    /// report form: `mitred report attack-surface` is the validated
    /// use case (interchange + findings v1 -> deterministic report).
    Report {
        #[command(subcommand)]
        command: Option<ReportCommands>,
    },
    /// Deliver the report under coordinated disclosure (stage 4: report).
    Disclose,
    /// Validate the scope record (fail-closed). Works today.
    Scope,
}

#[derive(Subcommand)]
enum OsintCommands {
    /// Build or refresh the candidate list for a market (default: ie).
    Enumerate {
        /// Market: only `ie` and `gb` are verified (Phase 1).
        #[arg(long, default_value = "ie")]
        market: String,
        /// Print what would be fetched without calling anything.
        #[arg(long)]
        dry_run: bool,
    },
    /// Attach the public footprint to one entity (passive).
    Enrich {
        /// Entity id, e.g. `ie-entity-0001`.
        entity_id: String,
    },
    /// List candidate entities (designation_status shown on every row).
    List {
        /// Market: only `ie` and `gb` are verified (Phase 1).
        #[arg(long, default_value = "ie")]
        market: String,
    },
    /// Full record for one entity.
    Show {
        /// Entity id, e.g. `ie-entity-0001`.
        entity_id: String,
    },
    /// Print the provider inventory (what each source needs, costs, limits).
    Sources,
    /// Re-check stored facts against their sources.
    Verify {
        /// Market: only `ie` and `gb` are verified (Phase 1).
        #[arg(long, default_value = "ie")]
        market: String,
    },
}

#[derive(Subcommand)]
enum ReportCommands {
    /// The validated use case: interchange + findings v1 -> a
    /// deterministic attack-surface report. Per directus-rs surface
    /// node (collection/field/relation/policy/agent): mapped ATT&CK
    /// techniques, CAPEC patterns, CWE weaknesses, D3FEND defenses,
    /// the heatmap vector (mitred.heatmap.v1), TESTED_BY coverage
    /// edges ingested from findings v1, and outstanding-defense gaps
    /// ranked by matchgorithm analytics (k-means risk tiers + GBDT
    /// exposure blend, λ calibrated by gradient descent).
    AttackSurface {
        /// Path to the interchange hypergraph JSON
        /// (mitred.interchange.v1 — fixture: fixtures/interchange/v1.json).
        #[arg(long)]
        interchange: String,
        /// Path to the findings-v1 JSON
        /// (mitred.findings.v1 — fixture: fixtures/findings/v1.json).
        #[arg(long)]
        findings: String,
        /// Output report path (markdown, deterministic).
        #[arg(long)]
        out: String,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("mitred: {err}");
            if matches!(err, MitredError::Scaffold(_)) {
                eprintln!(
                    "mitred: this subcommand is scaffold-only — designed, not implemented (see docs/architecture.md)"
                );
                ExitCode::from(2)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

fn run(cli: &Cli) -> Result<(), MitredError> {
    let config = load_config(&cli.config)?;
    match &cli.command {
        Commands::Enumerate => {
            mitred_enumerate::enumerate(&config)?;
            Ok(())
        }
        Commands::Osint { command } => run_osint(command, &config),
        Commands::Ingest => {
            mitred_ingest::ingest_all(&config)?;
            Ok(())
        }
        Commands::Graph => {
            // The graph builds from the enumeration; no
            // enumeration file exists yet, so the empty
            // enumeration is the honest input — build_graph
            // refuses with the scaffold error either way.
            let enumeration = mitred_enumerate::Enumeration {
                engagement: engagement_name(&config),
                repos: vec![],
                databases: vec![],
                osint_entities: vec![],
            };
            mitred_graph::build_graph(&enumeration, &config)?;
            Ok(())
        }
        Commands::Analyse => {
            let enumeration = mitred_enumerate::Enumeration {
                engagement: engagement_name(&config),
                repos: vec![],
                databases: vec![],
                osint_entities: vec![],
            };
            mitred_analysis::analyse(&enumeration, &config)?;
            Ok(())
        }
        Commands::Scan => {
            let target = config
                .scope
                .targets
                .iter()
                .find(|t| t.kind == "test-instance")
                .and_then(|t| t.url.clone())
                .unwrap_or_else(|| "http://127.0.0.1:8080".to_string());
            mitred_scanners::run_scanners(&target, &config)?;
            Ok(())
        }
        Commands::Gate {
            artifacts_dir,
            gates_dir,
            record_baseline,
        } => {
            let report = mitred_gates::run_gate_flow(
                &config,
                std::path::Path::new(artifacts_dir),
                std::path::Path::new(gates_dir),
                *record_baseline,
            )?;
            for result in &report.results {
                println!(
                    "{} {}: {}",
                    if result.pass { "PASS" } else { "FAIL" },
                    result.gate,
                    result.detail
                );
            }
            println!(
                "{}/{} gates passed (report: {}/last-run.json)",
                report.results.len() - report.failed.len(),
                report.results.len(),
                gates_dir
            );
            if report.all_pass() {
                Ok(())
            } else {
                Err(MitredError::GateFailed(report.failed.join(", ")))
            }
        }
        Commands::Prove => {
            let checklist = mitred_proof::ProofChecklist {
                in_scope: true,
                test_only: true,
                non_destructive: true,
                minimal_evidence: true,
                no_persistence: true,
                no_lateral_movement: true,
                cleanup_defined: true,
            };
            mitred_proof::run_poc("F-1", &checklist, &config)?;
            Ok(())
        }
        Commands::Quantify => {
            // Quantification needs a finding to quantify; there is
            // no findings file yet. The Monte Carlo itself is
            // implemented and tested in mitred-quantify — the CLI
            // wiring waits for the findings input.
            Err(MitredError::Scaffold(
                "mitred quantify is scaffold-only: no findings input yet (mitred-quantify::run_monte_carlo is implemented; the CLI wiring is not)",
            ))
        }
        Commands::Economics => {
            mitred_economics::executive_summary(&engagement_name(&config), &config)?;
            Ok(())
        }
        Commands::Teams => {
            mitred_teams::synthesize(&engagement_name(&config), &config)?;
            Ok(())
        }
        Commands::Report { command } => match command {
            Some(ReportCommands::AttackSurface {
                interchange,
                findings,
                out,
            }) => run_attack_surface_report(interchange, findings, out),
            None => {
                let report = mitred_report::Report {
                    engagement: engagement_name(&config),
                    findings: vec![],
                    register: mitred_teams::FindingsRegister::default(),
                    executive_summary: None,
                };
                mitred_report::render(&report, &config)?;
                Ok(())
            }
        },
        Commands::Disclose => {
            let disclosure = mitred_disclosure::Disclosure {
                finding_ids: vec![],
                recipient: config.disclosure.recipient.clone(),
                channel: config.disclosure.channel.clone(),
                status: mitred_disclosure::DisclosureStatus::Draft,
                embargo_days: config.disclosure.embargo_days,
                follow_up_days: config.disclosure.follow_up_days.clone(),
                payout: None,
                payout_currency: "EUR".to_string(),
            };
            mitred_disclosure::send_report(&disclosure, &config)?;
            Ok(())
        }
        Commands::Scope => {
            let today = chrono::Local::now().date_naive();
            mitred_scope::check_scope_record(&config, today)?;
            println!(
                "scope OK: owner '{}', {} target(s), expires {}",
                config.scope.owner,
                config.scope.targets.len(),
                config.scope.expires
            );
            Ok(())
        }
    }
}

/// The validated use case: read the two contract files, render the
/// deterministic report, write it. The catalog comes from the
/// embedded sample datasets until the pinned-fetch fetch half lands
/// (see crates/mitred-ingest docs) — recorded in the report header.
fn run_attack_surface_report(
    interchange_path: &str,
    findings_path: &str,
    out_path: &str,
) -> Result<(), MitredError> {
    let interchange_text = std::fs::read_to_string(interchange_path).map_err(|e| {
        MitredError::Io(std::io::Error::other(format!(
            "cannot read interchange {interchange_path}: {e}"
        )))
    })?;
    let findings_text = std::fs::read_to_string(findings_path).map_err(|e| {
        MitredError::Io(std::io::Error::other(format!(
            "cannot read findings {findings_path}: {e}"
        )))
    })?;
    let (_catalog, stats) = mitred_ingest::load_sample_catalog()
        .map_err(|e| MitredError::InvalidInput(format!("sample catalog failed to load: {e}")))?;
    assert_eq!(stats.len(), 4, "one sample dataset per loader");
    let report = mitred_matchgorithm::attack_surface::render_attack_surface_report(
        &interchange_text,
        &findings_text,
        &_catalog,
    )?;
    // Byte-stability: re-render must equal the first render.
    let again = mitred_matchgorithm::attack_surface::render_attack_surface_report(
        &interchange_text,
        &findings_text,
        &_catalog,
    )?;
    assert_eq!(report, again, "the report is deterministic by contract");
    assert!(!report.is_empty(), "a rendered report is never empty");
    std::fs::write(out_path, &report).map_err(|e| {
        MitredError::Io(std::io::Error::other(format!(
            "cannot write report {out_path}: {e}"
        )))
    })?;
    let surface_rows = report.matches("## ").count();
    println!(
        "attack-surface report written to {out_path} ({} surface rows, {} bytes, deterministic re-render verified)",
        surface_rows,
        report.len()
    );
    Ok(())
}

fn run_osint(command: &OsintCommands, config: &mitred_config::Config) -> Result<(), MitredError> {
    mitred_osint::config::validate_config(&config.osint)?;
    match command {
        OsintCommands::Enumerate { market, dry_run } => {
            if *dry_run {
                let _market = mitred_osint::verify_market(market)?;
                println!("osint enumerate --market {market} --dry-run");
                println!(
                    "providers (in order): {}",
                    config.osint.providers.join(", ")
                );
                println!("dry run: nothing fetched (scaffold — collection not implemented yet)");
                return Ok(());
            }
            mitred_osint::enumerate(config, market)?;
            Ok(())
        }
        OsintCommands::Enrich { entity_id } => {
            mitred_osint::enrich(entity_id, config)?;
            Ok(())
        }
        OsintCommands::List { market } => {
            mitred_osint::list_entities(config, market)?;
            Ok(())
        }
        OsintCommands::Show { entity_id } => {
            mitred_osint::show(entity_id, config)?;
            Ok(())
        }
        OsintCommands::Sources => {
            println!(
                "OSINT providers (verified 2026-12-10, see ~/workspace/metis/osint/sources.md):"
            );
            for info in mitred_osint::sources() {
                println!(
                    "- {}: {} req / {}s; free tier: {}; key required: {}; {}",
                    info.provider.as_str(),
                    info.limit.requests,
                    info.limit.window_secs,
                    info.free_tier,
                    info.requires_key,
                    info.notes
                );
            }
            println!("BinaryEdge is NOT listed: its API stopped on 31 March 2025.");
            Ok(())
        }
        OsintCommands::Verify { market } => {
            mitred_osint::verify(config, market)?;
            Ok(())
        }
    }
}

/// Engagement name for commands that need one: the first repo in
/// the config, or the scope owner when no repo is listed.
fn engagement_name(config: &mitred_config::Config) -> String {
    config
        .repos
        .first()
        .map(|repo| repo.name.clone())
        .unwrap_or_else(|| config.scope.owner.clone())
}
