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
    /// No path args: the fetch half (still scaffold). With `--attack`:
    /// the full-bundle load half — the committed pinned files (data/,
    /// the graduation data commit; data/README.md) load into one
    /// catalog snapshot `mitred report attack-surface --catalog`
    /// renders.
    Ingest {
        /// Path to the fetched ATT&CK enterprise STIX bundle
        /// (data/enterprise-attack.json, the version pin in
        /// docs/sources.md). Carries the M-id / `x_mitre_deprecated`
        /// invariant: 20.1 proves 268 courses-of-action = 44 M-id
        /// mitigations + 224 deprecated stubs (skip accounting).
        #[arg(long)]
        attack: Option<String>,
        /// Path to the D3FEND published counter mappings
        /// (data/d3fend-counters.json, the
        /// tools/build_d3fend_counters.py merge) — resolved against
        /// the ATT&CK catalog; skip classes recorded, never silent.
        /// Requires --attack (the resolutions run against it).
        #[arg(long)]
        counters: Option<String>,
        /// Snapshot output path — deterministic JSON (the
        /// OntologyCatalog the report's --catalog mode takes).
        #[arg(long)]
        catalog_out: Option<String>,
    },
    /// Ingest scanner findings v1 (mitred.findings/v1 — the directus-rs
    /// scanning contract) into the ontology: TESTED_BY scan-ran edges
    /// (surface/tool/posture/timestamp), EXPLOITS anchors behind the
    /// active/high/high-confidence gate, catalog cross-references, and
    /// the consumer mitred.findings.v1 document that
    /// `mitred report attack-surface` renders — the loop
    /// security CI → findings v1 → ontology edges → report.
    IngestFindings {
        /// Path to the findings artifact (mitred.findings/v1).
        #[arg(long)]
        findings: String,
        /// Path to the interchange hypergraph (mitred.interchange.v1);
        /// when given, the emitted tested-by rows resolve against its
        /// surfaces and the skipped rows are recorded.
        #[arg(long)]
        interchange: Option<String>,
        /// Output path for the graph emission (nodes + edges in the
        /// mitred-graph vocabulary). Omit to print the summary only.
        #[arg(long)]
        graph_out: Option<String>,
        /// Output path for the consumer findings document
        /// (mitred.findings.v1). Omit to print the summary only.
        #[arg(long)]
        out: Option<String>,
    },
    /// Build the threat graph from the enumeration (stage 2: assess).
    Graph,
    /// AST hypergraph, fan-in/fan-out, clusters, DB schemas (stage 2: assess).
    Analyse,
    /// Scanner gates: sqlmap, OWASP ZAP, Nuclei (stage 3: pentest).
    Scan,
    /// Run the regression gates (G1-G6) — the CI gate. Exits 0 when
    /// all gates pass, 1 when any gate fails. Reads the pipeline
    /// artifacts, compares with gates/baseline.json, writes
    /// gates/last-run.json. `mitred gate economic` runs the
    /// ECONOMIC-GATES wave's gates against the GRC tenant fixture
    /// instead (convergence, monotonicity, deadline feasibility, ALE
    /// sanity, control coverage, registry markets, cost sum).
    Gate {
        /// The gate section: omit for the regression gates (G1-G6);
        /// `economic` runs the wave's economic gates.
        #[command(subcommand)]
        section: Option<GateSection>,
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
        /// Path to a catalog snapshot (mitred ingest --catalog-out);
        /// when given the report maps the REAL bundles' ontology, not
        /// the embedded sample fixtures — the sample-vs-real
        /// distinction recorded in [contracts.matchgorithm].
        #[arg(long)]
        catalog: Option<String>,
        /// Output path for the matchgorithm analytics summary
        /// (risk tiers per surface, tier ordering, calibrated λ, the
        /// gap ranking) as deterministic JSON. Omit to skip.
        #[arg(long)]
        analytics: Option<String>,
    },
    /// The risk-financial report (ECONOMIC-GATES wave): per surface —
    /// CVSS v3.1/v4 severity correlation → loss-exceedance curve
    /// params → BSM premium + implied volatility (contracted
    /// assumptions) → the Almgren-Chriss mitigation schedule (per
    /// step: time, disruption, residual) → NIST 800-53 controls to
    /// execute next (priority ranked, cross-referenced to the
    /// ontology's D3FEND defenses) — then the regulation deadline
    /// calendar and the cents-exact cost breakdown. Deterministic
    /// markdown + JSON (two-run byte equality asserted before write).
    RiskFinancial {
        /// Path to the GRC tenant fixture
        /// (mitred.econ.tenant/v1 — fixture: fixtures/econ/healthcare-dc.toml).
        #[arg(long)]
        tenant: String,
        /// Path to a findings-v1 document (mitred.findings.v1 — the
        /// coupling's label + TESTED_BY coverage source); omit to use
        /// the committed fixture the golden renders from
        /// (fixtures/findings/v1.json, embedded).
        #[arg(long)]
        findings: Option<String>,
        /// Output report path (markdown, deterministic).
        #[arg(long)]
        out: String,
        /// Output path for the JSON form (omit to write markdown only).
        #[arg(long)]
        json_out: Option<String>,
    },
}

/// The gate sections.
#[derive(Subcommand)]
enum GateSection {
    /// The economic gates (ECONOMIC-GATES wave): convergence,
    /// monotonicity, deadline feasibility, ALE sanity, control
    /// coverage, registry markets, cost sum — against the embedded
    /// validated GRC tenant (the healthcare data-centre operator).
    Economic,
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
        Commands::IngestFindings {
            findings,
            interchange,
            graph_out,
            out,
        } => run_ingest_findings(
            findings,
            interchange.as_deref(),
            graph_out.as_deref(),
            out.as_deref(),
        ),
        Commands::Osint { command } => run_osint(command, &config),
        Commands::Ingest {
            attack,
            counters,
            catalog_out,
        } => run_full_bundle_ingest(
            attack.as_deref(),
            counters.as_deref(),
            catalog_out.as_deref(),
            &config,
        ),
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
            section,
            artifacts_dir,
            gates_dir,
            record_baseline,
        } => match section {
            Some(GateSection::Economic) => run_gate_economic(&config),
            None => {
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
        },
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
                catalog,
                analytics,
            }) => run_attack_surface_report(
                interchange,
                findings,
                out,
                catalog.as_deref(),
                analytics.as_deref(),
            ),
            Some(ReportCommands::RiskFinancial {
                tenant,
                findings,
                out,
                json_out,
            }) => {
                let findings_path = findings.as_deref().map_or_else(
                    || "embedded fixtures/findings/v1.json".to_string(),
                    str::to_string,
                );
                let findings_text = match findings.as_deref() {
                    Some(path) => std::fs::read_to_string(path).map_err(|e| {
                        MitredError::Io(std::io::Error::other(format!(
                            "cannot read findings {path}: {e}"
                        )))
                    })?,
                    // The committed fixture the golden renders from —
                    // the sample-corpus default, recorded in the summary.
                    None => mitred_economics::provenance::FINDINGS_V1.to_string(),
                };
                run_risk_financial_report(
                    &config,
                    tenant,
                    &mitred_economics::coupling::load_findings(&findings_text)?,
                    &findings_path,
                    out,
                    json_out.as_deref(),
                )
            }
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
/// deterministic report, write it — optionally against a catalog
/// snapshot from the real-bundle ingest (the graduation surface)
/// instead of the embedded samples, optionally publishing the
/// matchgorithm analytics summary next to it.
fn run_attack_surface_report(
    interchange_path: &str,
    findings_path: &str,
    out_path: &str,
    catalog_path: Option<&str>,
    analytics_path: Option<&str>,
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
    let catalog_snapshot = match catalog_path {
        Some(path) => {
            let text = std::fs::read_to_string(path).map_err(|e| {
                MitredError::Io(std::io::Error::other(format!(
                    "cannot read catalog snapshot {path}: {e}"
                )))
            })?;
            let snapshot: mitred_ingest::catalog::OntologyCatalog = serde_json::from_str(&text)
                .map_err(|e| {
                    MitredError::InvalidInput(format!(
                        "catalog snapshot {path} is not an OntologyCatalog: {e}"
                    ))
                })?;
            snapshot
        }
        None => load_sample_catalog()?,
    };
    let catalog = catalog_snapshot;
    let report = mitred_matchgorithm::attack_surface::render_attack_surface_report(
        &interchange_text,
        &findings_text,
        &catalog,
    )?;
    // Byte-stability: re-render must equal the first render.
    let again = mitred_matchgorithm::attack_surface::render_attack_surface_report(
        &interchange_text,
        &findings_text,
        &catalog,
    )?;
    assert_eq!(report, again, "the report is deterministic by contract");
    assert!(!report.is_empty(), "a rendered report is never empty");
    // The analytics summary is published alongside when asked for —
    // the same computation the report's gap ranks carry.
    let mut analytics_summary = None;
    if let Some(path) = analytics_path {
        let doc = mitred_matchgorithm::interchange::parse(&interchange_text)?;
        mitred_matchgorithm::interchange::validate(
            &doc,
            &mitred_matchgorithm::interchange::ContractLimits::default(),
        )?;
        let findings = mitred_matchgorithm::attack_surface::parse_findings(&findings_text)?;
        let tested = mitred_matchgorithm::attack_surface::tested_by_map(&findings, &doc)?;
        let mapped = mitred_matchgorithm::mapping::map_surfaces(&doc, &catalog, &tested);
        let summary = mitred_matchgorithm::attack_surface::analytics(&doc, &mapped, &findings)?;
        let json = serde_json::to_string_pretty(&summary).map_err(|e| {
            MitredError::Io(std::io::Error::other(format!(
                "analytics serialization: {e}"
            )))
        })?;
        // Determinism: re-compute, byte-equal, then write.
        let again = mitred_matchgorithm::attack_surface::analytics(&doc, &mapped, &findings)?;
        let json_again = serde_json::to_string_pretty(&again).map_err(|e| {
            MitredError::Io(std::io::Error::other(format!(
                "analytics serialization: {e}"
            )))
        })?;
        assert_eq!(
            json, json_again,
            "the analytics summary is deterministic by contract"
        );
        std::fs::write(path, &json).map_err(|e| {
            MitredError::Io(std::io::Error::other(format!(
                "cannot write analytics {path}: {e}"
            )))
        })?;
        analytics_summary = Some(summary);
    }
    std::fs::write(out_path, &report).map_err(|e| {
        MitredError::Io(std::io::Error::other(format!(
            "cannot write report {out_path}: {e}"
        )))
    })?;
    let surface_rows = report.matches("## ").count();
    let analytics_line = analytics_summary
        .as_ref()
        .map(|a| {
            format!(
                ", calibrated λ {:.6}, {} surfaces tiered",
                a.lambda, a.surfaces
            )
        })
        .unwrap_or_default();
    println!(
        "attack-surface report written to {out_path} ({} surface rows, {} bytes, deterministic re-render verified{}, catalog: {} techniques / {} defenses)",
        surface_rows,
        report.len(),
        analytics_line,
        catalog.techniques.len(),
        catalog.defenses.len(),
    );
    Ok(())
}

/// The ECONOMIC-GATES wave's `mitred gate economic`: the seven
/// economic gates (convergence, monotonicity, deadline feasibility,
/// ALE sanity, control coverage, registry markets, cost sum) against
/// the embedded validated GRC tenant. Fails closed: any gate failure
/// is a non-zero exit with the failing gate names.
fn run_gate_economic(config: &mitred_config::Config) -> Result<(), MitredError> {
    let (tenant, catalog, nvd, registry, findings) = mitred_economics::gates::load_econ_inputs()
        .map_err(|e| MitredError::InvalidInput(format!("economic inputs failed to load: {e}")))?;
    let params =
        mitred_economics::gates::gate_params(&config.economics, &config.contracts.economics);
    // The tenant fixture of record must agree with the config's
    // currency before any money is computed (fail closed).
    if tenant.operator.currency != config.economics.currency {
        return Err(MitredError::InvalidInput(format!(
            "tenant currency {} disagrees with the config [economics] currency {} — refusing",
            tenant.operator.currency, config.economics.currency
        )));
    }
    let gates_report =
        mitred_economics::gates::run_economic_gates(&mitred_economics::gates::EconomicGateInputs {
            tenant: &tenant,
            catalog: &catalog,
            nvd: &nvd,
            registry: &registry,
            findings: &findings,
            params,
        });
    for result in &gates_report.results {
        println!(
            "{} {}: {}",
            if result.pass { "PASS" } else { "FAIL" },
            result.gate,
            result.detail
        );
    }
    println!(
        "{}/{} economic gates passed (tenant: {})",
        gates_report.results.len() - gates_report.failed().len(),
        gates_report.results.len(),
        tenant.operator.name
    );
    assert_eq!(
        gates_report.results.len(),
        7,
        "the economic gate set is fixed"
    );
    if gates_report.all_pass() {
        Ok(())
    } else {
        Err(MitredError::GateFailed(gates_report.failed().join(", ")))
    }
}

/// `mitred ingest --attack … [--counters …] [--catalog-out …]` — the
/// full-bundle load half. Loads the fetched pinned ATT&CK enterprise
/// bundle (the M-id / `x_mitre_deprecated` invariant: the deprecated
/// stubs are skip accounting, never admitted, never a panic), then —
/// when given — resolves the D3FEND published counter mappings
/// against it (resolve-or-record accounting), then — when given —
/// writes the deterministic catalog snapshot the report's `--catalog`
/// mode renders from. No `--attack`: the fetch half (`ingest_all`,
/// still scaffold), unchanged.
fn run_full_bundle_ingest(
    attack: Option<&str>,
    counters: Option<&str>,
    catalog_out: Option<&str>,
    config: &mitred_config::Config,
) -> Result<(), MitredError> {
    let Some(attack_path) = attack else {
        // The documented fetch half keeps its scaffold refusal — the
        // pinned-source downloaders are explicitly not landed yet.
        mitred_ingest::ingest_all(config)?;
        return Ok(());
    };
    if counters.is_some() && catalog_out.is_none() {
        return Err(MitredError::InvalidInput(
            "ingest: --counters resolves into the catalog snapshot; give --catalog-out (or drop --counters)".to_string(),
        ));
    }
    let attack_text = std::fs::read_to_string(attack_path).map_err(|e| {
        MitredError::Io(std::io::Error::other(format!(
            "cannot read the ATT&CK bundle {attack_path}: {e} — the pinned fetch is documented in data/README.md"
        )))
    })?;
    let (mut catalog, attack_stats) = mitred_ingest::attack::load(&attack_text)?;
    assert!(
        attack_stats.mitigations > 0,
        "a real bundle carries its mitigations"
    );
    println!(
        "full-bundle ATT&CK ingest: {} objects — tactics {}, techniques {}, mitigations {}, deprecated stubs recorded {} (every course-of-action accounted: {} = {} + {})",
        attack_stats.objects,
        attack_stats.tactics,
        attack_stats.techniques,
        attack_stats.mitigations,
        attack_stats.deprecated_stubs,
        attack_stats.mitigations + attack_stats.deprecated_stubs,
        attack_stats.mitigations,
        attack_stats.deprecated_stubs,
    );
    if let Some(counters_path) = counters {
        let counters_text = std::fs::read_to_string(counters_path).map_err(|e| {
            MitredError::Io(std::io::Error::other(format!(
                "cannot read the D3FEND counter mappings {counters_path}: {e}"
            )))
        })?;
        let (defense_catalog, stats) =
            mitred_ingest::d3fend::load_counter_mappings(&counters_text, &catalog)?;
        println!(
            "d3fend counters: {} bindings — resolved {} counters edges over {} defenses; skips recorded: offense-only {}, internal-counter ids {}, technique-not-in-catalog {}",
            stats.bindings,
            stats.resolved_edges,
            stats.defenses,
            stats.skipped_no_defense,
            stats.skipped_internal_counter,
            stats.skipped_technique_not_in_catalog,
        );
        catalog.merge(defense_catalog);
    }
    let Some(out_path) = catalog_out else {
        return Ok(());
    };
    // The snapshot: deterministic pretty JSON (sorted ids at load
    // time), re-serialized and byte-compared before the write — the
    // report's `--catalog` mode byte-trusts it.
    let first = serde_json::to_string_pretty(&catalog).map_err(|e| {
        MitredError::Io(std::io::Error::other(format!(
            "snapshot serialization: {e}"
        )))
    })?;
    let again = serde_json::to_string_pretty(&catalog).map_err(|e| {
        MitredError::Io(std::io::Error::other(format!(
            "snapshot serialization: {e}"
        )))
    })?;
    assert_eq!(
        first, again,
        "the snapshot serializes deterministically by contract"
    );
    std::fs::write(out_path, &first).map_err(|e| {
        MitredError::Io(std::io::Error::other(format!(
            "cannot write catalog snapshot {out_path}: {e}"
        )))
    })?;
    println!(
        "catalog snapshot written to {out_path} ({} techniques / {} defenses)",
        catalog.techniques.len(),
        catalog.defenses.len(),
    );
    Ok(())
}

/// `mitred report risk-financial --tenant <fixture>` — the
/// deterministic risk-financial report. The tenant comes from the
/// given fixture path; the ontology catalog, the NVD sample and the
/// deadline registry come embedded; the run parameters come from
/// `[economics]` + `[contracts.economics]`. The markdown and the
/// JSON are re-rendered in-process and byte-compared before anything
/// is written — the determinism contract enforced at the boundary.
fn run_risk_financial_report(
    config: &mitred_config::Config,
    tenant_path: &str,
    findings: &mitred_matchgorithm::attack_surface::FindingsV1,
    findings_path: &str,
    out_path: &str,
    json_out_path: Option<&str>,
) -> Result<(), MitredError> {
    let (tenant, catalog, nvd, registry) = load_tenant_inputs(config, tenant_path)?;
    let params =
        mitred_economics::gates::gate_params(&config.economics, &config.contracts.economics);
    let first = mitred_economics::report::build_report(
        &tenant, &catalog, &registry, &nvd, findings, &params,
    )?;
    let md_first = mitred_economics::report::render_markdown(&first);
    let json_first = mitred_economics::report::render_json(&first)?;
    // Byte-stability: re-render must equal the first render.
    let second = mitred_economics::report::build_report(
        &tenant, &catalog, &registry, &nvd, findings, &params,
    )?;
    let md_again = mitred_economics::report::render_markdown(&second);
    let json_again = mitred_economics::report::render_json(&second)?;
    assert_eq!(
        md_first, md_again,
        "the report is deterministic by contract"
    );
    assert_eq!(
        json_first, json_again,
        "the JSON report is deterministic by contract"
    );
    assert!(!md_first.is_empty(), "a rendered report is never empty");
    std::fs::write(out_path, &md_first).map_err(|e| {
        MitredError::Io(std::io::Error::other(format!(
            "cannot write report {out_path}: {e}"
        )))
    })?;
    if let Some(json_path) = json_out_path {
        std::fs::write(json_path, &json_first).map_err(|e| {
            MitredError::Io(std::io::Error::other(format!(
                "cannot write report {json_path}: {e}"
            )))
        })?;
    }
    print_report_summary(
        &first,
        findings_path,
        out_path,
        json_out_path,
        md_first.len(),
    );
    Ok(())
}

/// The tenant from the fixture path + embedded catalog/NVD/registry,
/// with the tenant↔config currency check (fail closed, no money is
/// computed on a mixed-currency run).
fn load_tenant_inputs(
    config: &mitred_config::Config,
    tenant_path: &str,
) -> Result<
    (
        mitred_economics::tenant::Tenant,
        mitred_ingest::catalog::OntologyCatalog,
        mitred_economics::cvss::NvdReport,
        mitred_economics::deadlines::DeadlineRegistry,
    ),
    MitredError,
> {
    let tenant_text = std::fs::read_to_string(tenant_path).map_err(|e| {
        MitredError::Io(std::io::Error::other(format!(
            "cannot read tenant {tenant_path}: {e}"
        )))
    })?;
    let tenant = mitred_economics::tenant::load_tenant(&tenant_text)?;
    if tenant.operator.currency != config.economics.currency {
        return Err(MitredError::InvalidInput(format!(
            "tenant currency {} disagrees with the config [economics] currency {} — refusing",
            tenant.operator.currency, config.economics.currency
        )));
    }
    let (catalog, _stats) = mitred_ingest::load_sample_catalog()
        .map_err(|e| MitredError::InvalidInput(format!("sample catalog failed to load: {e}")))?;
    assert_eq!(_stats.len(), 4, "one sample dataset per loader");
    let nvd = mitred_economics::cvss::load_nvd(mitred_economics::provenance::NVD_SAMPLE)
        .map_err(|e| MitredError::InvalidInput(format!("NVD sample failed to load: {e}")))?;
    let registry =
        mitred_economics::deadlines::load_registry(mitred_economics::provenance::DEADLINE_REGISTRY)
            .map_err(|e| {
                MitredError::InvalidInput(format!("deadline registry failed to load: {e}"))
            })?;
    Ok((tenant, catalog, nvd, registry))
}

/// The one-line completion report.
fn print_report_summary(
    report: &mitred_economics::report::RiskFinancialReport,
    findings_path: &str,
    out_path: &str,
    json_out_path: Option<&str>,
    bytes: usize,
) {
    let total_cents = report.totals.schedule_cost_cents;
    println!(
        "risk-financial report written to {out_path}{} ({} surfaces, schedule cost {:.2} {}, {} bytes, coupling: seed {} — findings of record {findings_path}, deterministic re-render verified)",
        json_out_path.map_or(String::new(), |p| format!(" + {p}")),
        report.surfaces.len(),
        total_cents as f64 / 100.0,
        report.currency,
        bytes,
        report.coupling.analysis_seed,
    );
}

/// The embedded sample catalog (the sample-corpus surface).
fn load_sample_catalog() -> Result<mitred_ingest::catalog::OntologyCatalog, MitredError> {
    let (catalog, stats) = mitred_ingest::load_sample_catalog()
        .map_err(|e| MitredError::InvalidInput(format!("sample catalog failed to load: {e}")))?;
    assert_eq!(stats.len(), 4, "one sample dataset per loader");
    Ok(catalog)
}

/// Ingest scanner findings v1: parse (trust boundary), map into the
/// graph vocabulary (TESTED_BY / EXPLOITS / cross-references) and the
/// consumer `mitred.findings.v1` document; optionally filter against
/// an interchange, write the artifacts and print the honesty stats.
fn run_ingest_findings(
    findings_path: &str,
    interchange: Option<&str>,
    graph_out: Option<&str>,
    consumer_out: Option<&str>,
) -> Result<(), MitredError> {
    let text = std::fs::read_to_string(findings_path).map_err(|e| {
        MitredError::Io(std::io::Error::other(format!(
            "cannot read findings {findings_path}: {e}"
        )))
    })?;
    let doc = mitred_scanners::findings::parse(&text)?;
    let (catalog, _stats) = mitred_ingest::load_sample_catalog()
        .map_err(|e| MitredError::InvalidInput(format!("sample catalog failed to load: {e}")))?;
    let surfaces: Option<std::collections::BTreeSet<String>> = match interchange {
        Some(path) => {
            let interchange_text = std::fs::read_to_string(path).map_err(|e| {
                MitredError::Io(std::io::Error::other(format!(
                    "cannot read interchange {path}: {e}"
                )))
            })?;
            let interchange = mitred_matchgorithm::interchange::parse(&interchange_text)?;
            mitred_matchgorithm::interchange::validate(
                &interchange,
                &mitred_matchgorithm::interchange::ContractLimits::default(),
            )?;
            Some(interchange.nodes.iter().map(|n| n.id.clone()).collect())
        }
        None => None,
    };
    let ingest =
        mitred_scanners::ontology::ingest_findings(&doc, Some(&catalog), surfaces.as_ref())?;
    // Byte-stability: a re-ingest of the same artifact must produce
    // identical emissions.
    let again =
        mitred_scanners::ontology::ingest_findings(&doc, Some(&catalog), surfaces.as_ref())?;
    assert_eq!(
        mitred_scanners::ontology::render_consumer(&ingest)?,
        mitred_scanners::ontology::render_consumer(&again)?,
        "the consumer emission is deterministic by contract"
    );
    assert_eq!(
        mitred_scanners::ontology::render_graph(&ingest)?,
        mitred_scanners::ontology::render_graph(&again)?,
        "the graph emission is deterministic by contract"
    );
    if let Some(path) = graph_out {
        let json = mitred_scanners::ontology::render_graph(&ingest)?;
        std::fs::write(path, &json).map_err(|e| {
            MitredError::Io(std::io::Error::other(format!(
                "cannot write graph {path}: {e}"
            )))
        })?;
    }
    if let Some(path) = consumer_out {
        let json = mitred_scanners::ontology::render_consumer(&ingest)?;
        std::fs::write(path, &json).map_err(|e| {
            MitredError::Io(std::io::Error::other(format!(
                "cannot write consumer findings {path}: {e}"
            )))
        })?;
    }
    let stats = &ingest.stats;
    println!(
        "findings ingest: {} — {} at {} on {}",
        doc.schema,
        doc.tool.as_str(),
        doc.generated_at,
        doc.target_ref
    );
    println!(
        "- {} observation(s) across {} scan run(s) ({}), posture {}",
        stats.observations,
        stats.scan_runs,
        stats
            .observations_by_tool
            .iter()
            .map(|(tool, n)| format!("{tool}:{n}"))
            .collect::<Vec<_>>()
            .join(", "),
        doc.scan_kind.as_str()
    );
    let tests_edges = ingest
        .graph
        .edges
        .iter()
        .filter(|e| e.relation == mitred_graph::Predicate::Tests)
        .count();
    println!(
        "- TESTED_BY: {tests_edges} graph edge(s) (surface → scan run); consumer rows kept/dropped {}/{}",
        stats.tested_by_kept, stats.tested_by_dropped
    );
    println!(
        "- EXPLOITS: {} qualified observation(s), {} anchor edge(s) — the gate is active + severity >= high + confidence high + request evidence",
        stats.exploit_qualified, stats.exploit_anchors
    );
    println!(
        "- cross-references: {} known / {} unknown (of {})",
        stats.cross_refs_known, stats.cross_refs_unknown, stats.cross_refs
    );
    let unknown: Vec<String> = ingest
        .cross_refs
        .iter()
        .filter(|r| !r.known)
        .map(|r| match r.derived {
            true => format!("{} (derived)", r.id),
            false => r.id.clone(),
        })
        .collect();
    if !unknown.is_empty() {
        println!(
            "  unknown (recorded, never invented): {}",
            unknown.join(", ")
        );
    }
    println!(
        "- consumer document: {} finding(s), {} tested-by row(s); {} unlabelled-unknown observation(s) recorded, not labelled",
        stats.consumer_findings, stats.tested_by_kept, stats.unlabelled_severity
    );
    if !stats.observed_paths.is_empty() {
        println!("- observed paths: {}", stats.observed_paths.join(", "));
    }
    match (graph_out, consumer_out) {
        (Some(g), Some(c)) => println!(
            "wrote {g} ({} nodes, {} edges) and {c} ({} findings, {} tested-by rows)",
            ingest.graph.nodes.len(),
            ingest.graph.edges.len(),
            ingest.consumer.findings.len(),
            ingest.consumer.tested_by.len()
        ),
        (Some(g), None) => println!(
            "wrote {g} ({} nodes, {} edges)",
            ingest.graph.nodes.len(),
            ingest.graph.edges.len()
        ),
        (None, Some(c)) => println!(
            "wrote {c} ({} findings, {} tested-by rows)",
            ingest.consumer.findings.len(),
            ingest.consumer.tested_by.len()
        ),
        (None, None) => println!("no output paths given — summary only"),
    }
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
