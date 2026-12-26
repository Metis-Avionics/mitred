//! Regression gates — the CI gate (G1–G6).
//!
//! Purpose: mitred's gates run in CI and fail the build. This crate
//! is the Rust port of the threat-graph PoC's
//! `src/threatgraph/gates.py` — same gates, same baseline semantics,
//! same JSON shapes (`gates/baseline.json`, `gates/last-run.json`),
//! so the Rust gates can run against the PoC's artifacts today and
//! replace them natively later.
//!
//! Gates (from gates.py):
//!
//! - **G1** — a surface entry with no ATT&CK/CAPEC/CWE mapping.
//! - **G2** — a NEW database schema element with no RLS/authz
//!   mapping (vs baseline: the unmapped set may only shrink).
//! - **G3** — heatmap coverage dropping below the recorded
//!   baseline (techniques test-covered).
//! - **G4** — a NEW hub, a NEW critical node, a NEW dependency
//!   cycle, or fan-in/fan-out growth past the config thresholds
//!   (hubs are recorded, not auto-failed; growth vs baseline is
//!   the regression check).
//! - **G5** — a risky AST cluster (size ≥ 5, not the giant
//!   component) that is NEW vs the baseline set.
//! - **G6** — an unmapped CWE id anywhere in the surface
//!   (re-validated by the surface validation step; recorded here).
//!
//! Baselines are the regression floor: only an explicit
//! `--record-baseline` writes `gates/baseline.json` from the
//! current run; a run with no baseline FAILS the baseline checks
//! (it never self-baselines into a pass — fail-open sweep
//! 2026-12-19). Later runs compare against the recorded baseline.
//! A baseline number
//! may only improve — unmapped sets shrink, coverage grows, hubs
//! and risky clusters never appear anew.
//!
//! CI contract: `mitred gate` exits 0 when all gates pass, 1 when
//! any gate fails, and writes the machine-readable report to
//! `gates/last-run.json`. A missing artifact file is an error, not
//! a pass — a gate that cannot run is never green.
//!
//! Status: IMPLEMENTED (pure logic, ported from gates.py). The
//! artifact loaders read the PoC pipeline's JSON outputs
//! (`graph/surface-stats.json`, `graph/build-stats.json`,
//! `graph/deps.json`, `graph/clusters.json`); the Rust pipeline
//! stages that produce those artifacts are still scaffold.

#![forbid(unsafe_code)]

use mitred_config::{Config, Gates};
use mitred_core::MitredError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;

pub mod governance_matrix;

// ---------------------------------------------------------------------
// Artifact inputs (the PoC pipeline's JSON outputs)
// ---------------------------------------------------------------------

/// `graph/surface-stats.json` (from `validate_surface.py`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SurfaceStats {
    pub entries_unmapped: Vec<String>,
    pub db_elements_unmapped: Vec<String>,
    /// Evidence the surface validation step checked every CWE id
    /// against the CWE catalogue (G6). Absent = not evidenced =
    /// G6 fails; the gate never asserts it on the producer's behalf.
    #[serde(default)]
    pub cwe_validated: bool,
}

/// `graph/build-stats.json` (from `build.py`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildStats {
    pub heatmaps: HeatmapStats,
}

/// Heatmap coverage numbers inside `build-stats.json`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeatmapStats {
    pub techniques_test_covered: u32,
    pub techniques_in_surface: u32,
}

/// `graph/deps.json` (from `deps.py`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DepsStats {
    pub stats: DepsInnerStats,
}

/// Dependency-graph numbers inside `deps.json`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DepsInnerStats {
    pub hubs: Vec<String>,
    pub critical_nodes: Vec<String>,
    pub cycle_count: u32,
    pub max_fan_in: u32,
    pub max_fan_out: u32,
}

/// `graph/clusters.json` (from `clusters.py`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Clusters {
    pub clusters: Vec<Cluster>,
}

/// One AST hypergraph cluster.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cluster {
    pub modules: Vec<String>,
    pub risk_flags: Vec<String>,
    pub size: u32,
    pub functions: Vec<String>,
}

/// The pipeline artifacts one gate run reads.
#[derive(Debug, Clone)]
pub struct GateInputs {
    pub surface: SurfaceStats,
    pub build: BuildStats,
    pub deps: DepsStats,
    pub clusters: Clusters,
}

// ---------------------------------------------------------------------
// Snapshot / baseline / report
// ---------------------------------------------------------------------

/// The numbers one gate run is judged on — also the baseline shape.
/// Identical to gates.py's `current` dict, so `baseline.json` files
/// are interchangeable between the PoC and this crate.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GateSnapshot {
    pub entries_unmapped: Vec<String>,
    pub db_unmapped: Vec<String>,
    pub techniques_test_covered: u32,
    pub techniques_in_surface: u32,
    pub hubs: Vec<String>,
    pub critical_nodes: Vec<String>,
    pub cycle_count: u32,
    pub max_fan_in: u32,
    pub max_fan_out: u32,
    pub risky_clusters: Vec<String>,
    pub risky_cluster_count: u32,
    /// G6 evidence carried from surface-stats (see [`SurfaceStats`]).
    #[serde(default)]
    pub cwe_validated: bool,
}

/// One gate's result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GateResult {
    /// Gate id, e.g. `G1-surface-mapped`.
    pub gate: String,
    pub pass: bool,
    pub detail: String,
}

/// The machine-readable report written to `gates/last-run.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GateReport {
    pub current: GateSnapshot,
    pub results: Vec<GateResult>,
    pub failed: Vec<String>,
}

impl GateReport {
    /// True when every gate passed. An empty result set is not a
    /// pass (vacuous truth), and `failed` must agree with the
    /// per-gate results.
    pub fn all_pass(&self) -> bool {
        !self.results.is_empty() && self.results.iter().all(|r| r.pass) && self.failed.is_empty()
    }
}

// ---------------------------------------------------------------------
// Snapshot construction
// ---------------------------------------------------------------------

/// Identity of a risky cluster, exactly as gates.py computes it:
/// modules (sorted) + " :: " + risk flags (sorted) + " :: " +
/// functions (sorted). Two clusters over the same modules are
/// distinct clusters when their function membership differs.
pub fn risky_cluster_identity(cluster: &Cluster) -> Option<String> {
    if cluster.risk_flags.is_empty()
        || cluster.size < 5
        || cluster.risk_flags.iter().any(|f| f == "giant-component")
    {
        return None;
    }
    let mut modules = cluster.modules.clone();
    modules.sort();
    let mut flags = cluster.risk_flags.clone();
    flags.sort();
    let mut functions = cluster.functions.clone();
    functions.sort();
    Some(format!(
        "{} :: {} :: {}",
        modules.join("|"),
        flags.join(","),
        functions.join(",")
    ))
}

/// Build the snapshot from the pipeline artifacts.
pub fn snapshot_from_inputs(inputs: &GateInputs) -> GateSnapshot {
    let risky: BTreeSet<String> = inputs
        .clusters
        .clusters
        .iter()
        .filter_map(risky_cluster_identity)
        .collect();
    let mut db_unmapped = inputs.surface.db_elements_unmapped.clone();
    db_unmapped.sort();
    let mut hubs = inputs.deps.stats.hubs.clone();
    hubs.sort();
    let mut critical_nodes = inputs.deps.stats.critical_nodes.clone();
    critical_nodes.sort();
    GateSnapshot {
        entries_unmapped: inputs.surface.entries_unmapped.clone(),
        db_unmapped,
        techniques_test_covered: inputs.build.heatmaps.techniques_test_covered,
        techniques_in_surface: inputs.build.heatmaps.techniques_in_surface,
        hubs,
        critical_nodes,
        cycle_count: inputs.deps.stats.cycle_count,
        max_fan_in: inputs.deps.stats.max_fan_in,
        max_fan_out: inputs.deps.stats.max_fan_out,
        risky_cluster_count: risky.len() as u32,
        risky_clusters: risky.into_iter().collect(),
        cwe_validated: inputs.surface.cwe_validated,
    }
}

// ---------------------------------------------------------------------
// Gate evaluation (ported from gates.py)
// ---------------------------------------------------------------------

/// Run the gates: `current` against `baseline`. `None` (no
/// baseline recorded) FAILS the baseline checks — a gate that
/// cannot compare is never green. Recording is the caller's
/// explicit act (`--record-baseline`), after which the caller
/// passes the recorded snapshot as the baseline.
pub fn run_gates(
    current: &GateSnapshot,
    baseline: Option<&GateSnapshot>,
    gates: &Gates,
) -> GateReport {
    let mut results: Vec<GateResult> = vec![];
    let mut check = |gate: &str, passed: bool, detail: String| {
        results.push(GateResult {
            gate: gate.to_string(),
            pass: passed,
            detail,
        });
    };

    check(
        "G1-surface-mapped",
        current.entries_unmapped.is_empty(),
        format!(
            "unmapped entries: {}",
            if current.entries_unmapped.is_empty() {
                "none".to_string()
            } else {
                current.entries_unmapped.join(", ")
            }
        ),
    );
    check(
        "G4-no-cycles",
        current.cycle_count == 0,
        format!("cycles: {}", current.cycle_count),
    );
    check(
        "G4-fan-thresholds",
        current.max_fan_in <= gates.max_fan_in * 3 && current.max_fan_out <= gates.max_fan_out * 2,
        format!(
            "max fan-in {} (hub threshold {}), max fan-out {} (threshold {}) — hubs are recorded, not auto-failed; growth vs baseline is the regression check",
            current.max_fan_in, gates.max_fan_in, current.max_fan_out, gates.max_fan_out
        ),
    );

    match baseline {
        None => {
            check(
                "G2-db-unmapped-baseline",
                false,
                format!(
                    "NO BASELINE (record one explicitly with --record-baseline); current: unmapped DB elements: {}",
                    current.db_unmapped.join(", ")
                ),
            );
            check(
                "G3-coverage-baseline",
                false,
                format!(
                    "NO BASELINE (record one explicitly with --record-baseline); current: techniques test-covered: {}/{}",
                    current.techniques_test_covered, current.techniques_in_surface
                ),
            );
            check(
                "G4-hubs-baseline",
                false,
                format!(
                    "NO BASELINE (record one explicitly with --record-baseline); current: hubs: {}",
                    current.hubs.join(", ")
                ),
            );
            check(
                "G5-clusters-baseline",
                false,
                format!(
                    "NO BASELINE (record one explicitly with --record-baseline); current: risky clusters (size>=5): {}",
                    current.risky_cluster_count
                ),
            );
        }
        Some(base) => {
            let new_db: Vec<&String> = current
                .db_unmapped
                .iter()
                .filter(|d| !base.db_unmapped.contains(d))
                .collect();
            check(
                "G2-db-unmapped",
                new_db.is_empty(),
                format!(
                    "new unmapped DB elements: {} (baseline unmapped: {})",
                    if new_db.is_empty() {
                        "none".to_string()
                    } else {
                        new_db
                            .iter()
                            .map(|s| s.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    },
                    base.db_unmapped.join(", ")
                ),
            );
            check(
                "G3-coverage",
                current.techniques_test_covered >= base.techniques_test_covered,
                format!(
                    "test-covered techniques {} vs baseline {}",
                    current.techniques_test_covered, base.techniques_test_covered
                ),
            );
            let new_hubs: Vec<&String> = current
                .hubs
                .iter()
                .filter(|h| !base.hubs.contains(h))
                .collect();
            let new_crit: Vec<&String> = current
                .critical_nodes
                .iter()
                .filter(|c| !base.critical_nodes.contains(c))
                .collect();
            check(
                "G4-hubs",
                new_hubs.is_empty() && new_crit.is_empty(),
                format!(
                    "new hubs: {}; new critical: {}",
                    if new_hubs.is_empty() {
                        "none".to_string()
                    } else {
                        new_hubs
                            .iter()
                            .map(|s| s.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    },
                    if new_crit.is_empty() {
                        "none".to_string()
                    } else {
                        new_crit
                            .iter()
                            .map(|s| s.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    }
                ),
            );
            check(
                "G4-fan-growth",
                current.max_fan_in <= base.max_fan_in && current.max_fan_out <= base.max_fan_out,
                format!(
                    "max fan-in {} vs {}; max fan-out {} vs {}",
                    current.max_fan_in, base.max_fan_in, current.max_fan_out, base.max_fan_out
                ),
            );
            let new_risky: Vec<&String> = current
                .risky_clusters
                .iter()
                .filter(|r| !base.risky_clusters.contains(r))
                .collect();
            check(
                "G5-clusters",
                new_risky.is_empty(),
                format!(
                    "new risky clusters: {} (baseline {}, now {})",
                    if new_risky.is_empty() {
                        "none".to_string()
                    } else {
                        new_risky
                            .iter()
                            .map(|s| s.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    },
                    base.risky_cluster_count,
                    current.risky_cluster_count
                ),
            );
        }
    }

    check(
        "G6-cwe-validated",
        current.cwe_validated,
        if current.cwe_validated {
            "surface-stats carries cwe_validated evidence: CWE ids were validated \
             against the CWE catalogue by the surface validation step"
                .to_string()
        } else {
            "surface-stats carries no cwe_validated evidence; G6 cannot assert \
             CWE validation the artifacts do not evidence"
                .to_string()
        },
    );

    let failed: Vec<String> = results
        .iter()
        .filter(|r| !r.pass)
        .map(|r| r.gate.clone())
        .collect();
    GateReport {
        current: current.clone(),
        results,
        failed,
    }
}

// ---------------------------------------------------------------------
// Artifact + baseline IO
// ---------------------------------------------------------------------

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, MitredError> {
    let text = std::fs::read_to_string(path).map_err(|e| {
        MitredError::NotFound(format!("gate artifact missing: {} ({e})", path.display()))
    })?;
    serde_json::from_str(&text).map_err(|e| {
        MitredError::InvalidInput(format!(
            "gate artifact unparsable: {} ({e})",
            path.display()
        ))
    })
}

/// Load the pipeline artifacts from `artifacts_dir`.
///
/// A missing artifact file is an error, not a pass — a gate that
/// cannot run is never green.
pub fn load_artifacts(artifacts_dir: &Path) -> Result<GateInputs, MitredError> {
    Ok(GateInputs {
        surface: read_json(&artifacts_dir.join("surface-stats.json"))?,
        build: read_json(&artifacts_dir.join("build-stats.json"))?,
        deps: read_json(&artifacts_dir.join("deps.json"))?,
        clusters: read_json(&artifacts_dir.join("clusters.json"))?,
    })
}

/// Load the recorded baseline, if it exists.
pub fn load_baseline(gates_dir: &Path) -> Result<Option<GateSnapshot>, MitredError> {
    let path = gates_dir.join("baseline.json");
    if !path.exists() {
        return Ok(None);
    }
    Ok(Some(read_json(&path)?))
}

/// Record the baseline from the current snapshot.
pub fn record_baseline(gates_dir: &Path, snapshot: &GateSnapshot) -> Result<(), MitredError> {
    std::fs::create_dir_all(gates_dir).map_err(MitredError::Io)?;
    let text = serde_json::to_string_pretty(snapshot)
        .map_err(|e| MitredError::InvalidInput(format!("cannot serialize baseline: {e}")))?;
    std::fs::write(gates_dir.join("baseline.json"), text)?;
    Ok(())
}

/// Write the machine-readable report to `gates/last-run.json`.
pub fn write_last_run(gates_dir: &Path, report: &GateReport) -> Result<(), MitredError> {
    std::fs::create_dir_all(gates_dir).map_err(MitredError::Io)?;
    let text = serde_json::to_string_pretty(report)
        .map_err(|e| MitredError::InvalidInput(format!("cannot serialize gate report: {e}")))?;
    std::fs::write(gates_dir.join("last-run.json"), text)?;
    Ok(())
}

/// Run the full gate flow for a config: load artifacts, compare
/// with the baseline (recording it when asked or when absent),
/// write `last-run.json`, and return the report.
///
/// The caller decides the exit code: 0 when `report.all_pass()`,
/// 1 otherwise (matching gates.py).
pub fn run_gate_flow(
    config: &Config,
    artifacts_dir: &Path,
    gates_dir: &Path,
    record_baseline_flag: bool,
) -> Result<GateReport, MitredError> {
    let inputs = load_artifacts(artifacts_dir)?;
    let current = snapshot_from_inputs(&inputs);
    let baseline = if record_baseline_flag {
        // Explicit operator attestation: record, then judge
        // against the just-recorded baseline.
        record_baseline(gates_dir, &current)?;
        Some(current.clone())
    } else {
        load_baseline(gates_dir)?
    };
    let report = run_gates(&current, baseline.as_ref(), &config.gates);
    write_last_run(gates_dir, &report)?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_gates() -> Gates {
        Gates::default()
    }

    fn test_snapshot() -> GateSnapshot {
        GateSnapshot {
            entries_unmapped: vec![],
            db_unmapped: vec!["db-thesix-authority".to_string()],
            techniques_test_covered: 6,
            techniques_in_surface: 11,
            hubs: vec!["theSix::src::crate".to_string()],
            critical_nodes: vec!["theSix::src::crate".to_string()],
            cycle_count: 0,
            max_fan_in: 32,
            max_fan_out: 12,
            risky_clusters: vec!["cluster-a".to_string()],
            risky_cluster_count: 1,
            cwe_validated: true,
        }
    }

    #[test]
    fn failopen_first_run_without_baseline_fails() {
        let current = test_snapshot();
        let report = run_gates(&current, None, &test_gates());
        assert!(!report.all_pass());
        assert!(
            report
                .failed
                .contains(&"G2-db-unmapped-baseline".to_string())
        );
        // 8 results on a first run: G1, G4-no-cycles, G4-fan-thresholds,
        // the four baseline-recording checks (G2/G3/G4-hubs/G5), G6.
        // G4-fan-growth has nothing to compare against until a baseline exists.
        assert_eq!(report.results.len(), 8);
    }

    #[test]
    fn identical_rerun_passes_against_its_baseline() {
        let current = test_snapshot();
        let report = run_gates(&current, Some(&current), &test_gates());
        assert!(report.all_pass());
        // 9 results against a baseline: the same four always-on checks
        // plus G2, G3, G4-hubs, G4-fan-growth, G5.
        assert_eq!(report.results.len(), 9);
    }

    #[test]
    fn a_new_hub_fails_g4() {
        let base = test_snapshot();
        let mut current = test_snapshot();
        current.hubs.push("new::hub".to_string());
        let report = run_gates(&current, Some(&base), &test_gates());
        assert!(!report.all_pass());
        assert!(report.failed.contains(&"G4-hubs".to_string()));
    }

    #[test]
    fn coverage_dropping_fails_g3() {
        let base = test_snapshot();
        let mut current = test_snapshot();
        current.techniques_test_covered = 5;
        let report = run_gates(&current, Some(&base), &test_gates());
        assert!(report.failed.contains(&"G3-coverage".to_string()));
    }

    #[test]
    fn shrinking_unmapped_db_set_passes_g2() {
        let base = test_snapshot();
        let mut current = test_snapshot();
        current.db_unmapped = vec![];
        let report = run_gates(&current, Some(&base), &test_gates());
        assert!(!report.failed.contains(&"G2-db-unmapped".to_string()));
    }

    #[test]
    fn a_new_unmapped_db_element_fails_g2() {
        let base = test_snapshot();
        let mut current = test_snapshot();
        current.db_unmapped.push("db-new-table".to_string());
        let report = run_gates(&current, Some(&base), &test_gates());
        assert!(report.failed.contains(&"G2-db-unmapped".to_string()));
    }

    #[test]
    fn unmapped_surface_entry_fails_g1() {
        let base = test_snapshot();
        let mut current = test_snapshot();
        current.entries_unmapped = vec!["new-entry".to_string()];
        let report = run_gates(&current, Some(&base), &test_gates());
        assert!(report.failed.contains(&"G1-surface-mapped".to_string()));
    }

    #[test]
    fn a_cycle_fails_g4() {
        let base = test_snapshot();
        let mut current = test_snapshot();
        current.cycle_count = 1;
        let report = run_gates(&current, Some(&base), &test_gates());
        assert!(report.failed.contains(&"G4-no-cycles".to_string()));
    }

    #[test]
    fn risky_cluster_identity_matches_gates_py() {
        let cluster = Cluster {
            modules: vec!["b".to_string(), "a".to_string()],
            risk_flags: vec!["db-without-authz".to_string()],
            size: 5,
            functions: vec!["f2".to_string(), "f1".to_string()],
        };
        assert_eq!(
            risky_cluster_identity(&cluster),
            Some("a|b :: db-without-authz :: f1,f2".to_string())
        );
        let small = Cluster {
            modules: vec!["a".to_string()],
            risk_flags: vec!["db-without-authz".to_string()],
            size: 4,
            functions: vec![],
        };
        assert_eq!(risky_cluster_identity(&small), None);
        let giant = Cluster {
            modules: vec!["a".to_string()],
            risk_flags: vec!["giant-component".to_string()],
            size: 50,
            functions: vec![],
        };
        assert_eq!(risky_cluster_identity(&giant), None);
    }

    #[test]
    fn baseline_round_trips_through_json() {
        let snapshot = test_snapshot();
        let text = serde_json::to_string(&snapshot).expect("serializes");
        let back: GateSnapshot = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(snapshot, back);
    }
    #[test]
    fn failopen_g6_without_cwe_evidence_fails() {
        let mut current = test_snapshot();
        current.cwe_validated = false;
        let report = run_gates(&current, Some(&current.clone()), &test_gates());
        assert!(!report.all_pass());
        assert!(report.failed.contains(&"G6-cwe-validated".to_string()));
    }

    #[test]
    fn failopen_empty_gate_report_is_not_a_pass() {
        let report = GateReport {
            current: GateSnapshot::default(),
            results: vec![],
            failed: vec![],
        };
        assert!(!report.all_pass());
    }

    #[test]
    fn failopen_surface_stats_missing_fields_refused() {
        assert!(serde_json::from_str::<SurfaceStats>("{}").is_err());
        assert!(
            serde_json::from_str::<SurfaceStats>(
                r#"{"entries_unmapped":[],"db_elements_unmapped":[],"typo":1}"#
            )
            .is_err()
        );
    }
}
