//! Analysis — AST hypergraph, fan-in/fan-out, clusters, DB schemas.
//!
//! Purpose: the assess stage's analysis over the enumerated surface —
//! the AST hypergraph (modules as nodes, imports/exports as
//! hyperedges), fan-in/fan-out metrics, cluster analysis, and
//! database-schema analysis (tables, RLS policies, data shapes).
//! This is what makes the codebase scalable by default: high
//! fan-in is blast radius, high fan-out is coupling, hubs and
//! cycles are the weak points, and the regression gates in
//! `mitred.toml` (`max_fan_in`, `max_fan_out`, `max_cycle_length`)
//! fail the run when they are breached.
//!
//! Status: hypergraph core implemented 2026-12-19 (syn AST extraction,
//! multi-party hyperedges, coupling ranking; formulas pre-registered
//! in docs/hypergraph-coupling-stress-preregistration.md). Cluster
//! and DB-schema analysis remain unimplemented and return empty.

#![forbid(unsafe_code)]

use mitred_core::MitredError;
use serde::{Deserialize, Serialize};

pub mod agent_view;
pub mod ekf_refine;
pub mod hypergraph;
pub mod pathfind;
pub mod ports;

/// Fan-in / fan-out metrics for one module.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleMetrics {
    /// Module path within its repo.
    pub path: String,
    /// Fan-in: distinct importers (blast radius).
    pub fan_in: u32,
    /// Fan-out: distinct imports (coupling).
    pub fan_out: u32,
    /// True when fan-in exceeds the configured `max_fan_in`.
    pub is_hub: bool,
    /// True when fan-out exceeds the configured `max_fan_out`.
    pub is_over_coupled: bool,
}

/// One dependency cycle found in the module graph.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DependencyCycle {
    /// Modules in the cycle, in order.
    pub modules: Vec<String>,
}

/// One cluster of tightly-coupled modules.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleCluster {
    /// Cluster id.
    pub id: String,
    /// Modules in the cluster.
    pub modules: Vec<String>,
    /// What the cluster is about (dominant language / domain), if known.
    pub label: Option<String>,
}

/// The full analysis result for one enumeration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisResult {
    /// Per-module fan-in/fan-out.
    pub modules: Vec<ModuleMetrics>,
    /// Dependency cycles (gate: `max_cycle_length`, default 0 = any
    /// cycle fails).
    pub cycles: Vec<DependencyCycle>,
    /// Module clusters.
    pub clusters: Vec<ModuleCluster>,
    /// Database findings: tables without RLS, wide tables, sensitive
    /// data shapes — one line per finding.
    pub database_findings: Vec<String>,
}

impl AnalysisResult {
    /// True when no gate is breached: at least one module was
    /// analysed (an empty analysis is not a pass — vacuous truth),
    /// no hubs, no over-coupled modules, no cycles, and no
    /// database findings.
    pub fn gates_pass(&self) -> bool {
        !self.modules.is_empty()
            && self.modules.iter().all(|m| !m.is_hub && !m.is_over_coupled)
            && self.cycles.is_empty()
            && self.database_findings.is_empty()
    }
}

/// Analyse an engagement: AST hypergraph + fan-in/fan-out +
/// clusters + DB schemas. Scaffold in this tree — the real
/// hypergraph lives on the hypergraph lane; enumeration input is
/// the feroxbuster/native lane output plus the campaign repo walk
/// (the `mitred-enumerate` scaffold was discarded 2026-12-19).
pub fn analyse(
    _engagement: &str,
    _config: &mitred_config::Config,
) -> Result<AnalysisResult, MitredError> {
    // Typed closure, fail-closed: the hypergraph engine
    // (`hypergraph::build_hypergraph`) is real, but this entry
    // point has no enumeration input to run it over since the
    // mitred-enumerate scaffold was discarded. Returning an empty
    // Ok analysis here would read as "analysed, nothing found".
    Err(MitredError::Scaffold(
        "mitred_analysis::analyse is scaffold-only: no enumeration input wired \
         (hypergraph::build_hypergraph is the implemented engine)",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failopen_empty_analysis_does_not_pass_gates() {
        let result = AnalysisResult {
            modules: vec![],
            cycles: vec![],
            clusters: vec![],
            database_findings: vec![],
        };
        assert!(!result.gates_pass());
    }

    #[test]
    fn analyse_is_scaffold() {
        let toml = "schema_version = 1\n[scope]\nowner = \"Leo\"\n[[scope.targets]]\nkind = \"repo\"\npath = \"/tmp/x\"\n";
        let config: mitred_config::Config = toml::from_str(toml).expect("parses");
        assert!(matches!(
            analyse("test", &config),
            Err(MitredError::Scaffold(_))
        ));
    }
}
