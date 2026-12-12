//! Analysis — AST hypergraph, fan-in/fan-out, clusters, DB schemas.
//!
//! Purpose: the assess stage's analysis over the enumeration —
//! the AST hypergraph (modules as nodes, imports/exports as
//! hyperedges), fan-in/fan-out metrics, cluster analysis, and
//! database-schema analysis (tables, RLS policies, data shapes).
//! This is what makes the codebase scalable by default: high
//! fan-in is blast radius, high fan-out is coupling, hubs and
//! cycles are the weak points, and the regression gates in
//! `mitred.toml` (`max_fan_in`, `max_fan_out`, `max_cycle_length`)
//! fail the run when they are breached.
//!
//! Status: SCAFFOLD — not implemented. The PoC's threat-graph
//! worker (`~/workspace/metis/threat-graph/`) is the reference:
//! its syn-based AST hypergraph and dependency-graph metrics are
//! the design to port; see docs/migration.md.

#![forbid(unsafe_code)]

use mitred_core::MitredError;
use mitred_enumerate::Enumeration;
use serde::{Deserialize, Serialize};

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
    /// True when no gate is breached: no hubs, no over-coupled
    /// modules, no cycles.
    pub fn gates_pass(&self) -> bool {
        self.modules
            .iter()
            .all(|m| !m.is_hub && !m.is_over_coupled)
            && self.cycles.is_empty()
    }
}

/// Analyse an enumeration: AST hypergraph + fan-in/fan-out +
/// clusters + DB schemas. Scaffold — not implemented.
///
/// Ports the PoC's syn-based AST hypergraph: parse each module,
/// build the import/export hypergraph, compute fan-in/fan-out,
/// detect cycles and clusters, and analyse each database schema.
pub fn analyse(
    _enumeration: &Enumeration,
    _config: &mitred_config::Config,
) -> Result<AnalysisResult, MitredError> {
    Err(MitredError::Scaffold(
        "mitred_analysis::analyse is scaffold-only: port the PoC AST hypergraph (threat-graph/)",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gates_pass_on_an_empty_analysis() {
        let result = AnalysisResult {
            modules: vec![],
            cycles: vec![],
            clusters: vec![],
            database_findings: vec![],
        };
        assert!(result.gates_pass());
    }

    #[test]
    fn analyse_is_scaffold() {
        let enumeration = Enumeration {
            engagement: "test".to_string(),
            repos: vec![],
            databases: vec![],
            osint_entities: vec![],
        };
        let toml = "schema_version = 1\n[scope]\nowner = \"Leo\"\n[[scope.targets]]\nkind = \"repo\"\npath = \"/tmp/x\"\n";
        let config: mitred_config::Config = toml::from_str(toml).expect("parses");
        assert!(matches!(
            analyse(&enumeration, &config),
            Err(MitredError::Scaffold(_))
        ));
    }
}
