//! Enumerate — the engagement entry point.
//!
//! Purpose: given an engagement (a client, in scope, authorized —
//! see the guardrails), enumerate the client's codebases AND their
//! databases. Enumeration is the FIRST stage of mitred's operating
//! model (`enumerate → assess → pentest → report`) and the first-class
//! entry point: the CLI pipeline starts here, and everything
//! downstream consumes the enumeration.
//!
//! - Codebases: repos, languages, modules, dependencies — the AST
//!   hypergraph / fan-in/fan-out inputs (`mitred-analysis` consumes
//!   them).
//! - Databases: schemas, tables/collections, RLS policies, stored
//!   data shapes — what the data layer actually holds and who may
//!   read it.
//! - OSINT entities (`mitred-osint`): the candidate critical
//!   entities whose codebases and databases are the engagement
//!   surface.
//!
//! Output: the [`Enumeration`] — serialized as `enumeration.json` —
//! which is the input to the assess stage (`mitred-graph` builds the
//! threat graph from it; `mitred-analysis` runs the hypergraph and
//! cluster analysis over it). Each stage's output is the next
//! stage's input; the stage boundaries and artifacts are in
//! docs/architecture.md.
//!
//! Status: SCAFFOLD — not implemented. The shapes below are real
//! design (ported from the Python prototype's analysis inputs and
//! the threat-graph worker's `surface.yaml`); every function
//! returns the scaffold error.

#![forbid(unsafe_code)]

use mitred_core::MitredError;
use mitred_osint::Entity;
use serde::{Deserialize, Serialize};

/// The enumeration of one engagement: everything downstream consumes this.
///
/// Written to `enumeration.json` (see `mitred.toml` `[outputs]`).
/// A later stage that cannot find the enumeration refuses to run —
/// stages do not re-enumerate silently.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Enumeration {
    /// Client / engagement name.
    pub engagement: String,
    /// Codebases enumerated.
    pub repos: Vec<RepoInventory>,
    /// Databases enumerated.
    pub databases: Vec<DatabaseInventory>,
    /// OSINT entities that are the engagement surface.
    pub osint_entities: Vec<Entity>,
}

/// One enumerated codebase.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoInventory {
    /// Repo name from config.
    pub name: String,
    /// Repo path.
    pub path: String,
    /// Languages present, e.g. `["rust", "python"]`.
    pub languages: Vec<String>,
    /// Modules found (files / packages).
    pub modules: Vec<ModuleInventory>,
    /// Dependencies (external crates / packages).
    pub dependencies: Vec<Dependency>,
}

/// One module (file / package) in a codebase.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleInventory {
    /// Module path within the repo.
    pub path: String,
    /// Language of the module.
    pub language: String,
    /// What the module exports (public API surface).
    pub exports: Vec<String>,
    /// What the module imports.
    pub imports: Vec<String>,
    /// Fan-in: distinct importers (blast radius).
    pub fan_in: u32,
    /// Fan-out: distinct imports (coupling).
    pub fan_out: u32,
}

/// One external dependency of a codebase.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Dependency {
    /// Dependency name, e.g. `thesix`.
    pub name: String,
    /// Pinned version, if known.
    pub version: Option<String>,
    /// Where it comes from (crates.io, npm, ...).
    pub source: String,
}

/// One enumerated database.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DatabaseInventory {
    /// Database name / identifier.
    pub name: String,
    /// Kind: `postgres`, `helixdb`, `oxigraph`, `sled`, `redis`, ...
    pub kind: String,
    /// Schemas (or collections / graphs) in it.
    pub schemas: Vec<SchemaInventory>,
}

/// One schema / collection / graph in a database.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchemaInventory {
    /// Schema / collection name.
    pub name: String,
    /// Tables / node labels / collections.
    pub tables: Vec<TableInventory>,
    /// Row-level security policies found (Postgres RLS, or equivalent).
    pub rls_policies: Vec<String>,
}

/// One table / collection in a schema.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TableInventory {
    /// Table / collection name.
    pub name: String,
    /// Columns / fields.
    pub columns: Vec<String>,
    /// Estimated row count, if observed.
    pub row_estimate: Option<u64>,
}

/// Enumerate the codebases in the engagement. Scaffold — not implemented.
///
/// Reads the repos from config, walks each one (languages, modules,
/// imports/exports, dependencies), and computes fan-in / fan-out.
/// Scope-checked: the engagement must be in scope first.
pub fn enumerate_repos(
    _config: &mitred_config::Config,
) -> Result<Vec<RepoInventory>, MitredError> {
    Err(MitredError::Scaffold(
        "mitred_enumerate::enumerate_repos is scaffold-only: AST walk + dependency graph not implemented yet",
    ))
}

/// Enumerate the databases in the engagement. Scaffold — not implemented.
///
/// Reads each database's schemas, tables/collections, RLS policies
/// and stored data shapes. Read-only: enumeration never writes to a
/// client's database.
pub fn enumerate_databases(
    _config: &mitred_config::Config,
) -> Result<Vec<DatabaseInventory>, MitredError> {
    Err(MitredError::Scaffold(
        "mitred_enumerate::enumerate_databases is scaffold-only: schema + RLS enumeration not implemented yet",
    ))
}

/// Run the full enumeration (repos + databases + OSINT entities).
/// Scaffold — not implemented.
pub fn enumerate(_config: &mitred_config::Config) -> Result<Enumeration, MitredError> {
    Err(MitredError::Scaffold(
        "mitred_enumerate::enumerate is scaffold-only: the enumerate stage is designed, not implemented",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> mitred_config::Config {
        let toml = "schema_version = 1\n[scope]\nowner = \"Leo\"\n[[scope.targets]]\nkind = \"repo\"\npath = \"/tmp/x\"\n";
        toml::from_str(toml).expect("test config parses")
    }

    #[test]
    fn enumerate_is_scaffold() {
        let config = test_config();
        assert!(matches!(
            enumerate(&config),
            Err(MitredError::Scaffold(_))
        ));
        assert!(matches!(
            enumerate_repos(&config),
            Err(MitredError::Scaffold(_))
        ));
        assert!(matches!(
            enumerate_databases(&config),
            Err(MitredError::Scaffold(_))
        ));
    }
}
