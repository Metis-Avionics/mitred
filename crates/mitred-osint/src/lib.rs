//! OSINT — public-data entities that feed the enumerate stage.
//!
//! Purpose: pull from Shodan and other search engines plus public
//! company data, to build an OSINT list of critical entities in
//! Ireland (Phase 1, with the UK alongside) and help them with
//! NIS2 / CER obligations. OSINT feeds the `enumerate` stage: the
//! entities it finds are the engagement surface whose codebases
//! and databases mitred then enumerates.
//!
//! Design: `~/workspace/metis/osint/` (5 docs, 1,689 lines,
//! verified 2026-12-10) — `mitred-integration.md` is the
//! integration spec this crate implements; `schema.md` is the
//! data-model contract; `ireland-critical-entities.md` is the
//! methodology (4 filters: sector → size → Irish presence →
//! exposed footprint); `sources.md` is the provider inventory.
//!
//! What this crate IS (per the design):
//!
//! - Types ported from `schema.md`: [`entity::Entity`],
//!   [`entity::Asset`], [`entity::OsintFinding`],
//!   [`entity::Obligation`], [`provenance::Provenance`],
//!   [`provenance::SourceRecord`].
//! - The provider inventory ([`providers::PROVIDER_INVENTORY`])
//!   and trait ([`providers::Provider`]).
//! - Sector tables + the NIS2 class rule ([`sectors`]).
//! - Register adapters ([`registry`]: CRO, Companies House).
//! - `[osint]` config + fail-closed validation ([`config`]).
//! - The pipeline (identify → enrich → advise) and the response
//!   cache ([`pipeline`], [`cache`]).
//! - The `osint` CLI subcommand group (see the `mitred` binary):
//!   `enumerate`, `enrich`, `list`, `show`, `sources`, `verify`.
//!
//! Honest limits (from the design — these are the rules, not
//! caveats to work around):
//!
//! - **BinaryEdge is dead** (API stopped 31 March 2025). It is
//!   not a provider in this crate; naming it is an error.
//! - The official CER designated-entities list is not public in
//!   full, so mitred builds a CANDIDATE list from public data and
//!   never presents it as official. `designation_status` defaults
//!   to `candidate`; `official` needs an authoritative source URL.
//! - OSINT collection is passive. Being on the list is NOT
//!   authorization to test: active probing still needs the
//!   fail-closed scope gate (`mitred-scope`) — a candidate entity
//!   is a lead for an engagement, not a target. This crate exposes
//!   no function that turns an entity into a scan target; that
//!   conversion happens only in `mitred-scope`, by an operator,
//!   with an authorisation record.
//! - Keys go through secure storage / environment variables only,
//!   never in chat, never in the repo, never in config. No keys
//!   exist yet; no live collection runs until they do. Keyless
//!   sources (crt.sh, RIPEstat, data.gov.ie, CRO web search) work
//!   first.
//! - Do NOT build entity lists for EU/EMEA/NA/APAC yet. Those are
//!   defined-but-pending slots (§3 note). `--market` accepts only
//!   verified markets (`ie`, `gb`); later markets return a clear
//!   error, never a silent run.
//!
//! Dependency note: the design lists `mitred-graph` as a
//! dependency, but that would create a workspace cycle
//! (graph → enumerate → osint → graph). The graph-writing side
//! therefore lives in `mitred-graph`, which owns the Entity/Asset
//! node mapping; this crate exposes the types and never touches a
//! store.
//!
//! Status: DESIGN INTEGRATED, NOT IMPLEMENTED. The types, the
//! market validation, the NIS2 class rule, the config validation
//! and the provider inventory are real; the providers, the
//! pipeline and the cache are scaffold.

#![forbid(unsafe_code)]

pub mod cache;
pub mod config;
pub mod entity;
pub mod pipeline;
pub mod provenance;
pub mod providers;
pub mod registry;
pub mod sectors;

pub use config::OsintConfig;
pub use entity::{Asset, DesignationStatus, Entity, Obligation, OsintFinding};
pub use provenance::{Provenance, SourceRecord};
pub use providers::{OsintProvider, PROVIDER_INVENTORY, ProviderInfo};

use mitred_config::Config;
use mitred_core::MitredError;
use thiserror::Error;

/// OSINT errors. All fail closed: a record that cannot be
/// provenanced is refused, not stored; a provider without a key
/// is an error, never a silent skip.
#[derive(Debug, Error)]
pub enum OsintError {
    /// Scaffold-only: designed, not implemented.
    #[error("mitred-osint scaffold: {0}")]
    Scaffold(&'static str),
    /// A keyed provider was called without its key configured.
    #[error("missing API key for provider {0} (set its env var; see [osint.keys] in mitred.toml)")]
    MissingKey(String),
    /// A confidence outside [0, 1].
    #[error("confidence {0} is outside [0, 1]")]
    InvalidConfidence(f64),
    /// A fact without provenance, or an official designation
    /// without an authoritative source URL.
    #[error("missing provenance: {0}")]
    MissingProvenance(&'static str),
    /// A market that is a defined-but-pending slot.
    #[error("market {0} is a defined-but-pending slot; no verified register or sector law yet")]
    UnverifiedMarket(String),
    /// A provider name that is not in the inventory.
    #[error("unknown OSINT provider: {0}")]
    UnknownProvider(String),
    /// A configured rate limit above the provider's documented limit.
    #[error(
        "rate limit for provider {0} is above its documented limit (config may only lower a limit)"
    )]
    RateLimitAboveDocumented(String),
    /// Any other invalid input.
    #[error("invalid OSINT input: {0}")]
    InvalidInput(&'static str),
}

impl From<OsintError> for MitredError {
    fn from(err: OsintError) -> Self {
        MitredError::InvalidInput(err.to_string())
    }
}

/// A verified market for OSINT enumeration (Phase 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Market {
    /// Ireland (CRO + NIS2/CER).
    Ie,
    /// United Kingdom (Companies House + UK NIS Regulations 2018).
    Gb,
}

impl Market {
    /// CLI / config name for the market.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ie => "ie",
            Self::Gb => "gb",
        }
    }
}

/// Verify a market name. Only `ie` and `gb` are verified (Phase
/// 1). Later markets (`eu`, `emea`, `na`, `apac`) are accepted by
/// the parser but return the defined-but-pending error — never
/// silently run an unverified market.
pub fn verify_market(market: &str) -> Result<Market, OsintError> {
    match market {
        "ie" => Ok(Market::Ie),
        "gb" => Ok(Market::Gb),
        "eu" | "emea" | "na" | "apac" => Err(OsintError::UnverifiedMarket(market.to_string())),
        _ => Err(OsintError::InvalidInput(
            "unknown market (expected ie, gb, eu, emea, na, or apac)",
        )),
    }
}

/// Build or refresh the candidate list for a market from public
/// data. Scaffold — not implemented.
///
/// Validates the market first (real): an unverified market is
/// refused before anything is fetched. The real implementation
/// runs the identify stage of the pipeline (sector → size →
/// Irish/UK presence → exposed footprint) with full provenance.
pub fn enumerate(_config: &Config, market: &str) -> Result<Vec<Entity>, MitredError> {
    let _market = verify_market(market)?;
    Err(MitredError::Scaffold(
        "mitred_osint::enumerate is scaffold-only: OSINT collection not implemented yet (see ~/workspace/metis/osint/)",
    ))
}

/// Attach the public footprint to one entity (domains, IPs, ASNs,
/// exposed services, certificates). Scaffold — not implemented.
/// Passive only; needs no scope.
pub fn enrich(_entity_id: &str, _config: &Config) -> Result<Entity, MitredError> {
    Err(MitredError::Scaffold(
        "mitred_osint::enrich is scaffold-only: OSINT enrichment not implemented yet",
    ))
}

/// List candidate entities, with `designation_status` shown on
/// every row. Scaffold — not implemented. Never prints a candidate
/// as official.
pub fn list_entities(_config: &Config, _market: &str) -> Result<Vec<Entity>, MitredError> {
    let _market = verify_market(_market)?;
    Err(MitredError::Scaffold(
        "mitred_osint::list_entities is scaffold-only: OSINT listing not implemented yet",
    ))
}

/// Full record for one entity. Scaffold — not implemented.
pub fn show(_entity_id: &str, _config: &Config) -> Result<Entity, MitredError> {
    Err(MitredError::Scaffold(
        "mitred_osint::show is scaffold-only: OSINT lookup not implemented yet",
    ))
}

/// The provider inventory: what each source needs, costs, and
/// rate limits. Real — compiled into the binary as data.
pub fn sources() -> &'static [ProviderInfo] {
    PROVIDER_INVENTORY
}

/// Re-check stored facts against their sources. Scaffold — not
/// implemented.
pub fn verify(_config: &Config, _market: &str) -> Result<(), MitredError> {
    let _market = verify_market(_market)?;
    Err(MitredError::Scaffold(
        "mitred_osint::verify is scaffold-only: OSINT verification not implemented yet",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phase_1_markets_verify() {
        assert_eq!(verify_market("ie").expect("ie verifies"), Market::Ie);
        assert_eq!(verify_market("gb").expect("gb verifies"), Market::Gb);
    }

    #[test]
    fn later_markets_are_defined_but_pending() {
        for market in ["eu", "emea", "na", "apac"] {
            assert!(matches!(
                verify_market(market),
                Err(OsintError::UnverifiedMarket(_))
            ));
        }
    }

    #[test]
    fn enumerate_refuses_unverified_markets_before_fetching() {
        let toml = "schema_version = 1\n[scope]\nowner = \"Leo\"\n[[scope.targets]]\nkind = \"repo\"\npath = \"/tmp/x\"\n";
        let config: Config = toml::from_str(toml).expect("parses");
        assert!(matches!(
            enumerate(&config, "apac"),
            Err(MitredError::InvalidInput(_))
        ));
    }

    #[test]
    fn enumerate_is_scaffold_for_verified_markets() {
        let toml = "schema_version = 1\n[scope]\nowner = \"Leo\"\n[[scope.targets]]\nkind = \"repo\"\npath = \"/tmp/x\"\n";
        let config: Config = toml::from_str(toml).expect("parses");
        assert!(matches!(
            enumerate(&config, "ie"),
            Err(MitredError::Scaffold(_))
        ));
    }

    #[test]
    fn sources_lists_the_inventory() {
        assert_eq!(sources().len(), 9);
    }
}
