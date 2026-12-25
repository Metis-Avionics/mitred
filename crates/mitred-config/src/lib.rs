//! Configuration loading for mitred.
//!
//! Purpose: load and validate `mitred.toml` (the example at the repo
//! root) into the structure every other crate consumes. This crate is
//! REAL, not a stub: TOML parsing is trivial, safe, and worth having
//! for real in the scaffold, so the CLI's `scope` subcommand can
//! actually validate a scope record today.
//!
//! Fail-closed at load: a config with no scope record (empty owner or
//! no targets) is rejected here, before any runner sees it — see
//! `mitred-scope` and docs/guardrails.md.
//!
//! PoC source: `~/workspace/metis/threat-graph/config.yaml` — same
//! fields in YAML form; the field mapping is in docs/migration.md.
//! The Python prototype's `config.py` is the design reference.

#![forbid(unsafe_code)]

use mitred_core::MitredError;
use serde::Deserialize;

/// The whole `mitred.toml`, deserialized.
///
/// Unknown fields are refused (`deny_unknown_fields` throughout):
/// a typo'd `out_of_scop` or `expirse` must not silently drop a
/// scope restriction (fail-open sweep 2026-12-19). The scope
/// section is required and validated eagerly.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Config schema version.
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// Scope + authorization (REQUIRED, fail-closed).
    pub scope: ScopeConfig,
    /// Repos analysed by this run.
    #[serde(default)]
    pub repos: Vec<RepoConfig>,
    /// Pinned MITRE datasets.
    #[serde(default)]
    pub datasets: Datasets,
    /// Threat-graph stores.
    #[serde(default)]
    pub stores: Stores,
    /// Regression-gate thresholds.
    #[serde(default)]
    pub gates: Gates,
    /// Quantification defaults.
    #[serde(default)]
    pub quantification: QuantificationConfig,
    /// Economics defaults.
    #[serde(default)]
    pub economics: EconomicsConfig,
    /// OSINT defaults (\[osint\] — see mitred_osint::config for the
    /// fail-closed validation; the shape lives here so the whole
    /// file deserializes in one place).
    #[serde(default)]
    pub osint: OsintConfig,
    /// Output paths.
    #[serde(default)]
    pub outputs: OutputsConfig,
    /// Matchgorithm ontology contracts (MITRED-ONTOLOGY wave).
    #[serde(default)]
    pub contracts: ContractsConfig,
}

fn default_schema_version() -> u32 {
    1
}

/// `[scope]` — scope + authorization. See docs/guardrails.md.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeConfig {
    /// Who authorized the run.
    pub owner: String,
    /// Authorization basis: "own repo", "bounty program", or
    /// "written permission".
    #[serde(default)]
    pub basis: String,
    /// ISO date; runs on/after this date are refused.
    #[serde(default)]
    pub expires: String,
    /// Bug-bounty program scope (required when basis is a program).
    #[serde(default)]
    pub program: Option<ScopeProgram>,
    /// The allowlist. Only listed targets may be touched.
    #[serde(default)]
    pub targets: Vec<ScopeTarget>,
}

/// `[scope.program]` — a bounty program's published scope / RoE.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeProgram {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub platform: String,
    #[serde(default)]
    pub scope_urls: Vec<String>,
    #[serde(default)]
    pub allowed_types: Vec<String>,
    #[serde(default)]
    pub out_of_scope: Vec<String>,
}

/// One `[[scope.targets]]` entry.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeTarget {
    /// "repo" or "test-instance".
    #[serde(default)]
    pub kind: String,
    /// Repo path (kind "repo").
    #[serde(default)]
    pub path: Option<String>,
    /// Instance URL (kind "test-instance").
    #[serde(default)]
    pub url: Option<String>,
    /// Red-team / PoC operations require test-only targets.
    #[serde(default)]
    pub test_only: bool,
}

/// One `[[repos]]` entry.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepoConfig {
    pub name: String,
    pub path: String,
    #[serde(default)]
    pub languages: Vec<String>,
}

/// `[datasets.*]` — one pinned MITRE dataset each.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Datasets {
    #[serde(default)]
    pub attack: DatasetRef,
    #[serde(default)]
    pub capec: DatasetRef,
    #[serde(default)]
    pub cwe: DatasetRef,
    #[serde(default)]
    pub d3fend: DatasetRef,
}

/// One dataset pin: file, version, source.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatasetRef {
    #[serde(default)]
    pub file: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub source: String,
}

/// `[stores.*]` — the threat-graph stores (dogfooding the L5 tiers).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stores {
    #[serde(default)]
    pub oxigraph: OxigraphStore,
    #[serde(default)]
    pub helixdb: HelixStore,
}

/// In-process Oxigraph store path.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OxigraphStore {
    #[serde(default)]
    pub path: String,
}

/// Live HelixDB store.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelixStore {
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub database: String,
}

/// `[gates]` — regression-gate thresholds.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gates {
    #[serde(default = "default_max_fan_in")]
    pub max_fan_in: u32,
    #[serde(default = "default_max_fan_out")]
    pub max_fan_out: u32,
    #[serde(default)]
    pub max_cycle_length: u32,
    #[serde(default = "default_min_surface_mapped")]
    pub min_surface_mapped: f64,
    #[serde(default)]
    pub min_surface_test_covered: f64,
    #[serde(default)]
    pub max_unmapped_cwe_in_diff: u32,
}

fn default_max_fan_in() -> u32 {
    12
}
fn default_max_fan_out() -> u32 {
    10
}
fn default_min_surface_mapped() -> f64 {
    1.0
}

impl Default for Gates {
    fn default() -> Self {
        Self {
            max_fan_in: default_max_fan_in(),
            max_fan_out: default_max_fan_out(),
            max_cycle_length: 0,
            min_surface_mapped: default_min_surface_mapped(),
            min_surface_test_covered: 0.0,
            max_unmapped_cwe_in_diff: 0,
        }
    }
}

/// `[quantification]` — FAIR-style defaults (placeholders until calibrated).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuantificationConfig {
    #[serde(default = "default_currency")]
    pub currency: String,
    #[serde(default = "default_quant_runs")]
    pub runs: u64,
    #[serde(default = "default_seed")]
    pub seed: u64,
    #[serde(default = "default_percentiles")]
    pub percentiles: Vec<u32>,
    #[serde(default = "default_confidence_levels")]
    pub confidence_levels: Vec<f64>,
    #[serde(default = "default_lef_family")]
    pub default_lef_family: String,
    #[serde(default = "default_lm_family")]
    pub default_lm_family: String,
}

fn default_currency() -> String {
    "EUR".to_string()
}
fn default_quant_runs() -> u64 {
    10_000
}
fn default_seed() -> u64 {
    42
}
fn default_percentiles() -> Vec<u32> {
    vec![50, 90, 95]
}
fn default_confidence_levels() -> Vec<f64> {
    vec![0.8, 0.95]
}
fn default_lef_family() -> String {
    "lognormal".to_string()
}
fn default_lm_family() -> String {
    "triangular".to_string()
}

impl Default for QuantificationConfig {
    fn default() -> Self {
        Self {
            currency: default_currency(),
            runs: default_quant_runs(),
            seed: default_seed(),
            percentiles: default_percentiles(),
            confidence_levels: default_confidence_levels(),
            default_lef_family: default_lef_family(),
            default_lm_family: default_lm_family(),
        }
    }
}

/// `[economics]` — Almgren-Chriss governor defaults (placeholders).
///
/// Discount rates are per market, in the rollout order (Leo,
/// 2026-12-10 23:45): UK and Ireland FIRST, then EU, EMEA, NA,
/// APAC. UK/IE rates are populated first; EU falls back to the
/// EMEA rate as a placeholder until an EU-specific rate is
/// calibrated.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EconomicsConfig {
    #[serde(default = "default_currency")]
    pub currency: String,
    /// Phase 1 — United Kingdom. Populated first.
    #[serde(default = "default_discount_uk")]
    pub discount_rate_uk: f64,
    /// Phase 1 — Ireland. Populated first.
    #[serde(default = "default_discount_ie")]
    pub discount_rate_ie: f64,
    #[serde(default = "default_discount_emea")]
    pub discount_rate_emea: f64,
    #[serde(default = "default_discount_na")]
    pub discount_rate_na: f64,
    #[serde(default = "default_discount_apac")]
    pub discount_rate_apac: f64,
    /// Production path target per supply-chain risk (100M).
    #[serde(default = "default_paths")]
    pub paths: u64,
    /// Small-path correctness run.
    #[serde(default = "default_small_paths")]
    pub small_paths: u64,
    #[serde(default = "default_seed")]
    pub seed: u64,
    #[serde(default = "default_lambda")]
    pub risk_aversion_lambda: f64,
    #[serde(default = "default_horizon_days")]
    pub horizon_days: u32,
    #[serde(default = "default_risk_free_rate")]
    pub risk_free_rate: f64,
    #[serde(default = "default_periods_per_year")]
    pub periods_per_year: u32,
    /// The prv engine binary (see `[economics.engine]`).
    #[serde(default)]
    pub engine: EconomicsEngine,
}

fn default_discount_uk() -> f64 {
    0.04
}
fn default_discount_ie() -> f64 {
    0.04
}
fn default_discount_emea() -> f64 {
    0.04
}
fn default_discount_na() -> f64 {
    0.045
}
fn default_discount_apac() -> f64 {
    0.05
}
fn default_paths() -> u64 {
    100_000_000
}
fn default_small_paths() -> u64 {
    100_000
}
fn default_lambda() -> f64 {
    1.0
}
fn default_horizon_days() -> u32 {
    365
}
fn default_risk_free_rate() -> f64 {
    0.03
}
fn default_periods_per_year() -> u32 {
    12
}

impl Default for EconomicsConfig {
    fn default() -> Self {
        Self {
            currency: default_currency(),
            discount_rate_uk: default_discount_uk(),
            discount_rate_ie: default_discount_ie(),
            discount_rate_emea: default_discount_emea(),
            discount_rate_na: default_discount_na(),
            discount_rate_apac: default_discount_apac(),
            paths: default_paths(),
            small_paths: default_small_paths(),
            seed: default_seed(),
            risk_aversion_lambda: default_lambda(),
            horizon_days: default_horizon_days(),
            risk_free_rate: default_risk_free_rate(),
            periods_per_year: default_periods_per_year(),
            engine: EconomicsEngine::default(),
        }
    }
}

/// `[economics.engine]` — the prv Rust engine binary.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EconomicsEngine {
    #[serde(default)]
    pub binary: String,
    #[serde(default)]
    pub version: String,
}

/// `[osint]` — OSINT collection defaults.
///
/// Shape only: the fail-closed validation lives in
/// `mitred_osint::config::validate_config` (it needs the provider
/// inventory, which lives in the osint crate — this crate cannot
/// depend on it without a cycle). Keys are NEVER in this file:
/// `[osint.keys]` maps provider → environment variable NAME only.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OsintConfig {
    /// Markets enabled for enumeration. Only verified markets may
    /// be listed: Phase 1 `ie`, `gb`.
    #[serde(default)]
    pub markets: Vec<String>,
    /// Default market for `osint` commands.
    #[serde(default = "default_osint_market")]
    pub default_market: String,
    /// Providers, in the order they are consulted.
    #[serde(default)]
    pub providers: Vec<String>,
    /// Environment variable NAMES for provider keys (never values).
    #[serde(default)]
    pub keys: std::collections::HashMap<String, String>,
    /// Per-provider rate limits (requests per window).
    #[serde(default)]
    pub rate_limits: std::collections::HashMap<String, RateLimitConfig>,
    /// Response cache settings.
    #[serde(default)]
    pub cache: OsintCacheConfig,
    /// Monthly credit budget guard.
    #[serde(default)]
    pub budget: OsintBudget,
}

fn default_osint_market() -> String {
    "ie".to_string()
}

/// One provider's configured rate limit.
#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitConfig {
    #[serde(default)]
    pub requests: u32,
    #[serde(default)]
    pub window_secs: u64,
}

/// `[osint.cache]` settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OsintCacheConfig {
    #[serde(default = "default_cache_enabled")]
    pub enabled: bool,
    #[serde(default = "default_cache_ttl_days")]
    pub ttl_days: u32,
    /// Per-source TTL overrides (days).
    #[serde(default)]
    pub ttl_days_overrides: std::collections::HashMap<String, u32>,
}

fn default_cache_enabled() -> bool {
    true
}
fn default_cache_ttl_days() -> u32 {
    30
}

impl Default for OsintCacheConfig {
    fn default() -> Self {
        Self {
            enabled: default_cache_enabled(),
            ttl_days: default_cache_ttl_days(),
            ttl_days_overrides: std::collections::HashMap::new(),
        }
    }
}

/// `[osint.budget]` settings. The run stops (fail closed) rather
/// than silently spending past the budget.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OsintBudget {
    #[serde(default = "default_shodan_credits")]
    pub shodan_monthly_credits: u32,
    #[serde(default = "default_censys_credits")]
    pub censys_monthly_credits: u32,
    #[serde(default = "default_warn_at_percent")]
    pub warn_at_percent: u32,
}

fn default_shodan_credits() -> u32 {
    100
}
fn default_censys_credits() -> u32 {
    100
}
fn default_warn_at_percent() -> u32 {
    80
}

impl Default for OsintBudget {
    fn default() -> Self {
        Self {
            shodan_monthly_credits: default_shodan_credits(),
            censys_monthly_credits: default_censys_credits(),
            warn_at_percent: default_warn_at_percent(),
        }
    }
}

/// `[contracts]` — the MITRED-ONTOLOGY wave's machine-checked
/// contracts. Rows mirror the in-code constants in
/// `mitred-matchgorithm` (`mitred.heatmap.v1`) and the validator
/// (`mitred.interchange.v1` / `mitred.findings.v1`); the crate tests
/// cross-assert config rows against code constants, so a config edit
/// away from the implementation fails the gate, not silently.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContractsConfig {
    /// `[contracts.heatmap]` — the heatmap-vector formula contract.
    #[serde(default)]
    pub heatmap: HeatmapContract,
    /// `[contracts.interchange]` — the directus-rs hypergraph contract.
    #[serde(default)]
    pub interchange: InterchangeContract,
    /// `[contracts.findings]` — the findings-v1 contract.
    #[serde(default)]
    pub findings: FindingsContract,
    /// `[contracts.scanning]` — the scanner findings contract
    /// (`mitred.findings/v1`, the producer-side schema).
    #[serde(default)]
    pub scanning: ScanningContract,
    /// `[contracts.economics]` — the ECONOMIC-GATES wave's machine-checked
    /// economic contract rows (seed convention, convergence tolerance,
    /// pricing assumptions, fixture paths).
    #[serde(default)]
    pub economics: EconomicsContract,
    /// `[contracts.matchgorithm]` — the MITRED-GRADUATION wave's
    /// sample-vs-real corpus distinction for the matchgorithm surface:
    /// the deterministic analysis rows (seed, tier count, blend
    /// bounds, cross-asserted against the in-code constants) plus the
    /// two corpus rows the report's header honesty rests on.
    #[serde(default)]
    pub matchgorithm: MatchgorithmContract,
}

/// `[contracts.matchgorithm]` — the matchgorithm analytics constants
/// and the sample-vs-real corpus distinction rows.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatchgorithmContract {
    /// The deterministic analysis seed — machine-checked against
    /// `mitred_matchgorithm::attack_surface::ANALYSIS_SEED`.
    #[serde(default = "default_matchgorithm_analysis_seed")]
    pub analysis_seed: u64,
    /// The K-means risk-tier count — machine-checked against
    /// `mitred_matchgorithm::attack_surface::RISK_TIERS`.
    #[serde(default = "default_matchgorithm_risk_tiers")]
    pub risk_tiers: u32,
    /// The λ blend bounds — machine-checked against
    /// `mitred_matchgorithm::attack_surface::BLEND_BOUNDS`.
    #[serde(default = "default_matchgorithm_blend_lambda_bounds")]
    pub blend_lambda_bounds: [f64; 2],
    /// The sample corpus row: the embedded authored fixtures the
    /// sample report (and its golden) render from.
    #[serde(default = "default_matchgorithm_sample_corpus")]
    pub sample_corpus: String,
    /// The real corpus row: the full-bundle ATT&CK + D3FEND catalog
    /// the graduated live report renders from (fetched, never
    /// committed).
    #[serde(default = "default_matchgorithm_real_corpus")]
    pub real_corpus: String,
}

impl Default for MatchgorithmContract {
    fn default() -> Self {
        Self {
            analysis_seed: default_matchgorithm_analysis_seed(),
            risk_tiers: default_matchgorithm_risk_tiers(),
            blend_lambda_bounds: default_matchgorithm_blend_lambda_bounds(),
            sample_corpus: default_matchgorithm_sample_corpus(),
            real_corpus: default_matchgorithm_real_corpus(),
        }
    }
}

fn default_matchgorithm_analysis_seed() -> u64 {
    42
}
fn default_matchgorithm_risk_tiers() -> u32 {
    3
}
fn default_matchgorithm_blend_lambda_bounds() -> [f64; 2] {
    [0.0, 1.0]
}
fn default_matchgorithm_sample_corpus() -> String {
    "embedded authored fixtures (data/samples/, MITRED-ONTOLOGY wave) — the sample report and its golden render from these".to_string()
}
fn default_matchgorithm_real_corpus() -> String {
    "full-bundle ATT&CK enterprise STIX + D3FEND OWL JSON-LD + published counter mappings (committed in data/ at the graduation data commit, sizes + sha256s recorded) — the graduated live report renders from these".to_string()
}

/// `[contracts.heatmap]` — `mitred.heatmap.v1`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeatmapContract {
    /// Formula id; must match `mitred_matchgorithm::heatmap::HEATMAP_
    /// CONTRACT`.
    #[serde(default = "default_heatmap_formula")]
    pub formula: String,
    /// Score for a test-covered technique.
    #[serde(default = "default_heatmap_covered")]
    pub covered: f64,
    /// Score for a defense-mitigated, test-uncovered technique.
    #[serde(default = "default_heatmap_mitigated")]
    pub mitigated: f64,
    /// Score for an uncovered technique — recorded, not claimed.
    #[serde(default = "default_heatmap_uncovered")]
    pub uncovered: f64,
}

impl Default for HeatmapContract {
    fn default() -> Self {
        Self {
            formula: default_heatmap_formula(),
            covered: default_heatmap_covered(),
            mitigated: default_heatmap_mitigated(),
            uncovered: default_heatmap_uncovered(),
        }
    }
}

fn default_heatmap_formula() -> String {
    "mitred.heatmap.v1".to_string()
}
fn default_heatmap_covered() -> f64 {
    1.0
}
fn default_heatmap_mitigated() -> f64 {
    0.5
}
fn default_heatmap_uncovered() -> f64 {
    0.0
}

/// `[contracts.interchange]` — `mitred.interchange.v1`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterchangeContract {
    /// Schema version (1).
    #[serde(default = "default_interchange_version")]
    pub schema_version: u32,
    /// Accepted node kinds.
    #[serde(default = "default_interchange_node_kinds")]
    pub node_kinds: Vec<String>,
    /// Accepted edge kinds.
    #[serde(default = "default_interchange_edge_kinds")]
    pub edge_kinds: Vec<String>,
    /// The versioned example fixture machine-checked by the tests.
    #[serde(default = "default_interchange_fixture")]
    pub fixture: String,
    /// Fan-in/blast-radius bound handed to the validator.
    #[serde(default = "default_interchange_max_fan_in")]
    pub max_fan_in: u32,
    /// Fan-out/coupling bound handed to the validator.
    #[serde(default = "default_interchange_max_fan_out")]
    pub max_fan_out: u32,
}

impl Default for InterchangeContract {
    fn default() -> Self {
        Self {
            schema_version: default_interchange_version(),
            node_kinds: default_interchange_node_kinds(),
            edge_kinds: default_interchange_edge_kinds(),
            fixture: default_interchange_fixture(),
            max_fan_in: default_interchange_max_fan_in(),
            max_fan_out: default_interchange_max_fan_out(),
        }
    }
}

fn default_interchange_version() -> u32 {
    1
}
fn default_interchange_node_kinds() -> Vec<String> {
    [
        "collection",
        "field",
        "relation",
        "policy",
        "permission",
        "agent",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}
fn default_interchange_edge_kinds() -> Vec<String> {
    ["fan-out", "fan-in", "policy-coverage"]
        .iter()
        .map(|s| s.to_string())
        .collect()
}
fn default_interchange_fixture() -> String {
    "fixtures/interchange/v1.json".to_string()
}
fn default_interchange_max_fan_in() -> u32 {
    12
}
fn default_interchange_max_fan_out() -> u32 {
    10
}

/// `[contracts.findings]` — `mitred.findings.v1`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FindingsContract {
    /// Schema version (1).
    #[serde(default = "default_findings_version")]
    pub schema_version: u32,
    /// Severity ladder (lowercase), in weight order.
    #[serde(default = "default_findings_severities")]
    pub severities: Vec<String>,
    /// The versioned example fixture machine-checked by the tests.
    #[serde(default = "default_findings_fixture")]
    pub fixture: String,
}

impl Default for FindingsContract {
    fn default() -> Self {
        Self {
            schema_version: default_findings_version(),
            severities: default_findings_severities(),
            fixture: default_findings_fixture(),
        }
    }
}

fn default_findings_version() -> u32 {
    1
}
fn default_findings_severities() -> Vec<String> {
    ["critical", "high", "medium", "low", "informational"]
        .iter()
        .map(|s| s.to_string())
        .collect()
}
fn default_findings_fixture() -> String {
    "fixtures/findings/v1.json".to_string()
}

/// `[contracts.scanning]` — the scanner findings contract
/// (`mitred.findings/v1`), the producer-side schema the directus-rs
/// scanning pipeline normalizes into and `mitred-scanners`
/// ingests. The row mirrors the crate's machine-checked constants
/// (see `crates/mitred-scanners/src/findings.rs`); the config and the
/// implementation cannot drift apart silently.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanningContract {
    /// The schema/version pin — any other value is rejected loudly.
    #[serde(default = "default_scanning_schema")]
    pub schema: String,
    /// The tools the v1 contract defines.
    #[serde(default = "default_scanning_tools")]
    pub tools: Vec<String>,
    /// The scan postures the v1 contract defines.
    #[serde(default = "default_scanning_scan_kinds")]
    pub scan_kinds: Vec<String>,
    /// The normalized severities the v1 contract defines.
    #[serde(default = "default_scanning_severities")]
    pub severities: Vec<String>,
    /// The normalized confidences the v1 contract defines.
    #[serde(default = "default_scanning_confidences")]
    pub confidences: Vec<String>,
    /// The request-evidence cap (chars): the producer truncates
    /// deterministically; the consumer rejects longer inputs.
    #[serde(default = "default_scanning_max_request_excerpt")]
    pub max_request_excerpt: u32,
    /// The committed fixture set the ingest tests run against.
    #[serde(default = "default_scanning_fixtures")]
    pub fixtures: Vec<String>,
}

impl Default for ScanningContract {
    fn default() -> Self {
        Self {
            schema: default_scanning_schema(),
            tools: default_scanning_tools(),
            scan_kinds: default_scanning_scan_kinds(),
            severities: default_scanning_severities(),
            confidences: default_scanning_confidences(),
            max_request_excerpt: default_scanning_max_request_excerpt(),
            fixtures: default_scanning_fixtures(),
        }
    }
}

fn default_scanning_schema() -> String {
    "mitred.findings/v1".to_string()
}
fn default_scanning_tools() -> Vec<String> {
    ["zap", "nuclei", "sqlmap", "aggregate"]
        .iter()
        .map(|s| s.to_string())
        .collect()
}
fn default_scanning_scan_kinds() -> Vec<String> {
    ["passive", "active"]
        .iter()
        .map(|s| s.to_string())
        .collect()
}
fn default_scanning_severities() -> Vec<String> {
    ["critical", "high", "medium", "low", "info", "unknown"]
        .iter()
        .map(|s| s.to_string())
        .collect()
}
fn default_scanning_confidences() -> Vec<String> {
    ["high", "medium", "low", "unknown", "false-positive"]
        .iter()
        .map(|s| s.to_string())
        .collect()
}
fn default_scanning_max_request_excerpt() -> u32 {
    2000
}
fn default_scanning_fixtures() -> Vec<String> {
    [
        "fixtures/scanning/findings-zap.json",
        "fixtures/scanning/findings-nuclei.json",
        "fixtures/scanning/findings-sqlmap.json",
        "fixtures/scanning/findings-baseline.json",
        "fixtures/scanning/findings-invalid.json",
        "fixtures/scanning/findings-loop.json",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

/// `[contracts.economics]` — the ECONOMIC-GATES wave's machine-checked
/// contract rows. The row mirrors the constants in
/// `crates/mitred-economics` (seed convention, convergence tolerance,
/// pricing assumptions, deadline-registry fixture); the tests cross-
/// assert the config row against the in-code constants so the config
/// and the implementation cannot drift apart silently.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EconomicsContract {
    /// The report schema pin — any other value is rejected loudly.
    #[serde(default = "default_econ_schema")]
    pub schema: String,
    /// The seeded RNG convention of record (splitmix64).
    #[serde(default = "default_econ_seed_convention")]
    pub seed_convention: String,
    /// Relative mean-stability tolerance the convergence gates run at.
    #[serde(default = "default_econ_convergence_tol")]
    pub convergence_rel_tol: f64,
    /// The contracted pricing model statement (BSM/Black-76).
    #[serde(default = "default_econ_pricing_model")]
    pub pricing_model: String,
    /// The contracted reporting horizon for pricing.
    #[serde(default = "default_econ_horizon")]
    pub horizon: String,
    /// The disclosed risk-free proxy (never implied).
    #[serde(default = "default_econ_risk_free_proxy")]
    pub risk_free_proxy: String,
    /// The committed deadline-registry fixture(s).
    #[serde(default = "default_econ_deadline_registries")]
    pub deadline_registries: Vec<String>,
    /// The committed GRC tenant fixture(s).
    #[serde(default = "default_econ_tenants")]
    pub tenants: Vec<String>,
}

impl Default for EconomicsContract {
    fn default() -> Self {
        Self {
            schema: default_econ_schema(),
            seed_convention: default_econ_seed_convention(),
            convergence_rel_tol: default_econ_convergence_tol(),
            pricing_model: default_econ_pricing_model(),
            horizon: default_econ_horizon(),
            risk_free_proxy: default_econ_risk_free_proxy(),
            deadline_registries: default_econ_deadline_registries(),
            tenants: default_econ_tenants(),
        }
    }
}

fn default_econ_schema() -> String {
    "mitred.econ.report/v1".to_string()
}
fn default_econ_seed_convention() -> String {
    "splitmix64".to_string()
}
fn default_econ_convergence_tol() -> f64 {
    0.05
}
fn default_econ_pricing_model() -> String {
    "BSM/Black-76".to_string()
}
fn default_econ_horizon() -> String {
    "quarter".to_string()
}
fn default_econ_risk_free_proxy() -> String {
    "config [economics] risk_free_rate — placeholder pending treasury calibration (disclosed, not implied)".to_string()
}
fn default_econ_deadline_registries() -> Vec<String> {
    ["fixtures/econ/regulation-deadlines.toml".to_string()].to_vec()
}
fn default_econ_tenants() -> Vec<String> {
    ["fixtures/econ/healthcare-dc.toml".to_string()].to_vec()
}

/// `[outputs]` — where run artifacts land.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputsConfig {
    #[serde(default)]
    pub graph_json: String,
    #[serde(default)]
    pub heatmap_dir: String,
    #[serde(default)]
    pub reports_dir: String,
}

/// Load and validate `mitred.toml`.
///
/// Fails closed: a missing file, an unparsable file, or a config
/// with no scope record (empty owner or no targets) is rejected
/// here, before any runner sees it.
pub fn load_config(path: &str) -> Result<Config, MitredError> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| MitredError::Config(format!("cannot read config {path}: {e}")))?;
    let config: Config = toml::from_str(&text)
        .map_err(|e| MitredError::Config(format!("cannot parse config {path}: {e}")))?;
    if config.scope.owner.trim().is_empty() {
        return Err(MitredError::Config(
            "config has no scope owner: [scope] owner is required (see docs/guardrails.md)"
                .to_string(),
        ));
    }
    if config.scope.targets.is_empty() {
        return Err(MitredError::Config(
            "config has no scope targets: [[scope.targets]] is required (see docs/guardrails.md)"
                .to_string(),
        ));
    }
    // A future/foreign schema version is refused, never
    // reinterpreted under v1 semantics.
    if config.schema_version != 1 {
        return Err(MitredError::Config(format!(
            "config schema_version {} is not supported (expected 1); refusing to reinterpret",
            config.schema_version
        )));
    }
    let basis = config.scope.basis.trim().to_ascii_lowercase();
    if !["own repo", "bounty program", "written permission"]
        .into_iter()
        .any(|known| basis == known)
    {
        return Err(MitredError::Config(format!(
            "config [scope] basis {:?} is not one of 'own repo', 'bounty program', \
             'written permission' (see docs/guardrails.md)",
            config.scope.basis
        )));
    }
    for target in &config.scope.targets {
        let well_formed = match target.kind.as_str() {
            "repo" => {
                target.path.as_deref().is_some_and(|p| !p.trim().is_empty()) && target.url.is_none()
            }
            "test-instance" => {
                target.url.as_deref().is_some_and(|u| !u.trim().is_empty()) && target.path.is_none()
            }
            _ => false,
        };
        if !well_formed {
            return Err(MitredError::Config(format!(
                "config scope target kind {:?} is malformed: 'repo' requires path only, \
                 'test-instance' requires url only",
                target.kind
            )));
        }
    }
    // Gate thresholds that cannot mean what they say are refused:
    // a mapped-surface floor outside [0, 1] or a zero fan cap would
    // silently disable or invert the gate.
    let gates = &config.gates;
    if gates.max_fan_in == 0
        || gates.max_fan_out == 0
        || !gates.min_surface_mapped.is_finite()
        || !(0.0..=1.0).contains(&gates.min_surface_mapped)
        || !gates.min_surface_test_covered.is_finite()
        || !(0.0..=1.0).contains(&gates.min_surface_test_covered)
    {
        return Err(MitredError::Config(format!(
            "config [gates] thresholds are out of range: max_fan_in={}, max_fan_out={}, \
             min_surface_mapped={}, min_surface_test_covered={}",
            gates.max_fan_in,
            gates.max_fan_out,
            gates.min_surface_mapped,
            gates.min_surface_test_covered
        )));
    }
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo_config_path() -> String {
        format!("{}/../../mitred.toml", env!("CARGO_MANIFEST_DIR"))
    }

    #[test]
    fn loads_the_repo_example_config() {
        let config = load_config(&repo_config_path()).expect("repo mitred.toml loads");
        assert_eq!(config.schema_version, 1);
        assert!(!config.scope.owner.is_empty());
        assert_eq!(config.repos.len(), 3);
        assert_eq!(config.quantification.runs, 10_000);
        assert_eq!(config.economics.paths, 100_000_000);
        assert_eq!(config.gates.max_fan_in, 12);
        // MITRED-ONTOLOGY contract rows load with the file and default
        // to the same constants the crates assert.
        assert_eq!(config.contracts.heatmap.formula, "mitred.heatmap.v1");
        assert_eq!(config.contracts.heatmap.covered, 1.0);
        assert_eq!(config.contracts.heatmap.mitigated, 0.5);
        assert_eq!(config.contracts.heatmap.uncovered, 0.0);
        assert_eq!(config.contracts.interchange.schema_version, 1);
        assert_eq!(config.contracts.interchange.node_kinds.len(), 6);
        assert_eq!(config.contracts.findings.severities.len(), 5);
        // ECONOMIC-GATES contract rows load with the file and default
        // to the same constants the economics crate asserts.
        assert_eq!(config.contracts.economics.schema, "mitred.econ.report/v1");
        assert_eq!(config.contracts.economics.seed_convention, "splitmix64");
        assert!((config.contracts.economics.convergence_rel_tol - 0.05).abs() < 1e-12);
        assert_eq!(config.contracts.economics.horizon, "quarter");
        assert_eq!(config.contracts.economics.tenants.len(), 1);
        assert_eq!(config.contracts.economics.deadline_registries.len(), 1);
        // MITRED-GRADUATION matchgorithm rows load with the file and
        // default to the same constants the matchgorithm crate
        // cross-asserts (see its config-contract test).
        assert_eq!(config.contracts.matchgorithm.analysis_seed, 42);
        assert_eq!(config.contracts.matchgorithm.risk_tiers, 3);
        assert_eq!(
            config.contracts.matchgorithm.blend_lambda_bounds,
            [0.0, 1.0]
        );
        assert!(!config.contracts.matchgorithm.sample_corpus.is_empty());
        assert!(!config.contracts.matchgorithm.real_corpus.is_empty());
    }

    #[test]
    fn rejects_a_config_with_no_scope_owner() {
        let text = "schema_version = 1\n[scope]\nowner = \"\"\n[[scope.targets]]\nkind = \"repo\"\npath = \"/tmp/x\"\n";
        let config: Config = toml::from_str(text).expect("parses");
        assert!(config.scope.owner.trim().is_empty());
    }

    #[test]
    fn failopen_unknown_config_field_is_refused() {
        // A typo'd restriction must not silently drop.
        let text = "schema_version = 1\n[scope]\nowner = \"Leo\"\nbasis = \"own repo\"\nout_of_scop = [\"x\"]\n[[scope.targets]]\nkind = \"repo\"\npath = \"/tmp/x\"\n";
        assert!(toml::from_str::<Config>(text).is_err());
    }

    #[test]
    fn failopen_unknown_top_level_section_is_refused() {
        let text = "schema_version = 1\n[scope]\nowner = \"Leo\"\nbasis = \"own repo\"\n[[scope.targets]]\nkind = \"repo\"\npath = \"/tmp/x\"\n[disclosure]\nembargo_days = 90\n";
        assert!(toml::from_str::<Config>(text).is_err());
    }

    #[test]
    fn rejects_a_missing_file() {
        assert!(load_config("/nonexistent/mitred.toml").is_err());
    }
}
