//! Scanner findings ingest — `mitred.findings/v1` (the consumer side).
//!
//! The directus-rs security-scanning wave normalizes every scanner
//! (OWASP ZAP, Nuclei, sqlmap) into the findings contract
//! `mitred.findings/v1`. The authoritative schema lives in the
//! producer's `.scanning/findings-schema.json`; this module is the
//! consumer the schema's `x-mitred-ontology` statement names:
//!
//! > consumers MUST reject schema != 'mitred.findings/v1' … v2+
//! > migrations are the contract's problem, not the ontology's.
//!
//! The version pin is a machine-checked constant ([`FINDINGS_SCHEMA`]);
//! anything else is rejected loudly, never coerced. The mapping the
//! schema promises (and this side owns):
//!
//! 1. **TESTED_BY coverage edges** — from `scan_meta` (tool version +
//!    corpus pin + workflow) plus the observations' `tool_id` /
//!    `template_id`: a finding whose tool carried a corpus entry
//!    asserts that corpus contained a rule for that weakness and it
//!    was run against the scanned build. One edge per scan run per
//!    surface, mirroring `mitred_core::graph_vocab`'s TESTED_BY predicate
//!    (surface → test; see [`crate::ontology`]).
//! 2. **EXPLOITS-anchored nodes** — only observations that are
//!    `active` + severity ≥ high + confidence high + carrying
//!    request evidence qualify (`is_exploit_qualified`, [`Observation`];
//!    passive observations may anchor surface-observed claims, never
//!    exploit claims.
//! 3. **Cross-references** — `cwe_id` / `capec_id` / `attack_ids` /
//!    `atlas_ids` join the ontology catalog (`mitred-ingest` loaders'
//!    output types); the ontology layer may additionally derive the
//!    tool-native cross-walks the schema documents (e.g. sqlmap's
//!    injection classes → CAPEC-66), never invent field data.
//!
//! **ATLAS extension (v1-compatible, 2026-12-18).** `atlas_ids` is an
//! optional observation field carrying MITRE ATLAS technique ids
//! (`AML.T####` / `AML.T####.###`). The v1 parser is strict
//! (`deny_unknown_fields` on both the document and the observation),
//! so this is a deliberate, documented extension of the v1 shape —
//! not a silent mutation and not a version bump: producers that omit
//! the field parse exactly as before (absent = empty), producers that
//! emit it get shape validation here, and any *other* unknown field
//! is still rejected. ATLAS ids join catalog/graph emission exactly
//! like `attack_ids` (see [`crate::ontology`]: `atlas` cross-reference
//! rows, `urn:mitred:atlas:<id>` nodes, EXPLOITS anchors behind the
//! same gate, consumer-document `atlas_ids`).
//!
//! **`native` extension (v1-compatible, 2026-12-18).** `tool: "native"`
//! is the documented producer value for mitred's own native subset
//! (`crates/mitred-native`), settled under Leo's outstanding-work
//! directive on the `atlas_ids` precedent — a deliberate extension of
//! the v1 shape, not a silent mutation and not a version bump. The
//! native producer must never impersonate an oracle tool: observation
//! ids carry the `native-` producer prefix, `tool_id` keeps the oracle
//! join key of its lane (pluginid digits / sqli technique class /
//! template-id duplicated in `template_id`), and a `tool: "native"`
//! artifact must pin `scan_meta.producer` or it is rejected
//! fail-closed ([`NativeAdapter`]). Aggregate artifacts route
//! `native-` observations to the same adapter. Any other unknown tool
//! value is still rejected naming the supported set.
//!
//! Trust boundary ([`parse`]): malformed documents are typed
//! rejections (never panics, never silent skips); unknown tool ids
//! are errors naming the supported set; the scan target must stay
//! loopback (findings never name a shared/production instance).
//!
//! Contract row: `mitred.toml [contracts.scanning]` — machine-checked
//! against this module's constants in the crate tests.

use mitred_core::MitredError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The schema/version pin — consumers reject any other value loudly
/// (`x-mitred-ontology` rule 3; breaking the shape is a v2 bump, never
/// a silent mutation).
pub const FINDINGS_SCHEMA: &str = "mitred.findings/v1";

/// The five tools the v1 contract defines (`tool` enum, including the
/// documented `native` extension). `aggregate` is reserved for the
/// FINDINGS CI job's merged artifact.
pub const V1_TOOLS: [&str; 5] = ["zap", "nuclei", "sqlmap", "native", "aggregate"];

/// The scan postures the v1 contract defines (`scan_kind` enum).
pub const V1_SCAN_KINDS: [&str; 2] = ["passive", "active"];

/// The normalized severities the v1 contract defines. `unknown` is
/// legal only when the tool emitted no severity signal.
pub const V1_SEVERITIES: [&str; 6] = ["critical", "high", "medium", "low", "info", "unknown"];

/// The normalized confidences the v1 contract defines.
pub const V1_CONFIDENCES: [&str; 5] = ["high", "medium", "low", "unknown", "false-positive"];

/// The normalized request_excerpt bound (chars) — the schema caps the
/// excerpt at ~2000 chars and the producer truncates deterministically;
/// longer inputs are producer bugs and are rejected here.
pub const MAX_REQUEST_EXCERPT: usize = 2000;

/// Upper bound on observations in one findings artifact (clean scans
/// are empty and valid; a scan result is never allowed to be ABSENT).
pub const MAX_OBSERVATIONS: usize = 10_000;

/// Upper bound on scan_meta records (tool version, corpus pins,
/// workflow ids — bounded provenance, not a data channel).
pub const MAX_SCAN_META: usize = 64;

/// Upper bound on a generated_at instant string
/// (`YYYY-MM-DDTHH:MM:SSZ`, RFC3339 seconds precision).
pub const GENERATED_AT_LEN: usize = 20;

/// Which scanner produced a findings artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FindingsTool {
    Zap,
    Nuclei,
    Sqlmap,
    /// mitred's own native scanner subset (`crates/mitred-native`) —
    /// the documented v1-compatible producer extension. Never an
    /// oracle-tool impersonation: ids carry the `native-` prefix and
    /// the artifact pins `scan_meta.producer`.
    Native,
    /// The FINDINGS CI job's merged artifact (`findings-all.json`),
    /// whose observations keep their per-tool fields and id prefixes
    /// intact.
    Aggregate,
}

impl FindingsTool {
    /// The contract's tool string.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Zap => "zap",
            Self::Nuclei => "nuclei",
            Self::Sqlmap => "sqlmap",
            Self::Native => "native",
            Self::Aggregate => "aggregate",
        }
    }
}

/// The scan posture the artifact was produced under. Load-bearing for
/// the ontology: active findings can anchor exploit claims; passive
/// ones cannot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScanKind {
    Passive,
    Active,
}

impl ScanKind {
    /// The contract's scan_kind string.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Passive => "passive",
            Self::Active => "active",
        }
    }
}

/// Normalized observation severity (`severity` enum).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
    Unknown,
}

impl Severity {
    /// The explicit severity rank — critical ranks HIGHEST, unknown
    /// LOWEST (critical > high > medium > low > info > unknown).
    /// The exploit gate's `>= high` floor compares through this
    /// ladder, so the direction is load-bearing: a derived (declare-
    /// order) ladder ranked critical first-declared = SMALLEST and
    /// let info/unknown qualify while critical did not (the inverted
    /// ordering this explicit ladder replaced; regression test
    /// `the_exploit_gate_severity_floor_is_explicit` pins it).
    #[must_use]
    pub fn rank(self) -> u8 {
        match self {
            Self::Critical => 5,
            Self::High => 4,
            Self::Medium => 3,
            Self::Low => 2,
            Self::Info => 1,
            Self::Unknown => 0,
        }
    }
}

/// The explicit total order: severity ranks by [`Severity::rank`]
/// (critical highest, unknown lowest) — never declaration order.
impl Ord for Severity {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.rank().cmp(&other.rank())
    }
}

impl PartialOrd for Severity {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Severity {
    /// The contract's severity string.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Info => "info",
            Self::Unknown => "unknown",
        }
    }

    /// The exploit gate compares against `high` (`>= high` in the
    /// ontology contract; `unknown` ranks lowest and never qualifies).
    #[must_use]
    pub fn meets_or_exceeds(self, floor: Severity) -> bool {
        self >= floor
    }

    /// The consumer (mitred.findings.v1) severity this maps to.
    /// `info` becomes `informational`; `unknown` has NO consumer
    /// severity — mapping an invented label would be a claim the tool
    /// never made, so the ontology side records unlabelled
    /// observations in [`crate::ontology::IngestStats`] instead.
    #[must_use]
    pub fn as_consumer_label(self) -> Option<&'static str> {
        match self {
            Self::Critical => Some("critical"),
            Self::High => Some("high"),
            Self::Medium => Some("medium"),
            Self::Low => Some("low"),
            Self::Info => Some("informational"),
            Self::Unknown => None,
        }
    }
}

/// Normalized observation confidence (`confidence` enum).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    High,
    Medium,
    Low,
    Unknown,
    FalsePositive,
}

impl Confidence {
    /// The contract's confidence string.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Unknown => "unknown",
            Self::FalsePositive => "false-positive",
        }
    }
}

/// One normalized finding — the schema's `observation`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation {
    /// Stable kebab-case id derived deterministically from tool ids,
    /// e.g. `zap-40018`, `nuclei-cve-2021-3413`,
    /// `sqlmap-boolean-blind-items-blog-posts-title`.
    pub id: String,
    /// Human title verbatim from the tool — never paraphrased.
    pub title: String,
    /// The tool's own identifier for the finding class (ZAP pluginid,
    /// Nuclei template-id, sqlmap technique class) — the join key into
    /// the tool's own knowledge corpus.
    pub tool_id: String,
    pub severity: Severity,
    pub confidence: Confidence,
    /// CWE id, normalized to `CWE-<n>` — only ever from tool metadata,
    /// never inferred by the producer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwe_id: Option<String>,
    /// CAPEC id, normalized to `CAPEC-<n>`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capec_id: Option<String>,
    /// ATT&CK technique ids (T1234 / T1234.001) — only from explicit
    /// tool-provided ATT&CK references.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attack_ids: Vec<String>,
    /// MITRE ATLAS technique ids (`AML.T####` / `AML.T####.###`) —
    /// only from explicit tool/producer ATLAS references, never
    /// inferred. Optional v1-compatible extension (see module docs):
    /// absent = empty; present values are shape-validated at parse.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub atlas_ids: Vec<String>,
    /// Nuclei template-id verbatim (duplicates `tool_id` for nuclei;
    /// absent otherwise) — the pinned-corpus join for TESTED_BY edges.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub template_id: Option<String>,
    /// The minimal request/response evidence the tool recorded,
    /// producer-truncated deterministically.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_excerpt: Option<String>,
    /// Where the fix guidance lives, when the tool provides one
    /// verbatim.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation_ref: Option<String>,
}

/// The exploit gate from the schema's `x-mitred-ontology` statement 2:
/// `active` scan + severity >= high + confidence high + request
/// evidence present. Passive findings may anchor only surface-observed
/// claims, never exploit claims.
#[must_use]
pub fn is_exploit_qualified(obs: &Observation, scan_kind: ScanKind) -> bool {
    obs.severity.meets_or_exceeds(Severity::High)
        && obs.confidence == Confidence::High
        && scan_kind == ScanKind::Active
        && obs.request_excerpt.as_ref().is_some_and(|e| !e.is_empty())
}

/// The parsed findings artifact — one scan run's normalized output.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Eq)]
pub struct ScanFindings {
    /// Schema discriminator — always [`FINDINGS_SCHEMA`] after parse.
    pub schema: String,
    /// UTC RFC3339 instant (seconds precision, trailing Z) of
    /// normalization.
    pub generated_at: String,
    pub tool: FindingsTool,
    pub scan_kind: ScanKind,
    /// The scanned target origin, e.g. `http://127.0.0.1:8057`.
    /// Loopback-only by contract.
    pub target_ref: String,
    /// Provenance of the scan (tool versions, corpus pins, workflow
    /// run). All values strings; sorted map for determinism.
    pub scan_meta: BTreeMap<String, String>,
    /// The normalized findings; an empty array is a valid clean scan.
    pub observations: Vec<Observation>,
}

/// Kebab-case transform per the schema's `x-mitred-mapping` id rule
/// (tool id forms): lowercase, `.`/`_`/space → `-`, runs collapsed,
/// edges trimmed. Deterministic.
#[must_use]
pub fn kebab(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut last_dash = true; // trims the leading edge
    for ch in s.chars() {
        let mapped = if ch == '.' || ch == '_' || ch == ' ' {
            '-'
        } else {
            ch.to_ascii_lowercase()
        };
        if mapped == '-' && last_dash {
            continue;
        }
        last_dash = mapped == '-';
        out.push(mapped);
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

/// The adapter contract: one real adapter per tool the v1 schema
/// defines. An adapter owns the tool's NORMALIZED invariants — the
/// machine-checkable facts the mapping table promises (`id` shape,
/// `tool_id` vocabulary, which reference fields that tool can and
/// cannot emit). Violations are loud typed errors naming the
/// observation, because a producer that breaks them is shipping data
/// the normalizer rules forbid.
pub trait FindingsAdapter {
    /// The tool this adapter validates.
    fn tool(&self) -> FindingsTool;
    /// Validate one observation's tool-native invariants.
    fn validate_observation(&self, obs: &Observation) -> Result<(), MitredError>;
    /// Validate the whole artifact: every observation must pass the
    /// tool's invariants. First failure is a loud typed error.
    fn validate(&self, doc: &ScanFindings) -> Result<(), MitredError> {
        for obs in &doc.observations {
            self.validate_observation(obs)?;
        }
        Ok(())
    }
}

/// The one ZAP adapter.
pub struct ZapAdapter;
/// The one Nuclei adapter.
pub struct NucleiAdapter;
/// The one sqlmap adapter.
pub struct SqlmapAdapter;
/// The one native adapter (mitred-native producer extension).
pub struct NativeAdapter;
/// The aggregate adapter — the merged findings-all artifact.
pub struct AggregateAdapter;

/// The sqlmap technique classes the mapping table defines (`tool_id`
/// vocabulary; anything else is a loud rejection).
pub const SQLMAP_TECHNIQUES: [&str; 6] = [
    "boolean-blind",
    "error-blind",
    "union",
    "time-blind",
    "stacked",
    "unknown",
];

impl FindingsAdapter for ZapAdapter {
    fn tool(&self) -> FindingsTool {
        FindingsTool::Zap
    }

    fn validate_observation(&self, obs: &Observation) -> Result<(), MitredError> {
        // pluginid: numeric, non-empty.
        if obs.tool_id.is_empty() || !obs.tool_id.bytes().all(|b| b.is_ascii_digit()) {
            return Err(MitredError::InvalidInput(format!(
                "findings/v1 (zap): observation {} tool_id {:?} is not a ZAP pluginid (digits)",
                obs.id, obs.tool_id
            )));
        }
        if obs.id != format!("zap-{}", obs.tool_id) {
            return Err(MitredError::InvalidInput(format!(
                "findings/v1 (zap): observation id {:?} does not follow the 'zap-<pluginid>' rule",
                obs.id
            )));
        }
        // ZAP emits neither CAPEC nor ATT&CK (its corpus carries
        // CWE/WASC; wascid intentionally dropped): finding one in a
        // zap-normalized artifact means the producer re-shaped data.
        if obs.capec_id.is_some() {
            return Err(MitredError::InvalidInput(format!(
                "findings/v1 (zap): observation {} carries capec_id {:?} — ZAP does not emit CAPEC",
                obs.id,
                obs.capec_id.as_deref().unwrap_or("")
            )));
        }
        if !obs.attack_ids.is_empty() {
            return Err(MitredError::InvalidInput(format!(
                "findings/v1 (zap): observation {} carries attack_ids — ZAP does not emit ATT&CK",
                obs.id
            )));
        }
        if !obs.atlas_ids.is_empty() {
            return Err(MitredError::InvalidInput(format!(
                "findings/v1 (zap): observation {} carries atlas_ids — ZAP does not emit ATLAS",
                obs.id
            )));
        }
        if obs.template_id.is_some() {
            return Err(MitredError::InvalidInput(format!(
                "findings/v1 (zap): observation {} carries template_id — that is a nuclei-only field",
                obs.id
            )));
        }
        Ok(())
    }
}

impl FindingsAdapter for NucleiAdapter {
    fn tool(&self) -> FindingsTool {
        FindingsTool::Nuclei
    }

    fn validate_observation(&self, obs: &Observation) -> Result<(), MitredError> {
        let Some(template_id) = obs.template_id.as_deref() else {
            return Err(MitredError::InvalidInput(format!(
                "findings/v1 (nuclei): observation {} lacks template_id — template_id is the pinned-corpus join and must duplicate tool_id",
                obs.id
            )));
        };
        if template_id != obs.tool_id {
            return Err(MitredError::InvalidInput(format!(
                "findings/v1 (nuclei): observation {} template_id {template_id:?} does not duplicate tool_id {:?}",
                obs.id, obs.tool_id
            )));
        }
        let want = format!("nuclei-{}", kebab(&obs.tool_id));
        if obs.id != want {
            return Err(MitredError::InvalidInput(format!(
                "findings/v1 (nuclei): observation id {:?} does not follow the 'nuclei-' + kebab(tool_id) rule (expected {want:?})",
                obs.id
            )));
        }
        Ok(())
    }
}

impl FindingsAdapter for SqlmapAdapter {
    fn tool(&self) -> FindingsTool {
        FindingsTool::Sqlmap
    }

    fn validate_observation(&self, obs: &Observation) -> Result<(), MitredError> {
        if !SQLMAP_TECHNIQUES.contains(&obs.tool_id.as_str()) {
            return Err(MitredError::InvalidInput(format!(
                "findings/v1 (sqlmap): observation {} tool_id {:?} is not a documented technique class (one of {:?})",
                obs.id, obs.tool_id, SQLMAP_TECHNIQUES
            )));
        }
        let suffix = obs
            .id
            .strip_prefix(&format!("sqlmap-{}-", obs.tool_id))
            .unwrap_or("");
        if suffix.is_empty()
            || suffix
                .chars()
                .any(|c| !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'))
        {
            return Err(MitredError::InvalidInput(format!(
                "findings/v1 (sqlmap): observation id {:?} does not follow 'sqlmap-<technique>-<target+param>'",
                obs.id
            )));
        }
        match obs.cwe_id.as_deref() {
            Some(cwe) if obs.tool_id != "unknown" && cwe == "CWE-89" => Ok(()),
            None if obs.tool_id == "unknown" => Ok(()),
            _ => Err(MitredError::InvalidInput(format!(
                "findings/v1 (sqlmap): observation {} cwe_id must be CWE-89 for an injection technique (absent for 'unknown'); got {:?}",
                obs.id,
                obs.cwe_id.as_deref().unwrap_or("<absent>")
            ))),
        }
    }
}

/// The sqli technique classes the native subset can emit (detection
/// only — union/time/stacked/unknown are not native-emittable and are
/// rejected under `tool: "native"` even though sqlmap may emit them).
pub const NATIVE_SQLI_TECHNIQUES: [&str; 2] = ["boolean-blind", "error-blind"];

impl FindingsAdapter for NativeAdapter {
    fn tool(&self) -> FindingsTool {
        FindingsTool::Native
    }

    /// A native artifact must pin its producer: `scan_meta.producer`
    /// (e.g. `mitred-native 0.1.0`) is the provenance that keeps native
    /// output from ever reading as oracle output. Missing/empty is a
    /// loud rejection, fail-closed. (Aggregate artifacts route native
    /// observations here per-observation; the aggregate's own
    /// contributing-files provenance covers the merged document.)
    fn validate(&self, doc: &ScanFindings) -> Result<(), MitredError> {
        match doc.scan_meta.get("producer") {
            Some(producer) if !producer.trim().is_empty() => {}
            _ => {
                return Err(MitredError::InvalidInput(
                    "findings/v1 (native): artifact does not pin scan_meta.producer — native output must carry its producer pin, never read as oracle output"
                        .to_string(),
                ));
            }
        }
        for obs in &doc.observations {
            self.validate_observation(obs)?;
        }
        Ok(())
    }

    fn validate_observation(&self, obs: &Observation) -> Result<(), MitredError> {
        // Producer honesty: the `native-` prefix, always. An
        // oracle-prefixed id under tool=native is impersonation.
        let Some(rest) = obs.id.strip_prefix("native-") else {
            return Err(MitredError::InvalidInput(format!(
                "findings/v1 (native): observation id {:?} does not carry the 'native-' producer prefix — native output must not impersonate an oracle tool",
                obs.id
            )));
        };
        if rest.is_empty() {
            return Err(MitredError::InvalidInput(format!(
                "findings/v1 (native): observation id {:?} is the bare producer prefix",
                obs.id
            )));
        }
        // Lane vocabulary, by tool_id shape (the oracle join key):
        if let Some(template_id) = obs.template_id.as_deref() {
            // Template-executor lane: template_id duplicates tool_id
            // and the id is native-nuclei-<kebab(template-id)>.
            if template_id != obs.tool_id {
                return Err(MitredError::InvalidInput(format!(
                    "findings/v1 (native): observation {} template_id {template_id:?} does not duplicate tool_id {:?}",
                    obs.id, obs.tool_id
                )));
            }
            let want = format!("native-nuclei-{}", kebab(&obs.tool_id));
            if obs.id != want {
                return Err(MitredError::InvalidInput(format!(
                    "findings/v1 (native): template observation id {:?} does not follow 'native-nuclei-' + kebab(tool_id) (expected {want:?})",
                    obs.id
                )));
            }
            return Ok(());
        }
        if NATIVE_SQLI_TECHNIQUES.contains(&obs.tool_id.as_str()) {
            let suffix = obs
                .id
                .strip_prefix(&format!("native-sqli-{}-", obs.tool_id))
                .unwrap_or("");
            if suffix.is_empty()
                || suffix
                    .chars()
                    .any(|c| !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'))
            {
                return Err(MitredError::InvalidInput(format!(
                    "findings/v1 (native): observation id {:?} does not follow 'native-sqli-<technique>-<target+param>'",
                    obs.id
                )));
            }
            if obs.cwe_id.as_deref() != Some("CWE-89") {
                return Err(MitredError::InvalidInput(format!(
                    "findings/v1 (native): sqli observation {} cwe_id must be CWE-89; got {:?}",
                    obs.id,
                    obs.cwe_id.as_deref().unwrap_or("<absent>")
                )));
            }
            return Ok(());
        }
        if !obs.tool_id.is_empty() && obs.tool_id.bytes().all(|b| b.is_ascii_digit()) {
            // Passive/active lane: pluginid join key, native-<check> id.
            if rest.starts_with("nuclei-") || rest.starts_with("sqli-") {
                return Err(MitredError::InvalidInput(format!(
                    "findings/v1 (native): observation {} claims a template/sqli lane id with a pluginid tool_id {:?} — lane shapes must agree",
                    obs.id, obs.tool_id
                )));
            }
            return Ok(());
        }
        Err(MitredError::InvalidInput(format!(
            "findings/v1 (native): observation {} tool_id {:?} is outside the native lane vocabulary (pluginid digits, one of {:?}, or a template-id duplicated in template_id)",
            obs.id, obs.tool_id, NATIVE_SQLI_TECHNIQUES
        )))
    }
}

impl FindingsAdapter for AggregateAdapter {
    fn tool(&self) -> FindingsTool {
        FindingsTool::Aggregate
    }

    // Aggregate observations keep their per-tool fields intact — each
    // tool-prefixed one is validated by the adapter its id prefix
    // routes to (impersonation stays impossible: a `zap-` id must
    // satisfy the zap rules). Non-tool-prefixed kebab ids are register
    // observations (e.g. the directus-rs GRC apply-path register,
    // `grc2-…`, tool_id `grc2-create-gate`): campaign 2026-12-18 found
    // the register could not ingest at all under the prefix-only rule,
    // a false negative at the trust boundary. Reconciled 2026-12-18
    // with the outstanding line's unknown-prefix rejection: a register
    // row must self-identify — its id is prefixed by its tool_id
    // (`<tool_id>-…`), the tool_id is a kebab register namespace
    // containing a letter (never a bare pluginid), and it carries no
    // nuclei-only template_id. Anything else (e.g. `burp-1` with a
    // numeric tool_id) is an unknown producer shape and is rejected
    // loudly, never silently dropped or ingested. Register rows remain
    // candidates, never tool claims.
    fn validate_observation(&self, obs: &Observation) -> Result<(), MitredError> {
        for (prefix, adapter) in [
            ("zap-", &ZapAdapter as &dyn FindingsAdapter),
            ("nuclei-", &NucleiAdapter),
            ("sqlmap-", &SqlmapAdapter),
            ("native-", &NativeAdapter),
        ] {
            if obs.id.starts_with(prefix) {
                return adapter.validate_observation(obs);
            }
        }
        if obs.template_id.is_some() {
            return Err(MitredError::InvalidInput(format!(
                "findings/v1 (aggregate): register observation {} carries template_id — that is a nuclei-only field",
                obs.id
            )));
        }
        let register_namespace = !obs.tool_id.is_empty()
            && obs.tool_id.bytes().any(|b| b.is_ascii_alphabetic())
            && obs
                .id
                .strip_prefix(obs.tool_id.as_str())
                .is_some_and(|rest| rest.starts_with('-') && rest.len() > 1);
        if register_namespace {
            return Ok(());
        }
        Err(MitredError::InvalidInput(format!(
            "findings/v1 (aggregate): observation {} does not carry a per-tool id prefix (one of zap-, nuclei-, sqlmap-, native-) and is not a self-identifying register row (id prefixed by a kebab tool_id namespace)",
            obs.id
        )))
    }
}

/// The adapter for a tool value.
///
/// Unknown tool strings are loud: serde would already refuse them at
/// the enum boundary, so this only serves typed dispatch after parse.
#[must_use]
pub fn adapter_for(tool: FindingsTool) -> &'static dyn FindingsAdapter {
    match tool {
        FindingsTool::Zap => &ZapAdapter,
        FindingsTool::Nuclei => &NucleiAdapter,
        FindingsTool::Sqlmap => &SqlmapAdapter,
        FindingsTool::Native => &NativeAdapter,
        FindingsTool::Aggregate => &AggregateAdapter,
    }
}

/// Parse a findings artifact from JSON (trust boundary).
///
/// Fails closed, in this order: JSON shape → **schema/version pin**
/// (anything but [`FINDINGS_SCHEMA`] is rejected loudly, naming the
/// pin) → enum fields → field patterns → scan provenance bounds →
/// per-tool adapter invariants. Malformed findings are typed errors;
/// nothing panics on attacker-shaped input.
pub fn parse(text: &str) -> Result<ScanFindings, MitredError> {
    // Raw stage: enums are strings until the pin is checked, so the
    // version rejection always wins over any later field complaint.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RawDoc {
        schema: String,
        generated_at: String,
        tool: String,
        scan_kind: String,
        target_ref: String,
        #[serde(default)]
        scan_meta: BTreeMap<String, String>,
        #[serde(default)]
        observations: Vec<RawObservation>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RawObservation {
        id: String,
        title: String,
        tool_id: String,
        severity: String,
        confidence: String,
        #[serde(default)]
        cwe_id: Option<String>,
        #[serde(default)]
        capec_id: Option<String>,
        #[serde(default)]
        attack_ids: Vec<String>,
        #[serde(default)]
        atlas_ids: Vec<String>,
        #[serde(default)]
        template_id: Option<String>,
        #[serde(default)]
        request_excerpt: Option<String>,
        #[serde(default)]
        remediation_ref: Option<String>,
    }

    let raw: RawDoc = serde_json::from_str(text)
        .map_err(|e| MitredError::InvalidInput(format!("findings/v1: invalid JSON: {e}")))?;
    if raw.schema != FINDINGS_SCHEMA {
        return Err(MitredError::InvalidInput(format!(
            "findings: schema version {:?} is not {:?} — the version pin is machine-checked; v2+ migrations are the contract's problem, not the ontology's",
            raw.schema, FINDINGS_SCHEMA
        )));
    }
    let tool = tool_of(&raw.tool)?;
    let scan_kind = scan_kind_of(&raw.scan_kind)?;
    let generated_at = validate_generated_at(&raw.generated_at)?;
    let target_ref = validate_target_ref(&raw.target_ref)?;
    if raw.scan_meta.len() > MAX_SCAN_META {
        return Err(MitredError::InvalidInput(format!(
            "findings/v1: scan_meta has {} records, over the bound {MAX_SCAN_META}",
            raw.scan_meta.len()
        )));
    }
    for (key, value) in &raw.scan_meta {
        if key.is_empty() {
            return Err(MitredError::InvalidInput(
                "findings/v1: scan_meta has an empty record key".to_string(),
            ));
        }
        if key.len() + value.len() > 16_384 {
            return Err(MitredError::InvalidInput(format!(
                "findings/v1: scan_meta record {key:?} is {} bytes, over the 16384-byte bound",
                key.len() + value.len()
            )));
        }
    }
    if raw.observations.len() > MAX_OBSERVATIONS {
        return Err(MitredError::InvalidInput(format!(
            "findings/v1: {} observations, over the bound {MAX_OBSERVATIONS}",
            raw.observations.len()
        )));
    }
    let mut observations = Vec::with_capacity(raw.observations.len());
    for o in raw.observations {
        observations.push(validate_observation_parts(
            o.id,
            o.title,
            o.tool_id,
            o.severity,
            o.confidence,
            o.cwe_id,
            o.capec_id,
            o.attack_ids,
            o.atlas_ids,
            o.template_id,
            o.request_excerpt,
            o.remediation_ref,
        )?);
    }
    let doc = ScanFindings {
        schema: raw.schema,
        generated_at,
        tool,
        scan_kind,
        target_ref,
        scan_meta: raw.scan_meta,
        observations,
    };
    // Per-tool normalized invariants (loud on unknown tool ids).
    adapter_for(doc.tool).validate(&doc)?;
    Ok(doc)
}

/// One observation, field by field — shared by the raw→typed path.
#[allow(clippy::too_many_arguments)]
fn validate_observation_parts(
    id: String,
    title: String,
    tool_id: String,
    severity: String,
    confidence: String,
    cwe_id: Option<String>,
    capec_id: Option<String>,
    attack_ids: Vec<String>,
    atlas_ids: Vec<String>,
    template_id: Option<String>,
    request_excerpt: Option<String>,
    remediation_ref: Option<String>,
) -> Result<Observation, MitredError> {
    if !is_kebab_id(&id) {
        return Err(MitredError::InvalidInput(format!(
            "findings/v1: observation id {id:?} is not kebab-case ([a-z0-9][a-z0-9-]*)"
        )));
    }
    if title.is_empty() {
        return Err(MitredError::InvalidInput(format!(
            "findings/v1: observation {id:?} has an empty title (titles are verbatim, never empty)"
        )));
    }
    if tool_id.is_empty() {
        return Err(MitredError::InvalidInput(format!(
            "findings/v1: observation {id:?} has an empty tool_id"
        )));
    }
    let severity = severity_of(&severity)?;
    let confidence = confidence_of(&confidence)?;
    if let Some(cwe) = &cwe_id
        && !is_prefixed_number(cwe, "CWE-")
    {
        return Err(MitredError::InvalidInput(format!(
            "findings/v1: observation {id:?} carries malformed cwe_id {cwe:?} (want CWE-<n>)"
        )));
    }
    if let Some(capec) = &capec_id
        && !is_prefixed_number(capec, "CAPEC-")
    {
        return Err(MitredError::InvalidInput(format!(
            "findings/v1: observation {id:?} carries malformed capec_id {capec:?} (want CAPEC-<n>)"
        )));
    }
    for attack in &attack_ids {
        if !is_attack_id(attack) {
            return Err(MitredError::InvalidInput(format!(
                "findings/v1: observation {id:?} carries malformed attack id {attack:?} (want T<n>4 or T<n>4.<n>3)"
            )));
        }
    }
    for atlas in &atlas_ids {
        if !is_atlas_id(atlas) {
            return Err(MitredError::InvalidInput(format!(
                "findings/v1: observation {id:?} carries malformed atlas id {atlas:?} (want AML.T<n>4 or AML.T<n>4.<n>3)"
            )));
        }
    }
    if let Some(excerpt) = &request_excerpt {
        if excerpt.is_empty() {
            return Err(MitredError::InvalidInput(format!(
                "findings/v1: observation {id:?} carries an empty request_excerpt (drop the field instead)"
            )));
        }
        if excerpt.chars().count() > MAX_REQUEST_EXCERPT {
            return Err(MitredError::InvalidInput(format!(
                "findings/v1: observation {id:?} request_excerpt exceeds {MAX_REQUEST_EXCERPT} chars — the producer truncates deterministically"
            )));
        }
    }
    Ok(Observation {
        id,
        title,
        tool_id,
        severity,
        confidence,
        cwe_id,
        capec_id,
        attack_ids,
        atlas_ids,
        template_id,
        request_excerpt,
        remediation_ref,
    })
}

/// Validate one of the enum-valued fields, with the loud unknown-value
/// error naming the supported set.
fn parse_enum(value: &str, field: &str, allowed: &[&str]) -> Result<(), MitredError> {
    if allowed.contains(&value) {
        Ok(())
    } else {
        Err(MitredError::InvalidInput(format!(
            "findings/v1: unknown {field} {value:?} (allowed: {})",
            allowed.join(", ")
        )))
    }
}

/// The tool value → enum, loud on the unknown set.
fn tool_of(value: &str) -> Result<FindingsTool, MitredError> {
    parse_enum(value, "tool", &V1_TOOLS)?;
    Ok(match value {
        "zap" => FindingsTool::Zap,
        "nuclei" => FindingsTool::Nuclei,
        "sqlmap" => FindingsTool::Sqlmap,
        "native" => FindingsTool::Native,
        "aggregate" => FindingsTool::Aggregate,
        // parse_enum proved the value is inside V1_TOOLS; this arm
        // only keeps the match compile-total and fail-closed.
        other => {
            return Err(MitredError::InvalidInput(format!(
                "findings/v1: unknown tool {other:?} (allowed: {})",
                V1_TOOLS.join(", ")
            )));
        }
    })
}

/// The scan posture value → enum.
fn scan_kind_of(value: &str) -> Result<ScanKind, MitredError> {
    parse_enum(value, "scan_kind", &V1_SCAN_KINDS)?;
    Ok(match value {
        "passive" => ScanKind::Passive,
        "active" => ScanKind::Active,
        other => {
            return Err(MitredError::InvalidInput(format!(
                "findings/v1: unknown scan_kind {other:?} (allowed: {})",
                V1_SCAN_KINDS.join(", ")
            )));
        }
    })
}

/// The severity value → enum.
fn severity_of(value: &str) -> Result<Severity, MitredError> {
    parse_enum(value, "severity", &V1_SEVERITIES)?;
    Ok(match value {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "medium" => Severity::Medium,
        "low" => Severity::Low,
        "info" => Severity::Info,
        "unknown" => Severity::Unknown,
        other => {
            return Err(MitredError::InvalidInput(format!(
                "findings/v1: unknown severity {other:?} (allowed: {})",
                V1_SEVERITIES.join(", ")
            )));
        }
    })
}

/// The confidence value → enum.
fn confidence_of(value: &str) -> Result<Confidence, MitredError> {
    parse_enum(value, "confidence", &V1_CONFIDENCES)?;
    Ok(match value {
        "high" => Confidence::High,
        "medium" => Confidence::Medium,
        "low" => Confidence::Low,
        "unknown" => Confidence::Unknown,
        "false-positive" => Confidence::FalsePositive,
        other => {
            return Err(MitredError::InvalidInput(format!(
                "findings/v1: unknown confidence {other:?} (allowed: {})",
                V1_CONFIDENCES.join(", ")
            )));
        }
    })
}

/// `YYYY-MM-DDTHH:MM:SSZ`, digits in the numeric slots (manual, no
/// regex dependency).
fn validate_generated_at(value: &str) -> Result<String, MitredError> {
    let b = value.as_bytes();
    let digit = |c: u8| c.is_ascii_digit();
    let ok = b.len() == GENERATED_AT_LEN
        && digit(b[0])
        && digit(b[1])
        && digit(b[2])
        && digit(b[3])
        && b[4] == b'-'
        && digit(b[5])
        && digit(b[6])
        && b[7] == b'-'
        && digit(b[8])
        && digit(b[9])
        && b[10] == b'T'
        && digit(b[11])
        && digit(b[12])
        && b[13] == b':'
        && digit(b[14])
        && digit(b[15])
        && b[16] == b':'
        && digit(b[17])
        && digit(b[18])
        && b[19] == b'Z';
    if !ok {
        return Err(MitredError::InvalidInput(format!(
            "findings/v1: generated_at {value:?} is not a UTC RFC3339 instant (YYYY-MM-DDTHH:MM:SSZ)"
        )));
    }
    Ok(value.to_string())
}

/// `http(s)://<IPv4 digits>:<port>` — and loopback-only per the
/// contract ("findings never name a shared/production instance").
fn validate_target_ref(value: &str) -> Result<String, MitredError> {
    let rest = match value
        .strip_prefix("http://")
        .or_else(|| value.strip_prefix("https://"))
    {
        Some(rest) => rest,
        None => {
            return Err(MitredError::InvalidInput(format!(
                "findings/v1: target_ref {value:?} does not follow http(s)://<digits.digits>:<port>"
            )));
        }
    };
    let (host, port) = match rest.rsplit_once(':') {
        Some(pair) => pair,
        None => {
            return Err(MitredError::InvalidInput(format!(
                "findings/v1: target_ref {value:?} has no port"
            )));
        }
    };
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(MitredError::InvalidInput(format!(
            "findings/v1: target_ref {value:?} port {port:?} is not numeric"
        )));
    }
    let port_num: u32 = port.parse().map_err(|_| {
        MitredError::InvalidInput(format!(
            "findings/v1: target_ref {value:?} port is out of range"
        ))
    })?;
    if port_num == 0 || port_num > 65_535 {
        return Err(MitredError::InvalidInput(format!(
            "findings/v1: target_ref {value:?} port {port_num} is out of range"
        )));
    }
    let octets: Vec<&str> = host.split('.').collect();
    if octets.len() != 4
        || octets
            .iter()
            .any(|o| o.is_empty() || !o.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(MitredError::InvalidInput(format!(
            "findings/v1: target_ref {value:?} host {host:?} is not four numeric octets"
        )));
    }
    let first: u32 = octets[0].parse().map_err(|_| {
        MitredError::InvalidInput(format!(
            "findings/v1: target_ref {value:?} octet out of range"
        ))
    })?;
    if first != 127 {
        return Err(MitredError::InvalidInput(format!(
            "findings/v1: target_ref {value:?} is not loopback — findings never name a shared/production instance (scope guardrail)"
        )));
    }
    Ok(value.to_string())
}

/// `[a-z0-9][a-z0-9-]*`
fn is_kebab_id(value: &str) -> bool {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_lowercase() || first.is_ascii_digit())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// `PREFIX-<digits>` with a non-empty digit run.
fn is_prefixed_number(value: &str, prefix: &str) -> bool {
    let Some(rest) = value.strip_prefix(prefix) else {
        return false;
    };
    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
}

/// `T<n>4` or `T<n>4.<n>3` — the schema's attack id pattern.
fn is_attack_id(value: &str) -> bool {
    // T + 4 digits, optional . + 3 digits; enforced positionally,
    // regex-free.
    let b = value.as_bytes();
    let digit = |c: u8| c.is_ascii_digit();
    if b.len() == 5 && b[0] == b'T' && digit(b[1]) && digit(b[2]) && digit(b[3]) && digit(b[4]) {
        return true;
    }
    b.len() == 9
        && b[0] == b'T'
        && digit(b[1])
        && digit(b[2])
        && digit(b[3])
        && digit(b[4])
        && b[5] == b'.'
        && digit(b[6])
        && digit(b[7])
        && digit(b[8])
}

/// `AML.T<n>4` or `AML.T<n>4.<n>3` — the MITRE ATLAS technique id
/// shape (e.g. `AML.T0051`, `AML.T0051.000`).
fn is_atlas_id(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("AML.") else {
        return false;
    };
    is_attack_id(rest)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ZAP_FIXTURE: &str = include_str!("../../../fixtures/scanning/findings-zap.json");
    const NUCLEI_FIXTURE: &str = include_str!("../../../fixtures/scanning/findings-nuclei.json");
    const SQLMAP_FIXTURE: &str = include_str!("../../../fixtures/scanning/findings-sqlmap.json");
    const NATIVE_FIXTURE: &str = include_str!("../../../fixtures/scanning/findings-native.json");
    const BASELINE_FIXTURE: &str =
        include_str!("../../../fixtures/scanning/findings-baseline.json");
    const INVALID_FIXTURE: &str = include_str!("../../../fixtures/scanning/findings-invalid.json");

    /// The [contracts.scanning] row — machine-checked against this
    /// module's constants below (config and code cannot drift apart
    /// silently).
    const MITRED_TOML: &str = include_str!("../../../mitred.toml");

    fn fixture(tool: &str, obs: Vec<serde_json::Value>) -> String {
        let doc = serde_json::json!({
            "schema": FINDINGS_SCHEMA,
            "generated_at": "2026-12-15T12:00:00Z",
            "tool": tool,
            "scan_kind": "active",
            "target_ref": "http://127.0.0.1:8057",
            "observations": obs,
        });
        serde_json::to_string(&doc).expect("fixture serializes")
    }

    /// The invariants every Ok-parse result must carry — used directly
    /// in the unit suite and as the Ok arm of the proptest.
    fn assert_invariants(doc: &ScanFindings) {
        assert_eq!(doc.schema, FINDINGS_SCHEMA);
        assert_eq!(doc.generated_at.len(), GENERATED_AT_LEN);
        assert!(doc.generated_at.ends_with('Z'));
        let (host, _port) = doc
            .target_ref
            .strip_prefix("http://")
            .or_else(|| doc.target_ref.strip_prefix("https://"))
            .expect("scheme preserved")
            .split_once(':')
            .expect("port preserved");
        assert_eq!(
            host.split('.').next().expect("octet"),
            "127",
            "loopback-only survives the trust boundary"
        );
        assert!(doc.scan_meta.len() <= MAX_SCAN_META);
        assert!(doc.observations.len() <= MAX_OBSERVATIONS);
        for obs in &doc.observations {
            assert!(is_kebab_id(&obs.id), "kebab ids: {}", obs.id);
            assert!(!obs.title.is_empty() && obs.title.len() <= 4_096);
            assert!(!obs.tool_id.is_empty());
            if let Some(cwe) = &obs.cwe_id {
                assert!(is_prefixed_number(cwe, "CWE-"));
            }
            if let Some(capec) = &obs.capec_id {
                assert!(is_prefixed_number(capec, "CAPEC-"));
            }
            for attack in &obs.attack_ids {
                assert!(is_attack_id(attack));
            }
            for atlas in &obs.atlas_ids {
                assert!(is_atlas_id(atlas));
            }
            if let Some(excerpt) = &obs.request_excerpt {
                assert!(
                    excerpt.chars().count() <= MAX_REQUEST_EXCERPT,
                    "excerpt bound holds at the boundary"
                );
            }
        }
        // Round-trip stability: a parsed artifact serializes back to a
        // document that parses to the equal value.
        let text = serde_json::to_string(doc).expect("reserialize");
        let again = parse(&text).expect("reparses");
        assert_eq!(*doc, again, "parse is stable under serde round-trip");
    }

    #[test]
    fn committed_fixtures_parse() {
        for (text, tool, observations) in [
            (ZAP_FIXTURE, "zap", 3),
            (NUCLEI_FIXTURE, "nuclei", 2),
            (SQLMAP_FIXTURE, "sqlmap", 1),
            (NATIVE_FIXTURE, "native", 2),
            (BASELINE_FIXTURE, "zap", 2),
        ] {
            let doc = parse(text).unwrap_or_else(|e| panic!("{tool}: {e}"));
            assert_eq!(doc.tool.as_str(), tool);
            assert_eq!(doc.observations.len(), observations);
            assert_eq!(doc.schema, FINDINGS_SCHEMA);
            assert_invariants(&doc);
        }
        // Per-tool normalized invariants hold across the board.
        let doc = parse(NUCLEI_FIXTURE).expect("parses");
        let first = &doc.observations[0];
        assert_eq!(first.template_id.as_deref(), Some(first.tool_id.as_str()));
        let sqlmap = parse(SQLMAP_FIXTURE).expect("parses").observations[0].clone();
        assert_eq!(sqlmap.cwe_id.as_deref(), Some("CWE-89"));
    }

    #[test]
    fn aggregate_register_observations_ingest_but_tool_impersonation_fails() {
        // Campaign 2026-12-18 regression: the GRC register shape
        // (aggregate, grc2- ids) must parse; a zap- id that violates
        // zap rules must still fail inside an aggregate.
        let register = format!(
            r#"{{"schema":"{FINDINGS_SCHEMA}","generated_at":"2026-12-16T00:25:00Z","tool":"aggregate","scan_kind":"active","target_ref":"http://127.0.0.1:8074","observations":[{{"id":"grc2-create-gate-read-action-403-parity","title":"t","tool_id":"grc2-create-gate","severity":"high","confidence":"high","cwe_id":"CWE-862","capec_id":"CAPEC-1","attack_ids":["T1068"]}}]}}"#
        );
        let doc = parse(&register).expect("register ingests");
        assert_eq!(doc.observations.len(), 1);
        let impersonation = register.replace(
            "grc2-create-gate-read-action-403-parity",
            "zap-not-a-pluginid",
        );
        assert!(parse(&impersonation).is_err(), "zap- ids keep zap rules");
    }

    #[test]
    fn the_invalid_fixture_is_rejected_loudly() {
        let err = parse(INVALID_FIXTURE).expect_err("the negative fixture must fail");
        let message = err.to_string();
        assert!(
            message.contains("findings/") || message.contains("unknown field"),
            "the rejection names the contract or the violated field: {message}"
        );
    }

    #[test]
    fn the_version_pin_rejects_other_versions_loudly() {
        for wrong in ["mitred.findings/v0", "mitred.findings/v2", "findings/v1"] {
            let text = format!(
                r#"{{"schema":"{wrong}","generated_at":"2026-12-15T12:00:00Z","tool":"zap","scan_kind":"active","target_ref":"http://127.0.0.1:8057","observations":[]}}"#
            );
            let err = parse(&text).expect_err("wrong versions fail closed");
            let message = err.to_string();
            assert!(
                message.contains(FINDINGS_SCHEMA) && message.contains(wrong),
                "the pin rejection names the pin and the offender: {message}"
            );
        }
    }

    #[test]
    fn every_field_pattern_is_enforced() {
        let bad_id = format!(
            r#"{{"schema":"{FINDINGS_SCHEMA}","generated_at":"2026-12-15T12:00:00Z","tool":"zap","scan_kind":"active","target_ref":"http://127.0.0.1:8057","observations":[{{"id":"BAD_ID!","title":"t","tool_id":"1","severity":"high","confidence":"high"}}]}}"#
        );
        assert!(parse(&bad_id).is_err());
        // Bad instant, bad target, bad severity, bad confidence, bad
        // CWE, bad CAPEC, bad attack id — each rejected, each named.
        let base = |over: &str| {
            let doc = format!(
                r#"{{"schema":"{FINDINGS_SCHEMA}","generated_at":"2026-12-15T12:00:00Z","tool":"zap","scan_kind":"active","target_ref":"http://127.0.0.1:8057","observations":[{over}]}}"#
            );
            doc
        };
        for (field, value) in [("severity", "HIGH"), ("confidence", "probably")] {
            // Both required-enum fields are present; only the one
            // under test carries the bad value — so the rejection is
            // provably about THAT value.
            let (severity, confidence) = if field == "severity" {
                (value, "high")
            } else {
                ("high", value)
            };
            let text = base(&format!(
                r#"{{"id":"zap-40018","title":"t","tool_id":"40018","severity":"{severity}","confidence":"{confidence}"}}"#
            ));
            let err = parse(&text).expect_err("loud");
            assert!(err.to_string().contains(field), "{field}: {err}");
        }
        for cwe in ["CWE89", "CWE-", "cwe-89"] {
            let text = base(&format!(
                r#"{{"id":"ok-id","title":"t","tool_id":"40018","severity":"high","confidence":"high","cwe_id":"{cwe}"}}"#
            ));
            assert!(parse(&text).is_err(), "cwe {cwe:?} rejected");
        }
        for capec in ["CAPEC-2480-1", "CAPEC-", "capec-66"] {
            let text = base(&format!(
                r#"{{"id":"zap-1","title":"t","tool_id":"1","severity":"high","confidence":"high","capec_id":"{capec}"}}"#
            ));
            assert!(parse(&text).is_err(), "capec {capec:?} rejected");
        }
        for attack in ["attack-technique-thing", "T1059.0011", "T123", "TA0001"] {
            let text = base(&format!(
                r#"{{"id":"zap-1","title":"t","tool_id":"1","severity":"high","confidence":"high","attack_ids":["{attack}"]}}"#
            ));
            assert!(parse(&text).is_err(), "attack {attack:?} rejected");
        }
        let bad_time = format!(
            r#"{{"schema":"{FINDINGS_SCHEMA}","generated_at":"not-a-timestamp","tool":"zap","scan_kind":"active","target_ref":"http://127.0.0.1:8057","observations":[]}}"#
        );
        assert!(parse(&bad_time).is_err());
    }

    #[test]
    fn non_loopback_targets_are_refused() {
        for target in [
            "http://10.0.0.5:8080",
            "http://8.8.8.8:53",
            "https://1.1.1.1:443",
        ] {
            let text = format!(
                r#"{{"schema":"{FINDINGS_SCHEMA}","generated_at":"2026-12-15T12:00:00Z","tool":"zap","scan_kind":"active","target_ref":"{target}","observations":[]}}"#
            );
            let err = parse(&text).expect_err("the scope guardrail is machine-checked");
            assert!(
                err.to_string().contains("loopback"),
                "the refusal names the guardrail: {err}"
            );
        }
        // Malformed ports/hosts are shape errors either way.
        for target in ["http://127.0.0.1:99999", "http://127.0.0.1:port"] {
            let text = format!(
                r#"{{"schema":"{FINDINGS_SCHEMA}","generated_at":"2026-12-15T12:00:00Z","tool":"zap","scan_kind":"active","target_ref":"{target}","observations":[]}}"#
            );
            assert!(parse(&text).is_err());
        }
    }

    #[test]
    fn bounds_fail_closed() {
        // The excerpt cap is the schema's deterministic-truncation
        // bound; longer inputs are producer bugs.
        let long_excerpt = "x".repeat(MAX_REQUEST_EXCERPT + 1);
        let text = format!(
            r#"{{"schema":"{FINDINGS_SCHEMA}","generated_at":"2026-12-15T12:00:00Z","tool":"zap","scan_kind":"active","target_ref":"http://127.0.0.1:8057","observations":[{{"id":"zap-1","title":"t","tool_id":"1","severity":"high","confidence":"high","request_excerpt":"{long_excerpt}"}}]}}"#
        );
        let err = parse(&text).expect_err("over-cap excerpts are rejected");
        assert!(err.to_string().contains("2000"));
        // scan_meta stays provenance-sized.
        let mut meta = serde_json::Map::new();
        for i in 0..(MAX_SCAN_META + 1) {
            meta.insert(format!("k{i}"), serde_json::Value::String("v".into()));
        }
        let text = serde_json::json!({
            "schema": FINDINGS_SCHEMA,
            "generated_at": "2026-12-15T12:00:00Z",
            "tool": "zap",
            "scan_kind": "active",
            "target_ref": "http://127.0.0.1:8057",
            "scan_meta": meta,
            "observations": [],
        });
        assert!(parse(&serde_json::to_string(&text).unwrap()).is_err());
    }

    #[test]
    fn oversize_scan_meta_record_is_typed_refusal_not_panic() {
        // Unhappy path (2026-12-19): this bound was an `assert!` in
        // the parser — attacker-shaped findings could panic the
        // ingest boundary instead of refusing typed.
        let text = serde_json::json!({
            "schema": FINDINGS_SCHEMA,
            "generated_at": "2026-12-15T12:00:00Z",
            "tool": "zap",
            "scan_kind": "active",
            "target_ref": "http://127.0.0.1:8057",
            "scan_meta": {"k": "x".repeat(16_384)},
            "observations": [],
        });
        let err = parse(&serde_json::to_string(&text).unwrap())
            .expect_err("oversize scan_meta record must refuse");
        assert!(err.to_string().contains("16384"), "{err}");
    }

    #[test]
    fn required_fields_are_required() {
        // A missing required observation field is a typed rejection;
        // optional fields stay optional.
        let missing_title = fixture(
            "zap",
            vec![
                serde_json::json!({"id": "zap-1", "tool_id": "1", "severity": "high", "confidence": "high"}),
            ],
        );
        assert!(parse(&missing_title).is_err());
        // The zap id rule ('zap-<pluginid>') is part of completeness.
        let complete = fixture(
            "zap",
            vec![
                serde_json::json!({"id": "zap-40018", "title": "SQL Injection", "tool_id": "40018", "severity": "high", "confidence": "high"}),
            ],
        );
        assert!(parse(&complete).is_ok());
    }

    fn native_fixture(scan_meta: serde_json::Value, obs: Vec<serde_json::Value>) -> String {
        serde_json::to_string(&serde_json::json!({
            "schema": FINDINGS_SCHEMA,
            "generated_at": "2026-12-18T07:00:00Z",
            "tool": "native",
            "scan_kind": "passive",
            "target_ref": "http://127.0.0.1:8857",
            "scan_meta": scan_meta,
            "observations": obs,
        }))
        .expect("fixture serializes")
    }

    #[test]
    fn native_tool_value_accepted_for_every_native_lane() {
        // The settled v1 extension: passive (pluginid join key),
        // template executor (template-id join key), and sqli detection
        // (technique join key) all parse under tool="native" with the
        // producer pin present.
        let text = native_fixture(
            serde_json::json!({"producer": "mitred-native 0.1.0"}),
            vec![
                serde_json::json!({"id": "native-csp-missing", "title": "CSP Header Not Set", "tool_id": "10038", "severity": "medium", "confidence": "high", "cwe_id": "CWE-693", "capec_id": "CAPEC-63"}),
                serde_json::json!({"id": "native-nuclei-crlf-injection-generic", "title": "CRLF - Injection Detection", "tool_id": "crlf-injection-generic", "template_id": "crlf-injection-generic", "severity": "low", "confidence": "medium"}),
                serde_json::json!({"id": "native-sqli-error-blind-title", "title": "Error-based SQLi", "tool_id": "error-blind", "severity": "high", "confidence": "medium", "cwe_id": "CWE-89", "capec_id": "CAPEC-66"}),
            ],
        );
        let doc = parse(&text).expect("native artifact parses");
        assert_eq!(doc.tool, FindingsTool::Native);
        assert_eq!(doc.observations.len(), 3);
        assert_invariants(&doc);
        // Empty native artifact (clean scan) is valid too.
        let empty = native_fixture(
            serde_json::json!({"producer": "mitred-native 0.1.0"}),
            vec![],
        );
        assert!(parse(&empty).is_ok());
    }

    #[test]
    fn native_without_producer_pin_fails_closed() {
        for meta in [serde_json::json!({}), serde_json::json!({"producer": "  "})] {
            let text = native_fixture(meta, vec![]);
            let err = parse(&text).expect_err("producer pin is required");
            assert!(err.to_string().contains("scan_meta.producer"), "{err}");
        }
    }

    #[test]
    fn native_impersonation_and_out_of_vocabulary_fail_closed() {
        let meta = serde_json::json!({"producer": "mitred-native 0.1.0"});
        for obs in [
            // Oracle-prefixed id under tool=native: impersonation.
            serde_json::json!({"id": "zap-10038", "title": "t", "tool_id": "10038", "severity": "medium", "confidence": "high"}),
            serde_json::json!({"id": "nuclei-git-config", "title": "t", "tool_id": "git-config", "template_id": "git-config", "severity": "medium", "confidence": "medium"}),
            // Technique the native subset cannot emit.
            serde_json::json!({"id": "native-sqli-union-title", "title": "t", "tool_id": "union", "severity": "high", "confidence": "high", "cwe_id": "CWE-89"}),
            // Free-form tool_id outside every lane vocabulary.
            serde_json::json!({"id": "native-mystery", "title": "t", "tool_id": "mystery-check", "severity": "low", "confidence": "low"}),
            // Template lane with mismatched template_id.
            serde_json::json!({"id": "native-nuclei-git-config", "title": "t", "tool_id": "git-config", "template_id": "other", "severity": "medium", "confidence": "medium"}),
        ] {
            let text = native_fixture(meta.clone(), vec![obs]);
            assert!(parse(&text).is_err(), "must fail closed: {text}");
        }
    }

    #[test]
    fn unknown_tool_values_fail_closed_naming_the_supported_set() {
        for bad in ["burp", "Native", "mitred-native", ""] {
            let text = serde_json::to_string(&serde_json::json!({
                "schema": FINDINGS_SCHEMA,
                "generated_at": "2026-12-18T07:00:00Z",
                "tool": bad,
                "scan_kind": "passive",
                "target_ref": "http://127.0.0.1:8857",
                "observations": [],
            }))
            .unwrap();
            let err = parse(&text).expect_err("unknown tool fails closed");
            let message = err.to_string();
            assert!(
                message.contains("native") && message.contains("aggregate"),
                "rejection names the supported set: {message}"
            );
        }
        // Every accepted value parses (empty observations, producer
        // pin supplied for native).
        for tool in V1_TOOLS {
            let text = serde_json::to_string(&serde_json::json!({
                "schema": FINDINGS_SCHEMA,
                "generated_at": "2026-12-18T07:00:00Z",
                "tool": tool,
                "scan_kind": "passive",
                "target_ref": "http://127.0.0.1:8857",
                "scan_meta": {"producer": "mitred-native 0.1.0"},
                "observations": [],
            }))
            .unwrap();
            let doc = parse(&text).unwrap_or_else(|e| panic!("{tool}: {e}"));
            assert_eq!(doc.tool.as_str(), tool);
        }
    }

    #[test]
    fn aggregate_routes_native_observations_and_rejects_unknown_prefixes() {
        let ok = fixture(
            "aggregate",
            vec![
                serde_json::json!({"id": "native-csp-missing", "title": "t", "tool_id": "10038", "severity": "medium", "confidence": "high"}),
                serde_json::json!({"id": "zap-40018", "title": "t", "tool_id": "40018", "severity": "high", "confidence": "high"}),
            ],
        );
        assert!(parse(&ok).is_ok());
        let bad = fixture(
            "aggregate",
            vec![
                serde_json::json!({"id": "burp-1", "title": "t", "tool_id": "1", "severity": "low", "confidence": "low"}),
            ],
        );
        assert!(parse(&bad).is_err());
    }

    #[test]
    fn kebab_matches_the_contract_id_rules() {
        assert_eq!(kebab("CVE-2021-3413"), "cve-2021-3413");
        assert_eq!(kebab("exposed-env-file"), "exposed-env-file");
        assert_eq!(kebab("My_Tool.name"), "my-tool-name");
        assert_eq!(kebab("  spaced  out  "), "spaced-out");
        assert_eq!(kebab("---trim---"), "trim");
        assert_eq!(
            kebab("boolean-blind"),
            "boolean-blind",
            "already-kebab ids pass through"
        );
    }

    #[test]
    fn the_config_contract_row_matches_the_constants() {
        let config: mitred_config::Config =
            toml::from_str(MITRED_TOML).expect("mitred.toml parses");
        let row = &config.contracts.scanning;
        assert_eq!(row.schema, FINDINGS_SCHEMA);
        assert_eq!(row.tools, V1_TOOLS.to_vec());
        assert_eq!(row.scan_kinds, V1_SCAN_KINDS.to_vec());
        assert_eq!(row.severities, V1_SEVERITIES.to_vec());
        assert_eq!(row.confidences, V1_CONFIDENCES.to_vec());
        assert_eq!(row.max_request_excerpt as usize, MAX_REQUEST_EXCERPT);
        // The fixture rows name the committed fixtures — and those
        // files exist (include_str! proves the exact paths).
        assert_eq!(row.fixtures.len(), 7);
        assert!(
            row.fixtures
                .contains(&"fixtures/scanning/findings-zap.json".to_string())
        );
        let _ = (
            ZAP_FIXTURE,
            NUCLEI_FIXTURE,
            SQLMAP_FIXTURE,
            NATIVE_FIXTURE,
            BASELINE_FIXTURE,
            INVALID_FIXTURE,
            include_str!("../../../fixtures/scanning/findings-loop.json"),
            include_str!("../../../fixtures/scanning/interchange-scan-surfaces.json"),
        );
    }

    #[test]
    fn exploit_gate_holds_its_contract() {
        let observed = Observation {
            id: "zap-40018".into(),
            title: "SQL Injection".into(),
            tool_id: "40018".into(),
            severity: Severity::High,
            confidence: Confidence::Medium,
            cwe_id: Some("CWE-89".into()),
            capec_id: None,
            attack_ids: vec![],
            atlas_ids: vec![],
            template_id: None,
            request_excerpt: Some("http://127.0.0.1:8057/items/blog_posts GET title".into()),
            remediation_ref: None,
        };
        // Active + high severity but MEDIUM confidence → not qualified.
        assert!(!is_exploit_qualified(&observed, ScanKind::Active));
        let confident = Observation {
            confidence: Confidence::High,
            ..observed.clone()
        };
        assert!(is_exploit_qualified(&confident, ScanKind::Active));
        // No request evidence → still not qualified.
        let no_evidence = Observation {
            request_excerpt: None,
            ..confident.clone()
        };
        assert!(!is_exploit_qualified(&no_evidence, ScanKind::Active));
        // Active posture only — passive never exploits.
        assert!(!is_exploit_qualified(&confident, ScanKind::Passive));
        assert_eq!(Severity::Unknown.as_consumer_label(), None);
        assert_eq!(Severity::Info.as_consumer_label(), Some("informational"));
    }

    #[test]
    fn the_exploit_gate_severity_floor_is_explicit() {
        // REGRESSION (severity-ordering inversion): the derived
        // declare-order ladder ranked critical SMALLEST, so the gate's
        // `>= high` floor let info/unknown/medium qualify while the
        // critical findings it exists for did not. The explicit
        // `Severity::rank` ladder fixes the direction — pinned here.
        // Critical qualifies (it never did under the inverted order).
        assert!(Severity::Critical.meets_or_exceeds(Severity::High));
        assert!(Severity::High.meets_or_exceeds(Severity::High));
        // Everything strictly below high never qualifies — info and
        // unknown (the inverted order's false positives) included.
        for below in [
            Severity::Medium,
            Severity::Low,
            Severity::Info,
            Severity::Unknown,
        ] {
            assert!(
                !below.meets_or_exceeds(Severity::High),
                "{below:?} must not qualify the exploit gate"
            );
        }
        // The ladder itself is explicit: unknown < info < low <
        // medium < high < critical (adjacent pairs only — the total
        // order follows).
        let ladder = [
            Severity::Unknown,
            Severity::Info,
            Severity::Low,
            Severity::Medium,
            Severity::High,
            Severity::Critical,
        ];
        for pair in ladder.windows(2) {
            assert!(
                pair[0] < pair[1],
                "{:?} must rank below {:?}",
                pair[0],
                pair[1]
            );
        }
        assert_eq!(Severity::Critical.max(Severity::Info), Severity::Critical);
    }

    #[test]
    fn atlas_ids_parse_when_present_and_default_empty_when_absent() {
        // Present: validated and carried verbatim (nuclei route — ZAP
        // emits neither ATT&CK nor ATLAS and rejects both).
        let with = fixture(
            "nuclei",
            vec![serde_json::json!({
                "id": "nuclei-ai-endpoint", "title": "LLM endpoint exposed",
                "tool_id": "ai-endpoint", "template_id": "ai-endpoint",
                "severity": "high", "confidence": "high",
                "atlas_ids": ["AML.T0051", "AML.T0051.000"]
            })],
        );
        let doc = parse(&with).expect("atlas_ids parse");
        assert_eq!(
            doc.observations[0].atlas_ids,
            vec!["AML.T0051".to_string(), "AML.T0051.000".to_string()]
        );
        assert_invariants(&doc);
        // Absent: backward compatible — empty, and reserialization
        // omits the field (pre-extension producers see no new key).
        let without = fixture(
            "nuclei",
            vec![serde_json::json!({
                "id": "nuclei-ai-endpoint", "title": "LLM endpoint exposed",
                "tool_id": "ai-endpoint", "template_id": "ai-endpoint",
                "severity": "high", "confidence": "high"
            })],
        );
        let doc = parse(&without).expect("absent atlas_ids parse");
        assert!(doc.observations[0].atlas_ids.is_empty());
        let text = serde_json::to_string(&doc).expect("reserialize");
        assert!(
            !text.contains("atlas_ids"),
            "empty atlas_ids omitted: {text}"
        );
        assert_invariants(&doc);
    }

    #[test]
    fn malformed_atlas_ids_are_rejected_typed() {
        for bad in [
            "AML.T51",
            "AML.T0051.00",
            "T0051",
            "aml.t0051",
            "AML.TA0051",
            "AML.T0051.0000",
        ] {
            let text = fixture(
                "nuclei",
                vec![serde_json::json!({
                    "id": "nuclei-ai-endpoint", "title": "t",
                    "tool_id": "ai-endpoint", "template_id": "ai-endpoint",
                    "severity": "high", "confidence": "high",
                    "atlas_ids": [bad]
                })],
            );
            let err = parse(&text).expect_err("malformed atlas id rejected");
            assert!(
                err.to_string().contains("malformed atlas id") && err.to_string().contains(bad),
                "typed rejection names the offender: {err}"
            );
        }
        // The strict unknown-field policy is unchanged by the
        // extension: any other new field is still rejected.
        let unknown = fixture(
            "nuclei",
            vec![serde_json::json!({
                "id": "nuclei-ai-endpoint", "title": "t",
                "tool_id": "ai-endpoint", "template_id": "ai-endpoint",
                "severity": "high", "confidence": "high",
                "atlas_idz": ["AML.T0051"]
            })],
        );
        assert!(parse(&unknown).is_err(), "unknown fields stay rejected");
        // ZAP does not emit ATLAS (same rule as ATT&CK).
        let zap = fixture(
            "zap",
            vec![serde_json::json!({
                "id": "zap-40018", "title": "t", "tool_id": "40018",
                "severity": "high", "confidence": "high",
                "atlas_ids": ["AML.T0051"]
            })],
        );
        let err = parse(&zap).expect_err("zap atlas_ids rejected");
        assert!(err.to_string().contains("ZAP does not emit ATLAS"), "{err}");
    }

    mod proptests {
        use super::*;
        use proptest::prelude::*;

        /// Char count of the committed zap fixture (the mutation
        /// strategy bounds).
        fn chars() -> usize {
            ZAP_FIXTURE.chars().count()
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(512))]

            /// The trust boundary holds for ARBITRARY input: parse is
            /// total (Ok xor Err, never a panic), deterministic, and
            /// every Ok result carries the v1 invariants.
            #[test]
            fn parse_is_total_and_deterministic(
                bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..=256)
            ) {
                let text = String::from_utf8_lossy(&bytes).into_owned();
                let first = parse(&text);
                let second = parse(&text);
                assert_eq!(
                    first.is_ok(),
                    second.is_ok(),
                    "parse is deterministic on its Ok/Err verdict"
                );
                if let Ok(doc) = first {
                    assert_invariants(&doc);
                }
            }

            /// Mutations of a known-good fixture (deleting a char
            /// range, swapping a char, truncating) never panic the
            /// parser and never smuggle a broken document through.
            #[test]
            fn fixture_mutations_never_panic(
                strategy in (0usize..3, 0usize..chars()).prop_map(|(kind, ix)| {
                    // One mapped strategy → one closure type: the
                    // mutation kind picks the shape, `ix` picks the
                    // position.
                    match kind {
                        0 => (ix, chars(), None),        // truncate at ix
                        1 => (ix, 1usize, Some('x')),    // swap a char
                        _ => (ix, 3usize, None),         // delete a range
                    }
                })
            ) {
                let source: Vec<char> = ZAP_FIXTURE.chars().collect();
                let (start, len, replacement) = strategy;
                let start = start.min(source.len().saturating_sub(1));
                let keep_end = (start + len).min(source.len());
                let mut text: String = source[..start].iter().collect();
                if let Some(ch) = replacement {
                    text.push(ch);
                }
                text.extend(source[keep_end..].iter());
                match parse(&text) {
                    Ok(doc) => assert_invariants(&doc),
                    Err(_) => return Ok(()),
                }
            }
        }
    }
}
