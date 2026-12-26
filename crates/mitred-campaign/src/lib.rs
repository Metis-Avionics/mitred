//! mitred-campaign — the adversarial dogfood campaign runner.
//!
//! Why this crate exists (2026-12-18 campaign): the finishing programme
//! landed the machinery (live quad graph, native scanners, intel,
//! verification, Bayesian eval, GNN, complexity) as standalone crates,
//! but nothing *ran* them together against a real target: the CLI's
//! `enumerate`/`graph`/`analyse`/`scan` stages are still scaffold and
//! the new crates had no CLI wiring. This runner is the smallest honest
//! integration: one deterministic pass over an authorised local repo
//! plus an optional loopback fixture, producing substantiated artifacts.
//!
//! Guardrails, fail-closed wholesale:
//! - Target repo must be an existing local directory the operator named;
//!   enumeration is read-only, symlink-non-following, size/count capped,
//!   and skips `target/` + `.git/`.
//! - HTTP probing goes only through `mitred-native`'s loopback-IP-literal
//!   target type. Hostnames (incl. `localhost`), public IPs and https are
//!   refused by that type before any socket opens.
//! - Validation P0 wiring: a candidate becomes a validated finding
//!   only through `promote_validated` over a caller-supplied
//!   [`ValidationInput`] (CandidateRecord + FindingPolicy). No input,
//!   no promotion and no scoring — recorded per candidate in
//!   validation.json with named refusals; suppression is always
//!   refused. Approval/registration cannot waive the gate.
//! - Candidates are never verified here by assertion: register rows and
//!   scanner observations enter the Bayesian loop as hypotheses; the
//!   verification layer judges only recorded captures (the GRC first
//!   case) and otherwise reports Inconclusive/absent. Intel runs against
//!   an explicitly empty snapshot unless the caller supplies intel
//!   files fetched at the edge (`intel_inputs` / CLI `--intel
//!   kind=path`): the runner itself never fetches, absence from an
//!   empty base is labelled never evidence, and unanchored CWE/product
//!   matches are capped below known-exploit precedence by
//!   `mitred-intel` (campaign §4) and mapped to eval `PossibleMatch`,
//!   never to a known-exploit prior. The posterior uses mitred-eval's
//!   intel constants only; the intel delta is recorded in intel.json
//!   for calibration comparison and is NOT also applied (no
//!   double-counting of one signal under two UNCALIBRATED tables).
//! - ZAP/Nuclei/sqlmap/QUIC/GPU lanes are recorded closures, not faked.
//!   The native subset is the scanner of record for this runner.
//! - Deterministic: sorted walks, caller-supplied `recorded_at`, seeded
//!   GNN (seed 42), no clock/RNG reads. Same inputs ⇒ byte-equal outputs
//!   (loopback response bodies are hashed, never embedded raw).

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use mitred_live::{LiveGraph, QuadBatch, QuadInput, SourceGraph, TermInput};
use mitred_verify::pipeline_rules::CandidateRecord;
use mitred_verify::validation::{
    FindingPolicy, PolicyTrustStore, ValidationRefusal, promote_validated,
};

/// Hard caps so a hostile/huge tree cannot turn enumeration into a DoS.
pub const MAX_FILES: usize = 20_000;
pub const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
pub const MAX_ROUTES: usize = 512;
/// Fixed GNN seed (campaign determinism; recorded in every artifact).
pub const GNN_SEED: u64 = 42;

/// Which `mitred-intel` parser a caller-supplied intel file uses.
/// The runner reads local files only; fetching feeds at the edge
/// (with provenance) is the caller's job — no network here, and no
/// live data is faked when no file is supplied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntelInputKind {
    Kev,
    Nvd,
    Osv,
    ExploitDb,
}

impl IntelInputKind {
    pub fn as_str(self) -> &'static str {
        match self {
            IntelInputKind::Kev => "kev",
            IntelInputKind::Nvd => "nvd",
            IntelInputKind::Osv => "osv",
            IntelInputKind::ExploitDb => "exploitdb",
        }
    }
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "kev" | "cisa-kev" => Ok(IntelInputKind::Kev),
            "nvd" => Ok(IntelInputKind::Nvd),
            "osv" => Ok(IntelInputKind::Osv),
            "exploitdb" | "exploit-db" | "edb" => Ok(IntelInputKind::ExploitDb),
            other => err(format!(
                "unknown intel kind {other:?}: expected kev|nvd|osv|exploitdb"
            )),
        }
    }
}

/// One caller-supplied intel document on disk.
#[derive(Debug, Clone)]
pub struct IntelInput {
    pub kind: IntelInputKind,
    pub path: PathBuf,
    /// Provenance origin label; defaults to
    /// `caller-supplied-file:<kind>:<path>` so artifacts never claim
    /// a live fetch the runner did not perform. Callers who fetched
    /// at the edge should pass the real origin (URL + fetch note).
    pub origin_label: Option<String>,
}

impl IntelInput {
    /// Parse a CLI spec `kind=path` (path may contain `=`).
    pub fn parse_spec(spec: &str) -> Result<Self, String> {
        let (kind, path) = spec
            .split_once('=')
            .ok_or_else(|| format!("intel spec {spec:?} must be kind=path"))?;
        if path.trim().is_empty() {
            return err(format!("intel spec {spec:?} has an empty path"));
        }
        Ok(IntelInput {
            kind: IntelInputKind::parse(kind)?,
            path: PathBuf::from(path),
            origin_label: None,
        })
    }
}

/// Caller-supplied validation evidence for one candidate: the
/// pipeline CandidateRecord plus its FindingPolicy. The campaign
/// promotes only through `promote_validated` over this pair; absent
/// input means promotion and scoring stay blocked, never assumed.
#[derive(Debug, Clone)]
pub struct ValidationInput {
    pub candidate: CandidateRecord,
    pub policy: FindingPolicy,
}

#[derive(Debug, Clone)]
pub struct CampaignConfig {
    pub target_repo: PathBuf,
    pub interchange_path: Option<PathBuf>,
    pub findings_path: Option<PathBuf>,
    pub catalog_path: Option<PathBuf>,
    /// Caller-supplied intel files (fetched at the edge). Empty ⇒
    /// explicitly empty snapshot, labelled in closures.
    pub intel_inputs: Vec<IntelInput>,
    /// Product term anchoring candidate CWE queries to the target
    /// product. `None` ⇒ CWE-only (cross-product, capped) queries;
    /// candidates with neither CWE nor product are NotChecked.
    pub intel_product: Option<String>,
    /// `http://127.0.0.1:<port>` origin only; validated by mitred-native.
    pub loopback_origin: Option<String>,
    /// GET paths for passive capture (bounded, origin-form).
    pub probe_paths: Vec<String>,
    /// Path template with one `{value}` for sqli/reflected/redirect probes.
    pub param_template: Option<String>,
    pub recorded_at: String,
    pub out_dir: PathBuf,
    /// Validation evidence per candidate id (see [`ValidationInput`]).
    /// Empty ⇒ every candidate stays candidate-unverified with
    /// promotion/scoring blocked and the refusal recorded.
    pub validation_inputs: Vec<ValidationInput>,
    /// Host-pinned FindingPolicy trust store. `None` trusts nobody:
    /// every policy (signed or unsigned) blocks promotion/scoring,
    /// named in validation.json. No implicit signer is generated.
    pub policy_trust: Option<std::sync::Arc<PolicyTrustStore>>,
}

impl Default for CampaignConfig {
    fn default() -> Self {
        Self {
            target_repo: PathBuf::new(),
            interchange_path: None,
            findings_path: None,
            catalog_path: None,
            intel_inputs: Vec::new(),
            intel_product: None,
            loopback_origin: None,
            probe_paths: vec![
                "/server/ping".into(),
                "/server/info".into(),
                "/server/health".into(),
                "/items/blog_posts".into(),
                "/".into(),
            ],
            param_template: None,
            recorded_at: String::new(),
            out_dir: PathBuf::new(),
            validation_inputs: Vec::new(),
            policy_trust: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Enumeration {
    pub target_repo: String,
    pub files_walked: usize,
    pub files_by_extension: BTreeMap<String, usize>,
    pub rust_files: usize,
    pub rust_lines: usize,
    pub crates: Vec<String>,
    pub routes: Vec<RouteHit>,
    pub capability_seam_files: Vec<String>,
    pub marker_counts: BTreeMap<String, usize>,
    pub skipped_dirs: Vec<String>,
    #[serde(default)]
    pub skipped_symlinks: Vec<String>,
    pub oversized_files_skipped: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct RouteHit {
    pub path: String,
    pub file: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Candidate {
    pub id: String,
    pub title: String,
    pub source: String,
    pub severity: String,
    pub confidence: String,
    pub cwe_id: Option<String>,
    pub capec_id: Option<String>,
    pub attack_ids: Vec<String>,
    pub atlas_ids: Vec<String>,
    pub status: String, // always "candidate-unverified" unless verification settles it
    pub intel_verdict: String,
    pub intel_match_basis: String,
    pub intel_rationale: String,
    pub prior: f64,
    pub posterior: f64,
    pub eval_verdict: String,
    pub novelty_flag: bool,
    /// FindingPolicy validation status: `validated-finding` only when
    /// `promote_validated` passed; otherwise the named block.
    #[serde(default)]
    pub validation_status: String,
    /// Scoring is allowed only for a validated finding whose policy
    /// still permits it at `recorded_at`.
    #[serde(default)]
    pub scoring_allowed: bool,
    /// Always false. Serialised so consumers cannot miss it.
    #[serde(default)]
    pub suppression_allowed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CampaignSummary {
    pub recorded_at: String,
    pub target_repo: String,
    pub loopback_origin: Option<String>,
    pub enumeration_files: usize,
    pub crates: usize,
    pub routes: usize,
    pub interchange_nodes: usize,
    pub interchange_edges: usize,
    pub register_observations: usize,
    pub native_observations: usize,
    /// Native-lane errors recorded in native-scan.json. Non-zero
    /// means the scan did not complete cleanly; callers must not
    /// present the run as green.
    #[serde(default)]
    pub native_errors: usize,
    pub candidates: usize,
    pub quad_count: usize,
    pub sparql_candidate_rows: usize,
    pub gnn_proposals: usize,
    pub complexity_nodes: u64,
    pub complexity_edges: u64,
    pub verification_outcome: String,
    pub intel_snapshot_records: usize,
    pub intel_snapshot_provenances: usize,
    pub intel_product: Option<String>,
    /// Candidates promoted through FindingPolicy validation.
    #[serde(default)]
    pub validated_findings: usize,
    /// Candidates whose promotion/scoring stayed blocked, with named
    /// refusals in validation.json.
    #[serde(default)]
    pub validation_blocked: usize,
    pub closures: Vec<String>,
    pub artifacts: Vec<String>,
}

fn err<T>(m: impl Into<String>) -> Result<T, String> {
    Err(m.into())
}

fn slug(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_matches('-').to_string()
}

fn iri(kind: &str, id: &str) -> String {
    format!("urn:mitred:{kind}:{}", slug(id))
}

/// Read-only deterministic enumeration of an authorised local repo.
pub fn enumerate_repo(root: &Path) -> Result<Enumeration, String> {
    if !root.is_dir() {
        return err(format!(
            "target repo {} is not an existing directory — refusing (fail-closed)",
            root.display()
        ));
    }
    let mut en = Enumeration {
        target_repo: root.display().to_string(),
        ..Default::default()
    };
    let markers = [
        "TODO",
        "unimplemented!",
        "todo!",
        "NotImplemented",
        "default-DENY",
        "default deny",
        "fail-closed",
        "fail closed",
    ];
    for m in markers {
        en.marker_counts.insert(m.to_string(), 0);
    }
    let mut stack = vec![root.to_path_buf()];
    let mut files: Vec<PathBuf> = Vec::new();
    while let Some(dir) = stack.pop() {
        let mut entries: Vec<_> = Vec::new();
        for entry in
            std::fs::read_dir(&dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?
        {
            // A dropped entry is a silently incomplete
            // enumeration; refuse by name instead.
            entries.push(entry.map_err(|e| format!("dir entry under {}: {e}", dir.display()))?);
        }
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let ft = e.file_type().map_err(|x| x.to_string())?;
            if ft.is_symlink() {
                // Never follow symlinks out of the authorised
                // tree — and record the skip, never silent.
                en.skipped_symlinks.push(
                    e.path()
                        .strip_prefix(root)
                        .unwrap_or(&e.path())
                        .display()
                        .to_string(),
                );
                continue;
            }
            let name = e.file_name().to_string_lossy().to_string();
            if ft.is_dir() {
                if name == "target" || name == ".git" || name == "node_modules" {
                    en.skipped_dirs.push(
                        e.path()
                            .strip_prefix(root)
                            .unwrap_or(&e.path())
                            .display()
                            .to_string(),
                    );
                    continue;
                }
                stack.push(e.path());
            } else if ft.is_file() {
                files.push(e.path());
                if files.len() > MAX_FILES {
                    return err(format!("enumeration cap exceeded: >{MAX_FILES} files"));
                }
            }
        }
    }
    files.sort();
    let mut routes = BTreeSet::new();
    for f in &files {
        let rel = f
            .strip_prefix(root)
            .unwrap_or(f)
            .display()
            .to_string()
            .replace('\\', "/");
        en.files_walked += 1;
        let ext = f
            .extension()
            .map(|e| e.to_string_lossy().to_lowercase())
            .unwrap_or_else(|| "<none>".into());
        *en.files_by_extension.entry(ext.clone()).or_default() += 1;
        if rel.starts_with("crates/")
            && rel.ends_with("/Cargo.toml")
            && let Some(c) = rel.split('/').nth(1)
        {
            en.crates.push(c.to_string());
        }
        let lower = rel.to_lowercase();
        if ["capability", "permissions", "policy", "scope", "auth"]
            .iter()
            .any(|k| lower.contains(k))
            && ext == "rs"
        {
            en.capability_seam_files.push(rel.clone());
        }
        let meta = std::fs::metadata(f).map_err(|e| e.to_string())?;
        if meta.len() > MAX_FILE_BYTES {
            en.oversized_files_skipped += 1;
            continue;
        }
        if ext != "rs" && ext != "toml" && ext != "md" {
            continue;
        }
        // Unreadable / non-UTF8 source is refused, never skipped:
        // a skipped file's routes and markers would vanish from
        // the enumeration while the run still reads complete.
        let text = std::fs::read_to_string(f)
            .map_err(|e| format!("cannot read enumerated file {}: {e}", f.display()))?;
        if ext == "rs" {
            en.rust_files += 1;
            en.rust_lines += text.lines().count();
            // Route literals: multiline `.route(\n "/items/{collection}", …)`
            // is the directus-rs shape — a line-local scan missed the items
            // routes entirely (campaign FN, 2026-12-18). Scan the
            // non-test, non-doc-comment text for the call, then take the
            // first quoted literal after it (bounded window).
            let code = text.split("#[cfg(test)]").next().unwrap_or("");
            let code: String = code
                .lines()
                .filter(|l| {
                    let s = l.trim_start();
                    !s.starts_with("//!") && !s.starts_with("///")
                })
                .collect::<Vec<_>>()
                .join("\n");
            for pat in [".route(", ".nest(", ".nest_service(", "#[route("] {
                let mut rest = code.as_str();
                while let Some(i) = rest.find(pat) {
                    let after = &rest[i + pat.len()..];
                    let window = &after[..after.len().min(200)];
                    if let Some(q) = window.find('"')
                        && let Some(j) = window[q + 1..].find('"')
                    {
                        let path = &window[q + 1..q + 1 + j];
                        if path.starts_with('/') {
                            routes.insert(RouteHit {
                                path: path.to_string(),
                                file: rel.clone(),
                            });
                        }
                    }
                    rest = after;
                }
            }
        }
        for m in markers {
            *en.marker_counts.get_mut(m).unwrap() += text.matches(m).count();
        }
    }
    en.crates.sort();
    en.crates.dedup();
    en.capability_seam_files.sort();
    en.skipped_dirs.sort();
    en.skipped_symlinks.sort();
    if routes.len() > MAX_ROUTES {
        return err(format!(
            "route cap exceeded: {} routes > {MAX_ROUTES} (refusing silent truncation)",
            routes.len()
        ));
    }
    en.routes = routes.into_iter().collect();
    Ok(en)
}

fn quad(s: String, p: &str, o: TermInput, g: SourceGraph) -> QuadInput {
    QuadInput::new(s, format!("urn:mitred:{p}"), o, g)
}
fn lit(s: impl Into<String>) -> TermInput {
    TermInput::literal(s.into())
}
fn irit(s: String) -> TermInput {
    TermInput::iri(s)
}

fn write_json<T: Serialize>(dir: &Path, name: &str, v: &T) -> Result<(), String> {
    let text = serde_json::to_string_pretty(v).map_err(|e| e.to_string())?;
    std::fs::write(dir.join(name), text + "\n").map_err(|e| format!("write {name}: {e}"))
}
fn write_text(dir: &Path, name: &str, text: &str) -> Result<(), String> {
    std::fs::write(dir.join(name), text).map_err(|e| format!("write {name}: {e}"))
}

fn eval_severity(s: &str) -> mitred_eval::Severity {
    match s {
        "critical" => mitred_eval::Severity::Critical,
        "high" => mitred_eval::Severity::High,
        "medium" => mitred_eval::Severity::Medium,
        "low" => mitred_eval::Severity::Low,
        _ => mitred_eval::Severity::Info,
    }
}
fn eval_confidence(s: &str) -> mitred_eval::Confidence {
    match s {
        "high" => mitred_eval::Confidence::High,
        "medium" => mitred_eval::Confidence::Medium,
        _ => mitred_eval::Confidence::Low,
    }
}

/// Build the intel snapshot from caller-supplied files only. No
/// network, no faked live data: with no inputs the snapshot is
/// explicitly empty and the returned closure says so.
fn load_intel_snapshot(cfg: &CampaignConfig) -> Result<(mitred_intel::Snapshot, String), String> {
    if cfg.intel_inputs.is_empty() {
        return Ok((
            mitred_intel::Snapshot::from_ingests(vec![]),
            "Intel snapshot EMPTY by construction in this runner (no --intel files supplied, no live feed fetched): NoMatch against an empty base is labelled unknown, prior unchanged (eval NotChecked). Supply caller-fetched files via --intel kind=path to run live intel.".into(),
        ));
    }
    let mut ingests = Vec::new();
    for input in &cfg.intel_inputs {
        let bytes = std::fs::read(&input.path)
            .map_err(|e| format!("intel input {}: {e}", input.path.display()))?;
        let origin = input.origin_label.clone().unwrap_or_else(|| {
            format!(
                "caller-supplied-file:{}:{}",
                input.kind.as_str(),
                input.path.display()
            )
        });
        let ingest = match input.kind {
            IntelInputKind::Kev => mitred_intel::parse_kev(&bytes, &origin, &cfg.recorded_at),
            IntelInputKind::Nvd => mitred_intel::parse_nvd(&bytes, &origin, &cfg.recorded_at),
            IntelInputKind::Osv => mitred_intel::parse_osv(&bytes, &origin, &cfg.recorded_at),
            IntelInputKind::ExploitDb => {
                mitred_intel::parse_exploitdb(&bytes, &origin, &cfg.recorded_at)
            }
        }
        .map_err(|e| {
            format!(
                "intel input {} ({}): {e}",
                input.path.display(),
                input.kind.as_str()
            )
        })?;
        ingests.push(ingest);
    }
    let snapshot = mitred_intel::Snapshot::from_ingests(ingests);
    let note = if snapshot.records.is_empty() {
        format!(
            "Intel inputs supplied ({} file(s)) but yielded 0 records ({} skipped): treated as an empty evidence base, prior unchanged (eval NotChecked), never as NoMatch evidence.",
            cfg.intel_inputs.len(),
            snapshot.skipped.len()
        )
    } else {
        format!(
            "Intel snapshot caller-supplied: {} record(s) from {} file(s)/ingest(s), {} skipped; runner fetched nothing. Match/absence scope is exactly those ingests (see intel.json rationales for provenance). Unanchored CWE/product matches are capped below known-exploit precedence; eval posterior uses mitred-eval intel constants only, intel delta recorded not double-applied.",
            snapshot.records.len(),
            snapshot.provenances.len(),
            snapshot.skipped.len()
        )
    };
    Ok((snapshot, note))
}

/// Map an intel assessment into eval terms without re-inflating
/// capped signals: unanchored (class-only/product-only) KnownVuln
/// is `PossibleMatch`, never `KnownVulnerability`/`KnownExploited`.
/// Anchored ExploitAvailable has no eval variant and maps to
/// `KnownVulnerability` (understates, fail-closed direction).
fn eval_intel_verdict(
    snapshot_empty: bool,
    assessment: &mitred_intel::IntelAssessment,
) -> mitred_eval::IntelVerdict {
    use mitred_intel::{IntelVerdict as Iv, MatchBasis};
    if snapshot_empty {
        return mitred_eval::IntelVerdict::NotChecked;
    }
    match (assessment.verdict, assessment.match_basis) {
        (Iv::NoMatch, _) => mitred_eval::IntelVerdict::NoMatch,
        (Iv::KnownExploited, Some(b)) if b.is_anchored() => {
            mitred_eval::IntelVerdict::KnownExploited
        }
        (
            Iv::ExploitAvailable | Iv::KnownVuln,
            Some(MatchBasis::ExactCve | MatchBasis::ProductAndClass),
        ) => mitred_eval::IntelVerdict::KnownVulnerability,
        // Capped/unanchored signal (or a basis-less positive, which
        // lookup cannot produce): possible match only.
        _ => mitred_eval::IntelVerdict::PossibleMatch,
    }
}

/// Run the whole campaign and write artifacts into `cfg.out_dir`.
pub fn run_campaign(cfg: &CampaignConfig) -> Result<CampaignSummary, String> {
    if cfg.recorded_at.trim().is_empty() {
        return err("recorded_at must be supplied (determinism: no clock reads)");
    }
    if cfg.out_dir.as_os_str().is_empty() {
        return err("out_dir must be supplied");
    }
    // Artifacts inside the target tree would pollute enumeration and
    // break determinism on re-run: refuse fail-closed.
    let target_abs = std::path::absolute(&cfg.target_repo).map_err(|e| e.to_string())?;
    let out_abs = std::path::absolute(&cfg.out_dir).map_err(|e| e.to_string())?;
    if out_abs.starts_with(&target_abs) {
        return err("out_dir inside target_repo refused: artifacts would pollute enumeration");
    }
    let en = enumerate_repo(&cfg.target_repo)?;
    std::fs::create_dir_all(&cfg.out_dir).map_err(|e| e.to_string())?;
    let mut closures: Vec<String> = vec![
        "ZAP lane CLOSED in this runner: no ZAP binary/image invoked; native passive subset is the recorded substitute, oracle agreement unmeasured here.".into(),
        "Nuclei lane CLOSED in this runner: no Nuclei binary/templates executed; native subset only.".into(),
        "sqlmap lane CLOSED in this runner: uv/sqlmap not invoked by the runner; native sqli detection heuristics only (detection, no extraction).".into(),
        "QUIC/GPU lanes CLOSED: not exercised; no claim made.".into(),
        "Live oracle (Node Directus) NOT contacted: verification judges recorded captures only; historical privilege candidate stays Inconclusive without a pre-fix port capture.".into(),
        "ATLAS mapping is catalog-presence + AI-surface heuristic only (agents/mcp crates); no ATLAS technique is claimed observed.".into(),
    ];

    // ── interchange + framework mapping ──────────────────────────────
    let (catalog, catalog_label) = match &cfg.catalog_path {
        Some(p) => {
            let text = std::fs::read_to_string(p).map_err(|e| e.to_string())?;
            let c: mitred_ingest::catalog::OntologyCatalog =
                serde_json::from_str(&text).map_err(|e| format!("catalog snapshot: {e}"))?;
            (c, format!("catalog snapshot {}", p.display()))
        }
        None => {
            let (c, _stats) = mitred_ingest::load_sample_catalog().map_err(|e| e.to_string())?;
            closures.push("Framework catalog is the embedded SAMPLE corpus (not full ATT&CK/D3FEND bundles): unknown framework ids are recorded unknown, never invented.".into());
            (c, "embedded sample catalog".to_string())
        }
    };
    let mut interchange_nodes = 0usize;
    let mut interchange_edges = 0usize;
    let mut mapping_json = serde_json::json!({"catalog": catalog_label, "surfaces": []});
    let mut surface_quads: Vec<QuadInput> = Vec::new();
    if let Some(p) = &cfg.interchange_path {
        let text = std::fs::read_to_string(p).map_err(|e| e.to_string())?;
        let doc = mitred_matchgorithm::interchange::parse(&text).map_err(|e| e.to_string())?;
        mitred_matchgorithm::interchange::validate(
            &doc,
            &mitred_matchgorithm::interchange::ContractLimits::default(),
        )
        .map_err(|e| e.to_string())?;
        interchange_nodes = doc.nodes.len();
        interchange_edges = doc.edges.len();
        let mapped = mitred_matchgorithm::mapping::map_surfaces(&doc, &catalog, &BTreeMap::new());
        mapping_json = serde_json::json!({
            "catalog": catalog_label,
            "catalog_counts": {
                "attack_techniques": catalog.techniques.len(),
                "d3fend_defenses": catalog.defenses.len(),
                "capec_patterns": catalog.patterns.len(),
                "cwe_weaknesses": catalog.weaknesses.len(),
                "atlas_techniques": catalog.atlas_techniques.len(),
            },
            "assignment_cost": mapped.assignment_cost,
            "unmapped_techniques": mapped.unmapped_techniques,
            "surfaces": mapped.surfaces,
            "atlas_techniques_in_catalog": catalog.atlas_techniques.iter().map(|t| &t.id).collect::<Vec<_>>(),
            "atlas_note": "presence in catalog only; no ATLAS technique claimed observed on this target",
        });
        for n in &doc.nodes {
            let s = iri("surface", &n.id);
            surface_quads.push(QuadInput::new(
                s.clone(),
                "http://www.w3.org/1999/02/22-rdf-syntax-ns#type",
                irit(iri("kind", n.kind.as_str())),
                SourceGraph::Database,
            ));
            surface_quads.push(quad(
                s.clone(),
                "kind",
                lit(n.kind.as_str()),
                SourceGraph::Database,
            ));
            surface_quads.push(quad(
                s.clone(),
                "label",
                lit(n.label.clone()),
                SourceGraph::Database,
            ));
            surface_quads.push(quad(s, "status", lit("enumerated"), SourceGraph::Database));
        }
        for e in &doc.edges {
            surface_quads.push(quad(
                iri("surface", &e.from),
                e.kind.as_str(),
                irit(iri("surface", &e.to)),
                SourceGraph::Database,
            ));
        }
    } else {
        closures.push("No interchange supplied: schema/surface enumeration from interchange CLOSED for this run.".into());
    }

    // ── register findings (candidates) ───────────────────────────────
    #[derive(Clone)]
    struct RawCand {
        id: String,
        title: String,
        source: String,
        severity: String,
        confidence: String,
        cwe: Option<String>,
        capec: Option<String>,
        attack: Vec<String>,
        atlas: Vec<String>,
    }
    let mut raw: Vec<RawCand> = Vec::new();
    let mut register_observations = 0usize;
    if let Some(p) = &cfg.findings_path {
        let text = std::fs::read_to_string(p).map_err(|e| e.to_string())?;
        let doc = mitred_scanners::findings::parse(&text).map_err(|e| e.to_string())?;
        register_observations = doc.observations.len();
        for o in &doc.observations {
            raw.push(RawCand {
                id: o.id.clone(),
                title: o.title.clone(),
                source: format!("register:{}", p.display()),
                severity: o.severity.as_str().to_string(),
                confidence: o.confidence.as_str().to_string(),
                cwe: o.cwe_id.clone(),
                capec: o.capec_id.clone(),
                attack: o.attack_ids.clone(),
                atlas: o.atlas_ids.clone(),
            });
        }
    }

    // ── native loopback scan ─────────────────────────────────────────
    let mut native_json = serde_json::json!({"status": "closed-no-loopback-origin"});
    let mut native_observations = 0usize;
    let mut native_errors = 0usize;
    if cfg.probe_paths.len() > 16 {
        return err(format!(
            "probe_paths cap exceeded: {} > 16 (refusing silent truncation)",
            cfg.probe_paths.len()
        ));
    }
    if let Some(origin) = &cfg.loopback_origin {
        let target = mitred_native::http::LoopbackTarget::parse(origin)
            .map_err(|e| format!("loopback target refused: {e}"))?;
        let timeout = Duration::from_secs(5);
        let mut captures = Vec::new();
        let mut obs_all: Vec<mitred_native::Observation> = Vec::new();
        for path in &cfg.probe_paths {
            if !path.starts_with('/') || path.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return err(format!("probe path {path:?} refused"));
            }
            match mitred_native::http::send(
                &target,
                &mitred_native::http::Request::get(path.clone()),
                timeout,
            ) {
                Ok(resp) => {
                    let obs = mitred_native::passive::check_response(&resp);
                    captures.push(serde_json::json!({
                        "path": path, "status": resp.status,
                        "content_type": resp.header("content-type").unwrap_or(""),
                        "body_len": resp.body.len(),
                        "body_sha256": mitred_verify::sha256_hex(resp.body.as_bytes()),
                        "passive_observation_ids": obs.iter().map(|o| &o.id).collect::<Vec<_>>(),
                    }));
                    obs_all.extend(obs);
                }
                Err(e) => {
                    native_errors += 1;
                    captures.push(serde_json::json!({"path": path, "error": e.to_string()}));
                }
            }
        }
        let mut probes = serde_json::json!({});
        if let Some(tpl) = &cfg.param_template {
            let sqli = match mitred_native::sqli::detect(&target, tpl, "blog", timeout) {
                Ok(r) => {
                    if let Some(o) = r.observation("search") {
                        obs_all.push(o);
                    }
                    serde_json::json!({"verdict": r.verdict.as_str(), "technique": r.technique, "detail": r.detail, "probe_count": r.probes.len()})
                }
                Err(e) => {
                    native_errors += 1;
                    serde_json::json!({"error": e.to_string()})
                }
            };
            let refl = mitred_native::active::reflected_marker(
                &target,
                tpl,
                "mitred-campaign-marker",
                timeout,
            )
            .map(|r| {
                if let Some(o) = &r.observation {
                    obs_all.push(o.clone());
                }
                serde_json::json!({"verdict": r.verdict.as_str(), "detail": r.detail})
            })
            .inspect_err(|_| native_errors += 1)
            .unwrap_or_else(|e| serde_json::json!({"error": e.to_string()}));
            let redir = mitred_native::active::open_redirect(&target, tpl, timeout)
                .map(|r| {
                    if let Some(o) = &r.observation {
                        obs_all.push(o.clone());
                    }
                    serde_json::json!({"verdict": r.verdict.as_str(), "detail": r.detail})
                })
                .inspect_err(|_| native_errors += 1)
                .unwrap_or_else(|e| serde_json::json!({"error": e.to_string()}));
            probes = serde_json::json!({"param_template": tpl, "sqli": sqli, "reflected_marker": refl, "open_redirect": redir,
                "auth_wall_note": "anonymous probes: a 403 baseline means the param surface sits behind auth; not-observed here is NOT evidence of safety (FN risk recorded)"});
        }
        // Dedup observations by id (passive repeats across paths), keep first.
        let mut seen = BTreeSet::new();
        obs_all.retain(|o| seen.insert(o.id.clone()));
        native_observations = obs_all.len();
        for o in &obs_all {
            raw.push(RawCand {
                id: o.id.clone(),
                title: o.title.clone(),
                source: format!("native-loopback:{origin}"),
                severity: o.severity.as_str().to_string(),
                confidence: o.confidence.as_str().to_string(),
                cwe: o.cwe_id.clone(),
                capec: o.capec_id.clone(),
                attack: o.attack_ids.clone(),
                atlas: o.atlas_ids.clone(),
            });
        }
        if native_errors > 0 {
            closures.push(format!(
                "Native loopback scan recorded {native_errors} error(s): the scan did \
                 not complete cleanly; absence of observations on errored paths is \
                 not evidence of safety."
            ));
        }
        native_json = serde_json::json!({
            "status": if native_errors == 0 { "ran" } else { "ran-with-errors" },
            "native_errors": native_errors,
            "origin": origin, "captures": captures,
            "probes": probes, "observations": obs_all,
            "producer_note": "mitred-native observations; tool enum of findings/v1 not impersonated",
        });
    } else {
        closures.push(
            "Native loopback scan CLOSED for this run: no --loopback origin supplied.".into(),
        );
    }

    // ── intel (caller-supplied snapshot or labelled empty) + eval ───
    let (snapshot, intel_closure) = load_intel_snapshot(cfg)?;
    closures.push(intel_closure);
    let snapshot_empty = snapshot.records.is_empty();
    let mut log = mitred_eval::EvalLog::new();
    let mut candidates: Vec<Candidate> = Vec::new();
    let mut intel_rows = Vec::new();
    for c in &raw {
        // Anchor the candidate's CWE to the target product when both
        // are known: same-record product+CWE may carry precedence,
        // CWE-only/product-only are capped by mitred-intel.
        let query = mitred_intel::IntelQuery {
            cve_id: None,
            cwe_id: c.cwe.clone(),
            product: cfg.intel_product.clone(),
        };
        let (intel_verdict, intel_basis, intel_rationale, eval_intel) = if query.cwe_id.is_none()
            && query.product.is_none()
        {
            let rationale = "NotChecked: candidate carries no CWE and no intel product term is configured; no intel query was run (unknown labelled unknown).".to_string();
            intel_rows.push(serde_json::json!({
                "candidate": c.id, "verdict": "NotChecked",
                "match_basis": serde_json::Value::Null,
                "matched_record_ids": [], "basis_record_ids": [],
                "capped_record_ids": [], "exact_cve_match": false,
                "rationale": rationale,
                "probe_suggestion": "NoveltyExploration",
                "prior_delta_uncalibrated": 0.0, "novelty_weight": 1.0,
                "eval_intel_verdict": "NotChecked",
                "snapshot_records": snapshot.records.len(),
                "snapshot_provenances": snapshot.provenances.len(),
            }));
            (
                "NotChecked".to_string(),
                "none".to_string(),
                rationale,
                mitred_eval::IntelVerdict::NotChecked,
            )
        } else {
            let assessment = mitred_intel::lookup(&snapshot, &query).map_err(|e| e.to_string())?;
            let eval_intel = eval_intel_verdict(snapshot_empty, &assessment);
            let basis = assessment
                .match_basis
                .map(|b| b.as_str().to_string())
                .unwrap_or_else(|| "none".into());
            intel_rows.push(serde_json::json!({
                "candidate": c.id,
                "verdict": format!("{:?}", assessment.verdict),
                "match_basis": assessment.match_basis.map(|b| b.as_str()),
                "matched_record_ids": assessment.matched_record_ids,
                "basis_record_ids": assessment.basis_record_ids,
                "capped_record_ids": assessment.capped_record_ids,
                "exact_cve_match": assessment.exact_cve_match,
                "rationale": assessment.prior.rationale,
                "probe_suggestion": format!("{:?}", assessment.probe),
                "prior_delta_uncalibrated": assessment.prior.known_exploit_log_odds_delta,
                "novelty_weight": assessment.prior.novelty_weight,
                "eval_intel_verdict": format!("{eval_intel:?}"),
                "snapshot_records": snapshot.records.len(),
                "snapshot_provenances": snapshot.provenances.len(),
            }));
            (
                format!("{:?}", assessment.verdict),
                basis,
                assessment.prior.rationale.clone(),
                eval_intel,
            )
        };
        // Posterior authority is mitred-eval's intel constants via
        // eval_intel; the intel delta above is recorded, not also
        // applied (one signal, one table — campaign §4.4).
        let (hyp, prior_assessment) = mitred_eval::Hypothesis::from_prior_inputs(
            c.id.clone(),
            c.title.clone(),
            mitred_eval::PriorInputs {
                severity: eval_severity(&c.severity),
                confidence: eval_confidence(&c.confidence),
                intel: eval_intel,
                framework_mapped: c.cwe.is_some() || !c.attack.is_empty() || c.capec.is_some(),
            },
        )
        .map_err(|e| e.to_string())?;
        let prior = prior_assessment.prior.get();
        log.register(hyp).map_err(|e| e.to_string())?;
        // Scanner/register observation evidence (UNCALIBRATED suggested LLR).
        let ev = mitred_eval::EvidenceItem::with_suggested_llr(
            format!("{}:observation", c.id),
            c.id.clone(),
            mitred_eval::EvidenceKind::ScannerObservation {
                scanner: c.source.clone(),
                summary: c.title.clone(),
            },
            c.source.clone(),
            cfg.recorded_at.clone(),
        )
        .map_err(|e| e.to_string())?;
        log.record_evidence(ev).map_err(|e| e.to_string())?;
        let rec = log.state().record(&c.id).expect("registered");
        candidates.push(Candidate {
            id: c.id.clone(),
            title: c.title.clone(),
            source: c.source.clone(),
            severity: c.severity.clone(),
            confidence: c.confidence.clone(),
            cwe_id: c.cwe.clone(),
            capec_id: c.capec.clone(),
            attack_ids: c.attack.clone(),
            atlas_ids: c.atlas.clone(),
            status: "candidate-unverified".into(),
            intel_verdict,
            intel_match_basis: intel_basis,
            intel_rationale,
            prior,
            posterior: rec.posterior().get(),
            eval_verdict: format!("{:?}", rec.verdict()),
            novelty_flag: prior_assessment.novelty_flag,
            validation_status: "blocked-no-finding-policy".into(),
            scoring_allowed: false,
            suppression_allowed: false,
        });
    }
    candidates.sort_by(|a, b| a.id.cmp(&b.id));

    // ── validation P0: FindingPolicy promotion gate ─────────────────
    // No ValidationInput ⇒ no promotion, no scoring, refusal named.
    // With input, promote_validated arbitrates (forced provenance,
    // minimum-privilege and server-completion gates, pipeline rules,
    // suppression refused); labels stay separate in the policy record
    // echoed into validation.json.
    let mut validation_rows: Vec<serde_json::Value> = Vec::new();
    let mut validated_findings = 0usize;
    let mut validation_blocked = 0usize;
    for c in &mut candidates {
        let input = cfg
            .validation_inputs
            .iter()
            .find(|v| v.candidate.id == c.id);
        match input {
            None => {
                validation_blocked += 1;
                validation_rows.push(serde_json::json!({
                    "candidate": c.id,
                    "status": "blocked-no-finding-policy",
                    "scoring_allowed": false,
                    "suppression_allowed": false,
                    "refusals": [format!("{:?}", ValidationRefusal::FindingPolicyMissing)],
                }));
            }
            Some(v) => match cfg.policy_trust.as_deref().map_or_else(
                || Err(vec![ValidationRefusal::PolicySignerUntrusted]),
                |trust| promote_validated(&v.candidate, &v.policy, &cfg.recorded_at, trust),
            ) {
                Ok(validated) => {
                    validated_findings += 1;
                    c.status = "validated-finding".into();
                    c.validation_status = "validated-finding".into();
                    c.scoring_allowed = true;
                    c.suppression_allowed = false;
                    validation_rows.push(serde_json::json!({
                        "candidate": c.id,
                        "status": "validated-finding",
                        "scoring_allowed": true,
                        "suppression_allowed": false,
                        "policy_version": validated.policy_version,
                        "matrix_identity": validated.matrix.identity_key(),
                        "labels": v.policy.labels,
                    }));
                }
                Err(refusals) => {
                    validation_blocked += 1;
                    c.validation_status = "blocked-validation-refused".into();
                    c.scoring_allowed = false;
                    c.suppression_allowed = false;
                    validation_rows.push(serde_json::json!({
                        "candidate": c.id,
                        "status": "blocked-validation-refused",
                        "scoring_allowed": false,
                        "suppression_allowed": false,
                        "refusals": refusals.iter().map(|r| format!("{r:?}")).collect::<Vec<_>>(),
                        "labels": v.policy.labels,
                    }));
                }
            },
        }
    }
    let validation_json = serde_json::json!({
        "gate": "mitred-verify::validation::promote_validated",
        "validated_findings": validated_findings,
        "validation_blocked": validation_blocked,
        "rows": validation_rows,
        "note": "no FindingPolicy input => promotion and scoring blocked; suppression never allowed; learner parked, no prediction wired into promotion",
    });

    // ── verification: recorded first case only ───────────────────────
    let fixture = mitred_verify::fixture::grc2_first_case().map_err(|e| e.to_string())?;
    let check = mitred_verify::HermeticFixtureCheck {
        captures: fixture.captures.clone(),
    };
    let verdict = mitred_verify::DifferentialCheck::check(&check, &fixture.candidate);
    let verification_json = serde_json::json!({
        "candidate": fixture.candidate.id,
        "outcome": verdict.outcome.as_str(),
        "reason": verdict.reason,
        "llr_suggestion": verdict.llr,
        "absent_evidence": fixture.absent,
        "evidence_captures": verdict.evidence.len(),
        "note": "candidate != verified; Inconclusive is first-class and moves no posterior",
    });

    // ── live quad graph ──────────────────────────────────────────────
    let mut graph = LiveGraph::new_in_memory().map_err(|e| e.to_string())?;
    let mut code_quads = Vec::new();
    // rdf:type IRIs (not just kind literals) so GNN/complexity node-kind
    // machinery sees real kinds; structural IRI edges crate→route/seam
    // so the graph is not literal leaves (first campaign run: GNN
    // proposed 0 candidates over a leaf-only graph — recorded FN).
    let rdf_type = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
    let crate_of = |file: &str| -> Option<String> {
        file.strip_prefix("crates/")
            .and_then(|r| r.split('/').next())
            .map(|c| iri("crate", c))
    };
    for krate in &en.crates {
        let s = iri("crate", krate);
        code_quads.push(QuadInput::new(
            s.clone(),
            rdf_type,
            irit(iri("kind", "crate")),
            SourceGraph::Codebase,
        ));
        code_quads.push(quad(s.clone(), "kind", lit("crate"), SourceGraph::Codebase));
        code_quads.push(quad(s, "label", lit(krate.clone()), SourceGraph::Codebase));
    }
    for r in &en.routes {
        let s = iri("route", &format!("{} {}", r.file, r.path));
        code_quads.push(QuadInput::new(
            s.clone(),
            rdf_type,
            irit(iri("kind", "route")),
            SourceGraph::Codebase,
        ));
        code_quads.push(quad(s.clone(), "kind", lit("route"), SourceGraph::Codebase));
        code_quads.push(quad(
            s.clone(),
            "label",
            lit(r.path.clone()),
            SourceGraph::Codebase,
        ));
        code_quads.push(quad(
            s.clone(),
            "defined-in",
            lit(r.file.clone()),
            SourceGraph::Codebase,
        ));
        if let Some(c) = crate_of(&r.file) {
            code_quads.push(quad(c, "exposes-route", irit(s), SourceGraph::Codebase));
        }
    }
    for f in &en.capability_seam_files {
        let s = iri("seam", f);
        code_quads.push(QuadInput::new(
            s.clone(),
            rdf_type,
            irit(iri("kind", "capability-seam-file")),
            SourceGraph::Codebase,
        ));
        code_quads.push(quad(
            s.clone(),
            "kind",
            lit("capability-seam-file"),
            SourceGraph::Codebase,
        ));
        code_quads.push(quad(
            s.clone(),
            "label",
            lit(f.clone()),
            SourceGraph::Codebase,
        ));
        if let Some(c) = crate_of(f) {
            code_quads.push(quad(c, "has-seam", irit(s), SourceGraph::Codebase));
        }
    }
    if !code_quads.is_empty() {
        graph
            .apply_batch(
                &QuadBatch::inserting(code_quads),
                "campaign-enumerate",
                &cfg.recorded_at,
            )
            .map_err(|e| e.to_string())?;
    }
    if !surface_quads.is_empty() {
        graph
            .apply_batch(
                &QuadBatch::inserting(surface_quads),
                "campaign-interchange",
                &cfg.recorded_at,
            )
            .map_err(|e| e.to_string())?;
    }
    for c in &candidates {
        graph
            .assert_unverified_candidate(&c.id, &c.title, "campaign-candidates", &cfg.recorded_at)
            .map_err(|e| e.to_string())?;
    }
    let mut cand_quads = Vec::new();
    for c in &candidates {
        let s = format!("urn:mitred:candidate:{}", c.id);
        cand_quads.push(QuadInput::new(
            s.clone(),
            "http://www.w3.org/1999/02/22-rdf-syntax-ns#type",
            irit(iri("kind", "candidate")),
            SourceGraph::Findings,
        ));
        if let Some(cwe) = &c.cwe_id {
            cand_quads.push(quad(
                s.clone(),
                "weakness",
                irit(iri("cwe", cwe)),
                SourceGraph::Findings,
            ));
        }
        if let Some(capec) = &c.capec_id {
            cand_quads.push(quad(
                s.clone(),
                "pattern",
                irit(iri("capec", capec)),
                SourceGraph::Findings,
            ));
        }
        for a in &c.attack_ids {
            cand_quads.push(quad(
                s.clone(),
                "technique",
                irit(iri("attack", a)),
                SourceGraph::Findings,
            ));
        }
        for a in &c.atlas_ids {
            cand_quads.push(quad(
                s.clone(),
                "atlas-technique",
                irit(iri("atlas", a)),
                SourceGraph::Findings,
            ));
        }
    }
    if !cand_quads.is_empty() {
        graph
            .apply_batch(
                &QuadBatch::inserting(cand_quads),
                "campaign-candidates",
                &cfg.recorded_at,
            )
            .map_err(|e| e.to_string())?;
    }
    let quad_count = graph.quad_count().map_err(|e| e.to_string())?;
    let nquads = graph.nquads_snapshot().map_err(|e| e.to_string())?;
    let sparql = "SELECT ?s ?status WHERE { GRAPH <urn:mitred:graph:findings> { ?s <urn:mitred:status> ?status } }";
    let sparql_out = graph.query(sparql).map_err(|e| e.to_string())?;
    let (sparql_rows, sparql_json) = match &sparql_out {
        mitred_live::QueryOutput::Solutions { variables, rows } => (
            rows.len(),
            serde_json::json!({"query": sparql, "variables": variables, "rows": rows}),
        ),
        other => (
            0,
            serde_json::json!({"query": sparql, "output": format!("{other:?}")}),
        ),
    };
    // Replay determinism proof inside the run.
    let replayed = LiveGraph::replay(graph.events()).map_err(|e| e.to_string())?;
    let replay_equal = replayed.nquads_snapshot().map_err(|e| e.to_string())? == nquads;
    if !replay_equal {
        return err("live graph replay diverged from the hash-chained log; \
             refusing to publish artifacts from a non-reproducible graph");
    }

    // ── complexity over the quad snapshot ────────────────────────────
    let nquads_text = nquads.join("\n") + "\n";
    let csnap =
        mitred_complexity::GraphSnapshot::from_n_quads(&nquads_text).map_err(|e| e.to_string())?;
    let features = csnap.features().map_err(|e| e.to_string())?;
    let band = features.band(&mitred_complexity::BandThresholds::default());
    let matrix = mitred_complexity::ConfusionMatrix::default();
    let calibration = mitred_complexity::calibration_evidence(
        &matrix,
        &mitred_complexity::CalibrationConfig::default(),
    )
    .map(|_| "calibrated".to_string())
    .unwrap_or_else(|e| format!("refused: {e}"));
    let complexity_json = serde_json::json!({
        "features": features, "band": format!("{band:?}"),
        "fn_risk_hypothesis": mitred_complexity::FN_RISK_HYPOTHESIS,
        "confusion_matrix_settled": matrix.settled(),
        "calibration_evidence": calibration,
        "note": "no settled candidates in this campaign => calibration correctly refuses; FP/FN rates undefined, not zero",
    });

    // ── GNN proposals over frozen snapshot ───────────────────────────
    let gsnap = mitred_gnn::parse_nquads(&nquads_text, mitred_gnn::SnapshotCaps::default())
        .map_err(|e| e.to_string())?;
    let artifact = mitred_gnn::train(
        &gsnap,
        mitred_gnn::HyperParams::default(),
        GNN_SEED,
        mitred_gnn::TrainingProvenance {
            sources: vec![mitred_gnn::SourceRecord {
                kind: mitred_gnn::SourceKind::Snapshot,
                label: "campaign quad snapshot".into(),
                hash: gsnap.snapshot_hash.clone(),
            }],
        },
    )
    .map_err(|e| e.to_string())?;
    let proposals =
        // Surface kinds only: unrestricted proposals nominate rdf:type
        // kind nodes themselves (first sharpened run) — queue noise.
        mitred_gnn::propose_candidates(
            &artifact,
            &gsnap,
            12,
            &[
                "urn:mitred:kind:crate",
                "urn:mitred:kind:route",
                "urn:mitred:kind:capability-seam-file",
                "urn:mitred:kind:collection",
                "urn:mitred:kind:field",
                "urn:mitred:kind:relation",
                "urn:mitred:kind:policy",
                "urn:mitred:kind:candidate",
            ],
        )
        .map_err(|e| e.to_string())?;
    let baseline = mitred_gnn::baseline_scores(&gsnap);
    let baseline_top: Vec<_> = mitred_gnn::rank_by_score(&gsnap, &baseline)
        .into_iter()
        .take(12)
        .map(|i| gsnap.nodes[i].id.clone())
        .collect();
    let gnn_json = serde_json::json!({
        "seed": GNN_SEED, "snapshot_hash": gsnap.snapshot_hash,
        "snapshot_nodes": gsnap.stats.node_count, "snapshot_edges": gsnap.stats.edge_count,
        "train_stats": artifact.train_stats,
        "proposals": proposals,
        "deterministic_baseline_top12": baseline_top,
        "note": "GNN proposes, evidence disposes: proposals are unverified queue order, not findings; no accuracy claim (no settled labels)",
    });

    // ── write artifacts ──────────────────────────────────────────────
    let dir = &cfg.out_dir;
    write_json(dir, "enumeration.json", &en)?;
    write_json(dir, "framework-mapping.json", &mapping_json)?;
    write_json(dir, "native-scan.json", &native_json)?;
    write_json(dir, "candidates.json", &candidates)?;
    write_json(dir, "intel.json", &intel_rows)?;
    write_json(dir, "verification.json", &verification_json)?;
    write_json(dir, "validation.json", &validation_json)?;
    write_text(dir, "graph.nquads", &nquads_text)?;
    write_json(dir, "sparql-results.json", &sparql_json)?;
    write_json(dir, "complexity.json", &complexity_json)?;
    write_json(dir, "gnn-proposals.json", &gnn_json)?;
    write_text(dir, "eval-log.jsonl", &log.to_json_lines())?;
    write_text(
        dir,
        "eval-state.nquads",
        &mitred_eval::to_n_quads(log.state()),
    )?;
    let summary = CampaignSummary {
        recorded_at: cfg.recorded_at.clone(),
        target_repo: cfg.target_repo.display().to_string(),
        loopback_origin: cfg.loopback_origin.clone(),
        enumeration_files: en.files_walked,
        crates: en.crates.len(),
        routes: en.routes.len(),
        interchange_nodes,
        interchange_edges,
        register_observations,
        native_observations,
        native_errors,
        candidates: candidates.len(),
        quad_count,
        sparql_candidate_rows: sparql_rows,
        gnn_proposals: proposals.len(),
        complexity_nodes: features.node_count,
        complexity_edges: features.edge_count,
        verification_outcome: verdict.outcome.as_str().to_string(),
        intel_snapshot_records: snapshot.records.len(),
        intel_snapshot_provenances: snapshot.provenances.len(),
        intel_product: cfg.intel_product.clone(),
        validated_findings,
        validation_blocked,
        closures: closures.clone(),
        artifacts: [
            "enumeration.json",
            "framework-mapping.json",
            "native-scan.json",
            "candidates.json",
            "intel.json",
            "verification.json",
            "validation.json",
            "graph.nquads",
            "sparql-results.json",
            "complexity.json",
            "gnn-proposals.json",
            "eval-log.jsonl",
            "eval-state.nquads",
            "summary.json",
            "README.md",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect(),
    };
    write_json(dir, "summary.json", &summary)?;
    let readme = format!(
        "# mitred campaign artifacts\n\n- recorded_at: {}\n- target_repo (authorised local clone, read-only enumeration): {}\n- loopback_origin: {}\n- replay_equal (live graph vs hash-chained log replay): {}\n- verification outcome (recorded GRC first case): {}\n\nCandidates are candidate-unverified unless verification settles them; \
         posteriors are UNCALIBRATED. See summary.json closures for every closed lane.\n",
        cfg.recorded_at,
        cfg.target_repo.display(),
        cfg.loopback_origin
            .as_deref()
            .unwrap_or("<none — native scan closed>"),
        replay_equal,
        verdict.outcome.as_str(),
    );
    write_text(dir, "README.md", &readme)?;
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_repo(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("mitred-campaign-test-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("crates/api/src")).unwrap();
        std::fs::write(
            dir.join("crates/api/Cargo.toml"),
            "[package]\nname=\"api\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("crates/api/src/permissions.rs"),
            "fn r() { app.route(\"/permissions\", post(create)).route(\n \"/items/{collection}\", get(read)); } // fail-closed default-DENY\n#[cfg(test)]\nfn t() { app.route(\"/items/warm\", get(x)); }\n",
        )
        .unwrap();
        dir
    }

    #[test]
    fn enumerate_fixture_repo_finds_crate_route_and_seam() {
        let dir = fixture_repo("enum");
        let en = enumerate_repo(&dir).unwrap();
        assert_eq!(en.crates, vec!["api".to_string()]);
        assert!(en.routes.iter().any(|r| r.path == "/permissions"));
        assert!(
            en.routes.iter().any(|r| r.path == "/items/{collection}"),
            "multiline route literal found: {:?}",
            en.routes
        );
        assert!(
            !en.routes.iter().any(|r| r.path == "/items/warm"),
            "cfg(test) routes excluded"
        );
        assert!(
            en.capability_seam_files
                .iter()
                .any(|f| f.contains("permissions"))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn enumerate_missing_repo_refuses_fail_closed() {
        assert!(enumerate_repo(Path::new("/nonexistent-mitred-campaign")).is_err());
    }

    #[test]
    fn campaign_without_loopback_closes_native_lane_and_is_deterministic() {
        let dir = fixture_repo("det");
        let out1 =
            std::env::temp_dir().join(format!("mitred-campaign-out1-{}", std::process::id()));
        let out2 =
            std::env::temp_dir().join(format!("mitred-campaign-out2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&out1);
        let _ = std::fs::remove_dir_all(&out2);
        let cfg = |out: PathBuf| CampaignConfig {
            target_repo: dir.clone(),
            out_dir: out,
            recorded_at: "2026-12-19T00:00:00Z".into(),
            ..Default::default()
        };
        let s1 = run_campaign(&cfg(out1.clone())).unwrap();
        let s2 = run_campaign(&cfg(out2.clone())).unwrap();
        assert_eq!(s1.quad_count, s2.quad_count);
        assert!(
            s1.closures
                .iter()
                .any(|c| c.contains("Native loopback scan CLOSED"))
        );
        assert_eq!(s1.verification_outcome, "inconclusive");
        for name in ["summary.json", "graph.nquads", "candidates.json"] {
            assert_eq!(
                std::fs::read(out1.join(name)).unwrap(),
                std::fs::read(out2.join(name)).unwrap(),
                "{name} deterministic"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&out1);
        let _ = std::fs::remove_dir_all(&out2);
    }

    #[test]
    fn non_loopback_origin_refused_before_probing() {
        let dir = fixture_repo("loop");
        let cfg = CampaignConfig {
            target_repo: dir.clone(),
            out_dir: std::env::temp_dir()
                .join(format!("mitred-campaign-out-loop-{}", std::process::id())),
            loopback_origin: Some("http://example.com:80".into()),
            recorded_at: "2026-12-19T00:00:00Z".into(),
            ..Default::default()
        };
        let e = run_campaign(&cfg).unwrap_err();
        assert!(e.contains("refused"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn intel_spec_parse_is_typed_and_fail_closed() {
        let input = IntelInput::parse_spec("kev=/tmp/feed=1.json").unwrap();
        assert_eq!(input.kind, IntelInputKind::Kev);
        assert_eq!(input.path, PathBuf::from("/tmp/feed=1.json"));
        assert!(IntelInput::parse_spec("bogus=/tmp/x").is_err());
        assert!(IntelInput::parse_spec("/tmp/x").is_err());
        assert!(IntelInput::parse_spec("kev=").is_err());
    }

    fn assessment(
        verdict: mitred_intel::IntelVerdict,
        basis: Option<mitred_intel::MatchBasis>,
    ) -> mitred_intel::IntelAssessment {
        mitred_intel::IntelAssessment {
            verdict,
            matched_record_ids: vec![],
            match_basis: basis,
            basis_record_ids: vec![],
            capped_record_ids: vec![],
            exact_cve_match: false,
            prior: mitred_intel::PriorAdjustment {
                known_exploit_log_odds_delta: 0.0,
                novelty_weight: 0.5,
                rationale: "test".into(),
            },
            probe: mitred_intel::ProbeSuggestion::KnownVulnVerification,
        }
    }

    #[test]
    fn eval_mapping_never_reinflates_capped_intel() {
        use mitred_intel::{IntelVerdict as Iv, MatchBasis as Mb};
        // Capped unanchored KnownVuln ⇒ PossibleMatch only.
        for basis in [Mb::ClassOnly, Mb::ProductOnly] {
            assert_eq!(
                eval_intel_verdict(false, &assessment(Iv::KnownVuln, Some(basis))),
                mitred_eval::IntelVerdict::PossibleMatch
            );
        }
        // Anchored precedence maps through; empty snapshot is
        // NotChecked even if a verdict were present.
        assert_eq!(
            eval_intel_verdict(
                false,
                &assessment(Iv::KnownExploited, Some(Mb::ProductAndClass))
            ),
            mitred_eval::IntelVerdict::KnownExploited
        );
        assert_eq!(
            eval_intel_verdict(false, &assessment(Iv::ExploitAvailable, Some(Mb::ExactCve))),
            mitred_eval::IntelVerdict::KnownVulnerability
        );
        assert_eq!(
            eval_intel_verdict(false, &assessment(Iv::NoMatch, None)),
            mitred_eval::IntelVerdict::NoMatch
        );
        assert_eq!(
            eval_intel_verdict(true, &assessment(Iv::KnownExploited, Some(Mb::ExactCve))),
            mitred_eval::IntelVerdict::NotChecked
        );
    }

    /// End-to-end corruption shape (campaign §4.1): a CWE-862
    /// candidate plus a caller-supplied KEV file whose only CWE-862
    /// entry is an unrelated product must stay KnownVuln/class-only
    /// capped with eval PossibleMatch — not KnownExploited.
    #[test]
    fn campaign_with_caller_supplied_intel_caps_cross_product_kev() {
        let dir = fixture_repo("intel");
        let base =
            std::env::temp_dir().join(format!("mitred-campaign-intel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let kev = base.join("kev.json");
        std::fs::write(&kev, r#"{"catalogVersion":"2026.12.17","count":1,"vulnerabilities":[{"cveID":"CVE-2020-11111","vendorProject":"OtherVendor","product":"OtherProduct","vulnerabilityName":"Other missing authorization","dateAdded":"2026-12-01","shortDescription":"synthetic","knownRansomwareCampaignUse":"Unknown","cwes":["CWE-862"]}]}"#).unwrap();
        let findings = base.join("findings.json");
        std::fs::write(&findings, r#"{"schema":"mitred.findings/v1","generated_at":"2026-12-18T07:24:14Z","tool":"aggregate","scan_kind":"active","target_ref":"http://127.0.0.1:8074","observations":[{"id":"grc2-create-gate-read-action-403-parity","title":"t","tool_id":"grc2-create-gate","severity":"high","confidence":"high","cwe_id":"CWE-862","capec_id":"CAPEC-1","attack_ids":["T1068"]}]}"#).unwrap();
        let out = base.join("out");
        let cfg = CampaignConfig {
            target_repo: dir.clone(),
            findings_path: Some(findings),
            intel_inputs: vec![IntelInput {
                kind: IntelInputKind::Kev,
                path: kev,
                origin_label: Some("fixture:SAMPLE synthetic KEV for campaign test".into()),
            }],
            out_dir: out.clone(),
            intel_product: Some("directus".into()),
            recorded_at: "2026-12-19T00:00:00Z".into(),
            ..Default::default()
        };
        let summary = run_campaign(&cfg).unwrap();
        assert_eq!(summary.intel_snapshot_records, 1);
        assert_eq!(summary.intel_snapshot_provenances, 1);
        assert!(
            summary
                .closures
                .iter()
                .any(|c| c.contains("caller-supplied") && c.contains("fetched nothing")),
            "{:?}",
            summary.closures
        );
        let intel: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(out.join("intel.json")).unwrap())
                .unwrap();
        let row = &intel[0];
        assert_eq!(row["verdict"], "KnownVuln");
        assert_eq!(row["match_basis"], "class-only");
        assert_eq!(row["capped_record_ids"][0], "CVE-2020-11111");
        assert_eq!(row["eval_intel_verdict"], "PossibleMatch");
        assert_eq!(row["probe_suggestion"], "KnownVulnVerification");
        let candidates: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(out.join("candidates.json")).unwrap())
                .unwrap();
        assert_eq!(candidates[0]["intel_verdict"], "KnownVuln");
        assert_eq!(candidates[0]["intel_match_basis"], "class-only");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&base);
    }
    #[test]
    fn failopen_default_config_has_no_active_probes_or_invented_provenance() {
        let cfg = CampaignConfig::default();
        assert!(cfg.param_template.is_none());
        assert!(cfg.intel_product.is_none());
        assert!(cfg.recorded_at.is_empty());
        assert!(run_campaign(&cfg).is_err());
    }

    #[test]
    fn failopen_unreadable_source_file_refuses_enumeration() {
        let dir = fixture_repo("badutf8");
        std::fs::write(dir.join("crates/api/src/bad.rs"), [0xff, 0xfe, 0x00]).unwrap();
        let refused = enumerate_repo(&dir).expect_err("non-UTF8 source refused");
        assert!(refused.contains("bad.rs"), "{refused}");
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn validation_gate_blocks_without_policy_and_promotes_with_it() {
        use mitred_verify::pipeline_rules::{
            CandidateRecord, CrossCheck, FixRecord, Quantity, VerificationEvidence,
        };
        use mitred_verify::policy::{
            ComplexityContext, Execution, PolicyCandidate, Privilege, Resilience,
        };
        use mitred_verify::validation::{
            Confidence, Detection, FindingPolicy, Provenance, ServerCompletion,
        };
        let dir = fixture_repo("validation");
        let policy_signer =
            mitred_verify::validation::generate_policy_signer("policy-signer-campaign")
                .expect("signer");
        let mut policy_trust = mitred_verify::validation::PolicyTrustStore::new().expect("trust");
        policy_trust
            .register_policy_signer(
                "policy-signer-campaign",
                policy_signer.verifying_key_bytes().to_vec(),
            )
            .expect("registers");
        let policy_trust = std::sync::Arc::new(policy_trust);
        let base =
            std::env::temp_dir().join(format!("mitred-campaign-validation-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let findings = base.join("findings.json");
        std::fs::write(&findings, r#"{"schema":"mitred.findings/v1","generated_at":"2026-12-25T09:00:00Z","tool":"aggregate","scan_kind":"active","target_ref":"http://127.0.0.1:8074","observations":[{"id":"fixture-x1","title":"t","tool_id":"fixture","severity":"high","confidence":"high","cwe_id":"CWE-345","capec_id":"CAPEC-141","attack_ids":["T1491.001"]}]}"#).unwrap();
        let cfg = |out: PathBuf, inputs: Vec<ValidationInput>| CampaignConfig {
            target_repo: dir.clone(),
            findings_path: Some(findings.clone()),
            recorded_at: "2026-12-25T09:00:00Z".into(),
            out_dir: out,
            validation_inputs: inputs,
            policy_trust: Some(policy_trust.clone()),
            ..Default::default()
        };
        // No FindingPolicy: promotion and scoring blocked, named.
        let out1 = base.join("out1");
        let s1 = run_campaign(&cfg(out1.clone(), Vec::new())).unwrap();
        assert_eq!(s1.validated_findings, 0);
        assert_eq!(s1.validation_blocked, 1);
        let v1: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(out1.join("validation.json")).unwrap())
                .unwrap();
        assert_eq!(v1["rows"][0]["status"], "blocked-no-finding-policy");
        assert_eq!(v1["rows"][0]["scoring_allowed"], false);
        assert_eq!(v1["rows"][0]["suppression_allowed"], false);

        // With a settled-TP FindingPolicy + pipeline record: promoted.
        let candidate = CandidateRecord {
            id: "fixture-x1".into(),
            title: "t".into(),
            verification: Some(VerificationEvidence {
                fixture_executed: true,
                control_executed: true,
                control_clean: true,
                attack_sha256: "a".repeat(64),
                observed_sha256: "a".repeat(64),
                control_sha256: "b".repeat(64),
                reproduced_runs: 2,
                cleanup_recorded: true,
            }),
            cross_check: Some(CrossCheck {
                primary_method: "e2e fixture".into(),
                second_method: "static code reading".into(),
                second_method_agrees: true,
                attack_ids: vec!["T1491.001".into()],
                cwe_ids: vec!["CWE-345".into()],
                capec_ids: vec!["CAPEC-141".into()],
                d3fend_ids: vec!["D3-ACH".into()],
                atlas: "N/A: no ML surface".into(),
                defence: "unambiguous key encoding".into(),
                quantities: vec![Quantity {
                    name: "cvss".into(),
                    calibration_state: "argued".into(),
                    interval: "6.3-7.0".into(),
                    provenance: "precondition-dependent".into(),
                }],
                scope_authorised: true,
                roe_compliant: true,
                confidentiality_recorded: true,
            }),
            fix: Some(FixRecord {
                proposal: "length-prefix fields".into(),
                fix_in_scope: false,
                out_of_scope_reason: "third-party code".into(),
                regression_fails_pre_fix: false,
                regression_passes_post_fix: false,
            }),
        };
        let policy = FindingPolicy::build(
            "fixture-x1",
            &PolicyCandidate {
                context: ComplexityContext {
                    minimum_privilege: Privilege::NonAdmin,
                    execution: Execution::Functional,
                    resilience: Resilience::FailClosed,
                    unhappy_paths_exercised: true,
                    randomised_exercised: true,
                },
                privilege_proven: true,
                boundary_crossed: true,
                reproduced: true,
                clean_control: true,
                server_completion_proven: false,
                version_specific: false,
            },
            Detection::TruePositive,
            Provenance {
                privilege_evidence: "non-admin reached surface".into(),
                execution_evidence: "fixture + clean control".into(),
                server_completion: ServerCompletion {
                    client_timeout_ms: None,
                    server_completed: None,
                    queue_drained: None,
                    recovery_ms: None,
                    evidence: String::new(),
                },
                version_scope: "fixture 1.0".into(),
                evidence_refs: vec!["evidence:x1".into()],
                recorded_by: "mitred".into(),
                recorded_at: "2026-12-25T09:00:00Z".into(),
            },
            Confidence {
                value: 0.95,
                calibration_state: "evidence-calibrated".into(),
            },
            None,
        )
        .expect("tp policy builds");
        let mut policy = policy;
        policy
            .sign_with(&policy_signer, "2026-12-25T08:30:00Z")
            .expect("signs");
        let out2 = base.join("out2");
        let s2 = run_campaign(&cfg(
            out2.clone(),
            vec![ValidationInput { candidate, policy }],
        ))
        .unwrap();
        assert_eq!(s2.validated_findings, 1);
        assert_eq!(s2.validation_blocked, 0);
        let cands: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(out2.join("candidates.json")).unwrap())
                .unwrap();
        assert_eq!(cands[0]["status"], "validated-finding");
        assert_eq!(cands[0]["scoring_allowed"], true);
        assert_eq!(cands[0]["suppression_allowed"], false);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&base);
    }
}
