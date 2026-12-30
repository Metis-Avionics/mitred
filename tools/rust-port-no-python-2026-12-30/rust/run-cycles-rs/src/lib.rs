//! Rust port of `run_cycles.py` (lane1-medallion, B1/B2/B3/B8 version).
//!
//! One tool surface: `run_cycle(repo)` executes the unified DAG
//! (scope -> enumerate -> {assess || intel} -> {framework, scan} ->
//! verify -> quantify -> report -> submit[human gate, NOT approved])
//! with HMAC-signed stage receipts (prototype signer; production
//! ML-DSA-65). Local/static only: own repos, local clones, no network.
//!
//! The bronze -> silver quarantine gate is NOT reimplemented here: it
//! is reused from `daf_medallion::quarantine` (PR #76). This crate adds
//! the producer side (enumeration, scan, git history, DAG emission,
//! hash-chained bronze, HMAC receipts, uuid5 cycle ids), the typed
//! `mode` stamping on silver, and the B1 substance-binding gold
//! producer (`to_gold`, distinct from the crate's `gold_from_silver`).

use daf_medallion::quarantine::{
    GateOutcome, ReceiptIndex, canonical_sha256, hmac_sha256_hex, receipt_body, to_silver as gate_to_silver,
};
use serde_json::{Map, Value, json};
use sha1::{Digest as _, Sha1};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

pub const TENANT: &str = "metis-avionics";
/// Producer constant carried over from the Python original (its `NOW`).
pub const NOW: &str = "2026-12-29T22:30:00+01:00";
pub const VENDORED_DATA_MIN_BYTES: u64 = 1_000_000;

/// DAG predecessors (producer contract; `submit` is a human gate and
/// is never emitted as a stage).
pub fn dag_predecessors(stage: &str) -> &'static [&'static str] {
    match stage {
        "enumerate" => &["scope"],
        "assess" => &["enumerate"],
        "intel" => &["enumerate"],
        "framework" => &["assess", "intel"],
        "scan" => &["assess", "intel"],
        "verify" => &["scan"],
        "quantify" => &["verify"],
        "report" => &["quantify", "framework"],
        "submit" => &["report"],
        _ => &[],
    }
}

pub const STAGE_ORDER: &[&str] = &[
    "scope", "enumerate", "assess", "intel", "framework", "scan", "verify", "quantify", "report",
];

const ARTEFACT_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    "target-live",
    "target-verify",
    "__pycache__",
    ".venv",
    "dist",
    "build",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".tox",
];

/// B8: build-artefact / generated-store / cache directories are
/// excluded from the inventory at any depth; a directory whose name
/// ends in `.oxigraph` is also artefact.
pub fn is_artefact_dir(name: &str) -> bool {
    ARTEFACT_DIRS.contains(&name) || name.ends_with(".oxigraph")
}

const SRC_EXTS: &[&str] = &[".rs", ".py", ".ts", ".js", ".toml", ".yml", ".yaml", ".md", ".json"];

// ---------------------------------------------------------------------------
// uuid5 (B2)
// ---------------------------------------------------------------------------

/// RFC 4122 uuid5: SHA-1 over namespace bytes + name, version/variant
/// bits set — identical to Python `uuid.uuid5`.
pub fn uuid5(namespace: &[u8; 16], name: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(namespace);
    hasher.update(name.as_bytes());
    let digest = hasher.finalize();
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest[..16]);
    b[6] = (b[6] & 0x0f) | 0x50; // version 5
    b[8] = (b[8] & 0x3f) | 0x80; // RFC 4122 variant
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13],
        b[14], b[15]
    )
}

/// `uuid.NAMESPACE_URL` bytes.
pub const NAMESPACE_URL: [u8; 16] = [
    0x6b, 0xa7, 0xb8, 0x11, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8,
];

/// B2: deterministic per repo+run — uuid5(repo | run start | tip).
pub fn make_cycle_id(repo: &str, run_started: &str, tip: &str) -> String {
    uuid5(
        &NAMESPACE_URL,
        &format!("mitred-cycle|{repo}|{run_started}|{tip}"),
    )
}

// ---------------------------------------------------------------------------
// git via subprocess
// ---------------------------------------------------------------------------

pub fn git(path: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(path)
        .args(args)
        .output();
    match out {
        Ok(o) => String::from_utf8_lossy(&o.stdout).trim().to_string(),
        Err(_) => String::new(),
    }
}

/// Repo historical data: commit count, age span, top churned paths.
pub fn history(path: &Path) -> Value {
    let n = git(path, &["rev-list", "--count", "HEAD"]);
    let dates = git(path, &["log", "--format=%cI"]);
    let date_lines: Vec<&str> = if dates.is_empty() {
        Vec::new()
    } else {
        dates.lines().collect()
    };
    let churn_raw = git(path, &["log", "--format=", "--name-only"]);
    // Insertion-ordered counts, mirroring the Python dict.
    let mut order: Vec<String> = Vec::new();
    let mut counts: HashMap<String, u64> = HashMap::new();
    for line in churn_raw.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if !counts.contains_key(line) {
            order.push(line.to_string());
        }
        *counts.entry(line.to_string()).or_insert(0) += 1;
    }
    let mut top: Vec<(String, u64)> = order
        .into_iter()
        .map(|p| {
            let c = counts[&p];
            (p, c)
        })
        .collect();
    top.sort_by(|a, b| b.1.cmp(&a.1)); // stable: ties keep first-seen order
    top.truncate(5);
    json!({
        "commits": n.parse::<i64>().unwrap_or(0),
        "first_commit": date_lines.last().map(|s| Value::String(s.to_string())).unwrap_or(Value::Null),
        "last_commit": date_lines.first().map(|s| Value::String(s.to_string())).unwrap_or(Value::Null),
        "top_churn_paths": top.iter().map(|(p, c)| json!({"path": p, "touches": c})).collect::<Vec<_>>(),
    })
}

// ---------------------------------------------------------------------------
// enumerate (B8)
// ---------------------------------------------------------------------------

fn suffix_of(file_name: &str) -> String {
    // Mirrors pathlib.Path(fn).suffix semantics for the shapes here.
    if let Some(pos) = file_name.rfind('.') {
        if pos == 0 || pos == file_name.len() - 1 {
            String::new()
        } else {
            file_name[pos..].to_lowercase()
        }
    } else {
        String::new()
    }
}

struct WalkAcc {
    files: Vec<String>,
    by_ext: HashMap<String, u64>,
    total_bytes: u64,
    artefact_files: Vec<String>,
    artefact_bytes: u64,
    vendored: Vec<(String, u64)>,
}

fn collect_artefact(dir: &Path, root: &Path, acc: &mut WalkAcc) {
    let mut entries: Vec<PathBuf> = match std::fs::read_dir(dir) {
        Ok(rd) => rd.filter_map(|e| e.ok().map(|e| e.path())).collect(),
        Err(_) => return,
    };
    entries.sort();
    for p in entries {
        let ft = match std::fs::symlink_metadata(&p) {
            Ok(m) => m.file_type(),
            Err(_) => continue,
        };
        if ft.is_dir() {
            collect_artefact(&p, root, acc);
        } else if let Ok(m) = std::fs::metadata(&p) {
            acc.artefact_bytes += m.len();
            if let Ok(rel) = p.strip_prefix(root) {
                acc.artefact_files.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
}

fn walk(dir: &Path, root: &Path, acc: &mut WalkAcc) {
    let mut entries: Vec<PathBuf> = match std::fs::read_dir(dir) {
        Ok(rd) => rd.filter_map(|e| e.ok().map(|e| e.path())).collect(),
        Err(_) => return,
    };
    // Deterministic traversal (Python's os.walk order is
    // filesystem-dependent; every order-sensitive output downstream
    // is sorted, except workflows / vendored ties — see RESULTS.md).
    entries.sort();
    for p in entries {
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let ft = match std::fs::symlink_metadata(&p) {
            Ok(m) => m.file_type(),
            Err(_) => continue,
        };
        if ft.is_dir() {
            if is_artefact_dir(&name) {
                // .git is VCS metadata: skipped, never counted in the
                // artefact byte class (mirrors the Python).
                if name != ".git" {
                    collect_artefact(&p, root, acc);
                }
            } else {
                walk(&p, root, acc);
            }
        } else {
            let sz = match std::fs::metadata(&p) {
                Ok(m) => m.len(),
                Err(_) => continue,
            };
            let rel = p
                .strip_prefix(root)
                .map(|r| r.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| name.clone());
            acc.files.push(rel.clone());
            *acc.by_ext.entry(suffix_of(&name)).or_insert(0) += 1;
            acc.total_bytes += sz;
            if sz >= VENDORED_DATA_MIN_BYTES {
                acc.vendored.push((rel, sz));
            }
        }
    }
}

/// Inventory semantics (B8): `inventory_hash` = sha256 over the sorted
/// list of included relative paths. Included = every file NOT under
/// an artefact directory. `total_bytes` counts included files only.
/// Artefact files are counted separately so the exclusion is
/// auditable. Included files >= 1 MB are tagged as the vendored_data
/// byte class: still inside the inventory, bytes reported separately.
pub fn enumerate_repo(path: &Path) -> Value {
    let mut acc = WalkAcc {
        files: Vec::new(),
        by_ext: HashMap::new(),
        total_bytes: 0,
        artefact_files: Vec::new(),
        artefact_bytes: 0,
        vendored: Vec::new(),
    };
    walk(path, path, &mut acc);
    let crates = acc.files.iter().filter(|f| f.ends_with("Cargo.toml")).count();
    let workflows: Vec<&String> = acc
        .files
        .iter()
        .filter(|f| f.starts_with(".github/workflows/"))
        .collect();
    let mut sorted_files = acc.files.clone();
    sorted_files.sort();
    let inventory_hash = canonical_sha256(&Value::Array(
        sorted_files.into_iter().map(Value::String).collect(),
    ));
    let mut artefact_sample = acc.artefact_files.clone();
    artefact_sample.sort();
    artefact_sample.truncate(20);
    let mut vendored = acc.vendored.clone();
    vendored.sort_by(|a, b| b.1.cmp(&a.1)); // stable, mirrors sorted(key=-bytes)
    let vendored_bytes: u64 = vendored.iter().map(|v| v.1).sum();
    let by_ext: Map<String, Value> = acc
        .by_ext
        .iter()
        .map(|(k, v)| (k.clone(), json!(v)))
        .collect();
    json!({
        "file_count": acc.files.len(),
        "by_ext": Value::Object(by_ext),
        "total_bytes": acc.total_bytes,
        "cargo_manifests": crates,
        "workflows": workflows,
        "artefact_file_count": acc.artefact_files.len(),
        "artefact_bytes": acc.artefact_bytes,
        "artefact_paths_sample": artefact_sample,
        "vendored_data_files": vendored.iter().map(|(p, b)| json!({"path": p, "bytes": b})).collect::<Vec<_>>(),
        "vendored_data_bytes": vendored_bytes,
        "inventory_hash": inventory_hash,
        "inventory_semantics": "sha256(sorted included relative paths); artefact dirs excluded (see ARTEFACT_DIRS / *.oxigraph); vendored_data byte class tagged separately",
    })
}

// ---------------------------------------------------------------------------
// pattern scan
// ---------------------------------------------------------------------------

pub fn scan_repo(path: &Path) -> Value {
    let patterns: Vec<(&str, regex::Regex)> = [
        ("unwrap", r"\.unwrap\(\)"),
        ("expect", r"\.expect\("),
        ("unsafe", r"\bunsafe\b"),
        ("todo", r"\bTODO\b"),
        ("fixme", r"\bFIXME\b"),
        ("test_attr", r"#\[test\]"),
    ]
    .iter()
    .map(|(k, p)| (*k, regex::Regex::new(p).expect("pattern compiles")))
    .collect();
    let mut counts: Map<String, Value> = patterns
        .iter()
        .map(|(k, _)| (k.to_string(), json!(0)))
        .collect();
    let mut scanned: u64 = 0;
    scan_walk(path, &patterns, &mut counts, &mut scanned);
    json!({
        "files_scanned": scanned,
        "pattern_counts": Value::Object(counts),
        "note": "static pattern leads, never findings; verification arbitrates",
    })
}

fn scan_walk(
    dir: &Path,
    patterns: &[(&str, regex::Regex)],
    counts: &mut Map<String, Value>,
    scanned: &mut u64,
) {
    let mut entries: Vec<PathBuf> = match std::fs::read_dir(dir) {
        Ok(rd) => rd.filter_map(|e| e.ok().map(|e| e.path())).collect(),
        Err(_) => return,
    };
    entries.sort();
    for p in entries {
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let ft = match std::fs::symlink_metadata(&p) {
            Ok(m) => m.file_type(),
            Err(_) => continue,
        };
        if ft.is_dir() {
            if !is_artefact_dir(&name) {
                scan_walk(&p, patterns, counts, scanned);
            }
        } else {
            if !SRC_EXTS.contains(&suffix_of(&name).as_str()) {
                continue;
            }
            let sz = match std::fs::metadata(&p) {
                Ok(m) => m.len(),
                Err(_) => continue,
            };
            if sz > 512_000 {
                continue;
            }
            let bytes = match std::fs::read(&p) {
                Ok(b) => b,
                Err(_) => continue,
            };
            let text = String::from_utf8_lossy(&bytes);
            *scanned += 1;
            for (k, rx) in patterns {
                let n = rx.find_iter(&text).count();
                if let Some(v) = counts.get_mut(*k) {
                    *v = json!(v.as_u64().unwrap_or(0) + n as u64);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Cycle producer: hash-chained bronze + HMAC receipts
// ---------------------------------------------------------------------------

pub struct Cycle {
    pub key: Vec<u8>,
    pub run_started: String,
    pub cycle_id: Option<String>,
    pub receipts: Vec<Value>,
    pub bronze: Vec<Value>,
}

impl Cycle {
    pub fn new(key: Vec<u8>, run_started: String) -> Self {
        Cycle {
            key,
            run_started,
            cycle_id: None,
            receipts: Vec::new(),
            bronze: Vec::new(),
        }
    }

    pub fn emit(&mut self, repo: &str, stage: &str, payload: Value) -> Value {
        let prev = self
            .bronze
            .last()
            .and_then(|r| r.get("content_hash"))
            .and_then(|v| v.as_str())
            .unwrap_or("GENESIS")
            .to_string();
        let rec = json!({
            "tenant": TENANT,
            "source": format!("mitred-cycle/{stage}"),
            "repo": repo,
            "stage": stage,
            "received_at": NOW,
            "payload": payload,
            "cycle_id": self.cycle_id,
            "content_hash": canonical_sha256(&payload),
            "prev_hash": prev,
        });
        // content_hash must be over the payload alone (producer sha()).
        let rec = {
            let mut rec = rec;
            let payload = rec.get("payload").expect("payload").clone();
            rec.as_object_mut()
                .expect("object")
                .insert("content_hash".to_string(), json!(canonical_sha256(&payload)));
            rec
        };
        self.bronze.push(rec.clone());
        rec
    }

    pub fn receipt(
        &mut self,
        repo: &str,
        stage: &str,
        preds: Vec<String>,
        evidence_hash: &str,
    ) -> Value {
        let issued_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0);
        let mut body = json!({
            "tenant": TENANT,
            "agent": "mitred.run_cycle",
            "target": repo,
            "stage": stage,
            "predecessors": preds,
            "evidence_hash": evidence_hash,
            "cycle_id": self.cycle_id,
            "issued_at": issued_at,
        });
        let hash = canonical_sha256(&body);
        let sig = hmac_sha256_hex(&self.key, hash.as_bytes());
        let obj = body.as_object_mut().expect("object");
        obj.insert("hash".to_string(), json!(hash));
        obj.insert("signature".to_string(), json!(sig));
        self.receipts.push(body.clone());
        body
    }
}

/// Per-repo outcome of a full DAG run.
pub struct Outcome {
    pub repo: String,
    pub mode: String, // "full_local_static" | "ci_evidence_only"
    pub cycle_id: String,
    pub stages: Map<String, Value>,
    pub submit: Value,
}

pub fn run_repo_cycle(
    cyc: &mut Cycle,
    repo: &str,
    path: Option<&Path>,
    ci: &Value,
) -> Outcome {
    let tip = match path {
        Some(p) => git(p, &["rev-parse", "HEAD"]),
        None => "no-local-clone".to_string(),
    };
    let cycle_id = make_cycle_id(repo, &cyc.run_started, &tip);
    cyc.cycle_id = Some(cycle_id.clone());
    let mut stages: Map<String, Value> = Map::new();
    let mut done: HashMap<String, Value> = HashMap::new();

    macro_rules! stage {
        ($name:expr, $payload:expr) => {{
            let payload: Value = $payload;
            let rec = cyc.emit(repo, $name, payload.clone());
            let content_hash = rec
                .get("content_hash")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let preds: Vec<String> = dag_predecessors($name)
                .iter()
                .filter_map(|p| {
                    done.get(*p)
                        .and_then(|r| r.get("hash"))
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string())
                })
                .collect();
            let receipt = cyc.receipt(repo, $name, preds, &content_hash);
            done.insert($name.to_string(), receipt);
            stages.insert($name.to_string(), payload);
        }};
    }

    let submit = json!({"human_gate": "paused", "approved": false, "external_submission": false});
    let ci_repo = ci.get(repo).cloned().unwrap_or(Value::Null);
    let runs: Vec<Value> = ci_repo
        .get("runs")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let ci_workflows = ci_repo
        .get("workflows")
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);

    match path {
        None => {
            stage!("scope", json!({"mode": "ci_evidence_only", "local_clone": false, "lane_closed": "local_clone_absent"}));
            stage!("enumerate", json!({"lane_closed": "local_clone_absent", "workflows_known": ci_workflows}));
            stage!("assess", json!({"ci_runs_recorded": runs.len()}));
            stage!("intel", json!({"source": "ci-crossfyre-uniform-2026-12-29 evidence", "runs_captured": runs.len()}));
            stage!("framework", json!({"frameworks": ["attack", "d3fend"], "mapping": "ci lanes only"}));
            stage!("scan", json!({"lane_closed": "local_clone_absent", "candidates": 0}));
            stage!("verify", json!({"verified": if runs.is_empty() { "no_evidence" } else { "ci_evidence_present" }, "findings_validated": 0}));
            stage!("quantify", json!({"calibration": "UNCALIBRATED", "candidates": 0}));
            stage!("report", json!({"report_ready": !runs.is_empty(), "mode": "ci_evidence_summary"}));
            Outcome {
                repo: repo.to_string(),
                mode: "ci_evidence_only".to_string(),
                cycle_id,
                stages,
                submit,
            }
        }
        Some(path) => {
            let hist = history(path);
            let commits = hist.get("commits").and_then(|v| v.as_i64()).unwrap_or(0);
            stage!("scope", json!({"path": path.to_string_lossy(), "head": git(path, &["rev-parse", "HEAD"]), "branch": git(path, &["branch", "--show-current"]), "history": hist, "authorised_scope": "own_repo_local_static"}));
            let enum1 = enumerate_repo(path);
            stage!("enumerate", enum1.clone());
            let scan_counts = scan_repo(path);
            let file_count = enum1.get("file_count").and_then(|v| v.as_u64()).unwrap_or(0);
            let workflows_n = enum1
                .get("workflows")
                .and_then(|v| v.as_array())
                .map(|a| a.len())
                .unwrap_or(0);
            let cargo_manifests = enum1
                .get("cargo_manifests")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            stage!("assess", json!({"history_commits": commits, "workflows_present": workflows_n, "cargo_manifests": cargo_manifests}));
            stage!("intel", json!({"ci_runs_recorded": runs.len(), "ci_source": "ci-crossfyre-uniform-2026-12-29"}));
            stage!("framework", json!({"frameworks": ["attack", "atlas", "d3fend", "capec", "cwe"], "mapping": "stage outputs tagged; findings require defence mapping"}));
            stage!("scan", scan_counts.clone());
            let enum2 = enumerate_repo(path);
            stage!("verify", json!({"inventory_hash_match": enum2.get("inventory_hash") == enum1.get("inventory_hash"), "reproduction": "deterministic re-enumeration", "findings_validated": 0, "candidates_are_leads_only": true}));
            let pattern_leads: u64 = scan_counts
                .get("pattern_counts")
                .and_then(|v| v.as_object())
                .map(|m| m.values().filter_map(|v| v.as_u64()).sum())
                .unwrap_or(0);
            let files_scanned = scan_counts
                .get("files_scanned")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            stage!("quantify", json!({"calibration": "UNCALIBRATED", "pattern_leads": pattern_leads, "files": file_count, "commits": commits}));
            stage!("report", json!({"report_ready": true, "summary": format!("{repo}: {file_count} files, {commits} commits, {files_scanned} scanned, 0 validated findings")}));
            Outcome {
                repo: repo.to_string(),
                mode: "full_local_static".to_string(),
                cycle_id,
                stages,
                submit,
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Medallion: silver via the daf-medallion gate + mode stamping; B1 gold
// ---------------------------------------------------------------------------

/// Bronze -> silver, the ONLY route to gold. The gate itself is
/// `daf_medallion::quarantine::to_silver` (PR #76), called with the
/// receipt index and an HMAC verification closure over the persisted
/// prototype key. When `modes` (repo -> producer mode) is supplied,
/// every silver record is stamped with a typed `mode` — the
/// run_cycles addition on top of the gate's output shape.
pub fn to_silver(
    bronze: &[Value],
    receipts: Option<&[Value]>,
    key: Option<&[u8]>,
    modes: Option<&HashMap<String, String>>,
) -> GateOutcome {
    let index = receipts.map(ReceiptIndex::from_receipts);
    let verify: Option<Box<dyn Fn(&Value) -> bool>> = match key {
        Some(k) => {
            let k = k.to_vec();
            Some(Box::new(move |r: &Value| {
                let expect = hmac_sha256_hex(&k, canonical_sha256(&receipt_body(r)).as_bytes());
                r.get("signature").and_then(|v| v.as_str()) == Some(expect.as_str())
            }))
        }
        None => None,
    };
    let mut outcome = gate_to_silver(
        bronze,
        index.as_ref(),
        verify.as_deref(),
        TENANT,
    );
    if let Some(modes) = modes {
        for rec in outcome.silver.iter_mut() {
            let repo = rec
                .get("repo")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let stamped = match modes.get(&repo).map(|s| s.as_str()) {
                Some("full_local_static") => "full",
                Some("ci_evidence_only") => "ci_evidence",
                _ => "full",
            };
            if let Some(obj) = rec.as_object_mut() {
                obj.insert("mode".to_string(), json!(stamped));
            }
        }
    }
    outcome
}

/// B1 substance test over a cycle's stage payloads: a cycle has
/// substance iff enumerate counted files OR scan scanned files OR the
/// cycle saw commits OR pattern leads. All null/zero -> empty cycle.
pub fn cycle_substance(stages: &Map<String, Value>) -> bool {
    let get = |stage: &str| stages.get(stage).cloned().unwrap_or(Value::Null);
    let enum_p = get("enumerate");
    let scan_p = get("scan");
    let quant_p = get("quantify");
    let truthy_num = |v: Option<&Value>| -> bool {
        v.and_then(|v| v.as_i64()).map(|n| n != 0).unwrap_or(false)
    };
    let lead_total: i64 = match scan_p.get("pattern_counts") {
        Some(Value::Object(m)) => m.values().filter_map(|v| v.as_i64()).sum(),
        _ => scan_p
            .get("candidates")
            .and_then(|v| v.as_i64())
            .unwrap_or(0),
    };
    truthy_num(enum_p.get("file_count"))
        || truthy_num(scan_p.get("files_scanned"))
        || truthy_num(quant_p.get("commits"))
        || truthy_num(quant_p.get("pattern_leads"))
        || lead_total != 0
}

/// B1 + Leo ruling (2026-12-30): gold is produced ONLY from silver.
/// Every gold record names its silver parent hash; a report-stage
/// candidate whose hash is not in the silver output set is REFUSED —
/// counted in `refused`, never silently dropped. The gold record's
/// mode is read from its typed silver parent. `outcomes` maps repo ->
/// producer mode (`full_local_static` / `ci_evidence_only`).
/// Returns (gold, refused).
pub fn to_gold(
    silver: &[Value],
    outcomes: &HashMap<String, String>,
) -> (Vec<Value>, Vec<Value>) {
    let mut gold = Vec::new();
    let mut refused = Vec::new();
    let silver_hashes: HashSet<&str> = silver
        .iter()
        .filter_map(|r| r.get("content_hash").and_then(|v| v.as_str()))
        .collect();
    let mut by_repo_stage: HashMap<String, Map<String, Value>> = HashMap::new();
    for rec in silver {
        if let (Some(repo), Some(stage)) = (
            rec.get("repo").and_then(|v| v.as_str()),
            rec.get("stage").and_then(|v| v.as_str()),
        ) {
            by_repo_stage
                .entry(repo.to_string())
                .or_default()
                .insert(stage.to_string(), rec.get("payload").cloned().unwrap_or(Value::Null));
        }
    }
    for rec in silver {
        if rec.get("stage").and_then(|v| v.as_str()) != Some("report") {
            continue;
        }
        let repo = rec
            .get("repo")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let content_hash = rec
            .get("content_hash")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if !silver_hashes.contains(content_hash) {
            // Unreachable by construction; enforced anyway (mirrors Python).
            refused.push(json!({"repo": repo, "content_hash": content_hash, "reason": "no_silver_parent"}));
            continue;
        }
        let producer_mode = outcomes
            .get(&repo)
            .map(|s| s.as_str())
            .unwrap_or_else(|| panic!("outcome missing for repo {repo}"));
        let base = json!({
            "repo": repo,
            "silver_parent_hash": content_hash,
            "cycle_id": rec.get("cycle_id").cloned().unwrap_or(Value::Null),
            "submit_approved": false,
            "content_hash": content_hash,
            "lineage": rec.get("lineage").cloned().unwrap_or(Value::Null),
        });
        let report_ready = rec
            .get("payload")
            .and_then(|p| p.get("report_ready"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let mut rec_gold = base;
        let obj = rec_gold.as_object_mut().expect("object");
        if rec.get("mode").and_then(|v| v.as_str()) == Some("ci_evidence") {
            obj.insert("report_ready".to_string(), json!(report_ready));
            obj.insert("mode".to_string(), json!("ci_evidence"));
            obj.insert("gold_type".to_string(), json!("ci_evidence"));
            obj.insert("producer_mode".to_string(), json!(producer_mode));
        } else {
            let empty = Map::new();
            let stages = by_repo_stage.get(&repo).unwrap_or(&empty);
            let substance = cycle_substance(stages);
            obj.insert(
                "report_ready".to_string(),
                json!(if substance { report_ready } else { false }),
            );
            obj.insert("mode".to_string(), json!("full"));
            obj.insert(
                "gold_type".to_string(),
                json!(if substance { "full" } else { "empty_cycle" }),
            );
            obj.insert("producer_mode".to_string(), json!(producer_mode));
            obj.insert("substance".to_string(), json!(substance));
        }
        gold.push(rec_gold);
    }
    (gold, refused)
}

/// Win/loss ledger emission: settled outcomes only. B1: a full-mode
/// cycle without substance cannot settle.
pub fn build_ledger(outcomes: &[Outcome]) -> Vec<Value> {
    outcomes
        .iter()
        .map(|o| {
            let (settled, substance) = if o.mode == "full_local_static" {
                let inv = o
                    .stages
                    .get("verify")
                    .and_then(|v| v.get("inventory_hash_match"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let sub = cycle_substance(&o.stages);
                (inv && sub, Value::Bool(sub))
            } else {
                let ready = o
                    .stages
                    .get("report")
                    .and_then(|v| v.get("report_ready"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                (ready, Value::Null)
            };
            json!({
                "repo": o.repo,
                "outcome": if settled { "cycle_completed" } else { "cycle_inconclusive" },
                "settled": settled,
                "suppression_allowed": false,
                "mode": o.mode,
                "cycle_id": o.cycle_id,
                "substance": substance,
                "validated_findings": 0,
                "lesson": if o.mode == "full_local_static" { "deterministic re-enumeration held" } else { "local clone absent; CI-evidence cycle only" },
            })
        })
        .collect()
}

/// Verify every receipt: hash, HMAC signature against `key`, and a
/// unique binding to exactly one bronze record on
/// (evidence_hash, target, stage, cycle_id). Returns (verified, total).
pub fn verify_receipts(receipts: &[Value], bronze: &[Value], key: &[u8]) -> (usize, usize) {
    let mut ok = 0;
    for r in receipts {
        let body = receipt_body(r);
        let hash_ok = canonical_sha256(&body)
            == r.get("hash").and_then(|v| v.as_str()).unwrap_or("");
        let sig_expect = hmac_sha256_hex(key, canonical_sha256(&body).as_bytes());
        let sig_ok = r.get("signature").and_then(|v| v.as_str()) == Some(sig_expect.as_str());
        let bound = bronze
            .iter()
            .filter(|b| {
                b.get("content_hash") == r.get("evidence_hash")
                    && b.get("repo") == r.get("target")
                    && b.get("stage") == r.get("stage")
                    && (b.get("cycle_id").is_none()
                        || r.get("cycle_id").is_none()
                        || b.get("cycle_id") == r.get("cycle_id"))
            })
            .count();
        if hash_ok && sig_ok && bound == 1 {
            ok += 1;
        }
    }
    (ok, receipts.len())
}

/// Bronze hash-chain check: each record's prev_hash links to the
/// previous record's content_hash, GENESIS first.
pub fn bronze_chain_ok(bronze: &[Value]) -> bool {
    bronze.iter().enumerate().all(|(i, rec)| {
        let expected = if i == 0 {
            "GENESIS".to_string()
        } else {
            bronze[i - 1]
                .get("content_hash")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string()
        };
        rec.get("prev_hash").and_then(|v| v.as_str()) == Some(expected.as_str())
    })
}

/// Current UTC time as an ISO-8601 string (for `run_started`).
pub fn now_iso() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as i64;
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!(
        "{year:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}+00:00",
        tod / 3600,
        (tod % 3600) / 60,
        tod % 60
    )
}

/// Read a fresh 32-byte prototype cycle key from /dev/urandom.
/// (`read_exact` on a bounded buffer — /dev/urandom never EOFs, so an
/// unbounded `fs::read` would allocate until OOM; caught by the smoke
/// run, fixed here.)
pub fn fresh_key() -> Vec<u8> {
    use std::io::Read;
    let mut buf = [0u8; 32];
    match std::fs::File::open("/dev/urandom") {
        Ok(mut f) => {
            let _ = f.read_exact(&mut buf);
            buf.to_vec()
        }
        Err(_) => vec![0u8; 32],
    }
}

/// Load a .jsonl file into parsed values (empty lines skipped).
pub fn read_jsonl(path: &Path) -> std::io::Result<Vec<Value>> {
    let text = std::fs::read_to_string(path)?;
    let mut out = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        out.push(
            serde_json::from_str(line)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?,
        );
    }
    Ok(out)
}

/// Write values as .jsonl (one compact JSON object per line, no
/// trailing newline — matching the Python writer).
pub fn write_jsonl(path: &Path, values: &[Value]) -> std::io::Result<()> {
    let body = values
        .iter()
        .map(|v| serde_json::to_string(v).unwrap_or_default())
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(path, body)
}
