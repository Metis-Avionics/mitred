//! knowledge-maintenance — periodic estate knowledge-state maintenance.
//!
//! Ingests the estate's evidence (win/loss ledgers, mitred cycle medallion
//! dataset, policy-checker reports, finish-pack fingerprints) into an RDF
//! knowledge graph, runs the SPARQL derived-state query set, and writes a
//! hash-chained run receipt. Local knowledge state only: never pushes,
//! submits, or mutates any repository.
//!
//! SPARQL executor: the Rust Oxigraph store (oxigraph crate) — the same
//! engine family the medallion-cycles-insights work used via pyoxigraph.
//! It is NOT theLiGI's SPARQL executor (that one is a stub in the theLiGI
//! clone); this job names the real executor honestly.
//!
//! Fail-closed: any malformed JSON/JSONL line in a recorded source, any
//! missing recorded source, or any ledger entry with
//! suppression_allowed=true aborts the run with a FAILED report and a
//! non-zero exit. Nothing is silently skipped.
//!
//! Idempotent: inputs are content-hashed into a manifest; when the manifest
//! and the resulting graph hash match the previous run, the state outputs
//! (graph.nt, aggregates.json) are left byte-identical and the run report
//! records changed=false.

use oxigraph::model::*;
use oxigraph::sparql::QueryResults;
use oxigraph::store::Store;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

const BASE: &str = "https://metis.local/insight#";
const HOME_METIS: &str = "workspace/metis";

// ---------- small helpers ----------

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    format!("{:x}", h.finalize())
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Format epoch seconds as UTC `YYYY-MM-DDTHH:MM:SSZ` (civil-from-days).
fn fmt_utc(epoch: u64) -> String {
    let days = (epoch / 86_400) as i64;
    let secs = epoch % 86_400;
    let (hh, mm, ss) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

fn home() -> PathBuf {
    PathBuf::from(env::var("HOME").expect("HOME must be set"))
}

struct Ctx {
    store: Store,
}

impl Ctx {
    fn iri(&self, local: &str) -> NamedNode {
        NamedNode::new(format!("{BASE}{local}")).expect("valid IRI")
    }
    fn add(&mut self, s: &str, p: &str, o: &str) {
        let q = Quad::new(
            self.iri(s),
            self.iri(p),
            self.iri(o),
            GraphName::DefaultGraph,
        );
        self.store.insert(&q).expect("insert quad");
    }
    fn add_lit(&mut self, s: &str, p: &str, o: &str) {
        let q = Quad::new(
            self.iri(s),
            self.iri(p),
            Literal::new_simple_literal(o),
            GraphName::DefaultGraph,
        );
        self.store.insert(&q).expect("insert quad");
    }
    fn add_type(&mut self, s: &str, ty: &str) {
        let q = Quad::new(
            self.iri(s),
            NamedNode::new("http://www.w3.org/1999/02/22-rdf-syntax-ns#type").unwrap(),
            self.iri(ty),
            GraphName::DefaultGraph,
        );
        self.store.insert(&q).expect("insert quad");
    }
}

/// Resource-name sanitiser matching the insights work (underscores only).
fn rn(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

// ---------- source records ----------

#[derive(Default)]
struct SourceRec {
    path: String,
    sha256: String,
    bytes: u64,
    records: u64,
}

struct Ingest {
    sources: Vec<SourceRec>,
    ledger_entries: u64,
    bronze: u64,
    receipts: u64,
    gold: u64,
    policy_reports: u64,
    packs: BTreeMap<String, PackFp>,
}

#[derive(Clone, PartialEq)]
struct PackFp {
    files: u64,
    bytes: u64,
    max_mtime: u64,
}

fn read_source(path: &Path, sources: &mut Vec<SourceRec>) -> Result<Vec<u8>, String> {
    let data = fs::read(path).map_err(|e| format!("missing/unreadable recorded source {}: {e}", path.display()))?;
    sources.push(SourceRec {
        path: path.display().to_string(),
        sha256: sha256_hex(&data),
        bytes: data.len() as u64,
        records: 0,
    });
    Ok(data)
}

/// Parse a JSONL file strictly: every non-empty line must be valid JSON.
fn parse_jsonl(data: &[u8], path: &Path) -> Result<Vec<Value>, String> {
    let text = String::from_utf8(data.to_vec())
        .map_err(|e| format!("{} is not valid UTF-8: {e}", path.display()))?;
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let v: Value = serde_json::from_str(line).map_err(|e| {
            format!(
                "FAIL-CLOSED: malformed JSON at {} line {}: {e}",
                path.display(),
                i + 1
            )
        })?;
        out.push(v);
    }
    Ok(out)
}

fn get_str<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(|x| x.as_str())
}

// ---------- ingest: ledgers ----------

fn ingest_ledger_file(
    ctx: &mut Ctx,
    path: &Path,
    pack: &str,
    sources: &mut Vec<SourceRec>,
    seen_entries: &mut BTreeSet<String>,
) -> Result<u64, String> {
    let data = read_source(path, sources)?;
    let rows = parse_jsonl(&data, path)?;
    let mut n = 0u64;
    for row in &rows {
        // Estate invariant: suppression is never allowed. A violation is
        // corruption of the record, not a skippable row.
        if row.get("suppression_allowed").and_then(|x| x.as_bool()) == Some(true) {
            return Err(format!(
                "FAIL-CLOSED: suppression_allowed=true found in {} — estate invariant violated",
                path.display()
            ));
        }
        let line_hash = sha256_hex(serde_json::to_string(row).unwrap().as_bytes());
        let eid = format!("entry_{}", &line_hash[..16]);
        if seen_entries.insert(eid.clone()) {
            ctx.add_type(&eid, "LedgerEntry");
            if let Some(o) = get_str(row, "outcome") {
                ctx.add_lit(&eid, "outcome", o);
            }
            if let Some(l) = get_str(row, "lane") {
                ctx.add_lit(&eid, "lane", l);
            }
            if let Some(d) = get_str(row, "date") {
                ctx.add_lit(&eid, "date", d);
            }
            let label_owned: String = get_str(row, "entry")
                .map(|e| e.chars().take(80).collect())
                .unwrap_or_default();
            let label = get_str(row, "sub_lane")
                .or_else(|| get_str(row, "id"))
                .unwrap_or(&label_owned);
            if !label.is_empty() {
                ctx.add_lit(&eid, "label", label);
            }
            // Settled state: explicit boolean wins; outcome=="settled"
            // (per-pack schema) also records settled=true.
            let settled = row
                .get("settled")
                .and_then(|x| x.as_bool())
                .or_else(|| {
                    if get_str(row, "outcome") == Some("settled") {
                        Some(true)
                    } else {
                        None
                    }
                });
            if let Some(s) = settled {
                ctx.add_lit(&eid, "settled", if s { "true" } else { "false" });
            }
            n += 1;
        }
        ctx.add(&eid, "inPack", &format!("pack_{}", rn(pack)));
    }
    if let Some(rec) = sources.last_mut() {
        rec.records = rows.len() as u64;
    }
    Ok(n)
}

// ---------- ingest: cycle medallion dataset + policy reports ----------

fn ingest_cycles(ctx: &mut Ctx, metis: &Path, ing: &mut Ingest) -> Result<(), String> {
    let ds = metis.join("finish/mitred-cycles-medallion-polars-2026-12-29/dataset");
    // bronze
    let p = ds.join("bronze.jsonl");
    let rows = parse_jsonl(&read_source(&p, &mut ing.sources)?, &p)?;
    for r in &rows {
        let repo = get_str(r, "repo").unwrap_or("unknown");
        let stage = get_str(r, "stage").unwrap_or("unknown");
        let rec = format!("rec_{}_{}", rn(repo), rn(stage));
        ctx.add_type(&rec, "BronzeRecord");
        ctx.add_type(&format!("repo_{}", rn(repo)), "Repo");
        ctx.add(&rec, "ofRepo", &format!("repo_{}", rn(repo)));
        ctx.add(&rec, "atStage", &format!("stage_{}", rn(stage)));
        ctx.add_type(&format!("stage_{}", rn(stage)), "Stage");
        ing.bronze += 1;
    }
    // receipts
    let p = ds.join("receipts.jsonl");
    let rows = parse_jsonl(&read_source(&p, &mut ing.sources)?, &p)?;
    for r in &rows {
        let h = get_str(r, "hash").unwrap_or("unknown");
        let rid = format!("receipt_{}", &h[..h.len().min(12)]);
        let target = get_str(r, "target").unwrap_or("unknown");
        let stage = get_str(r, "stage").unwrap_or("unknown");
        ctx.add_type(&rid, "Receipt");
        ctx.add_type(&format!("repo_{}", rn(target)), "Repo");
        ctx.add(&rid, "ofRepo", &format!("repo_{}", rn(target)));
        ctx.add(&rid, "atStage", &format!("stage_{}", rn(stage)));
        ctx.add_type(&format!("stage_{}", rn(stage)), "Stage");
        ing.receipts += 1;
    }
    // gold
    let p = ds.join("gold.jsonl");
    let rows = parse_jsonl(&read_source(&p, &mut ing.sources)?, &p)?;
    for r in &rows {
        let repo = get_str(r, "repo").unwrap_or("unknown");
        let g = format!("gold_{}", rn(repo));
        ctx.add_type(&g, "GoldRecord");
        ctx.add_type(&format!("repo_{}", rn(repo)), "Repo");
        ctx.add(&g, "ofRepo", &format!("repo_{}", rn(repo)));
        if let Some(m) = get_str(r, "mode") {
            ctx.add_lit(&g, "mode", m);
        }
        if let Some(rr) = r.get("report_ready").and_then(|x| x.as_bool()) {
            ctx.add_lit(&g, "reportReady", if rr { "true" } else { "false" });
        }
        ing.gold += 1;
    }
    // stage DAG edges (from the insights graph model)
    let edges = [
        ("scope", "enumerate"),
        ("enumerate", "assess"),
        ("enumerate", "intel"),
        ("assess", "framework"),
        ("assess", "scan"),
        ("intel", "framework"),
        ("intel", "scan"),
        ("scan", "verify"),
        ("verify", "quantify"),
        ("framework", "report"),
        ("quantify", "report"),
    ];
    for (a, b) in edges {
        ctx.add(&format!("stage_{a}"), "nextStage", &format!("stage_{b}"));
    }
    Ok(())
}

fn ingest_policy(ctx: &mut Ctx, metis: &Path, ing: &mut Ingest) -> Result<(), String> {
    let dir = metis.join("finish/policy-complexity-poweroften-release-2026-12-30/reports");
    let mut files: Vec<PathBuf> = fs::read_dir(&dir)
        .map_err(|e| format!("missing recorded source dir {}: {e}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().map(|x| x == "json").unwrap_or(false))
        .filter(|p| {
            p.file_name()
                .map(|n| n.to_string_lossy().ends_with(".report.json"))
                .unwrap_or(false)
        })
        .collect();
    files.sort();
    if files.is_empty() {
        return Err(format!(
            "FAIL-CLOSED: no policy reports found in {}",
            dir.display()
        ));
    }
    // rule -> producing stage, from the insights model (pe-2/pe-5: none)
    let produces: BTreeMap<&str, Option<&str>> = [
        ("pe_1", Some("verify")),
        ("pe_2", None),
        ("pe_3", Some("quantify")),
        ("pe_4", Some("framework")),
        ("pe_5", None),
    ]
    .into_iter()
    .collect();
    for f in &files {
        let data = read_source(f, &mut ing.sources)?;
        let rep: Value = serde_json::from_slice(&data)
            .map_err(|e| format!("FAIL-CLOSED: malformed JSON in {}: {e}", f.display()))?;
        let repo = get_str(&rep, "repo").unwrap_or("unknown");
        let rnn = rn(repo);
        let cert = format!("cert_{rnn}");
        ctx.add_type(&cert, "Certificate");
        ctx.add_type(&format!("repo_{rnn}"), "Repo");
        ctx.add(&cert, "ofRepo", &format!("repo_{rnn}"));
        if let Some(c) = get_str(&rep, "certificate") {
            ctx.add_lit(&cert, "status", c);
        }
        if let Some(rules) = rep.get("rules").and_then(|x| x.as_object()) {
            for (rule, v) in rules {
                let rl = rn(rule);
                let ev = format!("eval_{rnn}_{rl}");
                ctx.add_type(&ev, "RuleEval");
                ctx.add(&ev, "ofRepo", &format!("repo_{rnn}"));
                ctx.add(&ev, "forRule", &format!("rule_{rl}"));
                ctx.add_type(&format!("rule_{rl}"), "SpecRule");
                if let Some(st) = get_str(v, "status") {
                    ctx.add_lit(&ev, "status", st);
                }
            }
        }
        if let Some(rec) = ing.sources.last_mut() {
            rec.records = 1;
        }
        ing.policy_reports += 1;
    }
    for (rule, stage) in &produces {
        if let Some(st) = stage {
            ctx.add(
                &format!("rule_{rule}"),
                "evidenceFromStage",
                &format!("stage_{st}"),
            );
        }
    }
    Ok(())
}

// ---------- ingest: finish packs (fingerprints only; no content reads) ----------

fn fingerprint_pack(dir: &Path) -> PackFp {
    let mut fp = PackFp {
        files: 0,
        bytes: 0,
        max_mtime: 0,
    };
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let rd = match fs::read_dir(&d) {
            Ok(r) => r,
            Err(_) => continue,
        };
        for e in rd.flatten() {
            let p = e.path();
            let md = match fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(_) => continue,
            };
            let ft = md.file_type();
            if ft.is_symlink() {
                continue;
            } else if ft.is_dir() {
                // Skip regenerable / VCS bulk: ~90% of pack files live in
                // target/ and node_modules/ (build artefacts), and .git/
                // object stores dominate embedded clones. The fingerprint
                // covers the pack's authored content, which is what
                // "did this pack change" means.
                let name = e.file_name();
                let name = name.to_string_lossy();
                if name == "target" || name == "node_modules" || name == ".git" {
                    continue;
                }
                stack.push(p);
            } else if ft.is_file() {
                fp.files += 1;
                fp.bytes += md.len();
                if let Ok(t) = md.modified() {
                    let s = t.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
                    if s > fp.max_mtime {
                        fp.max_mtime = s;
                    }
                }
            }
        }
    }
    fp
}

fn ingest_packs(ctx: &mut Ctx, metis: &Path, ing: &mut Ingest) {
    let finish = metis.join("finish");
    let mut dirs: Vec<PathBuf> = fs::read_dir(&finish)
        .map(|rd| {
            rd.filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.is_dir())
                .collect()
        })
        .unwrap_or_default();
    dirs.sort();
    // The metadata walk is I/O-latency-bound on this filesystem; fan it
    // out over a small thread pool (std scoped threads), one pack per task.
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    let next = AtomicUsize::new(0);
    let results: Mutex<Vec<(String, PackFp)>> = Mutex::new(Vec::new());
    let workers = 12usize;
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::SeqCst);
                if i >= dirs.len() {
                    break;
                }
                let d = &dirs[i];
                let name = d
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default();
                let fp = fingerprint_pack(d);
                results.lock().unwrap().push((name, fp));
            });
        }
    });
    let mut fps: Vec<(String, PackFp)> = results.into_inner().unwrap();
    fps.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, fp) in fps {
        let node = format!("pack_{}", rn(&name));
        ctx.add_type(&node, "Pack");
        ctx.add_lit(&node, "name", &name);
        ctx.add_lit(
            &node,
            "fingerprint",
            &format!("{}:{}:{}", fp.files, fp.bytes, fp.max_mtime),
        );
        ing.packs.insert(name, fp);
    }
}

// ---------- SPARQL derived state ----------

fn q_pairs(store: &Store, sparql: &str, va: &str, vb: &str) -> Result<Vec<(String, String)>, String> {
    let res = store
        .query(&format!("PREFIX : <{BASE}> {sparql}"))
        .map_err(|e| format!("SPARQL error: {e}"))?;
    let mut out = Vec::new();
    if let QueryResults::Solutions(sols) = res {
        for sol in sols {
            let sol = sol.map_err(|e| format!("SPARQL solution error: {e}"))?;
            let a = sol.get(va).map(term_text).unwrap_or_default();
            let b = sol.get(vb).map(term_text).unwrap_or_default();
            out.push((a, b));
        }
    }
    Ok(out)
}

fn q_count(store: &Store, sparql: &str) -> Result<u64, String> {
    let pairs = q_pairs(store, sparql, "n", "n")?;
    match pairs.first() {
        Some((a, _)) => a
            .parse::<u64>()
            .map_err(|_| "SPARQL count not numeric".to_string()),
        None => Err("SPARQL count query returned no rows".to_string()),
    }
}

fn term_text(t: &Term) -> String {
    match t {
        Term::Literal(l) => l.value().to_string(),
        Term::NamedNode(n) => {
            let s = n.as_str();
            s.strip_prefix(BASE).unwrap_or(s).to_string()
        }
        _ => t.to_string(),
    }
}

fn run_queries(store: &Store) -> Result<Value, String> {
    let by_outcome = q_pairs(
        store,
        "SELECT ?outcome (COUNT(*) AS ?n) WHERE { ?e a :LedgerEntry ; :outcome ?outcome } GROUP BY ?outcome ORDER BY ?outcome",
        "outcome",
        "n",
    )?;
    let by_type = q_pairs(
        store,
        "SELECT ?t (COUNT(*) AS ?n) WHERE { ?s a ?t } GROUP BY ?t ORDER BY ?t",
        "t",
        "n",
    )?;
    let certs = q_pairs(
        store,
        "SELECT ?status (COUNT(*) AS ?n) WHERE { ?c a :Certificate ; :status ?status } GROUP BY ?status ORDER BY ?status",
        "status",
        "n",
    )?;
    let per_pack = q_pairs(
        store,
        "SELECT ?pack (COUNT(*) AS ?n) WHERE { ?e a :LedgerEntry ; :inPack ?pack } GROUP BY ?pack ORDER BY DESC(?n)",
        "pack",
        "n",
    )?;
    let open_debt = q_count(
        store,
        "SELECT (COUNT(*) AS ?n) WHERE { ?e a :LedgerEntry ; :settled \"false\" }",
    )?;
    let settled = q_count(
        store,
        "SELECT (COUNT(*) AS ?n) WHERE { ?e a :LedgerEntry ; :settled \"true\" }",
    )?;
    let gold_repos = q_pairs(
        store,
        "SELECT DISTINCT ?repo WHERE { ?g a :GoldRecord ; :ofRepo ?repo }",
        "repo",
        "repo",
    )?;
    let rules_never_pass = q_pairs(
        store,
        "SELECT DISTINCT ?rule WHERE { ?e a :RuleEval ; :forRule ?rule . FILTER NOT EXISTS { ?e2 a :RuleEval ; :forRule ?rule ; :status \"PASS\" } }",
        "rule",
        "rule",
    )?;
    let to_map = |pairs: Vec<(String, String)>| -> Value {
        let mut m = Map::new();
        for (k, v) in pairs {
            if let Ok(n) = v.parse::<u64>() {
                m.insert(k, json!(n));
            } else {
                m.insert(k, json!(v));
            }
        }
        Value::Object(m)
    };
    let to_list = |pairs: Vec<(String, String)>| -> Value {
        json!(pairs.into_iter().map(|(a, _)| a).collect::<Vec<_>>())
    };
    Ok(json!({
        "executor": "oxigraph-rust-store",
        "triple_count": store.len().map_err(|e| format!("store len: {e}"))?,
        "ledger_entries_by_outcome": to_map(by_outcome),
        "nodes_by_type": to_map(by_type),
        "certificates_by_status": to_map(certs),
        "ledger_entries_per_pack": to_map(per_pack),
        "ledger_settled_true": settled,
        "ledger_open_debt_settled_false": open_debt,
        "repos_with_gold": to_list(gold_repos),
        "rules_with_no_pass_anywhere": to_list(rules_never_pass),
    }))
}

// ---------- run machinery ----------

struct State {
    manifest_hash: String,
    graph_hash: String,
    receipt_hash: String,
    run_count: u64,
    packs: BTreeMap<String, PackFp>,
}

fn load_state(path: &Path) -> State {
    let default = State {
        manifest_hash: String::new(),
        graph_hash: String::new(),
        receipt_hash: "GENESIS".to_string(),
        run_count: 0,
        packs: BTreeMap::new(),
    };
    let data = match fs::read_to_string(path) {
        Ok(d) => d,
        Err(_) => return default,
    };
    let v: Value = match serde_json::from_str(&data) {
        Ok(v) => v,
        Err(_) => return default,
    };
    let mut packs = BTreeMap::new();
    if let Some(obj) = v.get("packs").and_then(|x| x.as_object()) {
        for (k, val) in obj {
            let parts: Vec<&str> = val.as_str().unwrap_or("0:0:0").split(':').collect();
            if parts.len() == 3 {
                packs.insert(
                    k.clone(),
                    PackFp {
                        files: parts[0].parse().unwrap_or(0),
                        bytes: parts[1].parse().unwrap_or(0),
                        max_mtime: parts[2].parse().unwrap_or(0),
                    },
                );
            }
        }
    }
    State {
        manifest_hash: v
            .get("manifest_hash")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        graph_hash: v
            .get("graph_hash")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        receipt_hash: v
            .get("receipt_hash")
            .and_then(|x| x.as_str())
            .unwrap_or("GENESIS")
            .to_string(),
        run_count: v.get("run_count").and_then(|x| x.as_u64()).unwrap_or(0),
        packs,
    }
}

fn fail(km: &Path, run_id: &str, msg: &str) -> ExitCode {
    eprintln!("knowledge-maintenance FAILED: {msg}");
    let runs = km.join("runs");
    let _ = fs::create_dir_all(&runs);
    let report = json!({
        "run_id": run_id,
        "status": "FAILED",
        "error": msg,
        "finished_utc": fmt_utc(now_epoch()),
    });
    let _ = fs::write(
        runs.join(format!("{run_id}-FAILED.json")),
        serde_json::to_string_pretty(&report).unwrap(),
    );
    ExitCode::from(2)
}

fn real_main() -> ExitCode {
    let home = home();
    let metis = home.join(HOME_METIS);
    let km = metis.join("knowledge-maintenance");
    let run_id = fmt_utc(now_epoch()).replace([':', '-'], "").replace('T', "-").replace('Z', "");
    let started = now_epoch();

    if let Err(e) = fs::create_dir_all(km.join("runs")) {
        eprintln!("cannot create {}: {e}", km.display());
        return ExitCode::from(2);
    }
    let prev_state = load_state(&km.join("state.json"));

    // ---- ingest ----
    let mut ctx = Ctx {
        store: Store::new().expect("oxigraph store"),
    };
    let mut ing = Ingest {
        sources: Vec::new(),
        ledger_entries: 0,
        bronze: 0,
        receipts: 0,
        gold: 0,
        policy_reports: 0,
        packs: BTreeMap::new(),
    };
    let mut seen: BTreeSet<String> = BTreeSet::new();

    // canonical merged ledger (required)
    let merged_rel = "finish/research-validate-extend-2026-12-30/win_loss_ledger_merged.jsonl";
    let merged_path = metis.join(merged_rel);
    match ingest_ledger_file(
        &mut ctx,
        &merged_path,
        "research-validate-extend-2026-12-30",
        &mut ing.sources,
        &mut seen,
    ) {
        Ok(n) => ing.ledger_entries += n,
        Err(e) => return fail(&km, &run_id, &e),
    }
    // per-pack ledger entries (depth 1 and 2 under finish/)
    let finish = metis.join("finish");
    let mut ledger_files: Vec<PathBuf> = Vec::new();
    if let Ok(rd) = fs::read_dir(&finish) {
        for e in rd.flatten() {
            let p1 = e.path().join("ledger-entries.jsonl");
            if p1.is_file() {
                ledger_files.push(p1);
            }
            if e.path().is_dir() {
                if let Ok(rd2) = fs::read_dir(e.path()) {
                    for e2 in rd2.flatten() {
                        let p2 = e2.path().join("ledger-entries.jsonl");
                        if p2.is_file() {
                            ledger_files.push(p2);
                        }
                    }
                }
            }
        }
    }
    ledger_files.sort();
    for lf in &ledger_files {
        let pack = lf
            .parent()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        match ingest_ledger_file(&mut ctx, lf, &pack, &mut ing.sources, &mut seen) {
            Ok(n) => ing.ledger_entries += n,
            Err(e) => return fail(&km, &run_id, &e),
        }
    }
    if let Err(e) = ingest_cycles(&mut ctx, &metis, &mut ing) {
        return fail(&km, &run_id, &e);
    }
    if let Err(e) = ingest_policy(&mut ctx, &metis, &mut ing) {
        return fail(&km, &run_id, &e);
    }
    ingest_packs(&mut ctx, &metis, &mut ing);

    // ---- manifest + graph hashes ----
    let mut manifest_src = String::new();
    for s in &ing.sources {
        manifest_src.push_str(&format!("{} {} {}\n", s.path, s.sha256, s.bytes));
    }
    let mut pack_names: Vec<&String> = ing.packs.keys().collect();
    pack_names.sort();
    for name in &pack_names {
        let fp = &ing.packs[*name];
        manifest_src.push_str(&format!("PACK {name} {}:{}:{}\n", fp.files, fp.bytes, fp.max_mtime));
    }
    let manifest_hash = sha256_hex(manifest_src.as_bytes());

    // sorted N-Triples dump -> stable graph hash + snapshot bytes
    let mut lines: Vec<String> = Vec::new();
    for q in ctx.store.iter() {
        match q {
            Ok(q) => lines.push(format!("{q}")),
            Err(e) => return fail(&km, &run_id, &format!("store iteration failed: {e}")),
        }
    }
    lines.sort();
    lines.dedup();
    let graph_text = lines.join("\n") + "\n";
    let graph_hash = sha256_hex(graph_text.as_bytes());

    // ---- derived state via SPARQL ----
    let aggregates = match run_queries(&ctx.store) {
        Ok(a) => a,
        Err(e) => return fail(&km, &run_id, &e),
    };

    // ---- change detection ----
    let mut packs_changed: Vec<String> = Vec::new();
    for (name, fp) in &ing.packs {
        match prev_state.packs.get(name) {
            Some(old) if old == fp => {}
            _ => packs_changed.push(name.clone()),
        }
    }
    let outputs_missing = !km.join("graph.nt").exists() || !km.join("aggregates.json").exists();
    let changed = manifest_hash != prev_state.manifest_hash
        || graph_hash != prev_state.graph_hash
        || outputs_missing;

    if changed {
        if let Err(e) = fs::write(km.join("graph.nt"), &graph_text) {
            return fail(&km, &run_id, &format!("cannot write graph.nt: {e}"));
        }
        let agg_text = serde_json::to_string_pretty(&aggregates).unwrap();
        if let Err(e) = fs::write(km.join("aggregates.json"), agg_text) {
            return fail(&km, &run_id, &format!("cannot write aggregates.json: {e}"));
        }
    }

    // ---- receipt chain ----
    let summary_for_receipt = format!(
        "{}|{}|{}|{}",
        run_id, manifest_hash, graph_hash, changed
    );
    let receipt_hash = sha256_hex(
        format!("{}|{}", prev_state.receipt_hash, summary_for_receipt).as_bytes(),
    );
    let receipt_line = json!({
        "run_id": run_id,
        "ts_utc": fmt_utc(now_epoch()),
        "prev": prev_state.receipt_hash,
        "hash": receipt_hash,
        "changed": changed,
        "graph_hash": graph_hash,
        "manifest_hash": manifest_hash,
    });
    {
        use std::io::Write;
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(km.join("receipts.jsonl"))
            .expect("open receipts.jsonl");
        writeln!(f, "{receipt_line}").expect("append receipt");
    }

    // ---- run report ----
    let report = json!({
        "run_id": run_id,
        "status": "OK",
        "changed": changed,
        "started_utc": fmt_utc(started),
        "finished_utc": fmt_utc(now_epoch()),
        "executor": "oxigraph-rust-store (oxigraph 0.5.14); NOT theLiGI's SPARQL executor (stub)",
        "manifest_hash": manifest_hash,
        "graph_hash": graph_hash,
        "receipt": receipt_hash,
        "prev_receipt": prev_state.receipt_hash,
        "ingested": {
            "ledger_entries_unique": ing.ledger_entries,
            "bronze_records": ing.bronze,
            "cycle_receipts": ing.receipts,
            "gold_records": ing.gold,
            "policy_reports": ing.policy_reports,
            "packs_fingerprinted": ing.packs.len(),
        },
        "packs_changed_since_last_run": packs_changed,
        "aggregates": aggregates,
        "sources": ing.sources.iter().map(|s| json!({
            "path": s.path, "sha256": s.sha256, "bytes": s.bytes, "records": s.records
        })).collect::<Vec<_>>(),
    });
    let report_path = km.join("runs").join(format!("{run_id}.json"));
    if let Err(e) = fs::write(&report_path, serde_json::to_string_pretty(&report).unwrap()) {
        eprintln!("cannot write run report: {e}");
        return ExitCode::from(2);
    }

    // ---- state ----
    let mut packs_obj = Map::new();
    for (k, fp) in &ing.packs {
        packs_obj.insert(
            k.clone(),
            json!(format!("{}:{}:{}", fp.files, fp.bytes, fp.max_mtime)),
        );
    }
    let state = json!({
        "manifest_hash": manifest_hash,
        "graph_hash": graph_hash,
        "receipt_hash": receipt_hash,
        "run_count": prev_state.run_count + 1,
        "last_run_id": run_id,
        "packs": packs_obj,
    });
    if let Err(e) = fs::write(
        km.join("state.json"),
        serde_json::to_string_pretty(&state).unwrap(),
    ) {
        eprintln!("cannot write state.json: {e}");
        return ExitCode::from(2);
    }

    println!(
        "knowledge-maintenance run {run_id}: changed={changed} triples={} entries={} packs_changed={}",
        ctx.store.len().unwrap_or(0),
        ing.ledger_entries,
        packs_changed.len()
    );
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    real_main()
}
