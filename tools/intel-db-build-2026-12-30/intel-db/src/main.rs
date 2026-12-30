//! intel-db — builder and query tool for mitred's intel DB.
//!
//! Medallion discipline (Leo's rule, no bypass):
//! - bronze = raw source pulls, byte-identical, hash-recorded by the
//!   download manifest (this tool never writes bronze);
//! - silver = normalised `IntelRecord`s (one JSON object per line),
//!   produced ONLY by the `mitred-intel` parsers (CISA KEV,
//!   Exploit-DB, OSV — which is also the GHSA schema — and NVD),
//!   merged across sources by CVE id via `Snapshot::from_ingests`;
//! - gold = the query-ready matched set Gate D / the P1 known-vuln
//!   prerequisite consults first: every silver record carrying a
//!   CVE id, plus per-source provenance and skip accounting.
//!
//! Key-gated OSINT adapters (Shodan, Censys, GreyNoise, FOFA,
//! ZoomEye) are built to the 2026-12-10 design
//! (`~/workspace/metis/osint/mitred-integration.md` §2): they exist,
//! they report their key status, and without a key they return a
//! typed MissingKey status and fetch nothing. Keys are read by
//! env-var NAME from the environment only; values are never
//! printed, logged, or stored.

#![forbid(unsafe_code)]

use mitred_intel::{
    IntelQuery, IntelRecord, Provenance, Snapshot, Source, lookup, parse_exploitdb, parse_kev,
    parse_nvd, parse_osv,
};
use mitred_intel::record::sha256_hex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Serializable mirror of `mitred_intel::IntelRecord` (the crate type
/// is deliberately not `Serialize`; this is the silver wire shape).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SilverRecord {
    primary_id: String,
    cve_id: Option<String>,
    sources: Vec<String>,
    known_exploited: bool,
    ransomware_known: bool,
    exploit_available: bool,
    cvss_base: Option<f32>,
    cvss_vector: Option<String>,
    cwe_ids: Vec<String>,
    affected_products: Vec<String>,
    title: Option<String>,
    summary: Option<String>,
    published: Option<String>,
    modified: Option<String>,
    kev_date_added: Option<String>,
    references: Vec<String>,
}

impl From<&IntelRecord> for SilverRecord {
    fn from(r: &IntelRecord) -> Self {
        SilverRecord {
            primary_id: r.primary_id.clone(),
            cve_id: r.cve_id.clone(),
            sources: r.sources.iter().map(|s| s.as_str().to_string()).collect(),
            known_exploited: r.known_exploited,
            ransomware_known: r.ransomware_known,
            exploit_available: r.exploit_available,
            cvss_base: r
                .cvss
                .as_ref()
                .and_then(|c| c.base_score_tenths)
                .map(|t| f32::from(t) / 10.0),
            cvss_vector: r.cvss.as_ref().and_then(|c| c.vector.clone()),
            cwe_ids: r.cwe_ids.iter().cloned().collect(),
            affected_products: r.affected_products.iter().cloned().collect(),
            title: r.title.clone(),
            summary: r.summary.clone(),
            published: r.published.clone(),
            modified: r.modified.clone(),
            kev_date_added: r.kev_date_added.clone(),
            references: r.references.iter().cloned().collect(),
        }
    }
}

impl From<&SilverRecord> for IntelRecord {
    fn from(s: &SilverRecord) -> Self {
        let mut r = IntelRecord::new(
            s.primary_id.clone(),
            s.cve_id.clone(),
            Source::Osv, // placeholder, replaced below by parsed sources
        );
        r.sources = s
            .sources
            .iter()
            .filter_map(|label| match label.as_str() {
                "cisa-kev" => Some(Source::CisaKev),
                "nvd" => Some(Source::Nvd),
                "osv" => Some(Source::Osv),
                "exploit-db" => Some(Source::ExploitDb),
                "vulnhub-fixture" => Some(Source::VulnHubFixture),
                _ => None,
            })
            .collect();
        if r.sources.is_empty() {
            r.sources = BTreeSet::from([Source::Osv]);
        }
        r.known_exploited = s.known_exploited;
        r.ransomware_known = s.ransomware_known;
        r.exploit_available = s.exploit_available;
        r.cvss = s.cvss_base.map(|score| mitred_intel::CvssScore {
            version: "3.1".to_string(),
            base_score_tenths: Some((score * 10.0).round() as u16),
            vector: s.cvss_vector.clone(),
        });
        r.cwe_ids = s.cwe_ids.iter().cloned().collect();
        r.affected_products = s.affected_products.iter().cloned().collect();
        r.title = s.title.clone();
        r.summary = s.summary.clone();
        r.published = s.published.clone();
        r.modified = s.modified.clone();
        r.kev_date_added = s.kev_date_added.clone();
        r.references = s.references.iter().cloned().collect();
        r
    }
}

#[derive(Debug, Default, Serialize)]
struct SourceCounts {
    source: String,
    documents: usize,
    records_in: usize,
    skipped: usize,
}

#[derive(Debug, Serialize)]
struct SnapshotMeta {
    built_at: String,
    silver_records: usize,
    gold_records: usize,
    gold_with_cve: usize,
    gold_known_exploited: usize,
    gold_exploit_available: usize,
    gold_multi_source: usize,
    skipped_total: usize,
    silver_sha256: String,
    per_source: Vec<SourceCounts>,
    provenances: Vec<String>,
    warnings_sample: Vec<String>,
}

fn list_files(dir: &Path, ext: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                out.extend(list_files(&p, ext));
            } else if p.extension().and_then(|x| x.to_str()) == Some(ext) {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

fn ingest_dir(
    bronze: &Path,
    sub: &str,
    ext: &str,
    at: &str,
    parse: fn(&[u8], &str, &str) -> Result<mitred_intel::Ingest, mitred_intel::IntelError>,
    label: &str,
    ingests: &mut Vec<mitred_intel::Ingest>,
    counts: &mut Vec<SourceCounts>,
) {
    let dir = bronze.join(sub);
    let files = list_files(&dir, ext);
    let mut c = SourceCounts {
        source: label.to_string(),
        ..Default::default()
    };
    for f in &files {
        let bytes = match fs::read(f) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("WARN read {}: {e}", f.display());
                continue;
            }
        };
        let origin = format!("bronze:{sub}/{}", f.file_name().unwrap().to_string_lossy());
        match parse(&bytes, &origin, at) {
            Ok(ing) => {
                c.documents += 1;
                c.records_in += ing.records.len();
                c.skipped += ing.skipped.len();
                ingests.push(ing);
            }
            Err(e) => {
                eprintln!("WARN parse {} rejected: {e}", f.display());
            }
        }
    }
    println!(
        "{label}: {} documents, {} records in, {} skipped",
        c.documents, c.records_in, c.skipped
    );
    counts.push(c);
}

fn cmd_build(bronze: &Path, staging: Option<&Path>, out: &Path, at: &str) -> Result<(), String> {
    fs::create_dir_all(out.join("silver")).map_err(|e| e.to_string())?;
    fs::create_dir_all(out.join("gold")).map_err(|e| e.to_string())?;
    let mut ingests: Vec<mitred_intel::Ingest> = Vec::new();
    let mut counts: Vec<SourceCounts> = Vec::new();

    ingest_dir(bronze, "cisa-kev", "json", at, parse_kev, "cisa-kev", &mut ingests, &mut counts);
    ingest_dir(bronze, "exploit-db", "csv", at, parse_exploitdb, "exploit-db", &mut ingests, &mut counts);
    ingest_dir(bronze, "nvd", "json", at, parse_nvd, "nvd", &mut ingests, &mut counts);
    // NVD yearly feeds exceed mitred-intel's 128 MiB per-document
    // cap; prep-nvd.sh partitions them (pure split, no
    // normalisation) into API-shaped pages under staging/nvd-pages.
    if let Some(st) = staging {
        let pages = st.join("nvd-pages");
        if pages.exists() {
            ingest_dir(&pages, "", "json", at, parse_nvd, "nvd", &mut ingests, &mut counts);
        }
        // OSV/GHSA bulk exports arrive as zips (bronze); extraction
        // is a pure unzip into staging/<name>/ of per-record JSON
        // files — the same OSV-schema parser ingests them.
        for sub in ["ghsa", "osv-npm", "osv-PyPI", "osv-crates.io", "osv-Go"] {
            let dir = st.join(sub);
            if dir.exists() {
                ingest_dir(&dir, "", "json", at, parse_osv, "osv", &mut ingests, &mut counts);
            }
        }
    }
    // OSV ecosystem exports and the GHSA export are the same OSV
    // schema; parse_osv is the single parser for both.
    for sub in ["ghsa", "osv-npm", "osv-PyPI", "osv-crates.io", "osv-Go"] {
        if bronze.join(sub).exists() {
            ingest_dir(bronze, sub, "json", at, parse_osv, "osv", &mut ingests, &mut counts);
        }
    }

    if ingests.is_empty() {
        return Err("no source documents ingested — bronze is empty".into());
    }
    let snapshot = Snapshot::from_ingests(ingests);
    let silver: Vec<SilverRecord> = snapshot.records.iter().map(SilverRecord::from).collect();
    let mut silver_bytes = String::new();
    for r in &silver {
        silver_bytes.push_str(&serde_json::to_string(r).map_err(|e| e.to_string())?);
        silver_bytes.push('\n');
    }
    let silver_path = out.join("silver/intel-records.jsonl");
    fs::write(&silver_path, &silver_bytes).map_err(|e| e.to_string())?;
    let silver_sha = sha256_hex(silver_bytes.as_bytes());

    // Gold: query-ready matched set — every record that carries a
    // CVE id (Gate D matches on CVE first), in silver order.
    let gold: Vec<&SilverRecord> = silver.iter().filter(|r| r.cve_id.is_some()).collect();
    let mut gold_bytes = String::new();
    for r in &gold {
        gold_bytes.push_str(&serde_json::to_string(r).map_err(|e| e.to_string())?);
        gold_bytes.push('\n');
    }
    fs::write(out.join("gold/intel-records-by-cve.jsonl"), &gold_bytes).map_err(|e| e.to_string())?;

    let meta = SnapshotMeta {
        built_at: at.to_string(),
        silver_records: silver.len(),
        gold_records: gold.len(),
        gold_with_cve: gold.len(),
        gold_known_exploited: gold.iter().filter(|r| r.known_exploited).count(),
        gold_exploit_available: gold.iter().filter(|r| r.exploit_available).count(),
        gold_multi_source: gold.iter().filter(|r| r.sources.len() > 1).count(),
        skipped_total: snapshot.skipped.len(),
        silver_sha256: silver_sha,
        per_source: counts,
        provenances: snapshot
            .provenances
            .iter()
            .map(|p: &Provenance| format!("{} {} {}", p.source.as_str(), p.origin_label, p.sha256_hex))
            .collect(),
        warnings_sample: snapshot.warnings.iter().take(20).cloned().collect(),
    };
    fs::write(
        out.join("silver/snapshot-meta.json"),
        serde_json::to_string_pretty(&meta).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    println!(
        "SILVER {} records | GOLD {} records (KEV {}, exploit-available {}, multi-source {}) | skipped {}",
        meta.silver_records,
        meta.gold_records,
        meta.gold_known_exploited,
        meta.gold_exploit_available,
        meta.gold_multi_source,
        meta.skipped_total
    );
    Ok(())
}

fn load_snapshot(silver_path: &Path) -> Result<Snapshot, String> {
    let text = fs::read_to_string(silver_path).map_err(|e| e.to_string())?;
    let mut records = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let s: SilverRecord = serde_json::from_str(line).map_err(|e| e.to_string())?;
        records.push(IntelRecord::from(&s));
    }
    Ok(Snapshot {
        records,
        provenances: Vec::new(),
        skipped: Vec::new(),
        warnings: Vec::new(),
    })
}

fn cmd_query(silver_path: &Path, query: IntelQuery) -> Result<(), String> {
    let snapshot = load_snapshot(silver_path)?;
    let a = lookup(&snapshot, &query).map_err(|e| e.to_string())?;
    println!("verdict: {:?}", a.verdict);
    println!("match_basis: {:?}", a.match_basis);
    println!("matched_record_ids: {:?}", a.matched_record_ids);
    println!("rationale: {}", a.prior.rationale);
    for id in &a.basis_record_ids {
        if let Some(rec) = snapshot.records.iter().find(|r| &r.primary_id == id) {
            let s = SilverRecord::from(rec);
            println!("{}", serde_json::to_string_pretty(&s).map_err(|e| e.to_string())?);
        }
    }
    Ok(())
}

/// Key-gated OSINT adapters (2026-12-10 design §2/§7). Each adapter
/// knows its env-var NAME; the value is only ever checked for
/// presence. Without a key the adapter is INERT: typed MissingKey,
/// no fetch attempted.
struct Adapter {
    name: &'static str,
    key_env: &'static str,
    role: &'static str,
}

const ADAPTERS: &[Adapter] = &[
    Adapter { name: "shodan", key_env: "MITRED_SHODAN_API_KEY", role: "exposed-service index (asset enrichment)" },
    Adapter { name: "censys", key_env: "MITRED_CENSYS_API_ID", role: "host/certificate index (asset enrichment)" },
    Adapter { name: "greynoise", key_env: "MITRED_GREYNOISE_API_KEY", role: "noise classification for observed IPs" },
    Adapter { name: "fofa", key_env: "MITRED_FOFA_API_KEY", role: "APAC-weighted asset index (paid API only)" },
    Adapter { name: "zoomeye", key_env: "MITRED_ZOOMEYE_API_KEY", role: "second-index cross-check" },
];

fn cmd_adapters() {
    for a in ADAPTERS {
        let present = env::var_os(a.key_env).is_some_and(|v| !v.is_empty());
        if present {
            println!("{}: key present ({}) — adapter armed, not exercised by this tool", a.name, a.key_env);
        } else {
            println!(
                "{}: INERT — MissingKey({}) — env var {} unset; role: {}",
                a.name, a.name, a.key_env, a.role
            );
        }
    }
    println!("keyless vuln-intel sources (KEV, Exploit-DB, OSV/GHSA, NVD) are NOT adapters: they are ingested by `build`.");
}

fn usage() -> ExitCode {
    eprintln!(
        "usage:\n  intel-db build --bronze DIR --out DIR --at ISO8601\n  intel-db query --silver FILE --cve CVE-YYYY-NNNN | --product NAME | --cwe CWE-NNN\n  intel-db adapters"
    );
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let get = |flag: &str| -> Option<String> {
        args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
    };
    let result = match args.first().map(String::as_str) {
        Some("build") => {
            let bronze = get("--bronze").map(PathBuf::from);
            let staging = get("--staging").map(PathBuf::from);
            let out = get("--out").map(PathBuf::from);
            let at = get("--at");
            match (bronze, out, at) {
                (Some(b), Some(o), Some(a)) => cmd_build(&b, staging.as_deref(), &o, &a),
                _ => return usage(),
            }
        }
        Some("query") => {
            let silver = get("--silver").map(PathBuf::from);
            let q = if let Some(c) = get("--cve") {
                IntelQuery::by_cve(&c)
            } else if let Some(p) = get("--product") {
                IntelQuery::by_product(&p)
            } else if let Some(w) = get("--cwe") {
                IntelQuery::by_cwe(&w)
            } else {
                return usage();
            };
            match silver {
                Some(s) => cmd_query(&s, q),
                None => return usage(),
            }
        }
        Some("adapters") => {
            cmd_adapters();
            Ok(())
        }
        _ => return usage(),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
