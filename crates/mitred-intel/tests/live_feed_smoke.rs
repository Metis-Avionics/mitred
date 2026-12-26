//! Smoke test against real downloaded feed documents.
//!
//! Ignored by default: the crate performs no network access and
//! the default test suite must stay hermetic. To run, download the
//! feeds and point `MITRED_INTEL_LIVE_DIR` at the directory:
//!
//! ```text
//! curl -o kev.json https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
//! curl -o osv.json https://api.osv.dev/v1/vulns/GHSA-jfh8-c2jp-5v3q
//! curl -o nvd.json 'https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-44228'
//! curl -o files_exploits.csv https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv
//! MITRED_INTEL_LIVE_DIR=/path/to/dir cargo test --test live_feed_smoke -- --ignored
//! ```
//!
//! Each file present is parsed and must yield records; missing
//! files are reported, not silently passed. First verified
//! 2026-12-18 against KEV catalogVersion 2026.12.17 (1853 entries).

use std::path::PathBuf;

use mitred_intel::{parse_exploitdb, parse_kev, parse_nvd, parse_osv};

fn live_dir() -> PathBuf {
    std::env::var("MITRED_INTEL_LIVE_DIR")
        .map(PathBuf::from)
        .expect("MITRED_INTEL_LIVE_DIR must point at downloaded feed files")
}

fn read(name: &str) -> Option<Vec<u8>> {
    let path = live_dir().join(name);
    match std::fs::read(&path) {
        Ok(bytes) => Some(bytes),
        Err(error) => {
            eprintln!("skipping {name}: {error}");
            None
        }
    }
}

#[test]
#[ignore = "requires downloaded live feed files; see module docs"]
fn live_feeds_parse() {
    let at = "live-smoke";
    let mut checked = 0;

    if let Some(bytes) = read("kev.json") {
        let ingest = parse_kev(&bytes, "live:cisa-kev", at).expect("live KEV parses");
        eprintln!(
            "KEV catalogVersion={:?} records={} skipped={}",
            ingest.provenance.feed_version,
            ingest.records.len(),
            ingest.skipped.len()
        );
        assert!(!ingest.records.is_empty());
        checked += 1;
    }
    if let Some(bytes) = read("nvd.json") {
        let ingest = parse_nvd(&bytes, "live:nvd", at).expect("live NVD parses");
        eprintln!(
            "NVD records={} skipped={}",
            ingest.records.len(),
            ingest.skipped.len()
        );
        assert!(!ingest.records.is_empty());
        checked += 1;
    }
    if let Some(bytes) = read("osv.json") {
        let ingest = parse_osv(&bytes, "live:osv", at).expect("live OSV parses");
        eprintln!(
            "OSV records={} skipped={}",
            ingest.records.len(),
            ingest.skipped.len()
        );
        assert!(!ingest.records.is_empty());
        checked += 1;
    }
    if let Some(bytes) = read("files_exploits.csv") {
        let ingest = parse_exploitdb(&bytes, "live:exploit-db", at).expect("live EDB parses");
        eprintln!(
            "Exploit-DB records={} skipped={}",
            ingest.records.len(),
            ingest.skipped.len()
        );
        assert!(!ingest.records.is_empty());
        checked += 1;
    }
    assert!(
        checked > 0,
        "no live feed files found in MITRED_INTEL_LIVE_DIR"
    );
}
