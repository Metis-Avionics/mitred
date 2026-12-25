//! CISA Known Exploited Vulnerabilities (KEV) catalog parser.
//!
//! Feed shape (verified against the live feed 2026-12-18,
//! catalogVersion 2026.12.17, count 1853):
//! `{title, catalogVersion, dateReleased, count, vulnerabilities[]}`,
//! each entry carrying `cveID, vendorProject, product,
//! vulnerabilityName, dateAdded, shortDescription, requiredAction,
//! dueDate, knownRansomwareCampaignUse, notes, cwes[]`.
//!
//! Fail-closed rules:
//! - `count` must equal the number of vulnerability entries, else
//!   the whole document is rejected (truncated/corrupt snapshot).
//! - `catalogVersion` must be present and non-empty; it becomes the
//!   provenance feed version. Pinning a specific catalog version is
//!   the caller's decision; this parser records, never assumes.
//! - Per entry: valid CVE id, `YYYY-MM-DD` `dateAdded`,
//!   `knownRansomwareCampaignUse` exactly `Known` or `Unknown`, and
//!   every `cwes` value a valid `CWE-<n>` — anything else skips the
//!   entry with accounting. Unknown *extra* fields are tolerated
//!   (the feed evolves; required-field strictness is the contract).

use serde::Deserialize;
use serde_json::Value;

use crate::error::{IntelError, SkippedRecord};
use crate::record::{
    Ingest, IntelRecord, Provenance, Source, is_iso_date, normalize_cve_id, normalize_cwe_id,
};

#[derive(Debug, Deserialize)]
struct KevDocument {
    #[serde(rename = "catalogVersion")]
    catalog_version: String,
    count: u64,
    vulnerabilities: Vec<Value>,
}

#[derive(Debug, Deserialize)]
struct KevEntry {
    #[serde(rename = "cveID")]
    cve_id: String,
    #[serde(rename = "vendorProject")]
    vendor_project: String,
    product: String,
    #[serde(rename = "vulnerabilityName")]
    vulnerability_name: String,
    #[serde(rename = "dateAdded")]
    date_added: String,
    #[serde(rename = "shortDescription")]
    short_description: String,
    #[serde(rename = "knownRansomwareCampaignUse")]
    known_ransomware_campaign_use: String,
    notes: Option<String>,
    cwes: Option<Vec<String>>,
}

/// Parse one KEV catalog document from raw bytes.
///
/// `origin_label` / `recorded_at` are caller-supplied provenance
/// (e.g. `live:<url>` vs `fixture:excerpt …`); empty values are
/// refused. This function performs no network access.
pub fn parse_kev(
    bytes: &[u8],
    origin_label: &str,
    recorded_at: &str,
) -> Result<Ingest, IntelError> {
    // Provenance first: refuse anonymous/oversized input before
    // spending effort parsing it. Feed version is filled in after
    // the document check.
    let mut provenance = Provenance::new(Source::CisaKev, origin_label, recorded_at, None, bytes)?;
    let doc: KevDocument =
        serde_json::from_slice(bytes).map_err(|e| IntelError::MalformedJson {
            source: Source::CisaKev,
            detail: e.to_string(),
        })?;
    if doc.catalog_version.trim().is_empty() {
        return Err(IntelError::DocumentRejected {
            source: Source::CisaKev,
            reason: "catalogVersion is empty".to_string(),
        });
    }
    if doc.count != doc.vulnerabilities.len() as u64 {
        return Err(IntelError::DocumentRejected {
            source: Source::CisaKev,
            reason: format!(
                "count {} does not match {} vulnerability entries (truncated or corrupt snapshot refused)",
                doc.count,
                doc.vulnerabilities.len()
            ),
        });
    }
    provenance.feed_version = Some(doc.catalog_version);

    let mut records = Vec::new();
    let mut skipped = Vec::new();
    for (index, raw) in doc.vulnerabilities.into_iter().enumerate() {
        let identifier = raw.get("cveID").and_then(Value::as_str).map(str::to_string);
        match parse_entry(raw) {
            Ok(record) => records.push(record),
            Err(reason) => skipped.push(SkippedRecord {
                source: Source::CisaKev,
                index,
                identifier,
                reason,
            }),
        }
    }
    Ok(Ingest {
        provenance,
        records,
        skipped,
        warnings: Vec::new(),
    })
}

fn parse_entry(raw: Value) -> Result<IntelRecord, String> {
    let entry: KevEntry =
        serde_json::from_value(raw).map_err(|e| format!("entry shape invalid: {e}"))?;
    let cve_id = normalize_cve_id(&entry.cve_id)
        .ok_or_else(|| format!("invalid cveID {:?}", entry.cve_id))?;
    if !is_iso_date(&entry.date_added) {
        return Err(format!("invalid dateAdded {:?}", entry.date_added));
    }
    let ransomware_known = match entry.known_ransomware_campaign_use.as_str() {
        "Known" => true,
        "Unknown" => false,
        other => {
            return Err(format!(
                "unknown knownRansomwareCampaignUse {other:?} (expected Known|Unknown)"
            ));
        }
    };
    let mut record = IntelRecord::new(cve_id.clone(), Some(cve_id), Source::CisaKev);
    record.known_exploited = true;
    record.ransomware_known = ransomware_known;
    record.kev_date_added = Some(entry.date_added);
    record.title = Some(entry.vulnerability_name);
    record.summary = Some(entry.short_description);
    record.affected_products.insert(format!(
        "{} {}",
        entry.vendor_project.trim(),
        entry.product.trim()
    ));
    for cwe in entry.cwes.unwrap_or_default() {
        let normalized =
            normalize_cwe_id(&cwe).ok_or_else(|| format!("invalid cwes value {cwe:?}"))?;
        record.cwe_ids.insert(normalized);
    }
    if let Some(notes) = entry.notes {
        let notes = notes.trim();
        if notes.starts_with("http://") || notes.starts_with("https://") {
            record.references.insert(notes.to_string());
        }
    }
    Ok(record)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &[u8] = include_bytes!("../fixtures/kev-excerpt.json");
    const ORIGIN: &str = "fixture:excerpt of live KEV feed fetched 2026-12-18";
    const AT: &str = "2026-12-18T00:56:14Z";

    #[test]
    fn kev_parses_real_excerpt_fixture() {
        let ingest = parse_kev(FIXTURE, ORIGIN, AT).expect("excerpt parses");
        assert_eq!(ingest.records.len(), 3);
        assert!(ingest.skipped.is_empty());
        assert_eq!(
            ingest.provenance.feed_version.as_deref(),
            Some("2026.12.17")
        );
        assert_eq!(ingest.provenance.sha256_hex.len(), 64);
        let log4shell = ingest
            .records
            .iter()
            .find(|r| r.cve_id.as_deref() == Some("CVE-2021-44228"))
            .expect("Log4Shell present in excerpt");
        assert!(log4shell.known_exploited);
        assert!(log4shell.ransomware_known);
        assert_eq!(log4shell.kev_date_added.as_deref(), Some("2021-12-10"));
        assert!(log4shell.cwe_ids.contains("CWE-502"));
        assert!(log4shell.affected_products.contains("Apache Log4j2"));
    }

    #[test]
    fn kev_rejects_count_mismatch_document() {
        let doc = br#"{"catalogVersion":"2026.12.17","count":1853,"vulnerabilities":[]}"#;
        assert!(matches!(
            parse_kev(doc, ORIGIN, AT),
            Err(IntelError::DocumentRejected { .. })
        ));
    }

    #[test]
    fn kev_rejects_malformed_json() {
        assert!(matches!(
            parse_kev(b"{not json", ORIGIN, AT),
            Err(IntelError::MalformedJson { .. })
        ));
    }

    #[test]
    fn kev_skips_bad_entries_with_accounting() {
        let doc = br#"{
          "catalogVersion": "SAMPLE-1",
          "count": 3,
          "vulnerabilities": [
            {"cveID":"CVE-2021-44228","vendorProject":"Apache","product":"Log4j2",
             "vulnerabilityName":"SAMPLE","dateAdded":"2021-12-10",
             "shortDescription":"SAMPLE","knownRansomwareCampaignUse":"Known",
             "cwes":["CWE-502"]},
            {"cveID":"NOT-A-CVE","vendorProject":"X","product":"Y",
             "vulnerabilityName":"SAMPLE","dateAdded":"2021-12-10",
             "shortDescription":"SAMPLE","knownRansomwareCampaignUse":"Unknown"},
            {"cveID":"CVE-2023-34362","vendorProject":"X","product":"Y",
             "vulnerabilityName":"SAMPLE","dateAdded":"2023-06-02",
             "shortDescription":"SAMPLE","knownRansomwareCampaignUse":"Maybe"}
          ]
        }"#;
        let ingest = parse_kev(doc, "fixture:SAMPLE authored", AT).expect("document parses");
        assert_eq!(ingest.records.len(), 1);
        assert_eq!(ingest.skipped.len(), 2);
        assert_eq!(ingest.skipped[0].identifier.as_deref(), Some("NOT-A-CVE"));
        assert!(
            ingest.skipped[1]
                .reason
                .contains("knownRansomwareCampaignUse")
        );
    }
}
