//! NVD CVE API 2.0 response parser.
//!
//! Response shape (verified against the live API 2026-12-18 for
//! CVE-2021-44228): `{resultsPerPage, startIndex, totalResults,
//! format: "NVD_CVE", version: "2.0", timestamp, vulnerabilities:
//! [{cve: {id, published, lastModified, descriptions[], metrics{},
//! weaknesses[], configurations[], references[], cisaExploitAdd?…}}]}`.
//!
//! Fail-closed rules:
//! - `format` must be `NVD_CVE` and `version` must be a `2.x`
//!   string; an unknown major version rejects the document rather
//!   than being parsed on a guess.
//! - `totalResults` must be >= the number of entries in this page
//!   (the API pages; a page claiming more entries than the total is
//!   corrupt).
//! - Per entry: valid CVE id and ISO `published`/`lastModified`.
//! - CVSS: `cvssMetricV40` > `V31` > `V30` > `V2`, `Primary` before
//!   `Secondary`; `baseScore` must be within 0.0..=10.0 or the entry
//!   is skipped. Stored as integer tenths.
//! - Weakness values `NVD-CWE-Other` / `NVD-CWE-noinfo` are
//!   documented NVD placeholders, not weaknesses: dropped with a
//!   warning count, never turned into a CWE id. Any other malformed
//!   weakness value skips the entry.
//! - `cisaExploitAdd` present ⇒ `known_exploited` (NVD mirrors KEV).
//! - Affected products come from `configurations` CPE 2.3 criteria
//!   with `vulnerable: true` (vendor + product tokens). Capped per
//!   record at [`MAX_PRODUCTS_PER_RECORD`], sorted before capping
//!   so truncation is deterministic, and reported as a warning.
//!   CPE escaping (`\:` inside a token) is not decoded — a known,
//!   documented limitation; vendor/product tokens in practice do
//!   not contain escaped colons.

use serde::Deserialize;
use serde_json::Value;

use crate::error::{IntelError, SkippedRecord};
use crate::record::{
    CvssScore, Ingest, IntelRecord, Provenance, Source, is_iso_date, is_iso_datetime,
    normalize_cve_id, normalize_cwe_id,
};

/// Per-record cap on CPE-derived affected products.
pub const MAX_PRODUCTS_PER_RECORD: usize = 512;

#[derive(Debug, Deserialize)]
struct NvdDocument {
    #[serde(rename = "totalResults")]
    total_results: u64,
    format: String,
    version: String,
    vulnerabilities: Vec<Value>,
}

#[derive(Debug, Deserialize)]
struct NvdCve {
    id: String,
    published: String,
    #[serde(rename = "lastModified")]
    last_modified: String,
    descriptions: Option<Vec<NvdDescription>>,
    metrics: Option<Value>,
    weaknesses: Option<Vec<NvdWeakness>>,
    configurations: Option<Vec<Value>>,
    references: Option<Vec<NvdReference>>,
    #[serde(rename = "cisaExploitAdd")]
    cisa_exploit_add: Option<String>,
}

#[derive(Debug, Deserialize)]
struct NvdDescription {
    lang: String,
    value: String,
}

#[derive(Debug, Deserialize)]
struct NvdWeakness {
    description: Vec<NvdDescription>,
}

#[derive(Debug, Deserialize)]
struct NvdReference {
    url: String,
}

/// Parse one NVD CVE API 2.0 response page from raw bytes.
/// No network access; API keys/rate limits are the caller's concern
/// at fetch time, recorded via `origin_label`.
pub fn parse_nvd(
    bytes: &[u8],
    origin_label: &str,
    recorded_at: &str,
) -> Result<Ingest, IntelError> {
    let mut provenance = Provenance::new(Source::Nvd, origin_label, recorded_at, None, bytes)?;
    let doc: NvdDocument =
        serde_json::from_slice(bytes).map_err(|e| IntelError::MalformedJson {
            source: Source::Nvd,
            detail: e.to_string(),
        })?;
    if doc.format != "NVD_CVE" {
        return Err(IntelError::DocumentRejected {
            source: Source::Nvd,
            reason: format!("format {:?} is not NVD_CVE", doc.format),
        });
    }
    if !doc.version.starts_with("2.") {
        return Err(IntelError::DocumentRejected {
            source: Source::Nvd,
            reason: format!(
                "unsupported NVD API version {:?} (this parser implements 2.x only)",
                doc.version
            ),
        });
    }
    if doc.total_results < doc.vulnerabilities.len() as u64 {
        return Err(IntelError::DocumentRejected {
            source: Source::Nvd,
            reason: format!(
                "totalResults {} is less than {} entries in page",
                doc.total_results,
                doc.vulnerabilities.len()
            ),
        });
    }
    provenance.feed_version = Some(doc.version);

    let mut records = Vec::new();
    let mut skipped = Vec::new();
    let mut warnings = Vec::new();
    for (index, raw) in doc.vulnerabilities.into_iter().enumerate() {
        let identifier = raw
            .pointer("/cve/id")
            .and_then(Value::as_str)
            .map(str::to_string);
        match parse_entry(raw, &mut warnings) {
            Ok(record) => records.push(record),
            Err(reason) => skipped.push(SkippedRecord {
                source: Source::Nvd,
                index,
                identifier,
                reason,
            }),
        }
    }
    warnings.sort();
    Ok(Ingest {
        provenance,
        records,
        skipped,
        warnings,
    })
}

fn parse_entry(raw: Value, warnings: &mut Vec<String>) -> Result<IntelRecord, String> {
    let cve_value = raw
        .get("cve")
        .cloned()
        .ok_or_else(|| "entry has no cve object".to_string())?;
    let cve: NvdCve =
        serde_json::from_value(cve_value).map_err(|e| format!("cve shape invalid: {e}"))?;
    let cve_id = normalize_cve_id(&cve.id).ok_or_else(|| format!("invalid cve id {:?}", cve.id))?;
    if !is_iso_datetime(&cve.published) {
        return Err(format!("invalid published {:?}", cve.published));
    }
    if !is_iso_datetime(&cve.last_modified) {
        return Err(format!("invalid lastModified {:?}", cve.last_modified));
    }

    let mut record = IntelRecord::new(cve_id.clone(), Some(cve_id), Source::Nvd);
    record.published = Some(cve.published);
    record.modified = Some(cve.last_modified);
    if let Some(descriptions) = cve.descriptions {
        record.summary = descriptions
            .into_iter()
            .find(|d| d.lang == "en")
            .map(|d| d.value);
    }
    if let Some(metrics) = &cve.metrics {
        record.cvss = extract_cvss(metrics)?;
    }
    let mut placeholders = 0usize;
    for weakness in cve.weaknesses.unwrap_or_default() {
        for description in weakness.description {
            if description.lang != "en" {
                continue;
            }
            match description.value.as_str() {
                "NVD-CWE-Other" | "NVD-CWE-noinfo" => placeholders += 1,
                value => {
                    let normalized = normalize_cwe_id(value)
                        .ok_or_else(|| format!("invalid weakness value {value:?}"))?;
                    record.cwe_ids.insert(normalized);
                }
            }
        }
    }
    if placeholders > 0 {
        warnings.push(format!(
            "{}: dropped {placeholders} NVD CWE placeholder value(s) (NVD-CWE-Other/noinfo are not weaknesses)",
            record.primary_id
        ));
    }
    if let Some(configurations) = &cve.configurations {
        let mut products = Vec::new();
        for configuration in configurations {
            collect_cpe_products(configuration, &mut products)?;
        }
        products.sort();
        products.dedup();
        if products.len() > MAX_PRODUCTS_PER_RECORD {
            warnings.push(format!(
                "{}: affected products capped at {MAX_PRODUCTS_PER_RECORD} of {} CPE-derived entries (sorted, deterministic)",
                record.primary_id,
                products.len()
            ));
            products.truncate(MAX_PRODUCTS_PER_RECORD);
        }
        record.affected_products.extend(products);
    }
    for reference in cve.references.unwrap_or_default() {
        record.references.insert(reference.url);
    }
    if let Some(date_added) = cve.cisa_exploit_add {
        if !is_iso_date(&date_added) {
            return Err(format!("invalid cisaExploitAdd {date_added:?}"));
        }
        record.known_exploited = true;
        record.kev_date_added = Some(date_added);
    }
    Ok(record)
}

/// Pick the best CVSS metric: V40 > V31 > V30 > V2, Primary first.
/// A present-but-out-of-range base score is a record rejection, not
/// a silent drop — the feed said something impossible.
fn extract_cvss(metrics: &Value) -> Result<Option<CvssScore>, String> {
    for key in [
        "cvssMetricV40",
        "cvssMetricV31",
        "cvssMetricV30",
        "cvssMetricV2",
    ] {
        let Some(raw_entries) = metrics.get(key) else {
            continue;
        };
        let entries = raw_entries.as_array().ok_or_else(|| {
            format!("{key} is present but not an array; refusing to drop the metric silently")
        })?;
        if entries.is_empty() {
            continue;
        }
        let chosen = entries
            .iter()
            .find(|e| e.get("type").and_then(Value::as_str) == Some("Primary"))
            .unwrap_or(&entries[0]);
        let data = chosen
            .get("cvssData")
            .ok_or_else(|| format!("{key} entry has no cvssData"))?;
        let version = data
            .get("version")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("{key} cvssData has no version"))?
            .to_string();
        let base = data
            .get("baseScore")
            .and_then(Value::as_f64)
            .ok_or_else(|| format!("{key} cvssData has no numeric baseScore"))?;
        if !(0.0..=10.0).contains(&base) {
            return Err(format!("{key} baseScore {base} outside 0.0..=10.0"));
        }
        return Ok(Some(CvssScore {
            version,
            base_score_tenths: Some((base * 10.0).round() as u16),
            vector: data
                .get("vectorString")
                .and_then(Value::as_str)
                .map(str::to_string),
        }));
    }
    Ok(None)
}

/// Recursively collect `vendor product` from CPE 2.3 criteria with
/// `vulnerable: true` anywhere under a configuration node.
fn collect_cpe_products(node: &Value, out: &mut Vec<String>) -> Result<(), String> {
    match node {
        Value::Object(map) => {
            if let Some(matches) = map.get("cpeMatch").and_then(Value::as_array) {
                for entry in matches {
                    let vulnerable = match entry.get("vulnerable") {
                        None => false,
                        Some(v) => v.as_bool().ok_or_else(|| {
                            "cpeMatch vulnerable is present but not a bool".to_string()
                        })?,
                    };
                    if !vulnerable {
                        continue;
                    }
                    if let Some(criteria) = entry.get("criteria").and_then(Value::as_str)
                        && let Some(product) = cpe_vendor_product(criteria)
                    {
                        out.push(product);
                    }
                }
            }
            for value in map.values() {
                collect_cpe_products(value, out)?;
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_cpe_products(item, out)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// `cpe:2.3:a:apache:log4j:2.14.1:…` → `apache log4j`.
/// Returns `None` for non-CPE-2.3 strings and wildcard vendor/product.
fn cpe_vendor_product(criteria: &str) -> Option<String> {
    let parts: Vec<&str> = criteria.split(':').collect();
    if parts.len() < 5 || parts[0] != "cpe" || parts[1] != "2.3" {
        return None;
    }
    let vendor = parts[3];
    let product = parts[4];
    if vendor == "*" || vendor == "-" || product == "*" || product == "-" {
        return None;
    }
    Some(format!(
        "{} {}",
        vendor.replace('_', " "),
        product.replace('_', " ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &[u8] = include_bytes!("../fixtures/nvd-excerpt.json");
    const ORIGIN: &str = "fixture:excerpt of live NVD API 2.0 response fetched 2026-12-18";
    const AT: &str = "2026-12-18T00:56:14Z";

    #[test]
    fn nvd_parses_real_excerpt_fixture() {
        let ingest = parse_nvd(FIXTURE, ORIGIN, AT).expect("excerpt parses");
        assert_eq!(ingest.records.len(), 1);
        assert!(ingest.skipped.is_empty());
        assert_eq!(ingest.provenance.feed_version.as_deref(), Some("2.0"));
        let record = &ingest.records[0];
        assert_eq!(record.cve_id.as_deref(), Some("CVE-2021-44228"));
        // NVD mirrors KEV via cisaExploitAdd.
        assert!(record.known_exploited);
        assert_eq!(record.kev_date_added.as_deref(), Some("2021-12-10"));
        let cvss = record.cvss.as_ref().expect("cvss present");
        assert_eq!(cvss.version, "3.1");
        assert_eq!(cvss.base_score_tenths, Some(100));
        assert_eq!(cvss.base_score_display().as_deref(), Some("10.0"));
        assert!(record.cwe_ids.contains("CWE-917"));
        assert!(!record.affected_products.is_empty());
    }

    #[test]
    fn nvd_rejects_unknown_major_version() {
        let doc = br#"{"totalResults":0,"format":"NVD_CVE","version":"3.0","vulnerabilities":[]}"#;
        assert!(matches!(
            parse_nvd(doc, ORIGIN, AT),
            Err(IntelError::DocumentRejected { .. })
        ));
    }

    #[test]
    fn nvd_rejects_malformed_json() {
        assert!(matches!(
            parse_nvd(b"[", ORIGIN, AT),
            Err(IntelError::MalformedJson { .. })
        ));
    }

    #[test]
    fn nvd_skips_out_of_range_cvss_and_drops_placeholders_with_warning() {
        let doc = br#"{
          "totalResults": 2, "format": "NVD_CVE", "version": "2.0",
          "vulnerabilities": [
            {"cve": {"id":"CVE-2021-44228","published":"2021-12-10T10:15:09.143",
                     "lastModified":"2021-12-10T10:15:09.143",
                     "metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":
                       {"version":"3.1","baseScore":11.0}}]}}},
            {"cve": {"id":"CVE-2023-34362","published":"2023-06-02T00:00:00.000",
                     "lastModified":"2023-06-02T00:00:00.000",
                     "weaknesses":[{"description":[
                       {"lang":"en","value":"NVD-CWE-Other"},
                       {"lang":"en","value":"CWE-89"}]}]}}
          ]
        }"#;
        let ingest = parse_nvd(doc, "fixture:SAMPLE authored", AT).expect("document parses");
        assert_eq!(ingest.records.len(), 1);
        assert_eq!(ingest.skipped.len(), 1);
        assert!(ingest.skipped[0].reason.contains("baseScore"));
        assert!(ingest.records[0].cwe_ids.contains("CWE-89"));
        assert_eq!(ingest.warnings.len(), 1);
        assert!(ingest.warnings[0].contains("placeholder"));
    }
}
