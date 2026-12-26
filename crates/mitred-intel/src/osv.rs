//! OSV record parser (api.osv.dev / OSV schema).
//!
//! Accepted shapes (verified against the live API 2026-12-18,
//! `GET /v1/vulns/GHSA-jfh8-c2jp-5v3q`): a single OSV record object,
//! or a query response `{vulns: [...]}`. Record fields used: `id`,
//! `aliases`, `summary`, `published`, `modified`, `severity[]`
//! (`{type: CVSS_V3|CVSS_V4, score: <vector>}`), `affected[]`
//! (`package {name, ecosystem}`), `references[]` (`{type, url}`),
//! `database_specific.cwe_ids`, `schema_version`.
//!
//! Fail-closed rules:
//! - Record `id` must be present and non-empty; `published` /
//!   `modified`, when present, must be ISO datetimes.
//! - CVE identity comes from `aliases` (or the `id` itself when it
//!   is a CVE id). Multiple distinct CVE aliases: the
//!   lexicographically smallest becomes the record's CVE and the
//!   rest are kept as references with a warning — never silently
//!   merged into the wrong CVE.
//! - `database_specific.cwe_ids` values must all be valid
//!   `CWE-<n>` or the record is skipped.
//! - OSV severity carries a CVSS *vector*, not a numeric score.
//!   The vector is stored with `base_score_tenths: None`; this
//!   crate does not compute CVSS scores from vectors (a wrong
//!   computation would be worse than an honest absence).
//! - `exploit_available` is set only on an `EVIDENCE` reference
//!   (OSV's type for exploit evidence), not on advisory/web links.

use serde::Deserialize;
use serde_json::Value;

use crate::error::{IntelError, SkippedRecord};
use crate::record::{
    CvssScore, Ingest, IntelRecord, Provenance, Source, is_iso_datetime, normalize_cve_id,
    normalize_cwe_id,
};

#[derive(Debug, Deserialize)]
struct OsvRecord {
    id: String,
    schema_version: Option<String>,
    summary: Option<String>,
    aliases: Option<Vec<String>>,
    published: Option<String>,
    modified: Option<String>,
    severity: Option<Vec<OsvSeverity>>,
    affected: Option<Vec<OsvAffected>>,
    references: Option<Vec<OsvReference>>,
    database_specific: Option<OsvDatabaseSpecific>,
}

#[derive(Debug, Deserialize)]
struct OsvSeverity {
    #[serde(rename = "type")]
    severity_type: String,
    score: String,
}

#[derive(Debug, Deserialize)]
struct OsvAffected {
    package: Option<OsvPackage>,
}

#[derive(Debug, Deserialize)]
struct OsvPackage {
    name: String,
    ecosystem: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OsvReference {
    #[serde(rename = "type")]
    reference_type: String,
    url: String,
}

#[derive(Debug, Deserialize)]
struct OsvDatabaseSpecific {
    cwe_ids: Option<Vec<String>>,
}

/// Parse OSV JSON bytes: one record, or a `{vulns: [...]}` query
/// response. No network access.
pub fn parse_osv(
    bytes: &[u8],
    origin_label: &str,
    recorded_at: &str,
) -> Result<Ingest, IntelError> {
    let mut provenance = Provenance::new(Source::Osv, origin_label, recorded_at, None, bytes)?;
    let root: Value = serde_json::from_slice(bytes).map_err(|e| IntelError::MalformedJson {
        source: Source::Osv,
        detail: e.to_string(),
    })?;
    let raw_records: Vec<Value> = match root.get("vulns") {
        Some(Value::Array(vulns)) => vulns.clone(),
        Some(_) => {
            return Err(IntelError::DocumentRejected {
                source: Source::Osv,
                reason: "vulns field is present but not an array".to_string(),
            });
        }
        None => vec![root],
    };

    let mut records = Vec::new();
    let mut skipped = Vec::new();
    let mut warnings = Vec::new();
    let mut schema_versions = Vec::new();
    for (index, raw) in raw_records.into_iter().enumerate() {
        let identifier = raw.get("id").and_then(Value::as_str).map(str::to_string);
        match parse_record(raw, &mut warnings) {
            Ok((record, schema_version)) => {
                if let Some(version) = schema_version {
                    schema_versions.push(version);
                }
                records.push(record);
            }
            Err(reason) => skipped.push(SkippedRecord {
                source: Source::Osv,
                index,
                identifier,
                reason,
            }),
        }
    }
    schema_versions.sort();
    schema_versions.dedup();
    provenance.feed_version = match schema_versions.len() {
        0 => None,
        1 => Some(schema_versions.remove(0)),
        _ => Some(schema_versions.join(",")),
    };
    warnings.sort();
    Ok(Ingest {
        provenance,
        records,
        skipped,
        warnings,
    })
}

fn parse_record(
    raw: Value,
    warnings: &mut Vec<String>,
) -> Result<(IntelRecord, Option<String>), String> {
    let osv: OsvRecord =
        serde_json::from_value(raw).map_err(|e| format!("record shape invalid: {e}"))?;
    if osv.id.trim().is_empty() {
        return Err("record id is empty".to_string());
    }
    for (field, value) in [("published", &osv.published), ("modified", &osv.modified)] {
        if let Some(value) = value
            && !is_iso_datetime(value)
        {
            return Err(format!("invalid {field} {value:?}"));
        }
    }

    // CVE identity: id itself, else aliases.
    let mut cve_aliases: Vec<String> = Vec::new();
    if let Some(cve) = normalize_cve_id(&osv.id) {
        cve_aliases.push(cve);
    }
    for alias in osv.aliases.clone().unwrap_or_default() {
        if let Some(cve) = normalize_cve_id(&alias)
            && !cve_aliases.contains(&cve)
        {
            cve_aliases.push(cve);
        }
    }
    cve_aliases.sort();
    let cve_id = cve_aliases.first().cloned();
    let primary_id = cve_id.clone().unwrap_or_else(|| osv.id.clone());

    let mut record = IntelRecord::new(primary_id, cve_id, Source::Osv);
    if cve_aliases.len() > 1 {
        warnings.push(format!(
            "{}: multiple CVE aliases {:?}; merged under {} only, others kept as references",
            osv.id, cve_aliases, cve_aliases[0]
        ));
        for extra in &cve_aliases[1..] {
            record.references.insert(extra.clone());
        }
    }
    if record.cve_id.is_some() && osv.id != record.primary_id {
        record.references.insert(osv.id.clone());
    }
    record.summary = osv.summary;
    record.published = osv.published;
    record.modified = osv.modified;

    for severity in osv.severity.unwrap_or_default() {
        if severity.severity_type == "CVSS_V3" || severity.severity_type == "CVSS_V4" {
            // Vector form: "CVSS:3.1/AV:N/…". Version is the token
            // after "CVSS:"; anything else is stored verbatim as
            // the vector with version "unknown" rather than guessed.
            let version = severity
                .score
                .strip_prefix("CVSS:")
                .and_then(|rest| rest.split('/').next())
                .unwrap_or("unknown")
                .to_string();
            record.cvss = Some(CvssScore {
                version,
                base_score_tenths: None,
                vector: Some(severity.score),
            });
            break;
        }
    }
    for affected in osv.affected.unwrap_or_default() {
        if let Some(package) = affected.package {
            let label = match package.ecosystem {
                Some(ecosystem) if !ecosystem.trim().is_empty() => {
                    format!("{}:{}", ecosystem.trim(), package.name.trim())
                }
                _ => package.name.trim().to_string(),
            };
            record.affected_products.insert(label);
        }
    }
    for reference in osv.references.unwrap_or_default() {
        if reference.reference_type == "EVIDENCE" {
            record.exploit_available = true;
        }
        record.references.insert(reference.url);
    }
    if let Some(cwe_ids) = osv.database_specific.and_then(|specific| specific.cwe_ids) {
        for cwe in cwe_ids {
            let normalized =
                normalize_cwe_id(&cwe).ok_or_else(|| format!("invalid cwe_ids value {cwe:?}"))?;
            record.cwe_ids.insert(normalized);
        }
    }
    Ok((record, osv.schema_version))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &[u8] = include_bytes!("../fixtures/osv-excerpt.json");
    const ORIGIN: &str = "fixture:excerpt of live OSV record fetched 2026-12-18";
    const AT: &str = "2026-12-18T00:56:14Z";

    #[test]
    fn osv_parses_real_excerpt_fixture() {
        let ingest = parse_osv(FIXTURE, ORIGIN, AT).expect("excerpt parses");
        assert_eq!(ingest.records.len(), 1);
        assert!(ingest.skipped.is_empty());
        let record = &ingest.records[0];
        assert_eq!(record.cve_id.as_deref(), Some("CVE-2021-44228"));
        assert!(record.references.contains("GHSA-jfh8-c2jp-5v3q"));
        assert!(record.cwe_ids.contains("CWE-917"));
        assert!(
            record
                .affected_products
                .contains("Maven:org.apache.logging.log4j:log4j-core")
        );
        let cvss = record.cvss.as_ref().expect("cvss vector present");
        assert_eq!(cvss.version, "3.1");
        // OSV gives a vector, not a number: absence stays absence.
        assert_eq!(cvss.base_score_tenths, None);
        assert!(!record.known_exploited);
        assert!(!record.exploit_available);
    }

    #[test]
    fn osv_parses_query_response_shape() {
        let doc = br#"{"vulns":[
          {"id":"CVE-2023-34362","summary":"SAMPLE"},
          {"id":"GHSA-xxxx-yyyy-zzzz","aliases":["CVE-2021-44228"],
           "references":[{"type":"EVIDENCE","url":"https://example.invalid/poc"}]}
        ]}"#;
        let ingest = parse_osv(doc, "fixture:SAMPLE authored", AT).expect("parses");
        assert_eq!(ingest.records.len(), 2);
        assert!(ingest.records[1].exploit_available);
        assert_eq!(ingest.records[1].cve_id.as_deref(), Some("CVE-2021-44228"));
    }

    #[test]
    fn osv_rejects_malformed_json_and_bad_vulns_shape() {
        assert!(matches!(
            parse_osv(b"nope", ORIGIN, AT),
            Err(IntelError::MalformedJson { .. })
        ));
        assert!(matches!(
            parse_osv(br#"{"vulns":{}}"#, ORIGIN, AT),
            Err(IntelError::DocumentRejected { .. })
        ));
    }

    #[test]
    fn osv_skips_record_with_invalid_cwe() {
        let doc = br#"{"id":"GHSA-aaaa-bbbb-cccc",
                       "database_specific":{"cwe_ids":["not-a-cwe"]}}"#;
        let ingest = parse_osv(doc, "fixture:SAMPLE authored", AT).expect("document parses");
        assert_eq!(ingest.records.len(), 0);
        assert_eq!(ingest.skipped.len(), 1);
        assert_eq!(
            ingest.skipped[0].identifier.as_deref(),
            Some("GHSA-aaaa-bbbb-cccc")
        );
    }
}
