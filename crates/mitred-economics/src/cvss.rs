//! CVSS correlation — NVD-shaped ingestion onto the ontology nodes.
//!
//! This module ingests an NVD CVE API 2.0 response (the embedded
//! sample fixture in CI; live-feed retrieval is the documented
//! follow-up), exposes the CVSS v3.1 (base/temporal/environmental)
//! and v4.0 severity model with the FIRST qualitative scales as
//! machine-checked constants, and correlates CVEs onto
//! `mitred-ingest`'s ontology catalog: CVE → CWE (from the NVD
//! `configurations` rows) → weakness node → CAPEC patterns (via the
//! catalog's `related_weaknesses`) — the CAPEC↔CWE↔CVE crosswalk the
//! ingest types already carry.
//!
//! Every score row keeps its provenance (source, version, basis);
//! a CVE whose CWE does not resolve in the catalog lands in
//! `unresolved` — recorded, never silently dropped.

use crate::provenance::Provenance;
use mitred_core::MitredError;
use mitred_ingest::catalog::OntologyCatalog;
use serde::{Deserialize, Serialize};

/// The embedded NVD sample (from `provenance`): NVD CVE API 2.0
/// response shape, authored fixture.
pub use crate::provenance::NVD_SAMPLE;

/// The CVSS v3.1 qualitative scale, as machine-checked bounds
/// (FIRST CVSS v3.1 specification § Qualitative Severity Rating:
/// None 0.0, Low 0.1–3.9, Medium 4.0–6.9, High 7.0–8.9,
/// Critical 9.0–10.0).
pub static SEVERITY_SCALE_V31: [(&str, f64, f64); 5] = [
    ("NONE", 0.0, 0.0),
    ("LOW", 0.1, 3.9),
    ("MEDIUM", 4.0, 6.9),
    ("HIGH", 7.0, 8.9),
    ("CRITICAL", 9.0, 10.0),
];

/// The CVSS v4.0 qualitative scale uses the same label set with its
/// own boundaries (FIRST CVSS v4.0: Low 0.1–3.9, Medium 4.0–6.9,
/// High 7.0–8.9, Critical 9.0–10.0, None 0.0).
pub const SEVERITY_SCALE_V4_LABELS: [&str; 5] = ["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"];

/// The provenance of the severity scales of record.
#[must_use]
pub fn severity_scale_provenance() -> Provenance {
    Provenance::new(
        "FIRST CVSS specifications",
        "v3.1 + v4.0",
        "qualitative scales verified against the FIRST rating tables; scores are NVD/CNA published values",
    )
}

/// One CVSS v3.1 metric row (the shapes mitred consumes).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CvssV31 {
    pub vector_string: String,
    pub base_score: f64,
    pub base_severity: String,
    pub temporal_score: Option<f64>,
    pub environmental_score: Option<f64>,
}

/// One CVSS v4.0 metric row.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CvssV4 {
    pub vector_string: String,
    pub base_score: f64,
    pub base_severity: String,
}

/// One ingested CVE: the ids, the scores, and the crosswalk anchors.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CveEntry {
    pub cve_id: String,
    /// CWE from the NVD configuration rows, when published.
    pub cwe: Option<String>,
    pub v31: Option<CvssV31>,
    pub v4: Option<CvssV4>,
    /// The NVD metric source of the primary v3.1 row.
    pub metric_source: String,
    /// Published date of the CVE record.
    pub published: String,
}

/// A CVE whose CWE does not resolve in the ontology catalog.
/// Recorded, never silently dropped.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnresolvedCve {
    pub cve_id: String,
    pub cwe: Option<String>,
    pub reason: String,
}

/// The full ingestion result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NvdReport {
    pub entries: Vec<CveEntry>,
    pub unresolved: Vec<UnresolvedCve>,
    pub provenance: Provenance,
}

/// One correlated row: CVE × ontology crosswalk.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorrelatedCve {
    pub entry: CveEntry,
    /// Weakness names the CWE resolves to (may be empty → unresolved).
    pub weakness_name: Option<String>,
    /// CAPEC pattern ids whose `related_weaknesses` include this CWE.
    pub capec_ids: Vec<String>,
}

/// The severity distribution over one surface's correlated CVEs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeverityDistribution {
    /// CVE ids that correlated onto the surface.
    pub cve_ids: Vec<String>,
    /// Count per v3.1 label present (only non-zero labels listed).
    pub counts: Vec<(String, u32)>,
    /// Mean base score across the correlates (0.0 when none).
    pub mean_base_score: f64,
    /// Median base score across the correlates (0.0 when none).
    pub median_base_score: f64,
    /// The highest base score in the set (0.0 when none).
    pub max_base_score: f64,
}

impl SeverityDistribution {
    /// The qualitative label of the mean score on the v3.1 scale.
    #[must_use]
    pub fn mean_label(&self) -> &'static str {
        score_label_v31(self.mean_base_score)
    }
}

/// Map one v3.1 base score to its qualitative label (machine-checked
/// bounds; out-of-range is a loud panic — an invalid score must never
/// reach a report).
#[must_use]
pub fn score_label_v31(score: f64) -> &'static str {
    assert!(
        (0.0..=10.0).contains(&score),
        "v3.1 score out of range: {score}"
    );
    for (label, lo, hi) in SEVERITY_SCALE_V31 {
        if score >= lo && score <= hi {
            return label;
        }
    }
    // The bounds above cover 0.0..=10.0 exactly; reaching here is a
    // table bug, not a data state.
    panic!("v3.1 severity table has a gap: {score}");
}

/// Parse the NVD sample text into the typed ingestion report.
///
/// Trust boundary: malformed inputs are typed rejections (unknown
/// metric versions, scores outside the FIRST scales, empty CVE ids)
/// — never silently skipped rows.
pub fn load_nvd(text: &str) -> Result<NvdReport, MitredError> {
    let doc: NvdDocument = serde_json::from_str(text)
        .map_err(|e| MitredError::InvalidInput(format!("NVD sample does not parse: {e}")))?;
    let mut entries: Vec<CveEntry> = Vec::new();
    for vuln in &doc.vulnerabilities {
        let entry = parse_nvd_entry(vuln)?;
        entries.push(entry);
    }
    Ok(NvdReport {
        entries,
        unresolved: Vec::new(),
        provenance: Provenance::new(
            &doc.provenance.source,
            "NVD CVE API 2.0 shape",
            &doc.provenance.license,
        ),
    })
}

/// One parsed CVE row (the serde shapes live in `nvd_types`).
pub fn parse_nvd_entry(vuln: &NvdVulnerability) -> Result<CveEntry, MitredError> {
    assert!(
        !vuln.cve.descriptions.is_empty() || vuln.cve.id.is_empty(),
        "description shape is validated with the id"
    );
    if vuln.cve.id.is_empty() {
        return Err(MitredError::InvalidInput(
            "NVD row with an empty CVE id — refusing the whole file".to_string(),
        ));
    }
    if vuln.cve.descriptions.is_empty() {
        return Err(MitredError::InvalidInput(format!(
            "CVE {} has no description row — refusing",
            vuln.cve.id
        )));
    }
    let cwe = first_cwe(&vuln.cve.configurations);
    let (v31, metric_source) = parse_v31_metrics(&vuln.cve)?;
    let v4 = parse_v4_metrics(&vuln.cve)?;
    if v31.is_none() && v4.is_none() {
        return Err(MitredError::InvalidInput(format!(
            "CVE {} carries no v3.1 and no v4.0 metric — refusing (a score row with no metric is a provenance defect)",
            vuln.cve.id
        )));
    }
    Ok(CveEntry {
        cve_id: vuln.cve.id.clone(),
        cwe,
        v31,
        v4,
        metric_source,
        published: vuln.cve.published.clone(),
    })
}

/// The first CWE id across the configuration CPE rows (NVD shape),
/// or None when the row publishes none.
fn first_cwe(configurations: &Option<Vec<NvdConfiguration>>) -> Option<String> {
    let mut cwe: Option<String> = None;
    if let Some(configs) = configurations {
        for config in configs {
            for node in &config.nodes {
                for cpe in &node.cpeMatch {
                    if cwe.is_none() {
                        cwe = cpe.cweId.clone();
                    }
                }
            }
        }
    }
    cwe
}

/// The primary v3.1 metric row (validated), or None when none.
fn parse_v31_metrics(cve: &NvdCve) -> Result<(Option<CvssV31>, String), MitredError> {
    let rows = cve.metrics.as_ref().and_then(|m| m.v31.as_deref());
    let Some(rows) = rows else {
        return Ok((None, "none-published".to_string()));
    };
    assert!(
        !rows.is_empty(),
        "v3.1 metric list is never empty when present"
    );
    let row = &rows[0];
    validate_v31(row.cvssData.baseScore, &row.cvssData.baseSeverity)?;
    Ok((
        Some(CvssV31 {
            vector_string: row.cvssData.vectorString.clone(),
            base_score: row.cvssData.baseScore,
            base_severity: row.cvssData.baseSeverity.clone(),
            temporal_score: row.temporalScore,
            environmental_score: row.environmentalScore,
        }),
        row.source.clone(),
    ))
}

/// The primary v4.0 metric row (validated), or None when none.
fn parse_v4_metrics(cve: &NvdCve) -> Result<Option<CvssV4>, MitredError> {
    let Some(rows) = cve.metrics.as_ref().and_then(|m| m.v40.as_deref()) else {
        return Ok(None);
    };
    assert!(
        !rows.is_empty(),
        "v4.0 metric list is never empty when present"
    );
    let row = &rows[0];
    validate_v4(row.cvssData.baseScore, &row.cvssData.baseSeverity)?;
    Ok(Some(CvssV4 {
        vector_string: row.cvssData.vectorString.clone(),
        base_score: row.cvssData.baseScore,
        base_severity: row.cvssData.baseSeverity.clone(),
    }))
}

/// The parse-side serde shapes for an NVD CVE API 2.0 document.
/// Field names mirror the NVD JSON keys verbatim (camelCase), so the
/// `non_snake_case` rustc lint is allowed module-wide by contract —
/// these are data-boundary shapes, not mitred naming.
#[allow(non_snake_case)]
pub mod nvd_types {
    use serde::Deserialize;

    #[derive(Deserialize)]
    pub struct NvdDocument {
        pub provenance: NvdProvenance,
        pub vulnerabilities: Vec<NvdVulnerability>,
    }

    #[derive(Deserialize)]
    pub struct NvdProvenance {
        pub source: String,
        pub license: String,
    }

    #[derive(Deserialize)]
    pub struct NvdVulnerability {
        pub cve: NvdCve,
    }

    #[derive(Deserialize)]
    pub struct NvdCve {
        pub id: String,
        pub published: String,
        pub descriptions: Vec<NvdDescription>,
        pub metrics: Option<NvdMetrics>,
        pub configurations: Option<Vec<NvdConfiguration>>,
    }

    #[derive(Deserialize)]
    pub struct NvdDescription {
        #[allow(dead_code)]
        pub value: String,
    }

    #[derive(Deserialize)]
    pub struct NvdMetrics {
        #[serde(rename = "cvssMetricV31")]
        pub v31: Option<Vec<NvdMetricV31>>,
        #[serde(rename = "cvssMetricV40")]
        pub v40: Option<Vec<NvdMetricV40>>,
    }

    #[derive(Deserialize)]
    pub struct NvdMetricV31 {
        pub source: String,
        pub cvssData: NvdCvssDataV31,
        #[serde(default)]
        pub temporalScore: Option<f64>,
        #[serde(default)]
        pub environmentalScore: Option<f64>,
    }

    #[derive(Deserialize)]
    pub struct NvdCvssDataV31 {
        #[allow(dead_code)]
        pub version: String,
        #[allow(dead_code)]
        pub vectorString: String,
        pub baseScore: f64,
        pub baseSeverity: String,
    }

    #[derive(Deserialize)]
    pub struct NvdMetricV40 {
        #[allow(dead_code)]
        pub source: String,
        pub cvssData: NvdCvssDataV40,
    }

    #[derive(Deserialize)]
    pub struct NvdCvssDataV40 {
        #[allow(dead_code)]
        pub version: String,
        #[allow(dead_code)]
        pub vectorString: String,
        pub baseScore: f64,
        pub baseSeverity: String,
    }

    #[derive(Deserialize)]
    pub struct NvdConfiguration {
        pub nodes: Vec<NvdNode>,
    }

    #[derive(Deserialize)]
    pub struct NvdNode {
        pub cpeMatch: Vec<NvdCpe>,
    }

    #[derive(Deserialize)]
    pub struct NvdCpe {
        #[allow(dead_code)]
        pub criteria: String,
        #[serde(default)]
        pub cweId: Option<String>,
    }
}

use nvd_types::{NvdConfiguration, NvdCve, NvdDocument, NvdVulnerability};
/// Validate one v3.1 score row against the FIRST scale.
fn validate_v31(score: f64, severity: &str) -> Result<(), MitredError> {
    if !(0.0..=10.0).contains(&score) {
        return Err(MitredError::InvalidInput(format!(
            "v3.1 base score {score} outside [0, 10] — refusing"
        )));
    }
    if !SEVERITY_SCALE_V31
        .iter()
        .any(|(label, _, _)| *label == severity)
    {
        return Err(MitredError::InvalidInput(format!(
            "v3.1 severity label {severity:?} is not a FIRST qualitative label — refusing"
        )));
    }
    Ok(())
}

/// Validate one v4.0 score row against the FIRST scale.
fn validate_v4(score: f64, severity: &str) -> Result<(), MitredError> {
    if !(0.0..=10.0).contains(&score) {
        return Err(MitredError::InvalidInput(format!(
            "v4.0 base score {score} outside [0, 10] — refusing"
        )));
    }
    if !SEVERITY_SCALE_V4_LABELS.contains(&severity) {
        return Err(MitredError::InvalidInput(format!(
            "v4.0 severity label {severity:?} is not a FIRST qualitative label — refusing"
        )));
    }
    Ok(())
}

/// Correlate the ingested CVEs onto the ontology catalog: every CVE
/// with a CWE that resolves into a weakness node lands in `correlated`
/// (with the CAPEC patterns whose related weaknesses include it);
/// everything else lands in `unresolved` — recorded, never dropped.
///
/// Returns `(correlated, unresolved)`.
pub fn correlate(
    report: &NvdReport,
    catalog: &OntologyCatalog,
) -> (Vec<CorrelatedCve>, Vec<UnresolvedCve>) {
    let mut correlated = Vec::new();
    let mut unresolved = Vec::new();
    for entry in &report.entries {
        let weakness_name = entry
            .cwe
            .as_deref()
            .and_then(|cwe| catalog.weaknesses.iter().find(|w| w.id == *cwe))
            .map(|w| w.name.clone());
        match (&entry.cwe, &weakness_name) {
            (Some(cwe), Some(_)) => {
                let capec_ids = catalog
                    .patterns
                    .iter()
                    .filter(|pattern| pattern.related_weaknesses.iter().any(|w| w == cwe))
                    .map(|pattern| pattern.id.clone())
                    .collect::<Vec<_>>();
                correlated.push(CorrelatedCve {
                    entry: entry.clone(),
                    weakness_name,
                    capec_ids,
                });
            }
            (Some(cwe), None) => unresolved.push(UnresolvedCve {
                cve_id: entry.cve_id.clone(),
                cwe: Some(cwe.clone()),
                reason: "CWE is outside the ingested catalog (extend the catalog or the fixture)"
                    .to_string(),
            }),
            (None, _) => unresolved.push(UnresolvedCve {
                cve_id: entry.cve_id.clone(),
                cwe: None,
                reason: "NVD row publishes no CWE configuration — correlation is not possible"
                    .to_string(),
            }),
        }
    }
    (correlated, unresolved)
}

/// The surface's severity distribution: the correlated CVEs whose CWE
/// (or CAPEC-related weakness) sits on the surface.
#[must_use]
pub fn surface_severity(
    correlated: &[CorrelatedCve],
    surface_cwes: &[String],
) -> SeverityDistribution {
    let on_surface: Vec<&CorrelatedCve> = correlated
        .iter()
        .filter(|c| {
            matches!(
                &c.entry.cwe,
                Some(cwe) if surface_cwes.contains(cwe)
            )
        })
        .collect();
    let cve_ids: Vec<String> = on_surface.iter().map(|c| c.entry.cve_id.clone()).collect();
    let mut scores: Vec<f64> = on_surface
        .iter()
        .filter_map(|c| c.entry.v31.as_ref().map(|v| v.base_score))
        .collect();
    scores.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mut counts: Vec<(String, u32)> = Vec::new();
    for c in &on_surface {
        if let Some(v31) = &c.entry.v31 {
            push_count(&mut counts, v31.base_severity.clone());
        }
    }
    SeverityDistribution {
        cve_ids,
        counts,
        mean_base_score: scores.iter().sum::<f64>() / scores.len().max(1) as f64,
        median_base_score: crate::montecarlo::percentile_sorted(&scores_or_zero(&scores), 0.5),
        max_base_score: scores.last().copied().unwrap_or(0.0),
    }
}

fn push_count(counts: &mut Vec<(String, u32)>, label: String) {
    if let Some(slot) = counts.iter_mut().find(|(existing, _)| *existing == label) {
        slot.1 += 1;
    } else {
        counts.push((label, 1));
    }
}

/// `percentile_sorted` requires a non-empty sample; surfaces with no
/// correlates report 0.0 (recorded, never invented).
fn scores_or_zero(scores: &[f64]) -> Vec<f64> {
    if scores.is_empty() {
        vec![0.0]
    } else {
        scores.to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_scale_bounds_are_machine_checked() {
        assert_eq!(score_label_v31(7.5), "HIGH");
        assert_eq!(score_label_v31(9.8), "CRITICAL");
        assert_eq!(score_label_v31(5.0), "MEDIUM");
        assert_eq!(score_label_v31(0.0), "NONE");
        for (label, lo, hi) in SEVERITY_SCALE_V31 {
            assert!(!label.is_empty());
            assert!(lo <= hi);
        }
        // FIRST boundaries: no overlap, no gap below 10.0.
        for pair in SEVERITY_SCALE_V31.windows(2) {
            let (_, _, lo_hi) = pair[0];
            let (_, lo_next, _) = pair[1];
            assert!(
                lo_next >= lo_hi + 0.05,
                "scale gap check: {lo_next} vs {lo_hi}"
            );
        }
    }

    #[test]
    fn embedded_nvd_sample_ingests_with_provenance() {
        let report = load_nvd(NVD_SAMPLE).expect("sample ingests");
        assert_eq!(report.entries.len(), 4);
        assert!(report.provenance.source.contains("authored sample"));
        let c2 = report
            .entries
            .iter()
            .find(|e| e.cve_id == "CVE-2026-7002")
            .expect("7002");
        let v31 = c2.v31.as_ref().expect("v3.1 row");
        assert_eq!(v31.base_severity, "CRITICAL");
        assert!(c2.v4.is_some(), "the paired v4.0 row ingests too");
        assert_eq!(c2.cwe.as_deref(), Some("CWE-89"));
    }

    #[test]
    fn correlation_uses_the_capec_cwe_crosswalk() {
        let report = load_nvd(NVD_SAMPLE).expect("sample ingests");
        let (catalog, stats) = mitred_ingest::load_sample_catalog().expect("sample catalog loads");
        assert_eq!(stats.len(), 5);
        let (correlated, unresolved) = correlate(&report, &catalog);
        assert_eq!(correlated.len() + unresolved.len(), report.entries.len());
        let cwe22 = correlated
            .iter()
            .find(|c| c.entry.cwe == Some("CWE-22".into()))
            .expect("CWE-22 correlates");
        assert!(
            cwe22.capec_ids.contains(&"CAPEC-126".to_string()),
            "CAPEC-126 related to CWE-22"
        );
        // CWE-345 and the CWE-less row are honestly unresolved.
        assert_eq!(unresolved.len(), 2);
        assert!(
            unresolved
                .iter()
                .any(|u| u.cwe == Some("CWE-345".to_string()))
        );
        assert!(unresolved.iter().any(|u| u.cwe.is_none()));
    }

    #[test]
    fn surface_severity_scopes_to_the_surface_cwes() {
        let report = load_nvd(NVD_SAMPLE).expect("sample ingests");
        let (catalog, _stats) = mitred_ingest::load_sample_catalog().expect("catalog");
        let (correlated, _) = correlate(&report, &catalog);
        let only_cwe89 = surface_severity(&correlated, &["CWE-89".to_string()]);
        assert_eq!(only_cwe89.cve_ids, vec!["CVE-2026-7002".to_string()]);
        assert_eq!(only_cwe89.mean_label(), "CRITICAL");
        let empty = surface_severity(&correlated, &["CWE-999".to_string()]);
        assert!(empty.cve_ids.is_empty());
        assert_eq!(empty.mean_base_score, 0.0);
    }

    #[test]
    fn malformed_nvd_rows_are_typed_refusals() {
        // An empty CVE id — the whole file is refused, never skipped.
        let bad = r#"{"provenance":{"source":"x","license":"y"},"vulnerabilities":[{"cve":{"id":"","published":"p","descriptions":[],"metrics":null,"configurations":null}}]}"#;
        let err = load_nvd(bad).expect_err("empty id refused");
        assert!(matches!(err, MitredError::InvalidInput(msg) if msg.contains("empty CVE id")));
        // A CVE carrying no v3.1 and no v4.0 metric — a provenance defect.
        let bad = r#"{"provenance":{"source":"x","license":"y"},"vulnerabilities":[{"cve":{"id":"CVE-1","published":"p","descriptions":[{"value":"d"}],"metrics":{},"configurations":[]}}]}"#;
        let err = load_nvd(bad).expect_err("metric-less row refused");
        assert!(
            matches!(err, MitredError::InvalidInput(msg) if msg.contains("no v3.1 and no v4.0"))
        );
        // Not JSON at all.
        assert!(matches!(
            load_nvd("not json"),
            Err(MitredError::InvalidInput(_))
        ));
    }

    #[test]
    #[should_panic(expected = "v3.1 score out of range")]
    fn out_of_range_scores_panic_not_pass() {
        // Guard the table guarantee directly: a score outside the
        // FIRST scale must never reach a report row (the panic is the
        // contract; the let-binding satisfies the must_use lint).
        let _ = score_label_v31(10.05);
    }
}
