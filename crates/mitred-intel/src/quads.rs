//! Deterministic N-Quads emission for the live SPARQL knowledge
//! graph.
//!
//! Intel records and their provenance go into the named graph
//! `urn:mitred:graph:intel`; VulnHub scenario fixtures go into
//! `urn:mitred:graph:fixtures`. Provenance separation by named
//! graph is the point: a SPARQL query over intel can never silently
//! mix in fixture expectations, and every intel statement can be
//! traced to the document (source, origin, recorded-at, feed
//! version, SHA-256 of input bytes) that produced it.
//!
//! Output is sorted and deduplicated, so the same snapshot always
//! emits byte-identical quads — diffable in the rolling readout
//! and stable as Merkle/evidence input. Literals are escaped per
//! the N-Quads grammar (`\`, `"`, newline, CR, tab, and `\uXXXX`
//! for other control characters).

use std::collections::BTreeSet;

use crate::record::{IntelRecord, Provenance, Snapshot, is_iso_date};
use crate::vulnhub::ScenarioFixture;

/// Named graph for intel records + provenance.
pub const INTEL_GRAPH: &str = "urn:mitred:graph:intel";
/// Named graph for VulnHub scenario fixtures.
pub const FIXTURES_GRAPH: &str = "urn:mitred:graph:fixtures";

const VOCAB: &str = "urn:mitred:vocab:intel:";
const XSD: &str = "http://www.w3.org/2001/XMLSchema#";

/// Emit a whole snapshot (records + provenances) as N-Quads.
pub fn snapshot_to_nquads(snapshot: &Snapshot) -> String {
    let mut lines = BTreeSet::new();
    for record in &snapshot.records {
        record_quads(record, &mut lines);
    }
    for provenance in &snapshot.provenances {
        provenance_quads(provenance, INTEL_GRAPH, &mut lines);
    }
    render(lines)
}

/// Emit scenario fixtures plus their provenance as N-Quads into
/// the fixtures graph (never the intel graph).
pub fn scenarios_to_nquads(scenarios: &[ScenarioFixture], provenance: &Provenance) -> String {
    let mut lines = BTreeSet::new();
    for scenario in scenarios {
        let subject = format!("<urn:mitred:fixture:{}>", iri_slug(&scenario.name));
        lines.insert(quad(
            &subject,
            &format!("<{VOCAB}type>"),
            &format!("<{VOCAB}ScenarioFixture>"),
            FIXTURES_GRAPH,
        ));
        lines.insert(literal_quad(
            &subject,
            "name",
            &scenario.name,
            FIXTURES_GRAPH,
        ));
        if let Some(platform) = &scenario.platform {
            lines.insert(literal_quad(&subject, "platform", platform, FIXTURES_GRAPH));
        }
        if let Some(difficulty) = &scenario.difficulty {
            lines.insert(literal_quad(
                &subject,
                "difficulty",
                difficulty,
                FIXTURES_GRAPH,
            ));
        }
        for class in &scenario.vuln_classes {
            lines.insert(literal_quad(&subject, "vulnClass", class, FIXTURES_GRAPH));
        }
        for finding in &scenario.expected_findings {
            let finding_subject = format!(
                "<urn:mitred:fixture:{}:expected:{}>",
                iri_slug(&scenario.name),
                finding.cwe_id.to_ascii_lowercase()
            );
            lines.insert(quad(
                &subject,
                &format!("<{VOCAB}expectsFinding>"),
                &finding_subject,
                FIXTURES_GRAPH,
            ));
            lines.insert(literal_quad(
                &finding_subject,
                "title",
                &finding.title,
                FIXTURES_GRAPH,
            ));
            lines.insert(literal_quad(
                &finding_subject,
                "cweId",
                &finding.cwe_id,
                FIXTURES_GRAPH,
            ));
        }
    }
    provenance_quads(provenance, FIXTURES_GRAPH, &mut lines);
    render(lines)
}

fn record_quads(record: &IntelRecord, lines: &mut BTreeSet<String>) {
    let subject = format!(
        "<urn:mitred:intel:{}>",
        iri_slug(&record.primary_id.to_ascii_lowercase())
    );
    lines.insert(quad(
        &subject,
        &format!("<{VOCAB}type>"),
        &format!("<{VOCAB}IntelRecord>"),
        INTEL_GRAPH,
    ));
    lines.insert(literal_quad(
        &subject,
        "primaryId",
        &record.primary_id,
        INTEL_GRAPH,
    ));
    if let Some(cve_id) = &record.cve_id {
        lines.insert(literal_quad(&subject, "cveId", cve_id, INTEL_GRAPH));
    }
    for source in &record.sources {
        lines.insert(literal_quad(
            &subject,
            "source",
            source.as_str(),
            INTEL_GRAPH,
        ));
    }
    lines.insert(bool_quad(
        &subject,
        "knownExploited",
        record.known_exploited,
    ));
    lines.insert(bool_quad(
        &subject,
        "ransomwareKnown",
        record.ransomware_known,
    ));
    lines.insert(bool_quad(
        &subject,
        "exploitAvailable",
        record.exploit_available,
    ));
    if let Some(cvss) = &record.cvss {
        lines.insert(literal_quad(
            &subject,
            "cvssVersion",
            &cvss.version,
            INTEL_GRAPH,
        ));
        if let Some(display) = cvss.base_score_display() {
            lines.insert(quad(
                &subject,
                &format!("<{VOCAB}cvssBaseScore>"),
                &format!("\"{display}\"^^<{XSD}decimal>"),
                INTEL_GRAPH,
            ));
        }
        if let Some(vector) = &cvss.vector {
            lines.insert(literal_quad(&subject, "cvssVector", vector, INTEL_GRAPH));
        }
    }
    for cwe in &record.cwe_ids {
        lines.insert(literal_quad(&subject, "cweId", cwe, INTEL_GRAPH));
    }
    for product in &record.affected_products {
        lines.insert(literal_quad(
            &subject,
            "affectedProduct",
            product,
            INTEL_GRAPH,
        ));
    }
    if let Some(title) = &record.title {
        lines.insert(literal_quad(&subject, "title", title, INTEL_GRAPH));
    }
    if let Some(summary) = &record.summary {
        lines.insert(literal_quad(&subject, "summary", summary, INTEL_GRAPH));
    }
    if let Some(published) = &record.published {
        lines.insert(date_or_literal_quad(&subject, "published", published));
    }
    if let Some(modified) = &record.modified {
        lines.insert(date_or_literal_quad(&subject, "modified", modified));
    }
    if let Some(date_added) = &record.kev_date_added {
        lines.insert(date_or_literal_quad(&subject, "kevDateAdded", date_added));
    }
    for reference in &record.references {
        lines.insert(literal_quad(&subject, "reference", reference, INTEL_GRAPH));
    }
}

fn provenance_quads(provenance: &Provenance, graph: &str, lines: &mut BTreeSet<String>) {
    let subject = format!(
        "<urn:mitred:provenance:{}:{}>",
        provenance.source.as_str(),
        &provenance.sha256_hex[..16]
    );
    lines.insert(quad(
        &subject,
        &format!("<{VOCAB}type>"),
        &format!("<{VOCAB}Provenance>"),
        graph,
    ));
    lines.insert(literal_quad(
        &subject,
        "source",
        provenance.source.as_str(),
        graph,
    ));
    lines.insert(literal_quad(
        &subject,
        "originLabel",
        &provenance.origin_label,
        graph,
    ));
    lines.insert(literal_quad(
        &subject,
        "recordedAt",
        &provenance.recorded_at,
        graph,
    ));
    if let Some(version) = &provenance.feed_version {
        lines.insert(literal_quad(&subject, "feedVersion", version, graph));
    }
    lines.insert(literal_quad(
        &subject,
        "sha256",
        &provenance.sha256_hex,
        graph,
    ));
    lines.insert(quad(
        &subject,
        &format!("<{VOCAB}inputBytes>"),
        &format!("\"{}\"^^<{XSD}integer>", provenance.input_bytes),
        graph,
    ));
}

fn render(lines: BTreeSet<String>) -> String {
    let mut out = String::new();
    for line in lines {
        out.push_str(&line);
        out.push('\n');
    }
    out
}

fn quad(subject: &str, predicate: &str, object: &str, graph: &str) -> String {
    format!("{subject} {predicate} {object} <{graph}> .")
}

fn literal_quad(subject: &str, predicate_local: &str, value: &str, graph: &str) -> String {
    quad(
        subject,
        &format!("<{VOCAB}{predicate_local}>"),
        &format!("\"{}\"", escape_literal(value)),
        graph,
    )
}

fn bool_quad(subject: &str, predicate_local: &str, value: bool) -> String {
    quad(
        subject,
        &format!("<{VOCAB}{predicate_local}>"),
        &format!("\"{value}\"^^<{XSD}boolean>"),
        INTEL_GRAPH,
    )
}

/// `YYYY-MM-DD` values become `xsd:date`; datetimes and anything
/// else stay plain literals (no invented precision).
fn date_or_literal_quad(subject: &str, predicate_local: &str, value: &str) -> String {
    if is_iso_date(value) {
        quad(
            subject,
            &format!("<{VOCAB}{predicate_local}>"),
            &format!("\"{value}\"^^<{XSD}date>"),
            INTEL_GRAPH,
        )
    } else {
        literal_quad(subject, predicate_local, value, INTEL_GRAPH)
    }
}

/// Escape a string for an N-Quads literal.
pub fn escape_literal(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Slug for subject IRIs: lowercase alphanumerics and `-`, anything
/// else collapsed to `-`. Deterministic; collisions across distinct
/// names are possible in principle and acceptable for fixture
/// subjects (intel subjects are CVE/EDB/GHSA ids, already slug-safe).
fn iri_slug(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut last_dash = false;
    for c in value.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
    }
    out.trim_end_matches('-').to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kev::parse_kev;
    use crate::record::Snapshot;

    const AT: &str = "2026-12-18T00:56:14Z";

    fn fixture_snapshot() -> Snapshot {
        let ingest = parse_kev(
            include_bytes!("../fixtures/kev-excerpt.json"),
            "fixture:excerpt of live KEV feed fetched 2026-12-18",
            AT,
        )
        .expect("fixture parses");
        Snapshot::from_ingests(vec![ingest])
    }

    #[test]
    fn quad_emission_is_deterministic_and_in_intel_graph() {
        let snapshot = fixture_snapshot();
        let first = snapshot_to_nquads(&snapshot);
        let second = snapshot_to_nquads(&snapshot);
        assert_eq!(first, second);
        assert!(!first.is_empty());
        for line in first.lines() {
            assert!(line.ends_with("<urn:mitred:graph:intel> ."), "line: {line}");
        }
        // Sorted output.
        let lines: Vec<&str> = first.lines().collect();
        let mut sorted = lines.clone();
        sorted.sort_unstable();
        assert_eq!(lines, sorted);
        assert!(first.contains("<urn:mitred:intel:cve-2021-44228>"));
        assert!(first.contains("\"true\"^^<http://www.w3.org/2001/XMLSchema#boolean>"));
        assert!(first.contains("\"2021-12-10\"^^<http://www.w3.org/2001/XMLSchema#date>"));
        // Provenance travels with the records.
        assert!(first.contains("feedVersion> \"2026.12.17\""));
    }

    #[test]
    fn quad_literal_escaping() {
        assert_eq!(escape_literal("plain"), "plain");
        assert_eq!(escape_literal("a\"b"), "a\\\"b");
        assert_eq!(escape_literal("a\\b"), "a\\\\b");
        assert_eq!(escape_literal("a\nb\rc\td"), "a\\nb\\rc\\td");
        assert_eq!(escape_literal("a\u{0001}b"), "a\\u0001b");
        // No raw newline can ever break quad line structure.
        let snapshot = fixture_snapshot();
        assert!(
            snapshot_to_nquads(&snapshot)
                .lines()
                .all(|line| line.ends_with(" ."))
        );
    }

    #[test]
    fn scenario_quads_stay_in_fixtures_graph() {
        let ingest = crate::vulnhub::parse_vulnhub_fixtures(
            include_bytes!("../fixtures/vulnhub-scenarios.json"),
            "fixture:SAMPLE authored scenarios",
            AT,
        )
        .expect("fixtures parse");
        let quads = scenarios_to_nquads(&ingest.scenarios, &ingest.provenance);
        assert!(!quads.is_empty());
        for line in quads.lines() {
            assert!(
                line.ends_with("<urn:mitred:graph:fixtures> ."),
                "line: {line}"
            );
        }
        assert!(quads.contains("CWE-862"));
    }
}
