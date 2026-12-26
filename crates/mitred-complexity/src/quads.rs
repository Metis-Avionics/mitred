//! N-Quads projection into `urn:mitred:graph:eval`, for the realtime
//! knowledge ontology (SPARQL store). The event log remains the
//! authority; quads are a deterministic, sorted projection of it —
//! same state, same bytes, every run.
//!
//! - Graph: `<urn:mitred:graph:eval>`
//! - Candidate subject: `<urn:mitred:eval-candidate:{percent-encoded-id}>`
//! - Summary subject: `<urn:mitred:complexity:summary>`
//! - Snapshot subject: `<urn:mitred:complexity-snapshot:{percent-encoded-id}>`,
//!   nodes `<urn:mitred:complexity-node:{snapshot}:{percent-encoded-node}>`
//! - Predicates under `<urn:mitred:complexity:…>`
//! - Rates rendered at fixed 12 decimal places (projection precision;
//!   the log and structs carry full f64). A metric that refuses
//!   (zero denominator) emits an explicit `…Undefined` quad naming the
//!   refusal — absence in the graph must never read as a measured 0.

use crate::graph::{BandThresholds, GraphFeatures};
use crate::log::ComplexityLog;
use crate::matrix::ConfusionMatrix;

/// Named graph all complexity/eval quads land in.
pub const EVAL_GRAPH: &str = "urn:mitred:graph:eval";

const RDF_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
const XSD: &str = "http://www.w3.org/2001/XMLSchema#";
const PRED: &str = "urn:mitred:complexity:";

/// Percent-encode an id for an IRI: RFC 3986 unreserved characters pass
/// through, everything else becomes `%XX` per UTF-8 byte (uppercase hex).
fn encode_id(id: &str) -> String {
    let mut out = String::with_capacity(id.len());
    for byte in id.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Escape a string literal per N-Triples.
fn escape_literal(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn iri_quad(subject: &str, predicate: &str, object_iri: &str) -> String {
    format!("<{subject}> <{predicate}> <{object_iri}> <{EVAL_GRAPH}> .")
}

fn string_quad(subject: &str, predicate: &str, value: &str) -> String {
    format!(
        "<{subject}> <{PRED}{predicate}> \"{}\" <{EVAL_GRAPH}> .",
        escape_literal(value)
    )
}

fn int_quad(subject: &str, predicate: &str, value: i64) -> String {
    format!("<{subject}> <{PRED}{predicate}> \"{value}\"^^<{XSD}integer> <{EVAL_GRAPH}> .")
}

fn decimal_quad(subject: &str, predicate: &str, value: f64) -> String {
    format!("<{subject}> <{PRED}{predicate}> \"{value:.12}\"^^<{XSD}decimal> <{EVAL_GRAPH}> .")
}

fn finish(mut lines: Vec<String>) -> String {
    lines.sort();
    lines.dedup();
    let mut out = lines.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    out
}

/// Project the settled-candidate log: one subject per candidate plus the
/// overall matrix summary. Sorted, deduplicated, deterministic.
pub fn log_to_n_quads(log: &ComplexityLog) -> String {
    let mut lines = Vec::new();
    for candidate in log.candidates() {
        let subject = format!(
            "urn:mitred:eval-candidate:{}",
            encode_id(&candidate.candidate_id)
        );
        lines.push(iri_quad(
            &subject,
            RDF_TYPE,
            "urn:mitred:complexity:SettledCandidate",
        ));
        lines.push(string_quad(
            &subject,
            "candidateId",
            &candidate.candidate_id,
        ));
        lines.push(string_quad(
            &subject,
            "predictedVerdict",
            candidate.predicted.as_str(),
        ));
        lines.push(string_quad(
            &subject,
            "groundTruth",
            candidate.ground_truth.as_str(),
        ));
        lines.push(string_quad(
            &subject,
            "classification",
            candidate.classification().as_str(),
        ));
        lines.push(string_quad(&subject, "framework", &candidate.framework));
        lines.push(string_quad(
            &subject,
            "severity",
            candidate.severity.as_str(),
        ));
        lines.push(string_quad(
            &subject,
            "source",
            &candidate.source.slice_key(),
        ));
        match candidate.complexity_band {
            Some(band) => lines.push(string_quad(&subject, "complexityBand", band.as_str())),
            // Unknown band is stated, not omitted into ambiguity.
            None => lines.push(string_quad(&subject, "complexityBand", "unknown")),
        }
        lines.push(string_quad(&subject, "recordedAt", &candidate.recorded_at));
        lines.push(string_quad(&subject, "provenance", &candidate.provenance));
    }
    lines.extend(matrix_summary_lines(&log.matrix()));
    finish(lines)
}

fn matrix_summary_lines(matrix: &ConfusionMatrix) -> Vec<String> {
    let subject = "urn:mitred:complexity:summary";
    let mut lines = vec![
        iri_quad(
            subject,
            RDF_TYPE,
            "urn:mitred:complexity:ConfusionMatrixSummary",
        ),
        int_quad(subject, "truePositives", matrix.tp as i64),
        int_quad(subject, "falsePositives", matrix.fp as i64),
        int_quad(subject, "falseNegatives", matrix.fn_ as i64),
        int_quad(subject, "trueNegatives", matrix.tn as i64),
        int_quad(subject, "settledCandidates", matrix.settled() as i64),
        int_quad(
            subject,
            "inconclusivePredictedOnly",
            matrix.inconclusive.predicted_only as i64,
        ),
        int_quad(
            subject,
            "inconclusiveGroundTruthOnly",
            matrix.inconclusive.ground_truth_only as i64,
        ),
        int_quad(subject, "inconclusiveBoth", matrix.inconclusive.both as i64),
        // Calibration status travels with the numbers.
        string_quad(subject, "calibrationLabel", "UNCALIBRATED"),
    ];
    // Each rate: measured value, or an explicit undefined quad naming the
    // refusal. Never silence, never a fake 0.
    for (name, value) in [
        ("precision", matrix.precision()),
        ("recall", matrix.recall()),
        ("f1", matrix.f1()),
        ("specificity", matrix.specificity()),
        ("falsePositiveRate", matrix.false_positive_rate()),
        ("falseNegativeRate", matrix.false_negative_rate()),
        ("inconclusiveRate", matrix.inconclusive_rate()),
    ] {
        match value {
            Ok(rate) => lines.push(decimal_quad(subject, name, rate)),
            Err(e) => lines.push(string_quad(
                subject,
                &format!("{name}Undefined"),
                &e.to_string(),
            )),
        }
    }
    lines
}

/// Project graph complexity features for one snapshot: snapshot-level
/// features plus per-node fan-in/fan-out/degree/band.
pub fn graph_features_to_n_quads(
    snapshot_id: &str,
    features: &GraphFeatures,
    thresholds: &BandThresholds,
) -> String {
    let subject = format!("urn:mitred:complexity-snapshot:{}", encode_id(snapshot_id));
    let mut lines = vec![
        iri_quad(&subject, RDF_TYPE, "urn:mitred:complexity:GraphSnapshot"),
        string_quad(&subject, "snapshotId", snapshot_id),
        int_quad(&subject, "nodeCount", features.node_count as i64),
        int_quad(&subject, "edgeCount", features.edge_count as i64),
        int_quad(&subject, "selfLoops", features.self_loops as i64),
        int_quad(&subject, "componentCount", features.component_count as i64),
        int_quad(
            &subject,
            "largestComponentSize",
            features.largest_component_size as i64,
        ),
        int_quad(&subject, "maxTotalDegree", features.max_total_degree as i64),
        int_quad(&subject, "cyclomaticNumber", features.cyclomatic_number),
        decimal_quad(&subject, "edgeNodeRatio", features.edge_node_ratio),
        string_quad(
            &subject,
            "complexityBand",
            features.band(thresholds).as_str(),
        ),
        string_quad(&subject, "calibrationLabel", "UNCALIBRATED"),
    ];
    match features.density() {
        Ok(density) => lines.push(decimal_quad(&subject, "density", density)),
        Err(e) => lines.push(string_quad(&subject, "densityUndefined", &e.to_string())),
    }
    let node_bands = features.node_bands(thresholds);
    for (node, degree) in &features.total_degree {
        let node_subject = format!(
            "urn:mitred:complexity-node:{}:{}",
            encode_id(snapshot_id),
            encode_id(node)
        );
        lines.push(iri_quad(
            &node_subject,
            RDF_TYPE,
            "urn:mitred:complexity:GraphNode",
        ));
        lines.push(iri_quad(
            &node_subject,
            &format!("{PRED}inSnapshot"),
            &subject,
        ));
        lines.push(string_quad(&node_subject, "nodeId", node));
        lines.push(int_quad(
            &node_subject,
            "fanIn",
            features.fan_in[node] as i64,
        ));
        lines.push(int_quad(
            &node_subject,
            "fanOut",
            features.fan_out[node] as i64,
        ));
        lines.push(int_quad(&node_subject, "totalDegree", *degree as i64));
        lines.push(string_quad(
            &node_subject,
            "complexityBand",
            node_bands[node].as_str(),
        ));
    }
    finish(lines)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::GraphSnapshot;
    use crate::types::{
        CandidateSource, PredictedVerdict, SettledCandidate, Severity, VerificationOutcome,
    };

    fn candidate(
        id: &str,
        predicted: PredictedVerdict,
        truth: VerificationOutcome,
    ) -> SettledCandidate {
        SettledCandidate {
            candidate_id: id.to_owned(),
            predicted,
            ground_truth: truth,
            framework: "attack".to_owned(),
            severity: Severity::High,
            source: CandidateSource::Deterministic,
            complexity_band: None,
            recorded_at: "2026-12-18T01:04:00Z".to_owned(),
            provenance: "fixture \"quoted\"".to_owned(),
        }
    }

    #[test]
    fn quads_sorted_deterministic_in_eval_graph_with_undefined_named() {
        // Only true negatives: precision/recall/F1/FNR undefined and must
        // say so in-graph; specificity/FPR measured.
        let mut log = ComplexityLog::new();
        log.record(candidate(
            "cand 1/x",
            PredictedVerdict::Refuted,
            VerificationOutcome::Refuted,
        ))
        .unwrap();
        let quads = log_to_n_quads(&log);
        assert_eq!(quads, log_to_n_quads(&log), "same state, same bytes");
        let lines: Vec<&str> = quads.lines().collect();
        let mut sorted = lines.clone();
        sorted.sort_unstable();
        assert_eq!(lines, sorted, "lines sorted lexicographically");
        assert!(
            lines
                .iter()
                .all(|l| l.ends_with("<urn:mitred:graph:eval> ."))
        );
        // Id percent-encoded in the subject IRI, raw in the literal.
        assert!(quads.contains("<urn:mitred:eval-candidate:cand%201%2Fx>"));
        assert!(quads.contains("\"cand 1/x\""));
        // Unknown band stated; literal escaping applied.
        assert!(quads.contains("\"unknown\""));
        assert!(quads.contains("fixture \\\"quoted\\\""));
        // Undefined metrics named, measured metrics present, no fake 0.
        assert!(quads.contains("precisionUndefined"));
        assert!(quads.contains("zero denominator"));
        assert!(!quads.contains("<urn:mitred:complexity:precision> \"0.000000000000\""));
        assert!(quads.contains("<urn:mitred:complexity:specificity> \"1.000000000000\""));
        assert!(quads.contains("\"UNCALIBRATED\""));
    }

    #[test]
    fn graph_feature_quads_deterministic() {
        let features = GraphSnapshot::from_edge_list("a -> b\nb -> c\n")
            .unwrap()
            .features()
            .unwrap();
        let quads = graph_features_to_n_quads("snap-1", &features, &BandThresholds::default());
        assert_eq!(
            quads,
            graph_features_to_n_quads("snap-1", &features, &BandThresholds::default())
        );
        assert!(quads.contains("<urn:mitred:complexity:nodeCount> \"3\""));
        assert!(quads.contains("<urn:mitred:complexity:edgeNodeRatio> \"0.666666666667\""));
        assert!(quads.contains("urn:mitred:complexity-node:snap-1:b"));
        assert!(
            quads
                .lines()
                .all(|l| l.ends_with("<urn:mitred:graph:eval> ."))
        );
    }
}
