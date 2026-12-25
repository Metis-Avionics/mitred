//! N-Quads projection of eval state into the findings named graph, for
//! the realtime knowledge ontology (SPARQL store). The event log remains
//! the authority; quads are a deterministic, sorted projection of it.
//!
//! - Graph: `<urn:mitred:graph:findings>`
//! - Subject: `<urn:mitred:finding:{percent-encoded-id}>`
//! - Predicates under `<urn:mitred:eval:…>`
//! - Probabilities rendered at fixed 12 decimal places (projection
//!   precision; the log carries full f64).
//! - Lines sorted lexicographically and deduplicated: same state, same
//!   bytes, every run.

use crate::log::EvalState;
use crate::types::{HypothesisState, Thresholds};

/// Named graph all eval quads land in.
pub const FINDINGS_GRAPH: &str = "urn:mitred:graph:findings";

const RDF_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
const XSD: &str = "http://www.w3.org/2001/XMLSchema#";

/// Percent-encode an id for use in an IRI: RFC 3986 unreserved characters
/// pass through, everything else becomes `%XX` per UTF-8 byte (uppercase
/// hex, deterministic).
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

/// Escape a string literal per N-Triples: `"` `\` and the whitespace
/// controls get short escapes, other C0 controls get `\uXXXX`.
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

/// Project state to sorted N-Quads (default verdict thresholds).
pub fn to_n_quads(state: &EvalState) -> String {
    to_n_quads_with(state, Thresholds::default())
}

/// Project state to sorted N-Quads with chosen verdict thresholds.
pub fn to_n_quads_with(state: &EvalState, thresholds: Thresholds) -> String {
    let graph = format!("<{FINDINGS_GRAPH}>");
    let mut lines: Vec<String> = Vec::new();
    for record in state.records() {
        let h = record.hypothesis();
        let subject = format!("<urn:mitred:finding:{}>", encode_id(h.id()));
        let mut quad = |predicate: &str, object: String| {
            lines.push(format!("{subject} <{predicate}> {object} {graph} ."));
        };
        quad(RDF_TYPE, "<urn:mitred:eval:Hypothesis>".to_owned());
        quad(
            "urn:mitred:eval:claim",
            format!("\"{}\"", escape_literal(h.claim())),
        );
        quad(
            "urn:mitred:eval:prior",
            format!("\"{:.12}\"^^<{XSD}decimal>", h.prior().get()),
        );
        quad(
            "urn:mitred:eval:posterior",
            format!("\"{:.12}\"^^<{XSD}decimal>", record.posterior().get()),
        );
        quad(
            "urn:mitred:eval:verdict",
            format!("\"{}\"", record.verdict_with(thresholds).as_str()),
        );
        quad(
            "urn:mitred:eval:noveltyFlag",
            format!("\"{}\"^^<{XSD}boolean>", h.novelty_flag()),
        );
        quad(
            "urn:mitred:eval:evidenceCount",
            format!("\"{}\"^^<{XSD}integer>", record.evidence().len()),
        );
        quad(
            "urn:mitred:eval:duplicateEvidenceCount",
            format!(
                "\"{}\"^^<{XSD}integer>",
                record.duplicate_evidence_ids().len()
            ),
        );
        match h.state() {
            HypothesisState::Open => {
                quad("urn:mitred:eval:state", "\"open\"".to_owned());
            }
            HypothesisState::Resolved(resolution) => {
                quad("urn:mitred:eval:state", "\"resolved\"".to_owned());
                quad(
                    "urn:mitred:eval:resolutionOutcome",
                    format!(
                        "\"{}\"",
                        if resolution.outcome.as_bool() {
                            "confirmed"
                        } else {
                            "refuted"
                        }
                    ),
                );
                quad(
                    "urn:mitred:eval:posteriorAtResolution",
                    format!(
                        "\"{:.12}\"^^<{XSD}decimal>",
                        resolution.posterior_at_resolution.get()
                    ),
                );
            }
        }
    }
    lines.sort();
    lines.dedup();
    let mut out = lines.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    out
}
