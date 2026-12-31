//! Agent-surface mapping to MITRE ATLAS, with quad emission into
//! `urn:mitred:graph:atlas` (the named graph mitred-ingest's ATLAS loader
//! already uses; technique IRIs `urn:mitred:atlas:AML.T####`, mitigation
//! IRIs `urn:mitred:atlas-mitigation:AML.M####`, tactic IRIs
//! `urn:mitred:atlas-tactic:AML.TA####` — same scheme as
//! `crates/mitred-ingest/src/quads.rs`).
//!
//! Every id below was verified 2026-12-18 against
//! `data/samples/atlas-sample.json` (authored sample checked against
//! ATLAS 2026.11): AML.T0051 LLM Prompt Injection, AML.T0051.001
//! Indirect, AML.T0053 AI Agent Tool Invocation (achieves AML.TA0005
//! Execution and AML.TA0012 Privilege Escalation), AML.T0086
//! Exfiltration via AI Agent Tool Invocation (AML.TA0010 Exfiltration),
//! AML.M0029 Human In-the-Loop for AI Agent Actions, AML.M0030 Restrict
//! AI Agent Tool Invocation on Untrusted Data. No id is invented here;
//! [`emit_finding_quads`] refuses technique ids outside this verified set.

/// Named graph ATLAS quads land in (matches mitred-ingest).
pub const ATLAS_GRAPH_NAME: &str = "urn:mitred:graph:atlas";

/// One agent-surface exposure mapped to an ATLAS technique.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AtlasMapping {
    /// Agent surface slug (`urn:mitred:agent-surface:<slug>`).
    pub surface: &'static str,
    /// What the exposure is, in one line.
    pub exposure: &'static str,
    /// ATLAS technique id, e.g. `AML.T0051`.
    pub technique_id: &'static str,
    /// ATLAS technique name.
    pub technique_name: &'static str,
    /// Tactic ids the technique achieves (per the verified sample).
    pub tactic_ids: &'static [&'static str],
    /// Mitigation ids that address it (per the verified sample), plus
    /// the gateway control that implements the mitigation here.
    pub mitigation_ids: &'static [&'static str],
    /// The control in this crate that answers the technique.
    pub control: &'static str,
}

/// The agent surface, mapped. This is the threat model for the gateway:
/// each row names the abuse and the gate that refuses it.
#[must_use]
pub const fn atlas_surface() -> &'static [AtlasMapping] {
    &[
        AtlasMapping {
            surface: "tool-result-text",
            exposure: "finding/tool text carrying injected instructions back to the agent",
            technique_id: "AML.T0051",
            technique_name: "LLM Prompt Injection",
            tactic_ids: &["AML.TA0005"],
            mitigation_ids: &["AML.M0030"],
            control: "UntrustedText typed boundary; results are data with no path into policy/allowlist/approval",
        },
        AtlasMapping {
            surface: "tool-result-text-indirect",
            exposure: "target-controlled content (pages, banners, finding detail) steering the agent",
            technique_id: "AML.T0051.001",
            technique_name: "Indirect",
            tactic_ids: &["AML.TA0005"],
            mitigation_ids: &["AML.M0030"],
            control: "typed args with deny_unknown_fields; injected strings cannot parse into policy or widen scope",
        },
        AtlasMapping {
            surface: "tool-invocation",
            exposure: "agent invoking mitred tools beyond its mandate (tool misuse)",
            technique_id: "AML.T0053",
            technique_name: "AI Agent Tool Invocation",
            tactic_ids: &["AML.TA0005", "AML.TA0012"],
            mitigation_ids: &["AML.M0029", "AML.M0030"],
            control: "ML-DSA-signed calls + per-agent allowlist + replay/expiry gates; unsigned/non-allowlisted/replayed refused",
        },
        AtlasMapping {
            surface: "privilege-escalation-via-agent",
            exposure: "agent escalating from read-only tools to active scan / verify probe / report send",
            technique_id: "AML.T0053",
            technique_name: "AI Agent Tool Invocation",
            tactic_ids: &["AML.TA0012"],
            mitigation_ids: &["AML.M0029"],
            control: "human approval token (approver-signed, bound to agent+tool+args, single-use) for consequential calls",
        },
        AtlasMapping {
            surface: "report-send-exfiltration",
            exposure: "agent exfiltrating findings by sending reports to an attacker-chosen recipient",
            technique_id: "AML.T0086",
            technique_name: "Exfiltration via AI Agent Tool Invocation",
            tactic_ids: &["AML.TA0010"],
            mitigation_ids: &["AML.M0029", "AML.M0030"],
            control: "report send is approval-gated with the recipient inside the approved args digest",
        },
    ]
}

/// Technique ids this crate may assert — exactly the verified set above.
#[must_use]
pub fn known_technique_ids() -> Vec<&'static str> {
    let mut ids: Vec<&'static str> = atlas_surface().iter().map(|m| m.technique_id).collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

/// One emitted quad (subject, predicate, object, named graph).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quad {
    /// Subject IRI.
    pub subject: String,
    /// Predicate IRI.
    pub predicate: String,
    /// Object IRI.
    pub object: String,
    /// Named graph IRI.
    pub graph: &'static str,
}

impl Quad {
    /// N-Quads line for this quad.
    #[must_use]
    pub fn to_nquad(&self) -> String {
        format!(
            "<{}> <{}> <{}> <{}> .",
            self.subject, self.predicate, self.object, self.graph
        )
    }
}

/// Emit the agent-surface mapping as quads into `urn:mitred:graph:atlas`:
/// surface → exposed-to → technique, technique → achieves → tactic,
/// surface → mitigated-by → mitigation.
#[must_use]
pub fn emit_surface_quads() -> Vec<Quad> {
    let mut quads = Vec::new();
    for mapping in atlas_surface() {
        let surface = format!("urn:mitred:agent-surface:{}", mapping.surface);
        let technique = format!("urn:mitred:atlas:{}", mapping.technique_id);
        quads.push(Quad {
            subject: surface.clone(),
            predicate: "urn:mitred:predicate:exposed-to".to_string(),
            object: technique.clone(),
            graph: ATLAS_GRAPH_NAME,
        });
        for tactic in mapping.tactic_ids {
            quads.push(Quad {
                subject: technique.clone(),
                predicate: "urn:mitred:predicate:achieves".to_string(),
                object: format!("urn:mitred:atlas-tactic:{tactic}"),
                graph: ATLAS_GRAPH_NAME,
            });
        }
        for mitigation in mapping.mitigation_ids {
            quads.push(Quad {
                subject: surface.clone(),
                predicate: "urn:mitred:predicate:mitigated-by".to_string(),
                object: format!("urn:mitred:atlas-mitigation:{mitigation}"),
                graph: ATLAS_GRAPH_NAME,
            });
        }
    }
    quads.sort_by(|a, b| {
        (&a.subject, &a.predicate, &a.object).cmp(&(&b.subject, &b.predicate, &b.object))
    });
    quads.dedup();
    quads
}

/// Emit quads linking one finding to an ATLAS technique, into
/// `urn:mitred:graph:atlas`. Fail-closed: a technique id outside the
/// verified set is refused, never emitted on an agent's say-so.
///
/// # Errors
/// A reason string for an unknown technique id or blank finding id.
pub fn emit_finding_quads(finding_id: &str, technique_id: &str) -> Result<Vec<Quad>, String> {
    if finding_id.trim().is_empty() || finding_id.contains([' ', '"', '<', '>']) {
        return Err(format!("finding id {finding_id:?} is not IRI-safe"));
    }
    if !known_technique_ids().contains(&technique_id) {
        return Err(format!(
            "ATLAS technique {technique_id} is outside the verified set; refusing to emit"
        ));
    }
    Ok(vec![Quad {
        subject: format!("urn:mitred:finding:{finding_id}"),
        predicate: "urn:mitred:predicate:maps-to-atlas".to_string(),
        object: format!("urn:mitred:atlas:{technique_id}"),
        graph: ATLAS_GRAPH_NAME,
    }])
}

/// Render quads as N-Quads text (one per line, no trailing newline).
#[must_use]
pub fn to_nquads(quads: &[Quad]) -> String {
    quads
        .iter()
        .map(Quad::to_nquad)
        .collect::<Vec<_>>()
        .join("\n")
}
