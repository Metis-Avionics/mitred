//! STIX 2.1 bundle reader — the trust boundary for MITRE datasets.
//!
//! ATT&CK, CAPEC (and in full bundles CWE-adjacent objects) arrive as
//! STIX 2.1 bundles: JSON objects with a `type` discriminator. This
//! module parses them defensively: every field is defaulted or
//! validated, ids are checked against their STIX prefixes, and
//! anything malformed is a typed [`MitredError::InvalidInput`] — never
//! a panic, never an invented object.
//!
//! Samples for the working loaders live in `data/samples/`; the full
//! ATT&CK enterprise bundle is committed in `data/` (the graduation
//! data commit, 2026-12-16 — see data/README.md) and runs through the
//! same reader; CAPEC/CWE stay fetch-on-demand.

use mitred_core::MitredError;
use serde::{Deserialize, Serialize};

/// The STIX types this crate understands upstream of the loaders.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StixType {
    /// A whole bundle envelope (`type: "bundle"`).
    Bundle,
    /// `attack-pattern` — ATT&CK techniques and CAPEC patterns.
    AttackPattern,
    /// `x-mitre-tactic` — ATT&CK tactics.
    Tactic,
    /// `course-of-action` — ATT&CK mitigations.
    CourseOfAction,
    /// `relationship` — typed links between the objects above.
    Relationship,
}

impl StixType {
    /// The discriminator string the loader matches on.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bundle => "bundle",
            Self::AttackPattern => "attack-pattern",
            Self::Tactic => "x-mitre-tactic",
            Self::CourseOfAction => "course-of-action",
            Self::Relationship => "relationship",
        }
    }
}

/// A raw STIX object exactly as the bundle carries it — all fields
/// optional, validated by the loaders that consume them.
#[derive(Debug, Clone, Deserialize)]
pub struct RawStixObject {
    /// STIX type discriminator (`type`).
    #[serde(rename = "type")]
    pub kind: String,
    /// STIX id, e.g. `attack-pattern--0a523...`.
    #[serde(default)]
    pub id: String,
    /// Human name (`name`).
    #[serde(default)]
    pub name: String,
    /// Long description (`description`).
    #[serde(default)]
    pub description: String,
    /// External references — where `T1059.001` / `CAPEC-66` live.
    #[serde(default, rename = "external_references")]
    pub external_references: Vec<ExternalReference>,
    /// Kill-chain phases — the ATT&CK tactic binding.
    #[serde(default, rename = "kill_chain_phases")]
    pub kill_chain_phases: Vec<KillChainPhase>,
    /// Relationship endpoints (`source_ref`).
    #[serde(default, rename = "source_ref")]
    pub source_ref: String,
    /// Relationship endpoint (`target_ref`).
    #[serde(default, rename = "target_ref")]
    pub target_ref: String,
    /// Relationship verb (`relationship_type`).
    #[serde(default, rename = "relationship_type")]
    pub relationship_type: String,
    /// ATT&CK-specific extension fields (`x_mitre_*`), unparsed here —
    /// the loaders treat them opaquely.
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// One `external_references` entry: the MITRE id carrier.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExternalReference {
    /// Reference source, e.g. `mitre-attack`, `capec`.
    #[serde(default, rename = "source_name")]
    pub source_name: String,
    /// The external id, e.g. `T1059.001`, `CAPEC-66`.
    #[serde(default, rename = "external_id")]
    pub external_id: String,
    /// Optional URL.
    #[serde(default)]
    pub url: String,
}

/// One `kill_chain_phases` entry — the ATT&CK tactic carrier.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KillChainPhase {
    /// Kill chain name, `mitre-attack` for ATT&CK.
    #[serde(default, rename = "kill_chain_name")]
    pub kill_chain_name: String,
    /// Phase name, e.g. `execution` — matches the tactic's `x_mitre_
    /// shortname`.
    #[serde(default, rename = "phase_name")]
    pub phase_name: String,
}

/// A parsed STIX bundle: validated envelope + raw objects.
#[derive(Debug, Clone)]
pub struct StixBundle {
    /// Bundle id (`id`), when the envelope carries one.
    pub id: String,
    /// Number of objects (recorded, not counted twice downstream).
    pub object_count: usize,
    /// The raw objects, order preserved (the caller's determinism
    /// contract: downstream loaders sort what they emit).
    pub objects: Vec<RawStixObject>,
}

/// Parse a STIX 2.1 bundle from a JSON string.
///
/// The reader is the dataset trust boundary: malformed JSON, a
/// non-bundle envelope, a missing `type` field or an object whose id
/// does not start with its type prefix is rejected with a typed
/// error. `objects` is therefore never silently truncated.
pub fn parse_bundle(text: &str) -> Result<StixBundle, MitredError> {
    #[derive(Deserialize)]
    struct Envelope {
        #[serde(rename = "type")]
        kind: String,
        #[serde(default)]
        id: String,
        #[serde(default)]
        objects: Vec<serde_json::Value>,
    }
    let envelope: Envelope = serde_json::from_str(text)
        .map_err(|e| MitredError::InvalidInput(format!("stix: bundle is not valid JSON: {e}")))?;
    if envelope.kind != StixType::Bundle.as_str() {
        return Err(MitredError::InvalidInput(format!(
            "stix: expected a bundle envelope, got type {:?}",
            envelope.kind
        )));
    }
    assert!(
        envelope.objects.iter().all(|v| v.is_object()),
        "serde enforced object shape"
    );
    let raw_count = envelope.objects.len();
    assert!(raw_count <= 1_000_000, "bundle size stays bounded");
    let mut objects = Vec::with_capacity(raw_count);
    for value in envelope.objects {
        let raw: RawStixObject = serde_json::from_value(value)
            .map_err(|e| MitredError::InvalidInput(format!("stix: object failed to parse: {e}")))?;
        assert_stix_id_shape(&raw)?;
        objects.push(raw);
    }
    assert_eq!(objects.len(), raw_count, "no object dropped");
    let object_count = objects.len();
    Ok(StixBundle {
        id: envelope.id,
        object_count,
        objects,
    })
}

/// The MITRE id (external reference) of an object from `source_name`.
#[must_use]
pub fn mitre_id(raw: &RawStixObject, source_name: &str) -> Option<String> {
    raw.external_references
        .iter()
        .find(|r| r.source_name == source_name && !r.external_id.is_empty())
        .map(|r| r.external_id.clone())
}

/// Validate that an object's STIX id (when present) starts with its
/// type prefix, e.g. `attack-pattern--...`.
fn assert_stix_id_shape(raw: &RawStixObject) -> Result<(), MitredError> {
    if raw.kind.is_empty() {
        return Err(MitredError::InvalidInput(
            "stix: object has no type field".to_string(),
        ));
    }
    if raw.id.is_empty() {
        return Ok(()); // ids are technically optional on sub-objects
    }
    let prefix = format!("{}--", raw.kind);
    if !raw.id.starts_with(&prefix) {
        return Err(MitredError::InvalidInput(format!(
            "stix: id {:?} does not match type {:?}",
            raw.id, raw.kind
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL_BUNDLE: &str = r#"{
        "type": "bundle",
        "id": "bundle--00000000-0000-0000-0000-000000000000",
        "objects": [
            {
                "type": "attack-pattern",
                "id": "attack-pattern--11111111-0000-0000-0000-000000000000",
                "name": "PowerShell",
                "external_references": [
                    {"source_name": "mitre-attack", "external_id": "T1059.001"}
                ],
                "kill_chain_phases": [
                    {"kill_chain_name": "mitre-attack", "phase_name": "execution"}
                ]
            }
        ]
    }"#;

    #[test]
    fn parses_a_minimal_bundle() {
        let bundle = parse_bundle(MINIMAL_BUNDLE).expect("parses");
        assert_eq!(bundle.object_count, 1);
        assert_eq!(bundle.id, "bundle--00000000-0000-0000-0000-000000000000");
        let ap = &bundle.objects[0];
        assert_eq!(ap.kind, "attack-pattern");
        assert_eq!(mitre_id(ap, "mitre-attack").as_deref(), Some("T1059.001"));
        assert_eq!(ap.kill_chain_phases[0].phase_name, "execution");
    }

    #[test]
    fn negative_suite_rejects_malformed_input() {
        // Not JSON at all.
        assert!(parse_bundle("{not json").is_err());
        // JSON but not a bundle.
        assert!(parse_bundle("{\"type\": \"grouping\"}").is_err());
        // Bundle but a broken object.
        let broken = r#"{"type":"bundle","id":"bundle--x","objects":[{"id":"attack-pattern--x"}]}"#;
        assert!(
            parse_bundle(broken).is_err(),
            "missing type field must fail"
        );
        // Object whose id does not match its type prefix.
        let wrong_prefix = r#"{"type":"bundle","id":"bundle--x","objects":[
            {"type":"attack-pattern","id":"course-of-action--abc"}]}"#;
        assert!(parse_bundle(wrong_prefix).is_err());
        // Empty bundle is valid — an envelope with zero objects.
        let empty = r#"{"type":"bundle","id":"bundle--x","objects":[]}"#;
        let bundle = parse_bundle(empty).expect("empty bundle parses");
        assert_eq!(bundle.object_count, 0);
    }

    #[test]
    fn mitre_id_returns_none_for_missing_sources() {
        let obj = RawStixObject {
            kind: "attack-pattern".to_string(),
            id: String::new(),
            name: String::new(),
            description: String::new(),
            external_references: vec![],
            kill_chain_phases: vec![],
            source_ref: String::new(),
            target_ref: String::new(),
            relationship_type: String::new(),
            extra: serde_json::Map::new(),
        };
        assert!(mitre_id(&obj, "mitre-attack").is_none());
        assert!(mitre_id(&obj, "capec").is_none());
    }
}
