//! The findings intake + in-memory ledger.
//!
//! The rules here MIRROR the workspace consumer
//! (`crates/mitred-scanners::findings` — `mitred.findings/v1`): the
//! schema pin, the enum vocabularies, the field patterns and bounds,
//! and each tool's adapter invariants. A document this seam accepts is
//! therefore exactly a document the workspace CLI (`mitred
//! ingest-findings`) parses — the loop-closing guarantee this seam
//! exists for. The full contract text lives there; this module
//! enforces its shape defensively, with typed rejections and no panics
//! on attacker-shaped input.
//!
//! Storage bounds: [`MAX_ARTIFACTS`] distinct artifacts
//! ([`LEDGER_OVERFLOW_CODE`] when exceeded), [`MAX_OBSERVATIONS`]
//! observations per artifact ([`OBSERVATIONS_OVER_BOUND_CODE`]), every
//! id ≤ [`MAX_ID`] chars, every excerpt ≤ [`MAX_REQUEST_EXCERPT`]
//! chars, every scan_meta ≤ [`MAX_SCAN_META`] records.
//! `generated_at` is validated to the contract instant shape; nothing
//! in the ledger carries a clock the server minted.

use crate::Rejection;
use axum::http::StatusCode;
use serde_json::Value;
use std::collections::BTreeMap;

/// The schema/version pin — identical to the consumer's
/// `mitred.findings/v1` contract constant.
pub const FINDINGS_SCHEMA: &str = "mitred.findings/v1";

/// The ledger's target of record — the reserved loopback self-scan
/// address of `fixtures/scanning/findings-mitred-self.json`. POSTed
/// artifacts MUST name exactly this origin; the ledger never stores a
/// claim about any other instance.
pub const TARGET_OF_RECORD: &str = "http://127.0.0.1:8857";

/// The five tools the v1 contract defines (`native` is the documented
/// v1-compatible producer extension for mitred-native; `aggregate`
/// included — merged artifacts carry per-tool id prefixes and route
/// through the aggregate adapter below).
pub const V1_TOOLS: [&str; 5] = ["zap", "nuclei", "sqlmap", "native", "aggregate"];

/// The sqli technique classes the native subset can emit (detection
/// only; mirror of the consumer's `NATIVE_SQLI_TECHNIQUES`).
pub const NATIVE_SQLI_TECHNIQUES: [&str; 2] = ["boolean-blind", "error-blind"];

/// The scan postures the v1 contract defines.
pub const V1_SCAN_KINDS: [&str; 2] = ["passive", "active"];

/// The normalized severities (contract enum).
pub const V1_SEVERITIES: [&str; 6] = ["critical", "high", "medium", "low", "info", "unknown"];

/// The normalized confidences (contract enum).
pub const V1_CONFIDENCES: [&str; 5] = ["high", "medium", "low", "unknown", "false-positive"];

/// The sqlmap technique classes (`tool_id` vocabulary).
pub const SQLMAP_TECHNIQUES: [&str; 6] = [
    "boolean-blind",
    "error-blind",
    "union",
    "time-blind",
    "stacked",
    "unknown",
];

/// Upper bound on observations in one accepted artifact.
pub const MAX_OBSERVATIONS: usize = 10_000;
/// Upper bound (chars) on the request excerpt — the schema's
/// deterministic-truncation cap.
pub const MAX_REQUEST_EXCERPT: usize = 2_000;
/// Upper bound on scan_meta records (provenance, not a data channel).
pub const MAX_SCAN_META: usize = 64;
/// Upper bound (chars) on a `generated_at` instant
/// (`YYYY-MM-DDTHH:MM:SSZ`).
pub const GENERATED_AT_LEN: usize = 20;
/// Upper bound (chars) on observation ids.
pub const MAX_ID: usize = 128;
/// Upper bound (chars) on observation titles.
pub const MAX_TITLE: usize = 4_096;
/// Upper bound (chars) on tool ids.
pub const MAX_TOOL_ID: usize = 128;
/// Distinct-artifact bound of the whole in-memory ledger (bounded
/// memory is part of the Power-of-Ten posture).
pub const MAX_ARTIFACTS: usize = 64;
/// The bounded `detail:` cap inside a rejection body.
pub const MAX_DETAIL: usize = 200;
/// The rejection code when the whole ledger is full (`413`).
pub const LEDGER_OVERFLOW_CODE: &str = "ledger-overflow";
/// The rejection code when one artifact exceeds the observation bound
/// (`413`).
pub const OBSERVATIONS_OVER_BOUND_CODE: &str = "observations-over-bound";

/// One stored artifact — the validated fields plus the observations
/// verbatim (already validated, bounded).
#[derive(Debug, Clone, PartialEq)]
pub struct StoredArtifact {
    /// The deterministic artifact id (`<tool>-<posture>-<instant-stamp>`),
    /// the POST response's `artifact_id` echo.
    pub artifact_id: String,
    /// The tool (contract string).
    pub tool: String,
    /// The scan posture (contract string).
    pub scan_kind: String,
    /// The artifact instant as accepted (`YYYY-MM-DDTHH:MM:SSZ`).
    pub generated_at: String,
    /// Always [`TARGET_OF_RECORD`] after acceptance.
    pub target_ref: String,
    /// The bounded provenance map (sorted for determinism).
    pub scan_meta: BTreeMap<String, String>,
    /// The accepted observations, verbatim.
    pub observations: Vec<Value>,
}

impl StoredArtifact {
    /// The artifact as its schema-valid findings/v1 document (the same
    /// shape the post carried, re-serialized canonically).
    #[must_use]
    pub fn document(&self) -> Value {
        serde_json::json!({
            "schema": FINDINGS_SCHEMA,
            "generated_at": self.generated_at,
            "tool": self.tool,
            "scan_kind": self.scan_kind,
            "target_ref": self.target_ref,
            "scan_meta": self.scan_meta,
            "observations": self.observations,
        })
    }
}

/// The in-memory ledger: accepted artifacts in acceptance order.
#[derive(Debug, Default)]
pub struct FindingsLedger {
    artifacts: Vec<StoredArtifact>,
}

/// The successful accept outcome (the POST response payload fields).
#[derive(Debug, Clone, PartialEq)]
pub struct Accepted {
    /// The deterministic artifact id (echoed).
    pub artifact_id: String,
    /// Observations stored by this artifact (0 on an idempotent repeat).
    pub observations: usize,
    /// Distinct artifacts now in the ledger.
    pub ledger_artifacts: usize,
    /// `true` when the id was already stored — the accept is an
    /// idempotent no-op (nothing is stored twice; ids stay unique).
    pub duplicate: bool,
}

impl FindingsLedger {
    /// Accept bytes: validate the full contract shape, then store (or
    /// record the idempotent duplicate). Total: `Ok` xor [`Rejection`],
    /// never a panic, on any input.
    pub fn accept(&mut self, body: &[u8]) -> Result<Accepted, Rejection> {
        let document = parse_document(body)?;
        validate_document(&document)?;

        let tool = text(&document, "tool")?;
        let scan_kind = text(&document, "scan_kind")?;
        let generated_at = text(&document, "generated_at")?;
        let observations = match document.get("observations") {
            Some(Value::Array(items)) => items,
            // validate_document proved the shape; this arm only keeps
            // the match compile-total (fail-closed, never reached).
            _ => {
                return Err(rejected(
                    StatusCode::BAD_REQUEST,
                    "field-shape",
                    "observations: an array (an empty clean scan ships [])",
                ));
            }
        };

        let artifact_id = artifact_id_of(&tool, &scan_kind, &generated_at);
        if let Some(existing) = self
            .artifacts
            .iter()
            .find(|artifact| artifact.artifact_id == artifact_id)
        {
            // Same id, different evidence is not an idempotent
            // repeat: silently dropping it would lose findings
            // while reporting acceptance (round two).
            let incoming = StoredArtifact {
                artifact_id: artifact_id.clone(),
                tool: tool.clone(),
                scan_kind: scan_kind.clone(),
                generated_at: generated_at.clone(),
                target_ref: TARGET_OF_RECORD.to_string(),
                scan_meta: parse_scan_meta(&document)?,
                observations: observations.to_vec(),
            };
            if existing.document() != incoming.document() {
                return Err(rejected(
                    StatusCode::CONFLICT,
                    "artifact-id-conflict",
                    "artifact id already stored with different content; refusing to drop differing evidence",
                ));
            }
            return Ok(Accepted {
                duplicate: true,
                observations: 0,
                ledger_artifacts: self.artifacts.len(),
                artifact_id,
            });
        }
        if self.artifacts.len() >= MAX_ARTIFACTS {
            let held = self.artifacts.len();
            return Err(rejected(
                StatusCode::PAYLOAD_TOO_LARGE,
                LEDGER_OVERFLOW_CODE,
                &bounded_detail(format!(
                    "the in-memory ledger holds {held} artifacts; {MAX_ARTIFACTS} is the bound"
                )),
            ));
        }

        let artifact = StoredArtifact {
            artifact_id,
            tool,
            scan_kind,
            generated_at,
            target_ref: TARGET_OF_RECORD.to_string(),
            scan_meta: parse_scan_meta(&document)?,
            observations: observations.to_vec(),
        };
        let observations = artifact.observations.len();
        let artifact_id = artifact.artifact_id.clone();
        self.artifacts.push(artifact);
        Ok(Accepted {
            artifact_id,
            observations,
            ledger_artifacts: self.artifacts.len(),
            duplicate: false,
        })
    }

    /// The bounded view: schema-valid documents, acceptance order.
    #[must_use]
    pub fn view(&self) -> (Vec<Value>, usize) {
        let artifacts: Vec<Value> = self
            .artifacts
            .iter()
            .map(StoredArtifact::document)
            .collect();
        let observations = self
            .artifacts
            .iter()
            .map(|artifact| artifact.observations.len())
            .sum();
        (artifacts, observations)
    }
}

/// Build the deterministic artifact id — the same shape the workspace
/// ontology mints for scan-run nodes (`<tool>-<posture>-<stamp>`, the
/// stamp being the instant with `-`/`:` removed and lowercased).
fn artifact_id_of(tool: &str, scan_kind: &str, generated_at: &str) -> String {
    let stamp: String = generated_at
        .chars()
        .filter(|ch| *ch != '-' && *ch != ':')
        .flat_map(char::to_lowercase)
        .collect();
    format!("{tool}-{scan_kind}-{stamp}")
}

/// Parse the whole document (trust boundary): JSON → object → the
/// schema pin wins first, then enums, then field shapes.
fn parse_document(body: &[u8]) -> Result<Value, Rejection> {
    let document: Value = match serde_json::from_slice(body) {
        Ok(document) => document,
        Err(error) => {
            return Err(rejected(
                StatusCode::BAD_REQUEST,
                "malformed-json",
                &bounded_detail(format!("the body is not JSON: {error}")),
            ));
        }
    };
    let Some(object) = document.as_object() else {
        return Err(rejected(
            StatusCode::BAD_REQUEST,
            "malformed-json",
            "the body is a findings/v1 JSON object, not a scalar or array",
        ));
    };
    let _ = object;
    match document.get("schema").and_then(Value::as_str) {
        Some(FINDINGS_SCHEMA) => Ok(document),
        other => Err(rejected(
            StatusCode::BAD_REQUEST,
            "schema-pin",
            &bounded_detail(format!(
                "schema {:?} is not {FINDINGS_SCHEMA:?} — the version pin is machine-checked (v2+ migrations are the contract's problem)",
                other.unwrap_or("<absent>")
            )),
        )),
    }
}

/// Validate the full document: tool/scan_kind enums, instant shape,
/// target of record, scan_meta bounds, per-tool observation
/// invariants. Called by [`FindingsLedger::accept`] before anything is
/// stored.
fn validate_document(document: &Value) -> Result<(), Rejection> {
    // Mirror of consumer deny_unknown_fields (round two).
    if let Value::Object(object) = document {
        for key in object.keys() {
            if ![
                "schema",
                "generated_at",
                "tool",
                "scan_kind",
                "target_ref",
                "scan_meta",
                "observations",
            ]
            .contains(&key.as_str())
            {
                return Err(rejected(
                    StatusCode::BAD_REQUEST,
                    "unknown-field",
                    &bounded_detail(format!("unknown top-level field {key:?}")),
                ));
            }
        }
    }
    enum_field(document, "tool", &V1_TOOLS)?;
    enum_field(document, "scan_kind", &V1_SCAN_KINDS)?;
    let generated_at = text(document, "generated_at")?;
    if !valid_instant(&generated_at) {
        return Err(rejected(
            StatusCode::BAD_REQUEST,
            "field-shape",
            &bounded_detail(format!(
                "generated_at {generated_at:?} is not a UTC RFC3339 instant (YYYY-MM-DDTHH:MM:SSZ)"
            )),
        ));
    }
    let target_ref = text(document, "target_ref")?;
    if target_ref != TARGET_OF_RECORD {
        return Err(rejected(
            StatusCode::BAD_REQUEST,
            "target-out-of-scope",
            &bounded_detail(format!(
                "target_ref {target_ref:?} is not {TARGET_OF_RECORD:?} — this ledger records scans of the serve target only (findings never name a shared/production instance)"
            )),
        ));
    }
    let scan_meta = parse_scan_meta(document)?;
    // Native producer pin (mirror of the consumer's NativeAdapter):
    // a tool="native" artifact without scan_meta.producer is rejected
    // fail-closed — native output must never read as oracle output.
    if text(document, "tool")? == "native"
        && scan_meta
            .get("producer")
            .is_none_or(|producer| producer.trim().is_empty())
    {
        return Err(rejected(
            StatusCode::BAD_REQUEST,
            "field-shape",
            "findings/v1 (native): artifact does not pin scan_meta.producer — native output must carry its producer pin",
        ));
    }
    let Value::Array(observations) = document.get("observations").unwrap_or(&Value::Null) else {
        return Err(rejected(
            StatusCode::BAD_REQUEST,
            "field-shape",
            "observations: an array (an empty clean scan ships [])",
        ));
    };
    if observations.len() > MAX_OBSERVATIONS {
        return Err(rejected(
            StatusCode::PAYLOAD_TOO_LARGE,
            OBSERVATIONS_OVER_BOUND_CODE,
            &bounded_detail(format!(
                "{} observations; {MAX_OBSERVATIONS} is the bound",
                observations.len()
            )),
        ));
    }
    let tool = text(document, "tool")?;
    for observation in observations {
        validate_observation(observation, &tool)?;
    }
    Ok(())
}

/// A string field: present (values are read verbatim; the validator
/// above proved them before storage).
fn text(document: &Value, field: &str) -> Result<String, Rejection> {
    match document.get(field).and_then(Value::as_str) {
        Some(value) => Ok(value.to_string()),
        None => Err(rejected(
            StatusCode::BAD_REQUEST,
            "field-shape",
            &bounded_detail(format!("{field}: required string")),
        )),
    }
}

/// Validate an enum field against its vocabulary (loud unknown value).
fn enum_field(document: &Value, field: &str, allowed: &[&str]) -> Result<(), Rejection> {
    let value = text(document, field)?;
    if allowed.contains(&value.as_str()) {
        return Ok(());
    }
    Err(rejected(
        StatusCode::BAD_REQUEST,
        "unknown-value",
        &bounded_detail(format!(
            "{field} {value:?} is not one of {}",
            allowed.join(", ")
        )),
    ))
}

/// `YYYY-MM-DDTHH:MM:SSZ` — digits in the numeric slots, no regex
/// dependency (positional byte checks only).
fn valid_instant(value: &str) -> bool {
    let bytes = value.as_bytes();
    let digit = |byte: u8| byte.is_ascii_digit();
    bytes.len() == GENERATED_AT_LEN
        && bytes[10] == b'T'
        && bytes[19] == b'Z'
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[13] == b':'
        && bytes[16] == b':'
        && digit(bytes[0])
        && digit(bytes[1])
        && digit(bytes[2])
        && digit(bytes[3])
        && digit(bytes[5])
        && digit(bytes[6])
        && digit(bytes[8])
        && digit(bytes[9])
        && digit(bytes[11])
        && digit(bytes[12])
        && digit(bytes[14])
        && digit(bytes[15])
        && digit(bytes[17])
        && digit(bytes[18])
        && {
            let num = |a: usize, b: usize| -> u32 {
                (bytes[a] - b'0') as u32 * 10 + (bytes[b] - b'0') as u32
            };
            let year: u32 = value[0..4].parse().unwrap_or(0);
            let (month, day, hour, min, sec) =
                (num(5, 6), num(8, 9), num(11, 12), num(14, 15), num(17, 18));
            let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
            let days = match month {
                1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
                4 | 6 | 9 | 11 => 30,
                2 if leap => 29,
                2 => 28,
                _ => 0,
            };
            day >= 1 && day <= days && hour < 24 && min < 60 && sec < 60
        }
}

/// scan_meta: an object of non-empty keys ≤ [`MAX_SCAN_META`], every
/// value a string.
fn parse_scan_meta(document: &Value) -> Result<BTreeMap<String, String>, Rejection> {
    let object = match document.get("scan_meta") {
        None => return Ok(BTreeMap::new()),
        Some(Value::Object(object)) => object,
        // Present but wrong type must not default to empty (round two).
        Some(_) => {
            return Err(rejected(
                StatusCode::BAD_REQUEST,
                "meta-shape",
                "scan_meta: an object of string records, or absent",
            ));
        }
    };
    if object.len() > MAX_SCAN_META {
        return Err(rejected(
            StatusCode::BAD_REQUEST,
            "meta-shape",
            &bounded_detail(format!(
                "scan_meta has {} records; {MAX_SCAN_META} is the bound",
                object.len()
            )),
        ));
    }
    let mut sorted = BTreeMap::new();
    for (key, value) in object {
        if key.is_empty() {
            return Err(rejected(
                StatusCode::BAD_REQUEST,
                "meta-shape",
                "scan_meta has an empty record key",
            ));
        }
        match value {
            Value::String(string) => {
                sorted.insert(key.to_string(), string.to_string());
            }
            _ => {
                return Err(rejected(
                    StatusCode::BAD_REQUEST,
                    "meta-shape",
                    &bounded_detail(format!("scan_meta {key:?}: every record value is a string")),
                ));
            }
        }
    }
    Ok(sorted)
}

/// `[a-z0-9][a-z0-9-]*`
fn is_kebab_id(value: &str) -> bool {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_lowercase() || first.is_ascii_digit()) && chars.all(is_kebab_char)
}

fn is_kebab_char(ch: char) -> bool {
    ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-'
}

/// `PREFIX-<digits>` with a non-empty digit run.
fn is_prefixed_number(value: &str, prefix: &str) -> bool {
    let Some(rest) = value.strip_prefix(prefix) else {
        return false;
    };
    !rest.is_empty() && rest.bytes().all(|byte| byte.is_ascii_digit())
}

/// `T<n>4` or `T<n>4.<n>3` — the contract's ATT&CK id pattern.
fn is_attack_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    let digit = |byte: u8| byte.is_ascii_digit();
    if bytes.len() == 5 {
        return bytes[0] == b'T' && bytes[1..5].iter().all(|byte| digit(*byte));
    }
    bytes.len() == 9
        && bytes[0] == b'T'
        && bytes[1..5].iter().all(|byte| digit(*byte))
        && bytes[5] == b'.'
        && bytes[6..9].iter().all(|byte| digit(*byte))
}

/// Kebab-case, the consumer's transform (lowercase, `.`/`_`/space →
/// `-`, runs collapsed, edges trimmed) — nuclei ids are derived from
/// their template id, so the derivation must match byte-for-byte.
#[must_use]
pub fn kebab(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut last_dash = true;
    for ch in value.chars() {
        let mapped = if matches!(ch, '.' | '_' | ' ') {
            '-'
        } else {
            ch.to_ascii_lowercase()
        };
        if mapped == '-' && last_dash {
            continue;
        }
        last_dash = mapped == '-';
        out.push(mapped);
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

/// The per-tool adapter invariants — the mirror of the consumer's
/// adapter set (the join guarantee: an accepted artifact parses there).
fn validate_observation(observation: &Value, tool: &str) -> Result<(), Rejection> {
    if let Value::Object(object) = observation {
        for key in object.keys() {
            if ![
                "id",
                "title",
                "tool_id",
                "severity",
                "confidence",
                "cwe_id",
                "capec_id",
                "attack_ids",
                "atlas_ids",
                "template_id",
                "request_excerpt",
                "remediation_ref",
            ]
            .contains(&key.as_str())
            {
                return Err(rejected(
                    StatusCode::BAD_REQUEST,
                    "unknown-field",
                    &bounded_detail(format!("unknown observation field {key:?}")),
                ));
            }
        }
    }
    // Severity/confidence are required contract enums; the mirror
    // previously accepted missing/invented values (round two).
    let severity = field_str(observation, "severity")?;
    if !V1_SEVERITIES.contains(&severity.as_str()) {
        return Err(rejected(
            StatusCode::BAD_REQUEST,
            "unknown-value",
            &bounded_detail(format!("severity {severity:?} is not a contract severity")),
        ));
    }
    let confidence = field_str(observation, "confidence")?;
    if !V1_CONFIDENCES.contains(&confidence.as_str()) {
        return Err(rejected(
            StatusCode::BAD_REQUEST,
            "unknown-value",
            &bounded_detail(format!(
                "confidence {confidence:?} is not a contract confidence"
            )),
        ));
    }
    if let Some(values) = observation.get("atlas_ids") {
        let Value::Array(items) = values else {
            return Err(rejected(
                StatusCode::BAD_REQUEST,
                "field-shape",
                "atlas_ids: an array of ATLAS technique ids",
            ));
        };
        for item in items {
            let ok = item.as_str().is_some_and(|a| {
                a.strip_prefix("AML.T").is_some_and(|rest| {
                    let (main, sub) = match rest.split_once('.') {
                        Some((m, s)) => (m, Some(s)),
                        None => (rest, None),
                    };
                    main.len() == 4
                        && main.bytes().all(|b| b.is_ascii_digit())
                        && sub.is_none_or(|s| s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit()))
                })
            });
            if !ok {
                return Err(rejected(
                    StatusCode::BAD_REQUEST,
                    "field-shape",
                    &bounded_detail(format!("atlas id {item} is not AML.T<n>4[.n3]")),
                ));
            }
        }
    }
    let id = field_str(observation, "id")?;
    let title = field_str(observation, "title")?;
    let tool_id = field_str(observation, "tool_id")?;

    if id.chars().count() > MAX_ID || !is_kebab_id(&id) {
        return Err(rejected(
            StatusCode::BAD_REQUEST,
            "field-shape",
            &bounded_detail(format!(
                "id {id:?} is not kebab-case ([a-z0-9][a-z0-9-]*, ≤ {MAX_ID} chars)"
            )),
        ));
    }
    if title.is_empty() || title.chars().count() > MAX_TITLE {
        return Err(rejected(
            StatusCode::BAD_REQUEST,
            "field-shape",
            &bounded_detail(format!(
                "title of {id:?}: non-empty and ≤ {MAX_TITLE} chars"
            )),
        ));
    }
    if tool_id.is_empty() || tool_id.chars().count() > MAX_TOOL_ID {
        return Err(rejected(
            StatusCode::BAD_REQUEST,
            "field-shape",
            &bounded_detail(format!(
                "tool_id of {id:?}: non-empty and ≤ {MAX_TOOL_ID} chars"
            )),
        ));
    }
    if let Some(cwe) = optional_string(observation, "cwe_id")?
        && !is_prefixed_number(&cwe, "CWE-")
    {
        return Err(rejected(
            StatusCode::BAD_REQUEST,
            "field-shape",
            &bounded_detail(format!("{id:?}: cwe_id {cwe:?} is not CWE-<n>")),
        ));
    }
    if let Some(capec) = optional_string(observation, "capec_id")?
        && !is_prefixed_number(&capec, "CAPEC-")
    {
        return Err(rejected(
            StatusCode::BAD_REQUEST,
            "field-shape",
            &bounded_detail(format!("{id:?}: capec_id {capec:?} is not CAPEC-<n>")),
        ));
    }
    if let Some(values) = observation.get("attack_ids") {
        let Value::Array(attack_ids) = values else {
            return Err(rejected(
                StatusCode::BAD_REQUEST,
                "field-shape",
                &bounded_detail(format!("{id:?}: attack_ids is an array of technique ids")),
            ));
        };
        for attack in attack_ids {
            let Some(attack_str) = attack.as_str() else {
                return Err(rejected(
                    StatusCode::BAD_REQUEST,
                    "field-shape",
                    &bounded_detail(format!("{id:?}: attack_ids entries are strings")),
                ));
            };
            if !is_attack_id(attack_str) {
                return Err(rejected(
                    StatusCode::BAD_REQUEST,
                    "field-shape",
                    &bounded_detail(format!(
                        "{id:?}: attack id {attack_str:?} is not T<n>4 or T<n>4.<n>3"
                    )),
                ));
            }
        }
    }
    if let Some(excerpt) = optional_string(observation, "request_excerpt")? {
        let chars = excerpt.chars().count();
        if chars == 0 || chars > MAX_REQUEST_EXCERPT {
            return Err(rejected(
                StatusCode::BAD_REQUEST,
                "field-shape",
                &bounded_detail(format!(
                    "{id:?}: request_excerpt non-empty and ≤ {MAX_REQUEST_EXCERPT} chars (the producer truncates deterministically)"
                )),
            ));
        }
    }
    for optional in ["template_id", "remediation_ref"] {
        if let Some(value) = optional_string(observation, optional)?
            && value.trim().is_empty() {
                return Err(rejected(
                    StatusCode::BAD_REQUEST,
                    "field-shape",
                    &bounded_detail(format!("{id:?}: {optional} is empty")),
                ));
            }
    }

    match tool {
        "zap" => {
            if tool_id.bytes().any(|byte| !byte.is_ascii_digit()) {
                return Err(rejected(
                    StatusCode::BAD_REQUEST,
                    "field-shape",
                    &bounded_detail(format!(
                        "{id:?} (zap): tool_id {tool_id:?} is not a ZAP pluginid (digits)"
                    )),
                ));
            }
            if id != format!("zap-{tool_id}") {
                return Err(rejected(
                    StatusCode::BAD_REQUEST,
                    "field-shape",
                    &bounded_detail(format!("{id:?} (zap): the id must follow 'zap-<pluginid>'")),
                ));
            }
            if observation.get("capec_id").is_some()
                || observation.get("template_id").is_some()
                || matches!(
                    observation.get("attack_ids"),
                    Some(Value::Array(items)) if !items.is_empty()
                )
            {
                return Err(rejected(
                    StatusCode::BAD_REQUEST,
                    "field-shape",
                    &bounded_detail(format!(
                        "{id:?} (zap): ZAP emits neither capec_id, attack_ids nor template_id"
                    )),
                ));
            }
        }
        "nuclei" => {
            let Some(template_id) = observation.get("template_id").and_then(Value::as_str) else {
                return Err(rejected(
                    StatusCode::BAD_REQUEST,
                    "field-shape",
                    &bounded_detail(format!(
                        "{id:?} (nuclei): template_id is the pinned-corpus join and must duplicate tool_id"
                    )),
                ));
            };
            if template_id != tool_id {
                return Err(rejected(
                    StatusCode::BAD_REQUEST,
                    "field-shape",
                    &bounded_detail(format!(
                        "{id:?} (nuclei): template_id does not duplicate tool_id"
                    )),
                ));
            }
            let expected = format!("nuclei-{}", kebab(&tool_id));
            if id != expected {
                return Err(rejected(
                    StatusCode::BAD_REQUEST,
                    "field-shape",
                    &bounded_detail(format!("{id:?} (nuclei): expected id {expected:?}")),
                ));
            }
        }
        "sqlmap" => {
            if !SQLMAP_TECHNIQUES.contains(&tool_id.as_str()) {
                return Err(rejected(
                    StatusCode::BAD_REQUEST,
                    "field-shape",
                    &bounded_detail(format!(
                        "{id:?} (sqlmap): tool_id {tool_id:?} is not a documented technique class (one of {})",
                        SQLMAP_TECHNIQUES.join(", ")
                    )),
                ));
            }
            let suffix = id.strip_prefix(&format!("sqlmap-{tool_id}-")).unwrap_or("");
            if suffix.is_empty() || suffix.chars().any(|ch| !is_kebab_char(ch)) {
                return Err(rejected(
                    StatusCode::BAD_REQUEST,
                    "field-shape",
                    &bounded_detail(format!(
                        "{id:?} (sqlmap): the id must follow 'sqlmap-<technique>-<target+param>'"
                    )),
                ));
            }
            match observation.get("cwe_id").and_then(Value::as_str) {
                Some(cwe) if tool_id != "unknown" && cwe == "CWE-89" => {}
                None if tool_id == "unknown" => {}
                _ => {
                    return Err(rejected(
                        StatusCode::BAD_REQUEST,
                        "field-shape",
                        &bounded_detail(format!(
                            "{id:?} (sqlmap): cwe_id must be CWE-89 for a technique (absent for 'unknown')"
                        )),
                    ));
                }
            }
        }
        "native" => {
            // Mirror of the consumer's NativeAdapter lane vocabulary.
            let Some(rest) = id.strip_prefix("native-") else {
                return Err(rejected(
                    StatusCode::BAD_REQUEST,
                    "field-shape",
                    &bounded_detail(format!(
                        "{id:?} (native): the id must carry the 'native-' producer prefix — native output must not impersonate an oracle tool"
                    )),
                ));
            };
            if rest.is_empty() {
                return Err(rejected(
                    StatusCode::BAD_REQUEST,
                    "field-shape",
                    &bounded_detail(format!("{id:?} (native): bare producer prefix")),
                ));
            }
            if let Some(template_id) = observation.get("template_id").and_then(Value::as_str) {
                if template_id != tool_id {
                    return Err(rejected(
                        StatusCode::BAD_REQUEST,
                        "field-shape",
                        &bounded_detail(format!(
                            "{id:?} (native): template_id does not duplicate tool_id"
                        )),
                    ));
                }
                let expected = format!("native-nuclei-{}", kebab(&tool_id));
                if id != expected {
                    return Err(rejected(
                        StatusCode::BAD_REQUEST,
                        "field-shape",
                        &bounded_detail(format!("{id:?} (native): expected id {expected:?}")),
                    ));
                }
            } else if NATIVE_SQLI_TECHNIQUES.contains(&tool_id.as_str()) {
                let suffix = id
                    .strip_prefix(&format!("native-sqli-{tool_id}-"))
                    .unwrap_or("");
                if suffix.is_empty() || suffix.chars().any(|ch| !is_kebab_char(ch)) {
                    return Err(rejected(
                        StatusCode::BAD_REQUEST,
                        "field-shape",
                        &bounded_detail(format!(
                            "{id:?} (native): the id must follow 'native-sqli-<technique>-<target+param>'"
                        )),
                    ));
                }
                if observation.get("cwe_id").and_then(Value::as_str) != Some("CWE-89") {
                    return Err(rejected(
                        StatusCode::BAD_REQUEST,
                        "field-shape",
                        &bounded_detail(format!("{id:?} (native): sqli cwe_id must be CWE-89")),
                    ));
                }
            } else if !tool_id.is_empty() && tool_id.bytes().all(|byte| byte.is_ascii_digit()) {
                if rest.starts_with("nuclei-") || rest.starts_with("sqli-") {
                    return Err(rejected(
                        StatusCode::BAD_REQUEST,
                        "field-shape",
                        &bounded_detail(format!(
                            "{id:?} (native): template/sqli lane id with a pluginid tool_id — lane shapes must agree"
                        )),
                    ));
                }
            } else {
                return Err(rejected(
                    StatusCode::BAD_REQUEST,
                    "field-shape",
                    &bounded_detail(format!(
                        "{id:?} (native): tool_id {tool_id:?} is outside the native lane vocabulary (pluginid digits, {}, or a template-id duplicated in template_id)",
                        NATIVE_SQLI_TECHNIQUES.join(", ")
                    )),
                ));
            }
        }
        "aggregate" => {
            for (prefix, routed) in [
                ("zap-", "zap"),
                ("nuclei-", "nuclei"),
                ("sqlmap-", "sqlmap"),
                ("native-", "native"),
            ] {
                if id.starts_with(prefix) {
                    return validate_observation(observation, routed);
                }
            }
            return Err(rejected(
                StatusCode::BAD_REQUEST,
                "field-shape",
                &bounded_detail(format!(
                    "{id:?} (aggregate): no per-tool id prefix (one of zap-, nuclei-, sqlmap-, native-)"
                )),
            ));
        }
        other => {
            return Err(rejected(
                StatusCode::BAD_REQUEST,
                "unknown-value",
                &bounded_detail(format!(
                    "tool {other:?} is not one of {}",
                    V1_TOOLS.join(", ")
                )),
            ));
        }
    }
    Ok(())
}

/// A required string field of an observation object ( arrays are
/// rejected — an observation is a JSON object).
fn field_str(observation: &Value, field: &str) -> Result<String, Rejection> {
    let Value::Object(object) = observation else {
        return Err(rejected(
            StatusCode::BAD_REQUEST,
            "field-shape",
            "an observation is a JSON object",
        ));
    };
    match object.get(field).and_then(Value::as_str) {
        Some(value) => Ok(value.to_string()),
        None => Err(rejected(
            StatusCode::BAD_REQUEST,
            "field-shape",
            &bounded_detail(format!("{field}: required string on every observation")),
        )),
    }
}

/// An optional string field: absent (or null) → None; another
/// non-string type → rejection.
fn optional_string(observation: &Value, field: &str) -> Result<Option<String>, Rejection> {
    let Value::Object(object) = observation else {
        return Err(rejected(
            StatusCode::BAD_REQUEST,
            "field-shape",
            "an observation is a JSON object",
        ));
    };
    match object.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.to_string())),
        Some(_) => Err(rejected(
            StatusCode::BAD_REQUEST,
            "field-shape",
            &bounded_detail(format!("{field}: a string, or absent")),
        )),
    }
}

/// A rejection with its bounded detail.
fn rejected(status: StatusCode, code: &'static str, detail: &str) -> Rejection {
    Rejection {
        status,
        code: code.to_string(),
        detail: bounded_detail(detail.to_string()),
    }
}

/// The bounded detail: strip control characters, cap at
/// [`MAX_DETAIL`] chars (an attacker cannot use the error channel as
/// an echo channel).
fn bounded_detail(detail: String) -> String {
    let cleaned: String = detail
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    cleaned.chars().take(MAX_DETAIL).collect()
}

/// Normalize a content-type header to its bare media type (tolerating
/// an optional `;charset=…` parameter); unmatched headers become "".
#[must_use]
pub fn normalize_content_type(content_type: &str) -> String {
    let media = content_type.split(';').next().unwrap_or(content_type);
    media.trim().to_ascii_lowercase()
}
