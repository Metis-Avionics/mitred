//! living.toml — declarative Rig-agent state with event-sourced DB sync.
//!
//! Rust port of the proven Python prototype
//! (`rig-living-toml-2026-12-25`, 11/11 prototype-package scope).
//! Semantics are preserved exactly: schema v1 only, unknown keys /
//! duplicate ids / unknown parents / bad kinds refuse by name, diff is
//! pure, apply appends only the delta (idempotent), deletes are refused
//! (append-only history; supersede, never delete), every event is
//! SHA-256 hash-chained over canonical JSON, tamper/tenant mismatch
//! refuse on load, replay folds state, rewind branches without
//! rewriting history.
//!
//! Daemonless (Leo's architecture): this crate owns no daemon, thread
//! or socket. The caller schedules work — a Tokio `spawn_blocking`
//! task or an Apalis job handler calling [`LivingJob::execute`]. The
//! optional `tokio-boundary` feature provides that seam.
//!
//! Oxigraph is integrated as deterministic Turtle + SPARQL export
//! (serialisation-proven; live ingest is a separate lane's proof).
//! HelixDB is an adapter that refuses fail-closed until a live
//! instance is proven — absence closes only that lane, never core
//! (standalone ruling).

#![deny(warnings)]
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

pub const SCHEMA_VERSION: u32 = 1;
pub const GENESIS: &str = "GENESIS";
pub const NS: &str = "https://metis.example/living#";

/// Fail-closed refusal; the message names the exact cause.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LivingError(pub String);

impl fmt::Display for LivingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for LivingError {}

type Result<T> = std::result::Result<T, LivingError>;

fn err<T>(msg: impl Into<String>) -> Result<T> {
    Err(LivingError(msg.into()))
}

/// Canonical JSON: sorted keys, compact separators (serde_json's
/// default `Map` is a BTreeMap without the preserve_order feature).
fn canon(value: &Value) -> String {
    serde_json::to_string(value).expect("Value serialises")
}

fn hash_of(value: &Value) -> String {
    let digest = Sha256::digest(canon(value).as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogKind {
    Session,
    Change,
    Handover,
    Sync,
}

impl LogKind {
    pub fn as_str(self) -> &'static str {
        match self {
            LogKind::Session => "session",
            LogKind::Change => "change",
            LogKind::Handover => "handover",
            LogKind::Sync => "sync",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionKind {
    Decision,
    Message,
    ToolCall,
    ToolResult,
    Note,
}

impl DecisionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            DecisionKind::Decision => "decision",
            DecisionKind::Message => "message",
            DecisionKind::ToolCall => "tool_call",
            DecisionKind::ToolResult => "tool_result",
            DecisionKind::Note => "note",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Agent {
    pub id: String,
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_hint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogEntry {
    pub kind: LogKind,
    pub id: String,
    pub at: String,
    pub summary: String,
    #[serde(default)]
    pub refs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionEntry {
    pub id: String,
    pub at: String,
    pub kind: DecisionKind,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    #[serde(default)]
    pub refs: Vec<String>,
}

/// Parsed, validated living.toml (schema v1).
#[derive(Debug, Clone, PartialEq)]
pub struct LivingDoc {
    pub schema_version: u32,
    pub tenant: String,
    pub agent: Agent,
    /// Free-form declarative state, canonicalised to JSON values.
    pub state: Value,
    pub logs: Vec<LogEntry>,
    pub decisions: Vec<DecisionEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDoc {
    schema_version: u32,
    tenant: String,
    agent: Agent,
    state: toml::Value,
    logs: Vec<LogEntry>,
    decisions: Vec<DecisionEntry>,
}

fn toml_to_json(v: &toml::Value) -> Value {
    match v {
        toml::Value::String(s) => Value::String(s.clone()),
        toml::Value::Integer(i) => Value::from(*i),
        toml::Value::Float(f) => serde_json::Number::from_f64(*f)
            .map(Value::Number)
            .unwrap_or(Value::Null),
        toml::Value::Boolean(b) => Value::Bool(*b),
        toml::Value::Datetime(d) => Value::String(d.to_string()),
        toml::Value::Array(a) => Value::Array(a.iter().map(toml_to_json).collect()),
        toml::Value::Table(t) => Value::Object(
            t.iter()
                .map(|(k, v)| (k.clone(), toml_to_json(v)))
                .collect::<Map<String, Value>>(),
        ),
    }
}

/// Parse and validate a living.toml document. Every refusal names
/// its cause; nothing is silently coerced.
pub fn parse_living(text: &str) -> Result<LivingDoc> {
    let raw: RawDoc =
        toml::from_str(text).map_err(|e| LivingError(format!("toml parse refused: {e}")))?;
    if raw.schema_version != SCHEMA_VERSION {
        return err(format!(
            "schema_version {} unsupported; supported [{SCHEMA_VERSION}]",
            raw.schema_version
        ));
    }
    if raw.tenant.trim().is_empty() {
        return err("tenant must be a non-empty string");
    }
    if !matches!(raw.state, toml::Value::Table(_)) {
        return err("state must be a table");
    }
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for log in &raw.logs {
        if !seen.insert(log.id.as_str()) {
            return err(format!("duplicate id refused: {}", log.id));
        }
    }
    for d in &raw.decisions {
        if !seen.insert(d.id.as_str()) {
            return err(format!("duplicate id refused: {}", d.id));
        }
    }
    let ids: BTreeSet<&str> = raw.decisions.iter().map(|d| d.id.as_str()).collect();
    for d in &raw.decisions {
        if let Some(parent) = &d.parent
            && !ids.contains(parent.as_str())
        {
            return err(format!(
                "decision {}: parent {parent:?} unknown, refused",
                d.id
            ));
        }
    }
    Ok(LivingDoc {
        schema_version: raw.schema_version,
        tenant: raw.tenant,
        agent: raw.agent,
        state: toml_to_json(&raw.state),
        logs: raw.logs,
        decisions: raw.decisions,
    })
}

/// One desired/stored event. `payload` is canonical JSON.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    pub seq: u64,
    pub tenant: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub id: String,
    pub payload: Value,
    pub prev_hash: String,
    pub hash: String,
}

impl LivingDoc {
    /// Deterministic desired-event list: state, then logs, then
    /// decisions, in document order (prototype parity).
    pub fn desired_events(&self) -> Vec<(String, String, Value)> {
        let mut out = Vec::with_capacity(1 + self.logs.len() + self.decisions.len());
        out.push((
            "state_declared".to_string(),
            "state".to_string(),
            serde_json::json!({
                "agent": serde_json::to_value(&self.agent).expect("agent serialises"),
                "state": self.state,
            }),
        ));
        for log in &self.logs {
            out.push((
                format!("log.{}", log.kind.as_str()),
                log.id.clone(),
                serde_json::to_value(log).expect("log serialises"),
            ));
        }
        for d in &self.decisions {
            out.push((
                format!("decision.{}", d.kind.as_str()),
                d.id.clone(),
                serde_json::to_value(d).expect("decision serialises"),
            ));
        }
        out
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Diff {
    pub create: Vec<(String, String, Value)>,
    pub update: Vec<(String, String, Value)>,
    pub unchanged: Vec<(String, String, Value)>,
    /// Stored ids the doc dropped: named, and apply refuses them.
    pub dropped_refused: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ApplyReport {
    pub applied: usize,
    pub unchanged: usize,
    pub head_hash: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Replay {
    pub tenant: String,
    pub state: Value,
    pub logs: Vec<Value>,
    pub decisions: Vec<Value>,
    pub head_hash: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RewindReport {
    pub branch: String,
    pub from_decision: String,
    pub event_hash: String,
    pub snapshot: Replay,
}

/// Append-only, hash-chained, tenant-scoped local event store
/// (JSONL). The proven DB-sync target; Oxigraph/Helix adapters
/// consume the same event shape.
#[derive(Debug, Clone)]
pub struct EventStore {
    path: PathBuf,
    tenant: String,
    events: Vec<Event>,
}

impl EventStore {
    /// Load and verify the whole chain before any operation:
    /// corrupt line, tenant mismatch, chain break or hash mismatch
    /// (tamper) all refuse by name.
    pub fn load(path: impl AsRef<Path>, tenant: &str) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let mut events = Vec::new();
        if path.exists() {
            let text = std::fs::read_to_string(&path)
                .map_err(|e| LivingError(format!("store read refused: {e}")))?;
            let mut prev = GENESIS.to_string();
            for (n, line) in text.lines().enumerate() {
                let n = n + 1;
                if line.trim().is_empty() {
                    continue;
                }
                let ev: Event = serde_json::from_str(line)
                    .map_err(|e| LivingError(format!("store line {n} corrupt, refused: {e}")))?;
                if ev.tenant != tenant {
                    return err(format!(
                        "store line {n}: tenant {:?} != {tenant:?}, refused",
                        ev.tenant
                    ));
                }
                if ev.prev_hash != prev {
                    return err(format!("store line {n}: hash chain broken, refused"));
                }
                let body = serde_json::json!({
                    "seq": ev.seq, "tenant": ev.tenant, "type": ev.event_type,
                    "id": ev.id, "payload": ev.payload, "prev_hash": ev.prev_hash,
                });
                if hash_of(&body) != ev.hash {
                    return err(format!(
                        "store line {n}: event hash mismatch (tamper), refused"
                    ));
                }
                prev = ev.hash.clone();
                events.push(ev);
            }
        }
        Ok(Self {
            path,
            tenant: tenant.to_string(),
            events,
        })
    }

    pub fn events(&self) -> &[Event] {
        &self.events
    }

    pub fn head_hash(&self) -> String {
        self.events
            .last()
            .map(|e| e.hash.clone())
            .unwrap_or_else(|| GENESIS.to_string())
    }

    fn append(&mut self, event_type: &str, id: &str, payload: Value) -> Result<Event> {
        let prev = self.head_hash();
        let seq = self.events.len() as u64 + 1;
        let body = serde_json::json!({
            "seq": seq, "tenant": self.tenant, "type": event_type,
            "id": id, "payload": payload, "prev_hash": prev,
        });
        let ev = Event {
            seq,
            tenant: self.tenant.clone(),
            event_type: event_type.to_string(),
            id: id.to_string(),
            payload: body["payload"].clone(),
            prev_hash: prev,
            hash: hash_of(&body),
        };
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| LivingError(format!("store mkdir refused: {e}")))?;
        }
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| LivingError(format!("store open refused: {e}")))?;
        let line = canon(&serde_json::to_value(&ev).expect("event serialises"));
        writeln!(f, "{line}").map_err(|e| LivingError(format!("store append refused: {e}")))?;
        self.events.push(ev.clone());
        Ok(ev)
    }

    /// Desired-vs-stored diff. Pure; writes nothing.
    pub fn diff(&self, doc: &LivingDoc) -> Result<Diff> {
        if doc.tenant != self.tenant {
            return err(format!(
                "tenant mismatch: doc {:?} vs store {:?}, refused",
                doc.tenant, self.tenant
            ));
        }
        let stored: BTreeMap<(&str, &str), &Event> = self
            .events
            .iter()
            .filter(|e| !e.event_type.starts_with("branch."))
            .map(|e| ((e.event_type.as_str(), e.id.as_str()), e))
            .collect();
        let desired = doc.desired_events();
        let mut diff = Diff::default();
        for want in &desired {
            match stored.get(&(want.0.as_str(), want.1.as_str())) {
                None => diff.create.push(want.clone()),
                Some(have) if canon(&have.payload) != canon(&want.2) => {
                    diff.update.push(want.clone())
                }
                Some(_) => diff.unchanged.push(want.clone()),
            }
        }
        let wanted: BTreeSet<(&str, &str)> = desired
            .iter()
            .map(|w| (w.0.as_str(), w.1.as_str()))
            .collect();
        diff.dropped_refused = stored
            .keys()
            .filter(|k| !wanted.contains(k))
            .map(|(t, i)| format!("{t}:{i}"))
            .collect();
        Ok(diff)
    }

    /// Append only create+update. Re-applying the same doc is a
    /// no-op. A doc dropping stored ids refuses by name.
    pub fn apply(&mut self, doc: &LivingDoc) -> Result<ApplyReport> {
        let diff = self.diff(doc)?;
        if !diff.dropped_refused.is_empty() {
            return err(format!(
                "apply refused: doc drops stored ids {:?} \
                 (append-only history; supersede, never delete)",
                diff.dropped_refused
            ));
        }
        let mut applied = 0;
        for (t, id, payload) in diff.create.iter().chain(diff.update.iter()) {
            self.append(t, id, payload.clone())?;
            applied += 1;
        }
        Ok(ApplyReport {
            applied,
            unchanged: diff.unchanged.len(),
            head_hash: self.head_hash(),
        })
    }

    /// Fold events into current state, optionally stopping at a
    /// decision point (the conversation as it then stood).
    pub fn replay(&self, upto_decision: Option<&str>) -> Result<Replay> {
        let mut state = Value::Object(Map::new());
        let mut logs: Vec<Value> = Vec::new();
        let mut decisions: Vec<Value> = Vec::new();
        let mut seen_target = upto_decision.is_none();
        for ev in &self.events {
            if ev.event_type == "state_declared" {
                state = serde_json::json!({
                    "agent": ev.payload["agent"], "state": ev.payload["state"],
                });
            } else if ev.event_type.starts_with("log.") {
                logs.retain(|l| l["id"] != ev.id);
                logs.push(ev.payload.clone());
            } else if ev.event_type.starts_with("decision.") {
                decisions.retain(|d| d["id"] != ev.id);
                decisions.push(ev.payload.clone());
                if Some(ev.id.as_str()) == upto_decision {
                    seen_target = true;
                    break;
                }
            }
        }
        if !seen_target {
            return err(format!(
                "replay target decision {:?} not found, refused",
                upto_decision.unwrap_or_default()
            ));
        }
        Ok(Replay {
            tenant: self.tenant.clone(),
            state,
            logs,
            decisions,
            head_hash: self.head_hash(),
        })
    }

    /// Branch from a past decision without rewriting history.
    pub fn rewind(
        &mut self,
        decision_id: &str,
        branch: &str,
        summary: &str,
    ) -> Result<RewindReport> {
        let snapshot = self.replay(Some(decision_id))?;
        let snapshot_ids: Vec<Value> = snapshot.decisions.iter().map(|d| d["id"].clone()).collect();
        let ev = self.append(
            "branch.rewind",
            branch,
            serde_json::json!({
                "from_decision": decision_id,
                "summary": summary,
                "snapshot_decisions": snapshot_ids,
            }),
        )?;
        Ok(RewindReport {
            branch: branch.to_string(),
            from_decision: decision_id.to_string(),
            event_hash: ev.hash,
            snapshot,
        })
    }

    /// Deterministic Turtle for Oxigraph ingest; named graph per
    /// tenant. Same events → byte-identical export.
    pub fn export_turtle(&self) -> String {
        to_turtle(&self.tenant, &self.events)
    }
}

fn lit(value: &str) -> String {
    serde_json::to_string(value).expect("string serialises")
}

/// Deterministic Turtle export (prototype parity).
pub fn to_turtle(tenant: &str, events: &[Event]) -> String {
    let mut lines = vec![
        format!("@prefix living: <{NS}> ."),
        "@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .".to_string(),
        String::new(),
    ];
    let graph = format!("<urn:living:tenant:{tenant}>");
    for ev in events {
        let subj = format!("<urn:living:{tenant}:event:{}>", ev.seq);
        lines.push(format!("{subj} a living:Event ;"));
        lines.push(format!("  living:inGraph {graph} ;"));
        lines.push(format!("  living:tenant {} ;", lit(tenant)));
        lines.push(format!("  living:seq {} ;", ev.seq));
        lines.push(format!("  living:type {} ;", lit(&ev.event_type)));
        lines.push(format!("  living:recordId {} ;", lit(&ev.id)));
        lines.push(format!("  living:hash {} ;", lit(&ev.hash)));
        lines.push(format!("  living:prevHash {} ;", lit(&ev.prev_hash)));
        lines.push(format!(
            "  living:payloadJson {} .",
            lit(&canon(&ev.payload))
        ));
        lines.push(String::new());
        if ev.event_type.starts_with("decision.")
            && let Some(parent) = ev.payload.get("parent").and_then(Value::as_str)
        {
            lines.push(format!(
                "<urn:living:{tenant}:decision:{}> living:parent \
                 <urn:living:{tenant}:decision:{parent}> .",
                ev.id
            ));
        }
    }
    lines.join("\n") + "\n"
}

/// SPARQL replay template. Tenant is a bound parameter at call
/// time; never interpolate untrusted input.
pub const REPLAY_SPARQL: &str = "\
PREFIX living: <https://metis.example/living#>
# Replay one tenant's events in order (Oxigraph). Tenant is a bound
# parameter at call time; never interpolate untrusted input.
SELECT ?seq ?type ?recordId ?hash ?payloadJson WHERE {
  ?e a living:Event ; living:tenant ?tenant ; living:seq ?seq ;
     living:type ?type ; living:recordId ?recordId ;
     living:hash ?hash ; living:payloadJson ?payloadJson .
} ORDER BY ?seq
";

/// SPARQL ancestor-chain template for rewind/branch.
pub const REWIND_SPARQL: &str = "\
PREFIX living: <https://metis.example/living#>
# Ancestor chain of a decision point, for rewind/branch.
SELECT ?ancestor WHERE {
  <urn:living:DECISION_IRI> living:parent* ?ancestor .
}
";

/// HelixDB graph/vector tier. Interface defined; every operation
/// refuses until a live HelixDB instance is proven (standalone
/// ruling: absence closes only this lane, never core).
#[derive(Debug, Clone, Default)]
pub struct HelixAdapter {
    pub endpoint: Option<String>,
}

impl HelixAdapter {
    pub fn new(endpoint: Option<String>) -> Self {
        Self { endpoint }
    }

    fn refuse<T>(&self, op: &str) -> Result<T> {
        err(format!(
            "helix adapter {op} refused: no live HelixDB instance proven \
             (endpoint={:?}); lane closed, core unaffected",
            self.endpoint
        ))
    }

    pub fn apply_events(&self, _tenant: &str, _events: &[Event]) -> Result<()> {
        self.refuse("apply_events")
    }

    pub fn replay(&self, _tenant: &str, _upto: Option<&str>) -> Result<Replay> {
        self.refuse("replay")
    }
}

/// Daemonless job seam: one unit of living.toml work the caller
/// schedules (Apalis handler / Tokio blocking task). Execution is
/// synchronous and bounded; the crate spawns nothing.
#[derive(Debug, Clone)]
pub struct LivingJob {
    pub store_path: PathBuf,
    pub tenant: String,
    pub doc_text: String,
}

impl LivingJob {
    /// Parse → load+verify → apply delta → report. Idempotent:
    /// re-executing the same job applies zero events (safe under
    /// at-least-once delivery).
    pub fn execute(&self) -> Result<ApplyReport> {
        let doc = parse_living(&self.doc_text)?;
        let mut store = EventStore::load(&self.store_path, &self.tenant)?;
        store.apply(&doc)
    }

    /// Tokio blocking-pool seam (`tokio-boundary` feature).
    #[cfg(feature = "tokio-boundary")]
    pub async fn execute_blocking(self) -> Result<ApplyReport> {
        tokio::task::spawn_blocking(move || self.execute())
            .await
            .map_err(|e| LivingError(format!("living job join refused: {e}")))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../examples/living.toml");

    fn tmp_store(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("mitred-living-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir.join("events.jsonl")
    }

    #[test]
    fn parses_all_four_log_kinds_and_decision_graph() {
        let doc = parse_living(FIXTURE).unwrap();
        assert_eq!(doc.tenant, "metis-lab");
        assert_eq!(doc.logs.len(), 4);
        assert_eq!(doc.decisions.len(), 2);
        assert_eq!(doc.desired_events().len(), 7);
    }

    #[test]
    fn unknown_key_refused() {
        let bad = FIXTURE.replace("tenant =", "bogus = 1\ntenant =");
        assert!(parse_living(&bad).unwrap_err().0.contains("bogus"));
    }

    #[test]
    fn unsupported_version_refused() {
        let bad = FIXTURE.replace("schema_version = 1", "schema_version = 2");
        assert!(parse_living(&bad).unwrap_err().0.contains("unsupported"));
    }

    #[test]
    fn duplicate_id_refused() {
        let bad = FIXTURE.replace("change-001", "session-2026-12-25-a");
        assert!(parse_living(&bad).unwrap_err().0.contains("duplicate"));
    }

    #[test]
    fn unknown_parent_refused() {
        let bad = FIXTURE.replace("parent = \"d1\"", "parent = \"nope\"");
        assert!(parse_living(&bad).unwrap_err().0.contains("unknown"));
    }

    #[test]
    fn bad_log_kind_refused() {
        let bad = FIXTURE.replace("kind = \"sync\"", "kind = \"telepathy\"");
        assert!(parse_living(&bad).is_err());
    }

    #[test]
    fn diff_apply_idempotent() {
        let path = tmp_store("idem");
        let doc = parse_living(FIXTURE).unwrap();
        let mut store = EventStore::load(&path, "metis-lab").unwrap();
        let d = store.diff(&doc).unwrap();
        assert_eq!(d.create.len(), 7);
        let r1 = store.apply(&doc).unwrap();
        assert_eq!(r1.applied, 7);
        let r2 = store.apply(&doc).unwrap();
        assert_eq!(r2.applied, 0);
        assert_eq!(r2.unchanged, 7);
        assert_eq!(r1.head_hash, r2.head_hash);
        // Byte-parity with the Python prototype on the same fixture:
        // identical canonical JSON → identical hash chain head.
        assert_eq!(
            r1.head_hash,
            "08b930be1c33e0bfa0932d7bfaff9cd19ec6f911f144bccf2b16aa959ac3e590"
        );
    }

    #[test]
    fn supersede_never_delete() {
        let path = tmp_store("supersede");
        let doc = parse_living(FIXTURE).unwrap();
        let mut store = EventStore::load(&path, "metis-lab").unwrap();
        store.apply(&doc).unwrap();
        // Update supersedes.
        let changed =
            parse_living(&FIXTURE.replace("stage = \"verify\"", "stage = \"report\"")).unwrap();
        let r = store.apply(&changed).unwrap();
        assert_eq!(r.applied, 1);
        // Dropping a stored id refuses by name.
        let dropped = parse_living(&FIXTURE.replace("handover-001", "handover-002")).unwrap();
        let e = store.apply(&dropped).unwrap_err();
        assert!(e.0.contains("drops stored ids"), "{e}");
    }

    #[test]
    fn tenant_isolation_refused() {
        let path = tmp_store("tenant");
        let doc = parse_living(FIXTURE).unwrap();
        let mut store = EventStore::load(&path, "other-tenant").unwrap();
        assert!(store.apply(&doc).unwrap_err().0.contains("tenant"));
        let mut store = EventStore::load(&path, "metis-lab").unwrap();
        store.apply(&doc).unwrap();
        assert!(EventStore::load(&path, "other-tenant").is_err());
    }

    #[test]
    fn tamper_refused_on_load() {
        let path = tmp_store("tamper");
        let doc = parse_living(FIXTURE).unwrap();
        let mut store = EventStore::load(&path, "metis-lab").unwrap();
        store.apply(&doc).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, text.replace("verify", "report")).unwrap();
        let e = EventStore::load(&path, "metis-lab").unwrap_err();
        assert!(e.0.contains("tamper") || e.0.contains("chain"), "{e}");
    }

    #[test]
    fn replay_upto_decision() {
        let path = tmp_store("replay");
        let doc = parse_living(FIXTURE).unwrap();
        let mut store = EventStore::load(&path, "metis-lab").unwrap();
        store.apply(&doc).unwrap();
        let full = store.replay(None).unwrap();
        assert_eq!(full.decisions.len(), 2);
        assert_eq!(full.logs.len(), 4);
        let upto = store.replay(Some("d1")).unwrap();
        assert_eq!(upto.decisions.len(), 1);
        assert!(store.replay(Some("nope")).is_err());
    }

    #[test]
    fn rewind_branches_without_rewriting() {
        let path = tmp_store("rewind");
        let doc = parse_living(FIXTURE).unwrap();
        let mut store = EventStore::load(&path, "metis-lab").unwrap();
        store.apply(&doc).unwrap();
        let before = store.events().len();
        let r = store.rewind("d1", "branch-a", "try other path").unwrap();
        assert_eq!(r.snapshot.decisions.len(), 1);
        assert_eq!(store.events().len(), before + 1);
        // Full replay still sees both decisions; chain reloads clean.
        assert_eq!(store.replay(None).unwrap().decisions.len(), 2);
        let reloaded = EventStore::load(&path, "metis-lab").unwrap();
        assert_eq!(reloaded.head_hash(), store.head_hash());
    }

    #[test]
    fn turtle_deterministic_with_parent_edge() {
        let path = tmp_store("turtle");
        let doc = parse_living(FIXTURE).unwrap();
        let mut store = EventStore::load(&path, "metis-lab").unwrap();
        store.apply(&doc).unwrap();
        let a = store.export_turtle();
        let b = store.export_turtle();
        assert_eq!(a, b);
        assert!(a.contains("urn:living:tenant:metis-lab"));
        assert!(a.contains(
            "<urn:living:metis-lab:decision:d2> living:parent \
             <urn:living:metis-lab:decision:d1>"
        ));
    }

    #[test]
    fn helix_refuses_fail_closed() {
        let helix = HelixAdapter::default();
        assert!(helix.apply_events("metis-lab", &[]).is_err());
        assert!(helix.replay("metis-lab", None).is_err());
    }

    #[test]
    fn living_job_idempotent_under_redelivery() {
        let path = tmp_store("job");
        let job = LivingJob {
            store_path: path,
            tenant: "metis-lab".into(),
            doc_text: FIXTURE.into(),
        };
        assert_eq!(job.execute().unwrap().applied, 7);
        assert_eq!(job.execute().unwrap().applied, 0);
    }

    #[cfg(feature = "tokio-boundary")]
    #[test]
    fn tokio_blocking_seam_executes() {
        let path = tmp_store("tokio");
        let job = LivingJob {
            store_path: path,
            tenant: "metis-lab".into(),
            doc_text: FIXTURE.into(),
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let report = rt.block_on(job.execute_blocking()).unwrap();
        assert_eq!(report.applied, 7);
    }
}
