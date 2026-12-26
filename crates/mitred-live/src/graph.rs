//! [`LiveGraph`]: Oxigraph store + named-graph provenance + event log.

use crate::event_log::{EventLog, EventPayload, GraphEvent};
use crate::{LiveError, Result, require_non_empty};
use oxigraph::io::RdfFormat;
use oxigraph::model::{GraphName, Literal, NamedNode, NamedOrBlankNode, Quad, Term};
use oxigraph::sparql::{QueryResults, SparqlEvaluator};
use oxigraph::store::Store;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// A provenance source: one named graph per source, so assertions from
/// different sources never overwrite each other and every quad answers
/// "who said this" structurally.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceGraph {
    Codebase,
    Database,
    Attack,
    D3fend,
    Capec,
    Cwe,
    Atlas,
    Intel,
    Findings,
    Verification,
    Threat,
}

impl SourceGraph {
    pub const ALL: [Self; 11] = [
        Self::Codebase,
        Self::Database,
        Self::Attack,
        Self::D3fend,
        Self::Capec,
        Self::Cwe,
        Self::Atlas,
        Self::Intel,
        Self::Findings,
        Self::Verification,
        Self::Threat,
    ];

    #[must_use]
    pub fn slug(self) -> &'static str {
        match self {
            Self::Codebase => "codebase",
            Self::Database => "database",
            Self::Attack => "attack",
            Self::D3fend => "d3fend",
            Self::Capec => "capec",
            Self::Cwe => "cwe",
            Self::Atlas => "atlas",
            Self::Intel => "intel",
            Self::Findings => "findings",
            Self::Verification => "verification",
            Self::Threat => "threat",
        }
    }

    /// `urn:mitred:graph:<slug>` — the `threat` graph matches
    /// mitred-ingest's existing `GRAPH_NAME` exactly.
    #[must_use]
    pub fn iri(self) -> String {
        format!("urn:mitred:graph:{}", self.slug())
    }

    /// Parse a graph IRI back to its source. Unknown IRIs are refused:
    /// quad batches may not invent provenance.
    ///
    /// # Errors
    /// Returns a typed [`LiveError`](crate::LiveError) describing the refusal;
    /// on error nothing is applied or recorded.
    pub fn from_iri(iri: &str) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|g| g.iri() == iri)
            .ok_or_else(|| {
                LiveError::InvalidQuad(format!(
                    "unknown graph IRI {iri:?}; expected one of the urn:mitred:graph:* sources"
                ))
            })
    }
}

/// Serializable RDF object term. Blank nodes are deliberately absent:
/// their identity is non-deterministic and would break replay.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "term", rename_all = "snake_case")]
pub enum TermInput {
    Iri { iri: String },
    Literal { value: String },
    TypedLiteral { value: String, datatype: String },
    LanguageLiteral { value: String, language: String },
}

impl TermInput {
    pub fn iri(iri: impl Into<String>) -> Self {
        Self::Iri { iri: iri.into() }
    }
    pub fn literal(value: impl Into<String>) -> Self {
        Self::Literal {
            value: value.into(),
        }
    }

    fn to_term(&self) -> Result<Term> {
        match self {
            Self::Iri { iri } => Ok(NamedNode::new(iri)
                .map_err(|e| LiveError::InvalidQuad(format!("bad object IRI {iri:?}: {e}")))?
                .into()),
            Self::Literal { value } => Ok(Literal::new_simple_literal(value).into()),
            Self::TypedLiteral { value, datatype } => {
                let dt = NamedNode::new(datatype).map_err(|e| {
                    LiveError::InvalidQuad(format!("bad datatype IRI {datatype:?}: {e}"))
                })?;
                Ok(Literal::new_typed_literal(value, dt).into())
            }
            Self::LanguageLiteral { value, language } => {
                Ok(Literal::new_language_tagged_literal(value, language)
                    .map_err(|e| {
                        LiveError::InvalidQuad(format!("bad language tag {language:?}: {e}"))
                    })?
                    .into())
            }
        }
    }

    fn from_term(term: &Term) -> Result<Self> {
        match term {
            Term::NamedNode(n) => Ok(Self::iri(n.as_str())),
            Term::Literal(l) => {
                if let Some(lang) = l.language() {
                    Ok(Self::LanguageLiteral {
                        value: l.value().to_owned(),
                        language: lang.to_owned(),
                    })
                } else if l.datatype().as_str() == "http://www.w3.org/2001/XMLSchema#string" {
                    Ok(Self::literal(l.value()))
                } else {
                    Ok(Self::TypedLiteral {
                        value: l.value().to_owned(),
                        datatype: l.datatype().as_str().to_owned(),
                    })
                }
            }
            Term::BlankNode(_) => Err(LiveError::InvalidQuad(
                "blank nodes are refused: non-deterministic identity breaks replay".into(),
            )),
        }
    }
}

/// One serializable quad. `graph` must be a known [`SourceGraph`] IRI.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct QuadInput {
    pub subject: String,
    pub predicate: String,
    pub object: TermInput,
    pub graph: String,
}

impl QuadInput {
    pub fn new(
        subject: impl Into<String>,
        predicate: impl Into<String>,
        object: TermInput,
        graph: SourceGraph,
    ) -> Self {
        Self {
            subject: subject.into(),
            predicate: predicate.into(),
            object,
            graph: graph.iri(),
        }
    }

    /// Validate and convert. This is the fail-closed gate every quad
    /// passes before any batch is applied.
    fn to_quad(&self) -> Result<Quad> {
        let subject = NamedNode::new(&self.subject).map_err(|e| {
            LiveError::InvalidQuad(format!("bad subject IRI {:?}: {e}", self.subject))
        })?;
        let predicate = NamedNode::new(&self.predicate).map_err(|e| {
            LiveError::InvalidQuad(format!("bad predicate IRI {:?}: {e}", self.predicate))
        })?;
        let graph = SourceGraph::from_iri(&self.graph)?;
        let graph_node = NamedNode::new(graph.iri())
            .map_err(|e| LiveError::InvalidQuad(format!("graph IRI: {e}")))?;
        Ok(Quad::new(
            subject,
            predicate,
            self.object.to_term()?,
            GraphName::NamedNode(graph_node),
        ))
    }

    fn from_quad(quad: &Quad) -> Result<Self> {
        let subject = match &quad.subject {
            NamedOrBlankNode::NamedNode(n) => n.as_str().to_owned(),
            NamedOrBlankNode::BlankNode(_) => {
                return Err(LiveError::InvalidQuad(
                    "blank-node subject refused: non-deterministic identity breaks replay".into(),
                ));
            }
        };
        let graph = match &quad.graph_name {
            GraphName::NamedNode(n) => n.as_str().to_owned(),
            GraphName::BlankNode(_) => {
                return Err(LiveError::InvalidQuad("blank-node graph refused".into()));
            }
            GraphName::DefaultGraph => {
                return Err(LiveError::InvalidQuad(
                    "default-graph quad refused: provenance graph is required".into(),
                ));
            }
        };
        // Validate provenance now so ingest fails before anything applies.
        SourceGraph::from_iri(&graph)?;
        Ok(Self {
            subject,
            predicate: quad.predicate.as_str().to_owned(),
            object: TermInput::from_term(&quad.object)?,
            graph,
        })
    }

    /// Canonical N-Quads line for this quad (validates first).
    ///
    /// # Errors
    /// Returns a typed [`LiveError`](crate::LiveError) describing the refusal;
    /// on error nothing is applied or recorded.
    pub fn to_nquads_line(&self) -> Result<String> {
        Ok(format!("{} .", self.to_quad()?))
    }
}

/// An atomic set of insertions and deletions. Canonicalised (sorted,
/// deduplicated) before application and logging, so the same logical
/// batch always produces the same event hash. A quad in both insert and
/// delete is ambiguous and refused.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuadBatch {
    pub insert: Vec<QuadInput>,
    pub delete: Vec<QuadInput>,
}

impl QuadBatch {
    #[must_use]
    pub fn inserting(insert: Vec<QuadInput>) -> Self {
        Self {
            insert,
            delete: Vec::new(),
        }
    }

    /// Parse N-Quads text (e.g. mitred-ingest's emission into
    /// `urn:mitred:graph:threat`) into an insert batch. Malformed lines,
    /// blank nodes, default-graph quads and unknown graph IRIs are all
    /// refused before anything is applied.
    ///
    /// # Errors
    /// Returns a typed [`LiveError`](crate::LiveError) describing the refusal;
    /// on error nothing is applied or recorded.
    pub fn from_nquads(text: &str) -> Result<Self> {
        let scratch =
            Store::new().map_err(|e| LiveError::Storage(format!("scratch store: {e}")))?;
        scratch
            .load_from_reader(RdfFormat::NQuads, text.as_bytes())
            .map_err(|e| LiveError::InvalidQuad(format!("n-quads parse: {e}")))?;
        let mut insert = Vec::new();
        for quad in &scratch {
            let quad = quad.map_err(|e| LiveError::Storage(format!("scratch read: {e}")))?;
            insert.push(QuadInput::from_quad(&quad)?);
        }
        Ok(Self::inserting(insert))
    }

    /// Sort, dedup, check insert/delete conflicts, validate every quad.
    /// Returns the canonical batch plus converted quads.
    fn canonicalise(&self) -> Result<(Self, Vec<Quad>, Vec<Quad>)> {
        let mut insert = self.insert.clone();
        let mut delete = self.delete.clone();
        insert.sort();
        insert.dedup();
        delete.sort();
        delete.dedup();
        for q in &insert {
            if delete.binary_search(q).is_ok() {
                return Err(LiveError::InvalidQuad(format!(
                    "quad in both insert and delete: {}",
                    q.to_nquads_line()?
                )));
            }
        }
        let insert_quads = insert
            .iter()
            .map(QuadInput::to_quad)
            .collect::<Result<_>>()?;
        let delete_quads = delete
            .iter()
            .map(QuadInput::to_quad)
            .collect::<Result<_>>()?;
        Ok((Self { insert, delete }, insert_quads, delete_quads))
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.insert.is_empty() && self.delete.is_empty()
    }
}

/// Serializable SPARQL query output. Terms are in N-Triples form
/// (`<iri>`, `"literal"`, `"v"^^<dt>`), rows sorted for determinism
/// (SPARQL itself does not order without ORDER BY; sorting the
/// serialised rows makes answers comparable across replay).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum QueryOutput {
    Solutions {
        variables: Vec<String>,
        rows: Vec<BTreeMap<String, String>>,
    },
    Boolean {
        value: bool,
    },
    Graph {
        triples: Vec<String>,
    },
}

/// The live graph: Oxigraph store plus its hash-chained event log.
///
/// `recorded_at` values are caller-supplied strings (RFC 3339
/// recommended) — the core reads no wall clock, so replay and tests are
/// deterministic. `source` names who/what produced an event
/// (e.g. `"github-webhook"`, `"intel-feed:kev"`, `"operator"`).
pub struct LiveGraph {
    store: Store,
    log: EventLog,
    log_path: Option<PathBuf>,
}

impl LiveGraph {
    /// Empty in-memory graph with an in-memory event log.
    ///
    /// # Errors
    /// Returns a typed [`LiveError`](crate::LiveError) describing the refusal;
    /// on error nothing is applied or recorded.
    pub fn new_in_memory() -> Result<Self> {
        Ok(Self {
            store: Store::new().map_err(|e| LiveError::Storage(e.to_string()))?,
            log: EventLog::new(),
            log_path: None,
        })
    }

    /// On-disk graph rooted at `dir`: the event log lives at
    /// `dir/events.jsonl`; opening replays and chain-verifies it, and
    /// every subsequent event is appended (and fsynced) before its
    /// transaction commits. This is the durability story in place of
    /// Oxigraph's `RocksDB` `Store::open`, which does not exist in this
    /// build (see crate docs). A tampered or truncated log refuses to
    /// open.
    ///
    /// # Errors
    /// Returns a typed [`LiveError`](crate::LiveError) describing the refusal;
    /// on error nothing is applied or recorded.
    pub fn open_disk(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir)
            .map_err(|e| LiveError::Storage(format!("create {}: {e}", dir.display())))?;
        let log_path = dir.join("events.jsonl");
        let mut graph = Self::new_in_memory()?;
        if log_path.exists() {
            let text = std::fs::read_to_string(&log_path)
                .map_err(|e| LiveError::Storage(format!("read {}: {e}", log_path.display())))?;
            let events = EventLog::parse_jsonl(&text)?;
            graph = Self::replay(&events)?;
        }
        graph.log_path = Some(log_path);
        Ok(graph)
    }

    /// Rebuild a graph from events: verify the whole hash chain first
    /// (fail-closed, nothing applied on tamper), then apply each payload
    /// in order without re-logging. The rebuilt graph's log is the input
    /// log, so it can keep appending.
    ///
    /// # Errors
    /// Returns a typed [`LiveError`](crate::LiveError) describing the refusal;
    /// on error nothing is applied or recorded.
    pub fn replay(events: &[GraphEvent]) -> Result<Self> {
        EventLog::verify_chain(events)?;
        let mut graph = Self::new_in_memory()?;
        for event in events {
            graph.apply_payload(&event.payload)?;
        }
        graph.log = EventLog::from_verified(events.to_vec());
        Ok(graph)
    }

    #[must_use]
    pub fn events(&self) -> &[GraphEvent] {
        self.log.events()
    }

    ///
    /// # Errors
    /// Returns a typed [`LiveError`](crate::LiveError) describing the refusal;
    /// on error nothing is applied or recorded.
    pub fn quad_count(&self) -> Result<usize> {
        self.store
            .len()
            .map_err(|e| LiveError::Storage(e.to_string()))
    }

    /// All quads as sorted N-Quads lines — the deterministic fingerprint
    /// used to prove replay == live.
    ///
    /// # Errors
    /// Returns a typed [`LiveError`](crate::LiveError) describing the refusal;
    /// on error nothing is applied or recorded.
    pub fn nquads_snapshot(&self) -> Result<Vec<String>> {
        let mut lines = Vec::new();
        for quad in &self.store {
            let quad = quad.map_err(|e| LiveError::Storage(e.to_string()))?;
            lines.push(format!("{quad} ."));
        }
        lines.sort();
        Ok(lines)
    }

    /// Apply a quad batch atomically and record it. Validation of every
    /// quad happens before the transaction opens; the event is appended
    /// to the on-disk log (if any) before commit, so a failed append
    /// rolls the transaction back and a committed graph always has its
    /// event. (Residual window, recorded: a commit failure after a
    /// successful append leaves an event replay will apply — the error
    /// is surfaced, never hidden.)
    ///
    /// # Errors
    /// Returns a typed [`LiveError`](crate::LiveError) describing the refusal;
    /// on error nothing is applied or recorded.
    pub fn apply_batch(
        &mut self,
        batch: &QuadBatch,
        source: &str,
        recorded_at: &str,
    ) -> Result<GraphEvent> {
        require_non_empty(source, "source")?;
        require_non_empty(recorded_at, "recorded_at")?;
        if batch.is_empty() {
            return Err(LiveError::InvalidInput(
                "empty quad batch refused: no-op events do not enter the log".into(),
            ));
        }
        let (canonical, insert_quads, delete_quads) = batch.canonicalise()?;
        let payload = EventPayload::quads(canonical)?;
        self.commit_event(payload, source, recorded_at, |tx| {
            for q in &delete_quads {
                tx.remove(q);
            }
            for q in &insert_quads {
                tx.insert(q);
            }
            Ok(())
        })
    }

    /// SPARQL query passthrough (SELECT / ASK / CONSTRUCT / DESCRIBE).
    ///
    /// # Errors
    /// Returns a typed [`LiveError`](crate::LiveError) describing the refusal;
    /// on error nothing is applied or recorded.
    pub fn query(&self, sparql: &str) -> Result<QueryOutput> {
        let prepared = SparqlEvaluator::new()
            .parse_query(sparql)
            .map_err(|e| LiveError::Sparql(format!("parse: {e}")))?;
        let results = prepared
            .on_store(&self.store)
            .execute()
            .map_err(|e| LiveError::Sparql(format!("evaluate: {e}")))?;
        match results {
            QueryResults::Solutions(solutions) => {
                let variables: Vec<String> = solutions
                    .variables()
                    .iter()
                    .map(|v| v.as_str().to_owned())
                    .collect();
                let mut rows = Vec::new();
                for solution in solutions {
                    let solution =
                        solution.map_err(|e| LiveError::Sparql(format!("evaluate: {e}")))?;
                    let mut row = BTreeMap::new();
                    for var in &variables {
                        if let Some(term) = solution.get(var.as_str()) {
                            row.insert(var.clone(), term.to_string());
                        }
                    }
                    rows.push(row);
                }
                rows.sort_by(|a, b| {
                    let ka: Vec<_> = a.iter().collect();
                    let kb: Vec<_> = b.iter().collect();
                    ka.cmp(&kb)
                });
                Ok(QueryOutput::Solutions { variables, rows })
            }
            QueryResults::Boolean(value) => Ok(QueryOutput::Boolean { value }),
            QueryResults::Graph(triples) => {
                let mut lines = Vec::new();
                for triple in triples {
                    let triple = triple.map_err(|e| LiveError::Sparql(format!("evaluate: {e}")))?;
                    lines.push(format!("{triple} ."));
                }
                lines.sort();
                lines.dedup();
                Ok(QueryOutput::Graph { triples: lines })
            }
        }
    }

    /// Execute a SPARQL UPDATE and record it verbatim for replay.
    /// Non-deterministic functions are refused (replay must reproduce the
    /// exact graph). Privileged: unlike quad batches, an update is not
    /// confined to the provenance graphs — see crate docs.
    ///
    /// # Errors
    /// Returns a typed [`LiveError`](crate::LiveError) describing the refusal;
    /// on error nothing is applied or recorded.
    pub fn update(&mut self, sparql: &str, source: &str, recorded_at: &str) -> Result<GraphEvent> {
        require_non_empty(source, "source")?;
        require_non_empty(recorded_at, "recorded_at")?;
        reject_nondeterministic(sparql)?;
        // Parse before touching anything: malformed SPARQL never logs.
        let prepared = SparqlEvaluator::new()
            .parse_update(sparql)
            .map_err(|e| LiveError::Sparql(format!("parse: {e}")))?;
        let payload = EventPayload::SparqlUpdate {
            update: sparql.to_owned(),
        };
        self.commit_event(payload, source, recorded_at, |tx| {
            prepared
                .on_transaction(tx)
                .execute()
                .map_err(|e| LiveError::Sparql(format!("evaluate: {e}")))
        })
    }

    /// Unknown stays unknown: record a candidate whose known-vuln intel
    /// lookup found nothing as an explicit unverified node in the
    /// findings graph:
    ///
    /// ```text
    /// <urn:mitred:candidate:{id}> <urn:mitred:kind> "candidate" <urn:mitred:graph:findings> .
    /// <urn:mitred:candidate:{id}> <urn:mitred:status> "unverified" <urn:mitred:graph:findings> .
    /// <urn:mitred:candidate:{id}> <urn:mitred:intel-lookup> "no-match" <urn:mitred:graph:findings> .
    /// <urn:mitred:candidate:{id}> <urn:mitred:label> "{label}" <urn:mitred:graph:findings> .
    /// ```
    ///
    /// A later verification-outcome webhook flips `status` to
    /// `verified`/`refuted`; until then the candidate is a labelled
    /// unknown, never silently absent and never silently safe.
    ///
    /// # Errors
    /// Returns a typed [`LiveError`](crate::LiveError) describing the refusal;
    /// on error nothing is applied or recorded.
    pub fn assert_unverified_candidate(
        &mut self,
        candidate_id: &str,
        label: &str,
        source: &str,
        recorded_at: &str,
    ) -> Result<GraphEvent> {
        let batch = QuadBatch::inserting(unverified_candidate_quads(candidate_id, label)?);
        self.apply_batch(&batch, source, recorded_at)
    }

    /// Record an authenticated-but-unhandled event (unknown webhook
    /// kind): in the log with its reason, no quads. Never silently
    /// dropped.
    pub(crate) fn record_ignored(
        &mut self,
        event_type: &str,
        reason: &str,
        source: &str,
        recorded_at: &str,
    ) -> Result<GraphEvent> {
        let payload = EventPayload::Ignored {
            event_type: event_type.to_owned(),
            reason: reason.to_owned(),
        };
        self.commit_event(payload, source, recorded_at, |_| Ok(()))
    }

    /// Shared commit path: stage mutations in a transaction, append the
    /// event to the log (disk first, fsynced), then commit. Any failure
    /// before commit drops the transaction — all-or-nothing.
    fn commit_event<F>(
        &mut self,
        payload: EventPayload,
        source: &str,
        recorded_at: &str,
        stage: F,
    ) -> Result<GraphEvent>
    where
        F: FnOnce(&mut oxigraph::store::Transaction<'_>) -> Result<()>,
    {
        let event = self.log.next_event(payload, source, recorded_at)?;
        {
            let mut tx = self
                .store
                .start_transaction()
                .map_err(|e| LiveError::Storage(e.to_string()))?;
            stage(&mut tx)?;
            if let Some(path) = &self.log_path {
                EventLog::append_to_file(path, &event)?;
            }
            tx.commit()
                .map_err(|e| LiveError::Storage(format!("commit: {e}")))?;
        }
        self.log.push_verified(event.clone())?;
        Ok(event)
    }

    /// Apply a logged payload during replay (no re-logging).
    fn apply_payload(&mut self, payload: &EventPayload) -> Result<()> {
        match payload {
            EventPayload::Quads { batch, nquads } => {
                let (canonical, insert_quads, delete_quads) = batch.canonicalise()?;
                if &canonical != batch {
                    return Err(LiveError::LogIntegrity(
                        "logged quad batch is not in canonical form".into(),
                    ));
                }
                let rendered = EventPayload::render_nquads(batch)?;
                if &rendered != nquads {
                    return Err(LiveError::LogIntegrity(
                        "logged nquads do not match logged quads".into(),
                    ));
                }
                let mut tx = self
                    .store
                    .start_transaction()
                    .map_err(|e| LiveError::Storage(e.to_string()))?;
                for q in &delete_quads {
                    tx.remove(q);
                }
                for q in &insert_quads {
                    tx.insert(q);
                }
                tx.commit()
                    .map_err(|e| LiveError::Storage(format!("replay commit: {e}")))
            }
            EventPayload::SparqlUpdate { update } => {
                reject_nondeterministic(update)
                    .map_err(|e| LiveError::LogIntegrity(e.to_string()))?;
                SparqlEvaluator::new()
                    .parse_update(update)
                    .map_err(|e| LiveError::LogIntegrity(format!("logged update parse: {e}")))?
                    .on_store(&self.store)
                    .execute()
                    .map_err(|e| LiveError::LogIntegrity(format!("logged update evaluate: {e}")))
            }
            EventPayload::Ignored { .. } => Ok(()),
        }
    }
}

/// The quad shape behind [`LiveGraph::assert_unverified_candidate`],
/// exposed pure for callers composing larger batches.
///
/// # Errors
/// Returns a typed [`LiveError`](crate::LiveError) describing the refusal;
/// on error nothing is applied or recorded.
pub fn unverified_candidate_quads(candidate_id: &str, label: &str) -> Result<Vec<QuadInput>> {
    require_non_empty(candidate_id, "candidate_id")?;
    require_non_empty(label, "label")?;
    if candidate_id.chars().any(char::is_whitespace) {
        return Err(LiveError::InvalidInput(
            "candidate_id must not contain whitespace (it becomes an IRI)".into(),
        ));
    }
    let subject = format!("urn:mitred:candidate:{candidate_id}");
    Ok(vec![
        QuadInput::new(
            &subject,
            "urn:mitred:kind",
            TermInput::literal("candidate"),
            SourceGraph::Findings,
        ),
        QuadInput::new(
            &subject,
            "urn:mitred:status",
            TermInput::literal("unverified"),
            SourceGraph::Findings,
        ),
        QuadInput::new(
            &subject,
            "urn:mitred:intel-lookup",
            TermInput::literal("no-match"),
            SourceGraph::Findings,
        ),
        QuadInput::new(
            &subject,
            "urn:mitred:label",
            TermInput::literal(label),
            SourceGraph::Findings,
        ),
    ])
}

/// SPARQL functions whose result depends on wall clock / randomness /
/// fresh identity. Any of these in an UPDATE would make replay diverge
/// from live, so the update is refused. Token scan is deliberately
/// conservative (a literal containing `NOW(` also refuses — fail-closed
/// beats clever).
fn reject_nondeterministic(sparql: &str) -> Result<()> {
    // SPARQL permits whitespace/comments between a function name and
    // its parenthesis (`NOW ()`), so scan a whitespace-stripped copy:
    // the token check must not be spelling-sensitive. Conservative by
    // design — a literal containing the token also refuses.
    let upper: String = sparql
        .to_ascii_uppercase()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    for token in ["NOW(", "RAND(", "UUID(", "STRUUID(", "BNODE("] {
        if upper.contains(token) {
            return Err(LiveError::NonDeterministicUpdate(format!(
                "{token} would make event-log replay diverge from the live graph"
            )));
        }
    }
    Ok(())
}
