# Live knowledge graph + webhook watcher (`mitred-live`)

Workstream 7 of the finishing programme, Leo's directive of 2026-12-18:
the ontology updates realtime through SPARQL quads/triples, event-driven
via a webhook watcher — a live knowledge graph of the codebase, its
database, and potential vulnerabilities/exploits, fitting theSix's L5
Oxigraph. A vuln lookup finding nothing is evidence, not absence of
risk: the candidate stays an unverified node, unknown labelled unknown.

`crates/mitred-live` is a standalone crate (own `[workspace]`, not yet a
member of the parent workspace — wiring it in is Leo's call). It depends
on `oxigraph =0.5.11` (exact pin, matching theSix's L5), `serde`,
`serde_json`, `sha2`, `hmac`. Nothing else.

## Provenance: named graphs per source

Every quad lands in one of eleven named graphs, so "who said this" is
structural and sources never overwrite each other:

`urn:mitred:graph:{codebase,database,attack,d3fend,capec,cwe,atlas,intel,findings,verification,threat}`

(`threat` is mitred-ingest's existing `GRAPH_NAME`, so its N-Quads
emission ingests unchanged via `QuadBatch::from_nquads`.) Quad batches
naming any other graph IRI are refused — batches may not invent
provenance. Blank nodes and default-graph quads are refused everywhere:
non-deterministic identity would break replay.

## Updates

- `LiveGraph::apply_batch(QuadBatch, source, recorded_at)` — insert +
  delete quads, canonicalised (sorted, deduplicated; insert∩delete is
  refused as ambiguous), every quad validated before the transaction
  opens, then applied inside one Oxigraph transaction. All-or-nothing:
  a malformed quad anywhere rejects the whole batch and logs nothing.
- `LiveGraph::query(sparql)` — SELECT/ASK/CONSTRUCT/DESCRIBE passthrough
  returning serialisable rows (N-Triples term form, rows sorted so
  answers are comparable across replay).
- `LiveGraph::update(sparql, …)` — SPARQL UPDATE executed in a
  transaction and recorded verbatim for replay. Non-deterministic
  functions (`NOW()`, `RAND()`, `UUID()`, `STRUUID()`, `BNODE()`) are
  refused: replay must reproduce the exact graph. **Privileged**: unlike
  quad batches, an update is not confined to the provenance graphs.
  Treat update access as operator-level.

`recorded_at` is caller-supplied; the core reads no wall clock, so
replay and tests are deterministic.

## Event log + replay

Every mutation is one `GraphEvent` in an append-only JSONL log:
`{v, seq, recorded_at, source, kind, payload, prev_hash, hash}` with
`hash = SHA256(prev_hash || canonical_json(event_without_hash))`.
Payloads carry the canonical quad batch plus its rendered N-Quads
(delete lines prefixed `- `), or the verbatim SPARQL UPDATE, or an
ignored-with-reason record.

`LiveGraph::replay(events)` verifies the whole chain (sequence, linkage,
kind/payload agreement, every hash) **before** applying anything, then
rebuilds the graph. Tampering, reordering, gaps and forgery are refused
fail-closed. Replay == live is proven by test: same quad count, same
sorted N-Quads snapshot, same SPARQL answer.

`LiveGraph::open_disk(dir)` persists the log at `dir/events.jsonl`
(append + fsync before each transaction commits) and replays it on
open. A tampered on-disk log refuses to open.

## Webhook watcher core

`LiveGraph::handle_webhook(headers, body, secret, recorded_at)`:

1. Verify `X-Hub-Signature-256: sha256=<hex>` HMAC-SHA256 over the raw
   body (constant-time; empty secret refused). Bad/missing signature →
   refused, nothing applied, **nothing recorded** — unauthenticated
   input must not pollute the log.
2. Translate deterministically by event type (`X-GitHub-Event`, or
   `X-Mitred-Event` for mitred's own feeds):
   - `push` → codebase graph: repo node, head commit, changed-file
     surface nodes. Added/modified assert presence; removed tombstones
     (presence retracted, `status "removed"` asserted — history
     superseded, not erased). A path in several commits of one push
     resolves removed > modified > added. Payload-derived IRI segments
     are percent-encoded deterministically.
   - `pull_request` → codebase graph: PR node, single-valued status
     (`merged` wins over `closed`), head commit, optional
     `changed_files_list` relay extension (GitHub's own payload carries
     only a count).
   - `intel_feed` → intel graph: known-vuln records (`{feed, records:
     [{id, kind, label, severity?, cwe?}]}`) as priors for the eval
     loop. Zero records is recorded ignored-with-reason.
   - `verification_outcome` → findings + verification graphs: flips a
     candidate's status from `unverified` to
     `verified|refuted|inconclusive`, recording outcome, evidence
     reference and verifier. A candidate recording is not a verified
     finding until this event lands.
3. Unknown authenticated event kinds are recorded as
   ignored-with-reason in the log, never silently dropped. Malformed
   JSON / missing required fields / nonsense outcomes are refused with
   typed errors.

## Unknown stays unknown

`LiveGraph::assert_unverified_candidate(id, label, source, recorded_at)`
records a candidate whose intel lookup found nothing:

```text
<urn:mitred:candidate:{id}> <urn:mitred:kind>         "candidate"  <urn:mitred:graph:findings> .
<urn:mitred:candidate:{id}> <urn:mitred:status>       "unverified" <urn:mitred:graph:findings> .
<urn:mitred:candidate:{id}> <urn:mitred:intel-lookup> "no-match"   <urn:mitred:graph:findings> .
<urn:mitred:candidate:{id}> <urn:mitred:label>        "{label}"    <urn:mitred:graph:findings> .
```

## Closures — what is NOT claimed

- **No live HTTP server.** Transport is the caller's (CI / webhook
  relay). "Realtime" proven here means event-driven updates applied as
  authenticated events arrive at the core, hermetically tested — not a
  proven network listener, TLS termination, or delivery-retry handling.
- **No RocksDB.** `oxigraph` is built `default-features = false` per
  theSix's ruling (the default feature compiles RocksDB's C++ and drags
  in cmake/clang/bindgen). Oxigraph's on-disk `Store::open` therefore
  does not exist in this build; durability is the hash-chained event
  log + replay. If Leo wants RocksDB persistence, it is a feature flip
  plus a native-build decision, not a code change here.
- **Tail truncation** of the log is indistinguishable from a shorter
  honest log without an external anchor. Anchoring the head hash (e.g.
  transparency log, per mitred's evidence design) is the caller's job;
  `EventLog::head_hash` exposes it.
- **Commit-after-append window:** the event is appended+fsynced before
  the transaction commits, so a committed graph always has its event. A
  commit failure after a successful append leaves an event replay will
  apply; the error is surfaced, never hidden.
- **SPARQL UPDATE privilege** as above: recorded verbatim, not
  graph-confined.
- Not wired into the parent workspace, `mitred-graph`, or theSix L5
  yet. This crate is the proven core; integration (workspace membership,
  `[stores.oxigraph]` path config, relay transport) is a separate,
  Leo-approved step.

## Verification (scope-labelled)

Standalone crate scope only (`crates/mitred-live`, hermetic: in-memory
store, temp dirs, no network): named tests cover insert/query SPARQL
across named graphs, provenance separation, batch-rejection atomicity,
SPARQL UPDATE + malformed/non-deterministic refusal, event-log replay
determinism, tamper/reorder/forgery detection, webhook HMAC
accept/reject, push → codebase quads determinism + tombstones, unknown
event recorded ignored, intel-feed + verification-outcome flow,
unverified-candidate shape, on-disk open/replay/tamper refusal,
N-Quads ingest roundtrip + blank-node refusal, pull-request flow.
Exact counts are reported with the workstream result, not restated here
where they would go stale.
