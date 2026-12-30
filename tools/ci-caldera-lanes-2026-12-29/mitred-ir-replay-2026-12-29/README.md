# mitred IR replay — attack chain, graph + vector (2026-12-29)

Local prototype only. Nothing pushed, merged, published, sent or
submitted. Synthetic fixture scope; no live incident or customer
telemetry touched.

## Plain verdict

**Yes — this is a genuine new angle, and it is buildable from parts
mitred already has.** Leo's framing (2026-12-29): the IR team and its
exec team replay the entire attack chain together, from a graph and
vector perspective. That turns mitred from a reporting layer *after*
the incident into the shared room *during* it: one hash-chained event
log, three synchronised views at any replay instant, and counterfactual
branches ("contain this host an hour earlier — what never happens, and
what does it save?") that stay labelled counterfactual, never fact.

Why it compounds: replay is the same deterministic fold as
living.toml replay/rewind; the hypergraph is mitred's centre; the
vector view is the hybrid-search/embedding lane; source-frame
canonicalisation is the quaternion alignment work (EKF, no gimbal
lock) applied to EDR/IdP/SIEM triads instead of facet frames; the
board view is the existing board-altitude renderer with a time cursor.
No new science required — fusion of proven lanes, which is exactly the
January consolidation thesis.

## Prototype built here

`src/ir_replay.py` (stdlib only), tests **11/11 prototype-package
scope** (`evidence/run.txt`):

- **Custody chain:** append-only, deduped by (source, event_id),
  hash-chained, tamper detected (test-proven).
- **Hypergraph view:** each event is a hyperedge coupling
  identity/host/service/process; blast radius by reachability at the
  replay instant (fixture: `user:aoife` reaches orders process and
  egress by t=1800s, not yet coupled at t=-3300s).
- **Exposure integration:** declared ERP €/hour integrated over the
  replay window (fixture: orders €40,000/h from t=-1200s ⇒ €33,333 by
  t=1800s), always labelled `UNCALIBRATED_SYNTHETIC`.
- **Vector view:** per-event embedding, centroid drift across the
  chain (fixture 0.7177), cosine-nearest prior events (e6 exfil
  staging nearest e4 service abuse, 0.947). Similarity is a lead,
  never a verdict.
- **Quaternion frame EKF:** source (graph, vector, relational) triad
  orientation tracked singularity-free through pitch 90° (test-proven,
  error <0.05 rad, variance shrinks with anchor updates); double
  cover q ~ −q canonicalised; observations rotated into one canonical
  frame before comparison (exact in fixture).
- **Replay / rewind:** state at t is a pure deterministic fold;
  identical state hash on re-fold; rewind is fold to earlier t.
- **Counterfactual branch:** contain node at time t ⇒ events touching
  it and causal descendants are prevented, not applied (fixture:
  contain `host:ws-114` at t=-2400s prevents 5/7 events, modelled
  exposure avoided €33,333; later containment saves strictly less).
  Factual chain untouched by branching.
- **Board view:** decision/money/clock altitude, no technique names
  (test-proven), calibration and counterfactual labels inline.

## Product shape this implies

1. **Live incident room:** IR + execs on one replay cursor — factual
   chain to now, blast radius priced, NIS2 clock, containment options
   as counterfactual branches with modelled € avoided. Decision
   recorded as signed receipt; execution stays in customer tooling.
2. **Post-incident replay pack:** deterministic re-fold of the sealed
   chain for board/regulator/insurer — same state hashes, annex holds
   technique detail. This is the report people pay for, with a cursor.
3. **Tabletop/readiness:** replay a synthetic or historical chain
   against the customer's own hypergraph before an incident; sellable
   without waiting for a breach.
4. **Lessons → corpus:** prevented-vs-applied branches and disposition
   outcomes feed calibration; counterfactuals never enter the factual
   corpus (`suppression_allowed=false` discipline unchanged).

## Gaps and honest limits

- Fixture embeddings are hand-set 3-d; real lane is model2vec/hybrid
  search over canonical event text, benchmarked on labelled queries.
- EKF here is scalar-variance lite; production is the error-state EKF
  from the quaternion lane with covariance, anchor identity matching
  still unsolved (shared reference records across sources).
- Causal parents are declared in fixture; real causality inference
  from telemetry is hypothesis generation, verification arbitrates.
- Counterfactual € avoided inherits every calibration caveat: argued,
  interval, companion-only until settled incident outcomes exist.
- Streaming intake, multi-viewer sync (GraphQL-WS live view lane),
  and Rust wiring on the DAG spine are January work, after P0
  consolidation. No live containment, ever, by design.

## Files

- `src/ir_replay.py` — prototype + fixture demo
- `tests/test_ir_replay.py` — 11/11 prototype-package scope
- `evidence/run.txt` — test output + replay transcript
