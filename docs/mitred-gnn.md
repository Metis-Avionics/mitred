# mitred-gnn — MITRED cybersecurity GNN (feasible-now slice)

Date: 2026-12-18. Crate: `crates/mitred-gnn` (standalone, own
`[workspace]`; coordinator integrates). Spec source:
`~/workspace/metis/finish/THELIGI-GNN.md` §3 (theLiGI PR #7 sparse-GNN
specification, inspected 2026-12-18: specified there, not implemented;
this crate is the implementation of the feasible-now slice).

## Hard rule

**The GNN proposes, evidence disposes.** No score from this crate is a
verdict, a finding, a severity, or evidence. `CandidateProposal` is the
only output type; its state enum has exactly one variant
(`ProposedUnverified`), there is no finding/verdict constructor, and
there is no suppression API — ranking orders a probe queue, it never
deletes deterministic candidates. Priors are clamped to [0.01, 0.99]
and labelled `UNCALIBRATED`; they feed the Bayesian prior and the
verification queue, nothing else. A test pins this API surface
(exhaustive match + serialised-field check).

## What is implemented

- **Snapshot input** (`snapshot.rs`): N-Quads text — a frozen export of
  the live quad graph, named graphs = provenance — parsed into typed
  nodes/edges with deterministic sorted ordering. Snapshot hash
  (SHA-256 of canonical sorted quads) is recorded and stable under
  input reordering/duplicates. Malformed lines are typed rejections
  with 1-based line numbers; memory caps (nodes/edges/line bytes,
  configurable) refuse fail-closed. Literal object text is never
  retained: a literal node is identified only by the hash of its
  lexical form, so features/artifacts cannot carry source text or
  secrets.
- **CSR adjacency + features** (`graph.rs`): undirected CSR, degree
  cap 32 with deterministic truncation recorded in stats. Features are
  structural only — log in/out degree, kind one-hot capped at 8
  (+other), framework-presence flags (ATT&CK/ATLAS/CAPEC/CWE/D3FEND) —
  z-scored, schema-versioned. Guard presence is deliberately *not* a
  feature: it would encode the missing-edge label the autoencoder is
  meant to surface.
- **Model** (`model.rs`, `math.rs`, `rng.rs`): 2-layer GraphSAGE-lite
  mean aggregation, exact GeLU hidden layer (`x·Φ(x)`, Φ after
  mitred-economics `bsm.rs` — erf series + erfc continued fraction,
  tested against known values to <1e-12), f64, latent 8 default,
  splitmix64-seeded He init. Splitmix64/Adam patterns reimplemented
  in-crate with attribution to mitred-matchgorithm (standalone crate,
  no dependency taken).
- **Training**: structural autoencoder — link reconstruction, seeded
  negative sampling, Adam, early stop on held-out edge loss (seeded
  split, best weights restored), epochs capped. Fully deterministic:
  same snapshot + seed + hyperparameters + provenance ⇒ byte-identical
  artifact JSON (tested). Artifact = weights + snapshot hash + seed +
  hyperparameters + training provenance (sources list; synthetic
  labelled `synthetic`) + train stats, hashed; loading verifies the
  hash and feature-schema version fail-closed. Artifact floats
  serialise as exact decimal strings because JSON number parsing is
  not guaranteed bit-exact and the hash must verify after roundtrip.
- **Candidates** (`candidate.rs`): missing-typical-relation anomalies —
  a neighbour kind that ≥¼ of kind-peers (≥2) connect to but this
  subject lacks entirely (e.g. a collection with no policy/guard
  neighbour) — scored by the model's best predicted link probability
  to a node of that kind, with rationale features (missing kind,
  expected neighbour, reconstruction error, degrees, kind, guard
  presence, frameworks present). Restricting to observed kind-pairs
  matters: an unrestricted dot-product ranking is swamped by
  same-kind embedding similarity (measured during development:
  collection→collection "missing edges" ranked top; precision@12 on
  the fixture below was 0.0 before this restriction). Per-node anomaly
  scores (mean reconstruction error over existing edges) are also
  exposed.
- **Baseline** (`candidate.rs`): deterministic degree +
  framework-gap heuristic scorer, included as the bar the GNN must
  beat or stay off.

Deps: `serde`, `serde_json`, `sha2 =0.10.9` only. Edition 2024,
`#![forbid(unsafe_code)]`.

## Measured results — SYNTHETIC ONLY

Scope label, plainly: the only measured numbers are on a labelled
synthetic planted-anomaly fixture (`eval.rs`): 48 collections in
4 groups, 12 planted anomalies (guard edge removed), some normal
collections lacking a framework mapping so the baseline cannot
separate trivially. **This is not detection performance, not accuracy
on any real codebase, and must never be quoted as such.** It measures
that the training code learns structure and that the ranking beats
the deterministic baseline on this fixture.

Default seed `0x4D455449` ("METI", the spec's seed lineage), measured
2026-12-18 via `cargo run --example synthetic_eval`:

| metric (synthetic fixture only) | value |
|---|---|
| GNN precision@12 | 0.667 (8/12 planted in top 12) |
| Baseline precision@12 | 0.417 (5/12) |
| GNN beats baseline | yes, on this fixture |
| Train loss | 4.745 → 0.509 |
| Best holdout loss | 0.496 |
| Epochs (early stop) | 186 / 200 cap |

Seed sensitivity (same fixture, seeds 1, 7, 42, 999, 12345): GNN
precision@12 ranged 0.667–1.000, baseline constant 0.417. The GNN
beat the baseline on every seed tried; the margin is seed-dependent
and the fixture is small and clean — seeded bugs are easier than real
ones. No stronger claim is made.

Reproduce: `cd crates/mitred-gnn && cargo run --example synthetic_eval [seed]`.

## Verification (scope-labelled)

`cd crates/mitred-gnn && cargo test` — **21 tests passed, 0 failed**
(14 unit + 7 integration), scope: this crate only, standalone
workspace. `cargo clippy --all-targets -- -D warnings` clean.
Named tests cover: CSR construction/truncation, GeLU/Φ known values +
derivative finite-difference, determinism (train twice
byte-identical), snapshot-hash stability, candidate clamp + API
surface, caps refusal, malformed N-Quads line numbers, literal
non-retention, autoencoder loss decrease on the fixture, artifact
roundtrip + tamper refusal, synthetic-labelled provenance.

## Closures (not implemented, recorded plainly)

- **Supervised prior head: closed.** Cold start — the labelled
  register is ~10 rows and there are no general verification outcomes
  yet. A supervised classifier on that would be fabrication. Gated on
  verification outcomes in the hundreds across ≥2 targets with
  temporal holdout (THELIGI-GNN.md §3.6).
- **GPU path: closed** (spec-deferred; nondeterminism unaddressed).
- **Live/self-building training pipeline: closed.** No snapshot
  exporter from the live Oxigraph graph, no challenger/promotion gate,
  no model registry in this crate. Training consumes a frozen
  snapshot supplied by the caller; promotion is a human/recorded-policy
  decision, never automatic.
- **Any accuracy/performance claim on real code: closed.** No trained
  model on a real codegraph, no held-out real verification outcomes,
  nothing to quote. Priors stay UNCALIBRATED and wide-clamped until
  calibration evidence exists.
- **Known limitation:** candidate generation is O(n²) in the
  missing-kind scan over candidate neighbours (bounded by snapshot
  caps; restrict `surface_kinds` for very large snapshots). Relational
  (per-predicate) weights are not modelled — edges are typed in the
  snapshot and used for kind/framework features, but aggregation is
  untyped mean. Both are recorded, not hidden.

## Integration notes for the coordinator

- Standalone crate with its own `[workspace]`; add to the mitred
  workspace members deliberately. No other files were edited.
- Intended wiring: snapshot exporter (quad graph → N-Quads) →
  `parse_nquads` → `train` → artifact stored with evidence →
  `propose_candidates` unioned with deterministic/rule candidates
  (origin `gnn`, state `proposed_unverified`) → Bayesian prior +
  verification queue. Scope authorisation still applies before any
  probe; GNN output confers none.
