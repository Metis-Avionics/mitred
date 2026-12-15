# MATCHGOITHM — the matchgorithm lineage, the open methodology

Status: **IMPLEMENTED** (MITRED-ONTOLOGY wave, 2026-12-15). This
document names the lineage, records the porting decisions, the
algorithm provenance, and the validated use case. The evidence table
behind it lives in docs/survey/reference-survey.md (the clone survey).

## Naming and spelling lineage

- **Matchgorithm** is the old app's own name: `RAliane/MoreTrash/
  Matcher/Cargo.toml` names the crate `matchgorithm` v1.0.0,
  `description = "Matchgorithm - AI-Powered Matching Platform with
  Evolutionary Algorithms"`, `license = "MIT"` — the mysteriousHounslow
  lineage's matching platform (the README's human-readable licence
  line says "Proprietary — All rights reserved", a contradiction
  resolved in favour of the machine-readable Cargo.toml claim).
- The Rust crate is therefore **`mitred-matchgorithm`** — the suffix
  preserved verbatim from the old app's machine-readable name. The
  wave brief rendered the same name as **MATCHGOITHM**; this
  document's filename carries that spelling so the record stays
  traceable to the directive. Both spellings name the same lineage.
- License lineage: MIT (the local LICENSE, chosen by Leo 2026-12-11;
  the old app's Cargo `license` claim matches). The methodology this
  implements is deliberately open: the interchange contract is a
  plain, versioned JSON shape (docs/interchange.md), the algorithm
  suite is dependency-light pure Rust with no proprietary bindings,
  and every fixture needed to reproduce the results is committed.

## The open methodology (what "maps directus-rs" means)

MITRED stores and maps MITRE ATT&CK, D3FEND, CAPEC and CWE plus
heatmap vectors, and maps them onto **directus-rs surfaces** — an
engine schema's collections, fields, relations, policies,
permissions and agents — as an open methodology:

1. `mitred-ingest` loads the four ontologies (samples today; pinned
   full bundles via fetch follow-up) into one normalized catalog.
2. The **interchange contract** (`mitred.interchange.v1`) is the
   hypergraph a directus-rs schema emitter must produce: nodes =
   collections/fields/relations/policies/permissions/agents; edges =
   fan-in/fan-out + policy coverage (docs/interchange.md — the
   producer-side checklist is § "What the emitter wave must
   satisfy").
3. `matchgorithm` maps **techniques → surfaces** by optimal
   assignment over tactic affinity, **defenses → mitigations** from
   the D3FEND published-inference edges, **CAPEC/CWE** transatively
   via declared weaknesses, and computes a **heatmap vector**
   (`mitred.heatmap.v1`) per surface.
4. The report (`mitred report attack-surface`) renders it
   deterministically, ingesting findings v1's TESTED_BY scan-ran
   edges and ranking outstanding-defense gaps with the analytics.
5. When the directus-rs schema-emitter wave lands, it regenerates
   `fixtures/interchange/v1.json` from live engine surfaces and the
   same acceptance test becomes the live validated use case — the
   contract it must satisfy is already machine-checked.

## Algorithm provenance (old-code file → new Rust module)

| Old source (MoreTrash) | New module | Relationship |
|---|---|---|
| `MysteryiousHounslow/fastapi_xgboost_optimizer/app/optimization/constraint_solver.py` (OR-Tools CP-SAT) | `crates/mitred-matchgorithm/src/constraints.rs` | Faithful native port of the supported constraint grammar (`<var> >=/<=/== <int>`) as exact bound intersection + deterministic witness — the old code's own `_fallback_constraint_check` was already bounds-only |
| `.../app/optimization/xgboost_engine.py` (XGBoost) | `crates/mitred-matchgorithm/src/boosting.rs` | Pure-Rust GBDT re-implementation (stage-wise depth-1 stumps, squared loss, `num_boost_round=100` → `n_stages`) + exact `_fallback_scoring` parity port (`xgboost_fallback_score`); the old repo ships NO model file, so the fallback path was the live behaviour |
| `.../app/orchestration/microtasks.py` (mock genetic algorithm stage) | result-type shapes only | The old `OptimizationTask` returns canned mock solutions ("would use PyGAD"); no genetic-operator code exists — nothing to port |
| `Matcher/Cargo.toml` + `Matcher/README.md` | naming + lineage (this doc, crate README) | `matchgorithm` naming lineage; MIT licence claim |
| `Matcher/directus/hooks/optimization-request/index.js` + `.../app/core/schemas.py` | `crates/mitred-matchgorithm/src/interchange.rs`, `docs/interchange.md` | The Directus-hook→FastAPI integration seam generalized into the versioned interchange contract |
| — (absent from both old repos) | `src/kmeans.rs` | Designed fresh: seeded k-means++ (Arthur & Vassilvitskii 2007) + bounded Lloyd + deterministic empty-cluster refill |
| — (absent from both old repos) | `src/gradient.rs` | Designed fresh: plain GD + momentum + Adam (Kingma & Ba 2015), finite-difference verification |
| — (absent from both old repos) | `src/assignment.rs` | Designed fresh: O(n³) Hungarian/JV shortest-augmenting-path; brute-force-verified by proptest |
| — (absent from both old repos) | `src/heatmap.rs` | The `mitred.heatmap.v1` contract (see [contracts.heatmap] in mitred.toml) |
| — (absent from both old repos) | `crates/mitred-ingest/*` | Built from the documented PoC schema (mitred-graph's IRIs + predicates; docs/sources.md honesty rules) with authored sample fixtures |

Porting-recorded deviations (from the survey):

- **OR-Tools official bindings: declined.** The old constraint
  language needs no CP-SAT; `ortools` would add a C++ toolchain and
  an Apache-2.0 carrier set for a solver the old code barely used
  (and its own fallback bypassed when unavailable). Revisit only if
  parity-to-old-optimal-solutions is ever demanded — the old code
  produced none to be compatible with.
- **`xgboost` crate bindings: declined.** No old model file exists to
  be bit-compatible with; the Python runtime would be a native-lib
  liability in a Rust workspace. The GBDT re-implementation keeps
  Power-of-Ten discipline (bounded loops, no unsafe, typed errors)
  and is proptest-verified; carriers recorded in the crate README.
- **linfa-clustering: declined** for K-means to keep the suite
  dependency-free, determinism explicit (seeded SplitMix64, fixed
  scan order) and every property machine-checked in-repo.

## The data pipeline (where each input comes from)

- ATT&CK / CAPEC (STIX 2.1), CWE (XML), D3FEND (OWL + its published
  inference output) — pinned versions in `mitred.toml [datasets]`,
  fetched on demand into `data/` by `mitred ingest` (fetch half is
  the remaining scaffold), **never vendored, never committed**.
- `data/samples/*` — AUTHORS' fixtures for this wave (provenance
  header inside each file): the loaders embed them at compile time so
  the ontology pipeline is runnable and testable today. Full-bundle
  ingestion (real STIX bundles, owl RDF/XML, `cwec_v5.0.xml`) is the
  documented follow-up; the loader shapes do not change.
- `fixtures/interchange/v1.json`, `fixtures/findings/v1.json`,
  `fixtures/golden/attack-surface-v1.md` — the interchange/findings/
  golden fixtures the validated use case machine-checks (committed,
  versioned by contract string).

## Validated use case (executable acceptance)

`mitred report attack-surface --interchange <graph-json> --findings
<findings-json> --out <report-md>` plus the crate-level acceptance
`crates/mitred-matchgorithm/tests/validated_use_case.rs`:

- **(a) green + byte-stable**: the report renders and two runs are
  byte-identical; the golden fixture
  (`fixtures/golden/attack-surface-v1.md`) matches byte for byte.
- **(b) complete mapping**: every surface node in the fixture
  (collection/field/relation/policy/agent) carries ≥ 1 technique AND
  ≥ 1 D3FEND defense mapping.
- **(c) findings ingestion**: the findings-v1 TESTED_BY scan-ran edge
  (`poc:zap-scan:messages` → `col:messages`) ingests and renders as
  `[TESTED_BY ingested]` on the mapped technique.
- **(d) heatmap-vector stability** (proptest, 256 cases): order
  independence, recompute stability, coverage-raising monotonicity,
  aggregate-is-mean, contract-range scores.
- **(e) coverage honesty**: the honesty line prints
  "D3FEND coverage: 100.0% computed (6/6 surface techniques countered
  by >= 1 defense) — a computed figure, not a claim" — computed here
  from the fixture geometry, matching the graph's ~51%-coverage
  honesty rule style (docs/prototype.md): numbers are counted, never
  asserted.

Gap ranking (documented mechanics): **K-means** clusters the
surface-exposure feature rows (`[fan_in, fan_out, techniques,
test_covered, defenses, heat]`; tiers from `[fan_in, fan_out, heat]`,
seed 42) into risk tiers → **the GBDT** predicts severity-weighted
exposure from those features with findings-v1 severities as labels →
**gradient descent** calibrates the λ blend
`λ·gbdt + (1−λ)·tier_prior` by minimising its squared error against
the recorded exposures. All three algorithms therefore feed the
ranking, all deterministic (seed 42 recorded in the report header's
mapping line).

Demo path: seed fixtures → scans → findings v1 → interchange →
report. The directus-rs schema-emitter wave turns this into the live
path by regenerating the interchange fixture from real engine
surfaces; the contract it must satisfy is docs/interchange.md.

## Data provenance

- Authored fixtures (`data/samples/*`, `fixtures/*`): MITRED-ONTOLOGY
  wave, 2026-12-15, this repository — provenance headers inside each
  file. Sample edges are example-valued, not citations of the live
  ontologies; the pinned full datasets replace them without shape
  changes.
- MITRE data itself: ATT&CK, CAPEC, CWE, D3FEND are MITRE
  Corporation works; attribution + disclaimer rules live in
  docs/sources.md. Not vendored, not committed.
- Old-repo code surveyed read-only at `/home/mint/archive/`
  (shallow clones of RAliane/Trash + RAliane/MoreTrash); never
  committed, see docs/survey/reference-survey.md.

## Known escalations (recorded honestly)

- **K-means, gradient descent, genetic operators: absent from the
  old repos** (survey E2/E3) — implemented fresh as above, labelled
  designed-not-ported in the provenance table.
- **ATT&CK/D3FEND ingestion lineage: absent from the old repos** —
  the 20,896-quad PoC lives in `~/workspace/metis/threat-graph/`
  (absent on this machine); this wave's loaders follow the
  documented PoC schema instead, matching its IRI scheme (quads.ts
  tests assert the documented IRIs).
- **Workspace resolve drift (ambient)**: the workspace's cargo
  resolve was broken by theSix's uncommitted 0.6.0→0.6.1 bump vs
  theDAF's `=0.6.0` pin (the daf-six optional path graph from commit
  a660ef9). All wave gates ran through a scratch gate workspace
  (mirror of workspace.package + the crates in scope, symlinked) —
  clippy -D, fmt, tests, proptests green there — because the drift
  was outside mitred's tree. **Resolved** (ONTOLOGY-INGEST wave,
  2026-12-15): the coordinator sibling clone's daf workspace pin was
  bumped to `=0.6.1` (0.6.1 is additive over 0.6.0 — the `seal`
  feature — and docs-only after; committed locally in the theDAF
  clone, commit 165edcf). The scratch gate workspace is OBSOLETE:
  the full battery now holds in the real workspace —
  `cargo test --workspace` (36 test binaries, 0 failures),
  clippy `-D warnings` across `--all-targets`, `cargo fmt --check`,
  `cargo deny check` (committed `deny.toml`), and `cargo-machete`
  — and the CLI crate compiles in release (`mitred report
  attack-surface` + the new `mitred ingest-findings` run for real;
  see docs/interchange.md "The scanner-findings ingest").
