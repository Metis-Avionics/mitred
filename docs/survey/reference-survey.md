# Reference survey — RAliane/Trash and RAliane/MoreTrash

Surveyed 2026-12-15 (MITRED-ONTOLOGY wave). Shallow clones live at
`/home/mint/archive/` (read-only reference sources; they are not part
of this repository and are never committed). This document is the
evidence record behind `docs/MATCHGOITHM.md` and the algorithm
provenance table: what the old code actually contained, and what each
new Rust module was derived from.

Wave status note (ONTOLOGY-INGEST wave, 2026-12-15): the MITRED-
ONTOLOGY wave ran its gate battery through a scratch gate workspace
because the ambient resolve was broken (theSix 0.6.1 vs theDAF's
`=0.6.0` pin, outside this tree). The scratch mirror is OBSOLETE —
the pin was synced to `=0.6.1` in the sibling clone and the full
battery (test/clippy/fmt/deny/machete) now holds on the real
workspace; see docs/MATCHGOITHM.md "Known escalations" and
docs/interchange.md (the scanner-findings ingest wave that closed it).

## What the clones contain

**`RAliane/Trash`** — LICENSE only. No code. (Escalation note: the
wave brief expected part of the matchgorithm implementation here; the
clone shows an empty repository apart from the licence file.)

**`RAliane/MoreTrash`** — the working tree. Top level:

| Directory | What it is | Relevance |
|---|---|---|
| `Matcher/` | The **Matchgorithm** app: Rust + Dioxus 0.6 + Axum 0.7 fullstack web app for an "AI-Powered Matching Platform with Evolutionary Algorithms" (`Matcher/Cargo.toml`: `name = "matchgorithm"`, version 1.0.0, `license = "MIT"`; the README's human-readable licence line says "Proprietary — All rights reserved", a contradiction resolved in favour of the machine-readable `Cargo.toml` claim) | Lineage source for the `matchgorithm` naming and the Directus/Hasura/FastAPI service layer |
| `MysteryiousHounslow/` | The sibling full-stack platform (Rust backend + Next-ish frontend, docs/ARCHITECTURE.md describes the same product) **and** the ML micro-service `fastapi_xgboost_optimizer/` (FastAPI + XGBoost + OR-Tools) | The actual algorithm sources |
| `HadesPython/` | A Directus-memory experiment (`main.py`: `directus_sdk_py` client + cognee LLM memory; `pyproject.toml`). No ATT&CK/D3FEND content | Directus lineage only |
| `HadesPy/` | Agent-workspace plans (`plans/INTEGRATION_*.md`, `Branch/fastapi_xgboost_optimizer` copy, `artifacts/models.json` — a 2-collection Directus schema: `messages`, `memory_chunks`) | Directus lineage only |
| `match-dir-podman/`, `riverStyx/`, `arcaneArklow/`, `ProjectGen/`, `GuessingGame/`, `SixDOF/` | Unrelated projects (Next.js deploy, a Rust workspace with a checked-in `target/`, AWS tooling, project-name generator, games) | None |

## Algorithm inventory (what the old code actually does)

Everything algorithm-shaped lives in
`MysteryiousHounslow/fastapi_xgboost_optimizer/app/`:

### 1. OR-Tools — CP-SAT constraint solver
`app/optimization/constraint_solver.py` (`ConstraintSolver`, 242 lines):

- Builds a `cp_model.CpModel()`; one `IntVar` per named variable with
  bounds from the request (`variable_bounds.get(var, [0, 1000])`;
  continuous variables are discretized to the same integer bounds).
- Adds **hard constraints** parsed from strings by
  `_add_constraint_to_model`: the supported grammar is exactly
  `<var> >= <integer>`, `<var> <= <integer>`, `<var> == <integer>` —
  one variable per constraint, integer constant on the right.
  Anything else is logged and skipped (`logger.warning` + `continue`).
- Solves with `CpSolver()` (max_time from `ORTOOLS_MAX_TIME = 300`,
  `num_search_workers = 4`), then reports
  `feasible / solution / objective_value / solve_time` plus CP-SAT
  metadata (branches, conflicts, status).
- **Fallback path** `_fallback_constraint_check()` when OR-Tools is
  unavailable: returns `feasible` with a bounds-only check and
  `{"method": "fallback_bounds_check"}`.

**Consequence for the port:** the old code did NOT solve assignment /
transportation / matching problems with OR-Tools, and did not depend
on CP-SAT optimality — the constraint language (one variable,
integer-constant comparators) is solvable by closed-form
bound intersection, and the old fallback already treated it that way.
The native Rust port is therefore a faithful re-implementation, not a
degradation; see `crates/mitred-matchgorithm/src/constraints.rs`.

### 2. XGBoost (boosting) — ML scoring engine
`app/optimization/xgboost_engine.py` (`XGBoostEngine`, 152 lines):

- `train_model`: lazy-imports `xgboost`, builds `xgb.DMatrix(X, label=y)`,
  `xgb.train(parameters, dtrain, num_boost_round=100)`, pickles the
  model to `<XGBOOST_MODEL_PATH>/xgboost_model.pkl`.
- `score_solution`: `model.predict(features)[0]`; default parameters
  from settings (`XGBOOST_PARAMETERS`, `config.py` line 49).
- `_fallback_scoring`: when no model file exists — **and none exists
  in the repository** — a weighted decreasing sum
  (`score += feature * 1/(i+1)`, clamped to [0, 1]).

**Consequence for the port:** the old service's real dependency on
XGBoost results is nil — the model file is absent, `load_model`
returns False, and the fallback scorer runs. A pure-Rust
gradient-boosted-tree re-implementation
(`crates/mitred-matchgorithm/src/boosting.rs`: stage-wise boosting of
depth-1 regression stumps under squared loss, mirroring
`num_boost_round=100` semantics) preserves the observable behaviour
without the Python runtime; the fallback scorer's decreasing-weight
form is implemented and labelled as the parity path.

### 3. Genetic algorithm — orchestration mock only
`app/orchestration/microtasks.py` (`OptimizationTask`): the docstring
says "using genetic algorithm" and the comment "would use PyGAD", but
the body returns **canned mock solutions** (`"generation": 45`,
fitness 0.95, a three-point convergence history). No genetic-operator
code exists anywhere in either clone.

**Consequence:** no genetic algorithm is ported; the mock's data
shapes (solutions, convergence history, rank/fitness fields) informed
`crates/mitred-matchgorithm`'s result types instead.

### 4. K-means — NOT PRESENT (escalation)
A repo-wide search (all Python/Rust/JS/TS/JSON/MD, excluding
`node_modules`, `target/`, build artefacts) finds no K-means
implementation in either clone. The only textual hit is a demo README
inside `HadesPy/ai-agent/external/cognee/` (a vendored third-party
checkout). The wave brief attributed a K-means stage to the old
platform; the sources do not contain one.

**Consequence:** K-means is implemented fresh
(`crates/mitred-matchgorithm/src/kmeans.rs`) as the deterministic
cluster stage the matching platform needs — seeded k-means++ init +
Lloyd iterations — and recorded as *designed, not ported* in the
provenance table, not silently "ported" from a source that lacks it.

### 5. Gradient descent — NOT PRESENT (escalation)
No gradient-descent, Adam, momentum or stochastic-optimiser code
exists in either clone (the only "gradient" hits are CSS classes in
Dioxus/TSX page markup). The platform's optimisation story is XGBoost
scoring + CP-SAT feasibility + (mocked) PyGAD.

**Consequence:** gradient descent is implemented fresh
(`crates/mitred-matchgorithm/src/gradient.rs`: plain GD, momentum and
Adam variants with bounded iterations and finite-difference
verification) as a library the ontology mapping needs (score-space
refinement); recorded as *designed, not ported*.

### 6. Rust-side analysis in Matcher
`Matcher/src/services/{database,directus,hasura,fastapi,auth}.rs` and
the Dioxus pages are web-application plumbing (no numeric analysis on
the Rust side). `Matcher/directus/hooks/optimization-request/index.js`
shows the integration seam: Directus hook → `POST {FASTAPI_URL}/api/v1/optimize`
with `variables / objectives / constraints / parameters`
(`app/core/schemas.py`: `OptimizationRequest`). That request/response
shape is the lineage of the interchange contract in
`docs/interchange.md`.

### 7. ATT&CK / D3FEND ingestion — NOT PRESENT (escalation)
A full-tree search for `d3fend`, `mitre`, `stix`, `att&ck` across both
clones finds only incidental matches (vendored `rustix`/AWS middleware
binaries and security-policy docs in `MysteryiousHounslow/docs/`).
The 20,896-quad threat-graph PoC described in mitred's own docs
(`docs/prototype.md`, `docs/migration.md`, `crates/mitred-graph`) lives
in `~/workspace/metis/threat-graph/`, which is not present on this
machine either. The ontology loaders in `crates/mitred-ingest`
therefore implement against the documented PoC schema (graph IRIs,
predicates, D3FEND ~51% coverage honesty rule) and embedded sample
fixtures authored for this wave — the full-bundle generators are
documented as follow-up, with the source location marked unknown in
`docs/MATCHGOITHM.md` data-provenance rows.

## Provenance table (old-code file → new Rust module)

| Old source (MoreTrash) | New module | Relationship |
|---|---|---|
| `MysteryiousHounslow/fastapi_xgboost_optimizer/app/optimization/constraint_solver.py` | `crates/mitred-matchgorithm/src/constraints.rs` | Faithful native port of the supported constraint language (var ∘ int) as bound intersection + typed solve result |
| `.../app/optimization/xgboost_engine.py` | `crates/mitred-matchgorithm/src/boosting.rs` | Pure-Rust GBDT re-implementation (XGBoost binding declined: no model file exists to be compatible with; Python runtime not available in Rust workspace) + `_fallback_scoring` parity function |
| `.../app/orchestration/microtasks.py` (mock shapes) | `crates/mitred-matchgorithm/src/lib.rs` result types | Mock-only in old code; shapes recorded not ported |
| `Matcher/Cargo.toml` (`name = "matchgorithm"`) | `crates/mitred-matchgorithm` | Naming lineage: crate suffix `matchgorithm` preserved verbatim |
| `Matcher/directus/hooks/optimization-request/index.js` + `.../app/core/schemas.py` | `docs/interchange.md`, `fixtures/interchange/v1.json` | Integration seam generalized into the ontology interchange contract |
| — (absent: K-means) | `crates/mitred-matchgorithm/src/kmeans.rs` | Designed fresh, deterministic seeds |
| — (absent: gradient descent) | `crates/mitred-matchgorithm/src/gradient.rs` | Designed fresh, GD/momentum/Adam + finite-difference verification |
| — (absent: ATT&CK/D3FEND/CAPEC/CWE loaders) | `crates/mitred-ingest/src/{stix,attack,d3fend,capec,cwe}.rs` | Built from the documented PoC schema + authored sample fixtures |

## Data-provenance for ontology fixtures

- `data/samples/attack-sample.json` — authored STIX 2.1 bundle sample;
  object shapes follow mitre-attack/attack-stix-data's enterprise
  bundle (attack-pattern / x-mitre-collection / course-of-action /
  relationship). Not a MITRE download.
- `data/samples/d3fend-sample.jsonl` — authored JSONL of D3FEND
  ontology triples; the defensive-technique classes and the
  `d3f:...countermeasure`-to-ATT&CK edges follow D3FEND's published
  inference-output pattern (the OWL itself asserts no direct ATT&CK
  links — see docs/sources.md).
- `data/samples/capec-sample.json`, `data/samples/cwe-sample.json` —
  authored samples of the mitre/cti STIX shapes and CWE id surface.

All fixtures are small, explicitly sample-sized, and carry their
provenance in a header field; the pinned full datasets are still
fetched on demand into `data/` by `mitred ingest` (never committed) —
the loaders' full-bundle paths are the documented follow-up.
