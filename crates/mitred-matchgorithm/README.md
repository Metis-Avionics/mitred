# mitred-matchgorithm

The matchgorithm algorithm suite, ported to Rust: K-means clustering,
gradient descent (+ variants), gradient-boosted trees (XGBoost
semantics), constraint solving (OR-Tools CP-SAT lineage) and the
optimal-assignment solver — the numeric core mitred uses to map
ATT&CK/CAPEC techniques onto directus-rs surfaces and D3FEND defenses
onto mitigations, and to compute heatmap vectors per surface
(see `docs/interchange.md` and `docs/MATCHGOITHM.md`).

## Naming lineage (why the spelling)

The crate is deliberately named `matchgorithm` — **not**
"MatchAlgorithm" and **not** the wave brief's one-off "MATCHGOITHM"
spelling, which refers to this same lineage:

- The direct ancestor is `RAliane/MoreTrash/Matcher`, whose
  `Cargo.toml` (v1.0.0, MIT) names the app crate `matchgorithm`
  ("Matchgorithm — AI-Powered Matching Platform with Evolutionary
  Algorithms"), published by the mysteriousHounslow lineage — see
  `docs/survey/reference-survey.md` for the clone survey and the
  algorithm provenance table, and `docs/MATCHGOITHM.md` for the
  lineage statement.
- The suffix is therefore preserved verbatim from the old app's own
  machine-readable name; `docs/MATCHGOITHM.md` records both spellings
  ("matchgorithm" here, "MATCHGOITHM" as the wave brief rendered it)
  as the same lineage.

## Porting choices (recorded deviations)

| Algorithm | Old source | Choice | Why |
|---|---|---|---|
| Constraint solving | `ConstraintSolver` (OR-Tools CP-SAT), `fastapi_xgboost_optimizer` | **Native** bound-intersection port | The old constraint language is one variable vs an integer constant (`>=`, `<=`, `==`) — solvable in closed form; the old code itself had a `_fallback_constraint_check` bounds-only path. No CP-SAT optimality is being reproduced. |
| Boosting | `XGBoostEngine` (xgboost Python) | **Native** GBDT (depth-1 stumps, squared loss, stage-wise) + the old fallback scorer parity function | The old repo ships no model file (`load_model` fails and the fallback scorer runs); there is nothing to be bit-compatible with, and Rust bindings would add a shared-library build the workspace does not need. `num_boost_round=100` semantics preserved via `n_stages`. |
| K-means | none in the old repos (escalation, see survey) | **Native**, seeded k-means++ + Lloyd | Fresh implementation for determinism; `linfa-clustering` declined to keep the suite dependency-free and fully proptest-controllable. |
| Gradient descent | none in the old repos (escalation, see survey) | **Native**: plain GD, momentum, Adam, finite-difference verification | Fresh implementation; the mock `OptimizationTask` in old code used a canned genetic algorithm ("would use PyGAD") that was never written. |
| Assignment | none (OR-Tools in old code was never used for matching) | **Native** Hungarian / Jonker-Volgenant-style O(n³) | The matching-platform problem shape (optimal one-to-one pairing) ported natively; verified against brute force by proptest. |
| OR-Tools official bindings | CP-SAT via `ortools` | **Declined** | The supported constraint language needs no CP-SAT; `ortools` would add a C++ toolchain to the build and an Apache-2.0 carrier set for a solver the old code barely used. Recorded as the standing deviation; revisit only if parity-to-old-results demands it. |

Discipline: `#![forbid(unsafe_code)]`, no `unwrap` outside tests,
bounded loops (every loop has an explicit iteration cap), functions
kept small, at least two assertions per public routine, deterministic
seeds everywhere — the errors are typed (`MitredError`), never panics.

## What maps where

- `kmeans.rs` — deterministic K-means (cluster the technique/surface
  feature space; also the general clustering stage of the old
  platform).
- `gradient.rs` — GD/momentum/Adam minimisation with
  finite-difference verification.
- `boosting.rs` — gradient-boosted depth-1 regression stumps
  (XGBoost `num_boost_round` semantics) + `xgboost_fallback_score`,
  the parity port of the old service's fallback scorer.
- `constraints.rs` — the CP-SAT-lineage hard-constraint solver.
- `assignment.rs` — optimal assignment (Hungarian / JV) for
  technique→surface pairing.
- `rng.rs` — splitmix64, the suite's only randomness, fully seeded.
- `heatmap.rs` — the deterministic heatmap-vector contract
  (`mitred.heatmap.v1`): covered / mitigated / uncovered scoring per
  technique and the per-surface aggregate.
- `interchange.rs` — the directus-rs interchange contract reader +
  validator (`docs/interchange.md`, fixture
  `fixtures/interchange/v1.json`).
- `mapping.rs` — techniques → surfaces (assignment with recorded
  leftovers when infeasible) and defenses → mitigations, producing
  heatmap vectors per surface.
- `attack_surface.rs` — the validated-use-case report renderer
  (`mitred report attack-surface`): findings v1 ingestion (TESTED_BY
  scan-ran edges), gap ranking by the analytics suite, deterministic
  markdown with the computed coverage-honesty line.

Full-bundle ontology ingest (ATT&CK / D3FEND / CAPEC / CWE) lives in
`crates/mitred-ingest`; this crate consumes its normalized shapes.
