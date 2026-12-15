<!--
title: The matchgorithm lineage
date: 2026-12-15
order: 1
slug: the-matchgorithm-lineage
summary: From an old matching platform's Cargo.toml to crates/mitred-matchgorithm — what was ported, what was designed fresh, and why every deviation is recorded.
-->

# The matchgorithm lineage

MITRED's algorithm suite is called **matchgorithm** because that is
the old app's own machine-readable name. `RAliane/MoreTrash/Matcher/Cargo.toml`
names its crate `matchgorithm` v1.0.0 with
`description = "Matchgorithm - AI-Powered Matching Platform with Evolutionary Algorithms"`
and `license = "MIT"`. The same repo's README carries the human-readable
line "Proprietary — All rights reserved" — a contradiction the record
resolves in favour of the machine-readable `Cargo.toml` claim, because
that is what a build system actually reads.

The new Rust crate is `crates/mitred-matchgorithm` — the suffix
preserved verbatim. The wave brief rendered the same name as
"MATCHGOITHM"; both spellings name the same lineage, and the repo
carries a document (`docs/MATCHGOITHM.md`) whose *filename* preserves
that spelling so the record stays traceable to the directive.

## What the survey actually found

The lineage record is not nostalgia: it is a survey
(`docs/survey/reference-survey.md`) of shallow clones of
`RAliane/Trash` and `RAliane/MoreTrash`, read-only, never committed.
Findings:

- `RAliane/Trash` contains a LICENSE file and nothing else.
- Every algorithm-shaped thing lives in
  `MysteryiousHounslow/fastapi_xgboost_optimizer/app/`: an OR-Tools
  CP-SAT constraint solver (`constraint_solver.py`, 242 lines) and an
  XGBoost scoring engine (`xgboost_engine.py`, 152 lines).
- The constraint grammar the old code supports is exactly
  `<var> >= <integer>`, `<var> <= <integer>`, `<var> == <integer>` —
  one variable per constraint. Its own fallback
  (`_fallback_constraint_check`) is already a bounds-only check.
- The XGBoost engine ships **no model file**. `load_model` fails, and
  the fallback scorer (`score += feature * 1/(i+1)`, clamped to [0, 1])
  is the behaviour that actually runs.
- The "genetic algorithm" is a mock: a docstring, a comment ("would
  use PyGAD"), and canned output (`generation: 45`, fitness 0.95). No
  genetic-operator code exists anywhere in either clone.
- K-means and gradient descent are **absent** from both clones. A
  repo-wide search finds no implementation and no real textual hits.

## Designed-not-ported, stated plainly

Each new Rust module records its relationship to the old code:

| Old source (MoreTrash) | New module | Relationship |
|---|---|---|
| `constraint_solver.py` (OR-Tools CP-SAT) | `src/constraints.rs` | Faithful native port: bound intersection + deterministic witness — no CP-SAT optimality was ever being used |
| `xgboost_engine.py` | `src/boosting.rs` | Pure-Rust GBDT (stage-wise depth-1 stumps, squared loss, `num_boost_round=100` → `n_stages`) + the fallback scorer's parity function |
| `microtasks.py` (mock) | result-type shapes only | Nothing to port — no genetic operators exist |
| `Matcher/Cargo.toml` | crate + naming record | `matchgorithm` suffix preserved verbatim; MIT licence claim matched |
| Directus hook → FastAPI seam | `src/interchange.rs`, `docs/interchange.md` | The integration seam generalized into the versioned interchange contract |
| *(absent from both clones)* | `src/kmeans.rs` | Designed fresh: seeded k-means++ (Arthur & Vassilvitskii 2007) + bounded Lloyd + deterministic empty-cluster refill |
| *(absent from both clones)* | `src/gradient.rs` | Designed fresh: plain GD, momentum, Adam (Kingma & Ba 2015), finite-difference verification |
| *(absent from both clones)* | `src/assignment.rs` | Designed fresh: O(n³) Hungarian/Jonker-Volgenant, brute-force-verified by proptest |

Three bindings were declined and the declines are recorded, not
silently regretted: OR-Tools' Python bindings (the grammar needs no
CP-SAT, and it would add a C++ toolchain and an Apache-2.0 carrier
set for a solver the old code barely used and its own fallback
bypassed); `xgboost` bindings (there is no model file to be
compatible with, and a Python runtime would be a native-lib liability
in the workspace); `linfa-clustering` for K-means (the suite stays
dependency-free so determinism — seeded SplitMix64, fixed scan order —
is explicit and every property is machine-checked in-repo).

The honest part is the label: K-means, gradient descent and the
genetic operators are recorded as *designed, not ported* in the
provenance table — not presented as a "port" from sources that lack
them. The old repos' ATT&CK/D3FEND ingestion lineage lives in a PoC
workspace that is absent from this machine, so the loaders
(`crates/mitred-ingest`) were built against the documented PoC schema
with authored sample fixtures, and the full-bundle paths are the
documented follow-up.

## The discipline that travels with it

The suite carries the workspace's own rules: `#![forbid(unsafe_code)]`,
no `unwrap` outside tests, bounded loops, typed errors (`MitredError`,
never panics), and splitmix64 as the only randomness — fully seeded,
with a fixed-vector test at seed 42 that is shared, byte for byte,
with the economics crate. Any divergence between the two suites
fails a suite loudly. Nothing about the lineage asks for faith.
