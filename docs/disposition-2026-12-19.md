# Scaffold/partial disposition — 2026-12-19

Leo's ruling: scaffolded/partial tools are either built or
discarded; native enumeration is no longer needed given the adopted
feroxbuster lane. Executed on branch `disposition/mitred-2026-12-19`
(local only; nothing pushed/merged/published).

## Discarded (crate + CLI subcommand + workspace rows removed)

| Crate | Why discard is safe | What replaced it |
|---|---|---|
| `mitred-enumerate` | Scaffold: every function returned the scaffold error. Dependents were `mitred-analysis` (type only), `mitred-graph` (discarded too), CLI. | Enumeration = feroxbuster lane in `mitred-native` (`feroxbuster_plan`/`parse_feroxbuster`, fixture-measured) + campaign repo walk. `mitred-analysis::analyse` now takes the engagement name. |
| `mitred-graph` | Scaffold store/builder; `mitred-live` is the real graph (Oxigraph, SPARQL, event log). | Vocabulary types with a named consumer (`NodeKind`/`Predicate`/`GraphNode`/`GraphEdge`, used by `mitred-scanners` ontology + CLI) relocated to `mitred_core::graph_vocab`, IRIs unchanged. `ThreatGraph`/`SurfaceEntry`/`build_graph`/`open_store` discarded. |
| `mitred-teams` | Scaffold `synthesize`, no consumer. | Register types (`FindingsRegister` etc., consumed by `mitred-report`) relocated into `mitred-report`. |
| `mitred-disclosure` | Scaffold `send_report`, CLI-only consumer. | Nothing: disclosure delivery is not built; `[disclosure]` config section and `DisclosureConfig` removed with it. A config file still carrying `[disclosure]` parses with that section inert (serde ignores unknown fields) — it does nothing, and nothing pretends otherwise. |

CLI subcommands `enumerate`, `graph`, `teams`, `disclose` removed.
Historical docs (migration, survey, MATCHGOITHM) keep their dated
mentions; this file supersedes them on current state.

## Built

- **Softmax grading** (`mitred-matchgorithm::softmax`): temperature
  softmax + stable log-softmax over previous-choice scores;
  `run_pipeline` connects softmax → hard constraints (infeasible
  choices zeroed, renormalised, infeasible constraint set refused)
  → optional GBDT logit correction. Proptest: sums-to-one,
  monotonicity. This closes the absent stage 1 of the recalled
  Matchgorithm pipeline.
- **GA feasibility** (`mitred-evolve::feasibility`): hard gene
  constraints checked on every candidate entering the population
  (death penalty, bounded resampling, rejections counted in the run
  report); forward/backward/lateral/stationary movement defined on
  complexity; `movement_allowed` refuses forward movement into
  infeasibility typed. Evidence-floor refusal retained and tested
  with constraints present. With no constraints binding, breeding
  accepts first attempts and the seeded stream/replay is unchanged.

## Gate

- `mitred-serve` (standalone non-member crate) tests now execute in
  the gate: step 9 of `scripts/ci-battery.sh` full scope, mirrored
  in `.github/workflows/ci.yml` gate job. It stays non-member (own
  lockfile; dogfood/security lanes build it by manifest path), but
  its 14 tests no longer run nowhere.
