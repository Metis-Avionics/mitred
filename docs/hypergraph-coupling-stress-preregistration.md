# Coupling-stress hypothesis — pre-registration (2026-12-19)

Written and committed BEFORE the hypergraph core was implemented and
before any stress measurement was taken. Git history is the proof of
ordering. No formula, threshold or endpoint selection below may be
tuned after seeing stress outcomes; deviations are recorded as
closures, not silently absorbed.

## Hypothesis (Leo, 2026-12-19 01:06 GMT)

Hyperedges capture multi-party interactions a pairwise graph misses.
High/low coupling points in fan-in/fan-out analysis are stress
points: load applied there degrades the server earlier and cascades
wider than load applied at points chosen by pairwise degree, file
size, or chance.

## Ranking formulas (fixed)

Nodes are Rust modules (one `.rs` file each) extracted with `syn`
(AST, not regex). Hyperedge kinds, each connecting the set of
modules participating in one multi-party interaction:

- `shared-type`: a type/trait name imported or referenced by >= 2 modules.
- `shared-state`: a `static` / `LazyLock` / `OnceLock` / `Mutex` /
  `RwLock` bearing type or name touched by >= 2 modules.
- `auth-span`: an auth/permission check callee invoked from >= 2 modules.
- `common-callee`: a function called from >= 2 modules.
- `import-group`: one module's full import set as a single hyperedge
  (its fan-out as one interaction, not |imports| pairwise edges).

Hypergraph coupling score for module m:

    H(m) = sum over hyperedges e containing m of w(kind(e)) * (|e| - 1)
           + fan_in(m) * fan_out(m)

    w: shared-state 3, auth-span 3, shared-type 2, common-callee 1,
       import-group 1

Baselines, computed alongside for ablation:

- Pairwise degree: distinct importers + distinct imports (fan_in + fan_out).
- File size: lines of code.
- Random: seeded uniform choice among candidate surfaces.

## Experiment

Target: Leo's own directus-rs fixture, loopback only (127.0.0.1),
proof-not-harm, rate-bounded ramp, cleanup after. Each arm stresses
the HTTP surface mapped from that arm's top-ranked module (mapping
module -> route declared before running, from the router source).
Arms: hypergraph-top, pairwise-top, size-top, random.

Load ramp: fixed concurrency steps, fixed duration per step, same
request shape per arm as far as the surface allows. Measurements
per step: achieved rps, error rate (5xx + timeouts), p95 latency.
Cascade probe: during each arm's highest step, probe the other
surfaces once per second; cascade radius = number of non-target
surfaces whose probe p95 exceeds 3x their idle baseline or errors.
Recovery: time from load stop until target surface p95 returns
within 1.5x idle baseline.

Error onset = first step with error rate >= 5% or p95 >= 10x idle
baseline, whichever first.

## Success criteria (fixed)

The hypothesis is SUPPORTED only if BOTH hold:

1. Hypergraph arm reaches error onset at <= 70% of the load
   (concurrency) at which the best baseline arm reaches onset; and
2. Hypergraph arm cascade radius >= best baseline cascade radius + 1
   surface.

If onset is never reached at the ramp ceiling in any arm, the
result is INCONCLUSIVE-BY-CEILING (fixture too robust / ramp too
gentle), not support. If baselines match or beat the hypergraph
arm, the hypothesis is NOT SUPPORTED on this fixture. Either way
the numbers are reported as measured; no post-hoc re-ranking.

## Over/underfitting discipline

Formulas above are fixed pre-measurement. One fixture, one run per
arm minimum, repeats if variance is high. Generalisation beyond
this fixture is explicitly not claimed.
