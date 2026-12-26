# Hypergraph coupling-stress — round-four pre-registration (2026-12-19)

Committed BEFORE any round-four measurement. Leo directed
2026-12-19 03:04 GMT: run round four and as many rounds as
needed until conclusive evidence; truly optimised and secured.

Round two: hypergraph arm only erroring surface (100% errors,
no recovery), refuted-as-written on onset equality. Round
three: fresh fixture, nothing broke, inconclusive; state
accumulation named deciding variable. Round four controls
state size explicitly.

## Design (fixed)

Factorial: state level N ∈ {0, 2000, 10000} seeded collections
× arms {hypergraph POST /collections, pairwise GET /items deep
query, LOC POST /auth/login wrong-pw, random GET /server/info}
— same surfaces as rounds two/three. Fresh scan-target fixture
per state level (throwaway seeded sqlite, real login, loopback
127.0.0.1 only, proof-not-harm, cleanup). Seeding: N unique
collections via authenticated POST /collections at concurrency
32 before baselines; seeded count and seeding errors recorded.
Note: hypergraph arm itself creates collections, so state grows
during its ramp — recorded, identical across levels in shape.

Baselines: 50/arm interleaved round-robin, median of five
block-p95s. Preflight: hypergraph+pairwise 2xx or level invalid.
Ramp concurrency 1/16/64/128/256, 5 s/step, 1 s rest, arms
serial. Cascade probes at ceiling. Recovery 20 s window.
Soak 30 s @128 hypergraph + best baseline at highest level.
Load average recorded per step (parallel lanes exist; pinning
attempted via taskset on generator if permitted, recorded).

## Criteria (fixed, severity-weighted, per state level)

Failure onset: first step err ≥5%. Latency onset: first step
p95 ≥10× baseline. Effective onset = failure onset, else
4× latency onset, else ∞.
- SUPPORTED at a level: hypergraph effective onset ≤0.5× best
  baseline effective onset, OR hypergraph is the only arm with
  a failure onset at that level while best baseline effective
  onset ≥4× hypergraph failure onset.
- REFUTED at a level: hypergraph effective onset ≥ best
  baseline (both finite), or no failure onset anywhere and
  hypergraph p95 growth ≤ random arm's.
- INCONCLUSIVE otherwise, ceiling/confound named.

## Programme stop rules (fixed)

- Conclusive SUPPORTED: SUPPORTED at ≥1 state level AND
  replicated on a second fresh fixture at that level
  (hypergraph + best-baseline arms only).
- Conclusive REFUTED: REFUTED at all levels including highest.
- Else round five: higher state (N=30000) and/or higher
  ceiling (512), changes justified only by named artefacts.
- Hard bound: 3 further rounds or 90 min wall-clock, then
  best-effort labelled estimate with named ceiling.
- No criterion/formula tuning after outcomes. Monte Carlo
  escalation if inconclusive (antithetic, ≤200k walks,
  convergence <2%, calibration unchanged by volume).

## Dual outcome (Leo: optimised and secured)

Security verdict as above. Optimisation verdict: cluster/
polymorphism analysis from round three stands (six clusters,
grep-level generic counts labelled); round four adds measured
state-scaling curve per surface (baseline p95 vs N) — the
optimisation target list ranked by state-scaling exponent.
Plain-English summary per round. Toolkit ledger updated.
Nothing pushed/merged/published.
