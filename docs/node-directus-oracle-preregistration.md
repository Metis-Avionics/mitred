# Node Directus oracle differential — pre-registration (2026-12-19)

Committed BEFORE any Node measurement. Leo directed
2026-12-19 03:35 GMT: test the hypergraph finding on an
isolated real Directus (Node) image.

Question: does real Node Directus share the collections-create
catastrophic stress surface found in directus-rs (round four:
64 simultaneous authenticated users → 100% errors, no
recovery, replicated), or is it a port artefact?

## Routes (fixed order, bounded)

1. Podman image `docker.io/directus/directus:11` run loopback.
   Known sandbox closure (fuse-overlayfs/no /dev/fuse,
   netavark, crun EPERM, verified 2026-12-19) — re-verify
   with bounded attempt, record exact error.
2. Native Node install from npm (`directus@11`, pinned
   resolved version recorded), sqlite, loopback only,
   bounded install time (15 min), synthetic admin fixture,
   per-run random credentials/secret, cleanup recorded.
3. Other isolated runtime only if 1–2 close (e.g. npx cache
   route); no third-party target, no production data.

If every route closes: closure evidence per route + exact
Kali/CI commands + settling criteria below. No verdict
claimed from absence.

## Protocol (if it runs; same shape as round four)

Fresh sqlite fixture, real admin login. Arms:
- hypergraph: POST /collections (unique name, meta/schema)
- pairwise: GET /collections (schema read; Node has no
  seeded blog_posts deep-query fixture — adaptation declared
  here, before measuring; main question is the collections
  arm, baselines are within-server comparators)
- loc: POST /auth/login wrong password
- random: GET /server/info
Preflight: hypergraph + pairwise baseline statuses 2xx or
run invalid. Baselines 50/arm interleaved, median block-p95.
Ramp concurrency 1/16/64/128/256, 5 s/step, 1 s rest, arms
serial, cascade probes (/server/ping, /server/info) at
ceiling, recovery 20 s window. Loadavg recorded per step.
Error = status ≥500 or transport failure (4xx recorded
separately; duplicate-name 4xx cannot occur, names unique).

## Criteria (fixed)

Failure onset: first step err ≥5%. Latency onset: first step
p95 ≥10× baseline. Effective onset = failure onset, else
4× latency onset, else ∞ (round-four definitions).

- INHERITED-DESIGN: Node hypergraph failure onset ≤64, OR
  (failure onset ≤128 AND only failure arm AND best baseline
  effective onset ≥4× hypergraph failure onset). If met,
  replicate hypergraph+best-baseline on a second fresh
  fixture before claiming replicated.
- PORT-ARTEFACT (Node resilient): no hypergraph failure
  onset up to 256 (err <5% every step) AND recovery within
  20 s AND baseline collections-create p95 recorded for
  throughput comparison vs Rust (608–1201 ms baseline,
  ~3 rps under pressure, seeding <7/s).
- INCONCLUSIVE: anything else (latency-only degradation,
  failure onset 256 only, baseline arms also failing,
  contention confound named). Best-effort labelled estimate,
  no goalpost movement.

Caveats fixed in advance: single-box loopback, sqlite both
sides, Node single-process vs Rust async — onset comparison
is surface-sharing evidence, not a benchmark ranking.
Round-three Rust anomaly (577 rps, unexplained) means a
Node-resilient result supports port-artefact-or-conditional,
not proof Rust always breaks.

Toolkit ledger updated. Nothing pushed/merged/published.
Proof-not-harm: own isolated fixture, synthetic data,
loopback only, cleanup recorded.
