# Hypergraph coupling-stress — round-three pre-registration (2026-12-19)

Committed BEFORE any round-three ranking or measurement. Leo
directed 2026-12-19 02:22 GMT: run round three, re-explain in
English. Round two was REFUTED as written with artefactual
refutation (report `hypergraph-coupling-stress-round2-report.md`):
hypergraph arm was the only erroring arm (100% errors, no
recovery) but onset 64 equalled pairwise latency onset, so the
SUPPORTED criterion (≤0.5×) was unmet. Named artefacts this
round fixes by design, not by retroactive claim:

1. Random baseline p95 came from 5 samples (1.9 ms) — onset
   definition baseline-fragile.
2. Criteria treated latency-onset and total-failure-onset as
   equal, understating severity.
3. Shared-CPU contention from parallel lanes inflated latencies,
   unmeasured.
4. Generic-name hyperedges compressed discrimination (Monte
   Carlo entry indifference).

## Formulas (fixed)

Round-two formula, unchanged, as its own arm:
H2(m) = Σ w(kind)·(|e|−1) + fan_in·fan_out, hyperedges from
shared bare names (type/callee/state last segments).

Round-three formula, new, separate arm — name-resolved
hyperedges with size-decayed weights (round-two defence):
- A name is resolved only if qualified: type and callee names
  must carry a path (`a::b::Name`); bare single-segment names
  (`String`, `new`, `clone`) form no resolved hyperedge.
  Method calls are unresolved and excluded. Statics are
  qualified by their defining module path. Imports were already
  qualified. Auth-span resolved edges use resolved callees whose
  last segment matches an auth marker.
- H3(m) = Σ w(kind)·ln(|e|) + fan_in·fan_out over resolved
  hyperedges e containing m. ln decay: a 100-module hyperedge
  contributes w·4.6, not w·99. Weights w unchanged
  (state/auth 3, type 2, callee/import 1). Fan term unchanged
  for comparability.
- No other tuning. If H3 discriminates worse, that is reported.

## Arms and selection rule (fixed before ranking)

Rank directus-rs `crates/` modules by H3, H2, pairwise degree
and LOC. Arm order: hypergraph-r3, hypergraph-r2, pairwise,
LOC, random. Each arm takes its top-ranked module that (a)
lives in a surface crate (api/auth/router/mcp) and (b) maps to
a routable HTTP surface doing authenticated deep work (2xx at
idle baseline; LOC login wrong-password expensive-rejection
confound carried from round two, named, conservative).
Distinct surfaces: if H3 and H2 pick the same surface, it is
hammered once and credited to both arms (agreement is evidence,
declared here). Other collisions: later arm takes next distinct
surface. Random arm: seeded choice (seed 20261220) among
remaining candidate surfaces, declared before measurement.

## Robust baselines and isolation

- Idle baseline: ≥100 requests per arm surface, concurrency 1,
  interleaved round-robin across arms to spread contention
  drift; baseline p95 = median of five block-p95s (20 each).
  Probe baselines likewise ≥50 samples.
- Isolation as far as sandbox allows: arms run serially, never
  in parallel; fixture and load generator CPU-pinned with
  taskset if permitted (fixture CPUs 0–1, generator 2–3);
  load average recorded before/during/after each arm. If
  pinning is refused, that is recorded, not worked around.
- Fresh fixture boot (throwaway seeded sqlite, real login,
  per-boot credentials), loopback only, proof-not-harm,
  cleanup on exit. Unique resource names per create request.

## Ramp, soak, second fixture

Concurrency steps 1/4/16/32/64/128/256, 6 s/step, 1 s rest.
Soak 60 s @128: hypergraph arms (once if shared surface) and
best baseline arm. Cascade probes (/server/ping, /server/info,
/server/health) at ceiling and soak. Recovery measured 20 s
after each arm. Wall-clock budget 30 min for fixture one.

Second fixture (round-two closure): mitred-serve loopback
127.0.0.1:8857, hypergraph-predicted surface vs random surface
from its route table, same ramp shortened to 1/16/64/256,
6 s/step, robust baselines as above. Replication check only;
cannot upgrade fixture-one verdict.

## Criteria (fixed, severity-weighted)

Per arm, per step:
- Failure onset: first step with err rate ≥5% (5xx/timeout).
- Latency onset: first step with p95 ≥10× robust baseline p95.
- Effective onset = failure onset if it exists; else
  4× latency onset (latency-only degradation is penalised 4×:
  total failure at concurrency C is worse than slowdown at C);
  else ∞ (no onset).
- SUPPORTED: hypergraph-r3 effective onset ≤0.5× best baseline
  (pairwise/LOC/random) effective onset. Hypergraph-r2 scored
  identically and reported beside it; r2 cannot rescue r3.
- REFUTED: hypergraph-r3 effective onset ≥ best baseline
  effective onset (both finite), or no arm onsets and r3 p95
  growth ≤ random arm's.
- INCONCLUSIVE: anything else, ceiling/confound named.
- Cascade radius, recovery, rps saturation, soak outcome:
  recorded secondary, cannot upgrade verdict.

## Monte Carlo escalation (if inconclusive)

As round two: seeded antithetic-pair path sampling, ≤200k
walks/entry, convergence <2% movement, best-effort estimate
labelled `BEST_EFFORT_INCONCLUSIVE`, calibration unchanged by
simulation volume. Additionally, H3-vs-H2 discrimination
statistics (score spread, top-module share, MC entry
indifference under each formula) are reported either way —
formula comparison is not a stress outcome.

## Plain-English requirement

The round-three report opens with a plain-English section:
what we predicted, what we hammered, what broke, who won — in
words a non-specialist director understands. No technique
names in that section beyond what the sentence needs.

Nothing pushed/merged/published.

## Arms declared after ranking, before measurement

Ranking directus-rs `crates/` (178 modules, 1,222 bare-name
hyperedges): H3 top `api/src/collections.rs` 401.01, second
`query/src/engine.rs` 212.23 (ratio 1.89×; H2 top/second ratio
was 6162/5637 = 1.09× — H3 discriminates sharper on paper).
H2 top is also `api/src/collections.rs` (6162). Per rule:
shared surface `POST /collections` (unique names, authenticated)
hammered once, credited to both hypergraph arms.
- pairwise: state/body not routable, collections taken →
  `api/src/items.rs` → `GET /items/blog_posts` deep query.
- LOC: `auth/src/login.rs` → `POST /auth/login` wrong-password
  (expensive-rejection confound, conservative).
- random: seed 20261220 over [/permissions, /relations,
  /server/info, /items/authors] → `/permissions`
  (POST, authenticated, unique-ish payload per round-two shape).

## EKF belief refinement (Leo 2026-12-19 02:24 GMT)

Question: is sharpening map resolution the job of the extended
Kalman filter already built (themql-estimation / economic-prv
`prv-filter` lineage)? Evaluation, recorded before measuring:
name resolution is extraction correctness — deterministic,
either the name is qualified or it is not; no filter fixes a
wrongly-merged `String`. EKF is belief refinement under noise
over time: state = true coupling strength per module,
measurements = stress outcomes / verification results /
telemetry, predict/update sharpening belief with covariance
printed. Complementary, not substitutes. `prv-filter` EKF is
8-dim domain state (quaternion etc.), not adoptable as-is for
per-module scalar coupling; a diagonal scalar EKF per module
(log-coupling state, random-walk predict, severity measurement
update) is implemented in mitred-analysis as the cheap arm.
Criteria: exploratory only this round — posterior severity
ranking vs observed severity ranking reported with covariance;
EKF cannot upgrade or downgrade the ramp verdict. Settled
criteria for a future round require ≥3 measurement epochs.

## Amendment before valid measurement (fixture-shape corrections)

Two invalid baseline attempts recorded (403s): (1) collection
names collided with the prior attempt's creations (counter
reset) — names now carry a per-run unique prefix; (2) random
arm surface POST /permissions returns 403 restricted-resource
(custom_permission_rules_enabled entitlement residual) — not
authenticated deep work, disqualified under the deep-work rule.
Random redraw: next seeded draw (seed 20261220, second choice)
declared in results; if that also disqualifies, continue draws.
No criterion or formula changed.
