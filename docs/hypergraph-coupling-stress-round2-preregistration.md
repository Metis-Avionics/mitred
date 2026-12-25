# Hypergraph coupling-stress — round-two pre-registration (2026-12-19)

Committed BEFORE any round-two measurement. Round one
(`hypergraph-coupling-stress-preregistration.md`, report same name)
was INCONCLUSIVE-BY-CEILING: no error onset at concurrency 64,
hypergraph surface was a fast 400-rejection path, LOC arm had a
designed-stall confound, pairwise arm degenerate (same top module).

Leo directed 2026-12-19 01:43 GMT: prove the unproven. This
document fixes arms, surfaces, criteria and budgets in advance.
No formula or criterion tuning after outcomes are seen.

## Fixture

directus-rs worktree `directus-ops-bridge-d` (bac809d), booted via
`cargo xtask scan-target` on 127.0.0.1 only: throwaway seeded
sqlite, real `POST /auth/login` with per-boot random credentials
(fixture-token replacement landed), authenticated token from the
state file. Loopback only, proof-not-harm, cleanup on exit.
Second fixture: mitred-serve loopback (known-clean), hypergraph
vs random arms only, same ramp, as replication check.

## Arm selection rule (fixed before ranking is re-run)

Rank directus-rs `crates/` modules with the round-one
pre-registered formula H(m) = Σ w(kind)·(|e|−1) + fan_in·fan_out
and the pairwise-degree and LOC baselines, unchanged. Each arm
takes the top-ranked module that (a) lives in a surface crate
(api/auth/router/mcp) and (b) maps to a routable HTTP surface
doing authenticated deep work. Arms must be distinct surfaces:
if two methods pick the same module, the later method (order:
hypergraph, pairwise, LOC) takes its next distinct surface
module. Random arm: seeded choice among remaining surfaces,
seed fixed at 20261219, declared in the results.

Deep-work surface requirement: authenticated requests that do
real coupled work (schema/permission/query/DB path), verified by
2xx responses at idle baseline — a surface returning fast 4xx
rejection at idle is disqualified and the next distinct surface
is taken, with the disqualification recorded. Unique resource
names per request where creation is involved (no duplicate-400
artefact from round one).

## Ramp and budgets

Concurrency steps 1/4/16/64/128/192/256, 6 s per step, 1 s rest.
Soak: 60 s at concurrency 128 on the hypergraph arm and on the
best-performing baseline arm (lowest onset, else lowest p95
growth), after the ramp, if no arm has errored catastrophically
(err rate < 50% at ceiling). Cascade probes (/server/ping,
/server/info, /server/health) during the ceiling step and soak.
Recovery measured after each arm. Total wall-clock budget 25 min;
abort and record if fixture dies irrecoverably.

## Criteria (fixed)

- Error onset: first step with err rate ≥ 5% (5xx/timeout) or
  p95 ≥ 10× idle baseline p95 for that surface.
- SUPPORTED: hypergraph onset concurrency ≤ 0.5× the best
  baseline (pairwise/LOC/random) onset, or hypergraph onsets
  while no baseline does; AND hypergraph cascade radius ≥ best
  baseline cascade + 1 at ceiling/soak.
- REFUTED: hypergraph onset ≥ best baseline onset (both onset),
  or no arm onsets and hypergraph p95 growth at ceiling ≤ random
  arm's p95 growth.
- INCONCLUSIVE: anything else, with the ceiling/confound named.
  A second inconclusive is a result, not a failure to report.
- Secondary observations (p95 growth ratios, rps saturation,
  recovery) are recorded but cannot upgrade the verdict.

## Unhappy paths

Hostile/malformed load inputs are out of scope for the ramp
(covered by crate tests); fixture death, auth failure, or
surface disqualification are recorded as evidence, never silently
worked around. Nothing pushed/merged/published.

## Arms declared after ranking, before measurement

Ranking (178 modules, 1,222 hyperedges) applied per rule above:
- hypergraph: `api/src/collections.rs` H=6162 → authenticated
  `POST /collections`, unique collection name per request (real
  DDL/meta coupled write, no duplicate-400 artefact).
- pairwise: `api/src/state.rs` (deg 20) and `api/src/body.rs`
  (deg 17) disqualified, not routable surfaces; next distinct
  `api/src/items.rs` (deg 16) → authenticated
  `GET /items/blog_posts` with fields/filter/sort deep query.
- LOC: `auth/src/login.rs` (1914) → `POST /auth/login`
  wrong-password. Amendment recorded before measuring: this is
  expensive rejection (argon2 verify + designed stall), not 2xx;
  confound named, and it biases onset against LOC (high baseline
  makes 10x p95 harder), i.e. conservatively for the claim.
- random: seeded (20261219) choice among remaining surfaces
  [/permissions POST, /relations POST, /server/info,
  /items/authors GET], choice recorded in results.

## Monte Carlo self-healing escalation (Leo 2026-12-19 01:45 GMT)

If the ramp verdict is INCONCLUSIVE, escalate automatically —
never bare inconclusive:
- Seeded Monte Carlo path sampling over hypergraph attack/stress
  paths (pathfind Monte Carlo arm), antithetic pairs, bounded
  budget: up to 200,000 sampled paths total across arms,
  wall-clock cap 10 min, convergence checked at 10k/50k/100k/200k
  (estimate movement < 2% between doublings = converged).
- Distribution of path costs/outcomes per arm (hypergraph-top
  entry vs pairwise/LOC/random entries): median, p90, fraction
  reaching a high-coupling stress node, with standard errors.
- Output: best-effort estimate with provenance and labelled
  confidence `BEST_EFFORT_INCONCLUSIVE` if still inconclusive.
  Calibration state is unchanged by simulation volume — internal
  consistency is not empirical calibration; upgrades only on
  settled outcomes.
- MC results cannot upgrade the ramp verdict to SUPPORTED; they
  quantify weakness/vulnerability distribution and what evidence
  would settle it.
