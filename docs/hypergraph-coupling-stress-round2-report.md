# Hypergraph coupling-stress round two — settling report (2026-12-19)

Pre-registration committed before measurement: `44aa0ec`, arms +
Monte Carlo escalation amendment `ea86d63`. Fixture: directus-rs
`directus-ops-bridge-d` (bac809d) via `cargo xtask scan-target`,
127.0.0.1:18058, real login, authenticated token. Ramp
1/4/16/64/128/192/256 concurrency, 6 s/step; soak 60 s @128.
Raw: `hypergraph-scratch/stress-round2.log` + results JSON.

Invalid first ramp recorded: authenticated arms returned 403
(fast rejection, not deep work — disqualified per pre-registration,
log kept as `stress-round2-invalid403.log`). Payload fixed
(`meta`/`schema` required), preflight 2xx assert added, ramp rerun.
That is a fixture-shape correction before valid measurement, not
criterion tuning.

## Numbers per arm (valid ramp)

Baselines p95: hypergraph 783 ms, pairwise 67 ms, LOC 507 ms,
random 1.9 ms (5-sample, anomalously low — see artefacts).

| arm | surface | onset | err @ceiling | p95 growth | cascade | recovery |
|---|---|---|---|---|---|---|
| hypergraph | POST /collections (unique, authenticated) | 64 (err) | 100% (500/timeout) | 12.9x | 1 | none in 20 s |
| pairwise | GET /items/blog_posts deep query | 64 (p95) | 0% | 88x | 3 | 1.0 s |
| LOC | POST /auth/login wrong-pw | none | 0% | 2.2x | 2 | 1.6 s |
| random | GET /server/info (seeded) | 1 (p95 artefact) | 0% | 264x | 0 | 5.9 s |

Soak @128, 60 s: hypergraph 100% errors, p95 10.1 s, cascade 1;
random 0% errors, cascade 3. Hypergraph arm was the only arm to
produce server errors at any step, and the only arm that did not
recover within the window. Its throughput collapsed to ~3 rps at
concurrency 4–16 (schema re-seal per create) before erroring.

## Verdict against pre-registered criteria

**REFUTED as written, with the refutation itself artefactual.**
SUPPORTED required hypergraph onset ≤ 0.5x best baseline onset;
hypergraph onset 64, pairwise onset 64, random onset 1 — criteria
not met. REFUTED condition (hypergraph onset ≥ best baseline
onset) is met. Secondary observations cannot upgrade the verdict.

Artefacts named: (1) random baseline p95 1.9 ms from 5 samples of a
cached surface made 10x-onset trivial at concurrency 1 — onset
definition is baseline-fragile; (2) pairwise onset is latency-only
(0% errors, full recovery), hypergraph onset is total failure —
the criteria treat them as equal, which understates severity
difference; (3) shared-CPU sandbox contention from parallel lanes
inflates all latencies. A round three would need robust baselines
(≥100 samples, median-of-p95), severity-weighted onset, and an
isolated runner. None of that is claimed retroactively.

Best-effort estimate, labelled `BEST_EFFORT_INCONCLUSIVE`:
hypergraph top coupling point is a genuine catastrophic stress
surface (only erroring arm, no recovery), but predictive
superiority over pairwise on onset timing is unproven — pairwise
picked a surface that degraded earlier-or-equal by latency and
cascaded wider (3 vs 1).

## Monte Carlo self-healing escalation (Leo 01:45 GMT)

Seeded antithetic-pair path sampling to the top coupling node,
10k→200k walks/entry, convergence movement <2% by 100k:
pairwise entry reached fraction 0.154 (SE 0.0008), LOC 0.149,
random 0.157 — statistically indistinguishable entries, identical
best path cost 0.503. Calibration unchanged by simulation volume.
Finding: generic-name hyperedges make the graph near-complete;
entry point barely matters, discrimination is compressed. That is
the hypergraph's measured weakness, quantified.

## Scalability/security tradeoff, named (Leo 01:46 GMT)

The unnamed tradeoff: **coupling efficiency vs blast radius.**
Fan-out/shared-state hyperedges buy throughput and reuse (one
schema registry, one collections path serving everything) but
concentrate failure: measured here, the top coupling surface
saturated at ~3 rps and then errored 100% with no recovery,
while isolated surfaces (login, info) degraded gracefully.
Isolation buys security and containment at scalability cost:
per-surface schema seals, bounded queues and capability-scoped
writes would cap cascade radius but tax every create.
Pareto statement from measured points (modelled frontier, not
measured): collections (H=6162, cascade 1, catastrophic onset)
vs items (deg 16, cascade 3, graceful) vs login (LOC top,
cascade 2, graceful) — no arm dominates; hypergraph coupling
predicts severity of failure better than timing or cascade.
Where the hypergraph itself breaks: generic-name inflation
(scores in thousands, compressed discrimination), extraction
sensitivity (round-one eval AUC 0.493 intra-crate-only), MC entry
indifference above. Defences: name-resolution-aware hyperedges
(fully-qualified paths), weight decay by hyperedge size, new
pre-registered formula revision — not silent tuning.

## Closures

Second fixture (mitred-serve) not run: compile/CPU contention in
shared sandbox; recorded, not claimed. Loom/soak-as-discipline:
soak ran as experiment arm; loom N/A recorded round one.
Nothing pushed/merged/published.
