# Node Directus oracle differential — report (2026-12-19)

Pre-registration `e063d84` committed before measurement.
Raw: `node-oracle-scratch/` (podman-route.log,
npm-install*.log, stress-node-{main,rep}.log/results.json,
fixtures/{main,rep}/server.log).

## Plain English first

**Real Node Directus breaks at exactly the same door, at
exactly the same pressure.** 64 simultaneous authenticated
users creating collections: every request failed, no
recovery inside 20 seconds — on two fresh servers. This is
not a port artefact. Leo's Rust port inherited the weakness
from the original design; if anything the original is
slower at the same door. The server's own log names the
mechanism: under concurrent collection creation it falls
into "Failed to get Schema information: hit infinite loop"
inside `CollectionsService.createOne` — schema re-reads
colliding with schema writes.

## Routes

1. **Podman: closure re-verified.** Image pulls, container
   cannot start: fuse-overlayfs "fuse: device not found",
   netavark "invalid version number", exit 127.
2. **Native npm: ran.** Directus 11.17.4 (pinned), sqlite3
   6.0.1, fresh sqlite fixtures, loopback only, per-run
   random admin credentials/secret. First attempt under
   sandbox Node 24 failed building `isolated-vm` (V8/C++20
   incompatibility, 121 s); isolated Node 22.24.0 LTS
   tarball (SHA-256 verified against nodejs.org
   SHASUMS256) installed Directus in 53 s, sqlite3 in ~3 m.
   Rate limiter disabled in fixture config (declared;
   isolates the surface, matches Rust fixture shape).

## Numbers

Main fixture (loadavg start 0.37; baselines p95:
hypergraph 1287 ms, pairwise 197, loc 592, random 143):

| arm | failure onset | effective | cascade | recovery |
|---|---|---|---|---|
| hypergraph POST /collections | **64 (100% err)** | 64 | 2/2 | none |
| pairwise GET /collections | 1* | 1* | 2/2 | none |
| loc / random | incomplete† | — | — | — |

\* Pairwise ran after hypergraph (round-four arm order) on
a server already wedged by 448 timed-out creates; its
failure at concurrency 1 is cascade evidence, not a clean
baseline. † Runner killed by a service restart during the
loc arm (loc partial: 100% err at 1/16, 503s appearing);
random arm not reached. Deviation recorded; hypergraph
and pairwise arms complete, results reconstructed from log.

Replication, second fresh fixture, arm order swapped
(pairwise first — declared deviation to avoid cascade
poisoning; criteria unchanged), loadavg ~1:
baselines pairwise 44 ms, hypergraph 267 ms.

| arm | failure onset | effective | cascade | recovery |
|---|---|---|---|---|
| pairwise GET /collections | none (0 err to 256) | 64 (latency) | 2/2 | 7.0 s |
| hypergraph POST /collections | **64 (100% err)** | 64 | 2/2 | none |

Hypergraph detail, both fixtures: conc 1 → 0.7–2.0 rps,
0 err; conc 16 → p95 6.0–10.6 s, 0 err; conc 64/128/256 →
100% transport errors (15 s client timeout, more generous
than round four's 10 s), p95 pinned at timeout. Server log:
1,881 "hit infinite loop" lines (main), 45 (rep), stack
through `get-schema.js` → `CollectionsService.createOne`.
After the rep ramp, /server/ping answered 200 in 10 ms
once the queue drained — process alive, surface wedged,
same shape as Rust.

## Verdict (pre-registered criteria)

**INHERITED-DESIGN, replicated.** Failure onset 64 ≤ 64 on
both fresh fixtures meets the first clause; replication
requirement satisfied. Port-artefact hypothesis refuted
for this surface: Node baseline collections-create p95
267–1287 ms brackets Rust's 608–1201 ms, and Node dies at
the same concurrency with a named server-side mechanism.

Caveats, as pre-registered: single-box loopback, sqlite
both sides, Node single-process vs Rust async — this is
surface-sharing evidence, not a benchmark ranking. Baseline
variance between fixtures (267 vs 1287 ms) echoes the
round-three Rust anomaly: state/cache sensitivity is real
in both implementations, breaking behaviour conditional,
but onset replicated at 64 in Node twice and Rust twice.
Pairwise effective onset equals hypergraph's in rep only
because its 44 ms baseline makes 10× latency trivial;
pairwise never errored — severity separation is total.

Implication: fixing collections-create serial schema work
in directus-rs is not port cleanup, it is beating the
original at its own weakest door. Optimisation target
unchanged, now oracle-backed.

Cleanup: both Node servers stopped, ports 18065/18066
verified closed, credential env files removed, synthetic
fixtures/logs retained in scratch. Ledger updated.
Nothing pushed/merged/published.
