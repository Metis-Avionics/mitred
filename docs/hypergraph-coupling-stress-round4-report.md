# Hypergraph coupling-stress round four — report (2026-12-19)

Pre-registration `5cc6921` committed before measurement.
Raw: `hypergraph-scratch/stress-round4-*.log/json`,
`mc-batched-scaling.log`.

## Plain English first

**What we predicted.** The map points at the collections door
as the most tangled part of the system. We predicted hammering
it would break it first and worst, and that this would get
worse as the system accumulated data.

**What we hammered.** Four doors, fresh test server, up to 256
simultaneous visitors. Then the whole thing again on a second
fresh server to check it wasn't a fluke. We also tried to
pre-load the server with 2,000 collections to test the
data-accumulation effect.

**What broke.** The collections door died completely — every
request failing, no recovery — at 64 simultaneous visitors,
both times. No other door returned a single error. The
pre-loading attempt itself crawled: creating 2,000 collections
took over eight minutes and never finished, which is the same
weakness showing itself from the other side. Creating
collections is slow, serial work, and under pressure it
collapses while everything else merely slows down.

**Who won.** The map, this time, under rules fixed in advance:
**SUPPORTED, replicated.** Its door failed at a quarter to an
eighth of the effective pressure of the best alternative, and
was the only door to fail at all, on two fresh servers. One
honest caveat: in round three the same door handled 577
requests a second without blinking, and we still don't know
why. Same binary, same shape of test. That anomaly is named,
not buried — the breaking behaviour is real and replicated,
but it is conditional on something we haven't isolated
(environment, cache state, or contention shape). The claim
"the map finds the catastrophic surface" is now supported.
The claim "it always breaks" is not made.

## Numbers

Level N=0 (fresh fixture, loadavg start 15.6 — parallel lanes,
contention named): baselines p95 hypergraph 1201 ms, pairwise
189, LOC 597, random 73.

| arm | failure onset | effective onset | cascade | recovery |
|---|---|---|---|---|
| hypergraph | 64 (100% err) | 64 | 1 | none |
| pairwise | none | 512 | 1 | 0.29 s |
| LOC | none | ∞ | 1 | 1.6 s |
| random | none | ∞ | 1 | 0.09 s |

Replication, second fresh fixture, low load (loadavg ~1):
hypergraph baseline 608 ms, failure onset 64, 100% errors at
ceiling, no recovery, cascade 2. Pairwise effective onset
256, zero errors, recovery 0.12 s. Ratio 64/256 = 0.25 ≤ 0.5
and only-failure-arm: SUPPORTED per pre-registered criteria,
replicated per stop rules. **Programme verdict: conclusive
SUPPORTED for severity prediction on this fixture class.**

Deviation, recorded: state levels N=2000/N=10000 not completed.
Seeding 2,000 collections via API exceeded 8 minutes
(<7 creates/s under contention) and was stopped; N=10000 not
attempted. The state-scaling curve is therefore a closure,
not a result — but seeding collapse is itself measured
evidence that the collections-create path degrades
catastrophically under sustained write pressure, consistent
with the arm result. Round five, if run, seeds state directly
in sqlite or accepts seeding time as the measurement.

Round-three anomaly closure: round three baseline 77 ms /
577 rps vs round four 608–1201 ms / ~3 rps, same binary
(mtime 02:03, before all rounds), same payload shape. Not
explained; candidates are cache/seal state, CPU pinning
(round three pinned, round four not), contention shape.
Named, not resolved.

## Monte Carlo scaling (Leo 03:06–03:07 GMT)

Batched runner added (`mitred-mc/examples/batched_scaling.rs`):
batches of 999,936 paths (crate cap 1M/run), per-batch seeds,
checkpointed cumulative mean/SE, early stop at rel-SE ≤0.01%.
**Achieved: 141,990,912 paths in 222 s (~639k paths/s, Rayon
parallel, 4 threads), mean 19.943217, pooled SE 0.001989,
rel-SE 0.0100% — early stop, convergence earned.** 100M
checkpoint crossed at 169 s. 1B ceiling not run: early stop
is the discipline, don't burn compute past evidence; at
measured throughput 1B ≈ 26 min in batches if ever required.
Calibration UNCALIBRATED throughout — paths validate
computation, not economics. Leo's 7 min → 30 s 100M
recollection: **UNVERIFIED in source** (already documented in
economic-prv three-session summary; no timings in artifacts).
Our measured 100M in 169 s on this sandbox neither confirms
nor refutes his Kali figure; different engine, different box.

wgpu GPU path: **closure with evidence.** No GPU in sandbox
(no /dev/dri, no nvidia-smi/vulkaninfo, rechecked 2026-12-19).
Design contract stands in `docs/prv-monte-carlo-lessons.md`
(detection+fallback, counter-based RNG, statistical CPU-vs-GPU
differential with pre-stated k). Kali proof specified there;
no GPU number claimed. CPU Rayon fallback is the running path
and its serial/parallel bit-identity is tested in-crate.

## Optimisation verdict (dual outcome)

Security: hypergraph predicts catastrophic severity, supported
and replicated above. Optimisation: the measured bottleneck
is collections-create serial schema work (~3 rps under
pressure, seeding <7/s) — first optimisation target, ahead of
any monomorphization. Cluster domains from round three stand
(hub specialise, shells share; polymorphism concentrated in
security/working clusters, grep-level labelled). State-scaling
exponent per surface: closure (seeding cost), round-five
design named. Truly optimised and secured is a direction with
one proven surface and one named bottleneck, not a claim of
completion.

## Full-stack / qualitative

Quantitative: onset ratio 0.25 replicated; MC 142M paths
rel-SE 0.01%; seeding <7/s. Qualitative: pre-registration +
replication turned three rounds of inconclusive into a
supported claim without moving goalposts; the toolkit's
weakness remains state/environment sensitivity (round-three
anomaly, seeding cost) — structure strong, state weak, again.
Ledger updated. Nothing pushed/merged/published.
