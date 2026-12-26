# Matchgorithm pipeline parallelisation benchmark — 2026-12-26

Local/research only. Nothing pushed, merged, published or submitted.
Synthetic fixture, `UNCALIBRATED`, `suppression_allowed=false`, learner
still parked behind the corpus gate. Sandbox: 4 vCPU (shared, load
1.9–2.7 during run — timings contention-labelled, ratios more
trustworthy than absolutes), **no GPU** (`/dev/dri` absent), so wgpu is
modelled only, typed closure, no GPU claim.

## Plain verdict

**The entire pipeline parallelises under Rayon with bit-identical
results, but measured speedup on this host is 1.25–4.0× per stage and
1.32× end-to-end — parallelism is real, the host and two naive
algorithms are the ceiling. Modelled wgpu wins big only on the
dense/map stages (EKF features, softmax GD, Monte Carlo); boosting
split-search and CP-SAT branch-and-bound are irregular/sequential and
GPU modelling there is not credible.**

## Determinism design (the part that matters)

Every stage shares one fixed chunk partition (4096) between serial and
Rayon variants; chunk partials are collected and reduced **in chunk
order** in both. Ordered reduction, not atomic accumulation — so
serial == Rayon bit-for-bit by construction, asserted in the harness
on every benchmark row and in 7/7 tests (prototype crate scope).
Boosting rounds and CP-SAT search remain sequential *within* a round /
pool (inherently), parallel across split candidates / pools, best
chosen by ordered scan. No stage is single-threaded end-to-end; no
stage changes its answer when parallelised.

## Measured (median of reps, release, contention-labelled)

| Stage | Serial | Rayon | Speedup |
|---|---|---|---|
| EKF features n=1k | 0.36 ms | 0.16 ms | 2.27× |
| EKF features n=10k | 3.88 ms | 1.44 ms | 2.69× |
| EKF features n=100k | 39.9 ms | 9.9 ms | **4.01×** |
| EKF features n=1M | 408.8 ms | 240.5 ms | 1.70× |
| Softmax GD n=10k, 50 ep | 24.1 ms | 17.8 ms | 1.36× |
| Softmax GD n=100k, 50 ep | 240.8 ms | 155.5 ms | 1.55× |
| Softmax GD n=1M, 50 ep | 2391 ms | 1915 ms | 1.25× |
| Boosting n=10k, 200 rounds | 1401 ms | 1086 ms | 1.29× |
| Boosting n=50k, 200 rounds | 7500 ms | 5599 ms | 1.34× |
| CP-SAT select 28 pools×28 | 649 ms | 466 ms | 1.39× |
| CP-SAT select 140 pools×28 | 3197 ms | 2438 ms | 1.31× |
| MC robustness 100k paths | 61.7 ms | 15.5 ms | **3.97×** |
| MC robustness 1M paths | 483.8 ms | 303.1 ms | 1.60× |
| MC robustness 10M paths | 4636 ms | 3155 ms | 1.47× |
| **Pipeline e2e n=50k** | **9323 ms** | **7062 ms** | **1.32×** |

Reading: pure map stages (EKF, MC at moderate size) scale near the
4-thread ceiling. Larger sizes decay toward 1.3–1.7× — shared-CPU
contention plus memory bandwidth, same effect the parallelisation
recommender measured (calibrate on target host, never defaults).
Softmax gradient is bandwidth-bound at d=9,k=3 (tiny weights, stream
the matrix). Boosting and CP-SAT dominate e2e time and parallelise
worst — see algorithm notes; parallelising a naive algorithm is not
the fix for either.

## wgpu: modelled, two models, one honest

Naive model in code (10 TFLOPS fp32, 500 GB/s, 12 µs dispatch) is
**not credible for this f64 pipeline** — it ignores f64 throughput
collapse on consumer GPUs and PCIe transfer. Corrected model
(0.3 TFLOPS f64, 16 GB/s PCIe, 12 µs/dispatch), still
`UNCALIBRATED_MODELLED`, crossover indication only:

| Stage | GPU f64+PCIe model | Rayon measured | Model ratio |
|---|---|---|---|
| EKF n=100k | 1.40 ms | 9.9 ms | ~7× |
| EKF n=1M | 13.9 ms | 240 ms | ~17× |
| Softmax n=100k ep50 | 3.10 ms | 155 ms | ~50× |
| Softmax n=1M ep50 | 25.6 ms | 1915 ms | ~75× |
| MC 1M paths | 3.75 ms | 303 ms | ~81× |
| MC 10M paths | 37.4 ms | 3155 ms | ~85× |

Crossover: even corrected, modelled GPU beats Rayon from roughly
n≥10k on map/dense stages **if data stays resident** (transfer once,
all stages on-device). Per-stage transfer of intermediates would eat
much of it. Boosting (200 sequential rounds, host sync + irregular
histogram access per round) and CP-SAT (branch-and-bound, divergent
control flow) are excluded from GPU claims — model arithmetic there
(783×) is fantasy and recorded as such. Real bar: wgpu shader vs CPU
oracle on Leo's Kali GPU, tolerance-labelled, per mitred-compute
`GpuVerdict` rules; f32 conversion would need its own calibration
gate (determinism class changes from bit-identical to tolerance).

## Algorithm notes (fix before parallelising harder)

- Boosting split search here is O(candidates × n) per round — naive.
  Histogram pre-binning (256 bins/feature, one pass) cuts serial cost
  ~100× before Rayon/GPU enter it. Do that first in January wiring.
- CP-SAT-shaped B&B bound is weak (suffix-sum); 28-item pools at
  ~23 ms/pool serial. Stronger bound / meet-in-the-middle beats more
  threads. Parallel-across-pools is the right granularity regardless.
- Softmax at d=9 is a streaming problem; larger feature vectors or
  SAM/SWA variants change the balance toward compute.

## Evidence and limits

- Tests **7/7 passed, prototype crate scope** (bit-identity per stage,
  selection constraints, GPU-model launch bound, no-GPU closure).
- Evidence: `evidence/run.txt`, `evidence/run.json` (every row
  `bit_identical:true` asserted in-harness).
- Synthetic candidates with EKF-shaped signals; no Rust wiring into
  `mitred-matchgorithm` valley.rs yet — this is the parallel contract
  (chunk partition + ordered reduction) that wiring must keep.
- Timings contention-labelled (shared sandbox); re-run uncontended on
  Kali for absolutes. GPU numbers modelled, never measured.

Source: `src/lib.rs`, `src/main.rs` · Tests: `tests/determinism.rs`
