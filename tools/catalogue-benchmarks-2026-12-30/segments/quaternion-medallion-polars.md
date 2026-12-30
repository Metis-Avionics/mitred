# Quaternion/EKF · matchgorithm · medallion/Polars — refreshed in one harness

Scope: this pack's Python bench (`scripts/bench_python.py`),
system python3 + numpy 1.26.4, sandbox VM, median-of-repeats.
These are the Python prototype implementations — their numbers
bound the prototypes, not a future Rust port.

## Quaternion frame alignment + EKF

| Operation | Measured (this harness) | Quality figure (cited, research packs) |
|---|---|---|
| `align_triad_quaternion`, N=2000 records | **0.80 ms/call** (~0.4 µs/record) | MRR 0.992–1.000 at N=2000, σ≤0.6 vs plain 0.2672 (research-validate-extend Lane A) |
| Quaternion EKF step (predict + vector update) | **888 µs/step** | EKF divergence 0/30 vs Euler 6/30 trials >10° (Lane A, cited) |
| Octonion chained alignment | not re-timed — **killed** | composition gap mean 3.1281, 100% > 0.5 over 200 random pairs (Lane A) — no bench owed for a dead lane |

The EKF step cost is numpy small-matrix overhead in the prototype
(~1,100 steps/s single-threaded Python). It is the slowest
per-step item in this pack and the clearest Rust-port candidate:
the algorithm's *quality* is validated; its prototype *speed* is
not the architecture's speed. Labelled as such wherever cited.

## Matchgorithm

Cited from research-validate-extend Lane B / composition evidence
(prototype scopes, not re-run — the fixtures live in those packs):
softmax NLL gain from EKF features **downgraded to a lead**
(shuffled control failed on one seed at n=6000); exact selection
over greedy +10.1% predicted utility (realised TP 535 vs 491) is
the validated win; boosting lr×epochs invariance held with a
gentle break at lr≥0.5. No new timing is claimed here — the
matchgorithm's compute cost is the mitred MC cost measured in
`segments/mitred.md` plus the EKF step above.

## Medallion quarantine gate v2 (measured in this harness)

| Operation | Measured |
|---|---|
| `validate_stream`, real 81-record archived set | 20.0 ms/call → **247 µs/record (~4,000 records/s)** |
| `validate_stream`, 1,620 replicated records (throughput only; chain breaks by construction) | 259 ms/call → **160 µs/record (~6,250 records/s)** |

Outcome on the real set in this run: silver=81, quarantine=0 —
with receipts UNVERIFIABLE (archived ephemeral key; timing only,
the B3 finding stands). Held-out correctness is the quarantine
reinvestigation's: attacks 100/100 cases, 96/96 records, benign
28/28, FP 0 / FN 0 (record level) — cited, at that pack's scope.

## Polars validation, 9-repo dataset (measured in this harness)

Polars **2.2.0** (fresh venv, same version as the original run),
dataset copied to /tmp, `validate_polars.py` unmodified:

| Run | Wall |
|---|---|
| 1 | 3.27 s |
| 2 | 2.20 s |
| 3 | 3.13 s |

Median **3.13 s**, **all checks pass** (bronze 81 = silver 81 +
quarantine 0, chain intact, gold = report-stage, ledger clean).
At 81 records the wall is interpreter + Polars import dominated
(~0.44 s user CPU on the first run) — the honest reading is that
dataset validation is effectively free at catalogue scale and its
cost curve is unmeasured at 100× scale. **OWED at scale:** the same
script against a 100× replicated dataset (verdicts will differ —
chain semantics — so this measures Polars throughput only):
`python src/validate_polars.py` in a copied pack with the dataset
replicated ×100.
