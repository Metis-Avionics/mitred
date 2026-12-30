# Catalogue benchmarks — the ENTIRE catalogue, one harness

2026-12-30. Leo's correction: the per-surface pack benchmarked one
surface (queue). This pack benchmarks **every entry in the theDAF
use-case catalogue** (`thedaf-reversal-demo-2026-12-30/CATALOGUE.md`)
— every repo, every shim, every subsystem — with shim-vs-direct
pairs measured in the same process, same session, because the
catalogue's central claim is that **the shim costs ~nothing**. That
claim is now tested per shim. It holds.

## The headline verdict

**No shim overhead was detected for any shim.** Across two full
harness runs, every shim-vs-direct pair either flips sign between
runs or sits inside run-to-run variance:

| Shim | Pair result (2 runs) | Verdict |
|---|---|---|
| daf-prv | shim ≤ direct in both runs (50.7/38.8 vs 61.5/41.5 µs) | overhead ≈ 0 |
| daf-mitred (seal) | +7% run 1, −32% run 2 | overhead indistinguishable from noise |
| daf-mitred (verify) | 7.5/12.9 vs 13.8/11.8 µs | parity |
| daf-ligi (build) | −15% @100; flips @1000; parity @5000 | overhead ≈ 0 |
| daf-ligi (BFS forward) | within 0.1% both runs | forwarding cost = 0 |
| daf-mql (GNC step) | −41% run 1, parity run 2 | overhead ≈ 0 (run-1 gap not claimed) |
| daf-six (inlet) | not a translation shim — inlet is *faster* than the deprecated plain cache (query 44–51 vs 146 µs) | inlet premium negative |

## Master table

Scope key: **H** = measured in this pack's harness, this session,
sandbox VM (4 vCPU / 8 GiB, shared, contended), median-of-repeats,
two runs where stated. **C** = cited from the named pack at its
stated scope, not re-run. **O** = OWED with exact command in the
segment file. No number is a production or flight claim.

| Functionality | Operation | Measured | Scope | Comparator | Verdict |
|---|---|---|---|---|---|
| theSix via daf-six | DataAccess query (Six inlet) | 44–51 µs/op | H | plain MemoryCache inlet 146 µs | Six inlet 2.9–3.3× faster |
| theSix | CacheManager set+get (stub tiers) | ≈68k ops/s (14.7 µs) | C (scalability lane A) | — | fast in-process; L3 modelled wall |
| theSix | Cachelito acquire / policy select | 1.41M/s · 90M/s | C (lane A) | — | fastest items in the estate |
| theSix L3–L6, promotion | per-tier latency, promotion cost | — | O | Redis/Postgres-class | no services here; commands in segment |
| theDAF core | DataAccessFactory create | 0.113 µs | H | both inlets identical | ~free |
| theDAF core | DataAccess post / query (Six inlet) | 30 / 44–51 µs | H | plain inlet 55–57 / 146 µs | query > post; inlet matters |
| theDAF substrate | Apalis queue round-trip | p50 1.84 ms | C (per-surface pack) | Floci-SQS 4.47 ms | measured pair, same session there |
| theDAF substrate | process pool | 1,832 jobs/s @4 workers | C (substrate pack) | — | caps held under adversarial load there |
| daf-prv | regime_stress 64×12 | 39–51 µs/call | H | direct Simulator 42–61 µs | shim ≈ 0 overhead |
| economic-prv | MC simulate / EKF / AC / BSM | 1.93M steps/s · 14.3k · 274k · 3.94M /s | C (lane C) | single-thread baseline = itself | pure compute, no parallel variant (O) |
| economic-prv | FAIR/ALE | — | — | — | no FAIR module exists in prv; ALE measured under mitred |
| daf-mitred | MC 1M runs (ALE eval) | 0.68–0.79 s (1.27–1.47M paths/s) | H | serial; Rayon jobs=2 1.67M/s (C) | escalation ≈0.6–1.0 s/quantity |
| daf-mitred | quantify_and_seal (5k runs) | 0.83–0.92 ms | H | direct 0.86–1.22 ms | shim ≈ 0 overhead |
| daf-mitred | verify_sealed | 7.5–12.9 µs | H | direct 11.8–13.8 µs | parity |
| mitred | cycle stage timings | — | O | — | not instrumented; flag to author named in segment |
| mitred | policy check per repo | theSix 3.99 s · theDAF 3.79 s (median wall) | H | — | ~35 s for a 9-repo re-verify |
| daf-ligi | graph build | 5.4 µs/rec @100 → 13–16 µs/rec @5000 | H | direct build, same numbers | cost is store+clone, not shim |
| daf-ligi | BFS 5000-chain | 1.29–1.34 ms | H | direct bfs, identical | forwarding = 0 |
| daf-mql | composed GNC step | 91–151 µs | H | direct 146–154 µs | ≤1.6% of a 100 Hz host budget |
| theMQL (published) | EKF predict alone | 34.5 µs | H | — | estimation floor |
| daf-mql | AuthorityGate judge | 4–9 ns | H | no counterpart (new) | ~free |
| theMQL | message throughput/latency | — | O | — | no clone, no bench in tree; commands in segment |
| directus-rs | non-admin permission gate | **45.8 ms** | C (lane B criterion) | admin gate 65.8 µs | **estate's worst per-request cost (~700×)** |
| directus-rs | req/s (committed artifacts) | 4,316–4,565 plain · 26,185 ext-driver | C (lane B, 8-core workstation) | — | not this sandbox; k6 ramp O |
| seven | propagation / degraded-mode costs | — | O | — | no clone; model applied in GNC demo only |
| Quaternion | triad alignment N=2000 | 0.80 ms/call | H (Python prototype) | plain retrieval MRR 0.2672 vs aligned 0.992+ (C) | quality validated; speed is prototype-bound |
| Quaternion EKF | step (predict+update) | 888 µs/step | H (Python prototype) | Euler EKF divergence 6/30 vs 0/30 (C) | **slowest per-step item; Rust-port candidate** |
| Medallion | quarantine gate v2 | 160–247 µs/record (4–6k rec/s) | H (Python) | held-out correctness 100/100, FP0/FN0 (C) | fine at catalogue scale; Rust port exists (theDAF PR #76) |
| Medallion/Polars | validation, 9-repo dataset | 3.13 s wall median, all pass | H (Polars 2.2.0) | — | import-dominated at 81 records; 100× scale O |

## Where the architecture is fast

- **Composition itself.** Factory creation (0.11 µs), shim
  translation (undetectable), gate judging (ns), BFS forwarding
  (0.1%) — the daf-<repo> pattern's tax is zero within measurement.
- **In-process tiers and policy.** theSix policy select ~90M/s,
  Cachelito ~1.41M/s (cited); the Six inlet beats the deprecated
  cache on the DataAccess path in this harness.
- **Evidence operations.** Seal ~1 ms, verify ~10 µs, alignment
  0.8 ms @2000 — the evidence chain is not the bottleneck anywhere.

## Where it is slow — bottlenecks ranked

1. **directus-rs non-admin permission gate: 45.8 ms/request**
   (cited, lane B) — ~700× its admin path, ~1000× a DataAccess op.
   Nothing else is close. Fixing this one stage outweighs every
   other optimisation in the estate.
2. **ML-DSA-65 signing: 962/s ≈ 1.04 ms/op** (cited, scalability
   pack, daf-crypto crate scope) — the PQC ceiling wherever signing
   is per-request; the estate already signs per Merkle root, not
   per record, for this reason.
3. **Quaternion EKF Python prototype: 888 µs/step** — numpy
   small-matrix overhead; quality validated, speed is the
   prototype's, and a Rust port is the known answer.
4. **DataAccess query through the deprecated MemoryCache:
   146 µs** vs 44–51 µs through the Six inlet — the deprecation is
   also the slow path; migration is a performance fix, not hygiene.
5. **theLiGI graph build: 13–16 µs/record at N≥1000** — HashMap +
   JSON cloning in the store, both sides of the shim equally;
   matters at 100k-record scale, not at catalogue scale.
6. **Policy checker ~4 s/repo** — source-tree scan cost; a full-org
   re-verification is ~35 s wall. Acceptable, and the first thing
   that grows linearly with repo size.
7. **Quarantine gate (Python) 160–247 µs/record** — fine at
   catalogue scale (81 records = 20 ms); the Rust port in
   theDAF PR #76 is the scale path.
8. **Modelled, unmeasured:** theSix L3 single-connection Mutex
   (lane A model) — the first *predicted* wall in the tier stack;
   stays a model until the L3 bench is run (OWED).

## Method and honesty rules

- Shim pairs ran in the **same process, same session**, median of
  repeats, **two full runs**; verdicts are drawn across runs —
  a pair that flips sign is reported as noise, not a win.
- Cited numbers keep their original scopes and are never mixed
  into harness comparisons.
- OWED items carry exact commands in their segment files. Nothing
  was fabricated: k6, fuzz, L3–L6 tiers, theMQL messaging, seven,
  SPARQL and cycle stage timings have no numbers here because no
  honest run exists.

## Files

- `harness/` — catalogue-bench Rust crate (all Rust numbers).
- `scripts/bench_python.py` — quaternion/EKF/quarantine benches.
- `segments/` — thesix · thedaf-core · prv · mitred · ligi ·
  mql-gnc · directus · seven · quaternion-medallion-polars.
- `evidence/` — rust-bench-run1/2.jsonl, python-bench-run1.jsonl,
  polars-validation.json, policy-check.json.
- `win-loss-entries.jsonl` — ledger entries for this pack.

## Push record

Pushed per repo under the all-work directive (lossy-labelled
snapshot chunks, no merges, no workflow files): master pack to
mitred PR #5; per-repo segment files to theSix #16, theDAF #69,
directus-rs #9, economic-prv #12, theLiGI #8 under
`catalogue-benchmarks-2026-12-30/`. theMQL and seven have no draft
PR and no local clone — their segments ride on mitred #5 only,
named here, not claimed as pushed to their repos.
