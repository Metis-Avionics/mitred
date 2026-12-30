# Research Validate & Extend — Master Pack (2026-12-30)

Leo-directed programme: validate and extend **all** mitred research lanes, kill or
downgrade what fails replication, feed every outcome to the win/loss ledger.
Local only — nothing pushed, merged or published. All numbers below are
scope-labelled; "prototype scope" means synthetic fixtures in a standalone
package, never production or repo-workspace evidence.

## Plain verdict

Every original test suite replicated (183/183 across the programme — see lane
tables). The honest picture after adversarial validation is **stronger and
narrower** than the original claims: the enforcement/evidence machinery
(DAG receipts, IR replay, Swiss-cheese, Caldera adapter, medallion, x402)
held under direct attack; the quaternion/EKF line held under harsher
conditions than its original fixtures; and three headline claims were
downgraded on evidence — matchgorithm's EKF-feature gain (seed-fragile),
the Sharpe tail-adjusted variant (defeated exactly by an adversarial pair),
and medallion's quarantine (2/4 adversarial injections caught before the
hardened rebuild). Nothing was suppressed: `suppression_allowed=false` on
all 40 merged ledger entries.

## Ranking by validated strength

| Rank | Lane | Replication | Adversarial / harder validation | Extension | Verdict |
|---|---|---|---|---|---|
| 1 | D — DAG receipts, IR replay, Swiss-cheese, Caldera adapter | 59/59 prototype-package scope | 19/19 must-hold attacks held (forgery, replay, token reuse, destructive ability, out-of-scope target) | 6/6 (cross-cycle reiteration ledger, rerouting adversary, allowlist diffing, exported-chain verifier, intake-order invariance) | **Validated + extended** |
| 2 | A — Quaternion frame alignment / EKF / octonion | 31/31 prototype-package scope (13+8+10) | Alignment MRR 0.992–1.000 at N=2000, σ≤0.6 vs plain 0.2672; EKF 0/30 diverged vs Euler 6/30 >10°; octonion composition gap 100% > 0.5 over 200 pairs | Residual-gated alignment 7/7, fail-closed into EKF canonicalisation | **Validated + extended; octonion kill confirmed** |
| 3 | E — Medallion/Polars, x402, corpus/policy | Medallion 6/6 + Polars 2.2.0 re-run all-pass (81/81/0/9); x402 8/8; policy classifier 6/6 crate scope | Medallion quarantine caught only **2/4** chain-valid injections (silver polluted, gold untouched); x402 replay/amount/verdict-purchase attacks all refused; corpus leakage: `provenance.source` separates TP/FP at accuracy **1.000** | Hardened rebuild quarantines 4/4, gold hashes reproduced exactly; x402 idempotency ledger; provenance-blind split (group leakage 0) | **Validated with one downgrade, since fixed at prototype scope; learner stays parked** |
| 4 | C — Parallel Rayon / Sharpe panel | Sharpe 8/8; parallel crate 7/7 prototype-crate scope (cargo 1.101.0) | Parallel bit-identical serial-vs-parallel up to 1M EKF / 2M MC paths (7/7 new); Sharpe tail-adjusted variant **defeated exactly** (adversarial pair: identical ALE/CVaR95/CVaR99/BCRS, 1.70× difference at CVaR99.9); reference sign-flip: 50% of named reference pairs disagree | Measured size-threshold parallel policy (17/17 copied-crate suite); Tail Concentration Ratio separates the adversarial pair (1.00 vs 1.70) | **Parallel validated + extended; Sharpe downgraded as discriminator, companion-only; wgpu inconclusive (no GPU)** |
| 5 | B — QKV / matchgorithm / boosting | 19/19 prototype-package scope (7+6+6) | QKV held at harder drift (cosine 0.3081→0.9998, shuffled anchors all refused); boosting lr×epochs invariance held at new points, gentle break at lr≥0.5; matchgorithm softmax EKF gain shrank ~3–4× and the shuffled control failed to show "no gain" on one seed | Per-head QKV gating (0.8588 vs 0.8003 global); boosting plateau early-stop saves 50% compute within ε; exact selection beat greedy +10.1% predicted utility (validated) | **QKV + boosting validated/extended; matchgorithm feature claim downgraded — the win is in exact selection, not features** |

## Downgrades and kills (unsuppressed)

1. **Octonion chained alignment — killed, confirmed distributional.** 200 random
   pairs: composition gap mean 3.1281, 100% > 0.5; quaternion gap ~10⁻¹⁵.
   Not an anecdote. (Octonion as record encoding was already discarded
   2026-12-26; this closes the alignment route too.)
2. **Matchgorithm EKF-feature gain — downgraded to lead.** Effect −0.0014 NLL
   at n=6000 vs original −0.0057; shuffled control −0.0011 on the same seed.
   Plain logistic regression sits within 0.003 NLL of every feature extension.
3. **Sharpe tail-adjusted BCRS — downgraded as discriminator.** An adversarial
   pair matches ALE, CVaR95, CVaR99 and both BCRS variants exactly while
   differing 1.70× at CVaR99.9. BCRS never headlines alone — now for two
   independent reasons (same-ALE trap + this construction). TCR added as
   third panel member; CVaR99.9 needs the million-path escalation before
   board use (~100 tail paths at 100k).
4. **Medallion `to_silver` quarantine — downgraded, then hardened.** Original
   pipeline never recomputes content hashes: a post-hash payload tamper and a
   forged `approved:true` submit record reached silver. Gold was never
   altered. The hardened rebuild (hash recompute + chain continuity + stage
   uniqueness) quarantines 4/4 and reproduces gold exactly — but it is a
   Python validator, **not yet wired into `run_cycles.py` or the Rust
   `daf-medallion`**. That wiring is the owed follow-up.
5. **wgpu — inconclusive, unchanged.** No GPU device in the sandbox
   (`/dev/dri` absent, re-checked). Modelled crossovers remain
   UNCALIBRATED_MODELLED.
6. **Corpus learner — still parked, now with a number.** `provenance.source`
   alone separates TP from FP at accuracy 1.000 (n=263 core). A learner would
   learn provenance, not semantics. Vendor-settled negatives remain
   15 raw / 14 deduped vs ~50 needed; the provenance-blind split (train 240 /
   test 85, group leakage 0) defines the evaluation but cannot manufacture
   the missing settlements.

## Corrections to earlier records found during replication

- The unified-DAG pack's own README records a **5/5** bypass battery, not
  7/7 as later briefs stated. Lane D reported the pack's own numbers.
- Directus policy classifier: "113 deduped records" is harvest-level
  (including 2 withdrawn); `dataset.jsonl` is 112 rows.
- Lane B's boosting replication is pattern-level (stdlib depth-1 stumps),
  not the original numpy HistGBDT — labelled as such in its README.
- Lane A: original EKF means (0.31°/1.85°) are fixture-specific; the
  direction and gap confirmed under harsher conditions (quat mean 0.3684°,
  Euler bimodal with worst trial 123.9°).

## Competitive position (evidence-based only)

- **vs MITRE Caldera:** Caldera remains the emulation engine (execution
  breadth, technique library, maturity) — no Caldera instance was run, so no
  comparative performance claim is made. What was proven here is mitred's
  side of the boundary: adapter refusals (destructive ability, out-of-scope
  target), candidate-never-finding promotion gates, and rerouting-aware
  defence analysis that Caldera does not attempt. Caldera proves a technique
  ran; mitred's validated machinery proves what it means and what survives
  scrutiny.
- **vs standard EKF/Kalman practice:** quaternion error-state EKF is standard
  aerospace practice; no novel maths is claimed. The validated contribution
  is integration — frame alignment feeding canonicalisation with a
  fail-closed residual gate (Lane A extension), and IR replay frames that
  survive the gimbal point (Lane D/A fixtures).
- **vs plain vector search:** plain nearest-neighbour had MRR 0.2672 where
  quaternion-aligned retrieval held 0.992–1.000 under drift (Lane A fixture
  scope); QKV fold-in-place canonicalisation beat naive cache rewrite 8× on
  bytes touched with per-head gating (Lane B fixture scope). Both are
  fixture-scope results, not production benchmarks.
- **vs incumbent IR/forensics tooling:** no incumbent was run head-to-head;
  no comparative claim. Mitred's differentiated, test-backed properties are
  the ones incumbents do not combine: signed receipt chains with human gates
  that cannot waive missing preservation, counterfactual containment labelled
  not-a-fact, Swiss-cheese leverage ranking that follows the causal graph
  (verified on a differently-shaped fixture), and board views with zero
  technique names.

## What this does not change

- All lanes remain **prototype-package scope**. No Rust wiring of the new
  extensions (gated alignment, hardened medallion rebuild, TCR, per-head
  QKV gating, parallel thresholds) has been done; that is January work
  behind the P0 consolidation (one tip + green full gate per repo).
- Calibration is synthetic everywhere it appears; no quantity in this pack
  is board-grade.
- Human gates untouched: nothing pushed, merged, published or sent.

## Files

- Lane packs: `lane-a-quaternion-ekf/`, `lane-b-qkv-matchalgorithm/`,
  `lane-c-sharpe-parallel/`, `lane-d-dag-ir-caldera/`,
  `lane-e-medallion-x402-corpus/` — each with README, validation source,
  evidence and `win_loss.jsonl`.
- Merged ledger: `win_loss_ledger_merged.jsonl` — 40 entries,
  `suppression_allowed:false` on every entry (verified programmatically).
