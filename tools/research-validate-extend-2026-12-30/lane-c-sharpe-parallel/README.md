# Lane C — Cyber-risk Sharpe (BCRS/CRRR) + Matchgorithm parallel (Rayon/wgpu) — validation & extension — 2026-12-30

Local only. Nothing pushed, merged or published. All quantities
`UNCALIBRATED_SYNTHETIC`, `suppression_allowed=false`. Every number below is
scope-labelled; no number from a sub-scope stands as a whole-pack result.

## Verdicts

| Sub-lane | Verdict |
|---|---|
| BCRS / tail-adjusted BCRS / CRRR panel (original) | **Validated as companion panel, downgraded as a discriminator** — original claims reproduce, but the tail-adjusted variant is *defeated exactly* by a constructed pair (below). Never headline BCRS alone. |
| TCR extension (new third panel member) | **Extended** — separates the adversarial pair 1.00 vs 1.70 (exact scope) where BCRS, tail-adjusted BCRS and CVaR99 all differ by 0.0. |
| Rayon parallel crate (original) | **Validated** — original 7/7 re-run, plus bit-identity re-verified at larger n (7/7 new tests, copied-crate scope). |
| Parallel threshold-policy extension | **Extended** — measured crossover policy added and tested (3/3, copied-crate scope); host-specific. |
| wgpu | **Unproven / modelled only** — no GPU in this sandbox (`/dev/dri` absent, re-checked 2026-12-30). No GPU number in either pack is measured. Killed as a claim, kept as a crossover model. |

## 1. Original suites re-run (2026-12-30)

- **Sharpe:** `pytest` is not installed in this sandbox (`No module named
  pytest`), so the suite was run with its own built-in runner:
  `python3 tests/test_cyber_sharpe.py` in the original pack →
  **8/8 passed, prototype-package scope**. Matches the original claim.
- **Parallel:** cargo was not on `PATH` but present at `~/.cargo/bin`:
  `cargo 1.101.0`, `rustc 1.101.0` (matches the previously verified version).
  `cargo test --release` in the original crate → **7/7 passed,
  prototype-crate scope** (determinism.rs; 3.69 s test time after a 95 s
  release build).

## 2. New validation — Sharpe

Script: `src/validate_sharpe.py` · Evidence: `evidence/sharpe_validation.json`

### (a) Adversarial pair — tail-adjusted BCRS FAILS, exactly
Two constructed 100,000-path loss distributions (segment means forced equal
by construction: 95% body / 4% mid-tail / 1% top-tail):

- **A (concentrated):** body all €1.158m, mid all €5m, top all €20m.
- **B (barbelled):** body half €0 / half €2.316m, mid all €5m, top half
  €6m / half €34m.

Results (exact constructed scope, finance reference from original evidence):

| Quantity | A | B | Rel. diff |
|---|---|---|---|
| ALE | €1,500,000 | €1,500,000 | 0.0 |
| CVaR95 | €8,000,000 | €8,000,000 | 0.0 |
| CVaR99 | €20,000,000 | €20,000,000 | 0.0 |
| BCRS | 0.27249 | 0.27249 | **0.0** |
| Tail-adjusted BCRS | 0.14668 | 0.14668 | **0.0** |
| VaR99 | €20,000,000 | €6,000,000 | 3.33× lower in B |
| CVaR99.9 / max | €20,000,000 | €34,000,000 | **1.70×** |
| σ | €2,005,912 | €2,693,950 | 1.34× |
| Standardised skew | 8.05 | 8.82 | only 1.10× |

So matching ALE + CVaR95 + CVaR99 is sufficient to make the *entire
original panel* identical, while B's deepest tail is 1.7× A's. Note the
honest nuance: plain standardised skew would **not** have rescued the panel
(only 1.10× apart — B's larger σ offsets its larger third moment), which is
why the extension is a tail-depth ratio, not a skew stat.
Robustness: with seeded 5% multiplicative lognormal jitter, tail-adjusted
BCRS still differs by only **0.12%** between A and B, while TCR (below)
differs 1.09 vs 1.82.

### (b) Reference-flip quantification
BCRS sign = sign(ref ALE − org ALE); the reference σ scales magnitude only.

- Named sectors (original evidence ALEs; org ALE €1,281,535): signs are
  retail **−**, healthcare +, finance +, energy + → **25% negative** across
  the 4 named references; **50% of reference pairs (3/6) disagree on sign**
  for this org.
- Random-reference ensemble (analytic parameter draw, not simulated paths;
  2,000 trials, sector uniform, ALE jittered lognormal σ=0.30): BCRS
  positive in **69.6%**, negative in **30.4%**; two independently drawn
  references disagree on sign with probability **0.423**.
- Conclusion unchanged and now quantified: reference selection is the
  dominant governance risk for BCRS sign. A fixed ex-ante registry
  (sector × size × criticality, versioned) remains the required control —
  recorded here as a recommendation, not built, because the adversarial
  failure above was judged the bigger defect for this lane's one extension.

### (c) Negative control — passes, with a method correction
Distributional metrics are permutation-invariant, so shuffling one
portfolio's own samples destroys nothing by construction. The valid control
pools both portfolios, shuffles, and re-splits: on the jittered A+B pool the
two halves differ by **1.5%** in tail-adjusted BCRS and **2.2%** in TCR
(evidence JSON, negative-control scope) — the separation is destroyed, as
required. First attempt with the exact discrete atoms failed artefactually:
the original `cvar()` rule (tail = samples ≥ quantile) is tie-sensitive on
point masses and the halves diverged (CVaR95 €7.92m vs €3.30m). That is a
real discreteness limit of the original CVaR implementation, recorded, not
hidden.

## 3. Extension — Sharpe: Tail Concentration Ratio (TCR)

`src/panel_extension.py`, tests `tests/test_panel_extension.py` → **4/4
passed, extension scope**.

- **TCR = CVaR99.9 / CVaR99.** A: **1.00**, B: **1.70** (exact scope);
  jittered: 1.09 vs 1.82. Flag threshold 1.25 is an uncalibrated policy
  choice, recorded in code.
- Panel v2 recommendation: ALE + interval, BCRS, tail-adjusted BCRS,
  CVaR95/99, **TCR**, CRRR (paired, floored), ΔALE/€ — per-quantity
  calibration, reference named and versioned.
- Limit: CVaR99.9 at 100k paths rests on ~100 tail paths (200k → ~200);
  TCR must carry its path count and escalate to 1M paths before board use.

## 4. New validation — Parallel

Copied crate: `parallel_crate/` (original untouched except its own test run).

- **Larger-n determinism** (`tests/larger_determinism.rs`, **7/7 passed,
  copied-crate scope**): EKF bit-identical at n=200,000 and n=1,000,000;
  softmax train at 200,000/20 epochs; softmax probs at 200,000; boosting at
  50,000/50 rounds; MC at 2,000,000 paths; selection at 140 pools — every
  case serial == Rayon by exact equality (not tolerance), verified here,
  not taken from the original pack.
- Full copied-crate suite after the extension: **17/17 passed**
  (7 original + 7 larger-determinism + 3 threshold-policy), release profile.
- **wgpu status: modelled only, unproven.** `/dev/dri` absent on this host;
  no shader was run; the original corrected-model ratios (~7–85× on
  map/dense stages) remain `UNCALIBRATED_MODELLED` crossover indications.
  The real bar stays a wgpu run against the CPU oracle on a GPU host.

## 5. Extension — Parallel: size-threshold policy

Measured by `parallel_crate/src/bin/threshold_bench.rs` (median of reps,
this host: 4 vCPU shared, load 0.76–2.39 during the run — timings
contention-labelled, evidence `evidence/threshold_bench.txt`). Bit-identity
asserted on every bench row.

| Stage | Rayon loses | Rayon wins | Policy threshold |
|---|---|---|---|
| EKF features | n≤4,000: 0.50–0.92× | n≥8,000: 1.10–1.65× | **n ≥ 8,000** |
| MC robustness | 8,192 paths: 0.88×; 16,384: 0.19× (only 2 chunks) | ≥32,768 paths: 1.22–4.25× | **paths ≥ 32,768** (= 4 chunks of 8,192, one per thread) |
| Softmax GD, 10 epochs | n≤50,000: 0.64–0.98× | n=200,000: 1.19× | **n ≥ 200,000** |

Implemented as `parallel_recommended(Stage, n)` in the copied crate's
`lib.rs`; tests `tests/threshold_policy.rs` **3/3 passed, copied-crate
scope**, including that policy dispatch is bit-identical to serial on both
sides of each threshold. Caveats: speedups on this contended host are
weaker and noisier than the original pack's run (e.g. EKF at 200k: 1.65×
here; the anomalous MC 16,384 row is kept in the evidence, not smoothed);
thresholds are host-specific and must be re-measured on target hardware
(Kali) before wiring into mitred.

## 6. Limits & competitive note

- Everything here is **synthetic and uncalibrated**: sector references are
  invented fixtures, the adversarial pair is a constructed counterexample
  (valid as a distribution, not an empirical portfolio), and the random-
  reference ensemble is an analytic draw with an assumed jitter σ=0.30.
  No cross-org ranking from this lane is evidence about any real org.
- **Never headline BCRS alone** — this lane adds a second, independent
  reason: even BCRS + tail-adjusted BCRS + CVaR99 together can be made
  exactly equal for portfolios whose deepest tail differs 1.7×.
- **vs plain FAIR ALE reporting:** FAIR-style ALE + VaR/CVaR reporting
  already contains most of the decision content and none of the reference-
  governance risk; the Sharpe panel earns its place only as a *companion*
  — cross-org comparability (BCRS), intervention consistency (CRRR,
  paired), spend efficiency (ΔALE/€) — and now only with TCR added, a
  versioned reference registry, and per-quantity calibration labels. If
  those controls are not in place, plain FAIR ALE + CVaR95/99/99.9 is the
  safer board artefact.

## Files

- `src/validate_sharpe.py`, `src/panel_extension.py`
- `tests/test_panel_extension.py` (4/4, extension scope)
- `parallel_crate/` — copied crate + `tests/larger_determinism.rs` (7/7),
  `tests/threshold_policy.rs` (3/3), `src/bin/threshold_bench.rs`,
  policy in `src/lib.rs` (appended section only)
- `evidence/sharpe_validation.json`, `evidence/threshold_bench.txt`
- `win_loss.jsonl`
