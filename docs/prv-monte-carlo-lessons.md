# Lessons from economic-prv PR #9 / PR #5 for BSM + Almgren–Chriss

Leo direction (2026-12-18 01:41, performance addendum 01:45): the
Monte Carlo engine in `Metis-Avionics/economic-prv` — PR #9
(convergence + shock falsification, merged `460b5ba`) and PR #5
(CVaR + constrained trajectory optimizer, merged `b973f00`) — is
"above and beyond"; it should change how BSM and Almgren–Chriss
work together for true understanding of real data. Read-only
inspection at clone HEAD `b319c80` (source + git log/show; nothing
built or modified there), against `mitred-economics/src/{bsm,ac,
montecarlo}.rs`, `docs/self-calibration.md` and
`docs/board-timeline.md` (read-only). Built from it:
`crates/mitred-mc/` (standalone, own `[workspace]`, plain data).

The one-sentence lesson: **a point price and a point schedule are
assertions; a distribution over seeded paths, compared against
preregistered baselines, with convergence evidence and calibration
state attached, is an argument.** PR #9's own boundary is kept
verbatim in spirit: convergence validates computation, not the
economics.

## What PR #9 / PR #5 actually do (evidence)

### Convergence harness (PR #9, `e008d33`, hardened `1d72a99`)

- `crates/monte_carlo/src/convergence.rs` — streaming Welford
  accumulator over an 8-dim state (count/mean/m2 → variance, SE,
  95% CI, finite counts, state-time points), Chan parallel merge
  "in deterministic coordinator order", immutable `BatchResult`
  validated by (batch index, seed) before commit, and
  `derive_batch_seed` (splitmix64 finalizer over manifest seed +
  golden gamma + batch index × stream constant).
- Antithetic pairs are *true* pairs: `simulator.rs`
  `stream_antithetic_pairs` draws `z`, evaluates both `+z` and
  `−z` through the Cholesky factor and every shock (`q`, `−q`),
  and hands the visitor the pair plus the standardised Gaussian
  control. The CLI accumulates three estimators side by side —
  raw, control-variate, antithetic pair-mean
  (`crates/cli/src/main.rs`, `convergence()`).
- Control variate: analytic Gaussian control with known mean zero,
  β estimated from the accumulated sums *in-sample*
  (`ControlVariateAccumulator::estimate`). That β̂ is fitted on the
  same draws it corrects — a small O(1/N) bias mitred's own
  `montecarlo.rs` already improved on by freezing β from a
  discarded calibration batch. Lesson recorded; see closures.
- Resumability: atomic checkpoint (temp file + rename) after each
  contiguous ordered commit; resume validates manifest id,
  snapshot, seed, budgets, batch size, horizon — mismatch is a
  refusal, never a blend of two runs. Report JSON states
  `walk_forward: not_run` and "Numerical convergence does not
  establish macroeconomic causality" in the artifact itself.
- Parallelism contract (`specs/parallelism.toml`, implemented):
  rayon computes immutable batch results, commits strictly by
  ascending batch index, checkpoints only after contiguous
  commits; `execution=serial` override; `execution=throughput` is
  **diagnostic-only and cannot be assurance evidence**; assurance
  boundary 100M paths, billion deferred. Assurance gates include
  `parallel-deterministic` and `serial-parallel-equivalence`
  (`xtask/src/main.rs`, `artifacts/assurance-report.md`).

### The 100M artifact — and what it does not prove

`artifacts/100m/report.json` (seed 42, batch 1M paths, horizon 4,
500M state-time points): raw count 100,000,000, mean ≈ 0,
variance ≈ 1; antithetic count **50,000,000** (pair means), mean,
variance and SE all exactly 0; control-variate variance likewise
0. On that fixture (zero-mean Gaussian state, symmetric shocks)
the antithetic pair midpoint is exact by construction, so SE = 0
is plumbing evidence, not convergence evidence for any nonlinear
payoff. Two disciplines follow: (1) raw paths and pair means must
never be conflated in a count — the artifact itself reports both,
and so does `mitred-mc`; (2) a degenerate-exact estimator must not
report infinite effective sample size.

Also noted: the CLI default is `--total-paths 1_000_000_000`,
ten times the stated 100M assurance boundary — defaults that
outrun the evidenced boundary are exactly the failure mode the
harness exists to catch. `mitred-mc` inverts it: small-path
default (8,192), hard cap, over-cap is a typed refusal.

### Performance claim: 7 minutes → 30 seconds — UNVERIFIED in source

Leo reported (01:45, "if I'm not mistaken") that rayon took the
100M-path run from ~7 minutes to ~30 seconds. Checked: **no
timing evidence for that figure exists in the clone.** The three
100M reports (`100m`, `100m-rerun`, `100m-serial-rerun`) carry no
elapsed/throughput fields (they were not run in throughput mode);
`artifacts/assurance-report.md` durations are assurance-*gate*
durations (e.g. `serial-parallel-equivalence` 129,032 ms of gate
execution), not 100M run times; there are no criterion benches.
Hardware, worker count and per-path cost for the reported figure
are unrecorded. Scope of what *is* evidenced: path = one terminal
state after horizon 4 (5 state-time points), 8-dim Gaussian +
shock list from the `ireland-wave-smoke-2026` manifest. The
7 min → 30 s figure is therefore carried as **Leo-reported,
unverified**, and is not repeated as fact anywhere in the code.
What transfers is the mechanism (immutable batches + ordered
commit), which `mitred-mc` implements and measures itself below.

### Shock falsification (PR #9) — and its gaps

Falsification in PR #9 is a *protocol*, not a unit check:
preregistered classical baselines, rolling-origin out-of-sample
scoring with leakage checks, complexity penalties, explicit
`Inconclusive` (`docs/three-session-summary.md`,
`docs/falsifiability-analysis.md`: "Monte Carlo convergence
artifacts are provenance and cannot substitute for held-out
forecast evidence"). `pipeline::fit_and_test_wave` falsifies when
test RMSE ≥ baseline RMSE — beating nothing is falsification, not
a shrug. Gaps found by reading, each a lesson:

- `shocks.rs`: `persistence` and `autocorrelation` are declared on
  every `ShockSpec` and never used in `apply_normal` — parameters
  that do nothing are calibration theatre.
- `CyberAttack`/`Pandemic` shocks apply `|shock|`, so the
  antithetic mirror `−q` produces the *same* displacement: pairing
  silently stops being antithetic for those components.
- `simulator.rs::prepare_cholesky` repairs a non-PSD covariance
  by shifting the diagonal (eigenvalue clipping) until Cholesky
  succeeds — silently changing the asserted correlation.
- `simulate()` stores all paths (`Vec<Vec<State>>`) where the
  streaming entry points exist; median/quantiles sort states by
  component 0 only (a multivariate "quantile" is not defined by
  one coordinate); `tail_risk` is a 95th-percentile point, not a
  tail mean — precisely the mislabel PR #5 was written to kill.

### Evaluation scoring (PR #9) vs tail risk (PR #5)

`evaluation/src/metrics.rs`: RMSE/MAE/Brier/log-loss (log-loss
clamped at 1e-10) — all returning `f64::NAN` on malformed input.
`evaluation/src/tail.rs` (PR #5) is the correction: VaR as type-7
quantile, CVaR/expected-shortfall as tail mean, `CVaR ≥ VaR`
asserted, monotone in α, and **`Result`-shaped**, because every
comparison against NaN is false and a NaN risk number passes
every gate open. `forecasting.rs` rolling-origin evaluation never
lets post-origin data into training (the anti-leakage discipline),
though most model families silently degrade to naive and
`mase` is set equal to `mae` — labels must not outrun arithmetic.

### Constrained trajectory optimizer (PR #5)

`crates/optimizer/`: domain-neutral projected gradient descent,
box + cyclic half-space projection, feasibility *verified after*
projection and checked *before* the convergence verdict (an
infeasible problem can never report `Optimal`), infeasibility
reported with constraint ids and never relaxed, non-convergence
as a state carrying the last iterate, zero-weighted terms exactly
inert, mis-sized gradients rejected (not zip-truncated),
non-finite objectives an error. Deterministic: no RNG, bit-
identical output. The transferable core is the *state discipline*
(Optimal / Infeasible / NonConvergent as data), not the algorithm:
AC's quadratic objective has an exact closed form, and projected
gradient on a *sampled* objective would overfit the seed.

## Transfer table: what moves to BSM+AC, what does not, why

| PR #9/#5 mechanism | Transfers? | How / why not |
|---|---|---|
| Welford streaming, batch seeds, immutable batches, ordered commit | Yes | Engine core of `mitred-mc`; SE from antithetic **pair means** (independent units), batch-mean SE as cross-check |
| Antithetic pairs | Yes | Measured variance reduction on fixture, not assumed; effective paths reported |
| Control variates (in-sample β̂) | Not yet | β̂ fitted on corrected draws is biased; frozen-β form (mitred-economics) is the follow-up. Antithetic + CRN carry this slice |
| Checkpoint/resume | Not yet | Runs here are small (cap 1M paths); resumability earns its complexity at assurance scale, which is closed |
| Cholesky correlated shocks | Yes, hardened | Fail-closed non-PSD refusal; PR #9's diagonal-shift repair rejected — correlation is a calibration claim |
| Shock falsification protocol | Yes, adapted | Signed-direction shock checks on common random numbers + preregistered baselines + `Inconclusive` on CI overlap; held-out scoring stays with mitred-eval/calibrate |
| Brier / log-loss / RMSE | Yes, hardened | Fallible `Result` versions (PR #5 discipline over PR #9's NaN). Brier/log-loss score *probabilities* (exceedance), never a price |
| CVaR / expected shortfall | Yes | Type-7 VaR + tail-mean CVaR on BSM value distribution and AC schedule costs; `CVaR ≥ VaR` tested |
| Trajectory optimizer (PGD) | No (algorithm), Yes (states) | AC closed form is exact for its quadratic; PGD on sampled paths = optimizer's curse. Candidates preregistered, paths only judge. Infeasible/non-converged-as-state discipline kept |
| 100M-path assurance | No | Closed, not run. Degenerate-fixture exactness transfers no assurance to BSM/AC |
| Rayon deterministic-parallel | Yes | Implemented; serial/parallel bit-identical, tested. Throughput diagnostic-only |
| GPU execution | Design only | No GPU in this sandbox (checked below); contract specified, code closed until a device + differential evidence exist |

## What was built: `crates/mitred-mc/`

Standalone crate (own `[workspace]`, not a workspace member),
plain data, edition 2024, `#![forbid(unsafe_code)]`, deps
serde/serde_json + rayon (rayon added under Leo's 01:45
performance direction; it was cached in the sandbox, 1.12.0).
Every Monte Carlo output carries **paths run, seed, convergence
diagnostics, calibration state** — there is no constructor or
serialisation path that omits them (tested on the JSON).

- **Engine** (`run_antithetic` / `run_antithetic_multi`):
  splitmix64, antithetic pairs, Welford streaming, deterministic
  batch seeds, batch diagnostics (SE, relative SE, effective
  paths, batch means + batch SE, 95% CI) and a
  `Converged`/`Inconclusive` verdict against a *stated* relative-
  SE tolerance (≥4 batches required; zero mean ⇒ relative
  criterion undefined ⇒ Inconclusive, never a divide-by-epsilon
  pass). Multi-output form evaluates all outputs on the same
  paths (common random numbers). Rayon-parallel batches with
  ordered reduction; `parallel: false` serial mode is
  bit-identical (tested). Default 8,192 paths; cap
  `MAX_PATHS = 1_000_000`; requesting 100M paths is a typed
  refusal stating the claim is closed.
- **Cholesky** (`cholesky`, `correlate`): known-matrix exact;
  non-PSD, singular (|ρ| = 1) and asymmetric matrices refused,
  never repaired. Sample correlation reproduces stated ρ within
  4 SE (tested).
- **BSM as distribution** (`value_delay_option_distribution`):
  delay-option value repriced per path under correlated
  lognormal vol/hazard parameter uncertainty — mean, quantiles
  (5/25/50/75/95), VaR95/CVaR95. Zero uncertainty collapses onto
  the analytic price exactly; the payoff estimator
  (`estimate_bsm_price_mc`) agrees with analytic within 4 SE
  (canonical S=K=100,T=1,r=0.05,σ=0.2 → 10.4505835722). The mean
  under uncertainty is not the at-mean-parameters price (Jensen);
  reporting the distribution is the point.
- **AC under uncertainty** (`evaluate_ac_schedules`):
  preregistered immediate / linear / AC-optimal / deadline
  schedules priced on common paths of correlated hazard/eta
  uncertainty — expected cost, VaR95/CVaR95, diagnostics each,
  none dropped for losing. Verdict `Supported` only if the best
  schedule's CI separates from the runner-up; overlap ⇒
  `Inconclusive` with the numbers in the reason. Units explicit
  (board-timeline convention, κ = √(λh²/(ηX))); divergence from
  `mitred-economics::ac`'s κ = √(λσ²/η) documented in code.
- **Greeks** (`pathwise_greeks`): delta/vega by central
  bump-and-revalue on common random numbers, SE per Greek,
  analytic Greek alongside for the falsification comparison;
  bump bias stated as excluded from the SE.
- **Shock falsification** (`run_shock_falsification`): vol↑⇒value↑,
  hazard-exposure↑⇒value↑, strike↑⇒value↓, time↑⇒value↑,
  λ↑⇒remaining↓, η↑⇒remaining↑ — on CRN; failure is a recorded
  `Falsified` state. Zero shock falsifies all six (tested): no
  movement is not a pass.
- **Scoring** (`brier_score`, `log_loss`, `rmse`): fallible,
  ε = 1e-15 log-loss clip documented, NaN/out-of-range refused.
- **Calibration**: `mitred-calibrate` state names, worst-first
  combination. A converged run on asserted inputs is still
  `UNCALIBRATED` (tested) — paths never raise calibration.

### Throughput, measured here (diagnostic only, scoped)

`examples/throughput.rs` asserts serial/parallel bit-identity
*before* printing timings. Sandbox scope: 4 threads, AMD EPYC
9D25 host, release build, BSM distribution, 524,288 paths
(8,192 pairs × 32 batches): serial 1.69 s, parallel 0.89 s
(~1.9× on 4 threads; per-path work includes an analytic reprice,
and values are retained for quantiles). This is a diagnostic on
this hardware for this estimator — not an assurance number, not
comparable to the unverified 100M figure, and not extrapolated.

## GPU lane: adopt-vs-build evaluation and design contract

**Sandbox check (2026-12-18): no GPU.** `nvidia-smi` absent, no
`/dev/dri`, no `/dev/nvidia*`; wgpu/cudarc/burn/candle are not in
the local cargo cache. GPU code is therefore **closed** in this
slice — design + closure, no claimed GPU number.

| Option | Licence | Maintenance / shape | Fit |
|---|---|---|---|
| **wgpu compute** (gfx-rs) | MIT OR Apache-2.0 | Firefox/Servo/Deno WebGPU implementation; quarterly releases, each breaking — pin exact version, budget migration. Vulkan/Metal/D3D12/GLES, WGSL shaders | **First choice**: vendor-neutral (Leo's markets include non-NVIDIA estates), safe API, compute-only use is a small surface |
| cudarc | MIT OR Apache-2.0 | Safe CUDA driver bindings; kernels written elsewhere (CUDA C / PTX / NVRTC) | NVIDIA-only; best raw CUDA access if a CUDA estate is ever the target; second backend, not first |
| burn (+ CubeCL) | MIT OR Apache-2.0 | Tracel AI, actively developed, breaking changes expected; CubeCL kernels once → CUDA/ROCm/Metal/Vulkan/WebGPU/CPU; training + inference | The GNN lane (below); heavier than MC needs — do not pull a DL framework in to sum paths |
| candle | MIT OR Apache-2.0 | Hugging Face, inference-focused, CUDA/Metal | Inference serving shape; wrong tool for MC kernels and for training-first GNN work |

**Design contract (determinism non-negotiable):**

1. **Detection + fallback**: probe for a wgpu adapter with compute
   support; absent/failed probe ⇒ rayon CPU path, recorded in the
   run provenance (`backend: cpu-rayon | gpu-wgpu:<adapter>`).
   Detection failure is never an error that blocks a number, and
   never silently a different statistical contract.
2. **Identical statistical contract**: same config, same
   diagnostics fields, same verdict rule, same calibration
   labelling, whichever backend ran. Backend is provenance, not a
   different estimator.
3. **Counter-based RNG**: GPU threads cannot share a sequential
   splitmix stream. Shock for (seed, pair index, dimension) is a
   pure hash function — Philox/Threefry-style counter RNG (or
   splitmix64 finalizer over a counter, which this crate already
   carries) → uniform → normal. Antithetic partner is the same
   counter negated. Any thread, any schedule, same shock: the
   stream is a function of the index, not of execution order.
4. **Deterministic reduction**: per-workgroup partial Welford
   accumulators merged on host in fixed batch order; no float
   atomics (order-nondeterministic). Same device + driver + seed
   ⇒ bit-identical rerun.
5. **Precision honesty**: WGSL compute is f32-first (f64 not
   portable). GPU results therefore agree with CPU *statistically*,
   not bitwise — and that agreement is **measured, never assumed**:
   differential fixtures (E[exp(z)], BSM payoff vs analytic,
   correlated-ρ reproduction, AC schedule costs) run on both
   backends with a preregistered criterion
   |GPU − CPU| ≤ k·√(SE²_GPU + SE²_CPU), k stated before the run.
   Failure ⇒ GPU backend closed for that estimator, CPU number
   stands, falsification recorded.
6. **GNN lane**: the same device-detection/fallback seam serves
   mitred-gnn training/inference — burn/CubeCL if training in
   Rust, wgpu kernels for sparse message-passing inference.
   Scatter-add atomics in GNN aggregation are the determinism
   hazard; deterministic segment reduction or a recorded
   nondeterminism closure is required before any GNN number is
   quoted. A faster irreproducible number is a closure, on GPU
   exactly as on CPU.

## Closures — what is NOT claimed

- **100M-path assurance: CLOSED, not run.** Cap is 1M paths;
  over-cap requests refuse. PR #9's artifact is provenance for
  that engine/fixture only. The 7 min → 30 s figure is
  Leo-reported and unverified in source (above).
- **GPU execution: CLOSED.** No device in sandbox; design
  contract only. No GPU speedup is claimed.
- **Calibration: absent.** No settled-outcome corpus feeds σ,
  hazard, λ or η here; outputs on asserted inputs are
  `UNCALIBRATED` however converged. Real-data understanding needs
  the mitred-calibrate loop + held-out scoring on settled
  findings — paths over asserted parameters quantify *model*
  uncertainty, not the world.
- **Control variates: not implemented** (in-sample β̂ bias;
  frozen-β form is the named follow-up). **Checkpoint/resume:
  not implemented** (small runs; earns complexity at assurance
  scale). **Trajectory optimizer: not ported** (closed form
  exact; sampled-objective optimisation would overfit the seed).
- **Not integrated**: standalone crate; wiring into
  mitred-economics/report/board is the coordinator's decision.
  No push/merge/publish performed.

## Verification (scoped)

`cargo test --manifest-path crates/mitred-mc/Cargo.toml`:
**14 tests passed, 0 failed**, this crate only — no
workspace-wide claim. `cargo clippy --all-targets -- -D warnings`
clean for this crate; `cargo fmt` applied. Named tests:
Cholesky known matrix + non-PSD/singular/asymmetric refusal,
correlated shocks reproduce ρ, antithetic variance reduction
measured (SE and effective paths vs crude), convergence verdict
both ways (+ zero-mean and degenerate-exactness caps),
deterministic same-seed + 100M budget refusal + provenance in
JSON, BSM distribution vs analytic (collapse exact, payoff within
4 SE, tail order), AC comparison inconclusive on CI overlap and
supported when CIs separate, pathwise delta/vega vs analytic
within 4 SE + stated bump allowance, shock falsification passes
and records zero-shock failure, CVaR ≥ VaR hand case + scoring
NaN refusals, calibration worst-wins, serial/parallel
bit-identical equivalence, Welford merge + batch-SE cross-check.
Throughput example measured as scoped above.
