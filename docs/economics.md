# Economics — the Almgren-Chriss governor, BSM valuations, DCF/NPV,
three-statement effects, compliance matrices, C-suite summary

This module turns a quantified cyber risk into a **timed, priced
business decision**: when to mitigate a supply-chain risk, what that
is worth in money, and what it does to the accounts — so C-suite
executives can manage supply-chain risk end to end and know the best
time to act.

Status: SCAFFOLD — method and shapes only, with two parts real.
`crates/mitred-economics` defines the input/output types; every
function returns the scaffold error. The market tables
(`MARKET_ROLLOUT_ORDER`, `ROLLOUT_MARKETS`) and the PCI DSS v4.0.1
reference are **real data** in the crate (verified, see below). No
implementation, no calibration data. The heavy Monte Carlo lives in
the prv Rust engine, see below.

> **Direction note (2026-12-10, completed 2026-12-11):** Leo
> corrected that mitred is meant to be a **Rust** implementation in
> the first place — built on theDAF's framework once theDAF has the
> latest PQC + agentic support and native theSix support, as a
> high-performance pentesting and reporting tool. The Python scaffold
> (including this module) was therefore the **design / prototype
> reference to be ported**, not the product — and the port has now
> landed: this repo IS the Rust workspace (`crates/mitred-economics`,
> edition 2024). The shapes, formulas, mappings and limits
> documented here are the spec the Rust crate implements; the
> Python code lives in git history (docs/prototype.md).

---

## The governor — Almgren-Chriss, repurposed

Almgren-Chriss (2001) is an optimal trade-execution model: given a
position to liquidate over a horizon, it finds the trading trajectory
that minimises expected execution cost plus a risk-aversion-weighted
variance of that cost. The trade-off is market impact (trading fast
moves the price against you) against timing risk (waiting exposes
you to price moves). The efficient frontier is the set of
trajectories trading cost against risk, parameterised by risk
aversion λ.

Mitred repurposes that machinery for cyber risk. The mapping:

| Almgren-Chriss (trading) | Mitred governor (cyber risk) |
|---|---|
| Position to liquidate | Risk exposure to eliminate (one supply-chain risk, FAIR-U ALE distribution) |
| Market impact of trading fast | Mitigation cost / disruption of acting now (emergency change, downtime, supplier renegotiation, diverted engineering) |
| Timing risk (price moves while you wait) | Loss volatility while you wait — the loss event may occur before mitigation, magnitude uncertain (BSM volatility) |
| Permanent impact | Lasting cost of the control (licence, headcount, supplier cost) |
| Temporary impact | Transient disruption of deploying the mitigation (change window, cutover risk) |
| Risk aversion λ | The organisation's risk appetite — how much expected loss it accepts to save mitigation cost |
| Efficient frontier | Cost-vs-risk frontier over mitigation schedules |

The governor returns the schedule on the frontier at the
organisation's λ, plus the frontier itself so the trade-off is
visible, and a plain-language statement of it ("acting now costs X
and avoids Y; waiting saves A and risks B"). Compliance deadlines
(NIS2 measure, GDPR remediation, contract clause, audit finding)
are hard constraints: the governor may not schedule mitigation
after them.

### Limits of the repurposing — stated, not hidden

Almgren-Chriss assumes linear impact, arithmetic Brownian motion,
known and constant volatility, a single asset, and no jumps. Cyber
loss is none of those: it is fat-tailed, jump-driven (one incident
can be the whole loss), correlated across the supply chain, and its
volatility is estimated, not observed. The governor is therefore a
**decision aid** that produces a defensible schedule and an explicit
trade-off — not a proof that the schedule is optimal in the world.
Every output carries its assumptions and input quality alongside it
(same rule as `mitred-quantify`: a point estimate with no distribution
is a defect).

---

## BSM vs FAIR-U — what each computes

**Black-Scholes-Merton** values an option on an underlying under
risk-neutral pricing, assuming lognormal prices and constant
volatility:

```
C = S·N(d1) − K·e^(−rT)·N(d2)
d1 = [ln(S/K) + (r + σ²/2)·T] / (σ·√T)
d2 = d1 − σ·√T
```

Here the "underlying" (S) is the loss exposure, the "strike" (K)
is the mitigation cost, and the "option" is the option to **delay**
mitigation: waiting buys information (the threat may not
materialise, a cheaper control may appear, a deadline may move)
and costs exposure. BSM prices that option — the value of waiting
— and its Greeks say which input the decision is most sensitive to
(delta: sensitivity to exposure; vega: sensitivity to volatility).

**FAIR-U ALE** (from `mitred-quantify`: loss event frequency × loss
magnitude, as a distribution over a year) is the actuarial baseline:
the expected loss if nothing changes.

- Where they agree: both price risk over a horizon, and both need a
  volatility/frequency estimate.
- Where they differ: ALE is frequency-based and empirical; BSM is
  risk-neutral and assumes lognormality, which cyber loss violates.
- Which the governor trusts for what: **ALE for the expected-loss
  baseline; BSM for the value of waiting and for volatility
  sensitivity.** If the two disagree sharply (BSM says waiting is
  cheap while ALE says the expected loss is large), that disagreement
  is reported as a finding — the inputs, not the model, are suspect.

No invented formulas are presented as established fact: the BSM
formula above is the standard formulation; the Almgren-Chriss
adaptation is mitred's, documented in the mapping table above.

---

## The engine — Metis-Avionics/economic-prv

The heavy computation does not live in mitred. `economic-prv` is
the `prv` Rust workspace (MIT, github.com/Metis-Avionics/economic-prv,
workspace version 0.2.1, edition 2024), cloned read-only for
inspection at `~/workspace/metis/economic-prv` (HEAD `e40956a` at
inspection time; do not edit it, do not push to it).

| prv crate | Supplies to mitred |
|---|---|
| `prv-core` | Domain types: `State`, `Regime`, `Observation`, `TimeSeries` — the risk state the governor schedules over |
| `prv-filter` | Extended Kalman Filter (`Ekf::predict` / `update`) — state estimation of the risk state from observations |
| `prv-monte-carlo` | Cholesky Monte Carlo shock simulation (`Simulator::simulate` → `MonteCarloResults`) — the path engine |
| `prv-policy` | Stochastic policy engine (`PolicyEngine::evaluate` → `PolicyDistribution`) — the policy distribution the governor's schedule is compared against |
| `prv-data` | CSV/JSON ingestion, `DataFrame`, observation conversion — the loss/observation data in |
| `prv-evaluation` | Backtesting and metrics (RMSE / MAE / Brier / log-loss) — the engine is scored against reality |
| `prv-geometry`, `prv-cache`, `prv-optimizer` | Supporting: state geometry, caching, optimisation (the trajectory optimisation) |
| `prv-cli` | Spec-and-Go CLI (`spec validate`, `living update`, `session handover`, `status`) |

Pipeline (as demonstrated on faux data in the repo):
`DataLoader → EKF → Simulator → PolicyEngine → Evaluator`.

**What the repo does NOT contain:** the README mentions none of
Almgren-Chriss, Black-Scholes-Merton, FAIR-U, DCF/NPV, or
three-statement models. Those are **new**, built on top of this
engine by this module. Do not claim the repo already contains them.

### PR #9 — the convergence harness (dependency on an OPEN PR)

The convergence machinery mitred needs was bolted on recently in
**PR #9, "Three-session falsifiable PRV research and convergence
harness"** (by RAliane-REBORN, branch
`feat/prv-convergence-shock-falsification`, head `3970707d`, base
master `e40956af`, created 2026-12-01). State: **OPEN — not merged,
mergeable clean**; live counts 133 files changed, 34,932 additions,
645 deletions, 10 commits (the PR body says 53 files / 3,307
additions — that was an earlier state; use the live numbers). The
local inspection clone is checked out on that branch (local branch
`prv-pr9-inspection`, read-only). **Record the merge status with
every use: the dependency is on an open PR, not master.** If the PR
changes or is closed, the integration must be re-verified.

What it adds, by session (verified by reading the branch):

- **Session 1 — research / evidence foundation:** `prv-pipeline`
  contracts for wave fitting, fixed-domain coupled modes, baseline
  comparison, complexity-aware reporting with explicit
  `Inconclusive` outcomes; historical walk-forward replay with
  origin ordering, leakage checks, finite-metric checks,
  policy/source provenance, adversarial CSV fixtures,
  evidence/manifests/source snapshots, OSINT schema surface.
  New crates: `prv-pipeline`, `prv-osint-db`, `prv-assurance`,
  plus an `xtask` runner.
- **Session 2 — convergence + resumability:** streaming Welford
  accumulation (`ConvergenceAccumulator`: count / mean / m2 /
  finite counts / state-time points; `ConvergenceEstimate`: mean,
  variance, standard error, 95% confidence intervals),
  deterministic batch seed derivation, atomic checkpoints, resume
  validation (manifest identity, snapshot, seed, budgets, batch
  size, horizon, implementation version), true antithetic pairs,
  analytic Gaussian control variates (`ControlVariateAccumulator`,
  known mean zero), JSON/Markdown convergence reports.
- **Session 3 — stress-factor coverage + delivery hardening:**
  explicit shock variants for foreign investment, cyber attack,
  trade and pandemic-style disruptions alongside the existing
  demand, supply, investment, geopolitical, fiscal, migration,
  housing and financial factors; versioned pre-commit / pre-push
  githooks gates (fmt, cargo check, clippy, workspace tests).

The PR's falsifiable hypothesis: the pressure-release-valve model
is a classical, quantum-inspired coupled-mode representation; it
counts as supported **only** if it improves fixed out-of-sample
forecasts against preregistered classical baselines after
complexity penalties and leakage checks. The adversarial historical
wave fixture is reported `Inconclusive` — no claim the wave model
works. Numerical convergence, reproducibility, or a successful
simulation does **not** support the economic hypothesis by itself.
(One PR CI note, recorded honestly: the HelixDB CI job was blocked
at the installer by HTTP 403 before project schema execution — an
infrastructure/install failure, not a model result.)

### The CYBER-ATTACK shock factor — the bridge to supply-chain cyber risk

PR #9's `ShockType` enum (`prv-monte-carlo/src/shocks.rs`) has
twelve shock types: Demand, Supply, Investment, Geopolitical,
Fiscal, Migration, Housing, Financial, ForeignInvestment,
**CyberAttack**, Trade, Pandemic. Each `ShockSpec` carries an
amplitude, persistence and autocorrelation and applies a normal
shock to the 8-dimensional state.

`CyberAttack` is the bridge this module uses: it applies a
**one-sided shock** — it raises state component 6 and lowers state
component 3, by the absolute shock magnitude (`state.0[6] +=
shock.abs(); state.0[3] -= shock.abs();`). One-sided because a
cyber attack does not symmetrically help and hurt: it degrades.
The mapping from a mitred supply-chain risk to a `CyberAttack`
shock is explicit: the finding's severity / PoC evidence sets the
amplitude, the threat's persistence sets the persistence, and the
shock is applied to the state dimensions the risk touches (record
which dimensions, and why, per risk — the state-component mapping
is part of the run record, not an assumption hidden in code).
Other shock factors model the knock-on supply-chain effects of the
attack (supply, trade, financial) in the same run, so the
governor prices the *systemic* loss, not just the direct one.

### Falsifiability discipline — adopted for mitred's own economics

The governor's recommendations carry the same honesty as PR #9's
wave model: **a simulated optimum is not a proven optimum.** Every
economics run must carry:

- **Explicit `Inconclusive` outcomes** where the evidence does not
  decide (a run that cannot distinguish two schedules reports
  `Inconclusive`, never a winner).
- **Preregistered baselines** — the classical baseline the governor
  must beat (e.g. "mitigate immediately" and "mitigate at the
  compliance deadline"), recorded **before** the run.
- **Leakage checks** — no future information in the training
  window; walk-forward replay with origin ordering.
- **Finite-metric checks** — no non-finite values in any reported
  metric; a run with non-finite outputs is rejected, not reported.
- **Policy/source provenance** for every input (which policy,
  which source, which version).
- **Complexity penalties** — a more complex governor (more
  parameters, more paths) must beat the baseline by more than the
  penalty to count as supported.

A run that converges and reproduces proves the **computation**,
not the economics. A governor schedule is *supported* only if it
improves fixed out-of-sample forecasts (or realised outcomes)
against the preregistered baselines after complexity penalties
and leakage checks. Until then it is a hypothesis with a
confidence interval, and the C-suite summary must present it that
way.

Version notes recorded at inspection: `prv-monte-carlo` and
`prv-optimizer` are published on crates.io at 0.2.1;
`prv-evaluation` carries its own version 0.2.2; the workspace
depends on `thesix` 0.2 while theSix is now at 0.5.0 — the
integration must verify/pin that dependency before relying on it.

### Integration shape — native crate dependency (`prv-engine` feature)

Mitred is Rust, and so is prv. The engine is wired as a **native
crate dependency** behind the optional `prv-engine` feature
(default off) in `crates/mitred-economics`: `prv-core`,
`prv-filter`, `prv-monte-carlo`, `prv-policy`, `prv-evaluation`,
`prv-optimizer` (crates.io, `=0.2.1` / `prv-evaluation =0.2.2`).
The JSON schema from the Python design remains the contract for
the subprocess bridge (used when mitred invokes a built prv
binary instead, e.g. on bigger hardware) — either way, the engine
version is recorded with every result. The feature is off by
default because prv-* currently pulls `thesix` 0.2 alongside
thesix 0.5.0 (see docs/dependencies.md).

---

## 100M paths per supply-chain risk — scale target

The governor runs **100,000,000 simulated paths per supply-chain
risk**. The design **uses the PR #9 convergence machinery — do not
redesign it**:

- **Streaming Welford accumulation** (`ConvergenceAccumulator` /
  `ConvergenceEstimate` in `prv-monte-carlo/src/convergence.rs`):
  mean, variance, standard error and 95% confidence intervals per
  terminal state, accumulated without storing the paths; finite
  counts and state-time points tracked alongside.
- **Variance reduction:** true antithetic pairs and analytic
  Gaussian control variates (`ControlVariateAccumulator`, known
  mean zero) — fewer paths for the same standard error.
- **Deterministic batch seed derivation** and **atomic
  checkpoints** with resume validation (manifest identity,
  snapshot, seed, budgets, batch size, horizon, implementation
  version) — a 100M-path run is resumable and byte-identical on
  resume.
- **Rayon deterministic execution:** immutable batch results
  computed in parallel, committed in ascending batch order,
  checkpoints published only after contiguous commits. 100M paths
  is PR #9's "operational assurance boundary"; serial execution
  remains available for comparisons; throughput mode is
  diagnostic-only; billion-path execution is deferred (cost
  without a current validation requirement).
- **Sharded by seed** across workers/machines; each shard returns
  only aggregated summaries.
- **Streaming aggregation** — running sums, quantiles via reservoir
  / t-digest-style summaries. Never store all paths: 100M paths ×
  252 steps × 8 bytes is ~200 GB per state variable.
- **Cholesky factorisation once** per correlation matrix (O(d³),
  cheap next to the paths). Cross-risk correlation is modelled
  through the Cholesky factor — risks are NOT independent across a
  supply chain.
- **EKF state update folded into path generation**, not a separate
  pass; **CYBER-ATTACK (and other) shock factors** applied per
  path (see the bridge section above).

**Order-of-magnitude estimate (AN ESTIMATE to be measured, not a
benchmark):** a single GBM/EKF step costs roughly 0.1–1 µs in
optimised Rust; a 252-step (daily, 1-year) path is then ~25–250 µs;
100M paths is ~0.7–7 hours single-threaded, ~1–10 minutes on 64
cores. Target hardware: 32–64+ cores, 64+ GiB RAM, sharded. The
estimate must be replaced by a measured scaling run on target
hardware before anyone quotes a runtime.

**This VM cannot run it.** About 1.5 CPUs and 6 GiB RAM: a 100M-path
run would take many hours and risks OOM. Do not try. The gate is
the **design plus a small-path correctness run** (10k–100k paths,
`small_paths` in config) with convergence checks (mean stable
within tolerance as paths grow) — the 100M-path run is a production
target, verified on target hardware, not a claim made on this
machine. Every `PathResults` records the paths *actually run*,
never the target, as the run.

---

## DCF / NPV engine

The governor's schedule is fed into a discounted cash flow:
mitigation spend and expected loss avoided, period by period
(monthly or quarterly, config), discounted at the **per-market
rate** (`[economics]` — placeholders, calibrate against the
organisation's cost of capital / treasury guidance per market) to
net present value.

Reported per risk and per market: NPV of acting on the schedule
vs doing nothing, NPV of acting now vs waiting, discounted
cashflows per period, payback period (or that it never pays back —
recorded, not hidden), and IRR where defined. A negative NPV is a
result, not a failure: it says the mitigation costs more than the
loss it avoids, and the C-suite summary must say so.

---

## Three-statement model

Pro-forma effects of the risk and of the mitigation on the balance
sheet, the profit & loss statement, and the cashflow forecast,
phased by the governor's schedule. The line items each effect
touches:

| Effect | P&L | Balance sheet | Cashflow |
|---|---|---|---|
| Expected loss (unmitigated) | Provision (expense); incident costs; revenue impact from downtime / churn | Provision liability; retained earnings | Operating outflow when the loss is paid |
| Mitigation spend — opex | Mitigation opex (expense) | Cash; retained earnings | Operating outflow, phased by schedule |
| Mitigation spend — capex | Depreciation (over the asset life) | Capitalised mitigation asset; cash; retained earnings | Investing outflow at purchase |
| Mitigation — ongoing cost | Ongoing opex (licence, headcount, supplier cost) | Cash; retained earnings | Operating outflow per period |
| Loss avoided (mitigated) | Provision released / expense avoided | Provision liability reduced | Operating inflow (loss not paid) |

Shapes only — no invented numbers. Every accounting assumption
(provision recognised when the loss is probable and estimable;
capex vs opex treatment; depreciation life) is recorded in the
`ThreeStatementEffect.notes` and printed with the result. This is
a pro-forma illustration for decision-making, not audited accounts
and not accounting advice.

---

## Compliance matrices

Each mitigation maps to the controls it satisfies, per framework
and per market. Frameworks in scope:

- **NIST 800-53 Rev. 5** — e.g. RA-3 (risk assessment), SI-2
  (flaw remediation), IR-4 (incident handling), SR-2/SR-3 (supply
  chain risk management / controls).
- **ISO/IEC 27001:2022** — Annex A, e.g. A.5.7 (threat
  intelligence), A.5.19–A.5.23 (supplier relationships and ICT
  supply chain), A.8.8 (management of technical vulnerabilities).
- **ISO/IEC 42001:2023** — AI management system: risk assessment
  of AI systems (cl. 6.1), AI system impact assessment.
- **NIST AI RMF 1.0** — GOVERN / MAP / MEASURE / MANAGE
  functions.
- **GDPR** — Art. 5 (principles), Art. 32 (security of
  processing), Art. 33/34 (breach notification), Art. 35 (DPIA).
- **"PCSS DCI" — UNRESOLVED, see below.**

The control IDs above are **illustrative placeholders** — the full
matrix is data to be built and each mapping must be checked
against the actual standard text (`ControlMapping.verified` is
False until then). An unverified mapping is a placeholder, never a
compliance claim. Nothing in the matrix is a legal determination.

### Market matrices — in Leo's rollout order

Which regulation applies where, per control. Built in the rollout
order Leo stated (2026-12-10 23:45) — **UK and Ireland FIRST, then
EU, then EMEA, then NA, then APAC (Singapore and Hong Kong first)**.
UK/IE are populated first; later markets are scaffolded as slots
with status, never invented mappings. The tables live in the crate
(`mitred_economics::ROLLOUT_MARKETS`) as well as here.

**Phase 1 — UK + Ireland (populated).**

- **United Kingdom** — Network and Information Systems Regulations
  2018 (SI 2018/506, in force; operators of essential services and
  relevant digital service providers; banking and financial market
  infrastructure are EXCLUDED from OES scope); Cyber Security and
  Resilience (Network and Information Systems) Bill (introduced 12
  November 2025; final parliamentary stages, December 2026; **not
  yet law** — amends the NIS Regulations, adds managed service
  providers, data centres and designated critical suppliers, 24-hour
  initial / 72-hour full incident reporting); Cyber Essentials
  (NCSC scheme, baseline controls — certification, not proof of NIS
  compliance).
- **Ireland** — NIS2 Directive (EU) 2022/2555, transposition
  pending via the National Cyber Security Bill 2026 (Cabinet
  approval to publish, December 2026; General Scheme 30 August
  2024; not yet enacted as of 2026-12-10; the Commission referred
  Ireland to the Court of Justice on 8 July 2026); NIS1 S.I. No.
  360/2018 still in force until replaced; CER Directive (EU)
  2022/2557 transposed via S.I. 559/2024 (in force 17 October 2024;
  designation due 17 July 2026; designated list not public in
  full); Cyber Fundamentals (CyFun, NCSC-recommended, voluntary).

**Phase 2 — EU (populated).**

- NIS2 Directive (EU) 2022/2555 (in force; Art. 21 risk-management
  measures, Art. 23 incident reporting: 24-hour early warning,
  72-hour notification, final report within one month); CER
  Directive (EU) 2022/2557 (in force; designation by 17 July 2026);
  DORA Regulation (EU) 2022/2554 (in force, applicable from 17
  January 2025; financial entities); GDPR Regulation (EU) 2016/679
  (in force; Art. 32 security of processing, breach notification).

**Phase 3 — wider EMEA (slot).** No frameworks asserted yet.

**Phase 4 — North America (slot).** No frameworks asserted yet.
(Known shape when the phase is verified: no single federal cyber
regime — SEC cyber disclosure rules, state privacy laws such as
CCPA/CPRA, CISA guidance, sectoral rules per industry. The matrix
is per-sector, not copied from NIS2.)

**Phase 5 — APAC (slot; Singapore and Hong Kong first).**
Frameworks named, mappings not yet built:

- **Singapore** — Personal Data Protection Act (PDPA) 2012;
  Cybersecurity Act 2018 (CSA; critical information infrastructure);
  MAS Technology Risk Management Guidelines; MAS Cyber Hygiene
  Notice.
- **Hong Kong** — Personal Data (Privacy) Ordinance (Cap. 486);
  Protection of Critical Infrastructures (Computer Systems)
  Ordinance (Cap. 653, in force 1 January 2026; 12-hour reporting
  for serious incidents, 48-hour for others, written report within
  14 days); HKMA General Principles for Technology Risk
  Management; SFC cybersecurity requirements.

Each mitigation therefore carries: the controls it satisfies, the
frameworks, and the markets where it applies. A control that is
required in EMEA but not in NA is shown as such — the matrix does
not pretend a control is universal.

### PCI DSS v4.0.1 — RESOLVED (was "PCSS DCI", UNRESOLVED)

Leo confirmed (2026-12-10 23:43) that "PCSS DCI" in the original
direction was a typo for **PCI DSS** — Payment Card Industry Data
Security Standard, current version **v4.0.1**, administered by the
PCI Security Standards Council (PCI SSC). The UNRESOLVED marker the
Python prototype carried is resolved here: PCI DSS v4.0.1 is the
confirmed reference, recorded in the crate
(`mitred_economics::PCI_DSS_REQUIREMENTS`,
`PCI_DSS_RELEVANT_SUBREQUIREMENTS`).

The 12 principal requirements: 1. Install and maintain network
security controls; 2. Apply secure configurations to all system
components; 3. Protect stored account data; 4. Protect cardholder
data with strong cryptography during transmission over open, public
networks; 5. Protect all systems and networks from malicious
software; 6. Develop and maintain secure systems and software;
7. Restrict access to system components and cardholder data by
business need to know; 8. Identify users and authenticate access to
system components; 9. Restrict physical access to cardholder data;
10. Log and monitor all access to system components and cardholder
data; 11. Test security of systems and networks regularly;
12. Support information security with organizational policies and
programs.

Sub-requirements most relevant to a pentest / supply-chain
engagement (verified against the standard text, 2026-12-10):
3.3.1 (no retention of sensitive authentication data after
authorization), 3.4.1 (mask PAN when displayed), 3.5.1 (stored PAN
unreadable), 4.2.1 (strong cryptography + trusted certificates),
6.3.3 (critical patches within one month), 6.4.2 (protect
public-facing web applications), 6.4.3 (payment page scripts),
8.4.2 (MFA into the CDE), 8.3.6 (12-character passwords), 11.6.1
(payment page tamper detection), 12.3.1 (targeted risk analyses).

PCI DSS is relevant to the OSINT list in one place: entities in the
banking / financial market infrastructure sectors, and any entity
that stores, processes, or transmits cardholder data, will commonly
be in PCI DSS scope. Mitred does **not** determine PCI DSS scope;
it flags the sector overlap and records it as a candidate
obligation for the entity's compliance team to confirm.

---

## C-suite output

The executive summary per supply-chain risk (`ExecutiveSummary`
in `crates/mitred-economics`): the risk in money (expected loss +
P95, with input quality), the optimal mitigation timing from the
governor, the NPV, the three-statement effects in one line each,
and the controls satisfied per market — plus a recommendation
("mitigate in window X", "accept and monitor", "transfer") with
the timing rationale in plain language.

It lands in REPORT.md §10 and in `findings.json` per risk (see
docs/report-template.md). Pipeline position: `economics` runs
after `quantify` (the risk case feeds the governor) and before
`teams` / `report` (the executive summary feeds the report).

---

## Inputs and outputs (summary)

Inputs (`GovernorInputs`): the FAIR-U `RiskCase` from `mitred-quantify`,
the BSM valuation, the mitigation cost curve, compliance
deadlines, risk aversion λ, horizon, path count, markets.
Outputs (`GovernorSchedule` + `NpvResult` +
`ThreeStatementEffect` + `ComplianceMatrix` + `ExecutiveSummary`):
optimal window/schedule, cost-vs-risk frontier, NPV, pro-forma
statements, control matrix, C-suite summary — each with its
assumptions and input quality attached.

## Config

`mitred.toml` `[economics]`: currency, per-market discount rates
(placeholders), `paths` (100M production target) and `small_paths`
(correctness run), seed, risk-aversion λ and horizon (placeholders),
risk-free rate, periods per year; `[economics.engine]`: prv binary
path and expected version. Every default is documented in the
config file; placeholders are marked as placeholders.

## Honest limits

- **The governor is a decision aid, not an oracle.** Its
  assumptions (linear impact, no jumps, estimated volatility) do
  not hold for cyber loss; the schedule is defensible, not proven
  optimal. The frontier and the assumptions must be shown with
  every schedule. Adopted from PR #9: a simulated optimum is not
  a proven optimum — the schedule is *supported* only if it beats
  preregistered baselines out-of-sample after complexity penalties
  and leakage checks; otherwise the run reports `Inconclusive`.
- **The convergence dependency is on an open PR, not master.**
  PR #9 is OPEN and unmerged; if it changes or closes, the
  integration must be re-verified. The merge status is recorded
  with every run.
- **BSM assumes lognormality; cyber loss is fat-tailed.** The BSM
  valuation is a lens on the value of waiting, not a price of the
  risk. ALE is the baseline.
- **100M paths is a production target, not a local run.** The
  small-path correctness run is the gate on this machine; the
  scaling claim is verified on target hardware or not at all.
- **Discount rates, λ, and cost curves are placeholders** until
  calibrated against the organisation's treasury guidance, risk
  appetite statement, and measured mitigation costs.
- **Compliance mappings are unverified placeholders** until
  checked against the standard texts — except the Phase 1/2
  framework tables and PCI DSS v4.0.1, which are verified (see
  above). Nothing here is legal or accounting advice.

## Power-of-Ten notes (the mitred convention, ECONOMIC-GATES wave)

App code in this wave passes the POT checker (`theDAF/scripts/power_of_ten_rust.py`,
run over the wave's delta by invoking its `check_file` per file — see
class 6) with rules 2/3/4 clean and zero unwraps in application paths.
The checker is heuristic; these are the **known false-positive classes**
this wave accepts rather than "fixes" — the acceptance is per-class
mechanical, never discretionary:

1. **Rule 7 `.expect()` inside inline `#[cfg(test)]` modules** — the
   checker only exempts `/tests/`-path and `*_test.rs` files, so unit
   tests embedded as `#[cfg(test)] mod tests` are reported as
   application code. Every flagged `.expect()` in this delta sits in a
   test module.
2. **Rule 1 `unsafe` on `#![forbid(unsafe_code)]` lines** — the checker
   greps the substring "unsafe" on non-comment lines; the lint attribute
   itself (which *forbids* unsafe) trips it. Mitred sources are
   `forbid(unsafe_code)` end to end.
3. **Rule 5 assertion density on trivial accessors and serde-default
   constructors** — one-line `&'static`-table getters (e.g.
   `singapore_frameworks`), field accessors, and the `default_*` config
   constructors carry no meaningful invariant to assert. The density
   rule holds on the functions with bodies that compute (the parse
   loops, the pricing core, the scheduler, the report builders, the
   seeded RNG).
4. **Rule 4 on pre-existing `crates/mitred/src/main.rs` functions**
   (`run`, `run_ingest_findings`) — recorded debt from the earlier
   waves the CLI dispatcher grew from, not this wave's delta; paying
   it is a dedicated CLI-split wave, named here as the payer.
5. **The checker's `main()` ignores its argv** (it always scans
   `theDAF/crates`) — running it "on mitred" requires invoking its
   `check_file` per delta file; violations it prints for DAF crates
   that way are the DAF waves' recorded debt, not mitred's.
6. **`assert!` as a load-bearing invariant (rule 5's own intent)** —
   the seeded-RNG range checks, the sinh-ratio/exponent bounds, and
   the cents-exact sum asserts are runtime contracts on data paths,
   not test scaffolding; iterator chains (`for k in 1..=n`,
   `for _ in 0..cfg.batch_size`) are bounded by validated parameters,
   which is rule 2's "provable bound" made literal.

The same pass applies the rule-2/3/4 letter inside tests too (no
`Box::leak` test scaffolding, bounded loops).

## Status

**MITRED-ECON wave (2026-12-15) — ECONOMIC GATES IMPLEMENTED.**

The crates/mitred-economics module is real end to end on the small-path
convention machine (`[economics] small_paths`):

- **CVSS correlation** (`src/cvss.rs`): NVD CVE API 2.0-shaped ingestion of
  the embedded sample fixture (`data/samples/nvd-sample.json` — authored,
  provenance header, v3.1 + v4 metric rows); CVSS v3.1 base/temporal/
  environmental + v4.0 severity model with the FIRST qualitative scales as
  machine-checked constants; correlation onto the ontology catalog's
  weakness nodes with the CAPEC↔CWE↔CVE crosswalk the ingest types carry —
  CVE → CWE (NVD configurations) → weakness node → CAPEC patterns;
  unresolvable CVEs land in `unresolved`, never dropped silently. The
  live-feed retrieval half stays the documented follow-up.
- **Loss quantification** (`src/montecarlo.rs`, `src/loss.rs`): the native
  convergence harness (see the reuse decision below) → loss-exceedance
  curves per surface (mean/SE, P50/90/95/99, exceedance at asset
  thresholds, method-of-moments lognormal fit), the ALE ≤ asset-value
  sanity gate.
- **BSM/Black-76** (`src/bsm.rs`): a pricing analogy with CONTRACTED
  assumptions (`PricingAssumptions` is a required parameter — model,
  horizon `quarter`, disclosed risk-free proxy from
  `[contracts.economics]`; an undisclosed proxy is a typed refusal).
  Proptest invariants: premium monotone in volatility and in time;
  zero-vol collapses deterministically to the discounted forward
  intrinsic; overflow hardening (|r·t| ≥ 700 and non-finite outputs are
  typed refusals). BSM is never presented as a hedge instrument — the ALE
  stays the baseline; a sharp BSM-vs-ALE disagreement is an input finding.
- **Almgren-Chriss** (`src/ac.rs`): temporary impact → disruption η(Δx)²
  (η constructed so full front-loading costs exactly the tenant's cutover
  cost); the permanent-impact analog → exposure accrual σ·x (σ = the
  daily loss-event hazard, LEF/365). The classic closed form in its
  exponent-stable arrangement (κ = √(λσ²/η); λ = 0 degrades to linear).
  Hard deadline constraints: the binding window from the tenant's
  schedule-binding row (NIS2 Art. 23 final report, 720 h = 30 days) and
  the front-load clock (the earliest fixed-hour notice among the
  applicable regimes — NIS2's 24 h early warning must state containment
  measures) — an unfulfillable clock is a typed `impossible deadline`
  refusal. Every schedule carries its preregistered baselines (A:
  mitigate immediately; B: mitigate at the deadline) and the honest
  falsifiability verdict (beats both = supported; otherwise
  `inconclusive` — reported as a hypothesis, never a winner).
- **The regulation registry** (`src/deadlines.rs`,
  `fixtures/econ/regulation-deadlines.toml`): the machine-checked
  per-regulation table set — NIS2 (24 h/72 h/1 month), CER, UK NIS,
  GDPR, HIPAA, CCPA/CPRA, FedRAMP, SG PDPA+CSA (3-day), MY PDPA, ID
  PDPL (3×24 h) + VN/TH/PH, DORA — each row: obligation id → deadline
  kind → hours → market tag (EMEA/NA/ASEAN) → source note; provenance
  = living.toml `[[frameworks]]` rows + economics.md market tables.
  The record gate asserts the three markets are covered. NOT LEGAL ADVICE.
- **The GRC tenant** (`src/tenant.rs`, `fixtures/econ/healthcare-dc.toml`):
  a healthcare data-centre operator — NIS2 health sector, CER critical
  entity, ASEAN site under SG PDPA/CSA. Asset register, service
  dependencies, risk appetite + ALE budget, applicable regimes declared
  explicitly. Machine-checked: schema pin, loss inputs bounded inside the
  asset values, dependency resolution, control-id resolution, currency
  consistency.
- **Controls** (`src/controls.rs`): the NIST 800-53 Rev. 5 subset →
  D3FEND defense crosswalk (the ontology bridge), the "execute next"
  priority ranking per surface, each ranking citing the regimes it
  satisfies, tenant-present controls excluded.
- **The report** (`src/report.rs`): `mitred report risk-financial
  --tenant fixtures/econ/healthcare-dc.toml` → deterministic markdown +
  JSON; per surface: severity table → loss curve params → BSM premium +
  implied vol → AC schedule (per-step time/disruption/residual) →
  800-53 controls to execute next → then the deadline calendar and the
  cents-exact cost breakdown. Goldens committed
  (`fixtures/golden/risk-financial-v1.md` + `.json`); two-run byte
  equality asserted at the CLI boundary and in tests.
- **The gates** (`src/gates.rs`): `mitred gate economic` — seven gates,
  each PASS/FAIL with detail: convergence, monotonicity, deadline
  feasibility, ALE ≤ asset, control coverage, registry markets, cost sum.

**REUSE DECISION (prv → native, recorded per the wave brief):** the PR #9
convergence machinery is used *by discipline, not by dependency*: PR #9 is
OPEN (not merged) and the published prv-* crates do not contain it, so
mitred implements the harness natively with the SAME discipline (streaming
Welford, true antithetic pairs with all uniforms mirrored, an analytic
Gaussian control variate with β frozen from the preflight batch,
deterministic splitmix64 batch seeds, atomic checkpoints with
manifest-identity resume validation, finite-metric rejection) — and the
prv integration point stays behind the default-off `prv-engine` feature
for the PR #9 merge. The reuse decision and its status are recorded in
docs/dependencies.md and travel in the module docs of `src/montecarlo.rs`.

Still scaffold: DCF/NPV per market, three-statement effects, the
whole-engagement executive summary (the risk-financial report is this
wave's C-suite view), the 100M-path production run (prv engine, target
hardware), the live NVD fetch half, Phase 3–5 compliance-matrix mappings.
Cross-suite RNG convention: `src/rng.rs` carries the seeded splitmix64
finalizer with a fixed-vector test shared with
`crates/mitred-matchgorithm/src/rng.rs` — any divergence between the two
suites fails a suite loudly.
