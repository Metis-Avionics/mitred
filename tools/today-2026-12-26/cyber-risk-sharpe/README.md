# Cyber Risk Sharpe (BCRS / CRRR) — prototype — 2026-12-26

Plain verdict: **build it as a companion metric, never a headline alone.**
The toothpick's core move is right — repurpose Sharpe's structure, don't
compare a dimensionless ratio with a currency ALE — and both proposed
measures work on Monte Carlo loss distributions. But BCRS as specified is
blind to the organisation's own tail, measured below. Ship the trio:
BCRS (comparability) + tail-adjusted variant (own-tail honesty) + CVaR,
with CRRR for interventions and spend efficiency beside it. Every number
here is `UNCALIBRATED_SYNTHETIC`; sector references are invented fixtures,
not empirical distributions. Local only, nothing pushed.

## Definitions implemented

- **BCRS** = (ALE_reference − ALE_org) / σ_reference. Reference-sd
  denominator keeps cross-org comparability within a sector/size cell.
- **BCRS tail-adjusted** (added): (ALE_ref − ALE_org) / (CVaR95_org − ALE_org).
  Sortino-flavoured; denominator is the org's own tail excess.
- **CRRR** = E[ΔL] / σ_ΔL on **paired** simulations (common random numbers:
  same event counts, shocks, severity draws; intervention thins/scales).
  Unpaired deltas would mostly measure sampling noise. σ floor at 1% of
  baseline σ prevents gaming (below).
- **Spend efficiency** = ΔALE per € and payback years — the executive
  question ("converting spend into risk reduction") needs this beside CRRR,
  because CRRR alone rewards consistency, not size.
- Distributions: Poisson frequency × lognormal severity × common-shock
  dependency factor, antithetic severity pairs, seeded/deterministic.
  ALE, σ, VaR/CVaR 95/99, MC standard error per quantity.

## Measured (200k paths unless stated, synthetic)

**Same-ALE trap, exactly as the toothpick warned — and BCRS falls in it:**
frequent-small ALE €1.440m vs rare-catastrophic €1.424m (within 1.2%).
BCRS 0.289 vs 0.294 — indistinguishable. CVaR99 €2.77m vs €54.2m (19.5×).
Tail-adjusted BCRS separates them: **1.044 vs 0.055**. Conclusion: BCRS
must never be reported without CVaR or the tail-adjusted variant; a board
shown BCRS alone would rate the catastrophic org equal-best.

**Sector reference matters, sign-flipping:** same finance org scores
BCRS +0.334 against the finance reference, −0.618 against retail.
Reference selection is therefore a governance decision (sector × size ×
criticality), auditable and fixed ex ante — otherwise it's score shopping.
Unknown sector / unbuilt size band refuse rather than borrow a reference.

**CRRR discriminates intervention quality:** consistent intervention
ΔALE €1.397m, CRRR **0.583**, P(reduction) 0.886, €1.75 ΔALE/€ spend,
payback 0.57y. Volatile intervention (fewer but fatter events) ΔALE
€0.234m, CRRR **0.042**, P 0.579, payback 3.42y, and its CVaR99 more than
doubles (€23.6m → €50.0m) despite lower ALE — CRRR + CVaR together catch
what ALE alone would sell as an improvement.

**Gaming check:** a deterministic €1,000 reduction has σ_ΔL = 0, so raw
CRRR is unbounded — a vendor could top the league with trivial certain
savings. The 1%-of-baseline σ floor caps it at 0.029 and flags
`sd_floor_applied`. Floor level is a policy choice, recorded, not hidden.

**Convergence:** ALE MC relative SE 1.35% at 10k paths, 0.45% at 100k,
0.14% at 1M. Ratios inherit this; report intervals, and note tail
quantities converge far slower than the mean — CVaR99 at 200k paths rests
on ~2,000 tail paths. Million-path escalation (existing mitred rule) is
the right default before board use.

## Critique / limits

- Sharpe's denominator is volatility of *returns*; here σ of *losses* is
  dominated by severity tail shape, so BCRS mostly encodes "how lognormal
  is your sector", not management quality. The tail-adjusted variant and
  CRRR are the more decision-relevant members.
- Reference distributions are the whole game and are currently invented.
  Real ones need sector loss data (insurance/claims, incident corpora)
  with provenance per quantity; until then calibration stays
  UNCALIBRATED and cross-org ranking is illustrative only.
- Dependency is a single common-shock factor; hypergraph coupling
  (mitred's centre) should generate the dependency structure, with EKF
  frame features as covariates — design-next, not built.
- Frequency/severity independence, stationary threat, no control-decay
  or attacker adaptation. Poisson normal-approx above λ=60 labelled.
- No Rust wiring into economic-prv/mitred quantify lane yet; Python
  stdlib prototype, tests **8/8 prototype-package scope**.

## Recommendation

Adopt into the quantification suite as: ALE + interval, BCRS,
tail-adjusted BCRS, CRRR (paired, floored), ΔALE/€, VaR/CVaR — one
panel, per-quantity calibration, sector reference named and versioned.
January: empirical reference distributions or honest refusal, hypergraph
dependency, Rust port into the quantify job, million-path default.

Files: `src/cyber_sharpe.py`, `src/benchmark.py`, `tests/`, `evidence/run.json`.
