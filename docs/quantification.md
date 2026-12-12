# Quantification — FAIR-style quantified risk per finding

This is the module that turns a finding from a severity label into a
risk case a board and a bounty triage team can both act on. It is
Leo's discipline (Quantitative Cyber Risk Engineer, DeGoyle — an
Irish NIS2 cyber risk management platform), so it is held to that
standard: **a point estimate with no distribution is a defect, and
every number carries its inputs, its confidence and its quality
alongside it.**

Status: METHOD + SAMPLER IMPLEMENTED. `crates/mitred-quantify`
defines the input/output types (`Distribution`, `LossMagnitude`,
`ControlEffect`, `FindingQuantification`, `RiskCase`) and a real,
deterministic Monte Carlo sampler (`run_monte_carlo`, seeded
xorshift64* + Box–Muller, std only — no `rand` dependency) that
draws the distributions, computes expected loss, percentiles, and
residual risk after controls. It is the one piece of this module
that is genuinely implemented rather than a shape, because a Monte
Carlo with no sampler is not a method — it is a promise.

What remains scaffold: the distribution calibration (leaks are
still marked, not measured), the finding → quantification wiring
(the input is an explicit `FindingQuantification` — no automatic
loss estimation), and the report wiring (the risk case is a field
on a finding; `mitred-report` renders it). This document is the
method that governs all three.

---

## Method, in plain language

The method is FAIR (Factor Analysis of Information Risk) in shape:
risk is computed from two factors, each a distribution, combined by
Monte Carlo simulation.

### Loss Event Frequency (LEF)

How often the loss event is expected to occur, per year, given the
threat, the vulnerability, the exposure, and the existing controls.

- **Threat** — the ATT&CK technique / CAPEC pattern (from the threat
  graph): is this something adversaries actually do, and how often?
- **Vulnerability** — the CWE and the PoC: is the weakness real and
  reachable? A proven PoC raises the frequency; an unproven
  assertion does not.
- **Exposure** — asset value and reachability: how much is at stake,
  and how exposed is it?
- **Controls** — what is already in place, and what does it actually
  stop?

LEF is estimated as a **distribution** (e.g. lognormal or triangular
— the real implementation picks the family per input and records
why), with a stated **source** (measured / expert elicitation /
industry data / PoC evidence) and a **confidence level**. An LEF
with no source is not an estimate; it is a guess, and it is labelled
as one.

### Loss Magnitude (LM)

The loss if the event occurs — split into components, so nothing
hides inside a single number:

- **Primary losses** — the direct cost of the event: incident
  response and recovery, asset replacement, downtime.
- **Secondary losses** — what follows from it: regulatory and NIS2
  notification and fines, legal costs, reputational damage,
  customer churn.

Each component is a distribution with a source, same as LEF.

### Monte Carlo

Sample LEF and LM per trial (`runs` trials, fixed `seed` — both from
mitred.toml `[quantification]`), multiply them, and summarise the
resulting loss distribution:

- **Expected loss** — the mean of the simulated distribution.
- **Loss-exceedance percentiles** — P50 / P90 / P95 by default.
- **Distribution summary** — min / max / standard deviation / trial
  count.

The full distribution summary is the output. The mean alone is
never the output.

### Residual risk and risk reduction per control

Re-run the same computation with each mapped control applied — a
D3FEND countermeasure, a fix, a mitigation. The control reduces LEF
(prevents or detects the event) and/or LM (limits the blast radius)
by a stated factor with a stated basis. Reported per control:

- **Residual risk** — expected loss after that control.
- **Risk reduction** — loss avoided by that control.

A control with no stated effect is assumed to have **no effect** —
never a free reduction.

---

## Inputs and outputs per finding

Inputs (`FindingQuantification` in `crates/mitred-quantify`):
finding id, CWE, ATT&CK/CAPEC ids (from the threat graph and the
findings register), asset value / exposure with a source, LEF
distribution, loss-magnitude components, mapped controls with
LEF/LM reduction factors and bases, currency (default EUR).

Outputs (`RiskCase`): expected loss, percentiles, distribution
summary, residual risk per control, risk reduction per control, the
input-quality statement (the worst input quality among the inputs —
it travels with every number), and the list of assumptions the run
made.

### Assumptions (stated, not hidden)

- LEF and LM are treated as **independent** in the first
  implementation unless a correlation is explicitly modelled and
  recorded.
- The simulation seed is fixed and recorded, so a run is
  reproducible.
- Currency is a config default, not a fact.
- Every assumption is printed with the result.

---

## Integration with the findings register and the report

Each finding gets a **risk case** in the report:

- In REPORT.md §7 (purple team — findings register), each row
  carries its risk case: expected loss + percentiles + residual risk
  after remediation, with the input-quality statement.
- In `findings.json`, each finding object carries a `risk_case`
  field with the same numbers (see docs/report-template.md).
- The disclosure module can quote the expected loss and the
  residual risk in the whitehat report — the quantified impact is
  what makes the report persuasive to a vendor and what justifies a
  bounty amount.

Pipeline position: `quantify` runs after `prove` (the PoC supplies
the exploitability evidence that feeds LEF) and before `teams` /
`report` (the risk cases feed the findings register).

---

## NIS2 relevance

Quantified risk supports the risk-management measures in NIS2
Article 21 — risk analysis, incident impact reasoning, and the
evidence trail behind both. A finding expressed as an expected loss
with a distribution and a residual risk after controls is the kind
of evidence a NIS2 compliance case is built from.

This is **supporting evidence, not legal advice**: mitred does not
decide whether an organisation is NIS2-compliant, and its numbers
are only as good as their inputs. Nothing in a mitred report is a
legal determination.

---

## Honest limits

- **Quantification is only as good as its inputs.** Garbage
  frequencies give garbage losses. The module must surface input
  quality and confidence alongside every number, and a risk case
  built on guesses must say so in plain language.
- **Distributions are models, not measurements**, until the inputs
  are measured. Elicited and industry-data inputs are estimates with
  wide uncertainty — the percentiles must show that width, not hide
  it.
- **No calibration data exists yet.** The defaults in mitred.toml
  `[quantification]` (runs, seed, percentiles, default distribution
  families) are placeholders for the first calibration run, marked
  as such — do not present them as measured facts.
- **The module quantifies the findings mitred finds.** It does not
  discover risk on its own, and an unmapped attack path contributes
  no number — the threat-graph coverage gate is what catches that
  gap.

---

## Config

`mitred.toml` `[quantification]`: `currency` (default EUR),
`runs` (Monte Carlo trials per finding), `seed` (fixed, recorded),
`percentiles` (default [50, 90, 95]), `confidence_levels`,
`default_lef_family`, `default_lm_family`. Every default is
documented in the config file; placeholders are marked as
placeholders.

## Status

Sampler implemented; the rest scaffold. Done in the Rust crate:
the seeded Monte Carlo sampler, percentile and distribution
summaries, per-control residual runs. Still needed: calibrated
input elicitation (how LEF/LM distributions are gathered and
recorded), the report / findings.json wiring, and a calibration
run that replaces the placeholder defaults with measured ones.
