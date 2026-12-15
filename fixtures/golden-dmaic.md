# DMAIC report — finding-rate reduction (synthetic cyber-ops fixture)

- phase: Control · closed: true
- GRC linkage: client grc-client-mitred-self / process grc-process-triage-finding-rate
- honest Black Belt chain: Measure SPC baseline true · MSA PASS true

## Define

- problem: the scanner false-positive rate floods the triage queue (40+/day, ~6/10 judged junk by the analyst)
- goal: cut the false-positive rate by 50% within one quarter without losing a true positive
- in scope: the aggregate scanner ledger (zap/nuclei/sqlmap), the triage verdict process
- out of scope: the scanning tools' own scoring engines (vendor), the ingest pipeline's contract surface
- CTQ root: the triage queue is trustworthy
  - queue volume -> false positives per day (target 20.0000 count/day)
  - detection fidelity -> true-positive retention (target 1.0000 fraction (no loss))
- stakeholder: the analyst (triage owner) in-scope=true
- stakeholder: the scanner pipeline (measurement system) in-scope=true
- stakeholder: the client's SOC (consumer of the readout) in-scope=true
- stakeholder: the vendor's scanner team (out of scope (consulted)) in-scope=false

## Measure

- SPC baseline: I-MR on false positives per day [count/day]
  - center 39.7636, UCL 50.1025, LCL 29.4248, sigma 3.4463
  - violations: 1 point(s) flagged
- MSA: attribute agreement: Fleiss kappa 0.815 (almost perfect) across 3 raters — PASS = true
- MSA PASS (machine-checked): true
- data provenance: deterministic synthetic fixture (splitmix64, seed 42): 30 daily counts; the MSA items are the fixture's 20 verdicts

## Analyze

- Pareto (deterministic sort, cumulative shares):
  - true positives (protect, not noise): 12.0000 (30.0% cumulative)
  - cache-header noise: 11.0000 (57.5% cumulative)
  - version banner noise: 7.0000 (75.0% cumulative)
  - path-normalization noise: 6.0000 (90.0% cumulative)
  - alert duplication: 4.0000 (100.0% cumulative)
- fishbone methods: the scan cadence outruns the allowlist; the suppression rules lack fingerprinting
- fishbone tools: the plugins ship defaults that scan static assets
- fishbone data: the response cache-control headers were never curated
- fishbone people: the analyst verdicts feed back too slowly
- fishbone measurement: the scan posture treats passive as active on shared paths
- fishbone environment: the test instance mirrors production headers
- hypothesis paired t: pre-pilot vs post-batch daily false positives: statistic -105.0613, p 0.000000 (alpha 0.05, reject null = true)
- root cause: the cache-header class is scanner-native noise, not a finding (evidence: the Pareto: the largest noise class, confirmed by the analyst verdicts)
- root cause: the version-banner class fires on every response with a server header (evidence: the fixture counts: 7/day at a stable pattern)

## Improve

- decision criteria: impact x0.4, effort x0.3, risk of lost findings x0.3
  - solution cadence + posture retune: weighted total 3.7500
  - solution analyst-side auto-close: weighted total 3.0500
  - solution fingerprinted suppression rules: weighted total 3.0500
- selected: cadence + posture retune
- pilot design: full factorial 2^3, 2 replicate(s)
  - threshold: effect 4.0070, p 0.000000
  - allowlist: effect 6.0951, p 0.000000
  - cadence: effect 2.2979, p 0.000000
  - threshold*allowlist: effect 1.1467, p 0.000013
- chosen setting: threshold +1 (tighten), allowlist +1 (fingerprint the cache-header class), cadence -1 (half rate on static assets)

## Control

- control false positives per day: p-chart on the daily ledger (post-pilot) -> re-open the OCAP: check the allowlist fingerprints before touching the scanner posture (GRC task grc-task-triage-spcontrol)
- control true-positive retention: daily audit sample of closed findings -> roll back the cadence change for the affected scanner only (GRC task grc-task-tpretention-audit)
- monitoring: attribute chart on false-positive proportion (post-pilot) (0 violations)
- OCAP: on 'any Nelson rule fires on the p-chart' -> freeze the suppression rollout; re-fingerprint; resume only after two clean days
- OCAP: on 'two consecutive daily audits lose a true positive' -> revert the affected cadence change and re-run the pilot DOE branch

## Transition record

- Define -> Measure (charter + CTQ + stakeholders verified)
- Measure -> Analyze (SPC baseline (I-MR chart, 1 violation(s)) + MSA [attribute agreement: Fleiss kappa 0.815 (almost perfect) across 3 raters — PASS = true] verified)
- Analyze -> Improve (Pareto/fishbone/root causes + the honest Black Belt chain re-verified)
- Improve -> Control (solution selection + pilot DOE verified)
