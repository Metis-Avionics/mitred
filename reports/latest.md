# mitred — self-dogfood readout (2026-12-16T02:39:04Z)

- event: push @ 37642ba211fbd3a9d2cf68b106a171f6ee4743fbeac7ab07b77e034e2704a875 (mitred analyzes mitred — the interchange is the nine battery crates, the findings ledger is the honest empty row)

---

# MITRE attack-surface report — matchgorithm validated use case

- interchange: mitred.interchange.v1 (39 nodes, 30 edges) — authored fixture — MITRED-CI+LEAN wave self-dogfood (2026-12-15): mitred's own nine battery crates (core, config, scanners, ingest, graph, matchgorithm, gates, economics, report) as surface nodes; the relation rows are the committed dependency truth of Cargo.toml at the fixture's commit; only relations inside the nine-crate slice are modeled (teams/quantify/enumerate/osint ride the later enumerate-walker wave). The real `mitred enumerate` walker regenerates this file from the live tree; until then this is the hand-rated, provisional surface map — tactics/cwes are claims of record, not measurements.
- findings: mitred.findings.v1 (0 findings, 0 tested-by edges) — mitred-scanners findings ingest — mitred.findings/v1 (tool=aggregate, posture=passive, at=2026-12-15T12:00:00Z, target=http://127.0.0.1:8857); observations=0, labelled=0, unlabelled-severity=0, exploit-qualified=0, anchors=0, tested-by kept/dropped=0/1
- catalog: 6 techniques / 6 tactics / 2 mitigations / 2 patterns / 2 weaknesses / 6 defenses
- mapping: assignment cost 8.0000, 0 technique(s) unmapped — matchgorithm mapping (seed 42, stamp 13679457532755275413)

## agent:mitred-cli (heat 0.50, gap rank 1)
- technique: T1059.001 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:DiskEncryption
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1059.001: mitigated, no TESTED_BY evidence

## crate:mitred-config (heat 0.50, gap rank 2)
- technique: T1098 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:MultiFactorAuthentication
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1098: mitigated, no TESTED_BY evidence

## crate:mitred-core (heat 0.50, gap rank 3)
- technique: T1071.001 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:NetworkTrafficAnalysis
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1071.001: mitigated, no TESTED_BY evidence

## crate:mitred-economics (heat 0.00, gap rank 4)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## crate:mitred-gates (heat 0.00, gap rank 5)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## crate:mitred-graph (heat 0.00, gap rank 6)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## crate:mitred-ingest (heat 0.50, gap rank 7)
- technique: T1595.002 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:SoftwareUpdate
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1595.002: mitigated, no TESTED_BY evidence

## crate:mitred-matchgorithm (heat 0.00, gap rank 8)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## crate:mitred-report (heat 0.00, gap rank 9)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## crate:mitred-scanners (heat 0.50, gap rank 10)
- technique: T1110.001 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:CredentialRotation
- defense: d3f:MultiFactorAuthentication
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1110.001: mitigated, no TESTED_BY evidence

## crate:mitred-serve (heat 0.50, gap rank 11)
- technique: T1078 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:MultiFactorAuthentication
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1078: mitigated, no TESTED_BY evidence

## fld:mitred-cli.ingest-options (heat 0.00, gap rank 12)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## fld:mitred-cli.report-options (heat 0.00, gap rank 13)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## fld:mitred-config.toml-loader (heat 0.00, gap rank 14)
- capec: none mapped
- cwe: CWE-20
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## fld:mitred-ingest.stix-parser (heat 0.00, gap rank 15)
- capec: none mapped
- cwe: CWE-502
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## fld:mitred-matchgorithm.rng-assignment (heat 0.00, gap rank 16)
- capec: none mapped
- cwe: CWE-338
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## fld:mitred-scanners.runner-shell (heat 0.00, gap rank 17)
- capec: none mapped
- cwe: CWE-78
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## fld:mitred-serve.fallback (heat 0.00, gap rank 18)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## fld:mitred-serve.findings (heat 0.00, gap rank 19)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## fld:mitred-serve.healthz (heat 0.00, gap rank 20)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## fld:mitred-serve.heat (heat 0.00, gap rank 21)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## fld:mitred-serve.ingest-findings (heat 0.00, gap rank 22)
- capec: none mapped
- cwe: CWE-502
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## fld:mitred-serve.interchange-summary (heat 0.00, gap rank 23)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## pol:self-scan-guardrails (heat 0.00, gap rank 24)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## rel:config-core (heat 0.00, gap rank 25)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## rel:economics-config (heat 0.00, gap rank 26)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## rel:economics-core (heat 0.00, gap rank 27)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## rel:gates-config (heat 0.00, gap rank 28)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## rel:gates-core (heat 0.00, gap rank 29)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## rel:graph-config (heat 0.00, gap rank 30)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## rel:graph-core (heat 0.00, gap rank 31)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## rel:ingest-config (heat 0.00, gap rank 32)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## rel:ingest-core (heat 0.00, gap rank 33)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## rel:matchgorithm-core (heat 0.00, gap rank 34)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## rel:matchgorithm-ingest (heat 0.00, gap rank 35)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## rel:report-core (heat 0.00, gap rank 36)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## rel:report-economics (heat 0.00, gap rank 37)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## rel:scanners-config (heat 0.00, gap rank 38)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## rel:scanners-core (heat 0.00, gap rank 39)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## Coverage honesty (computed)

- techniques in surface: 6
- test-covered: 0
- defense-mitigated: 6
- D3FEND coverage: 100.0% computed (6/6 surface techniques countered by >= 1 defense) — a computed figure, not a claim
- contracts: mitred.heatmap.v1 heatmap vectors, mitred.interchange.v1 interchange, mitred.findings.v1 findings

---

# MITRE risk-financial report — Metis-Avionics mitred — the instrument's own workspace (ECONOMIC-GATES wave)

- tenant: NIS2 sector digital infrastructure — CER critical entity: no — markets: EMEA — currency EUR
- regimes (declared): NIS2, GDPR — binding: NIS2 | Art.23(3) final report | 720 h = 30 days
- front-load clock: 24 h (earliest applicable notice) — schedule horizon: 30 days
- ontology: 6 techniques / 2 weaknesses / 6 defenses / 2 patterns — CVSS correlation: 2 correlated / 2 unresolved
- run of record: seed 42 (splitmix64) — paths 100000 × 2 per surface — convergence tolerance 0.05
- matchgorithm↔economics coupling: 3 tiers, seed 42 (shared splitmix64 pin), second-opinion divergence threshold > 0.2 — 2 findings rows / 1 TESTED_BY edges
- tiering record (k-means fit): Lloyd iterations 1, converged true, inertia 0.000000 — tier order by mean telemetry exposure [0, 1, 2]

- provenance: GRC tenant fixture: Metis-Avionics mitred — the instrument's own workspace (mitred.econ.tenant/v1) — authored fixture — MITRED-CI+LEAN wave self-dogfood (2026-12-15); the mitred workspace priced as its own tenant; loss inputs are calibration placeholders
- provenance: regulation-deadlines.toml (the mitred regulation registry) (mitred.econ.deadlines/v1) — living.toml [[frameworks]] rows (2026-12-15) + docs/economics.md market tables (verified 2026-12-10) — NOT legal advice
- provenance: authored sample for the ECONOMIC-GATES wave (2026-12-15) — NVD CVE API 2.0 response shape; live-feed retrieval is the documented follow-up (docs/economics.md) (NVD CVE API 2.0 shape) — sample data, MIT; NVD and CVSS are NIST/FIRST work — attribution rules per docs/sources.md
- provenance: FIRST CVSS specifications (v3.1 + v4.0) — qualitative scales verified against the FIRST rating tables; scores are NVD/CNA published values
- provenance: mitred-matchgorithm analytics (kmeans/boosting/heatmap) × mitred-economics (AC/BSM) (MATCHGOITHM-AC wave, 2026-12-15) — first-approximation coupling — risk-driven urgency, not a full causal model; the tier feature geometry and severity ladder are the analytics suite's identical code paths

## Surface: ci-pipeline (service, criticality 3) — asset 30000.00 EUR, cutover 5000.00

### severity (CVSS v3.1 + v4.0)

- no correlated CVE lands on this surface (no CWE overlap) — recorded, never invented
- distribution: 0 CVE(s) — mean -0.00 (NONE) median 0.00 max 0.00

### loss curve (quarter, EUR) — ALE ≤ asset gate: PASS

- mean quarterly 1570.41 (SE ±0.96) — ALE annualized 6281.65 — asset 30000.00
- percentiles: P50 1495.95 | P90 1824.98 | P95 1984.85 | P99 2405.24
- exceedance (loss ≥ x): ≥1000: 1.0000, ≥2000: 0.0469, ≥5000: 0.0000, ≥10000: 0.0000
- lognormal fit (method of moments): μln 7.350042 σln 0.134543 (reporting lens — the simulated percentiles stay the curve)
- provenance: FAIR-U loss model (mitred-quantify convention), quarter horizon (mitred.econ/v1) — calibration placeholder — tenant-owned distributions; provenance on every number

### BSM delay option (pricing analogy — declared assumptions)

- S 1570.41 (quarterly expected exposure) | K 5000.00 (cutover) | T 0.0821 y | premium 0.00 (Δ 0.0000, vega 0.0000)
- Black-76 premium 0.00 — implied vol n/a (premium below the zero-vol floor — honest None) (input 0.2691)
- second opinion (matchgorithm GBDT over telemetry exposure): unavailable (no telemetry to price against the MC ALE 1570.41 here) — [UNAVAILABLE], the opinion declines rather than pricing an invented floor
- second opinion n/a — the GBDT telemetry assigns no positive loss here; the opinion declines honestly rather than pricing an invented floor
- assumptions (contracted, not implied): model = BSM/Black-76; horizon = quarter; risk-free proxy = 0.03 (config [economics] risk_free_rate — placeholder pending treasury calibration (disclosed, not implied)); lognormal loss process
- provenance: Black-Scholes-Merton (1973) / Black-76 (1976) pricing analogy (standard formulation) — declared assumptions only — lognormal loss process, quarter horizon, disclosed proxy; a decision lens, never a hedge instrument

### Almgren-Chriss mitigation schedule (horizon 30 days, κ 0.0632)

- urgency multiplier u = 2.00 (derived): derived from the k-means risk tier (tier 0 of 3, rank 0 by mean telemetry exposure) — bounded scaling [0.5, 2]
- matchgorithm tier: cluster 0 (of 3) — rank 0 by mean telemetry exposure
| day | execute | exposure left | disruption | residual loss |
|---|---|---|---|---|
| 1 | 100.80 | 1469.61 | 20.60 | 2.42 |
| 2 | 94.93 | 1374.68 | 18.27 | 2.26 |
| 3 | 89.43 | 1285.25 | 16.21 | 2.11 |
| 4 | 84.29 | 1200.97 | 14.40 | 1.97 |
| 5 | 79.48 | 1121.49 | 12.81 | 1.84 |
| 6 | 75.00 | 1046.49 | 11.40 | 1.72 |
| 7 | 70.81 | 975.68 | 10.17 | 1.60 |
| 8 | 66.91 | 908.77 | 9.08 | 1.49 |
| 9 | 63.27 | 845.50 | 8.12 | 1.39 |
| 10 | 59.89 | 785.60 | 7.27 | 1.29 |
| 11 | 56.75 | 728.85 | 6.53 | 1.20 |
| 12 | 53.83 | 675.02 | 5.88 | 1.11 |
| 13 | 51.13 | 623.88 | 5.30 | 1.03 |
| 14 | 48.64 | 575.25 | 4.80 | 0.95 |
| 15 | 46.34 | 528.91 | 4.35 | 0.87 |
| 16 | 44.22 | 484.68 | 3.96 | 0.80 |
| 17 | 42.28 | 442.40 | 3.62 | 0.73 |
| 18 | 40.51 | 401.89 | 3.33 | 0.66 |
| 19 | 38.91 | 362.98 | 3.07 | 0.60 |
| 20 | 37.46 | 325.52 | 2.84 | 0.54 |
| 21 | 36.15 | 289.37 | 2.65 | 0.48 |
| 22 | 35.00 | 254.38 | 2.48 | 0.42 |
| 23 | 33.98 | 220.40 | 2.34 | 0.36 |
| 24 | 33.10 | 187.30 | 2.22 | 0.31 |
| 25 | 32.35 | 154.95 | 2.12 | 0.25 |
| 26 | 31.73 | 123.22 | 2.04 | 0.20 |
| 27 | 31.23 | 91.99 | 1.98 | 0.15 |
| 28 | 30.87 | 61.12 | 1.93 | 0.10 |
| 29 | 30.62 | 30.50 | 1.90 | 0.05 |
| 30 | 30.50 | 0.00 | 1.89 | 0.00 |

- totals: disruption 193.57 + accrual 28.89 = schedule cost 222.46 — first step inside the 24 h clock: yes
- preregistered baselines: immediate 5000.00 (A), deadline 5077.44 (B) — optimized beats both: yes (supported at this λ on these inputs)

- provenance: Almgren-Chriss (2000, 2001) optimal execution, adapted to cyber mitigation (adaptation per docs/economics.md mapping table) — temporary impact → disruption η(Δx)², permanent analog → exposure accrual σ·x; decision aid on contracted assumptions, baselines preregistered with every schedule

### controls to execute next (NIST 800-53, priority-ranked)

- none: every mapped defense's control is already in force at the tenant

### cost breakdown (cents-exact)

- mitigation disruption: 193.57
- exposure accrual (while executing): 28.89
- surface schedule cost: 222.46 (= disruption + accrual, exact)
- expected-loss reduction (accrual avoided versus holding to the horizon): 48.55

## Surface: ontology-corpus (service, criticality 3) — asset 15000.00 EUR, cutover 2000.00

### severity (CVSS v3.1 + v4.0)

- no correlated CVE lands on this surface (no CWE overlap) — recorded, never invented
- distribution: 0 CVE(s) — mean -0.00 (NONE) median 0.00 max 0.00

### loss curve (quarter, EUR) — ALE ≤ asset gate: PASS

- mean quarterly 829.88 (SE ±0.80) — ALE annualized 3319.53 — asset 15000.00
- percentiles: P50 766.30 | P90 1034.76 | P95 1169.58 | P99 1541.90
- exceedance (loss ≥ x): ≥550: 0.9993, ≥1100: 0.0713, ≥2750: 0.0001, ≥5500: 0.0000
- lognormal fit (method of moments): μln 6.699117 σln 0.210558 (reporting lens — the simulated percentiles stay the curve)
- provenance: FAIR-U loss model (mitred-quantify convention), quarter horizon (mitred.econ/v1) — calibration placeholder — tenant-owned distributions; provenance on every number

### BSM delay option (pricing analogy — declared assumptions)

- S 829.88 (quarterly expected exposure) | K 2000.00 (cutover) | T 0.0821 y | premium 0.00 (Δ 0.0000, vega 0.0000)
- Black-76 premium 0.00 — implied vol n/a (premium below the zero-vol floor — honest None) (input 0.4211)
- second opinion (matchgorithm GBDT over telemetry exposure): unavailable (no telemetry to price against the MC ALE 829.88 here) — [UNAVAILABLE], the opinion declines rather than pricing an invented floor
- second opinion n/a — the GBDT telemetry assigns no positive loss here; the opinion declines honestly rather than pricing an invented floor
- assumptions (contracted, not implied): model = BSM/Black-76; horizon = quarter; risk-free proxy = 0.03 (config [economics] risk_free_rate — placeholder pending treasury calibration (disclosed, not implied)); lognormal loss process
- provenance: Black-Scholes-Merton (1973) / Black-76 (1976) pricing analogy (standard formulation) — declared assumptions only — lognormal loss process, quarter horizon, disclosed proxy; a decision lens, never a hedge instrument

### Almgren-Chriss mitigation schedule (horizon 30 days, κ 0.0264)

- urgency multiplier u = 0.50 (derived): derived from the k-means risk tier (tier 2 of 3, rank 2 by mean telemetry exposure) — bounded scaling [0.5, 2]
- matchgorithm tier: cluster 2 (of 3) — rank 2 by mean telemetry exposure
| day | execute | exposure left | disruption | residual loss |
|---|---|---|---|---|
| 1 | 32.94 | 796.94 | 3.15 | 1.31 |
| 2 | 32.38 | 764.56 | 3.05 | 1.26 |
| 3 | 31.85 | 732.71 | 2.95 | 1.20 |
| 4 | 31.34 | 701.37 | 2.85 | 1.15 |
| 5 | 30.85 | 670.52 | 2.76 | 1.10 |
| 6 | 30.38 | 640.14 | 2.68 | 1.05 |
| 7 | 29.93 | 610.21 | 2.60 | 1.00 |
| 8 | 29.51 | 580.70 | 2.53 | 0.95 |
| 9 | 29.10 | 551.59 | 2.46 | 0.91 |
| 10 | 28.72 | 522.88 | 2.40 | 0.86 |
| 11 | 28.35 | 494.52 | 2.33 | 0.81 |
| 12 | 28.01 | 466.51 | 2.28 | 0.77 |
| 13 | 27.68 | 438.83 | 2.23 | 0.72 |
| 14 | 27.38 | 411.46 | 2.18 | 0.68 |
| 15 | 27.09 | 384.37 | 2.13 | 0.63 |
| 16 | 26.82 | 357.55 | 2.09 | 0.59 |
| 17 | 26.57 | 330.97 | 2.05 | 0.54 |
| 18 | 26.34 | 304.63 | 2.01 | 0.50 |
| 19 | 26.13 | 278.51 | 1.98 | 0.46 |
| 20 | 25.93 | 252.57 | 1.95 | 0.42 |
| 21 | 25.76 | 226.82 | 1.93 | 0.37 |
| 22 | 25.60 | 201.22 | 1.90 | 0.33 |
| 23 | 25.46 | 175.76 | 1.88 | 0.29 |
| 24 | 25.34 | 150.42 | 1.86 | 0.25 |
| 25 | 25.23 | 125.19 | 1.85 | 0.21 |
| 26 | 25.14 | 100.05 | 1.84 | 0.16 |
| 27 | 25.07 | 74.98 | 1.83 | 0.12 |
| 28 | 25.02 | 49.96 | 1.82 | 0.08 |
| 29 | 24.99 | 24.97 | 1.81 | 0.04 |
| 30 | 24.97 | 0.00 | 1.81 | 0.00 |

- totals: disruption 67.19 + accrual 18.77 = schedule cost 85.96 — first step inside the 24 h clock: yes
- preregistered baselines: immediate 2000.00 (A), deadline 2040.93 (B) — optimized beats both: yes (supported at this λ on these inputs)

- provenance: Almgren-Chriss (2000, 2001) optimal execution, adapted to cyber mitigation (adaptation per docs/economics.md mapping table) — temporary impact → disruption η(Δx)², permanent analog → exposure accrual σ·x; decision aid on contracted assumptions, baselines preregistered with every schedule

### controls to execute next (NIST 800-53, priority-ranked)

- none: every mapped defense's control is already in force at the tenant

### cost breakdown (cents-exact)

- mitigation disruption: 67.19
- exposure accrual (while executing): 18.77
- surface schedule cost: 85.96 (= disruption + accrual, exact)
- expected-loss reduction (accrual avoided versus holding to the horizon): 22.15

## Surface: reports-page (service, criticality 2) — asset 8000.00 EUR, cutover 1200.00

### severity (CVSS v3.1 + v4.0)

- no correlated CVE lands on this surface (no CWE overlap) — recorded, never invented
- distribution: 0 CVE(s) — mean -0.00 (NONE) median 0.00 max 0.00

### loss curve (quarter, EUR) — ALE ≤ asset gate: PASS

- mean quarterly 733.02 (SE ±0.50) — ALE annualized 2932.10 — asset 8000.00
- percentiles: P50 693.52 | P90 866.58 | P95 950.34 | P99 1164.18
- exceedance (loss ≥ x): ≥300: 1.0000, ≥600: 0.9892, ≥1500: 0.0009, ≥3000: 0.0000
- lognormal fit (method of moments): μln 6.585954 σln 0.149831 (reporting lens — the simulated percentiles stay the curve)
- provenance: FAIR-U loss model (mitred-quantify convention), quarter horizon (mitred.econ/v1) — calibration placeholder — tenant-owned distributions; provenance on every number

### BSM delay option (pricing analogy — declared assumptions)

- S 733.02 (quarterly expected exposure) | K 1200.00 (cutover) | T 0.0821 y | premium 0.00 (Δ 0.0000, vega 0.0000)
- Black-76 premium 0.00 — implied vol 0.2997 (input 0.2997)
- second opinion (matchgorithm GBDT over telemetry exposure): unavailable (no telemetry to price against the MC ALE 733.02 here) — [UNAVAILABLE], the opinion declines rather than pricing an invented floor
- second opinion n/a — the GBDT telemetry assigns no positive loss here; the opinion declines honestly rather than pricing an invented floor
- assumptions (contracted, not implied): model = BSM/Black-76; horizon = quarter; risk-free proxy = 0.03 (config [economics] risk_free_rate — placeholder pending treasury calibration (disclosed, not implied)); lognormal loss process
- provenance: Black-Scholes-Merton (1973) / Black-76 (1976) pricing analogy (standard formulation) — declared assumptions only — lognormal loss process, quarter horizon, disclosed proxy; a decision lens, never a hedge instrument

### Almgren-Chriss mitigation schedule (horizon 30 days, κ 0.0502)

- urgency multiplier u = 0.50 (derived): derived from the k-means risk tier (tier 2 of 3, rank 2 by mean telemetry exposure) — bounded scaling [0.5, 2]
- matchgorithm tier: cluster 2 (of 3) — rank 2 by mean telemetry exposure
| day | execute | exposure left | disruption | residual loss |
|---|---|---|---|---|
| 1 | 39.70 | 693.32 | 3.52 | 1.90 |
| 2 | 37.95 | 655.37 | 3.22 | 1.80 |
| 3 | 36.30 | 619.07 | 2.94 | 1.70 |
| 4 | 34.74 | 584.32 | 2.70 | 1.60 |
| 5 | 33.27 | 551.06 | 2.47 | 1.51 |
| 6 | 31.88 | 519.18 | 2.27 | 1.42 |
| 7 | 30.57 | 488.61 | 2.09 | 1.34 |
| 8 | 29.34 | 459.27 | 1.92 | 1.26 |
| 9 | 28.18 | 431.09 | 1.77 | 1.18 |
| 10 | 27.09 | 404.00 | 1.64 | 1.11 |
| 11 | 26.07 | 377.92 | 1.52 | 1.04 |
| 12 | 25.12 | 352.80 | 1.41 | 0.97 |
| 13 | 24.23 | 328.57 | 1.31 | 0.90 |
| 14 | 23.40 | 305.17 | 1.22 | 0.84 |
| 15 | 22.63 | 282.53 | 1.14 | 0.77 |
| 16 | 21.92 | 260.61 | 1.07 | 0.71 |
| 17 | 21.26 | 239.34 | 1.01 | 0.66 |
| 18 | 20.66 | 218.68 | 0.95 | 0.60 |
| 19 | 20.11 | 198.57 | 0.90 | 0.54 |
| 20 | 19.61 | 178.96 | 0.86 | 0.49 |
| 21 | 19.16 | 159.81 | 0.82 | 0.44 |
| 22 | 18.76 | 141.05 | 0.79 | 0.39 |
| 23 | 18.40 | 122.65 | 0.76 | 0.34 |
| 24 | 18.09 | 104.56 | 0.73 | 0.29 |
| 25 | 17.83 | 86.73 | 0.71 | 0.24 |
| 26 | 17.61 | 69.13 | 0.69 | 0.19 |
| 27 | 17.43 | 51.69 | 0.68 | 0.14 |
| 28 | 17.30 | 34.39 | 0.67 | 0.09 |
| 29 | 17.22 | 17.17 | 0.66 | 0.05 |
| 30 | 17.17 | 0.00 | 0.66 | 0.00 |

- totals: disruption 43.11 + accrual 24.48 = schedule cost 67.59 — first step inside the 24 h clock: yes
- preregistered baselines: immediate 1200.00 (A), deadline 1260.25 (B) — optimized beats both: yes (supported at this λ on these inputs)

- provenance: Almgren-Chriss (2000, 2001) optimal execution, adapted to cyber mitigation (adaptation per docs/economics.md mapping table) — temporary impact → disruption η(Δx)², permanent analog → exposure accrual σ·x; decision aid on contracted assumptions, baselines preregistered with every schedule

### controls to execute next (NIST 800-53, priority-ranked)

- none: every mapped defense's control is already in force at the tenant

### cost breakdown (cents-exact)

- mitigation disruption: 43.11
- exposure accrual (while executing): 24.48
- surface schedule cost: 67.59 (= disruption + accrual, exact)
- expected-loss reduction (accrual avoided versus holding to the horizon): 35.77

## Surface: workspace (asset, criticality 4) — asset 120000.00 EUR, cutover 15000.00

### severity (CVSS v3.1 + v4.0)

- no correlated CVE lands on this surface (no CWE overlap) — recorded, never invented
- distribution: 0 CVE(s) — mean -0.00 (NONE) median 0.00 max 0.00

### loss curve (quarter, EUR) — ALE ≤ asset gate: PASS

- mean quarterly 6049.80 (SE ±6.91) — ALE annualized 24199.19 — asset 120000.00
- percentiles: P50 5537.74 | P90 7715.31 | P95 8929.60 | P99 12235.38
- exceedance (loss ≥ x): ≥5000: 0.8995, ≥10000: 0.0281, ≥25000: 0.0001, ≥50000: 0.0000
- lognormal fit (method of moments): μln 8.676734 σln 0.249184 (reporting lens — the simulated percentiles stay the curve)
- provenance: FAIR-U loss model (mitred-quantify convention), quarter horizon (mitred.econ/v1) — calibration placeholder — tenant-owned distributions; provenance on every number

### BSM delay option (pricing analogy — declared assumptions)

- S 6049.80 (quarterly expected exposure) | K 15000.00 (cutover) | T 0.0821 y | premium 0.00 (Δ 0.0000, vega 0.0000)
- Black-76 premium 0.00 — implied vol n/a (premium below the zero-vol floor — honest None) (input 0.4984)
- second opinion (matchgorithm GBDT over telemetry exposure): unavailable (no telemetry to price against the MC ALE 6049.80 here) — [UNAVAILABLE], the opinion declines rather than pricing an invented floor
- second opinion n/a — the GBDT telemetry assigns no positive loss here; the opinion declines honestly rather than pricing an invented floor
- assumptions (contracted, not implied): model = BSM/Black-76; horizon = quarter; risk-free proxy = 0.03 (config [economics] risk_free_rate — placeholder pending treasury calibration (disclosed, not implied)); lognormal loss process
- provenance: Black-Scholes-Merton (1973) / Black-76 (1976) pricing analogy (standard formulation) — declared assumptions only — lognormal loss process, quarter horizon, disclosed proxy; a decision lens, never a hedge instrument

### Almgren-Chriss mitigation schedule (horizon 30 days, κ 0.0741)

- urgency multiplier u = 1.25 (derived): derived from the k-means risk tier (tier 1 of 3, rank 1 by mean telemetry exposure) — bounded scaling [0.5, 2]
- matchgorithm tier: cluster 1 (of 3) — rank 1 by mean telemetry exposure
| day | execute | exposure left | disruption | residual loss |
|---|---|---|---|---|
| 1 | 442.86 | 5606.94 | 80.38 | 6.14 |
| 2 | 412.04 | 5194.90 | 69.58 | 5.69 |
| 3 | 383.48 | 4811.42 | 60.27 | 5.27 |
| 4 | 357.03 | 4454.39 | 52.24 | 4.88 |
| 5 | 332.55 | 4121.85 | 45.32 | 4.52 |
| 6 | 309.89 | 3811.96 | 39.36 | 4.18 |
| 7 | 288.93 | 3523.03 | 34.21 | 3.86 |
| 8 | 269.57 | 3253.46 | 29.78 | 3.57 |
| 9 | 251.68 | 3001.78 | 25.96 | 3.29 |
| 10 | 235.18 | 2766.59 | 22.67 | 3.03 |
| 11 | 219.97 | 2546.62 | 19.83 | 2.79 |
| 12 | 205.98 | 2340.64 | 17.39 | 2.57 |
| 13 | 193.11 | 2147.53 | 15.28 | 2.35 |
| 14 | 181.30 | 1966.23 | 13.47 | 2.15 |
| 15 | 170.50 | 1795.73 | 11.91 | 1.97 |
| 16 | 160.62 | 1635.11 | 10.57 | 1.79 |
| 17 | 151.64 | 1483.47 | 9.42 | 1.63 |
| 18 | 143.48 | 1339.99 | 8.44 | 1.47 |
| 19 | 136.12 | 1203.87 | 7.59 | 1.32 |
| 20 | 129.50 | 1074.38 | 6.87 | 1.18 |
| 21 | 123.59 | 950.78 | 6.26 | 1.04 |
| 22 | 118.37 | 832.42 | 5.74 | 0.91 |
| 23 | 113.79 | 718.63 | 5.31 | 0.79 |
| 24 | 109.84 | 608.79 | 4.94 | 0.67 |
| 25 | 106.49 | 502.29 | 4.65 | 0.55 |
| 26 | 103.73 | 398.56 | 4.41 | 0.44 |
| 27 | 101.54 | 297.02 | 4.23 | 0.33 |
| 28 | 99.91 | 197.11 | 4.09 | 0.22 |
| 29 | 98.83 | 98.29 | 4.00 | 0.11 |
| 30 | 98.29 | 0.00 | 3.96 | 0.00 |

- totals: disruption 628.15 + accrual 68.69 = schedule cost 696.84 — first step inside the 24 h clock: yes
- preregistered baselines: immediate 15000.00 (A), deadline 15198.90 (B) — optimized beats both: yes (supported at this λ on these inputs)

- provenance: Almgren-Chriss (2000, 2001) optimal execution, adapted to cyber mitigation (adaptation per docs/economics.md mapping table) — temporary impact → disruption η(Δx)², permanent analog → exposure accrual σ·x; decision aid on contracted assumptions, baselines preregistered with every schedule

### controls to execute next (NIST 800-53, priority-ranked)

- none: every mapped defense's control is already in force at the tenant

### cost breakdown (cents-exact)

- mitigation disruption: 628.15
- exposure accrual (while executing): 68.69
- surface schedule cost: 696.84 (= disruption + accrual, exact)
- expected-loss reduction (accrual avoided versus holding to the horizon): 130.20

## Deadline calendar (regulation registry — the deadline authority)

- NIS2 | Art.23(3) early warning | early-warning | 24 h (1 d) | EMEA | NIS2 Directive (EU) 2022/2555 Art. 23: 24-hour early warning, verified in economics.md Phase 2; early warning indicates suspected cause and containment measures (Art. 23(4)).
- NIS2 | Art.23(3) incident notification | notification | 72 h (3 d) | EMEA | NIS2 Art. 23: 72-hour incident notification, verified in economics.md Phase 2.
- NIS2 | Art.23(3) final report | final-report | 720 h (30 d) | EMEA | NIS2 Art. 23: final report within one month, verified in economics.md Phase 2.
- GDPR | Art.33(1) breach notification | breach-notification | 72 h (3 d) | EMEA | GDPR (EU) 2016/679 Art. 33: notification within 72 hours of becoming aware, standard text; economics.md lists GDPR breach notification in scope.

## Totals (cost decomposition, cents-exact)

- mitigation disruption total: 932.02
- exposure accrual total: 140.83
- schedule cost total: 1072.85 (== disruption + accrual, exact in cents)
- expected-loss reduction total: 236.67

## Honest limits

- BSM is a pricing analogy with declared assumptions (lognormal loss process, quarter horizon, disclosed risk-free proxy) — a decision lens, never a hedge instrument; cyber loss is fat-tailed, ALE stays the baseline.
- Almgren-Chriss schedules are a decision aid on contracted assumptions: linear impact, no jumps; the schedule is *supported* only where it beats both preregistered baselines — otherwise the run reports `inconclusive` (PR #9 falsifiability discipline, adopted).
- The Monte Carlo proves the computation, not the economics: tenant loss inputs are calibration placeholders; provenance sits on every number.
- Deadline data is engineering data for scheduling gates, sourced in the regulation registry — NOT legal advice.
