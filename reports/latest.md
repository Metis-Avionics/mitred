# mitred — self-dogfood readout (2026-12-15T22:06:29Z)

- event: push @ 39a97abfe4e5fb9b94335ceffc3692fd39284092f0f1aec01a3a1b1fcdb9ec3e (mitred analyzes mitred — the interchange is the nine battery crates, the findings ledger is the honest empty row)

---

# MITRE attack-surface report — matchgorithm validated use case

- interchange: mitred.interchange.v1 (30 nodes, 21 edges) — authored fixture — MITRED-CI+LEAN wave self-dogfood (2026-12-15): mitred's own nine battery crates (core, config, scanners, ingest, graph, matchgorithm, gates, economics, report) as surface nodes; the relation rows are the committed dependency truth of Cargo.toml at the fixture's commit; only relations inside the nine-crate slice are modeled (teams/quantify/enumerate/osint ride the later enumerate-walker wave). The real `mitred enumerate` walker regenerates this file from the live tree; until then this is the hand-rated, provisional surface map — tactics/cwes are claims of record, not measurements.
- findings: mitred.findings.v1 (0 findings, 0 tested-by edges) — mitred-scanners findings ingest — mitred.findings/v1 (tool=aggregate, posture=passive, at=2026-12-15T12:00:00Z, target=http://127.0.0.1:8857); observations=0, labelled=0, unlabelled-severity=0, exploit-qualified=0, anchors=0, tested-by kept/dropped=0/1
- catalog: 6 techniques / 6 tactics / 2 mitigations / 2 patterns / 2 weaknesses / 6 defenses
- mapping: assignment cost 10.0000, 0 technique(s) unmapped — matchgorithm mapping (seed 42, stamp 13679457532755275413)

## agent:mitred-cli (heat 0.50, gap rank 2)
- technique: T1059.001 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:DiskEncryption
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1059.001: mitigated, no TESTED_BY evidence

## crate:mitred-config (heat 0.50, gap rank 1)
- technique: T1078 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:MultiFactorAuthentication
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1078: mitigated, no TESTED_BY evidence

## crate:mitred-core (heat 0.50, gap rank 30)
- technique: T1071.001 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:NetworkTrafficAnalysis
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1071.001: mitigated, no TESTED_BY evidence

## crate:mitred-economics (heat 0.00, gap rank 3)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## crate:mitred-gates (heat 0.00, gap rank 4)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## crate:mitred-graph (heat 0.50, gap rank 5)
- technique: T1595.002 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:SoftwareUpdate
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1595.002: mitigated, no TESTED_BY evidence

## crate:mitred-ingest (heat 0.50, gap rank 6)
- technique: T1110.001 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:CredentialRotation
- defense: d3f:MultiFactorAuthentication
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1110.001: mitigated, no TESTED_BY evidence

## crate:mitred-matchgorithm (heat 0.00, gap rank 7)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## crate:mitred-report (heat 0.00, gap rank 8)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## crate:mitred-scanners (heat 0.50, gap rank 9)
- technique: T1098 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:MultiFactorAuthentication
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1098: mitigated, no TESTED_BY evidence

## fld:mitred-config.toml-loader (heat 0.00, gap rank 10)
- capec: none mapped
- cwe: CWE-20
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## fld:mitred-ingest.stix-parser (heat 0.00, gap rank 11)
- capec: none mapped
- cwe: CWE-502
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## fld:mitred-matchgorithm.rng-assignment (heat 0.00, gap rank 12)
- capec: none mapped
- cwe: CWE-338
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## fld:mitred-scanners.runner-shell (heat 0.00, gap rank 13)
- capec: none mapped
- cwe: CWE-78
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## pol:self-scan-guardrails (heat 0.00, gap rank 14)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## rel:config-core (heat 0.00, gap rank 15)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## rel:economics-config (heat 0.00, gap rank 16)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## rel:economics-core (heat 0.00, gap rank 17)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## rel:gates-config (heat 0.00, gap rank 18)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## rel:gates-core (heat 0.00, gap rank 19)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## rel:graph-config (heat 0.00, gap rank 20)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## rel:graph-core (heat 0.00, gap rank 21)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## rel:ingest-config (heat 0.00, gap rank 22)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## rel:ingest-core (heat 0.00, gap rank 23)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## rel:matchgorithm-core (heat 0.00, gap rank 24)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## rel:matchgorithm-ingest (heat 0.00, gap rank 25)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## rel:report-core (heat 0.00, gap rank 26)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## rel:report-economics (heat 0.00, gap rank 27)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## rel:scanners-config (heat 0.00, gap rank 28)
- capec: none mapped
- cwe: none declared
- defenses: none — outstanding defense gap
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## rel:scanners-core (heat 0.00, gap rank 29)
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

- provenance: GRC tenant fixture: Metis-Avionics mitred — the instrument's own workspace (mitred.econ.tenant/v1) — authored fixture — MITRED-CI+LEAN wave self-dogfood (2026-12-15); the mitred workspace priced as its own tenant; loss inputs are calibration placeholders
- provenance: regulation-deadlines.toml (the mitred regulation registry) (mitred.econ.deadlines/v1) — living.toml [[frameworks]] rows (2026-12-15) + docs/economics.md market tables (verified 2026-12-10) — NOT legal advice
- provenance: authored sample for the ECONOMIC-GATES wave (2026-12-15) — NVD CVE API 2.0 response shape; live-feed retrieval is the documented follow-up (docs/economics.md) (NVD CVE API 2.0 shape) — sample data, MIT; NVD and CVSS are NIST/FIRST work — attribution rules per docs/sources.md
- provenance: FIRST CVSS specifications (v3.1 + v4.0) — qualitative scales verified against the FIRST rating tables; scores are NVD/CNA published values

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
- assumptions (contracted, not implied): model = BSM/Black-76; horizon = quarter; risk-free proxy = 0.03 (config [economics] risk_free_rate — placeholder pending treasury calibration (disclosed, not implied)); lognormal loss process
- provenance: Black-Scholes-Merton (1973) / Black-76 (1976) pricing analogy (standard formulation) — declared assumptions only — lognormal loss process, quarter horizon, disclosed proxy; a decision lens, never a hedge instrument

### Almgren-Chriss mitigation schedule (horizon 30 days, κ 0.0447)

| day | execute | exposure left | disruption | residual loss |
|---|---|---|---|---|
| 1 | 78.98 | 1491.43 | 12.65 | 2.45 |
| 2 | 76.00 | 1415.43 | 11.71 | 2.33 |
| 3 | 73.17 | 1342.26 | 10.85 | 2.21 |
| 4 | 70.48 | 1271.78 | 10.07 | 2.09 |
| 5 | 67.94 | 1203.84 | 9.36 | 1.98 |
| 6 | 65.53 | 1138.30 | 8.71 | 1.87 |
| 7 | 63.26 | 1075.04 | 8.11 | 1.77 |
| 8 | 61.11 | 1013.93 | 7.57 | 1.67 |
| 9 | 59.08 | 954.85 | 7.08 | 1.57 |
| 10 | 57.17 | 897.68 | 6.63 | 1.48 |
| 11 | 55.38 | 842.30 | 6.22 | 1.38 |
| 12 | 53.69 | 788.61 | 5.84 | 1.30 |
| 13 | 52.12 | 736.50 | 5.51 | 1.21 |
| 14 | 50.64 | 685.85 | 5.20 | 1.13 |
| 15 | 49.27 | 636.58 | 4.92 | 1.05 |
| 16 | 48.00 | 588.58 | 4.67 | 0.97 |
| 17 | 46.82 | 541.76 | 4.44 | 0.89 |
| 18 | 45.74 | 496.02 | 4.24 | 0.82 |
| 19 | 44.75 | 451.27 | 4.06 | 0.74 |
| 20 | 43.84 | 407.43 | 3.90 | 0.67 |
| 21 | 43.03 | 364.40 | 3.75 | 0.60 |
| 22 | 42.30 | 322.10 | 3.63 | 0.53 |
| 23 | 41.66 | 280.44 | 3.52 | 0.46 |
| 24 | 41.10 | 239.35 | 3.42 | 0.39 |
| 25 | 40.62 | 198.73 | 3.34 | 0.33 |
| 26 | 40.22 | 158.51 | 3.28 | 0.26 |
| 27 | 39.90 | 118.60 | 3.23 | 0.19 |
| 28 | 39.67 | 78.94 | 3.19 | 0.13 |
| 29 | 39.51 | 39.43 | 3.16 | 0.06 |
| 30 | 39.43 | 0.00 | 3.15 | 0.00 |

- totals: disruption 175.43 + accrual 32.52 = schedule cost 207.94 — first step inside the 24 h clock: yes
- preregistered baselines: immediate 5000.00 (A), deadline 5077.44 (B) — optimized beats both: yes (supported at this λ on these inputs)

- provenance: Almgren-Chriss (2000, 2001) optimal execution, adapted to cyber mitigation (adaptation per docs/economics.md mapping table) — temporary impact → disruption η(Δx)², permanent analog → exposure accrual σ·x; decision aid on contracted assumptions, baselines preregistered with every schedule

### controls to execute next (NIST 800-53, priority-ranked)

- none: every mapped defense's control is already in force at the tenant

### cost breakdown (cents-exact)

- mitigation disruption: 175.43
- exposure accrual (while executing): 32.52
- surface schedule cost: 207.95 (= disruption + accrual, exact)
- expected-loss reduction (accrual avoided versus holding to the horizon): 44.93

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
- assumptions (contracted, not implied): model = BSM/Black-76; horizon = quarter; risk-free proxy = 0.03 (config [economics] risk_free_rate — placeholder pending treasury calibration (disclosed, not implied)); lognormal loss process
- provenance: Black-Scholes-Merton (1973) / Black-76 (1976) pricing analogy (standard formulation) — declared assumptions only — lognormal loss process, quarter horizon, disclosed proxy; a decision lens, never a hedge instrument

### Almgren-Chriss mitigation schedule (horizon 30 days, κ 0.0374)

| day | execute | exposure left | disruption | residual loss |
|---|---|---|---|---|
| 1 | 37.81 | 792.07 | 4.15 | 1.30 |
| 2 | 36.70 | 755.37 | 3.91 | 1.24 |
| 3 | 35.65 | 719.72 | 3.69 | 1.18 |
| 4 | 34.64 | 685.08 | 3.49 | 1.13 |
| 5 | 33.69 | 651.39 | 3.30 | 1.07 |
| 6 | 32.78 | 618.61 | 3.12 | 1.02 |
| 7 | 31.91 | 586.70 | 2.96 | 0.96 |
| 8 | 31.10 | 555.60 | 2.81 | 0.91 |
| 9 | 30.32 | 525.28 | 2.67 | 0.86 |
| 10 | 29.59 | 495.69 | 2.54 | 0.81 |
| 11 | 28.90 | 466.80 | 2.42 | 0.77 |
| 12 | 28.24 | 438.56 | 2.32 | 0.72 |
| 13 | 27.63 | 410.93 | 2.22 | 0.68 |
| 14 | 27.06 | 383.87 | 2.13 | 0.63 |
| 15 | 26.52 | 357.35 | 2.04 | 0.59 |
| 16 | 26.02 | 331.32 | 1.97 | 0.54 |
| 17 | 25.56 | 305.76 | 1.90 | 0.50 |
| 18 | 25.13 | 280.63 | 1.83 | 0.46 |
| 19 | 24.74 | 255.89 | 1.78 | 0.42 |
| 20 | 24.38 | 231.50 | 1.73 | 0.38 |
| 21 | 24.06 | 207.44 | 1.68 | 0.34 |
| 22 | 23.77 | 183.67 | 1.64 | 0.30 |
| 23 | 23.52 | 160.15 | 1.61 | 0.26 |
| 24 | 23.29 | 136.86 | 1.58 | 0.22 |
| 25 | 23.10 | 113.76 | 1.55 | 0.19 |
| 26 | 22.94 | 90.82 | 1.53 | 0.15 |
| 27 | 22.82 | 68.00 | 1.51 | 0.11 |
| 28 | 22.72 | 45.28 | 1.50 | 0.07 |
| 29 | 22.66 | 22.63 | 1.49 | 0.04 |
| 30 | 22.63 | 0.00 | 1.49 | 0.00 |

- totals: disruption 68.53 + accrual 17.88 = schedule cost 86.41 — first step inside the 24 h clock: yes
- preregistered baselines: immediate 2000.00 (A), deadline 2040.93 (B) — optimized beats both: yes (supported at this λ on these inputs)

- provenance: Almgren-Chriss (2000, 2001) optimal execution, adapted to cyber mitigation (adaptation per docs/economics.md mapping table) — temporary impact → disruption η(Δx)², permanent analog → exposure accrual σ·x; decision aid on contracted assumptions, baselines preregistered with every schedule

### controls to execute next (NIST 800-53, priority-ranked)

- none: every mapped defense's control is already in force at the tenant

### cost breakdown (cents-exact)

- mitigation disruption: 68.53
- exposure accrual (while executing): 17.88
- surface schedule cost: 86.41 (= disruption + accrual, exact)
- expected-loss reduction (accrual avoided versus holding to the horizon): 23.05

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
- assumptions (contracted, not implied): model = BSM/Black-76; horizon = quarter; risk-free proxy = 0.03 (config [economics] risk_free_rate — placeholder pending treasury calibration (disclosed, not implied)); lognormal loss process
- provenance: Black-Scholes-Merton (1973) / Black-76 (1976) pricing analogy (standard formulation) — declared assumptions only — lognormal loss process, quarter horizon, disclosed proxy; a decision lens, never a hedge instrument

### Almgren-Chriss mitigation schedule (horizon 30 days, κ 0.0710)

| day | execute | exposure left | disruption | residual loss |
|---|---|---|---|---|
| 1 | 51.73 | 681.29 | 5.98 | 1.87 |
| 2 | 48.30 | 632.99 | 5.21 | 1.73 |
| 3 | 45.11 | 587.89 | 4.54 | 1.61 |
| 4 | 42.14 | 545.74 | 3.97 | 1.50 |
| 5 | 39.39 | 506.36 | 3.46 | 1.39 |
| 6 | 36.83 | 469.52 | 3.03 | 1.29 |
| 7 | 34.47 | 435.06 | 2.65 | 1.19 |
| 8 | 32.27 | 402.78 | 2.33 | 1.10 |
| 9 | 30.24 | 372.54 | 2.04 | 1.02 |
| 10 | 28.36 | 344.18 | 1.80 | 0.94 |
| 11 | 26.63 | 317.56 | 1.58 | 0.87 |
| 12 | 25.02 | 292.53 | 1.40 | 0.80 |
| 13 | 23.55 | 268.98 | 1.24 | 0.74 |
| 14 | 22.19 | 246.79 | 1.10 | 0.68 |
| 15 | 20.95 | 225.84 | 0.98 | 0.62 |
| 16 | 19.81 | 206.04 | 0.88 | 0.56 |
| 17 | 18.77 | 187.27 | 0.79 | 0.51 |
| 18 | 17.82 | 169.44 | 0.71 | 0.46 |
| 19 | 16.97 | 152.47 | 0.64 | 0.42 |
| 20 | 16.20 | 136.27 | 0.59 | 0.37 |
| 21 | 15.51 | 120.76 | 0.54 | 0.33 |
| 22 | 14.90 | 105.85 | 0.50 | 0.29 |
| 23 | 14.37 | 91.48 | 0.46 | 0.25 |
| 24 | 13.91 | 77.57 | 0.43 | 0.21 |
| 25 | 13.52 | 64.06 | 0.41 | 0.18 |
| 26 | 13.19 | 50.86 | 0.39 | 0.14 |
| 27 | 12.94 | 37.92 | 0.37 | 0.10 |
| 28 | 12.75 | 25.18 | 0.36 | 0.07 |
| 29 | 12.62 | 12.56 | 0.36 | 0.03 |
| 30 | 12.56 | 0.00 | 0.35 | 0.00 |

- totals: disruption 49.08 + accrual 21.28 = schedule cost 70.36 — first step inside the 24 h clock: yes
- preregistered baselines: immediate 1200.00 (A), deadline 1260.25 (B) — optimized beats both: yes (supported at this λ on these inputs)

- provenance: Almgren-Chriss (2000, 2001) optimal execution, adapted to cyber mitigation (adaptation per docs/economics.md mapping table) — temporary impact → disruption η(Δx)², permanent analog → exposure accrual σ·x; decision aid on contracted assumptions, baselines preregistered with every schedule

### controls to execute next (NIST 800-53, priority-ranked)

- none: every mapped defense's control is already in force at the tenant

### cost breakdown (cents-exact)

- mitigation disruption: 49.08
- exposure accrual (while executing): 21.28
- surface schedule cost: 70.36 (= disruption + accrual, exact)
- expected-loss reduction (accrual avoided versus holding to the horizon): 38.97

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
- assumptions (contracted, not implied): model = BSM/Black-76; horizon = quarter; risk-free proxy = 0.03 (config [economics] risk_free_rate — placeholder pending treasury calibration (disclosed, not implied)); lognormal loss process
- provenance: Black-Scholes-Merton (1973) / Black-76 (1976) pricing analogy (standard formulation) — declared assumptions only — lognormal loss process, quarter horizon, disclosed proxy; a decision lens, never a hedge instrument

### Almgren-Chriss mitigation schedule (horizon 30 days, κ 0.0663)

| day | execute | exposure left | disruption | residual loss |
|---|---|---|---|---|
| 1 | 403.41 | 5646.39 | 66.70 | 6.19 |
| 2 | 378.58 | 5267.81 | 58.74 | 5.77 |
| 3 | 355.42 | 4912.40 | 51.77 | 5.38 |
| 4 | 333.81 | 4578.58 | 45.67 | 5.02 |
| 5 | 313.68 | 4264.90 | 40.33 | 4.67 |
| 6 | 294.93 | 3969.97 | 35.65 | 4.35 |
| 7 | 277.47 | 3692.50 | 31.55 | 4.05 |
| 8 | 261.24 | 3431.26 | 27.97 | 3.76 |
| 9 | 246.15 | 3185.12 | 24.83 | 3.49 |
| 10 | 232.14 | 2952.97 | 22.09 | 3.24 |
| 11 | 219.16 | 2733.82 | 19.68 | 3.00 |
| 12 | 207.14 | 2526.68 | 17.58 | 2.77 |
| 13 | 196.03 | 2330.66 | 15.75 | 2.55 |
| 14 | 185.78 | 2144.88 | 14.14 | 2.35 |
| 15 | 176.35 | 1968.53 | 12.74 | 2.16 |
| 16 | 167.69 | 1800.84 | 11.52 | 1.97 |
| 17 | 159.77 | 1641.07 | 10.46 | 1.80 |
| 18 | 152.55 | 1488.52 | 9.54 | 1.63 |
| 19 | 146.01 | 1342.51 | 8.74 | 1.47 |
| 20 | 140.11 | 1202.40 | 8.04 | 1.32 |
| 21 | 134.82 | 1067.58 | 7.45 | 1.17 |
| 22 | 130.12 | 937.46 | 6.94 | 1.03 |
| 23 | 126.00 | 811.46 | 6.51 | 0.89 |
| 24 | 122.43 | 689.02 | 6.14 | 0.76 |
| 25 | 119.40 | 569.62 | 5.84 | 0.62 |
| 26 | 116.90 | 452.72 | 5.60 | 0.50 |
| 27 | 114.91 | 337.81 | 5.41 | 0.37 |
| 28 | 113.42 | 224.38 | 5.27 | 0.25 |
| 29 | 112.44 | 111.95 | 5.18 | 0.12 |
| 30 | 111.95 | 0.00 | 5.14 | 0.00 |

- totals: disruption 592.99 + accrual 72.64 = schedule cost 665.62 — first step inside the 24 h clock: yes
- preregistered baselines: immediate 15000.00 (A), deadline 15198.90 (B) — optimized beats both: yes (supported at this λ on these inputs)

- provenance: Almgren-Chriss (2000, 2001) optimal execution, adapted to cyber mitigation (adaptation per docs/economics.md mapping table) — temporary impact → disruption η(Δx)², permanent analog → exposure accrual σ·x; decision aid on contracted assumptions, baselines preregistered with every schedule

### controls to execute next (NIST 800-53, priority-ranked)

- none: every mapped defense's control is already in force at the tenant

### cost breakdown (cents-exact)

- mitigation disruption: 592.99
- exposure accrual (while executing): 72.64
- surface schedule cost: 665.63 (= disruption + accrual, exact)
- expected-loss reduction (accrual avoided versus holding to the horizon): 126.26

## Deadline calendar (regulation registry — the deadline authority)

- NIS2 | Art.23(3) early warning | early-warning | 24 h (1 d) | EMEA | NIS2 Directive (EU) 2022/2555 Art. 23: 24-hour early warning, verified in economics.md Phase 2; early warning indicates suspected cause and containment measures (Art. 23(4)).
- NIS2 | Art.23(3) incident notification | notification | 72 h (3 d) | EMEA | NIS2 Art. 23: 72-hour incident notification, verified in economics.md Phase 2.
- NIS2 | Art.23(3) final report | final-report | 720 h (30 d) | EMEA | NIS2 Art. 23: final report within one month, verified in economics.md Phase 2.
- GDPR | Art.33(1) breach notification | breach-notification | 72 h (3 d) | EMEA | GDPR (EU) 2016/679 Art. 33: notification within 72 hours of becoming aware, standard text; economics.md lists GDPR breach notification in scope.

## Totals (cost decomposition, cents-exact)

- mitigation disruption total: 886.03
- exposure accrual total: 144.32
- schedule cost total: 1030.35 (== disruption + accrual, exact in cents)
- expected-loss reduction total: 233.21

## Honest limits

- BSM is a pricing analogy with declared assumptions (lognormal loss process, quarter horizon, disclosed risk-free proxy) — a decision lens, never a hedge instrument; cyber loss is fat-tailed, ALE stays the baseline.
- Almgren-Chriss schedules are a decision aid on contracted assumptions: linear impact, no jumps; the schedule is *supported* only where it beats both preregistered baselines — otherwise the run reports `inconclusive` (PR #9 falsifiability discipline, adopted).
- The Monte Carlo proves the computation, not the economics: tenant loss inputs are calibration placeholders; provenance sits on every number.
- Deadline data is engineering data for scheduling gates, sourced in the regulation registry — NOT legal advice.
