# MITRE risk-financial report — Ardmore Regional Health Data Centre (ECONOMIC-GATES wave)

- tenant: NIS2 sector health — CER critical entity: yes — markets: EMEA, ASEAN — currency EUR
- regimes (declared): NIS2, CER, GDPR, SG-PDPA+CSA+MAS-TRM — binding: NIS2 | Art.23(3) final report | 720 h = 30 days
- front-load clock: 24 h (earliest applicable notice) — schedule horizon: 30 days
- ontology: 6 techniques / 2 weaknesses / 6 defenses / 2 patterns — CVSS correlation: 2 correlated / 2 unresolved
- run of record: seed 42 (splitmix64) — paths 100000 × 2 per surface — convergence tolerance 0.05
- matchgorithm↔economics coupling: 3 tiers, seed 42 (shared splitmix64 pin), second-opinion divergence threshold > 0.2 — 2 findings rows / 1 TESTED_BY edges
- tiering record (k-means fit): Lloyd iterations 1, converged true, inertia 0.000000 — tier order by mean telemetry exposure [0, 1, 2]

- provenance: GRC tenant fixture: Ardmore Regional Health Data Centre (mitred.econ.tenant/v1) — authored fixture — ECONOMIC-GATES wave validated use case (2026-12-15); loss inputs are calibration placeholders
- provenance: regulation-deadlines.toml (the mitred regulation registry) (mitred.econ.deadlines/v1) — living.toml [[frameworks]] rows (2026-12-15) + docs/economics.md market tables (verified 2026-12-10) — NOT legal advice
- provenance: authored sample for the ECONOMIC-GATES wave (2026-12-15) — NVD CVE API 2.0 response shape; live-feed retrieval is the documented follow-up (docs/economics.md) (NVD CVE API 2.0 shape) — sample data, MIT; NVD and CVSS are NIST/FIRST work — attribution rules per docs/sources.md
- provenance: FIRST CVSS specifications (v3.1 + v4.0) — qualitative scales verified against the FIRST rating tables; scores are NVD/CNA published values
- provenance: mitred-matchgorithm analytics (kmeans/boosting/heatmap) × mitred-economics (AC/BSM) (MATCHGOITHM-AC wave, 2026-12-15) — first-approximation coupling — risk-driven urgency, not a full causal model; the tier feature geometry and severity ladder are the analytics suite's identical code paths

## Surface: backup-gateway (service, criticality 3) — asset 400000.00 EUR, cutover 25000.00

### severity (CVSS v3.1 + v4.0)

- CVE-2026-7001 (CWE-22) → CAPEC CAPEC-126 : base 7.5 HIGH (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N; no v4.0 row), source nvd@nist.gov, published 2026-02-03T10:14:00.000
- distribution: 1 CVE(s) — mean 7.50 (HIGH) median 7.50 max 7.50

### loss curve (quarter, EUR) — ALE ≤ asset gate: PASS

- mean quarterly 7374.87 (SE ±9.01) — ALE annualized 29499.49 — asset 400000.00
- percentiles: P50 6701.13 | P90 9563.15 | P95 11111.89 | P99 15411.88
- exceedance (loss ≥ x): ≥17500: 0.0051, ≥35000: 0.0001, ≥87500: 0.0000, ≥175000: 0.0000
- lognormal fit (method of moments): μln 8.870449 σln 0.266025 (reporting lens — the simulated percentiles stay the curve)
- provenance: FAIR-U loss model (mitred-quantify convention), quarter horizon (mitred.econ/v1) — calibration placeholder — tenant-owned distributions; provenance on every number

### BSM delay option (pricing analogy — declared assumptions)

- S 7374.87 (quarterly expected exposure) | K 25000.00 (cutover) | T 0.0821 y | premium 0.00 (Δ 0.0000, vega 0.0000)
- Black-76 premium 0.00 — implied vol n/a (premium below the zero-vol floor — honest None) (input 0.5320)
- second opinion (matchgorithm GBDT over telemetry exposure): S' 1.98 vs S 7374.87 — Δ 7372.90 (100.0%) — [DIVERGENT]
- the engines disagree by 100.0% (> the 20% contract threshold) — both premiums and the delta are printed; a falsifiable cross-check, not one engine's answer
- !! DIVERGENT — the two engines disagree beyond the contract threshold; both premiums are printed above and the delta is the falsifiable record — reconcile before relying on either
- assumptions (contracted, not implied): model = BSM/Black-76; horizon = quarter; risk-free proxy = 0.03 (config [economics] risk_free_rate — placeholder pending treasury calibration (disclosed, not implied)); lognormal loss process
- provenance: Black-Scholes-Merton (1973) / Black-76 (1976) pricing analogy (standard formulation) — declared assumptions only — lognormal loss process, quarter horizon, disclosed proxy; a decision lens, never a hedge instrument

### Almgren-Chriss mitigation schedule (horizon 30 days, κ 0.0383)

- urgency multiplier u = 2.00 (derived): derived from the k-means risk tier (tier 0 of 3, rank 0 by mean telemetry exposure) — bounded scaling [0.5, 2]
- matchgorithm tier: cluster 0 (of 3) — rank 0 by mean telemetry exposure
| day | execute | exposure left | disruption | residual loss |
|---|---|---|---|---|
| 1 | 340.39 | 7034.48 | 53.26 | 2.89 |
| 2 | 330.05 | 6704.44 | 50.07 | 2.76 |
| 3 | 320.19 | 6384.24 | 47.13 | 2.62 |
| 4 | 310.81 | 6073.44 | 44.40 | 2.50 |
| 5 | 301.88 | 5771.55 | 41.89 | 2.37 |
| 6 | 293.40 | 5478.16 | 39.57 | 2.25 |
| 7 | 285.35 | 5192.81 | 37.43 | 2.13 |
| 8 | 277.71 | 4915.10 | 35.45 | 2.02 |
| 9 | 270.49 | 4644.61 | 33.63 | 1.91 |
| 10 | 263.66 | 4380.95 | 31.95 | 1.80 |
| 11 | 257.22 | 4123.72 | 30.41 | 1.69 |
| 12 | 251.16 | 3872.56 | 29.00 | 1.59 |
| 13 | 245.47 | 3627.09 | 27.70 | 1.49 |
| 14 | 240.14 | 3386.96 | 26.51 | 1.39 |
| 15 | 235.16 | 3151.80 | 25.42 | 1.30 |
| 16 | 230.53 | 2921.27 | 24.43 | 1.20 |
| 17 | 226.23 | 2695.04 | 23.53 | 1.11 |
| 18 | 222.27 | 2472.77 | 22.71 | 1.02 |
| 19 | 218.64 | 2254.13 | 21.97 | 0.93 |
| 20 | 215.32 | 2038.81 | 21.31 | 0.84 |
| 21 | 212.33 | 1826.48 | 20.72 | 0.75 |
| 22 | 209.64 | 1616.84 | 20.20 | 0.66 |
| 23 | 207.27 | 1409.58 | 19.75 | 0.58 |
| 24 | 205.19 | 1204.38 | 19.35 | 0.49 |
| 25 | 203.42 | 1000.96 | 19.02 | 0.41 |
| 26 | 201.95 | 799.01 | 18.75 | 0.33 |
| 27 | 200.78 | 598.23 | 18.53 | 0.25 |
| 28 | 199.90 | 398.33 | 18.37 | 0.16 |
| 29 | 199.31 | 199.02 | 18.26 | 0.08 |
| 30 | 199.02 | 0.00 | 18.21 | 0.00 |

- totals: disruption 858.90 + accrual 39.52 = schedule cost 898.43 — first step inside the 24 h clock: yes
- preregistered baselines: immediate 25000.00 (A), deadline 25090.92 (B) — optimized beats both: yes (supported at this λ on these inputs)

- provenance: Almgren-Chriss (2000, 2001) optimal execution, adapted to cyber mitigation (adaptation per docs/economics.md mapping table) — temporary impact → disruption η(Δx)², permanent analog → exposure accrual σ·x; decision aid on contracted assumptions, baselines preregistered with every schedule

### controls to execute next (NIST 800-53, priority-ranked)

- SC-28 Protection of Information at Rest (surface rank 1) ⇐ d3f:DiskEncryption (Disk Encryption) — satisfies: NIS2, CER, GDPR, SG-PDPA+CSA+MAS-TRM — living record: not-in-living-registry
- SC-8 Transmission Confidentiality and Integrity (surface rank 1) ⇐ d3f:DiskEncryption (Disk Encryption) — satisfies: NIS2, CER, GDPR, SG-PDPA+CSA+MAS-TRM — living record: not-in-living-registry

- provenance: NIST SP 800-53 Rev. 5 control catalog × D3FEND mapping (Rev. 5 (living.toml NIST-800-53 registry 2026-12-15)) — control names verified against the Rev. 5 control list; D3FEND ids resolve in the ingested ontology; unverified-against-text mappings stay flagged

### cost breakdown (cents-exact)

- mitigation disruption: 858.90
- exposure accrual (while executing): 39.52
- surface schedule cost: 898.42 (= disruption + accrual, exact)
- expected-loss reduction (accrual avoided versus holding to the horizon): 51.40

## Surface: dc-fabric (service, criticality 5) — asset 2200000.00 EUR, cutover 90000.00

### severity (CVSS v3.1 + v4.0)

- no correlated CVE lands on this surface (no CWE overlap) — recorded, never invented
- distribution: 0 CVE(s) — mean -0.00 (NONE) median 0.00 max 0.00

### loss curve (quarter, EUR) — ALE ≤ asset gate: PASS

- mean quarterly 59871.69 (SE ±161.44) — ALE annualized 239486.75 — asset 2200000.00
- percentiles: P50 47664.26 | P90 92974.87 | P95 120886.68 | P99 207354.18
- exceedance (loss ≥ x): ≥75000: 0.1696, ≥150000: 0.0270, ≥375000: 0.0013, ≥750000: 0.0001
- lognormal fit (method of moments): μln 10.847180 σln 0.552774 (reporting lens — the simulated percentiles stay the curve)
- provenance: FAIR-U loss model (mitred-quantify convention), quarter horizon (mitred.econ/v1) — calibration placeholder — tenant-owned distributions; provenance on every number

### BSM delay option (pricing analogy — declared assumptions)

- S 59871.69 (quarterly expected exposure) | K 90000.00 (cutover) | T 0.0821 y | premium 1096.93 (Δ 0.1313, vega 3654.9222)
- Black-76 premium 1096.93 — implied vol 1.1055 (input 1.1055)
- second opinion (matchgorithm GBDT over telemetry exposure): S' 51734.75 vs S 59871.69 — Δ 8136.94 (13.6%) — [HIGH]
- the engines agree within the 20% contract threshold (Δ 13.6%) — confidence HIGH
- assumptions (contracted, not implied): model = BSM/Black-76; horizon = quarter; risk-free proxy = 0.03 (config [economics] risk_free_rate — placeholder pending treasury calibration (disclosed, not implied)); lognormal loss process
- provenance: Black-Scholes-Merton (1973) / Black-76 (1976) pricing analogy (standard formulation) — declared assumptions only — lognormal loss process, quarter horizon, disclosed proxy; a decision lens, never a hedge instrument

### Almgren-Chriss mitigation schedule (horizon 30 days, κ 0.2161)

- urgency multiplier u = 1.25 (derived): derived from the k-means risk tier (tier 1 of 3, rank 1 by mean telemetry exposure) — bounded scaling [0.5, 2]
- matchgorithm tier: cluster 1 (of 3) — rank 1 by mean telemetry exposure
| day | execute | exposure left | disruption | residual loss |
|---|---|---|---|---|
| 1 | 11637.34 | 48234.34 | 3400.22 | 33.04 |
| 2 | 9375.40 | 38858.94 | 2206.88 | 26.62 |
| 3 | 7553.12 | 31305.82 | 1432.36 | 21.44 |
| 4 | 6085.04 | 25220.78 | 929.66 | 17.27 |
| 5 | 4902.32 | 20318.46 | 603.40 | 13.92 |
| 6 | 3949.49 | 16368.98 | 391.63 | 11.21 |
| 7 | 3181.87 | 13187.11 | 254.19 | 9.03 |
| 8 | 2563.46 | 10623.65 | 164.99 | 7.28 |
| 9 | 2065.27 | 8558.38 | 107.09 | 5.86 |
| 10 | 1663.92 | 6894.46 | 69.51 | 4.72 |
| 11 | 1340.61 | 5553.85 | 45.12 | 3.80 |
| 12 | 1080.16 | 4473.69 | 29.29 | 3.06 |
| 13 | 870.37 | 3603.33 | 19.02 | 2.47 |
| 14 | 701.39 | 2901.93 | 12.35 | 1.99 |
| 15 | 565.30 | 2336.63 | 8.02 | 1.60 |
| 16 | 455.73 | 1880.90 | 5.21 | 1.29 |
| 17 | 367.52 | 1513.38 | 3.39 | 1.04 |
| 18 | 296.56 | 1216.82 | 2.21 | 0.83 |
| 19 | 239.49 | 977.33 | 1.44 | 0.67 |
| 20 | 193.66 | 783.67 | 0.94 | 0.54 |
| 21 | 156.91 | 626.76 | 0.62 | 0.43 |
| 22 | 127.52 | 499.24 | 0.41 | 0.34 |
| 23 | 104.11 | 395.13 | 0.27 | 0.27 |
| 24 | 85.58 | 309.55 | 0.18 | 0.21 |
| 25 | 71.06 | 238.49 | 0.13 | 0.16 |
| 26 | 59.88 | 178.61 | 0.09 | 0.12 |
| 27 | 51.50 | 127.11 | 0.07 | 0.09 |
| 28 | 45.54 | 81.57 | 0.05 | 0.06 |
| 29 | 41.72 | 39.85 | 0.04 | 0.03 |
| 30 | 39.85 | 0.00 | 0.04 | 0.00 |

- totals: disruption 9688.85 + accrual 169.39 = schedule cost 9858.24 — first step inside the 24 h clock: yes
- preregistered baselines: immediate 90000.00 (A), deadline 91230.24 (B) — optimized beats both: yes (supported at this λ on these inputs)

- provenance: Almgren-Chriss (2000, 2001) optimal execution, adapted to cyber mitigation (adaptation per docs/economics.md mapping table) — temporary impact → disruption η(Δx)², permanent analog → exposure accrual σ·x; decision aid on contracted assumptions, baselines preregistered with every schedule

### controls to execute next (NIST 800-53, priority-ranked)

- SI-4 System Monitoring (surface rank 2) ⇐ d3f:NetworkTrafficAnalysis (Network Traffic Analysis) — satisfies: NIS2, CER, GDPR, SG-PDPA+CSA+MAS-TRM — living record: not-in-living-registry
- AU-2 Event Logging (surface rank 2) ⇐ d3f:NetworkTrafficAnalysis (Network Traffic Analysis) — satisfies: NIS2, CER, GDPR, SG-PDPA+CSA+MAS-TRM — living record: planned

- provenance: NIST SP 800-53 Rev. 5 control catalog × D3FEND mapping (Rev. 5 (living.toml NIST-800-53 registry 2026-12-15)) — control names verified against the Rev. 5 control list; D3FEND ids resolve in the ingested ontology; unverified-against-text mappings stay flagged

### cost breakdown (cents-exact)

- mitigation disruption: 9688.85
- exposure accrual (while executing): 169.39
- surface schedule cost: 9858.24 (= disruption + accrual, exact)
- expected-loss reduction (accrual avoided versus holding to the horizon): 1060.85

## Surface: hl7-interface (service, criticality 4) — asset 600000.00 EUR, cutover 45000.00

### severity (CVSS v3.1 + v4.0)

- CVE-2026-7001 (CWE-22) → CAPEC CAPEC-126 : base 7.5 HIGH (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N; no v4.0 row), source nvd@nist.gov, published 2026-02-03T10:14:00.000
- distribution: 1 CVE(s) — mean 7.50 (HIGH) median 7.50 max 7.50

### loss curve (quarter, EUR) — ALE ≤ asset gate: PASS

- mean quarterly 22392.38 (SE ±24.79) — ALE annualized 89569.53 — asset 600000.00
- percentiles: P50 20815.91 | P90 28372.86 | P95 32564.17 | P99 44067.67
- exceedance (loss ≥ x): ≥22500: 0.3180, ≥45000: 0.0088, ≥112500: 0.0000, ≥225000: 0.0000
- lognormal fit (method of moments): μln 9.987220 σln 0.241892 (reporting lens — the simulated percentiles stay the curve)
- provenance: FAIR-U loss model (mitred-quantify convention), quarter horizon (mitred.econ/v1) — calibration placeholder — tenant-owned distributions; provenance on every number

### BSM delay option (pricing analogy — declared assumptions)

- S 22392.38 (quarterly expected exposure) | K 45000.00 (cutover) | T 0.0821 y | premium 0.00 (Δ 0.0000, vega 0.0124)
- Black-76 premium 0.00 — implied vol 0.4838 (input 0.4838)
- second opinion (matchgorithm GBDT over telemetry exposure): S' 155206.88 vs S 22392.38 — Δ 132814.49 (593.1%) — [DIVERGENT]
- the engines disagree by 593.1% (> the 20% contract threshold) — both premiums and the delta are printed; a falsifiable cross-check, not one engine's answer
- !! DIVERGENT — the two engines disagree beyond the contract threshold; both premiums are printed above and the delta is the falsifiable record — reconcile before relying on either
- assumptions (contracted, not implied): model = BSM/Black-76; horizon = quarter; risk-free proxy = 0.03 (config [economics] risk_free_rate — placeholder pending treasury calibration (disclosed, not implied)); lognormal loss process
- provenance: Black-Scholes-Merton (1973) / Black-76 (1976) pricing analogy (standard formulation) — declared assumptions only — lognormal loss process, quarter horizon, disclosed proxy; a decision lens, never a hedge instrument

### Almgren-Chriss mitigation schedule (horizon 30 days, κ 0.1735)

- urgency multiplier u = 2.00 (derived): derived from the k-means risk tier (tier 0 of 3, rank 0 by mean telemetry exposure) — bounded scaling [0.5, 2]
- matchgorithm tier: cluster 0 (of 3) — rank 0 by mean telemetry exposure
| day | execute | exposure left | disruption | residual loss |
|---|---|---|---|---|
| 1 | 3567.36 | 18825.03 | 1142.10 | 15.47 |
| 2 | 2999.12 | 15825.91 | 807.23 | 13.01 |
| 3 | 2521.41 | 13304.50 | 570.56 | 10.94 |
| 4 | 2119.81 | 11184.69 | 403.28 | 9.19 |
| 5 | 1782.20 | 9402.49 | 285.05 | 7.73 |
| 6 | 1498.38 | 7904.11 | 201.49 | 6.50 |
| 7 | 1259.80 | 6644.31 | 142.43 | 5.46 |
| 8 | 1059.24 | 5585.08 | 100.69 | 4.59 |
| 9 | 890.65 | 4694.43 | 71.19 | 3.86 |
| 10 | 748.95 | 3945.48 | 50.34 | 3.24 |
| 11 | 629.85 | 3315.63 | 35.60 | 2.73 |
| 12 | 529.77 | 2785.86 | 25.19 | 2.29 |
| 13 | 445.68 | 2340.19 | 17.83 | 1.92 |
| 14 | 375.04 | 1965.15 | 12.62 | 1.62 |
| 15 | 315.72 | 1649.44 | 8.95 | 1.36 |
| 16 | 265.93 | 1383.51 | 6.35 | 1.14 |
| 17 | 224.17 | 1159.34 | 4.51 | 0.95 |
| 18 | 189.17 | 970.16 | 3.21 | 0.80 |
| 19 | 159.89 | 810.28 | 2.29 | 0.67 |
| 20 | 135.43 | 674.85 | 1.65 | 0.55 |
| 21 | 115.06 | 559.79 | 1.19 | 0.46 |
| 22 | 98.16 | 461.62 | 0.86 | 0.38 |
| 23 | 84.23 | 377.40 | 0.64 | 0.31 |
| 24 | 72.84 | 304.56 | 0.48 | 0.25 |
| 25 | 63.64 | 240.92 | 0.36 | 0.20 |
| 26 | 56.37 | 184.55 | 0.29 | 0.15 |
| 27 | 50.80 | 133.75 | 0.23 | 0.11 |
| 28 | 46.76 | 86.98 | 0.20 | 0.07 |
| 29 | 44.14 | 42.84 | 0.17 | 0.04 |
| 30 | 42.84 | 0.00 | 0.16 | 0.00 |

- totals: disruption 3897.15 + accrual 95.97 = schedule cost 3993.12 — first step inside the 24 h clock: yes
- preregistered baselines: immediate 45000.00 (A), deadline 45552.14 (B) — optimized beats both: yes (supported at this λ on these inputs)

- provenance: Almgren-Chriss (2000, 2001) optimal execution, adapted to cyber mitigation (adaptation per docs/economics.md mapping table) — temporary impact → disruption η(Δx)², permanent analog → exposure accrual σ·x; decision aid on contracted assumptions, baselines preregistered with every schedule

### controls to execute next (NIST 800-53, priority-ranked)

- AC-3 Access Enforcement (surface rank 3) ⇐ d3f:MultiFactorAuthentication (Multi-Factor Authentication) — satisfies: NIS2, CER, GDPR, SG-PDPA+CSA+MAS-TRM — living record: in-progress
- IA-5 Authenticator Management (surface rank 3) ⇐ d3f:CredentialRotation (Credential Rotation) — satisfies: NIS2, CER, GDPR, SG-PDPA+CSA+MAS-TRM — living record: not-in-living-registry

- provenance: NIST SP 800-53 Rev. 5 control catalog × D3FEND mapping (Rev. 5 (living.toml NIST-800-53 registry 2026-12-15)) — control names verified against the Rev. 5 control list; D3FEND ids resolve in the ingested ontology; unverified-against-text mappings stay flagged

### cost breakdown (cents-exact)

- mitigation disruption: 3897.15
- exposure accrual (while executing): 95.97
- surface schedule cost: 3993.12 (= disruption + accrual, exact)
- expected-loss reduction (accrual avoided versus holding to the horizon): 456.17

## Surface: phr-api (service, criticality 5) — asset 950000.00 EUR, cutover 60000.00

### severity (CVSS v3.1 + v4.0)

- CVE-2026-7002 (CWE-89) → CAPEC CAPEC-66 : base 9.8 CRITICAL (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H; v4.0 base 9.4), source cna@healthdc.example, published 2026-03-11T08:00:00.000
- distribution: 1 CVE(s) — mean 9.80 (CRITICAL) median 9.80 max 9.80

### loss curve (quarter, EUR) — ALE ≤ asset gate: PASS

- mean quarterly 103058.06 (SE ±102.29) — ALE annualized 412232.26 — asset 950000.00
- percentiles: P50 95037.70 | P90 129292.46 | P95 146596.39 | P99 194250.56
- exceedance (loss ≥ x): ≥35000: 1.0000, ≥70000: 0.9970, ≥175000: 0.0186, ≥350000: 0.0001
- lognormal fit (method of moments): μln 11.519405 σln 0.217454 (reporting lens — the simulated percentiles stay the curve)
- provenance: FAIR-U loss model (mitred-quantify convention), quarter horizon (mitred.econ/v1) — calibration placeholder — tenant-owned distributions; provenance on every number

### BSM delay option (pricing analogy — declared assumptions)

- S 103058.06 (quarterly expected exposure) | K 60000.00 (cutover) | T 0.0821 y | premium 43205.74 (Δ 1.0000, vega 0.6682)
- Black-76 premium 43205.74 — implied vol 0.4349 (input 0.4349)
- second opinion (matchgorithm GBDT over telemetry exposure): S' 1.98 vs S 103058.06 — Δ 103056.09 (100.0%) — [DIVERGENT]
- the engines disagree by 100.0% (> the 20% contract threshold) — both premiums and the delta are printed; a falsifiable cross-check, not one engine's answer
- !! DIVERGENT — the two engines disagree beyond the contract threshold; both premiums are printed above and the delta is the falsifiable record — reconcile before relying on either
- assumptions (contracted, not implied): model = BSM/Black-76; horizon = quarter; risk-free proxy = 0.03 (config [economics] risk_free_rate — placeholder pending treasury calibration (disclosed, not implied)); lognormal loss process
- provenance: Black-Scholes-Merton (1973) / Black-76 (1976) pricing analogy (standard formulation) — declared assumptions only — lognormal loss process, quarter horizon, disclosed proxy; a decision lens, never a hedge instrument

### Almgren-Chriss mitigation schedule (horizon 30 days, κ 1.3832)

- urgency multiplier u = 0.50 (derived): derived from the k-means risk tier (tier 2 of 3, rank 2 by mean telemetry exposure) — bounded scaling [0.5, 2]
- matchgorithm tier: cluster 2 (of 3) — rank 2 by mean telemetry exposure
| day | execute | exposure left | disruption | residual loss |
|---|---|---|---|---|
| 1 | 77214.50 | 25843.56 | 33681.01 | 84.97 |
| 2 | 19362.85 | 6480.71 | 2118.00 | 21.31 |
| 3 | 4855.56 | 1625.15 | 133.19 | 5.34 |
| 4 | 1217.62 | 407.53 | 8.38 | 1.34 |
| 5 | 305.34 | 102.20 | 0.53 | 0.34 |
| 6 | 76.57 | 25.63 | 0.03 | 0.08 |
| 7 | 19.20 | 6.43 | 0.00 | 0.02 |
| 8 | 4.81 | 1.61 | 0.00 | 0.01 |
| 9 | 1.21 | 0.40 | 0.00 | 0.00 |
| 10 | 0.30 | 0.10 | 0.00 | 0.00 |
| 11 | 0.08 | 0.03 | 0.00 | 0.00 |
| 12 | 0.02 | 0.01 | 0.00 | 0.00 |
| 13 | 0.00 | 0.00 | 0.00 | 0.00 |
| 14 | 0.00 | 0.00 | 0.00 | 0.00 |
| 15 | 0.00 | 0.00 | 0.00 | 0.00 |
| 16 | 0.00 | 0.00 | 0.00 | 0.00 |
| 17 | 0.00 | 0.00 | 0.00 | 0.00 |
| 18 | 0.00 | 0.00 | 0.00 | 0.00 |
| 19 | 0.00 | 0.00 | 0.00 | 0.00 |
| 20 | 0.00 | 0.00 | 0.00 | 0.00 |
| 21 | 0.00 | 0.00 | 0.00 | 0.00 |
| 22 | 0.00 | 0.00 | 0.00 | 0.00 |
| 23 | 0.00 | 0.00 | 0.00 | 0.00 |
| 24 | 0.00 | 0.00 | 0.00 | 0.00 |
| 25 | 0.00 | 0.00 | 0.00 | 0.00 |
| 26 | 0.00 | 0.00 | 0.00 | 0.00 |
| 27 | 0.00 | 0.00 | 0.00 | 0.00 |
| 28 | 0.00 | 0.00 | 0.00 | 0.00 |
| 29 | 0.00 | 0.00 | 0.00 | 0.00 |
| 30 | 0.00 | 0.00 | 0.00 | 0.00 |

- totals: disruption 35941.13 + accrual 113.40 = schedule cost 36054.53 — first step inside the 24 h clock: yes
- preregistered baselines: immediate 60000.00 (A), deadline 70164.63 (B) — optimized beats both: yes (supported at this λ on these inputs)

- provenance: Almgren-Chriss (2000, 2001) optimal execution, adapted to cyber mitigation (adaptation per docs/economics.md mapping table) — temporary impact → disruption η(Δx)², permanent analog → exposure accrual σ·x; decision aid on contracted assumptions, baselines preregistered with every schedule

### controls to execute next (NIST 800-53, priority-ranked)

- AC-3 Access Enforcement (surface rank 4) ⇐ d3f:MultiFactorAuthentication (Multi-Factor Authentication) — satisfies: NIS2, CER, GDPR, SG-PDPA+CSA+MAS-TRM — living record: in-progress

- provenance: NIST SP 800-53 Rev. 5 control catalog × D3FEND mapping (Rev. 5 (living.toml NIST-800-53 registry 2026-12-15)) — control names verified against the Rev. 5 control list; D3FEND ids resolve in the ingested ontology; unverified-against-text mappings stay flagged

### cost breakdown (cents-exact)

- mitigation disruption: 35941.13
- exposure accrual (while executing): 113.40
- surface schedule cost: 36054.53 (= disruption + accrual, exact)
- expected-loss reduction (accrual avoided versus holding to the horizon): 10051.23

## Surface: phr-vault (asset, criticality 5) — asset 1800000.00 EUR, cutover 140000.00

### severity (CVSS v3.1 + v4.0)

- CVE-2026-7001 (CWE-22) → CAPEC CAPEC-126 : base 7.5 HIGH (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N; no v4.0 row), source nvd@nist.gov, published 2026-02-03T10:14:00.000
- distribution: 1 CVE(s) — mean 7.50 (HIGH) median 7.50 max 7.50

### loss curve (quarter, EUR) — ALE ≤ asset gate: PASS

- mean quarterly 65983.32 (SE ±112.68) — ALE annualized 263933.27 — asset 1800000.00
- percentiles: P50 57252.68 | P90 92114.48 | P95 111768.31 | P99 167925.35
- exceedance (loss ≥ x): ≥60000: 0.4231, ≥120000: 0.0382, ≥300000: 0.0005, ≥600000: 0.0000
- lognormal fit (method of moments): μln 11.030176 σln 0.366008 (reporting lens — the simulated percentiles stay the curve)
- provenance: FAIR-U loss model (mitred-quantify convention), quarter horizon (mitred.econ/v1) — calibration placeholder — tenant-owned distributions; provenance on every number

### BSM delay option (pricing analogy — declared assumptions)

- S 65983.32 (quarterly expected exposure) | K 140000.00 (cutover) | T 0.0821 y | premium 0.87 (Δ 0.0003, vega 18.3832)
- Black-76 premium 0.87 — implied vol 0.7320 (input 0.7320)
- second opinion (matchgorithm GBDT over telemetry exposure): S' 51734.75 vs S 65983.32 — Δ 14248.57 (21.6%) — [DIVERGENT]
- the engines disagree by 21.6% (> the 20% contract threshold) — both premiums and the delta are printed; a falsifiable cross-check, not one engine's answer
- !! DIVERGENT — the two engines disagree beyond the contract threshold; both premiums are printed above and the delta is the falsifiable record — reconcile before relying on either
- assumptions (contracted, not implied): model = BSM/Black-76; horizon = quarter; risk-free proxy = 0.03 (config [economics] risk_free_rate — placeholder pending treasury calibration (disclosed, not implied)); lognormal loss process
- provenance: Black-Scholes-Merton (1973) / Black-76 (1976) pricing analogy (standard formulation) — declared assumptions only — lognormal loss process, quarter horizon, disclosed proxy; a decision lens, never a hedge instrument

### Almgren-Chriss mitigation schedule (horizon 30 days, κ 0.3056)

- urgency multiplier u = 1.25 (derived): derived from the k-means risk tier (tier 1 of 3, rank 1 by mean telemetry exposure) — bounded scaling [0.5, 2]
- matchgorithm tier: cluster 1 (of 3) — rank 1 by mean telemetry exposure
| day | execute | exposure left | disruption | residual loss |
|---|---|---|---|---|
| 1 | 17373.07 | 48610.25 | 9705.39 | 53.27 |
| 2 | 12798.83 | 35811.42 | 5267.45 | 39.25 |
| 3 | 9428.96 | 26382.45 | 2858.83 | 28.91 |
| 4 | 6946.37 | 19436.09 | 1551.58 | 21.30 |
| 5 | 5117.42 | 14318.66 | 842.10 | 15.69 |
| 6 | 3770.03 | 10548.63 | 457.04 | 11.56 |
| 7 | 2777.40 | 7771.23 | 248.05 | 8.52 |
| 8 | 2046.13 | 5725.10 | 134.62 | 6.27 |
| 9 | 1507.39 | 4217.70 | 73.07 | 4.62 |
| 10 | 1110.51 | 3107.20 | 39.66 | 3.41 |
| 11 | 818.12 | 2289.08 | 21.52 | 2.51 |
| 12 | 602.72 | 1686.36 | 11.68 | 1.85 |
| 13 | 444.03 | 1242.34 | 6.34 | 1.36 |
| 14 | 327.12 | 915.21 | 3.44 | 1.00 |
| 15 | 241.00 | 674.21 | 1.87 | 0.74 |
| 16 | 177.56 | 496.65 | 1.01 | 0.54 |
| 17 | 130.82 | 365.82 | 0.55 | 0.40 |
| 18 | 96.40 | 269.42 | 0.30 | 0.30 |
| 19 | 71.05 | 198.38 | 0.16 | 0.22 |
| 20 | 52.38 | 146.00 | 0.09 | 0.16 |
| 21 | 38.64 | 107.36 | 0.05 | 0.12 |
| 22 | 28.54 | 78.82 | 0.03 | 0.09 |
| 23 | 21.12 | 57.69 | 0.01 | 0.06 |
| 24 | 15.69 | 42.00 | 0.01 | 0.05 |
| 25 | 11.74 | 30.26 | 0.00 | 0.03 |
| 26 | 8.89 | 21.36 | 0.00 | 0.02 |
| 27 | 6.88 | 14.48 | 0.00 | 0.02 |
| 28 | 5.52 | 8.96 | 0.00 | 0.01 |
| 29 | 4.68 | 4.28 | 0.00 | 0.00 |
| 30 | 4.28 | 0.00 | 0.00 | 0.00 |

- totals: disruption 21224.85 + accrual 202.28 = schedule cost 21427.12 — first step inside the 24 h clock: yes
- preregistered baselines: immediate 140000.00 (A), deadline 142169.31 (B) — optimized beats both: yes (supported at this λ on these inputs)

- provenance: Almgren-Chriss (2000, 2001) optimal execution, adapted to cyber mitigation (adaptation per docs/economics.md mapping table) — temporary impact → disruption η(Δx)², permanent analog → exposure accrual σ·x; decision aid on contracted assumptions, baselines preregistered with every schedule

### controls to execute next (NIST 800-53, priority-ranked)

- AC-3 Access Enforcement (surface rank 5) ⇐ d3f:MultiFactorAuthentication (Multi-Factor Authentication) — satisfies: NIS2, CER, GDPR, SG-PDPA+CSA+MAS-TRM — living record: in-progress

- provenance: NIST SP 800-53 Rev. 5 control catalog × D3FEND mapping (Rev. 5 (living.toml NIST-800-53 registry 2026-12-15)) — control names verified against the Rev. 5 control list; D3FEND ids resolve in the ingested ontology; unverified-against-text mappings stay flagged

### cost breakdown (cents-exact)

- mitigation disruption: 21224.85
- exposure accrual (while executing): 202.28
- surface schedule cost: 21427.13 (= disruption + accrual, exact)
- expected-loss reduction (accrual avoided versus holding to the horizon): 1967.04

## Deadline calendar (regulation registry — the deadline authority)

- NIS2 | Art.23(3) early warning | early-warning | 24 h (1 d) | EMEA | NIS2 Directive (EU) 2022/2555 Art. 23: 24-hour early warning, verified in economics.md Phase 2; early warning indicates suspected cause and containment measures (Art. 23(4)).
- NIS2 | Art.23(3) incident notification | notification | 72 h (3 d) | EMEA | NIS2 Art. 23: 72-hour incident notification, verified in economics.md Phase 2.
- NIS2 | Art.23(3) final report | final-report | 720 h (30 d) | EMEA | NIS2 Art. 23: final report within one month, verified in economics.md Phase 2.
- CER | Art.15(5) incident notification | notification | 24 h (1 d) | EMEA | CER Directive (EU) 2022/2557: entities notify their competent authority without undue delay; the 24-hour figure follows the NIS2-aligned transposition practice recorded in living.toml — VERIFY against the national designation law of record before operational use.
- GDPR | Art.33(1) breach notification | breach-notification | 72 h (3 d) | EMEA | GDPR (EU) 2016/679 Art. 33: notification within 72 hours of becoming aware, standard text; economics.md lists GDPR breach notification in scope.
- SG-PDPA+CSA+MAS-TRM | PDPA Part IV data breach notification | breach-notification | 72 h (3 d) | ASEAN | Singapore PDPA Part IV: notify the PDPC within 3 days (72 h) of assessing a notifiable breach — living.toml row 'PDPA Part IV data breach notification (3 days)'.
- SG-PDPA+CSA+MAS-TRM | Cybersecurity Act CII incident report | notification | 0 h (0 d) | ASEAN | Singapore Cybersecurity Act 2018: CII owners report incidents to the CSA; living.toml maps the obligation, economics.md flags the reported window for verification against CSA text (economics.md Phase 5).

## Totals (cost decomposition, cents-exact)

- mitigation disruption total: 71610.88
- exposure accrual total: 620.56
- schedule cost total: 72231.44 (== disruption + accrual, exact in cents)
- expected-loss reduction total: 13586.69

## Honest limits

- BSM is a pricing analogy with declared assumptions (lognormal loss process, quarter horizon, disclosed risk-free proxy) — a decision lens, never a hedge instrument; cyber loss is fat-tailed, ALE stays the baseline.
- Almgren-Chriss schedules are a decision aid on contracted assumptions: linear impact, no jumps; the schedule is *supported* only where it beats both preregistered baselines — otherwise the run reports `inconclusive` (PR #9 falsifiability discipline, adopted).
- The Monte Carlo proves the computation, not the economics: tenant loss inputs are calibration placeholders; provenance sits on every number.
- Deadline data is engineering data for scheduling gates, sourced in the regulation registry — NOT legal advice.
