# MITRE risk-financial report — Ardmore Regional Health Data Centre (ECONOMIC-GATES wave)

- tenant: NIS2 sector health — CER critical entity: yes — markets: EMEA, ASEAN — currency EUR
- regimes (declared): NIS2, CER, GDPR, SG-PDPA+CSA+MAS-TRM — binding: NIS2 | Art.23(3) final report | 720 h = 30 days
- front-load clock: 24 h (earliest applicable notice) — schedule horizon: 30 days
- ontology: 6 techniques / 2 weaknesses / 6 defenses / 2 patterns — CVSS correlation: 2 correlated / 2 unresolved
- run of record: seed 42 (splitmix64) — paths 100000 × 2 per surface — convergence tolerance 0.05

- provenance: GRC tenant fixture: Ardmore Regional Health Data Centre (mitred.econ.tenant/v1) — authored fixture — ECONOMIC-GATES wave validated use case (2026-12-15); loss inputs are calibration placeholders
- provenance: regulation-deadlines.toml (the mitred regulation registry) (mitred.econ.deadlines/v1) — living.toml [[frameworks]] rows (2026-12-15) + docs/economics.md market tables (verified 2026-12-10) — NOT legal advice
- provenance: authored sample for the ECONOMIC-GATES wave (2026-12-15) — NVD CVE API 2.0 response shape; live-feed retrieval is the documented follow-up (docs/economics.md) (NVD CVE API 2.0 shape) — sample data, MIT; NVD and CVSS are NIST/FIRST work — attribution rules per docs/sources.md
- provenance: FIRST CVSS specifications (v3.1 + v4.0) — qualitative scales verified against the FIRST rating tables; scores are NVD/CNA published values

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
- assumptions (contracted, not implied): model = BSM/Black-76; horizon = quarter; risk-free proxy = 0.03 (config [economics] risk_free_rate — placeholder pending treasury calibration (disclosed, not implied)); lognormal loss process
- provenance: Black-Scholes-Merton (1973) / Black-76 (1976) pricing analogy (standard formulation) — declared assumptions only — lognormal loss process, quarter horizon, disclosed proxy; a decision lens, never a hedge instrument

### Almgren-Chriss mitigation schedule (horizon 30 days, κ 0.0271)

| day | execute | exposure left | disruption | residual loss |
|---|---|---|---|---|
| 1 | 295.10 | 7079.77 | 40.03 | 2.91 |
| 2 | 289.90 | 6789.87 | 38.63 | 2.79 |
| 3 | 284.91 | 6504.96 | 37.31 | 2.67 |
| 4 | 280.13 | 6224.84 | 36.07 | 2.56 |
| 5 | 275.55 | 5949.28 | 34.90 | 2.44 |
| 6 | 271.18 | 5678.10 | 33.80 | 2.33 |
| 7 | 267.01 | 5411.09 | 32.77 | 2.22 |
| 8 | 263.03 | 5148.06 | 31.80 | 2.12 |
| 9 | 259.25 | 4888.81 | 30.89 | 2.01 |
| 10 | 255.66 | 4633.15 | 30.04 | 1.90 |
| 11 | 252.25 | 4380.90 | 29.25 | 1.80 |
| 12 | 249.03 | 4131.87 | 28.51 | 1.70 |
| 13 | 246.00 | 3885.88 | 27.82 | 1.60 |
| 14 | 243.14 | 3642.74 | 27.17 | 1.50 |
| 15 | 240.46 | 3402.27 | 26.58 | 1.40 |
| 16 | 237.96 | 3164.31 | 26.03 | 1.30 |
| 17 | 235.64 | 2928.67 | 25.52 | 1.20 |
| 18 | 233.48 | 2695.19 | 25.06 | 1.11 |
| 19 | 231.50 | 2463.68 | 24.63 | 1.01 |
| 20 | 229.69 | 2233.99 | 24.25 | 0.92 |
| 21 | 228.05 | 2005.94 | 23.91 | 0.82 |
| 22 | 226.58 | 1779.36 | 23.60 | 0.73 |
| 23 | 225.27 | 1554.09 | 23.33 | 0.64 |
| 24 | 224.13 | 1329.96 | 23.09 | 0.55 |
| 25 | 223.15 | 1106.81 | 22.89 | 0.45 |
| 26 | 222.34 | 884.48 | 22.72 | 0.36 |
| 27 | 221.69 | 662.79 | 22.59 | 0.27 |
| 28 | 221.20 | 441.59 | 22.49 | 0.18 |
| 29 | 220.88 | 220.71 | 22.42 | 0.09 |
| 30 | 220.71 | 0.00 | 22.39 | 0.00 |

- totals: disruption 840.50 + accrual 41.60 = schedule cost 882.09 — first step inside the 24 h clock: yes
- preregistered baselines: immediate 25000.00 (A), deadline 25090.92 (B) — optimized beats both: yes (supported at this λ on these inputs)

- provenance: Almgren-Chriss (2000, 2001) optimal execution, adapted to cyber mitigation (adaptation per docs/economics.md mapping table) — temporary impact → disruption η(Δx)², permanent analog → exposure accrual σ·x; decision aid on contracted assumptions, baselines preregistered with every schedule

### controls to execute next (NIST 800-53, priority-ranked)

- SC-28 Protection of Information at Rest (surface rank 1) ⇐ d3f:DiskEncryption (Disk Encryption) — satisfies: NIS2, CER, GDPR, SG-PDPA+CSA+MAS-TRM — living record: not-in-living-registry
- SC-8 Transmission Confidentiality and Integrity (surface rank 1) ⇐ d3f:DiskEncryption (Disk Encryption) — satisfies: NIS2, CER, GDPR, SG-PDPA+CSA+MAS-TRM — living record: not-in-living-registry

- provenance: NIST SP 800-53 Rev. 5 control catalog × D3FEND mapping (Rev. 5 (living.toml NIST-800-53 registry 2026-12-15)) — control names verified against the Rev. 5 control list; D3FEND ids resolve in the ingested ontology; unverified-against-text mappings stay flagged

### cost breakdown (cents-exact)

- mitigation disruption: 840.50
- exposure accrual (while executing): 41.60
- surface schedule cost: 882.10 (= disruption + accrual, exact)
- expected-loss reduction (accrual avoided versus holding to the horizon): 49.32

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
- assumptions (contracted, not implied): model = BSM/Black-76; horizon = quarter; risk-free proxy = 0.03 (config [economics] risk_free_rate — placeholder pending treasury calibration (disclosed, not implied)); lognormal loss process
- provenance: Black-Scholes-Merton (1973) / Black-76 (1976) pricing analogy (standard formulation) — declared assumptions only — lognormal loss process, quarter horizon, disclosed proxy; a decision lens, never a hedge instrument

### Almgren-Chriss mitigation schedule (horizon 30 days, κ 0.1933)

| day | execute | exposure left | disruption | residual loss |
|---|---|---|---|---|
| 1 | 10524.25 | 49347.44 | 2780.88 | 33.80 |
| 2 | 8674.38 | 40673.06 | 1889.19 | 27.86 |
| 3 | 7149.68 | 33523.37 | 1283.43 | 22.96 |
| 4 | 5893.00 | 27630.37 | 871.91 | 18.92 |
| 5 | 4857.23 | 22773.13 | 592.35 | 15.60 |
| 6 | 4003.54 | 18769.59 | 402.43 | 12.86 |
| 7 | 3299.94 | 15469.65 | 273.41 | 10.60 |
| 8 | 2720.03 | 12749.63 | 185.76 | 8.73 |
| 9 | 2242.09 | 10507.54 | 126.21 | 7.20 |
| 10 | 1848.20 | 8659.34 | 85.76 | 5.93 |
| 11 | 1523.59 | 7135.75 | 58.28 | 4.89 |
| 12 | 1256.09 | 5879.66 | 39.61 | 4.03 |
| 13 | 1035.68 | 4843.98 | 26.93 | 3.32 |
| 14 | 854.10 | 3989.89 | 18.32 | 2.73 |
| 15 | 704.53 | 3285.36 | 12.46 | 2.25 |
| 16 | 581.37 | 2703.98 | 8.49 | 1.85 |
| 17 | 480.01 | 2223.98 | 5.78 | 1.52 |
| 18 | 396.64 | 1827.34 | 3.95 | 1.25 |
| 19 | 328.14 | 1499.20 | 2.70 | 1.03 |
| 20 | 271.94 | 1227.26 | 1.86 | 0.84 |
| 21 | 225.93 | 1001.33 | 1.28 | 0.69 |
| 22 | 188.40 | 812.93 | 0.89 | 0.56 |
| 23 | 157.92 | 655.01 | 0.63 | 0.45 |
| 24 | 133.37 | 521.64 | 0.45 | 0.36 |
| 25 | 113.81 | 407.82 | 0.33 | 0.28 |
| 26 | 98.53 | 309.30 | 0.24 | 0.21 |
| 27 | 86.93 | 222.36 | 0.19 | 0.15 |
| 28 | 78.60 | 143.77 | 0.16 | 0.10 |
| 29 | 73.21 | 70.56 | 0.13 | 0.05 |
| 30 | 70.56 | 0.00 | 0.13 | 0.00 |

- totals: disruption 8674.14 + accrual 191.00 = schedule cost 8865.14 — first step inside the 24 h clock: yes
- preregistered baselines: immediate 90000.00 (A), deadline 91230.24 (B) — optimized beats both: yes (supported at this λ on these inputs)

- provenance: Almgren-Chriss (2000, 2001) optimal execution, adapted to cyber mitigation (adaptation per docs/economics.md mapping table) — temporary impact → disruption η(Δx)², permanent analog → exposure accrual σ·x; decision aid on contracted assumptions, baselines preregistered with every schedule

### controls to execute next (NIST 800-53, priority-ranked)

- SI-4 System Monitoring (surface rank 2) ⇐ d3f:NetworkTrafficAnalysis (Network Traffic Analysis) — satisfies: NIS2, CER, GDPR, SG-PDPA+CSA+MAS-TRM — living record: not-in-living-registry
- AU-2 Event Logging (surface rank 2) ⇐ d3f:NetworkTrafficAnalysis (Network Traffic Analysis) — satisfies: NIS2, CER, GDPR, SG-PDPA+CSA+MAS-TRM — living record: planned

- provenance: NIST SP 800-53 Rev. 5 control catalog × D3FEND mapping (Rev. 5 (living.toml NIST-800-53 registry 2026-12-15)) — control names verified against the Rev. 5 control list; D3FEND ids resolve in the ingested ontology; unverified-against-text mappings stay flagged

### cost breakdown (cents-exact)

- mitigation disruption: 8674.14
- exposure accrual (while executing): 191.00
- surface schedule cost: 8865.14 (= disruption + accrual, exact)
- expected-loss reduction (accrual avoided versus holding to the horizon): 1039.24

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
- assumptions (contracted, not implied): model = BSM/Black-76; horizon = quarter; risk-free proxy = 0.03 (config [economics] risk_free_rate — placeholder pending treasury calibration (disclosed, not implied)); lognormal loss process
- provenance: Black-Scholes-Merton (1973) / Black-76 (1976) pricing analogy (standard formulation) — declared assumptions only — lognormal loss process, quarter horizon, disclosed proxy; a decision lens, never a hedge instrument

### Almgren-Chriss mitigation schedule (horizon 30 days, κ 0.1227)

| day | execute | exposure left | disruption | residual loss |
|---|---|---|---|---|
| 1 | 2589.13 | 19803.25 | 601.62 | 16.28 |
| 2 | 2290.62 | 17512.63 | 470.89 | 14.39 |
| 3 | 2026.64 | 15485.98 | 368.61 | 12.73 |
| 4 | 1793.21 | 13692.77 | 288.59 | 11.25 |
| 5 | 1586.81 | 12105.96 | 225.98 | 9.95 |
| 6 | 1404.33 | 10701.63 | 176.99 | 8.80 |
| 7 | 1243.02 | 9458.61 | 138.66 | 7.77 |
| 8 | 1100.44 | 8358.17 | 108.68 | 6.87 |
| 9 | 974.45 | 7383.72 | 85.22 | 6.07 |
| 10 | 863.15 | 6520.56 | 66.86 | 5.36 |
| 11 | 764.86 | 5755.70 | 52.50 | 4.73 |
| 12 | 678.10 | 5077.60 | 41.27 | 4.17 |
| 13 | 601.57 | 4476.03 | 32.48 | 3.68 |
| 14 | 534.10 | 3941.93 | 25.60 | 3.24 |
| 15 | 474.68 | 3467.26 | 20.22 | 2.85 |
| 16 | 422.41 | 3044.85 | 16.01 | 2.50 |
| 17 | 376.51 | 2668.33 | 12.72 | 2.19 |
| 18 | 336.29 | 2332.04 | 10.15 | 1.92 |
| 19 | 301.14 | 2030.90 | 8.14 | 1.67 |
| 20 | 270.53 | 1760.37 | 6.57 | 1.45 |
| 21 | 243.99 | 1516.38 | 5.34 | 1.25 |
| 22 | 221.14 | 1295.24 | 4.39 | 1.06 |
| 23 | 201.61 | 1093.63 | 3.65 | 0.90 |
| 24 | 185.13 | 908.50 | 3.08 | 0.75 |
| 25 | 171.43 | 737.07 | 2.64 | 0.61 |
| 26 | 160.32 | 576.75 | 2.31 | 0.47 |
| 27 | 151.63 | 425.12 | 2.06 | 0.35 |
| 28 | 145.22 | 279.91 | 1.89 | 0.23 |
| 29 | 141.00 | 138.91 | 1.78 | 0.11 |
| 30 | 138.91 | 0.00 | 1.73 | 0.00 |

- totals: disruption 2786.63 + accrual 133.60 = schedule cost 2920.23 — first step inside the 24 h clock: yes
- preregistered baselines: immediate 45000.00 (A), deadline 45552.14 (B) — optimized beats both: yes (supported at this λ on these inputs)

- provenance: Almgren-Chriss (2000, 2001) optimal execution, adapted to cyber mitigation (adaptation per docs/economics.md mapping table) — temporary impact → disruption η(Δx)², permanent analog → exposure accrual σ·x; decision aid on contracted assumptions, baselines preregistered with every schedule

### controls to execute next (NIST 800-53, priority-ranked)

- AC-3 Access Enforcement (surface rank 3) ⇐ d3f:MultiFactorAuthentication (Multi-Factor Authentication) — satisfies: NIS2, CER, GDPR, SG-PDPA+CSA+MAS-TRM — living record: in-progress
- IA-5 Authenticator Management (surface rank 3) ⇐ d3f:CredentialRotation (Credential Rotation) — satisfies: NIS2, CER, GDPR, SG-PDPA+CSA+MAS-TRM — living record: not-in-living-registry

- provenance: NIST SP 800-53 Rev. 5 control catalog × D3FEND mapping (Rev. 5 (living.toml NIST-800-53 registry 2026-12-15)) — control names verified against the Rev. 5 control list; D3FEND ids resolve in the ingested ontology; unverified-against-text mappings stay flagged

### cost breakdown (cents-exact)

- mitigation disruption: 2786.63
- exposure accrual (while executing): 133.60
- surface schedule cost: 2920.23 (= disruption + accrual, exact)
- expected-loss reduction (accrual avoided versus holding to the horizon): 418.54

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
- assumptions (contracted, not implied): model = BSM/Black-76; horizon = quarter; risk-free proxy = 0.03 (config [economics] risk_free_rate — placeholder pending treasury calibration (disclosed, not implied)); lognormal loss process
- provenance: Black-Scholes-Merton (1973) / Black-76 (1976) pricing analogy (standard formulation) — declared assumptions only — lognormal loss process, quarter horizon, disclosed proxy; a decision lens, never a hedge instrument

### Almgren-Chriss mitigation schedule (horizon 30 days, κ 1.9562)

| day | execute | exposure left | disruption | residual loss |
|---|---|---|---|---|
| 1 | 88485.97 | 14572.10 | 44231.95 | 47.91 |
| 2 | 12511.65 | 2060.45 | 884.33 | 6.77 |
| 3 | 1769.11 | 291.34 | 17.68 | 0.96 |
| 4 | 250.15 | 41.19 | 0.35 | 0.14 |
| 5 | 35.37 | 5.82 | 0.01 | 0.02 |
| 6 | 5.00 | 0.82 | 0.00 | 0.00 |
| 7 | 0.71 | 0.12 | 0.00 | 0.00 |
| 8 | 0.10 | 0.02 | 0.00 | 0.00 |
| 9 | 0.01 | 0.00 | 0.00 | 0.00 |
| 10 | 0.00 | 0.00 | 0.00 | 0.00 |
| 11 | 0.00 | 0.00 | 0.00 | 0.00 |
| 12 | 0.00 | 0.00 | 0.00 | 0.00 |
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

- totals: disruption 45134.33 + accrual 55.80 = schedule cost 45190.13 — first step inside the 24 h clock: yes
- preregistered baselines: immediate 60000.00 (A), deadline 70164.63 (B) — optimized beats both: yes (supported at this λ on these inputs)

- provenance: Almgren-Chriss (2000, 2001) optimal execution, adapted to cyber mitigation (adaptation per docs/economics.md mapping table) — temporary impact → disruption η(Δx)², permanent analog → exposure accrual σ·x; decision aid on contracted assumptions, baselines preregistered with every schedule

### controls to execute next (NIST 800-53, priority-ranked)

- AC-3 Access Enforcement (surface rank 4) ⇐ d3f:MultiFactorAuthentication (Multi-Factor Authentication) — satisfies: NIS2, CER, GDPR, SG-PDPA+CSA+MAS-TRM — living record: in-progress

- provenance: NIST SP 800-53 Rev. 5 control catalog × D3FEND mapping (Rev. 5 (living.toml NIST-800-53 registry 2026-12-15)) — control names verified against the Rev. 5 control list; D3FEND ids resolve in the ingested ontology; unverified-against-text mappings stay flagged

### cost breakdown (cents-exact)

- mitigation disruption: 45134.33
- exposure accrual (while executing): 55.80
- surface schedule cost: 45190.13 (= disruption + accrual, exact)
- expected-loss reduction (accrual avoided versus holding to the horizon): 10108.83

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
- assumptions (contracted, not implied): model = BSM/Black-76; horizon = quarter; risk-free proxy = 0.03 (config [economics] risk_free_rate — placeholder pending treasury calibration (disclosed, not implied)); lognormal loss process
- provenance: Black-Scholes-Merton (1973) / Black-76 (1976) pricing analogy (standard formulation) — declared assumptions only — lognormal loss process, quarter horizon, disclosed proxy; a decision lens, never a hedge instrument

### Almgren-Chriss mitigation schedule (horizon 30 days, κ 0.2733)

| day | execute | exposure left | disruption | residual loss |
|---|---|---|---|---|
| 1 | 15779.36 | 50203.96 | 8006.42 | 55.02 |
| 2 | 12005.86 | 38198.11 | 4634.96 | 41.86 |
| 3 | 9134.76 | 29063.35 | 2683.21 | 31.85 |
| 4 | 6950.26 | 22113.09 | 1553.32 | 24.23 |
| 5 | 5288.17 | 16824.92 | 899.23 | 18.44 |
| 6 | 4023.55 | 12801.37 | 520.57 | 14.03 |
| 7 | 3061.35 | 9740.02 | 301.36 | 10.67 |
| 8 | 2329.26 | 7410.76 | 174.46 | 8.12 |
| 9 | 1772.24 | 5638.51 | 101.00 | 6.18 |
| 10 | 1348.43 | 4290.08 | 58.47 | 4.70 |
| 11 | 1025.98 | 3264.10 | 33.85 | 3.58 |
| 12 | 780.64 | 2483.46 | 19.60 | 2.72 |
| 13 | 593.97 | 1889.49 | 11.34 | 2.07 |
| 14 | 451.95 | 1437.54 | 6.57 | 1.58 |
| 15 | 343.90 | 1093.64 | 3.80 | 1.20 |
| 16 | 261.70 | 831.94 | 2.20 | 0.91 |
| 17 | 199.17 | 632.77 | 1.28 | 0.69 |
| 18 | 151.61 | 481.16 | 0.74 | 0.53 |
| 19 | 115.44 | 365.72 | 0.43 | 0.40 |
| 20 | 87.95 | 277.76 | 0.25 | 0.30 |
| 21 | 67.08 | 210.68 | 0.14 | 0.23 |
| 22 | 51.24 | 159.44 | 0.08 | 0.17 |
| 23 | 39.26 | 120.19 | 0.05 | 0.13 |
| 24 | 30.22 | 89.96 | 0.03 | 0.10 |
| 25 | 23.46 | 66.50 | 0.02 | 0.07 |
| 26 | 18.46 | 48.04 | 0.01 | 0.05 |
| 27 | 14.85 | 33.19 | 0.01 | 0.04 |
| 28 | 12.36 | 20.83 | 0.00 | 0.02 |
| 29 | 10.79 | 10.04 | 0.00 | 0.01 |
| 30 | 10.04 | 0.00 | 0.00 | 0.00 |

- totals: disruption 19013.40 + accrual 229.92 = schedule cost 19243.32 — first step inside the 24 h clock: yes
- preregistered baselines: immediate 140000.00 (A), deadline 142169.31 (B) — optimized beats both: yes (supported at this λ on these inputs)

- provenance: Almgren-Chriss (2000, 2001) optimal execution, adapted to cyber mitigation (adaptation per docs/economics.md mapping table) — temporary impact → disruption η(Δx)², permanent analog → exposure accrual σ·x; decision aid on contracted assumptions, baselines preregistered with every schedule

### controls to execute next (NIST 800-53, priority-ranked)

- AC-3 Access Enforcement (surface rank 5) ⇐ d3f:MultiFactorAuthentication (Multi-Factor Authentication) — satisfies: NIS2, CER, GDPR, SG-PDPA+CSA+MAS-TRM — living record: in-progress

- provenance: NIST SP 800-53 Rev. 5 control catalog × D3FEND mapping (Rev. 5 (living.toml NIST-800-53 registry 2026-12-15)) — control names verified against the Rev. 5 control list; D3FEND ids resolve in the ingested ontology; unverified-against-text mappings stay flagged

### cost breakdown (cents-exact)

- mitigation disruption: 19013.40
- exposure accrual (while executing): 229.92
- surface schedule cost: 19243.32 (= disruption + accrual, exact)
- expected-loss reduction (accrual avoided versus holding to the horizon): 1939.40

## Deadline calendar (regulation registry — the deadline authority)

- NIS2 | Art.23(3) early warning | early-warning | 24 h (1 d) | EMEA | NIS2 Directive (EU) 2022/2555 Art. 23: 24-hour early warning, verified in economics.md Phase 2; early warning indicates suspected cause and containment measures (Art. 23(4)).
- NIS2 | Art.23(3) incident notification | notification | 72 h (3 d) | EMEA | NIS2 Art. 23: 72-hour incident notification, verified in economics.md Phase 2.
- NIS2 | Art.23(3) final report | final-report | 720 h (30 d) | EMEA | NIS2 Art. 23: final report within one month, verified in economics.md Phase 2.
- CER | Art.15(5) incident notification | notification | 24 h (1 d) | EMEA | CER Directive (EU) 2022/2557: entities notify their competent authority without undue delay; the 24-hour figure follows the NIS2-aligned transposition practice recorded in living.toml — VERIFY against the national designation law of record before operational use.
- GDPR | Art.33(1) breach notification | breach-notification | 72 h (3 d) | EMEA | GDPR (EU) 2016/679 Art. 33: notification within 72 hours of becoming aware, standard text; economics.md lists GDPR breach notification in scope.
- SG-PDPA+CSA+MAS-TRM | PDPA Part IV data breach notification | breach-notification | 72 h (3 d) | ASEAN | Singapore PDPA Part IV: notify the PDPC within 3 days (72 h) of assessing a notifiable breach — living.toml row 'PDPA Part IV data breach notification (3 days)'.
- SG-PDPA+CSA+MAS-TRM | Cybersecurity Act CII incident report | notification | 0 h (0 d) | ASEAN | Singapore Cybersecurity Act 2018: CII owners report incidents to the CSA; living.toml maps the obligation, economics.md flags the reported window for verification against CSA text (economics.md Phase 5).

## Totals (cost decomposition, cents-exact)

- mitigation disruption total: 76449.00
- exposure accrual total: 651.92
- schedule cost total: 77100.92 (== disruption + accrual, exact in cents)
- expected-loss reduction total: 13555.33

## Honest limits

- BSM is a pricing analogy with declared assumptions (lognormal loss process, quarter horizon, disclosed risk-free proxy) — a decision lens, never a hedge instrument; cyber loss is fat-tailed, ALE stays the baseline.
- Almgren-Chriss schedules are a decision aid on contracted assumptions: linear impact, no jumps; the schedule is *supported* only where it beats both preregistered baselines — otherwise the run reports `inconclusive` (PR #9 falsifiability discipline, adopted).
- The Monte Carlo proves the computation, not the economics: tenant loss inputs are calibration placeholders; provenance sits on every number.
- Deadline data is engineering data for scheduling gates, sourced in the regulation registry — NOT legal advice.
