# MITRE attack-surface report — matchgorithm validated use case

- interchange: mitred.interchange.v1 (7 nodes, 5 edges) — authored fixture — MITRED-ONTOLOGY wave validated use case (2026-12-15); the directus-rs schema emitter regenerates this from live engine surfaces in a later wave
- findings: mitred.findings.v1 (2 findings, 1 tested-by edges) — authored fixture — MITRED-ONTOLOGY wave validated use case (2026-12-15); scan runners emit findings v1 after scan/prove stages
- catalog: 6 techniques / 6 tactics / 2 mitigations / 2 patterns / 2 weaknesses / 6 defenses
- mapping: assignment cost 0.0000, 0 technique(s) unmapped — matchgorithm mapping (seed 42, stamp 13679457532755275413)

## agent:sync-worker (heat 0.50, gap rank 2)
- technique: T1098 — heatmap 0.50
- capec: CAPEC-126
- cwe: CWE-22
- defense: d3f:MultiFactorAuthentication
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1098: mitigated, no TESTED_BY evidence

## col:messages (heat 1.00, gap rank 3)
- technique: T1071.001 — heatmap 1.00 [TESTED_BY ingested]
- capec: none mapped
- cwe: none declared
- defense: d3f:NetworkTrafficAnalysis
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - none: every mapped technique is test-covered

## col:users (heat 0.50, gap rank 4)
- technique: T1078 — heatmap 0.50
- capec: none mapped
- cwe: CWE-916
- defense: d3f:MultiFactorAuthentication
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1078: mitigated, no TESTED_BY evidence

## fld:users.password_hash (heat 0.50, gap rank 1)
- technique: T1110.001 — heatmap 0.50
- capec: none mapped
- cwe: CWE-916
- defense: d3f:CredentialRotation
- defense: d3f:MultiFactorAuthentication
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1110.001: mitigated, no TESTED_BY evidence

## pol:content-admin (heat 0.50, gap rank 5)
- technique: T1595.002 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:SoftwareUpdate
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1595.002: mitigated, no TESTED_BY evidence

## rel:messages-author (heat 0.50, gap rank 6)
- technique: T1059.001 — heatmap 0.50
- capec: none mapped
- cwe: none declared
- defense: d3f:DiskEncryption
- outstanding-defense gaps (ranked by matchgorithm analytics: k-means risk tier + GBDT exposure blend):
  - T1059.001: mitigated, no TESTED_BY evidence

## Coverage honesty (computed)

- techniques in surface: 6
- test-covered: 1
- defense-mitigated: 6
- D3FEND coverage: 100.0% computed (6/6 surface techniques countered by >= 1 defense) — a computed figure, not a claim
- contracts: mitred.heatmap.v1 heatmap vectors, mitred.interchange.v1 interchange, mitred.findings.v1 findings
