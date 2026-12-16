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
