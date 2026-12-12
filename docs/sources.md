# Sources — MITRE datasets

Datasets are **pinned by version and fetched on demand** by
`mitred ingest` into `data/`. They are never vendored and never
committed. Record the version you ran with in every report.

## Pinned versions (from the PoC, 2026-12-10)

| Dataset | Version | Source |
|---|---|---|
| MITRE ATT&CK (enterprise) | 20.1 (x-mitre-collection, modified 2026-11-05) | mitre-attack/attack-stix-data |
| CAPEC | STIX 2.1 (mitre/cti) | mitre/cti |
| CWE | 5.0 | cwe.mitre.org |
| D3FEND | 1.6.0 (owl:versionIRI) | d3fend.mitre.org/ontologies/d3fend.owl |

## Where they come from

- **ATT&CK**: the `mitre-attack/attack-stix-data` repository — STIX 2.1
  bundles (enterprise, mobile, ICS). Mitred uses the enterprise
  bundle by default.
- **D3FEND**: the D3FEND ontology (OWL) from d3fend.mitre.org. Note:
  the ontology itself asserts no direct ATT&CK links — the
  defence-to-attack edges come from its published inference output.
- **CAPEC / CWE**: STIX 2.1 objects from `mitre/cti`, and the CWE
  XML from cwe.mitre.org.
- **Navigator layers**: the ATT&CK Navigator layer format for
  heatmaps (mitre-attack/attack-navigator).

## Licences / attribution

MITRE ATT&CK, D3FEND, CAPEC and CWE are MITRE Corporation works;
ATT&CK and D3FEND are registered trademarks of The MITRE Corporation.
This project is not affiliated with, endorsed by, or sponsored by
MITRE. Reproduce MITRE's own disclaimer in reports that use the data:
ATT&CK does not enumerate every technique, and covering it does not
guarantee defensive coverage.

## Honest limits (repeat in every report)

- D3FEND covers only ~40% of ATT&CK techniques (~369 of 918).
- ATT&CK does not enumerate every technique.
- Coverage is evidence, not proof of security.
