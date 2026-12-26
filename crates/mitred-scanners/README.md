# `mitred-scanners`

Scanner gate runners: sqlmap, OWASP ZAP, Nuclei, header and IDOR
checks — plus the **scanner findings ingest** (the consumer side of
the directus-rs scanning contract `mitred.findings/v1`).

## Findings ingest — IMPLEMENTED

The directus-rs security-scanning pipeline normalizes every scanner
into `mitred.findings/v1` (authoritative schema: that repo's
`.scanning/findings-schema.json`; see docs/interchange.md). This
crate is the consumer the schema's `x-mitred-ontology` statement
defers to:

- `src/findings.rs` — the contract model, the trust boundary
  ([`findings::parse`]: typed rejections, the machine-checked
  `mitred.findings/v1` version pin, loopback-only targets, field
  patterns, bounds), and one **adapter per tool** (zap / nuclei /
  sqlmap / native / aggregate) enforcing the tool's normalized
  invariants (`native` = the documented v1-compatible producer
  extension for mitred-native, producer pin required) —
  unknown tool ids are loud errors, never coerced.
- `src/ontology.rs` — the mapping into the threat-graph vocabulary
  (`mitred-core graph vocabulary`'s documented `TESTED_BY` / `EXPLOITS` predicates and
  node IRIs): scan-run provenance nodes (surface/tool/posture/
  timestamp), the exploit gate (active + severity ≥ high + confidence
  high + request evidence — passive findings never anchor exploit
  claims), catalog cross-references (the documented sqlmap → CAPEC-66
  derived cross-walk), and the consumer `mitred.findings.v1` document
  the `mitred report attack-surface` validated use case renders.

The loop — security CI → findings v1 → ontology edges → report — is
machine-checked: the crate tests ingest the committed fixtures in
`fixtures/scanning/` and run the emitted consumer document through
`mitred-matchgorithm`'s parser + report renderer.

## Scanner gates — scaffold

See the crate's `lib.rs` doc comment for purpose, inputs, outputs,
and the PoC source (`~/workspace/metis/security-gates/`). Not
implemented; `mitred scan` refuses with the scaffold error.
