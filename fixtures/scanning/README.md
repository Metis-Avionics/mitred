# fixtures/scanning — scanner findings v1 + the scan-surface interchange

Consumer-side fixtures for the `mitred.findings/v1` ingest
(`crates/mitred-scanners/src/findings.rs` + `ontology.rs`).

## The five upstream copies (byte-faithful)

Copied from the producer's committed selftest fixtures,
`/home/mint/directus-rs/.scanning/fixtures/` (2026-12-15). The
authoritative schema is that repo's `.scanning/findings-schema.json`;
these demonstrate the shape, not replace it:

| File | Provenance |
|---|---|
| `findings-zap.json` | upstream `findings-synthetic-zap.json` — the zap shape (one accepted fingerprint, one NEW high for the fail direction) |
| `findings-nuclei.json` | upstream `findings-synthetic-nuclei.json` — the nuclei shape with every optional ontology key populated |
| `findings-sqlmap.json` | upstream `findings-synthetic-sqlmap.json` — the sqlmap shape (confirmed injection floors at high) |
| `findings-baseline.json` | upstream `findings-synthetic-baseline.json` — the accepted noise floor |
| `findings-invalid.json` | upstream `findings-synthetic-invalid.json` — the loud-rejection negative (v0 schema, every field malformed) |

Do not edit these copies: byte-faithfulness to upstream is the point;
fix upstream and re-copy instead.

## The two authored fixtures

- `findings-loop.json` — authored for the MITRED-SCANNING-INGEST wave:
  the `aggregate` shape with all three tool adapters exercised through
  one findings-all artifact, sub-technique precision (`T1059.001`),
  and scan_meta provenance keys. This is the loop artifact: ingest →
  TESTED_BY/EXPLOITS edges → consumer `mitred.findings.v1` →
  `mitred report attack-surface`.
- `interchange-scan-surfaces.json` — authored for the same wave: the
  contract-valid `mitred.interchange.v1` hypergraph naming the
  surfaces the scanning fixtures observe (`col:blog_posts`, its title
  field). The schema emitter wave regenerates interchange documents
  from live engine surfaces; this fixture stands in for the surfaces
  that exist today.
