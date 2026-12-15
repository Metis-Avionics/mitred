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

## The serve-seam local proof (MITRED-SECURE wave, 2026-12-15)

- `findings-mitred-serve-*.json` — the LOCAL PROOF of the serve seam
  (`crates/mitred-serve` on `http://127.0.0.1:8857` — the serveable
  HTTP target this wave adds, closing the escalation recorded in
  `findings-mitred-self.json`). Each ledger is real normalized
  scanner output (nuclei 3.11.1 with `templates/nuclei`, sqlmap vs
  the parameterized surface, ZAP baseline) validated against the
  schema; `findings-mitred-serve-all.json` is the aggregate. The
  honest rows ride inside: sqlmap carries a CLEAN empty observation
  set (no database exists on the target — the probes ran, every
  parameter was recorded not injectable, nothing was fabricated);
  `local-proof-mitred-serve.md` is the run record (commands, real
  outputs, determinism sha256s, the uv-directive note).
