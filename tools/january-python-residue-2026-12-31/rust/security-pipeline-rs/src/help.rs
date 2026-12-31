//! Exact `--help` texts captured from the Python originals
//! (`python3 <script>.py --help`, CPython 3.12 argparse), reproduced so the
//! ports' help output is byte-identical. The usage block is the first
//! paragraph of each help text.

pub const VALIDATE_USAGE: &str = "usage: validate_findings.py [-h] --schema SCHEMA findings [findings ...]";
pub const VALIDATE_HELP: &str = r#"usage: validate_findings.py [-h] --schema SCHEMA findings [findings ...]

validate_findings.py — machine-checked schema conformance for findings files.
usage: validate_findings.py --schema .scanning/findings-schema.json
<findings.json> [...] Exits 0 when every findings file conforms to the schema,
1 on any violation. Also refuses to read a schema file that is not itself a
findings schema ($id/title must say mitred.findings, schema const must be
pinned). The validator implements the SUBSET of JSON Schema (draft 2020-12)
that .scanning/findings-schema.json uses: type, required, properties,
additionalProperties (false / schema), enum, const, pattern, minLength,
minItems, items, $defs/$ref, x-mitred-* documentation keys are ignored for
validation but must parse. No external dependency — python3 stdlib only
(docs/SECURITY_SCANNING.md contract).

positional arguments:
  findings         findings JSON file(s) to validate

options:
  -h, --help       show this help message and exit
  --schema SCHEMA  path to findings-schema.json
"#;

pub const NORMALIZE_USAGE: &str = "usage: normalize_findings.py [-h] --tool {nuclei,zap,sqlmap} --input INPUT\n                             --output OUTPUT --scan-kind {passive,active}\n                             [--scan-meta SCAN_META] [--target TARGET]\n                             [--fail-on {high,critical}]";
pub const NORMALIZE_HELP: &str = r#"usage: normalize_findings.py [-h] --tool {nuclei,zap,sqlmap} --input INPUT
                             --output OUTPUT --scan-kind {passive,active}
                             [--scan-meta SCAN_META] [--target TARGET]
                             [--fail-on {high,critical}]

normalize_findings.py — raw scanner output → mitred.findings/v1. usage:
normalize_findings.py --tool nuclei|zap|sqlmap --input <raw> --output
findings-<tool>.json --scan-kind passive|active [--scan-meta
'{"key":"value",...}'] [--target http://127.0.0.1:8057] [--fail-
on=high|critical] [--selftest] Normalization rules are the CONTRACT documented
in .scanning/findings-schema.json (x-mitred-mapping): id derivation,
severity/confidence mapping, CWE/CAPEC/ATT&CK extraction, request-excerpt
truncation. Every emitted file must pass validate_findings.py afterwards (CI
enforces this; `--selftest` proves the normalizers against committed raw
fixtures without running any scanner). `--fail-on high` exits 2 when any
normalized observation reaches that severity — the weekly strict gate (PR runs
normalize without it: warnings-not-failures).

options:
  -h, --help            show this help message and exit
  --tool {nuclei,zap,sqlmap}
  --input INPUT
  --output OUTPUT
  --scan-kind {passive,active}
  --scan-meta SCAN_META
                        JSON object of scan provenance
  --target TARGET
  --fail-on {high,critical}
"#;

pub const AGGREGATE_USAGE: &str = "usage: aggregate_findings.py [-h] --schema SCHEMA --findings-dir FINDINGS_DIR\n                             --output OUTPUT [--step-summary]";
pub const AGGREGATE_HELP: &str = r#"usage: aggregate_findings.py [-h] --schema SCHEMA --findings-dir FINDINGS_DIR
                             --output OUTPUT [--step-summary]

aggregate_findings.py — merge per-tool findings artifacts into one
mitred.findings/v1 document + emit the CI job summary table. usage:
aggregate_findings.py --schema .scanning/findings-schema.json --findings-dir
findings/ --output findings-all.json [--summary SUMMARY.md|--step-summary]
Reads every findings-*.json in --findings-dir (each MUST itself conform to the
schema — revalidated here, loud failure otherwise), concatenates observations
in the deterministic tool order [nuclei, zap, sqlmap, native] per the schema's
aggregate mapping, emits findings-all.json, and appends a markdown severity
table. When NO artifact is present the output is still emitted (empty
observations) and the summary says so LOUDLY — a missing scan is never a
silent success.

options:
  -h, --help            show this help message and exit
  --schema SCHEMA
  --findings-dir FINDINGS_DIR
  --output OUTPUT
  --step-summary        append to $GITHUB_STEP_SUMMARY
"#;

pub const BASELINE_USAGE: &str = "usage: baseline_diff.py [-h] --baseline BASELINE --findings FINDINGS\n                        [--min-severity {info,low,medium,high,critical}]";
pub const BASELINE_HELP: &str = r#"usage: baseline_diff.py [-h] --baseline BASELINE --findings FINDINGS
                        [--min-severity {info,low,medium,high,critical}]

baseline_diff.py — the strict weekly ZAP gate: fail on NEW high-risk alerts vs
the committed baseline (.zap/baseline-full.json, itself a mitred.findings/v1
file whose observations are the accepted noise floor). usage: baseline_diff.py
--baseline .zap/baseline-full.json --findings findings-zap.json [--min-
severity high|medium|low] A finding is "new" when its fingerprint (tool_id +
severity-weighted title + request path) appears in the current findings but
NOT in the baseline. The baseline is data: maintainers extend it by PR when an
alert was triaged as accepted noise (documented fork quirks, e.g. the
aggregate crash-bytes parity posture) — never silently, never deleted. Exit 0
= nothing new; exit 2 = new high-risk observations exist (the CI job fails).

options:
  -h, --help            show this help message and exit
  --baseline BASELINE
  --findings FINDINGS
  --min-severity {info,low,medium,high,critical}
"#;

pub const SQLMAP_USAGE: &str = "usage: sqlmap_targets.py [-h] --manifest MANIFEST --base BASE --urls URLS\n                         --posts POSTS";
pub const SQLMAP_HELP: &str = r#"usage: sqlmap_targets.py [-h] --manifest MANIFEST --base BASE --urls URLS
                         --posts POSTS

sqlmap_targets.py — derive the sqlmap target files from the scan-target
endpoint manifest (target/scan-target.endpoints.json, produced by `cargo xtask
scan-target` from the xtest fixture registry). usage: sqlmap_targets.py
--manifest target/scan-target.endpoints.json --base http://127.0.0.1:8057
--urls sqlmap-urls.txt --posts sqlmap-posts.tsv Emits: * ONE URL per GET
endpoint into sqlmap-urls.txt (sqlmap `-m` multi-target file): endpoints that
carry query params (filters, search, sort, aggregate, page/limit grammar) plus
the path-only vectors (server slices). * ONE `<path>\t<url>\t<json-body>` line
per POST endpoint into sqlmap-posts.tsv (sqlmap `-u URL --data BODY` runs, one
per line) — POST bodies land on the throwaway seeded sqlite, by design and
loudly.

options:
  -h, --help           show this help message and exit
  --manifest MANIFEST
  --base BASE
  --urls URLS
  --posts POSTS
"#;
