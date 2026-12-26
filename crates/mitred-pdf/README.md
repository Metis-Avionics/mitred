# mitred-pdf

The printable client report for mitred: validated dictionary,
validated `mitred.report/v1` schema, branded A4 PDF template,
deterministic hand-rolled PDF writer (zero PDF dependencies).

"People pay for the report. Not the scans." — Leo, 2026-12-18.

```sh
cargo run -- sample /path/to/Metis-Avionics-Sample-Report.pdf
cargo run -- sample-json /path/to/sample-input.json
cargo run -- render /path/to/report-input.json /path/to/out.pdf
cargo test
```

Design, engine evaluation (Typst / Chromium / printpdf / genpdf vs
hand-rolled) and closures: `../../docs/reporting.md`. The sample
includes a section 7 worked example (payment policy engine failed
half-open; board question, execute-by date, cost of delay to one
month, consequences of inaction) — illustrative, UNCALIBRATED,
dictionary v1.1.0. Honesty rules
are enforced in code: unknown dictionary terms, missing evidence,
status/posterior inconsistencies and unlabelled money figures are
typed refusals, never rendered documents.
