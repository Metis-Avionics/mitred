# Execution owed — MongoDB (mongodb) — for Leo's January Kali run

## M-E1 — OSV bulk pull (formally closes Gate D for M-C5c/M-C5d)
- Targets: OSV for crates.io `bson` + `mongodb` (Rust driver), npm `bson` + `mongodb` (Node), `evergreen-ci/evergreen` (Go module), and a re-pull for all driver families in the base map to replace the release-note sample.
- Output that settles it: per-package hit dumps; any hit matching an iteration-panic or Evergreen candidate adjudicates it at Gate D immediately.

## M-E2 — Rust `bson` iteration-panic harness (settles M-C5c, Rust leg)
- Target repo: `mongodb/bson-rust` (the `bson` crate) — pin HEAD at clone time and record it; also test the latest published 2.x release.
- Build/run: a small Rust harness (Leo's own code, not a pipeline change) that constructs documents whose **top-level** length/terminator are valid (passes `from_bytes`) but whose **element** declared lengths are malformed (0, negative, > remaining, truncated string/binary/subdocument/array lengths), then iterates fully (`RawDocument::iter`, `get_*`, `to_document` / `Document::from_slice` equivalents) under `catch_unwind`.
- Control: a well-formed document iterates cleanly; the Go GODRIVER-4136 inputs are the pattern source.
- Output that settles it: per-input outcome table — `Err` (killed on evidence) vs `panic` (candidate confirmed; capture payload bytes + panic location).

## M-E3 — Node `js-bson` validation harness (settles M-C5c, Node leg)
- Target repo: `mongodb/js-bson` — pin HEAD at clone time and record it. First step at the clone is the static read not completed in this pass (deserialize/validate paths for declared lengths).
- Build/run: Node script feeding the same malformed-element corpus to `BSON.deserialize` and raw-document validation entry points; record throw-vs-process-crash per input.
- Output that settles it: same outcome table as M-E2.

## M-E4 — Evergreen enumeration (settles M-C5d — enumeration debt, no candidate yet)
- Target repo: `evergreen-ci/evergreen` — pin HEAD at clone time and record it.
- Run: full OSV pull for its Go module graph + source enumeration of its REST/agent-facing authz surface (project/task/distro admin endpoints), sibling-endpoint pattern: single-object vs bulk/list guard divergence (the pattern that produced the Bitwarden/Stripe anchors).
- Output that settles it: an enumerate.json for Evergreen in the standard lane format; any candidate it surfaces goes through Gate D/C from scratch — none is pre-claimed here.
suppression_allowed=false
