# Gate records — MongoDB (mongodb) — 2026-12-30 (analysis completion)

## M-C1 — MCP Server HTTP export cross-client read
Gate D: **KILLED — DUPLICATE** CVE-2026-159017 / GHSA-8rgp-3933-3hp2 (fixed 3.6.0). Settled, unchanged.
## M-C2 — C# driver BSON injection/DoS/CSFLE cluster
Gate D: **KILLED — DUPLICATE** CVE-2026-1146xx cluster + -81529/-81530. Settled, unchanged.
## M-C3 — Go driver BulkWrite namespace + BSON Validate panics
Gate D: **KILLED — DUPLICATE** CVE-2026-81521, -107325, -107324 (root cause documented in GODRIVER-4136). Settled, unchanged.
## M-C4 — PyMongo GridFS/BSON decoder issues
Gate D: **KILLED — DUPLICATE** CVE-2026-149921, -135898, -135146, -129927, -129926. Settled, unchanged.
suppression_allowed=false for M-C1..M-C4 throughout.

## M-C5 — Sibling-driver adjacent variant / Evergreen / Server Core — SPLIT by this pass
- **M-C5a GridFS file-ID query-operator injection (any driver): KILLED at Gate D** — duplicate of the CVE-2026-88023…88036 cluster (PHP/Rust/C#/C/Node/Ruby/Java/C++), published and fixed. This sub-lane is settled on evidence, no execution needed or owed for it.
- **M-C5b Rust BSON document-level length panic: weakened, not formally killed.** Static trace (verification.md) shows `RawDocument::from_bytes` enforces the >=5 / exact-length / terminator guards whose absence caused the Go CVEs. Killed as a *document-level* hypothesis on static evidence; the element-iteration variant folds into M-C5c.
- **M-C5c BSON element-length panic on iteration (Rust `bson`, Node `js-bson`): EXECUTION-PENDING.** Gate D: no advisory matches an iteration-panic in these two codebases in either pass (OSV pull still owed, M-E1). Gate C: not reached. Not killed for lacking the execution leg. Owed: M-E2, M-E3.
- **M-C5d Evergreen surface: EXECUTION-PENDING (untouched).** No map, no code read. Owed: M-E4 (map + enumeration first; no candidate exists yet — this is an enumeration debt, not a candidate).

## M-C6 — NEW (from refreshed map): Go driver credential handling
Any candidate on Go-driver connection-string error leakage or SASL PLAIN NUL handling is **KILLED at Gate D** — CVE-2026-129934 and CVE-2026-129935, fixed in 2.10.1. Recorded so January effort is not spent re-deriving them.
suppression_allowed=false

## Funnel — mongodb
Candidates 6 (5 base + 1 new) → killed at Gate D on evidence 5 (M-C1, M-C2, M-C3, M-C4, M-C6) + M-C5a killed at Gate D and M-C5b killed on static evidence inside M-C5 → **EXECUTION-PENDING 1 candidate in 2 parts (M-C5c Rust/Node iteration panic; M-C5d Evergreen enumeration debt)** → survivors/findings 0. Nothing submitted.
