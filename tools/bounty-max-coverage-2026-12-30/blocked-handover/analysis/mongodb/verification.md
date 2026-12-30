# Verification (static, analysis-side) — MongoDB (mongodb) — 2026-12-30

Status: **EXECUTION-BLOCKED — analysis completed to the static limit. No clone, build, test or execution; no workaround; no live testing.** Scope reminders: Swift driver OUT; only github.com/mongodb org repos bounty-eligible; kingfisher OUT.

## M-C5 source traces

### (a) GridFS file-ID sub-lane — closed by the refreshed map
The 88023–88036 cluster (known-vuln-map.md) publishes exactly this class — CWE-943, structured file ID interpreted as a query condition — for PHP, Rust, C#/C, Node, Ruby, Java, C++ GridFS implementations, with fixes shipped (e.g. PHP Library 1.21.5 / 2.4.2). No code reading is needed to adjudicate a same-class candidate: Gate D duplicate. See gate-records.md.

### (b) Rust BSON length/bounds sub-lane — trace weakens the Go-analogue hypothesis
Read this pass: docs.rs `bson` crate `RawDocument::from_bytes` documentation and the OSS-Fuzz coverage rendering of `bson-rust/src/raw/document.rs` (2026-11-29 report).
Established statically:
- `RawDocument::from_bytes` checks: `data.len() < 5` → error; declared i32 length must satisfy `usize::try_from(length) == Some(data.len())` else "document length incorrect"; last byte must be 0.
- That is precisely the guard whose **absence** in Go's `bsoncore.Array.Validate` caused CVE-2026-107325 (JIRA GODRIVER-4136: Array.Validate "carries no length < 5 guard, so a declared length of 0 yields a[-1]"; sibling sites `newBufferFromReader`, `copyBytesToValueWriter`).
- So the Rust **document-level** entry point does not carry the Go defect pattern. NOT ESTABLISHED: element-level iteration — the docs state internal element structure "is *not* validated at all by this method" and errors surface during iteration. Whether some iteration path **panics** (instead of returning Err) on a malformed element length is the remaining question, and it is an execution question (a panic is only provable by running it, or by a line-level audit of every iterator branch, which the coverage rendering only partially exposes).
Trace verdict: Rust document-level variant **weakened to unlikely**; element-iteration panic variant **open, execution-pending**.

### (c) Node/TS BSON sub-lane — not traced
No source for `mongodb/js-bson` was read in this pass (no verbatim raw-file URL returned by search). Honest gap, recorded; the owed harness (M-E3) covers it, and its first step is the static read.

### (d) Evergreen / Server Core
Server Core: refreshed map now carries Server CVEs (82067 etc.) — a generic "Server crash/validation" candidate would face those anchors; no specific Server hypothesis exists in this lane, so nothing is adjudicated. Evergreen: no advisory, no code read — **untouched, not "clean"**.
suppression_allowed=false
