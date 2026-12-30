# Gate records — nodejs — 2026-12-30

## N-C1 — Candidate identical to CVE-2026-143945 (V8 JSON parser UAF)
Gate D: KILLED — DUPLICATE (GHSA-x786-6gw9-p85p / CVE-2026-143945). Settled on map evidence.
suppression_allowed=false

## N-C2 — Adjacent variant: Permission Model over-grant/bypass in a path not named in #3996423/#3838675/#3761342/#3815767
Gate D: the disclosed cluster does not duplicate an unnamed path — not a non-duplicate verdict. Gate C: NOT REACHED. Outcome: EXECUTION-PENDING. Note: the attempted raw read of lib/internal/permission/fs_permission.js returned 404 at that guessed path — the real implementation path must be located in the fresh clone; no source-trace claim is made for this lead.
suppression_allowed=false

## N-C3 — Adjacent variant: TLS hostname/identity verification bypass following the incomplete fix of CVE-2026-48934 (#3812439)
Gate D: #3812439 and the TLS cluster kill the exact named variants only. Gate C: NOT REACHED. Outcome: EXECUTION-PENDING.
suppression_allowed=false

The disclosed corpus is a lower bound: programmes disclose selectively, so absence of a match is not proof of non-duplication.
Funnel for nodejs: see group2-ledger.jsonl and the completion report. Nothing submitted — human gate held.
