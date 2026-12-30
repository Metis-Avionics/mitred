# Verification — nodejs — 2026-12-30 (analysis-side only)

Enumeration status inherited: execution_blocked in candidates-code — prior clone is a .git-only tree, enumeration returned 0 files / 0 stored leads. No stored leads existed to verify; the leads below are **map-steered** (built from the known-vuln map + disclosed corpus, per P1 steering to adjacent variants), labelled as such, never presented as enumeration output.
Source route used 2026-12-30: GitHub REST contents API + raw text reads only (no checkout inside the blocked .git-only clones, no execution of third-party code, no live testing). Top-level tree and selected files readable for this repo; GitHub code-search API returned 401 (auth required), so deep cross-file tracing is incomplete and is named as owed where it matters.
Crossfyre (P2): not run — no locally serveable loopback surface can be established without executing the blocked code; 0 Crossfyre leads claimed.

## N-C1 — Candidate identical to CVE-2026-143945 (V8 JSON parser UAF)
Gate D: KILLED — DUPLICATE (GHSA-x786-6gw9-p85p / CVE-2026-143945). Settled on map evidence.

## N-C2 — Adjacent variant: Permission Model over-grant/bypass in a path not named in #3996423/#3838675/#3761342/#3815767
Gate D: the disclosed cluster does not duplicate an unnamed path — not a non-duplicate verdict. Gate C: NOT REACHED. Outcome: EXECUTION-PENDING. Note: the attempted raw read of lib/internal/permission/fs_permission.js returned 404 at that guessed path — the real implementation path must be located in the fresh clone; no source-trace claim is made for this lead.

## N-C3 — Adjacent variant: TLS hostname/identity verification bypass following the incomplete fix of CVE-2026-48934 (#3812439)
Gate D: #3812439 and the TLS cluster kill the exact named variants only. Gate C: NOT REACHED. Outcome: EXECUTION-PENDING.

suppression_allowed=false
