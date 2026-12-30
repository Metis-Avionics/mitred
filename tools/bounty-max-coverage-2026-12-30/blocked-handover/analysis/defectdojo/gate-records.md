# Gate records — defectdojo — 2026-12-30

## DD-C1 — Candidate identical to CVE-2023-48171 (priv-esc via user-permissions component, <1.5.3.1)
Gate D: KILLED — DUPLICATE (CVE-2023-48171). Gate C not reached. Settled on map evidence alone; no execution needed to kill a known-CVE match.
suppression_allowed=false

## DD-C2 — Adjacent variant: same privilege-escalation class in a different permission/API path at current HEAD
Gate D: no duplicate anchor found in refreshed map/disclosed corpus for a *different* path — NOT a non-duplicate verdict (GHSA repo-scoped source UNRESOLVED; disclosed corpus has 0 feed rows for this programme). Gate C: NOT REACHED — authz impact cannot be confirmed from top-level source reads alone. Outcome: EXECUTION-PENDING.
suppression_allowed=false

## DD-C3 — Map-steered lead: untrusted finding-import parser handling (deserialisation / XXE / archive extraction) in dojo importers
Gate D: no specific advisory anchor banked. Gate C: NOT REACHED. Outcome: EXECUTION-PENDING.
suppression_allowed=false

The disclosed corpus is a lower bound: programmes disclose selectively, so absence of a match is not proof of non-duplication.
Funnel for defectdojo: see group2-ledger.jsonl and the completion report. Nothing submitted — human gate held.
