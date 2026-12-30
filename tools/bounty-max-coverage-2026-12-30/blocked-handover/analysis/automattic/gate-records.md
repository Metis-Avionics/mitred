# Gate records — automattic — 2026-12-30

## A-C1 — Candidate identical to CVE-2021-24374 (Carousel unpublished-content leak)
Gate D: KILLED — DUPLICATE (GHSA-5hr6-r8h6-wh22 / CVE-2021-24374). Settled on map evidence.
suppression_allowed=false

## A-C2 — Adjacent variant: SSO / auth-state bypass in a Jetpack connection or SSO path not identical to #2037902
Gate D: #2037902 kills its exact flow only. Gate C: NOT REACHED. Outcome: EXECUTION-PENDING. Source readable at monorepo top level (projects/ layout confirmed via contents API); the specific SSO module trace is owed with execution, not claimed here.
suppression_allowed=false

## A-C3 — wordpress.com/Tumblr/Pressable disclosed issues re-presented as Jetpack code candidates
Gate C: KILLED for this lane — wrong asset; those are live-property reports, not Jetpack source. Settled.
suppression_allowed=false

The disclosed corpus is a lower bound: programmes disclose selectively, so absence of a match is not proof of non-duplication.
Funnel for automattic: see group2-ledger.jsonl and the completion report. Nothing submitted — human gate held.
