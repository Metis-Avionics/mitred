# Gate records — Stripe (stripe) — 2026-12-30 (analysis completion)

## S-C1 — Dot-segment identifier traversal, stripe-node
Gate D: **KILLED — DUPLICATE** of disclosed H1 #1575014 (2023-10-10). Gate C not reached. Settled, unchanged.
suppression_allowed=false

## S-C2 — Empty webhook signing secret acceptance
Gate D: **KILLED — DUPLICATE** downstream CVE-2026-41432 / GHSA-xff3-5c9p-2mr4; connector evidence (commercetools app 1.5.5) shows Stripe-side rejection already shipped.
Gate C: at most an engineering observation about downstream misuse. Settled, unchanged.
suppression_allowed=false

## S-C3 — munkisrv signed-URL bypass
Gate D: **No duplicate anchor found** in refreshed sources (no CVE/GHSA/disclosed report names munkisrv); formal OSV pull still owed (S-E1). Not a Gate D kill.
Gate C: **Partially adjudicated on vendor design evidence** — the bare "no authentication on the signing endpoint" framing is **KILLED at Gate C** (vendor states auth is external by design; scope judges Stripe-internal impact only). The narrowed framing — handler signs/traverses paths it should not (arbitrary or non-existent pkg paths, dot-segments, encoded separators, escape from the embedded tree) — is **not killed**: it turns on the unread handler body plus a run.
Outcome: **EXECUTION-PENDING (narrowed)**. Not a finding. Owed: S-E2.
suppression_allowed=false

## S-C4 — NEW: dot-segment identifiers in non-Node SDKs (stripe-go/python/ruby/php/java)
Gate D: H1 #1575014 is Node-specific (Node http normalisation); it does **not** by itself duplicate a sibling-SDK candidate. No sibling-specific advisory found in refreshed sources; OSV pull owed (S-E1).
Gate C: NOT REACHED — no code read, no confirmed issue.
Outcome: **EXECUTION-PENDING**. Not a finding. Owed: S-E3.
suppression_allowed=false

## Funnel — stripe
Candidates 4 (3 base + 1 new) → killed at Gate D/C on evidence 2 (S-C1 Gate D; S-C2 Gate D + Gate C observation) + 1 partial Gate C kill inside S-C3 (no-auth framing) → **EXECUTION-PENDING 2 (S-C3 narrowed, S-C4)** → survivors/findings 0. Nothing submitted.
