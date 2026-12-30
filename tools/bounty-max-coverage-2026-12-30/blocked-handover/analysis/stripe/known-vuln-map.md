# Known-vulnerability map — Stripe (handle: stripe) — REFRESHED 2026-12-30 (analysis completion, group 1)

Sources queried 2026-12-30 (this pass): browser search over HackerOne scope mirrors (huntdeck / bountyhunte.rs / vulntel, scope captured 2026-12-30), pkg.go.dev for `github.com/stripe/munkisrv` and `.../config`, GitHub repo page for stripe/munkisrv. Base map: `cycles/asset-coverage/reentry-code-1/stripe/known-vuln-map.md`.

## Unchanged anchors (from base map, not contradicted by refresh)
| ID | Component | Class | Status |
|---|---|---|---|
| H1 #1575014 (disclosed 2023-10-10, $1,000, Medium) | stripe-node SDK | `.`/`..` identifier → Node http path normalisation → retrieve becomes list, PII disclosure | Gate D anchor for the Node dot-segment candidate |
| CVE-2026-41432 / GHSA-xff3-5c9p-2mr4 | Downstream "New API" app using Stripe Go SDK webhook code | empty webhook secret HMAC | Downstream, not a Stripe SDK CVE |
| stripe-commercetools-checkout-app 1.5.5 changelog (2026-12-16) | Stripe connector | empty/placeholder webhook secret now rejected; stripe-node pinned 23.2.0 | Connector hardening already shipped |
| OSV (base pass) | stripe npm package | 0 advisories | — |

## Refresh additions
- **munkisrv is a new, small repo**: created 2025-06-02, 51 commits, 13 stars, **current HEAD `39d609b46363d4d534a3c7fdb57f6e23b9fb9496` (GitHub repo page, crawled 2026-12-30)**, 0 releases. Added to HackerOne scope 2026-03-13 (vulntel scope history). No CVE/GHSA/disclosed report naming munkisrv was found in any searched source — Gate D for munkisrv has **no known duplicate anchor**, which is different from a completed OSV pull (still owed).
- Scope note from refresh: `github.com/stripe/smokescreen` appears as a SOURCE_CODE asset in one scope mirror while "Smokescreen Open Source Project" is listed out-of-scope in another — **conflicting mirrors; do not rely on either, verify on the live HackerOne scope page at run time.** Not adjudicated here (no candidate depends on it).
- Scope size now shown as 58–59 assets across mirrors (base inventory: 58) — mirror variance, not a scope change claim.

Gate D status: S-C1/S-C2 anchors stand. munkisrv / stripe-ai / link-cli / purl / mpp-* / Metronome SDKs: **UNRESOLVED** (no OSV bulk pull — owed).
Steering: munkisrv pkgs-handler signing behaviour (verification.md); dot-segment handling in **non-Node** SDKs (new candidate S-C4).
suppression_allowed=false
