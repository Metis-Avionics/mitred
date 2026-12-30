# Privy (HackerOne handle: privy-bbp) — Step 1 Scope Verification

Date: 2026-12-30. Sources: bugbounty.fyi mirror (policy read 8 Dec 2026, checked word-for-word per that page), H1 programme page text in search results, vulns.co scope capture 2026-12-15, dataset `candidates.json` (offers_bounties=true, response_efficiency 95%, in_scope_count 12, source_code_assets = npm `@privy-io/react-auth`). Direct live-page fetch not completed this batch — re-verify before any submission.

## Bounty table (H1 page, per search results)
| Severity | Range (90-day avg) |
|---|---|
| Low | $100 – $500 (avg $333) |
| Medium | $500 – $2,500 (avg $1,200) |
| High | $2,500 – $5,000 (avg $3,286) |
| Critical | $5,000 – $10,000 |

**Eligibility gates**: Signal Requirement **1.0 or higher** (Leo's account signal unverified — human-gate item); account name must contain "(BBP" to be bounty-eligible.

## Scope determination (decisive for a local cycle)
- In scope (12): api.privy.io, auth.privy.io, dashboard.privy.io, home.privy.io, recovery.privy.io (web); npm packages as OTHER/web assets (@privy-io/cross-app-connect, cross-app-provider, js-sdk-core, expo, wagmi); `@privy-io controlled namespace dependencies` (products/areas); and the single SOURCE_CODE asset **`https://www.npmjs.com/package/@privy-io/react-auth`**.
- Out of scope (4): privy.io, blog.privy.io, docs.privy.io, demo.privy.io.
- **Policy kills the local-code lane**: "End-to-end proof required: a report must include a reproducible end-to-end PoC against a real, in-scope Privy surface… **Source code observations, theoretical attack chains, and reconstructed handlers without E2E reproduction** may be fixed internally as hardening but **are not eligible for a bounty**." The react-auth asset is distributed as an npm bundle (no public source repo in scope); its live surfaces are the hosted auth/API hosts.

**Outcome: skip-with-reason for the code cycle** — the only code asset is a closed npm distribution, and the programme explicitly requires live E2E proof, which this local-only batch cannot produce.
