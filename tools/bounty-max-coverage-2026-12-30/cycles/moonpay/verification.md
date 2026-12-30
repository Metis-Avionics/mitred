# MoonPay (HackerOne handle: moonpay) — Step 1 Scope Verification

Date: 2026-12-30. Sources: bugbounty.fyi mirror (policy read 11 Dec 2026, checked word-for-word per that page), vulns.co scope capture 2026-12-15, H1 hacktivity page rewards in search results, dataset `candidates.json` (offers_bounties=true, response_efficiency 88%, in_scope_count 21). Direct live-page fetch not completed this batch — re-verify before any submission.

## Bounty table (per mirrors + H1 hacktivity)
| Severity | Range |
|---|---|
| Low | $50 – $250 |
| Medium | $250 – $1,000 |
| High | $1,000 – $5,000 |
| Critical | $5,000 – $20,000 |

## Scope
- **In scope (21)**: web hosts (api.moonpay.com, app.moonpay.com, auth.moonpay.com, buy.moonpay.com, sell.moonpay.com, web3.moonpay.com, moonpay.com, api.paybox.sh, api.moonx-dev.com, hypermint.com), wildcards (*.moonpay.com, *.moonpaycloud.com, *.hypermint.com, *.iron.xyz, *.swaps.xyz, *.dflow.net), iOS + Android apps, and **SOURCE_CODE: `https://github.com/moonpay`** (org-level asset, up to Critical, bounty-eligible).
- **Out of scope (19)** incl. three named repos under that org: `moonpay/moonpay-sign`, `moonpay/devops-challenge`, `moonpay/moonpay-demo-integrations` (plus *.hel.io, *.plexlabs.io, docs/support/help/dev hosts, …).
- Policy bars: unconfirmed scanner findings, known vulnerable libraries without a working PoC, open redirects without added impact, self-XSS/clickjacking — all out.

## Clone determination
The code asset is an **org**, not a repo. Enumerating the org's public repos via the unauthenticated GitHub API returned no data in this session, and the batch's clone stage was then halted by a runtime execution-risk stop on cloned content (see omarchy/tron_dao records). No MoonPay repo was cloned; enumeration is blocked, not skipped — the org surface (SDKs/integrations, minus the three excluded repos) remains a rich open surface for a cleared re-run.
