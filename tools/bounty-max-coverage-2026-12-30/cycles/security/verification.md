# HackerOne (HackerOne handle: security) — Step 1 Scope Verification

Date: 2026-12-30. Sources: bugbounty.fyi mirror (policy copied from hackerone.com 10 Dec 2026, checked word-for-word per that page), vulns.co scope capture 2026-12-15, H1 policy text returned in search results, dataset `candidates.json` (offers_bounties=true, response_efficiency 99%, in_scope_count 26, asset types OTHER/URL; github_assets lists only `https://github.com/Hacker0x01/react-datepicker`). Direct live-page fetch not completed this batch — re-verify before any submission.

## Bounty table (per-asset tables, per mirrors)
| Asset group | Low | Medium | High | Critical |
|---|---|---|---|---|
| hackerone.com, api.hackerone.com | $200 (from $100) | $1,500 | $7,000 | $15,000 |
| www.hackerone.com | — | — | — | $6,000 |
| (further per-asset tables for ext-content / user-content / pullrequest assets) | | | | up to $15,000 |

## Scope determination (decisive)
- 26 in-scope assets: 23 web + 3 wildcard — all live HackerOne platform hosts (hackerone.com, api.hackerone.com, *.hackerone-user-content.com, *.hackerone-ext-content.com, *.vpn.hackerone.net, app/reviewer.pullrequest.com, ctf.hacker101.com, hackerone.live, www.wearehackerone.com, hackerone.com/mcp, …). 8 out of scope (support.hackerone.com, go.hacker.one, hackerone-swag.com, …).
- **The only code asset, `https://github.com/Hacker0x01/react-datepicker`, is listed as OTHER with Bounty eligible: No** (vulns.co capture). There is therefore **no bounty-eligible public code asset** in this programme.
- Testing rules require live testing with an `X-Bug-Bounty` header, single-request/single-user limits, sandbox organisations preferred, and PoCs may use only three approved test reports — all of which is **live-target testing, forbidden in this local-only cycle**.

**Outcome: skip-with-reason for the code cycle** — no cloneable bounty-eligible code surface exists, and the entire remaining surface is the live platform, out of bounds for this batch. Recorded, not a failure of the programme.
