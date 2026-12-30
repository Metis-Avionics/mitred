# Omarchy (HackerOne handle: omarchy) — Step 1 Scope Verification

Date: 2026-12-30. Sources: HackerOne programme page text returned in search results (hackerone.com/omarchy, rewards table + scope), bugbounty.fyi mirror (policy read 16 Dec 2026, checked word-for-word against H1 original per that page), vulns.co scope capture 2026-12-15, dataset `candidates.json` (offers_bounties=true, response_efficiency 84%, in_scope_count 1, source_code_assets `https://github.com/omacom/omarchy`). Direct live-page fetch via browser.open was not completed in this batch; scope is corroborated by three independent mirrors + dataset — re-verify live before any submission.

## Bounty table (HackerOne page, per mirrors)
| Severity | Reward |
|---|---|
| Low | — |
| Medium | $250 |
| High | $750 |
| Critical | $1,500 |

Programme funded with $100,000 (Omacom Foundation, Oct 2026 launch). Reports received ~2,630–2,793 in 90 days, 0 resolved at capture — extremely crowded for a single asset.

## Scope
- **In scope (1)**: `https://github.com/omacom/omarchy` — SOURCE_CODE, bounty-eligible up to Critical. Findings checked against the default branch (named `quattro` in policy coverage).
- **Out of scope for payment**: upstream dependency vulnerabilities (reportable for credit, no bounty; a dependency bug qualifies only via Omarchy's own use/integration of it), third-party services/websites, documentation and example code, social engineering, DoS, brute force.
- Scanner/AI output without manual verification and a working PoC is explicitly ineligible.
