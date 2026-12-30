# Databricks (HackerOne handle: databricks) — Step 1 Scope Verification

Date: 2026-12-30. Sources: bugbounty.fyi mirror (policy read 17 Dec 2026, checked word-for-word per that page), H1 bounty policy text in search results, dataset `candidates.json` (offers_bounties=true, response_efficiency 97%, in_scope_count 9, github_assets `https://github.com/databricks/*`). Direct live-page fetch not completed this batch — re-verify before any submission.

## Bounty tables (per mirrors)
| Table | Low | Medium | High | Critical |
|---|---|---|---|---|
| Databricks Product | $100 | $400 | $1,000–$3,000 | $10,000 |
| Open Scope | — | $200 | $650 | $1,000 |
| Lakebase-Supported extensions | $100 | $200 | $650 | $5,000 (cross-tenant) |

## Scope determination (decisive)
- In scope (9): accounts.cloud.databricks.com, databricks.com, login.databricks.com, ui-assets.cloud.databricks.com, one named workspace host, Databricks Free Edition, Lakebase-Supported extensions, Open Scope — and **`github.com/databricks/*` wildcard, explicitly NO BOUNTY** (submission-eligible only).
- Out of scope (4): *.azuredatabricks.net, *.cloud.databricks.com, *.gcp.databricks.com (customer workspaces), github.com/databrickslabs/*.
- Policy notes: most RCE is product behaviour, not a vulnerability (notebooks run as root by design; no security boundary within a cluster); user-interaction findings cap at High; ATO generally High.

**Consequence for this cycle**: there is **no bounty-eligible public code asset** — the GitHub wildcard pays nothing, and every paying surface is the hosted product (live testing, forbidden in this local-only batch). The Lakebase extensions lane pays, but the extensions are third-party Postgres extension code whose findings count only when they escalate privilege *on the managed platform* — not reproducible from local code reading alone. **Skip-with-reason for the code cycle**, recorded.
