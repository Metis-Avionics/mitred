# Netflix (HackerOne handle: netflix) — Step 1 Scope Verification

Date: 2026-12-30. Sources: bugbounty.fyi mirror (policy read 16 Dec 2026, checked word-for-word per that page), H1 policy_scopes text in search results, vulns.co scope capture 2026-12-15, dataset `candidates.json` (offers_bounties=true, response_efficiency 94%, in_scope_count 30, source_code_assets "Open Source - Atlas"). Direct live-page fetch not completed this batch — re-verify before any submission.

## Bounty tables (per target class, per mirrors)
| Class | Low | Medium | High | Critical |
|---|---|---|---|---|
| Primary Targets | $300–$600 | — | $2,000–$5,000 | $5,000–$25,000 |
| Secondary Assets | — | $300–$600 | $600–$2,000 | $2,000–$5,000 |
| Corporate Assets | — | — | — | $2,000–$10,000 |

## Scope (open-source determination, decisive)
- 30 in-scope assets: web/wildcard hosts, mobile apps, content-authorization and corporate target groups, and exactly **three open-source projects**:
  - **Zuul** — `github.com/Netflix/zuul` — **Primary** target.
  - **Atlas** — `github.com/Netflix/atlas` — **Secondary** target (the dataset's SOURCE_CODE row).
  - **Spectator** — `github.com/Netflix/spectator` — **Secondary** target.
- **Explicitly out of scope: all other Netflix open-source repos**, named examples Dispatch, Weep, ConsoleMe. Cloning anything else from the Netflix org would be out of scope — only the three repos above were queued for cloning.
