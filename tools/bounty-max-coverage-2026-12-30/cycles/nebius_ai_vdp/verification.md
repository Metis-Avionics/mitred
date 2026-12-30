# Nebius AI VDP (HackerOne handle: nebius_ai_vdp) — Step 1 Scope Verification

Date: 2026-12-30. Sources: bugbounty.fyi mirror (policy copied from hackerone.com 12 Nov 2026), H1 response-policy text in search results, dataset `candidates.json` (offers_bounties=**false**, validation_poor=**true**, response_efficiency 88%, in_scope_count 21). Direct live-page fetch not completed this batch.

## Bounty table
**None. This is a vulnerability disclosure programme (VDP): no cash rewards on any asset** (all 21 assets marked "No bounty" in the mirror; dataset offers_bounties=false). Signal requirement 0.0. Gold Standard Safe Harbor applies.

## Scope
- In scope (21): 16 web hosts (api.nebius.cloud, auth.nebius.com, console.nebius.com, console.eu.nebius.com, sts.nebius.com, tokenfactory hosts, docs/status/assets/static/careers/nebius.com, …) — GA services only; testing./staging./preprod./beta./dev.-style subdomains out of scope — plus **5 SOURCE_CODE repos, all submit-only (no bounty)**:
  - `github.com/nebius/gosdk`
  - `github.com/nebius/js-sdk`
  - `github.com/nebius/pysdk`
  - `github.com/nebius/terraform-provider-nebius`
  - `github.com/nebius/nebius-observability-agent-updater`

## Cycle consequence
The five repos are cloneable in-scope code, and the cycle was run on them as far as the environment allowed — but with **no bounty at stake**, this programme can never produce the commercial-validation unit (a paid finding); its rerank value is disclosure goodwill only. That is recorded plainly for the coordinator's reranking.
