# Step 1 — Scope verification, Airtable (HackerOne `airtable`)

Crawl date: **2026-12-30**. Primary source: HackerOne programme page
`https://hackerone.com/airtable` and its policy/scope pages. NOTE on method:
the direct `browser.open` fetch of hackerone.com/airtable failed in this
session (browser-service error); scope was instead established from the
HackerOne scope/policy text returned by web search (HackerOne's own indexed
policy pages, last crawl 7 days before 2026-12-30) and cross-checked against
two independent mirrors (bugbounty.fyi, scope captured from HackerOne;
vulns.co, scope captured 2026-12-15). All three agree on the asset table
below. A live in-browser re-check of the policy page remains a worthwhile
confirmation before any future submission — no candidate survived this
cycle, so nothing turns on it.

## Bounty table (programme pays; candidates.json: offers_bounties=true)

| Severity | Bounty |
|---|---|
| Low | $200 |
| Medium | $400 |
| High | $750 |
| Critical | $3,500 |

(per bugbounty.fyi's capture of the programme; vulns.co records a displayed
minimum of $50. Severity is set with the CVSS calculator per the policy.)

## In-scope assets relevant to this cycle (7 in-scope rows total)

| Asset | Type | Max severity | Bounty |
|---|---|---|---|
| airtable.js SDK (https://www.npmjs.com/package/airtable) | SOURCE_CODE | Critical | Eligible |
| https://www.npmjs.com/package/@airtable/mcp-cli | SOURCE_CODE | Critical | Eligible |
| staging.airtable.com, *.staging.airtable.com, api-staging.airtable.com, mcp.staging.airtable.com, *.staging-airtableblocks.com | URL/WILDCARD | Critical | Eligible |

Cross-check vs `dataset/candidates.json` (handle `airtable`): source_code_assets
= "airtable.js SDK (npm `airtable`); https://www.npmjs.com/package/@airtable/mcp-cli"
— **match**. Both code assets are in scope. This cycle is local-harness only
(per task), so the staging URL assets were not tested.

## Programme rules that bind this cycle

- Testing only against staging; **production airtable.com is out of scope**;
  desktop and mobile apps out of scope.
- airtable.js asset note: *"reports about outdated/vulnerable dependencies
  flagged by `npm audit` or `yarn audit` are **out of scope**. Vulnerabilities
  discovered via manual code audits are acceptable."* → dependency-audit
  findings are excluded by construction; this cycle is a manual code audit.
- MCP asset note (both the mcp.staging domain row and the @airtable/mcp-cli
  source-code row): *"Vulnerabilities assuming a malicious MCP server must be
  paired with a demonstrated MCP exploit that provides a full exploit chain."*
  → malicious-server-only CLI findings cannot survive without a full chain.
- Reports that are merely automated-scanner output are not accepted; an
  exploit/PoC is asked for; duplicates earn nothing.
- API keys disclosed by users on GitHub etc. are out of scope.

## Verdict

**PROCEED.** Bounty table live, both assigned code assets confirmed in
scope as SOURCE_CODE, manual code audit explicitly acceptable.
