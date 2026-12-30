# Step 1 — Live programme verification: Arc (arc-bbp)

- Source: https://hackerone.com/arc-bbp via browser.open text fetch
- Fetch date (this cycle): 2026-12-30
- Page crawl date reported by fetch: **2026-12-23 05:24 UTC** ("crawled 7 days ago") — table is 7 days old, not live-fresh; treat tiers as as-of 2026-12-23.
- Dataset cross-check: `dataset/candidates.json` entry handle `arc-bbp`, offers_bounties=true, disclosed_reports=0, response_efficiency 96%, in_scope_count=6, asset_types SOURCE_CODE/URL/WILDCARD, source_code_assets exactly:
  - https://github.com/circlefin/arc-node
  - https://github.com/circlefin/arc-remote-signer
  - https://github.com/circlefin/malachite
  All three match the task's in-scope code assets. **Verdict: code assets IN SCOPE, bounty table present — proceed.**

## Bounty tiers

### Tier A — Arc Mainnet Chain/Protocol (code assets fall here)
| Criticality | Reward | Examples |
|---|---|---|
| Extreme | Up to $1,000,000 | Unlimited minting, private key compromise, consensus safety failure / validator-set takeover, chain halt under clear criteria |
| Critical | $20,000–200,000 | Critical chain / system-contract flaws with direct fund losses |
| High | $10,000–20,000 | Significant privilege / operational impact with constrained preconditions |
| Medium | $5,000–10,000 | Bounded impact with compensating controls |
| Low | Up to $5,000 | Limited security consequence |

### Tier B — Arc Product / Web2
Critical $3,000–10,000; High $800–3,000; Medium $400–800; Low up to $400.
Header summary also lists: All assets $50–$5,000 / $5,000–$10,000 / $10,000–$20,000 / $20,000–$200,000; *.arc.io $50–$400 / $400–$800 / $800–$3,000 / $3,000–$10,000.

## Eligibility / binding rules for code research
- **Signal requirement: 3.0 or higher past-year Signal required, with use of trial reports for hackers below it.** (Eligibility constraint — Leo's account signal not verified in this cycle; HUMAN GATE note for submission.)
- Platform Standards fully compliant; managed by HackerOne; retesting included.
- Testing should be done on Arc testnet; test plan: local devnet or Arc testnet; **refrain from testing on mainnet**. This cycle used local clones only — compliant, stricter.
- Detailed, replicable reports required or ineligible. One vulnerability per report unless chaining for impact. Duplicates: first fully-reproducible report only. Multiple vulns from one underlying issue = one bounty.
- Must show exploitability but must NOT actually exploit; no accessing others' data, no degrading service, own accounts/wallets only, 18+, not Circle employee/family, not embargoed-jurisdiction resident / SDN / Denied Persons, English reports only.
- Disclosure: no discussion outside programme without written consent; HackerOne disclosure guidelines.
- Testing traffic identification recommended (User-Agent with H1 handle) when testing Arc endpoints — not used here (no live testing).

## Out-of-scope classes (relevant to code research)
- Vulnerabilities that require source manipulation to perform
- Vulnerabilities in unit tests
- Previously known vulnerable libraries without a working PoC
- Any activity that could lead to disruption of service (DoS) — note: DoS *activity* against live service; a code-level panic-on-untrusted-input flaw is a chain-halt class under Tier A Extreme examples, but live DoS testing is prohibited. Local-harness only.
- Attacks requiring MITM or physical access; public zero-days patched <1 month (case-by-case); software version disclosure / banner / descriptive errors; rate limiting on non-auth endpoints; issues requiring unlikely user interaction; Core Ineligible Findings per HackerOne Platform Standards.

## Scope verdict
PROCEED. Three SOURCE_CODE assets in scope under Tier A. No live infrastructure or testnet touched in this cycle.
