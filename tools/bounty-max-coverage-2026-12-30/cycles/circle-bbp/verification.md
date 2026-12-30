# Circle (circle-bbp) — Scope & Bounty Verification

- Programme: HackerOne `circle-bbp` — https://hackerone.com/circle-bbp
- Fetch: browser.open, page crawled **2026-12-23 07:42 UTC** (crawl date reported by the fetch; cycle run 2026-12-30)
- Verdict: **PROCEED** — bounty table present, code assets in scope.

## Bounty tiers (90-day averages shown on the policy page)
| Tier band (as displayed, unlabelled in fetched text) | Range |
|---|---|
| Band 1 | $150 – $400 |
| Band 2 | $400 – $800 |
| Band 3 | $800 – $3,000 |
| Band 4 | $3,000 – $5,000 |
A secondary source (Tydro forum risk assessment, Dec 2026) states the programme's top reward is USD 5,000 for a critical finding, consistent with Band 4. Severity labels were not present in the fetched policy text — do not assume a band↔severity mapping beyond that.

## Eligibility / rules (from policy page)
- Signal requirement 1.0+ past-year (trial reports for hackers below it); response efficiency >90%; avg first response 4h, triage 5d20h.
- Testing only on app-sandbox.circle.com / api-sandbox.circle.com for web assets; **do not test production**. (This cycle touched no live infrastructure at all — local code reading only.)
- One vulnerability per report; duplicates: first fully-reproducible report only; multiple vulns from one underlying issue = one bounty.
- Must show exploitability but must not actually exploit, access others' data, degrade service, or incur loss of funds not your own. 18+, English reports only, not a Circle employee/family, not in a US-embargoed jurisdiction / SDN / Denied Persons / Entity List.
- Disclosure: no discussion outside the programme without Circle's written consent.

## Out-of-scope classes (policy page)
Core Ineligible Findings; clickjacking on non-sensitive pages; CSRF on unauthenticated/non-sensitive forms; MITM/physical-access attacks; known vulnerable libraries without working PoC; CSV injection without demonstrated vuln; SSL/TLS best-practice gaps; DoS / service disruption; content spoofing/text injection without attack vector; rate-limit/bruteforce on non-auth endpoints; CSP best-practice gaps; missing HttpOnly/Secure cookie flags; email SPF/DKIM/DMARC gaps; outdated browser/app-only vulns; version disclosure / banner / descriptive errors; public zero-days patched <1 month (case-by-case); tabnabbing; open redirect without additional impact; issues requiring unlikely user interaction; social engineering (strictly prohibited).

## In-scope code assets — cross-check vs dataset/candidates.json (handle circle-bbp)
Dataset entry: offers_bounties=true, in_scope_count=27, asset_types=[SMART_CONTRACT, SOURCE_CODE, URL], source_code_assets lists exactly:
- circlefin/aptos-cctp ✅ cloned
- circlefin/stablecoin-aptos ✅ cloned
- circlefin/stablecoin-starknet ✅ cloned
- circlefin/stablecoin-sui ✅ cloned
- circlefin/stablecoin-xlm ✅ cloned
- circlefin/sui-cctp ✅ cloned
All six match the task list and are in scope. The structured HackerOne scope table itself was not rendered in the fetched policy text; scope confirmation rests on the dataset entry above plus the policy page's bounty bands.

## Blocker affecting this cycle
The clone exec result failed a runtime execution-risk check. Per the security notice: no building, testing, importing, or git operations inside the clones; plain-text reading only. Local reproduction (Step 4 harness runs) was therefore **not performed** and is recorded as blocked pending Leo's explicit approval to process the cloned content. Static reading continued.
