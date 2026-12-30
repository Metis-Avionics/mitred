# Step 1 — Live programme verification: Tools for Humanity (toolsforhumanity)

- Intended source: https://hackerone.com/toolsforhumanity via browser.open — **browser.open failed twice in this session (browser-service exited code 1, tool failure, not a page/policy denial)**. Per instructions the fetch was NOT retried a third way; verification below rests on browser.search results, which returned the HackerOne programme page, its policy_scopes page and its bounty policy text (search-index crawls dated 2026-12-29 / 1 day ago), plus independent mirrors (bugbounty.fyi read of the policy 2026-12-24, vulns.co scope capture 2026-12-15).
- Cycle date: 2026-12-30. Crawl dates of evidence: HackerOne policy text crawled ~2026-12-29; scope table last updated 2026-12-14 (provekit added).
- **GAP (open): the live page itself was not rendered in this cycle due to the browser-service failure. Tiers/scope below are search-index evidence, 1 day old, cross-checked across three independent sources that agree. Parent should re-confirm on the live page before any submission (human gate anyway).**

## Dataset cross-check
`dataset/candidates.json` handle `toolsforhumanity`: offers_bounties=true, disclosed_reports=4, response_efficiency 93%, in_scope_count=23, last_scope_addition 2026-12-15, source_code_assets exactly:
worldcoin (org), orb-core, orb-firmware, orb-messages, orb-relay-messages, orb-rustzone, orb-secure-element, orb-software, worldfnd/provekit.
All match the HackerOne scope table returned by search. **Verdict: bounty table present, code assets IN SCOPE — PROCEED.**

## Bounty tiers (bugbounty.fyi rendering of the HackerOne table)
| Group | Low | Medium | High | Critical |
|---|---|---|---|---|
| Primary Assets | $100–500 | $750–2,000 | $5,000–12,500 | $15,000–25,000 |
| Secondary Assets | $100–300 | $500–1,000 | $1,500–3,000 | $5,000–10,000 |
Asset groups per scope table: orb-core, orb-firmware, orb-rustzone, orb-secure-element, orb-software = **Primary**; orb-messages = **Secondary**; provekit = in scope, Critical-eligible (added 2026-12-14). Max severity Critical, bounty-eligible for all 8 code repos.

## Scope verdict on the firmware question (task flagged this explicitly)
**Firmware is NOT excluded.** orb-firmware, orb-rustzone and orb-secure-element are listed as in-scope SOURCE_CODE Primary Assets. The only excluded code asset is **https://github.com/worldcoin/orb-hardware (out of scope)** — not cloned, not analysed. Also out of scope: support.worldcoin.com, support.world.org.

## Binding rules for this cycle (from policy text)
- Do NOT target production fleet infrastructure, production user data, provisioning or **update servers**, or live service — this cycle is local clones only. Compliant, stricter.
- Orb device-specific: attempts to extract production signing keys / private keys from secure elements or defeat tamper detection **on production devices** require explicit TFH authorisation/supervision — NOT done; code reading only, no device touched.
- Ineligible: DoS/DDoS (except World Chain, Secondary/Low — not relevant here); social engineering; physical-security attacks on facilities / tampering with production hardware in the field; **vulnerabilities due to an upstream dependency are OUT OF SCOPE** (report upstream) — dependency CVEs therefore cannot be candidates, only known-vuln-map steering data; third-party library / publicly disclosed CVE reports without a working PoC demonstrating direct impact on TFH services/devices are closed invalid; zero-day/CVE reports <3 months old case-by-case.
- Rewards: first reporter of an unknown issue only; one underlying issue = one bounty; CVSS-guided; one vuln per report unless chained.
- SLAs: first response 1 business day, triage 10, bounty 14.
- Disclosure: no disclosure outside the programme without TFH consent.
- Safe harbour: full, for good-faith research inside the rules.

## Scope actually exercised this cycle
Source-code review + local harnesses on local clones of the 8 in-scope code repos only. No live Worldcoin/Orb infrastructure, no production device, no update/provisioning server touched.
