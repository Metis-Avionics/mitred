# OKG (HackerOne handle: okg) — Step 1 Scope Verification

Fetch attempt: https://hackerone.com/okg via browser.open on 2026-12-30 — **the fetch tool failed twice (browser-service exit code 1); the live page could not be read directly in this cycle.** Scope was instead cross-verified from three independent mirrors of the same programme policy, all consistent with each other and with dataset `candidates.json` (handle `okg`):
- bugbounty.fyi programme page: policy summarised from hackerone.com, **read 7 Dec 2026**, scope-change log shows `https://github.com/okx/go-wallet-sdk` added 31 Aug 2026.
- vulns.co atlas capture: **scope captured 2026-12-15**, 10 in-scope rows / 7 out-of-scope rows.
- Search-indexed copy of the HackerOne policy text itself (hackerone.com/okg, crawled ~7 days before 2026-12-30) and ooosec.com mirror of the same policy.

Residual gap (open debt): re-read hackerone.com/okg directly before any submission decision; policy text below is mirror-corroborated, not a same-day live fetch.

## Bounty table
Programme pays up to **$30,000**. Per-target tables (mirror of policy):
| Target group | Critical | High | Medium | Low |
|---|---|---|---|---|
| OKX Wallet apps/extensions + *.okx.com group | $5,000–$30,000 | $2,000–$5,000 | $600–$2,000 | $50–$600 |
| OKLink *.oklink.com | $2,000–$5,000 | $1,000–$2,000 | $400–$1,000 | $50–$400 |
| OKX Desktop Apps (Windows/Mac executables) | $1,200–$2,000 | $600–$1,200 | $200–$600 | $50–$200 |

The source-code asset `https://github.com/okx/go-wallet-sdk` is listed **up to Critical**. (Which per-target table the SDK falls under is not stated in the mirrored text — recorded as ambiguous, not guessed.)

## Scope (10 in-scope, 7 out-of-scope)
In scope: *.okx.com, *.oklink.com, OKX Android APK, OKX iOS APP, OKX Wallet Safari Extension, OKX Wallet Chrome Extension, OKX Wallet Edge Add-ons, Mac OS Executable, Windows OS Executable, **https://github.com/okx/go-wallet-sdk (SOURCE_CODE, bounty-eligible)**.
Out of scope: *.okg.com, https://github.com/okx (the org generally — only the named repo is in scope), Agentic Wallet, https://web3.okx.com/onchainos, okx.ai, Testnet faucet / Testnet funds / Testnet, OKX Xlayer Faucet.

This cycle exercised ONLY the go-wallet-sdk source-code asset, locally. No OKX/OKG live service, chain, or testnet was touched.

## Eligibility / rules bearing on this cycle
- Private programme: no disclosure/discussion outside the programme without consent.
- First reporter only; vulnerability must be reported within 24 hours of discovery, exclusively via HackerOne; severity assessed by OKG via CVSS v3.1 + internal impact if not in the classification list; chain vulnerabilities: only the highest-severity one paid.
- Excluded classes in policy text (mirror): missing SPF/DKIM/DMARC, issues affecting only outdated browsers, software version disclosure / banner info / verbose errors, public 0-days patched <1 month ago (case-by-case), DLL hijacking variants, rate-limit bypass by IP/device change, in-app-browser address-bar spoofing, internal domain takeovers outside okx.com/okg.com/oklink.com, clients not from official sources. The repo's own README/SECURITY.md also route security reports to HackerOne `okg` — corroborating the SDK is a first-class programme asset.

## Verdict
**PROCEED**: bounty table exists, programme is paid, and `okx/go-wallet-sdk` is explicitly in scope as a SOURCE_CODE asset (added 31 Aug 2026), matching the dataset candidate exactly. Cycle proceeds on the local clone only.
