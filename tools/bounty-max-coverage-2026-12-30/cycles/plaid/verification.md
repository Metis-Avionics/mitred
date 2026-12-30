# Plaid (HackerOne handle: plaid) — Step 1 Scope Verification + Known-Vuln Corpus Record

Fetch: https://hackerone.com/plaid via browser.open — **page crawled 2026-12-23 01:10 UTC** (crawl date reported by the fetch; cycle run 2026-12-30). Cross-checked against dataset `candidates.json` (handle plaid) and two scope mirrors (bugbounty.fyi scope capture read 17 Dec 2026; vulns.co capture 2026-12-15).

## Bounty table (live policy)
| Severity | Bounty | Examples |
|---|---|---|
| Critical | $10,000–$15,000 | RCE on servers, SQLi |
| High | $2,500–$5,000 | Auth/authz bypass, XSS, SSRF |
| Medium | $500–$1,000 | Unrestricted file access, directory traversal |
| Low | $150 | Information leakage, incorrect API access controls, subdomain takeover |

Caveats in policy: amounts indicative; lower for issues needing significant user interaction / no significant impact; only first 2 bugs paid if a pattern is discovered. Signal requirement: 1.0+ past-year Signal, trial reports below that.

## Scope (12 in-scope assets, 1 excluded)
- **7 URL assets**: cdn.plaid.com, dashboard.plaid.com, demo.plaid.com, my.plaid.com, plaid.com, production.plaid.com, secure.plaid.com — **NOT exercised in this cycle**: cycle constraints are local-harness only, no live Plaid API/service calls.
- **5 SOURCE_CODE assets (this cycle's surface), all bounty-eligible up to Critical**:
  - https://github.com/plaid/plaid-link-android
  - https://github.com/plaid/plaid-link-ios
  - https://github.com/plaid/plaid-ruby
  - https://github.com/plaid/react-native-plaid-link-sdk
  - https://github.com/plaid/react-plaid-link
- Out of scope asset: https://my.plaid.com/data-subject-request-form
- Policy note: "Any domain/property of Plaid not listed in the Scope, including data repos such as GitHub… may be accepted at Plaid's discretion but is not guaranteed." The 5 SDK repos ARE listed, so SDK security reports are in scope — not discretionary.

## Out-of-scope classes bearing on SDK work
- Attacks requiring MITM; missing best practices in SSL/TLS configuration; best-practices concerns; app 'hygiene' (headers/flags); dependency-scan issues; previously known vulnerable libraries without a working PoC; vulnerabilities requiring the attacker to already hold another user's authenticated session/tokens or physical device access; issues depending on unpatched/outdated browsers or mobile platforms; version disclosure / recon-only findings; automated-scanner reports without validation; same-client Dashboard permission issues; Core Ineligible Findings.

## Eligibility constraints
Detailed reproducible reports required; one vulnerability per report; duplicates paid to first reproducible report only; no social engineering; no automated scanning against Plaid properties; use username@WeAreHackerOne.com email when testing; non-disclosure required.

## Structural scope finding (decisive for this cycle)
Two of the five "source code" assets contain almost no SDK source:
- **plaid-link-android** is a sample app + docs; the actual SDK is the closed Maven binary `com.plaid.link:sdk-core:6.4.0` (referenced in `app/build.gradle`), not present as source in the repo.
- **plaid-link-ios** is demo apps + docs; LinkKit ships as a prebuilt `LinkKit.xcframework` binary. No LinkKit source in the repo.
- **react-native-plaid-link-sdk** is a thin Expo/React-Native bridge over those same native binary SDKs.
- **react-plaid-link** is a thin React wrapper; all iframe/postMessage handling lives in `https://cdn.plaid.com/link/v2/stable/link-initialize.js`, which is not in the repo (it belongs to the cdn.plaid.com URL asset, excluded here by the local-only constraint).
- **plaid-ruby** is a full generated API client (server-side, integrator's own credentials).

## Corpus-pull record (known-vuln prerequisite, Leo 2026-12-30)
Date: 2026-12-30. Sources queried:
- OSV API (api.osv.dev/v1/query): RubyGems `plaid` → 0 vulns; npm `react-plaid-link` → 0; npm `react-native-plaid-link-sdk` → 0; Maven `com.plaid.link:sdk-core` → 0. (CocoaPods is not an OSV ecosystem — LinkKit could not be queried there.)
- NVD API keyword "plaid": 1 result — CVE-2023-3672, DOM XSS in `plaidweb/webmention.js` < 0.5.5 — a different organisation's project, NOT a Plaid Inc SDK. No Plaid Inc SDK CVEs in NVD.
- GitHub Advisory Database via unauthenticated REST (`/repos/plaid/<repo>/advisories` ×5): blocked by unauthenticated rate limit on all 5 queries — recorded as UNRESOLVED source, not as zero.
- Repo changelogs: plaid-link-ios CHANGELOG lists unspecified "Security Updates" for some LinkKit releases (binary SDK, no CVE/GHSA IDs, no affected/fixed detail published); react-native-plaid-link-sdk CHANGELOG "Picks up security updates on iOS / on both platforms" (inherited from the native binary SDKs); react-plaid-link CHANGELOG: `cspNonce` support added (feature, not a vuln fix).
Full map: `known-vuln-map.md`.

## Verdict
**PROCEED, narrowed**: bounty table exists and the 5 SDK repos are genuinely in scope as SOURCE_CODE assets. Cycle proceeds on the code actually present in the clones; the binary SDK cores (Android sdk-core, iOS LinkKit) and the cdn.plaid.com Link JS are outside what these repos contain and outside this cycle's local-only limits.
