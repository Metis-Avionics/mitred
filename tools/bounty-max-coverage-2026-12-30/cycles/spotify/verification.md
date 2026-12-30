# Step 1 — Scope & bounty verification — Spotify (handle: spotify)

- Programme page: https://hackerone.com/spotify — fetched via browser.open, page crawl date reported by fetch: 2026-12-23 04:22 UTC.
- Scope page: https://hackerone.com/spotify/policy_scopes — fetched, crawl 2026-12-16 05:49 UTC, scope last updated 2026-09-24 (page text).
- Bounty table page (/bounty_table): 404 on fetch attempt — no separate bounty-table page retrieved. Paid-bounty evidence instead: every in-scope asset row on the scope page is marked Bounty "Eligible"; vulns.co directory snapshot (captured 2026-12-15) displays minimum bounty $250. Exact per-severity tier amounts were NOT retrieved — recorded as a gap, not invented.
- Dataset cross-check (candidates.json, handle spotify): offers_bounties=true, in_scope_count=45, source_code_assets include "Core Backstage source code; Spotify SDKs; Web Playback SDK; https://github.com/backstage/backstage", github_assets=https://github.com/backstage/backstage. Consistent with live scope page.

## Backstage in scope — CONFIRMED
- "Core Backstage source code" — SOURCE_CODE, Core asset, In scope, Max severity Critical, Bounty Eligible, last update 2026-07-13, 57 resolved reports (3%). Asset lists ~120 core @backstage/* packages (auth-backend + provider modules, catalog-backend + modules, scaffolder-backend + modules, techdocs-backend/node, proxy-backend, permission-*, search-*, kubernetes, app-backend, backend-defaults, integration, etc.). Threat-model note: internal deployment assumed for CVSS (protected environment, not public internet).
- "https://github.com/backstage/backstage" as Non-Core Backstage source code — In scope, Max severity Medium, Eligible — covers all repo components NOT in the core list.
- "Spotify SDKs" (Core, Source code, Eligible), "Web Playback SDK" (Non-core, Source code, Eligible), "Android SDK", "iOS SDK" — all In scope / Eligible.
- backstage.io — URL, Non-core, Medium, Eligible.

## Eligibility / rules (from policy page)
- Actual security impact in a realistic scenario required; report each vuln separately; chain links separately + chain report.
- Third-party dependency vulns: report upstream first, demonstrate manifestation in Spotify's projects, wait >=30 days after upstream fix.
- Leaked corporate credentials: flat $100/unique source (consumer credentials out of scope).
- Do not: automated scans, DoS, social engineering, physical testing, other users' accounts.
- Excluded finding types (bounty): descriptive errors/stack traces, 404s, fingerprinting, public files (robots.txt), clickjacking-only, CSRF on anonymous forms, logout CSRF, autocomplete, non-sensitive cookie flags, missing security headers (HSTS/XFO/XSS-P/XCTO/CSP etc.), SSL issues (BEAST/BREACH/forward secrecy/weak ciphers), content spoofing without HTML/CSS, weak password policy, SPF/DKIM/DMARC, host-header injection without exploitation, DNSSEC, UUID-only access control without enumeration, Mellon /mellon/logout open redirect, TOTP auth-bypass (internally known).
- Priority classes on core assets: Critical = RCE exfiltrating customer data / SQLi exposing sensitive PII; High = auth bypass+priv esc, SSRF revealing credentials/config, DoS disrupting playback; Medium = broken auth/session over unencrypted or non-terminating sessions.
- Android/iOS out-of-scope lists as on policy page (cert pinning absence, obfuscation, etc.).

## Verdict: PROCEED — bounty table (eligibility) present, Backstage core in scope. Clone target: https://github.com/backstage/backstage
