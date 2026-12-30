# Plaid — mitred bounty cycle, 2026-12-30 (bounty-max-coverage)

Programme: HackerOne `plaid`. HUMAN GATE: nothing submitted; Leo submits. Local-harness, code-level verification only; no Plaid live APIs called, no real credentials used.

Standing prerequisite applied (Leo, 2026-12-30): known-vulnerability map pulled before enumeration — see `known-vuln-map.md`. Candidates matching a known CVE/GHSA are Gate D DUPLICATE kills; the map steers enumeration to adjacent unpatched variants / cross-platform fix gaps.

## Clones (Step 2, `clones/`, shallow)
| Repo | HEAD | Files |
|---|---|---|
| plaid-link-android | cfbf5d293c6f0a892970288e0e529fcbdfcc011e | 42 |
| plaid-link-ios | 9721621324bcdbc1e88173364a209b80d8f90bf6 | 96 |
| plaid-ruby | c34e12f402cfb53039d88f8deb5c4ad5956081db | 5,337 |
| react-native-plaid-link-sdk | f5062553cd2f31540e390f90fcec6b14bb650a19 | 125 |
| react-plaid-link | 88a7c656a865979ddfa80b304efb73c19f15366d | 52 |

Total files inventoried: 5,652 (enumerate.json has per-repo extension/size breakdown).

## Funnel
- Leads generated (pattern scan, 10 SDK classes): **223** — android 3, iOS 20, plaid-ruby 172, RN SDK 2, react-plaid-link 25. (plaid-ruby's 172 are generated-API `redirect_uri` field definitions in models/docs, counted as leads generated, triaged in bulk as non-surface.)
- Leads triaged by code reading: **223 / 223** (bulk-triage for the generated-API field definitions; individual reading for all native/JS leads).
- Candidates promoted (Step 4): **0**
- Kills at Verify: all lead groups, reasons below.
- Gate D / Gate C: not reached (no survivors). Gate D corpus pre-built as `known-vuln-map.md`; GitHub Advisory source UNRESOLVED (unauthenticated rate limit) — any future candidate needs that source re-run before a NON-DUPLICATE verdict.
- Survivors / drafts: **0** (`drafts/` and `gate-records/` empty).

## Why every lead died at Verify (code-traced, honest level: code-traced, nothing executed, no PoC faked)
1. **The SDK cores are not in the repos.** Android SDK = closed Maven binary `com.plaid.link:sdk-core:6.4.0`; iOS LinkKit = prebuilt xcframework. Deep-link/WebView/TLS behaviour lives in those binaries — no source to trace an untrusted-input→sink path through, and binary reverse-engineering was outside this cycle's resource limits. The classic Plaid SDK attack surface is therefore unauditable from these assets.
2. **Android sample app is clean.** `AndroidManifest.xml`: launcher MainActivity exported=true (required), all Link activities exported=false; the `plaidlink://` hits are the sample's own OAuth-return scheme registration in sample code. No exported component receives untrusted intents in SDK code (there is no SDK code).
3. **iOS demos are clean.** Entitlements carry a placeholder `applinks:YOUR_OAUTH_REDIRECT_URI_DOMAIN_NAME`. The 11 "token logging" hits are demo `onSuccess` handlers printing the **public_token** — a token designed to be handed to the integrator's own server — in example apps. No boundary crossed.
4. **React Native SDK is a same-trust-domain bridge.** Its Expo module functions take Link tokens from the host app's own JS and pass them to the native SDKs. No WebView, deep-link, or untrusted-input handling in repo code; a malicious-app story requires already controlling the victim app's JS.
5. **react-plaid-link delegates everything sensitive.** It loads a fixed first-party script URL (`https://cdn.plaid.com/link/v2/stable/link-initialize.js`, constants.ts) over HTTPS and hands config to `window.Plaid.createHandler`; all iframe/postMessage origin handling is inside that script, which is not in this repo. Its OAuth example stores the link_token in `localStorage` (examples/oauth.tsx) — Plaid's own documented OAuth-return pattern in example code; exploitation presupposes an XSS in the integrator's page, so at best an engineering observation about example code, killed at Verify: no boundary crossed by SDK code itself.
6. **plaid-ruby is a server-side generated client.** `redirect_uri` hits are API parameter definitions. The client sends the integrator's own PLAID-SECRET/PLAID-CLIENT-ID headers to the configured Plaid base URL via an injectable HTTP client with platform TLS defaults; no TLS override, no secret logging, and no untrusted-input story (the "attacker" would be the integrator themselves).

## Cycle verdict
**Settled, zero survivors.** The in-scope source-code surface is real but thin: wrappers, samples, demos, and a generated client around closed binary cores and a CDN-hosted web flow. No candidate met the promotion bar (concrete attacker story + code-traced untrusted-input→sink path + clean control). Nothing is submission-ready; nothing was submitted.

Open debt: (a) GitHub Advisory source for Gate D was rate-limited — re-run authenticated before any future Plaid candidate is called NON-DUPLICATE; (b) binary SDK cores (sdk-core AAR, LinkKit xcframework) and link-initialize.js remain unaudited surfaces if Leo ever wants a dedicated binary/CDN-asset cycle within programme rules.
