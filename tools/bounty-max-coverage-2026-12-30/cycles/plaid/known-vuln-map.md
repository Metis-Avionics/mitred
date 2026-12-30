# Plaid SDKs — Known-Vulnerability Map (prerequisite pull, 2026-12-30)

Standing prerequisite (Leo, 2026-12-30, from the Directus playbook): pull the known CVE/advisory corpus BEFORE/DURING enumeration for every programme attack. Any candidate matching an entry here is a Gate D DUPLICATE kill with the ID logged. The map also steers enumeration toward adjacent unpatched variants and cross-platform fix gaps.

## Corpus-pull record
| Source | Query | Date | Count |
|---|---|---|---|
| OSV (api.osv.dev) | RubyGems `plaid` | 2026-12-30 | 0 vulns |
| OSV | npm `react-plaid-link` | 2026-12-30 | 0 vulns |
| OSV | npm `react-native-plaid-link-sdk` | 2026-12-30 | 0 vulns |
| OSV | Maven `com.plaid.link:sdk-core` | 2026-12-30 | 0 vulns |
| OSV | CocoaPods `LinkKit` | 2026-12-30 | N/A — CocoaPods not an OSV ecosystem |
| NVD API 2.0 | keyword "plaid" | 2026-12-30 | 1 hit, unrelated (see below) |
| GitHub Advisory DB (REST, unauth) | 5 × `/repos/plaid/<repo>/advisories` | 2026-12-30 | UNRESOLVED — unauthenticated rate limit on all 5 |
| Repo changelogs (clones) | security-fix grep, all 5 repos | 2026-12-30 | 3 vague entries, no IDs (see below) |

## Known advisories
| ID | Component | Affected | Fixed | Relevance |
|---|---|---|---|---|
| CVE-2023-3672 | `plaidweb/webmention.js` (NOT Plaid Inc) | < 0.5.5 | 0.5.5 | None — different organisation; name collision only. Recorded to prevent a false Gate D match. |

No CVE/GHSA exists in the pulled corpus for plaid-link-android, plaid-link-ios/LinkKit, plaid-ruby, react-native-plaid-link-sdk, or react-plaid-link.

## Unspecified security fixes (no IDs published — steering notes)
- LinkKit (iOS, binary): CHANGELOG entries "Security Updates" (×2) with no detail, CVE, or affected-version note. The fix content is unknowable from source because LinkKit ships as a binary xcframework.
- react-native-plaid-link-sdk: "Picks up security updates on iOS" / "on both platforms" — inherits the opaque native fixes above.
- LinkKit 2.1.2 (historical, 2021): fixed OAuth flows opening in the default browser instead of the SDK webview for non-app-to-app institutions — a behaviour fix in the binary SDK, no CVE assigned.
- react-plaid-link: `cspNonce` support (feature addition re issue #118), not a vulnerability fix.

## Steering applied to this cycle's enumeration
1. Cross-platform gap hunt: no platform-specific fix exists in the corpus to diff against a sibling — the gap pattern could not be exercised because the native SDKs are closed binaries on both platforms.
2. Adjacent-variant hunt: with an empty SDK corpus, enumeration ran on first-principles SDK classes (deep-link/WebView/TLS/intent/postMessage) instead — see enumerate.json.
3. Gate D consequence: any future candidate in these repos starts from an empty known-vuln map; Gate D must still re-run the GitHub Advisory source (rate-limited here) before a NON-DUPLICATE verdict can be claimed.
