# Known-vuln map — automattic — 2026-12-30 (blocked-set analysis completion, group 2)

Repo in scope: Automattic/jetpack (scope asset named 'Jetpack'; clone on record: jetpack) — pinned HEAD (GitHub API, 2026-12-30): `045d9bf6eed0b4c018c240bbcd63891aea495104`.
Bounty status: Pays bounty.
Sources: banked P1 OSV pull in cycles/asset-coverage/candidates-code/automattic/ (+ cycles/automattic/ for defectdojo), fresh OSV query 2026-12-30, disclosed corpus at hackerone-disclosed-corpus-2026-12-30/.
OSV: Banked + fresh OSV Packagist 'automattic/jetpack': 1 ID — GHSA-5hr6-r8h6-wh22 / CVE-2021-24374.
Disclosed corpus: 166 feed rows — but the large majority target wordpress.com, Tumblr, Pressable and other live Automattic properties, NOT the Jetpack source asset.
UNRESOLVED: GitHub Advisory repo-scoped API — rate-limited pack-wide in prior lanes; no NON-DUPLICATE verdict in this pack rests on it.

| ID / report | Class | Notes |
|---|---|---|
| GHSA-5hr6-r8h6-wh22 / CVE-2021-24374 | Jetpack Carousel (<9.8): comments of non-published posts/pages leaked (CWE-284/639/668) | Only OSV hit; historical version. |
| Disclosed #2037902 | Jetpack SSO authentication bypass (admin panel access without user interaction) | Jetpack-code-relevant disclosed anchor. |
| Remaining ~164 disclosed | wordpress.com / Tumblr / Pressable / Crowdsignal / WooCommerce live assets | Duplicate reference for those assets only; they do not map onto Jetpack source paths. |

The disclosed corpus is a lower bound: programmes disclose selectively, so absence of a match is not proof of non-duplication.
suppression_allowed=false
