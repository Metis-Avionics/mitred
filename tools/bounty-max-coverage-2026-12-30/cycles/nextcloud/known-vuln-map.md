# nextcloud — P1 known-vulnerability map (Batch 1 lane B refresh, 2026-12-30)

Scope of this map: the cloned, in-scope code assets only — `groupfolders`
(Team Folders), `twofactor_totp`, `user_saml`, `suspicious_login`,
`password_policy` (clone empty, see verification.md). Nextcloud Server core
was NOT cloned in this lane; server advisories are listed as context /
duplicate-steering only and no candidate is raised against server code.

## Corpus pull evidence (2026-12-30)

| Source | Query / route | Result |
|---|---|---|
| OSV API (api.osv.dev) | Packagist `nextcloud/{groupfolders,twofactor_totp,user_saml,suspicious_login,password_policy}` | `{}` (0 vulns) each — OSV has no Packagist coverage for these apps; recorded, not treated as negative evidence |
| OSV API | `GET /v1/vulns/CVE-2025-66545` | Returned: aliases GHSA-2vrq-fhmf-c49m, CWE-707, fixed versions below |
| Prior lane OSV pull | `cycles/asset-coverage/candidates-code/nextcloud/corpus/osv-query.json` | `{}` (0) — superseded by this refresh |
| Nextcloud own advisories (nextcloud/security-advisories, via GHSA) | groupfolders / team-folders advisories | GHSA-2vrq-fhmf-c49m (CVE-2025-66545); CVE-2026-77169 (Team Folders + Workspace) |
| CVE/NVD aggregators (cvedato, stack.watch, verisq — search-indexed, 2026-12-30) | vendor=nextcloud | 312 CVEs naming nextcloud (aggregator count); newest CVE-2026-155682 (Server, 2026-12-18) |
| Local disclosed corpus (`hackerone-disclosed-corpus-2026-12-30/dataset/silver_normalised.jsonl`) | programme=Nextcloud | **616 disclosed records** — duplicate-rich programme |
| Local disclosed corpus | cloned-app terms | user_saml open redirect #2263044; TOTP bruteforce #1265709; password_policy #1745702, #1169335; suspicious_login deps #1720822 |
| GitHub Advisory repo-scoped REST | — | **UNRESOLVED / failing source named:** pack-wide HTTP 403 rate-limit on shared egress recorded in prior lanes; no NON-DUPLICATE verdict in this lane rests on it |

## Map — cloned apps

| ID | Component | Class | Affected | Fixed | Steering |
|---|---|---|---|---|---|
| CVE-2025-66545 / GHSA-2vrq-fhmf-c49m | groupfolders `TrashBackend` | Read-only user restores trash item (authz, CWE-707 as catalogued) | <14.0.11, <15.3.12, <16.0.15, <17.0.14, <18.1.8, <19.1.8, <20.1.2 | 14.0.11 / 15.3.12 / 16.0.15 / 17.0.14 / 18.1.8 / 19.1.8 / 20.1.2 | Any trash-restore lead = Gate D DUPLICATE. Adjacent gap to check: restore/remove ACL parity — checked, see NC-B1-1 |
| CVE-2026-77169 | Team Folders (groupfolders) + Workspace app | Delegated (API/REST-only) admin bypasses folder-level authz, CVSS 6.5, pub. 2026-09-18 | Team Folders with Workspace delegation in combination | (aggregator summary; fixed version not retrieved) | Delegation surfaces in groupfolders = high duplicate risk. Workspace app itself NOT cloned — combination cannot be fully traced here (NC-B1-2, UNRESOLVED) |
| H1 #2263044 (disclosed) | user_saml | Open redirect via RelayState | pre-fix | — | Any RelayState/redirect lead = Gate D DUPLICATE (NC-B1-3) |
| H1 #1265709 (disclosed) | twofactor_totp / server 2FA | Lack of bruteforce protection for TOTP | pre-fix | core throttling | Any TOTP rate-limit lead = Gate D DUPLICATE class (NC-B1-4) |
| H1 #1745702 (disclosed) | server sharing + password_policy disabled | Weak PRNG default share password | pre-fix | — | Server code, not cloned; steering only |
| H1 #1169335 (disclosed) | password_policy | Policy changes not enforced for existing passwords | pre-fix | — | password_policy clone is empty — cannot trace (NC-B1-8) |
| H1 #1720822 (disclosed) | suspicious_login | Ships old league/flysystem version | pre-fix | — | Dependency-version lead = duplicate class |

## Map — Server context (not cloned, no candidates raised)

CVE-2026-155682 / GHSA-24p4-3rm3-gp34 (2FA bypass via NUL byte in login
name, Basic auth WebDAV/OCS, SQLite; fixed Server 33.0.11/34.0.6/35.0.3);
CVE-2025-66552 (admin_audit logging flaw with groupfolders path handling,
Server <30.0.9/<31.0.1); CVE-2025-66547 (bulk tagging authz, Server);
CVE-2026-77172 (app passwords bypass password confirmation — matches
disclosed H1 #3566607 class); CVE-2026-82984 (team-resource enumeration —
matches disclosed H1 #3511955 class). All steering/duplicate references
only for this lane.

`suppression_allowed=false`
