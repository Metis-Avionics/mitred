# Known-vulnerability map — MongoDB (handle: mongodb) — REFRESHED 2026-12-30 (analysis completion, group 1)

Sources queried 2026-12-30 (this pass): browser search over NVD/CVE aggregators (cve-security, StraitOfVuln, Kodem, OpenCVE, Feedly), mongo-go-driver release notes, MongoDB JIRA (GODRIVER-4136), docs.rs / OSS-Fuzz coverage for the Rust `bson` crate. Base map: `cycles/asset-coverage/reentry-code-1/mongodb/known-vuln-map.md` (>=31 CVE IDs from release-note sample). All base entries stand; the refresh **adds** the rows below — several were published before the base pass but missed by its release-note sample, which is itself a recorded lesson: release notes undercount; the OSV pull (M-E1) is still owed.

## Refresh additions
| ID | Component | Class |
|---|---|---|
| **CVE-2026-88023** (GHSA-8fxw-fmj8-xp7j, PHPLIB-1929; fixed 1.21.5 / 2.4.2) | MongoDB PHP Library — GridFS | CWE-943 query-operator injection in file IDs: structured ID interpreted as query condition → read beyond target, delete all chunks in bucket, rename wrong file |
| **CVE-2026-88024** | MongoDB **Rust Driver** — GridFS | Same CWE-943 GridFS file-ID class (CVSS v3.1 8.3 in higher assessment; CNA v4.0 6.1) |
| **CVE-2026-88025** | GridFS, same class | Aggregator disagreement recorded: OpenCVE lists "C# Driver", cve-security lists "C Driver" — treat the ID as covering the GridFS class pending the primary advisory; do not cite a component for 88025 without checking it |
| CVE-2026-88029, -88030, -88033, -88034, -88036 (per CWE-943 aggregator listing) | Node / Ruby / Java / C++ / C drivers — GridFS | Same CWE-943 GridFS file-ID class across the driver family |
| CVE-2026-129934 | mongo-go-driver <2.10.1 | Credential exposure: connection-string parse error quotes the raw (secret-bearing) option value |
| CVE-2026-129935 | mongo-go-driver <2.10.1 | SASL PLAIN NUL-byte identity smuggling in username/password |
| CVE-2026-135141 | Mongoid (Ruby) | Incorrect authorization from a discarded default scope |
| CVE-2026-135226 | Ruby driver BSON Extended JSON | Type confusion in DBPointer handling |
| CVE-2026-135142 | Laravel MongoDB (mongodb/laravel-mongodb) | Incorrect authorization in embedded relation writes — note: community package, check mongodb-org scope eligibility before ever using it |
| CVE-2026-82067, -82052, -13065, -120803, -9742 | MongoDB Server | Config-validation case-sensitivity bypass (9.2), $regexFindAll UTF-8 crash, $linearFill crash, SBE $locf UAF, authenticate-command crash — Server Core is **not** unmapped, contrary to the base pass's UNRESOLVED framing for Server |

## Steering consequence (material)
The base lane's M-C5 steering — "BSON bounds in sibling drivers; GridFS was PyMongo's lane" — is superseded in part: **the GridFS file-ID query-operator injection is a published, cross-driver CVE family (88023–88036 cluster)**. Any GridFS-ID candidate in any driver is a Gate D duplicate. The genuinely unmapped remainder is narrower: BSON length/bounds handling in the drivers the Go cluster did not cover, and Evergreen.
Gate D for Evergreen: still **UNRESOLVED** (no Evergreen-specific advisory surfaced in either pass; no OSV pull run).
suppression_allowed=false
