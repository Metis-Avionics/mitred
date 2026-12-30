# Demonstration — P1 known-vuln maps regenerated from the intel DB

Two programmes already cycled with ad hoc per-programme pulls had
their known-vuln maps regenerated from the intel DB gold set
(snapshot 2026-12-30, silver SHA-256
`b622d364a27a6ed355b53a3798b6240adcb1441ed2f3ce7bed2dba4f3f21e145`)
and diffed against the ad hoc maps. Raw query output:
`chia-queries.txt`; id sets: `adhoc-next-ids.txt`,
`db-next-ghsa-ids.txt`, `db-next-all-ids.txt`.

## Chia Network — RPC triple-CVE + CAT1

Ad hoc map (cycles/chia_network/known-vuln-map.md) killed the RPC
class at Gate D as duplicates of CVE-2026-3192 / CVE-2026-3193
(GHSA-4g2q-86h2-35w4) / CVE-2026-3194, and CAT1 as CVE-2022-36447
(GHSA-pvjg-jwp3-mrj5).

From the DB (`intel-db query --cve …`, exact-CVE anchored):

| CVE | In DB | Sources | KEV | Exploit-DB | GHSA alias in DB |
|---|---|---|---|---|---|
| CVE-2026-3192 | yes | nvd, osv | **no** | **no** | GHSA-q725-qhcv-vv5j |
| CVE-2026-3193 | yes | nvd, osv | **no** | **no** | GHSA-4g2q-86h2-35w4 |
| CVE-2026-3194 | yes | nvd, osv | **no** | **no** | GHSA-rqc2-5fv7-4vrp |
| CVE-2022-36447 | yes | osv | **no** | **no** | GHSA-pvjg-jwp3-mrj5 |

All four return verdict `KnownVuln` (exact-CVE basis) — present as
known vulnerabilities, with **no** KEV listing and **no** Exploit-DB
exploit indexed for any of them. The vendor's by-design rejection
text is carried verbatim in the DB summaries (from the NVD record).

**Differences vs the ad hoc map, named:**
1. The DB adds GHSA aliases for 3192 and 3194
   (GHSA-q725-qhcv-vv5j, GHSA-rqc2-5fv7-4vrp) that the ad hoc map
   did not record — it only had the 3193 alias.
2. The DB carries CVSS v4.0 scores for the triple (2.9 / 1.3 / 1.1)
   from the CNA records; the ad hoc map recorded no scores for
   them.
3. Everything else agrees: IDs, affected product (chia-blockchain
   2.1.0), CWEs (287/306, 352/862, 287/306), the by-design
   rejection, and the CAT1 record (the DB's 36447 record is the
   OSV/PyPI one, PYSEC-2022-43072, same as ad hoc).

## Next.js — the 84-advisory map

Ad hoc map (bounty-retry pack): **84 advisories** for npm `next`
via the OSV API, 0 affecting v16.5.3.

From the DB: every silver record whose affected products include
`npm:next` yields **84 distinct GHSA ids — the identical set**.
Set diff in both directions is **empty** (verified with `comm`:
0 ids in ad hoc-not-DB, 0 ids in DB-not-ad hoc). The DB set also
carries the CVE aliases for those advisories (156 ids total in
`db-next-all-ids.txt`: GHSA + CVE + other aliases), which the ad
hoc parsed file keyed by GHSA alone did not enumerate.

**Difference, named:** none in advisory membership. The one
capability difference is direction: the ad hoc pull could answer
"what affects next@16.5.3" via OSV's version engine; the DB
answers membership/identity locally and instantly, and the
version-affect question still goes to the freshness leg (live OSV
version query at cycle time) — which is exactly the rewire split
(DB = first source for identity/duplicates; live pull = freshness
leg for version affect).
