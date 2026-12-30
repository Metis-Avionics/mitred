# Known-CVE/advisory corpus pull — record (prerequisite, Leo 2026-12-30)

Pulled **2026-12-30** before/during enumeration, per Leo's prerequisite
(ripped from the Directus playbook: known CVEs first). Snapshot date for
all counts below: 2026-12-30. Raw responses are stored beside this file.

## Sources

| Source | Query | Result |
|---|---|---|
| OSV (aggregates GitHub Advisory Database, CVE/NVD, RustSec) | `next` (npm), all versions | **84 advisories** (`osv-next-all.json`, parsed: `next-advisories-parsed.json`) |
| OSV | `next@16.5.3` exact-version query | **0 advisories affect the target version** |
| OSV | range cross-check on the 84 | No 16.x advisory lacks a 16.x fix ≤ 16.5.3 — consistent with the version query (two independent checks agree) |
| OSV | `turbo` (npm), all versions | **2 advisories** (`osv-turbo-npm-all.json`) |
| OSV | full records `GHSA-3qcw-2rhx-2726`, `GHSA-hcf7-66rw-9f5r` | CVE-2026-45772, CVE-2026-45773; both fixed in **2.9.14** |
| OSV querybatch | all **107** crate names in the turborepo workspace (`turborepo-crate-names.txt`), crates.io ecosystem | **0 hits** — no RustSec/OSV advisory names any turborepo crate |
| HackerOne disclosed record (via the settled reports + public disclosure indexes) | Vercel programme, Next.js + Turborepo | Originals #3884838 (Next.js cache key, 2026-07, Informative) and #3750161 (Turborepo strict-mode passthrough, 2026-05, Informative); our closed duplicates #4329581 / #4329599 |
| Repo changelogs/security releases | Next.js August 2026 security release (15.5.24 / 16.3.3 line); turborepo tags via `git ls-remote` | Latest stable tags at pull time: **next v16.5.3**, **turborepo v2.11.18** (GitHub REST API was rate-limited on this egress IP; tags were pinned over the git protocol instead — recorded, not hidden) |

## Target pins

- Next.js **v16.5.3**, commit `975316f40fa35190800c810527eeeeba42f09310`
  (fresh sparse clone, `packages/next/src`, 2,886 files). Note: this is the
  same tag/commit the December run used — the December snapshot and the
  current stable release are the same code. The retry value for Next.js is
  therefore the new gates/components applied to identical code, stated
  plainly rather than dressed as a new target.
- Turborepo **v2.11.18**, commit `53f83fe` ("publish 2.11.18 to registry")
  — one patch above December's v2.11.17 clone; fresh full clone.

## How the corpus was used

1. **Gate D by definition:** any candidate matching a corpus advisory is a
   duplicate — killed with the CVE/GHSA/H1 ID logged (see
   `KNOWN-VULN-MAP.md` matching table).
2. **Steering:** advisory-dense surfaces (Next.js: image optimizer 15,
   middleware/authz 10, cache-other 10, use-cache 8, server-actions 8,
   RSC flight 6 — grouping in `next-surface-groups.json`) were reviewed
   first for *adjacent unpatched variants*; every adjacent variant checked
   this run was found fixed in the target version (evidence in the map).
3. **Negative controls:** the two settled-loss surfaces were re-derived by
   enumeration and reproduction, then killed at Gate D — proving the gate
   catches exactly what December submitted.
