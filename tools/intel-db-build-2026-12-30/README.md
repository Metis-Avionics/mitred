# Intel DB build — 2026-12-30

Leo's question: *"We built a Shodan/GreyNoise OSINT DB mechanism, as
well as Exploit-DB to be able to pull everything we need to know. Why
are we not using that?"*

## The honest answer (verified from the record)

- The OSINT capability was **designed** on 2026-12-10
  (`~/workspace/metis/osint/` — sources inventory, schema,
  `mitred-integration.md`; `mitred-osint` crate slot reserved) but
  the intel DB behind it was **never built as a running system**:
  no API keys were ever supplied for the keyed providers, and the
  2026-12-18 audit of the GitHub mitred tree found known-vuln intel
  essentially absent (no CISA KEV, Exploit-DB, OSV or GHSA ingest;
  only a fictional authored NVD sample).
- What *did* exist locally — and what this build reuses rather than
  rebuilds — is `mitred-intel` in the finishing tree: real,
  tested parsers for KEV, NVD, OSV and Exploit-DB with a unified
  `IntelRecord` model and provenance discipline (46 source-counted
  tests). It had simply never been run over full feeds, never been
  assembled into a queryable DB, and never been wired as the bounty
  pipeline's first source.
- So the December/January bounty cycles pulled CVE/GHSA data **ad
  hoc per programme** (OSV API queries, per-CVE lookups) instead of
  from our own intel DB. This pack closes that gap.

## What was built

`intel-db/` — a Rust binary crate (no Python, per Leo's rule) over
`mitred-intel`'s parsers:

- `intel-db build` — bronze → silver → gold (see Medallion below).
- `intel-db query --cve|--product|--cwe` — Gate D lookups over gold
  via `mitred-intel::lookup` (anchored verdicts: KnownExploited /
  ExploitAvailable / KnownVuln / NoMatch).
- `intel-db adapters` — the key-gated OSINT adapters from the
  2026-12-10 design (Shodan, Censys, GreyNoise, FOFA, ZoomEye),
  built to the design and **inert without keys**: each reports
  `MissingKey(<provider>)` and fetches nothing. Keys are Leo's gate
  — supplied via secure storage / environment only, never chat,
  never a repo. Key status at build time: **all five inert** (no
  keys present in the environment).

### Medallion (no bypass)

- **Bronze** — raw pulls, byte-identical, in `bronze/`, with
  `bronze/DOWNLOAD-MANIFEST.md` (URL, bytes, SHA-256, timestamp per
  file). 11 files, 412,533,289 bytes. Two recorded failures:
  KEV CSV (404 — the JSON feed is the canonical one and was pulled)
  and the OSV bucket's `GHSA/all.zip` (404 — GHSA was instead pulled
  as the `github/advisory-database` codeload tarball, same OSV
  schema, recorded in the manifest addendum).
- **Silver-side preparation (pure partition/extraction, no
  normalisation)** — `prep-nvd.sh`: NVD yearly feeds are single
  documents of 295–717 MiB and exceed `mitred-intel`'s 128 MiB
  per-document cap, so each feed is partitioned by jq/awk into
  API-shaped pages of 1,000 vulnerabilities under
  `staging/nvd-pages/`; OSV/GHSA zips are unzipped into `staging/`.
  Every bronze byte lands in exactly one staged document.
- **Silver** — `silver/intel-records.jsonl`: normalised records
  from the `mitred-intel` parsers only, merged across sources by
  CVE id via `Snapshot::from_ingests`, with per-source counts and
  skip accounting in `silver/snapshot-meta.json` (silver SHA-256
  recorded there).
- **Gold** — `gold/intel-records-by-cve.jsonl`: the query-ready
  matched set — every silver record carrying a CVE id. This is the
  first source P1/Gate D consult (see Rewire).

## Coverage (snapshot 2026-12-30)

Build ran 2026-12-30 (bronze pulled 17:45–17:50Z; build `--at`
2026-12-30T18:23:02Z). **Zero records skipped across all sources.**

| Source | Documents | Records in | Notes |
|---|---|---|---|
| CISA KEV | 1 JSON (catalogVersion 2026.12.30) | 1,882 | full catalog |
| Exploit-DB | 1 CSV (`files_exploits.csv`, GitLab mirror) | 50,604 | full index |
| NVD | 222 API-shaped pages (from 2024 + 2025 + 2026 yearly feeds + modified + recent) | 219,570 | feeds partitioned by `prep-nvd.sh`; see the NVD scope note in "What is NOT built" |
| GHSA | 434,553 advisory files (github/advisory-database, reviewed + unreviewed) | 434,553 | OSV schema, parsed by `parse_osv` |
| OSV npm | 235,059 files | 235,059 | bulk export |
| OSV PyPI | 27,506 files | 27,506 | bulk export |
| OSV crates.io | 3,389 files | 3,389 | bulk export |
| OSV Go | 10,299 files | 10,299 | bulk export |
| **Silver total** | | **704,775 merged records** | SHA-256 `b622d364a27a6ed355b53a3798b6240adcb1441ed2f3ce7bed2dba4f3f21e145` |
| **Gold (has CVE id)** | | **442,759** | of which KEV-flagged 1,884 (KEV feed 1,882 + 2 mirrored via NVD `cisaExploitAdd`), exploit-available 28,768, multi-source 222,356 |

Silver file: `silver/intel-records.jsonl` (542 MB); gold:
`gold/intel-records-by-cve.jsonl` (426 MB); full per-document
provenance (983k documents) in `silver/snapshot-meta.json`.
Key-gated adapters inert at build time: Shodan, Censys, GreyNoise,
FOFA, ZoomEye — all five `MissingKey`, no keys in the environment.

## Rewire — intel DB is now the first source

- Standing rule change (recorded in the bounty pack's
  `STANDING-PREREQUISITES.md` addendum and the toolkit ledger):
  the P1 known-vuln map for any programme is **generated from this
  DB first**; the per-programme live pull remains as the freshness
  leg on top (DB snapshot is dated; a live pull re-checks the
  target's exact versions at cycle time). Gate D consults gold
  before any ad hoc source.
- Demonstration on two already-cycled programmes: `demo/`.

## Refresh cadence

- Per-cycle: re-run the bronze pull + `intel-db build` before a
  cycle's P1 maps are generated (the pull is ~7 minutes of network
  time; the build is local).
- KEV and Exploit-DB deltas are the fast-moving parts: KEV is a
  single small JSON (re-pull every cycle); Exploit-DB's
  `files_exploits.csv` likewise. OSV/GHSA bulk exports refresh on
  the same cadence; NVD yearly feeds change slowly, the
  modified/recent feeds carry the deltas and are re-pulled every
  cycle.
- Staleness rule: a gold snapshot older than the cycle's start is
  refreshed, never silently reused — same 30-day hard limit the
  be-* enforcement applies to corpus snapshots.

## What is NOT built

- Shodan/Censys/GreyNoise/FOFA/ZoomEye live collection — adapters
  inert, keys are Leo's gate (design §7 of
  `~/workspace/metis/osint/mitred-integration.md`).
- The `mitred-osint` entity/asset graph side (entities, CRO /
  Companies House registers) — out of scope for this pack; this
  build is the vulnerability-intel DB the bounty pipeline needed.
- NVD coverage is the 2024, 2025 and 2026 yearly feeds plus the
  modified and recent feeds. Older NVD years are covered
  indirectly: every KEV CVE (2017-2023 included) is in the DB via
  the KEV feed itself, and GHSA/OSV carry their own history. The
  gap is named, not hidden: a pre-2024 CVE that is in neither KEV,
  GHSA, OSV, nor Exploit-DB will not be in gold.
