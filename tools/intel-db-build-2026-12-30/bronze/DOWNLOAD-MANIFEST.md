# BRONZE Download Manifest — mitred intel DB build

- Build directory: `~/workspace/metis/finish/intel-db-build-2026-12-30/bronze/`
- Layer: BRONZE (raw, unmodified — no transformation applied)
- Method: `curl -fL --retry 2` (OSV zips also with `-C -` resume)
- Manifest generated: 2026-12-30T17:48:42Z (`date -u`)
- Total downloaded: 11 files, 412,533,289 bytes total
- Failures: 2 (CISA KEV CSV 404, GHSA OSV zip 404) — detailed below

Timestamps below are the UTC completion time of each individual download, as printed by `date -u` in the download run.

## Downloaded files

| # | File (relative to bronze/) | Source URL | Bytes | SHA-256 | Downloaded (UTC) |
|---|---|---|---|---|---|
| 1 | cisa-kev/known_exploited_vulnerabilities.json | https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json | 2039865 | 5366a7d791b71dcb12d9b89432ff4c618ac70158e6c0521bcdf8cdcc527aa6fe | 2026-12-30T17:45:48Z |
| 2 | exploit-db/files_exploits.csv | https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv | 10830559 | 815b8572813115b841530704ff2c74cce16bb3fdf4e261573875a07d1682f2a3 | 2026-12-30T17:45:53Z |
| 3 | osv-npm/all.zip | https://storage.googleapis.com/osv-vulnerabilities/npm/all.zip | 226247917 | 0c092032955f76c510346ce03a9075e74a9f3d3523fa1df8a6aa9743a861795e | 2026-12-30T17:47:58Z |
| 4 | osv-PyPI/all.zip | https://storage.googleapis.com/osv-vulnerabilities/PyPI/all.zip | 39176956 | 2210721ec864cd35cc003c09b4ed6a7d6bb268140ecd948e3961bf84c84ab796 | 2026-12-30T17:48:15Z |
| 5 | osv-crates.io/all.zip | https://storage.googleapis.com/osv-vulnerabilities/crates.io/all.zip | 4215271 | 8ab2cafbedc847b592fdb9bd24b54d84a09a68d464631e3592f225b0b64b2db4 | 2026-12-30T17:48:19Z |
| 6 | osv-Go/all.zip | https://storage.googleapis.com/osv-vulnerabilities/Go/all.zip | 13435253 | 40dc2ce830ae1de428fb956c65960d6c94d9073670f8ba5da791e96a7f2c2989 | 2026-12-30T17:48:26Z |
| 7 | nvd/nvdcve-2.0-modified.json.gz | https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.json.gz | 3522526 | 4b814917e91e0ab59f39dbee0e9c1e62f1f753b25c929906f9af15cd6e4faeab | 2026-12-30T17:45:49Z |
| 8 | nvd/nvdcve-2.0-recent.json.gz | https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz | 2223247 | e9248338567b04d1e3c17ee5850f3fc8c62887790197d8564a4535e94c06bc53 | 2026-12-30T17:45:52Z |
| 9 | nvd/nvdcve-2.0-2024.json.gz | https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2024.json.gz | 25233380 | 6159a24af5a4f02ff3244892f443fee2d68a937e3e4ac9cb46fd82e7438b1ebf | 2026-12-30T17:46:07Z |
| 10 | nvd/nvdcve-2.0-2025.json.gz | https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2025.json.gz | 25999354 | 4521c63bd03633ea018e00dce8f12fa10a1574eb58ffa70e9fa48cc53b63ddcb | 2026-12-30T17:46:29Z |
| 11 | nvd/nvdcve-2.0-2026.json.gz | https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2026.json.gz | 59608961 | 2fc084726d0196c22e37336eca49fd6fe8b2a2b2f1e4e3f29863e803c37e9988 | 2026-12-30T17:47:18Z |

Notes on successes:
- exploit-db: the primary GitLab mirror URL worked on the first attempt; the exploit-db.com archive and GitHub mirror fallbacks were NOT needed.
- nvd nvdcve-2.0-2026.json.gz: returned HTTP 200 (did not 404 as anticipated) and was saved in full (59,608,961 bytes).

## Failures

| File attempted | Source URL | Result | Attempted (UTC) |
|---|---|---|---|
| cisa-kev/known_exploited_vulnerabilities.csv | https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.csv | FAILED — HTTP 404 (curl exit 22, `curl -f` saved no file). The .csv of the same name does not exist at that URL. | 2026-12-30T17:45:48Z |
| ghsa/all.zip | https://storage.googleapis.com/osv-vulnerabilities/GHSA/all.zip | FAILED — HTTP 404 (curl exit 22, `curl -f` saved no file). No file in bronze/ghsa/. | 2026-12-30T17:46:00Z |

No download exceeded 2 GB and none stalled; the largest single file was osv-npm/all.zip at 226,247,917 bytes (~216 MiB).

## Addendum — GHSA source (2026-12-30, parent lane)

The OSV bucket URL for GHSA (`storage.googleapis.com/osv-vulnerabilities/GHSA/all.zip`)
returned 404 (recorded above). GHSA was instead pulled as the
GitHub Advisory Database itself:

| File | Source URL | Bytes | SHA-256 | Downloaded (UTC) |
|---|---|---|---|---|
| ghsa/advisory-database-main.tar.gz | https://codeload.github.com/github/advisory-database/tar.gz/refs/heads/main | 160,734,381 | 14e441a56d0a557b4a5f36660f0d6985675dc66f7b40bea0ed2b86680fe31830 | 2026-12-30T17:50Z |

Extracted (silver-side prep, pure extraction) to `staging/ghsa/`:
383,691 advisory JSON files under `advisories/` (github-reviewed +
unreviewed), of which 434,553 documents parsed at build time
(the tarball also carries per-year index files the parser read as
documents — count difference is documents-vs-files, recorded here
rather than smoothed over). The four OSV ecosystem zips were
likewise extracted to `staging/osv-<ecosystem>/` (npm 235,059;
PyPI 27,506; crates.io 3,389; Go 10,299 JSON files).
