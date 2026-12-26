# mitred-intel

Known-vulnerability intelligence ingest feeding priors + probe selection
for mitred's Bayesian eval loop (finishing programme, workstream 2,
2026-12-18). Standalone crate until the coordinator adds it to the
workspace members; it carries its own `[workspace]` table so
`cargo test` works in this directory.

## Sources

| Source | Parser | Shape | Identity |
|---|---|---|---|
| CISA KEV | `parse_kev` | JSON catalog (`catalogVersion`, `count`, `vulnerabilities[]`) | CVE |
| NVD CVE API 2.0 | `parse_nvd` | JSON page (`format: NVD_CVE`, `version: 2.x`) | CVE |
| OSV | `parse_osv` | single record or `{vulns: [...]}` | CVE alias or OSV id |
| Exploit-DB | `parse_exploitdb` | `files_exploits.csv` (exact header enforced) | CVE(s) in `codes`, else `EDB-<id>` |
| VulnHub | `parse_vulnhub_fixtures` | authored scenario JSON | scenario name |

Parsers take bytes + caller-supplied provenance (`origin_label`,
`recorded_at`) and return records + typed skip accounting + warnings.
Document-level shape violations (count mismatch, unknown feed major
version, wrong CSV header, malformed JSON) reject the whole ingest;
record-level violations skip with a recorded reason. Nothing is
dropped silently; no field is invented (OSV CVSS vectors stay
vector-only, NVD `NVD-CWE-Other` placeholders are dropped with a
warning, never turned into a CWE).

Records merge across sources by CVE id into a deterministic
`Snapshot` (order-independent; byte-identical N-Quads).
`prior::lookup` returns a verdict (`KnownExploited` >
`ExploitAvailable` > `KnownVuln` > `NoMatch`), an UNCALIBRATED
`PriorAdjustment` (log-odds delta + novelty weight + rationale), and
a probe suggestion. **NoMatch is explicit evidence**: absence lowers
the known-exploit prior and raises novelty; the candidate stays an
unverified node, unknown labelled unknown — never cleared. Against an
empty snapshot the delta is 0 (absence from an empty evidence base is
not evidence). All constants are UNCALIBRATED until scored against
verification outcomes (Brier/log-loss).

**Match anchoring (2026-12-18 campaign §4).** Basis is per record and
evidence split across records never anchors: exact CVE and
same-record product+CWE matches carry full verdict precedence
(product+CWE halved, version-blind — the snapshot carries no
affected-version ranges); CWE-only matches (cross-product class
prevalence) and product-only matches (namesake-prone, version-blind)
are capped at `KnownVuln`, never yield `KnownExploited` /
`ExploitAvailable` or a known-exploit probe, and the capped record
ids are reported in `capped_record_ids`. Product matching is
token-anchored (`log4j` matches `Log4j2`; `axum` does not match
`Maxum`). Every rationale names the match basis/scope and the
snapshot provenance/scope (sources, origins, recorded-at, feed
versions, input hashes), because a merged snapshot is only as broad
as its ingests — a scoped NVD/OSV slice is not full-catalogue
coverage, and `NoMatch` must carry that scope.

`quads::snapshot_to_nquads` emits deterministic, sorted N-Quads into
`urn:mitred:graph:intel` (records + provenance); scenario fixtures
emit into `urn:mitred:graph:fixtures`. Provenance separation by named
graph for the live SPARQL graph.

## Source availability evidence (2026-12-18)

Live fetches performed by the implementing worker; the crate itself
performs **no network access** — fetching is the caller's job at the
edge, with origin recorded in provenance.

- **CISA KEV** `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`
  → HTTP 200, 1,986,309 bytes, `catalogVersion 2026.12.17`,
  `count 1853`, sha256
  `22aede28b1f50d9777764f26cae388f66c6c788e043e532932716de414e3e46c`.
  Full-feed conformance checked: 0 bad CVE ids, 0 bad CWE values,
  ransomware ∈ {Known, Unknown}, 0 duplicate CVE ids.
- **OSV** `https://api.osv.dev/v1/vulns/GHSA-jfh8-c2jp-5v3q`
  → HTTP 200, 20,722 bytes.
- **NVD** `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-44228`
  → HTTP 200, 87,139 bytes, `version 2.0` (no API key used; keyed
  rate limits are a fetch-time caller concern).
- **Exploit-DB** `https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv`
  → HTTP 206 on a range probe; header + rows confirmed. Full-file
  parse verified via the ignored live smoke test (see below).

Fixtures in `fixtures/` are excerpts of those live documents with
verbatim retained fields and a `_fixture` provenance note in each
JSON file (KEV `count` adjusted to excerpt size; NVD/OSV trimmed as
noted). `vulnhub-scenarios.json` is authored and labelled SAMPLE.

## Closures (fail-closed, recorded)

- **No VulnHub live ingest.** VulnHub publishes no machine-readable
  feed/API; scenario fixtures only (operator-authored), never
  scraped, never presented as live catalogue data.
  (`vulnhub::VULNHUB_LIVE_INGEST_CLOSURE`)
- **No fetching in-crate.** No HTTP client dependency; callers fetch
  (loopback/edge policy is theirs) and pass bytes + provenance.
- **No CVSS computation from vectors.** OSV severity is stored as a
  vector with no numeric score rather than a computed guess.
- **Priors UNCALIBRATED.** Constants in `prior.rs` are conservative
  placeholders; calibration against verification outcomes is future
  work for the eval loop, and no probability claim is made.
- **No version-range applicability.** OSV affected ranges are not
  retained in records, so product-anchored verdicts are
  version-blind and labelled as such; version-exact evidence must
  come from the caller's query construction (e.g. OSV querybatch)
  until ranges are modelled.
- **No fetching / CLI wiring in-crate.** Callers fetch at the edge
  and supply bytes/files; the campaign runner accepts
  caller-supplied intel files (`--intel kind=path`), but no shipped
  binary fetches feeds itself yet.

## Verification

```text
cargo test            # unit tests incl. fixture parse per parser,
                      # malformed rejection, skip accounting,
                      # merge/quad determinism, NoMatch + KEV verdicts
cargo clippy --all-targets -- -D warnings
MITRED_INTEL_LIVE_DIR=<dir with kev.json/nvd.json/osv.json/files_exploits.csv> \
  cargo test --test live_feed_smoke -- --ignored
```

## Coordinator integration notes

- Add `"crates/mitred-intel"` to workspace members and a
  `mitred-intel = { path = "crates/mitred-intel", version = "0.1.0" }`
  workspace-dependency row; then the crate's own `[workspace]` table
  and explicit version/edition/rust-version/license can switch to
  `.workspace = true` inheritance.
- Deps: `serde` (derive), `serde_json`, `sha2 = "=0.10.9"` only.
