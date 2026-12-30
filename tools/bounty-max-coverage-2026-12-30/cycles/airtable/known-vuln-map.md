# P1 — Known-vulnerability map, Airtable cycle (pulled 2026-12-30, BEFORE enumeration)

Standing prerequisite P1 (Leo, 2026-12-30): pull the known CVE/advisory
corpus first; a candidate matching a map entry is a **Gate D DUPLICATE**
(ID logged); the map steers enumeration to adjacent variants and gaps.

## Corpus-pull record

| Source | Query | Hits |
|---|---|---|
| OSV API (api.osv.dev/v1/query) | npm package `airtable` | 1 vuln (GHSA-jrj9-5qp6-2v8q) — raw JSON in `corpus/osv-airtable.json` |
| OSV API | npm package `@airtable/mcp-cli` | 0 vulns — `corpus/osv-_airtable_mcp-cli.json` |
| GitHub Advisory API (api.github.com/advisories) | ecosystem=npm, affects=airtable | 0 rows returned (the two GHSAs below are recorded in OSV/NVD; the API `affects` filter returned empty — treated as a weak source, OSV/NVD govern) |
| NVD / CVE.org via web search | CVE-2022-46155 | 1 CVE (airtable.js build-script credential exposure) |
| Project changelog (cloned repo CHANGELOG.md) | airtable.js | v0.11.6 entry confirms the CVE-2022-46155 fix; v0.12.2 is current |
| GitHub releases (api.github.com) | Airtable/airtable.js | latest v0.12.2 (2023-08-16) |

Pull date: 2026-12-30. Total distinct known vulnerabilities: **2**, both in
airtable.js, both fixed long before the cloned HEAD (0.12.2).

## Map

| ID | Component | Class (CWE) | Affected range | Fixed | Notes |
|---|---|---|---|---|---|
| GHSA-jrj9-5qp6-2v8q (npm advisory 1305) | npm `airtable` (airtable.js) | TLS certificate validation disabled by default → MITM (CWE-295 family) | >=0.1.19, <0.7.2 | 0.7.2 | HIGH. Adjacent-variant check in this cycle: current `src/fetch.ts` uses node-fetch/platform fetch with no agent/`rejectUnauthorized` override anywhere in `src/` (pattern class `tls-agent-config`: 0 hits) — no unpatched variant found. |
| CVE-2022-46155 / GHSA-vqm5-9546-x25v | airtable.js source package build script | Credentials exposed in browser builds: Browserify/envify bundled `AIRTABLE_API_KEY` + `AIRTABLE_ENDPOINT_URL` env values into built bundles (CWE-312/CWE-522 per NVD) | <0.11.6, source builds only (not npm installs) | 0.11.6 | CVSS 7.6. Adjacent-variant check: cloned HEAD `gruntfile.js` envify config purges and masks both variables in BOTH browserify targets (umd + browser) — fix verified present, code-traced. No variant survives. |
| — (none) | `@airtable/mcp-cli` (all versions, current 0.2.9) | — | — | — | OSV: 0 advisories. The package is new (2025-era); the empty map is itself the gap to steer into — manual audit weight went to the CLI's credential storage, endpoint validation and tool-argument handling (see README kills: all hardened or precondition-bound). |

## Gate D usage in this cycle

- Every candidate was matched against this map. No candidate matched an
  entry (the two known issues are both fixed at HEAD and were re-verified
  as fixed rather than re-found).
- Dependency-vulnerability candidates are additionally excluded by the
  programme itself (npm-audit reports out of scope, see verification.md).
