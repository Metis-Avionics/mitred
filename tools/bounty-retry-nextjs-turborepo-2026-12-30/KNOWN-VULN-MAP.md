# Known-vulnerability map — Next.js v16.5.3 / Turborepo v2.11.18

Built from the corpus pull recorded in `evidence/corpus/CORPUS-RECORD.md`
(2026-12-30). Rule (Leo, 2026-12-30): a candidate that IS a known
CVE/advisory is a Gate D duplicate by definition. The map's second job is
steering: new findings legitimately live in adjacent unpatched variants
and in the gaps between advisories — each dense cluster below names the
adjacent variants this run checked and what it found.

## Next.js — 84 advisories, 0 affecting v16.5.3

Surface density (from `evidence/corpus/next-surface-groups.json`):
image-optimizer 15 · middleware/authz 10 · cache-other 10 ·
use-cache/cache-components 8 · server-actions 8 · rsc-flight 6 ·
dos 3+2 · ssrf 2 · redirect 2 · path/platform 1 · response-handling 1 ·
xss/content 1 · other 15.

### Clusters, fixed versions, and adjacent-variant checks

| Cluster | Representative IDs | Status at v16.5.3 | Adjacent variant checked this run | Result |
|---|---|---|---|---|
| Image optimizer (incl. SVG RCE, content injection) | CVE-2026-96889 (SVG RCE, fixed 16.4.1 line), GHSA-xv57-4mr9-wg8v, GHSA-q8wf-6r8g-63ch | Fixed / not affecting | **Cache-key field ambiguity** (the December surface) | **Still present in code** — but it is H1 #3884838's root cause, not a CVE: Gate D kill as disclosed-report duplicate (NC-N1, reproduced) |
| Server Actions | GHSA-mq59-m269-xvcx (null-origin CSRF bypass), GHSA-w37m-7fhw-fmv9 (source exposure), SSRF via forwarded host (H1 disclosed 2026-07) | Fixed | Null-origin handling; forwarded-host comparison | Fix verified in code: `action-handler.ts:784-788` maps `Origin: null` to the literal `'null'` origin, which then fails the host comparison and aborts unless allowlisted. Host/origin comparison enforced at `:800-850` |
| Fetch/data cache confusion | Cache-confusion family (H1 disclosed 2026-07; GHSA set in corpus) | Fixed | Does `generateCacheKey` include the request body? | Yes — `incremental-cache/index.ts:392+` hashes body bytes (`bytes:<hex>`) into the key. Variant closed |
| use-cache / Cache Components | GHSA-mfr8-8qww-v76h, GHSA-vc7v-qv4w-wrv8, GHSA-rhh4-g77r-r9qj (root-param & binary-arg disclosure), GHSA-vvgp-ww4w-46vf (fallback-shell poisoning) | Fixed | Key composition for args/env/root params | Durability-key machinery in `use-cache-wrapper.ts:4090+`: code hash + runtime env-var state hash (`\0`-joined, `k==value` vs bare-key distinction), build/deployment seed. Variant closed at code level |
| RSC flight | CVE-2025-55182 (React2Shell), CVE-2026-126187, GHSA flight set | Fixed / not affecting | — | Covered by OSV version query (0 affecting); no separate variant hypothesised this run |
| Cache poisoning (headers/RSC/Vary/race) | GHSA-vfv6-92ff-j949, GHSA-wfc6-r584-vfw7, GHSA-r2fc-ccr8-96c4, GHSA-qpjv-v59x-3qc4, GHSA-pc58-hwjq-p385 | Fixed | — | Any candidate in this class is a Gate D kill unless it demonstrates a root cause outside all five — none did |
| Windows path RCE | GHSA-p293-qw3h-jr36 / CVE-2026-75604 (fixed 16.3.3) | Fixed | — | Kill on match |
| next/og RCE | GHSA-vcvr-r3jv-pc5j | Fixed | Satori trailing-dot hostname (`localhost.`) class from public write-ups | Hostname handling sits in the bundled og/satori surface; no candidate promoted — the disclosed class is the nearest prior art and any variant must first beat Gate D with a stated difference; none was demonstrated |
| Middleware/authz bypass | CVE-2025-29927 lineage + 2026 GHSA set (10 in cluster) | Fixed | Internal-header stripping (`x-middleware-subrequest` class) | December register C2/C9 verdicts stand on the identical commit (headers stripped; matcher hardened); re-run through Gate C below |

**Gap statement (where new findings would legitimately live):** surfaces
with *no* advisory history in the corpus and real trust-boundary weight —
the upgrade/WebSocket handler, draft/preview token handling, and the
route-cache-key composition (`server/lib/route-cache-key.ts`) — were
reviewed this run (see candidate register N10). No candidate survived
cross-check. That is a result, not an omission: the gaps were looked in.

## Turborepo — 2 advisories, both fixed in 2.9.14; 0 crate-level advisories

| ID | Issue | Status at v2.11.18 | Adjacent variant checked | Result |
|---|---|---|---|---|
| CVE-2026-45772 / GHSA-3qcw-2rhx-2726 | Code execution during Yarn Berry detection (`yarn --version` executing project-controlled `yarnPath`) | Fixed (≥2.9.14) | Other package managers' detection (npm/pnpm/bun/nub/vlt/aube); any binary execution in detection | Closed: no `Command::new`/process spawn anywhere in `crates/turborepo-repository/src/package_manager/*.rs`; detection is lockfile-based; regression test `test_detects_lockfile_without_executing_yarn_path` present in `yarn.rs:167` |
| CVE-2026-45773 / GHSA-hcf7-66rw-9f5r | Login callback CSRF / session fixation (no state validation on localhost callback) | Fixed (≥2.9.14) | SSO callback (the other localhost-callback flow); device flow | Closed: `login.rs:527-531` rejects state mismatch/missing (`Error::CsrfStateMismatch`); `sso.rs:377-429` validates state before accepting a token; device flow is polling-based, no localhost callback exists to attack |

**The corpus's blind spot, named:** the December Turborepo loss
(strict-mode credential passthrough, H1 #3750161) has **no CVE/GHSA** —
it lives only in the HackerOne disclosed record. A CVE-only corpus would
have missed the exact duplicate December submitted. Gate D therefore
searches the H1 disclosed record as a first-class source alongside the
CVE corpus (as pipeline law already requires); NC-T1 below is the proof.

## Candidate ↔ map matching (summary; full records in gate-records/)

- Every Next.js candidate promoted to silver this run matched the map or
  the H1 disclosed record → Gate D kills: N1–N9 clusters above + NC-N1.
- Every Turborepo candidate matched → Gate D kills: T-K1, T-K2, NC-T1.
- The two Turborepo candidates that matched *nothing* known (T2 restore
  confinement, T3 unbounded download) died at **Gate C** instead —
  classification, not duplication. The map cannot save a candidate from
  Gate C; both gates must pass.
