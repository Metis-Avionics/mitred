# Gate D / Gate C records — bounty retry, 2026-12-30

Format per `bounty-loss-ledger-gates-2026-12-30/GATES.md`. Targets:
Next.js v16.5.3 (`975316f4`), Turborepo v2.11.18 (`53f83fe`).
Enumeration reference: bronze datasets `evidence/nextjs-bronze.jsonl`
(2,803 records from 6,777 raw pattern leads) and
`evidence/turborepo-bronze.jsonl` (1,512 from 3,432), produced by
`src/enumerate.py` over the fresh clones; corpus snapshot
`evidence/corpus/` (2026-12-30).

---

## Negative controls (settled losses, re-derived on purpose)

### NC-N1 — Next.js image-optimizer cache-key field ambiguity
- **Reproduction:** structural in current code —
  `ImageOptimizerCache.getCacheKey` = `getHash([CACHE_VERSION, href, width,
  quality, mimeType])` (`server/image-optimizer.ts:385`), and `getHash`
  (`server/image-optimizer/extract-etag.ts`) is sequential `hash.update`
  with **no length prefix or delimiter**. Unit collision reproduced today:
  `src/nc-n1-hash-collision.mjs` → href `.../img` w=1280 and href
  `.../img1` w=280 hash identically (`evidence/nc-n1-hash-collision.log`).
  End-to-end PoC stands from 2026-12-19 on the identical commit.
- **Gate D: DUPLICATE.** Nearest prior: HackerOne **#3884838** (filed
  2026-07, Informative) — same root cause; our own #4329581 was closed as
  its duplicate. No CVE/GHSA in the corpus names this root cause (checked
  against all 84). **Killed at Gate D. Not submitted.**
- Gate C: not reached (Gate D kills first); class would have been
  security vulnerability — which is exactly why December submitted it,
  and exactly what Gate D now prevents.

### NC-T1 — Turborepo Strict Mode credential passthrough (`TURBO_*`, `GITHUB_*`, …)
- **Reproduction (today, published 2.11.18 binary, local fixture):**
  default Strict Mode, credentials in shell env, *none* declared in
  `turbo.json` → task sees `TURBO_TOKEN`, `TURBO_REMOTE_CACHE_SIGNATURE_KEY`,
  `GITHUB_TOKEN` (all YES). Control: a non-wildcard secret
  (`NC_CONTROL_SECRET`) is filtered (NO). Log:
  `evidence/nc-t1-turbo-2.11.18.log`; fixture: `fixture-turbo/`.
  Code: `BUILTIN_PASS_THROUGH_ENV` still contains `"TURBO_*"` at
  `crates/turborepo-env/src/lib.rs:62` in v2.11.18.
- **Gate D: DUPLICATE.** Nearest prior: HackerOne **#3750161** (filed
  2026-05, Informative) — same passthrough; our own #4329599 closed as
  its duplicate. No CVE/GHSA names this root cause (corpus: 2 turbo
  advisories, neither is this; 107 crates queried, 0 hits). **Killed at
  Gate D. Not submitted.**
- Gate C: not reached.

**Negative-control verdict: 2/2 caught by Gate D before submission.**
In December both of these were submitted and closed as duplicates.

---

## Next.js silver candidates (all killed)

| ID | Candidate | Killed at | Record |
|---|---|---|---|
| N1 | use-cache cross-root-param / binary-arg cache disclosure | **Gate D** | GHSA-mfr8-8qww-v76h, GHSA-vc7v-qv4w-wrv8, GHSA-rhh4-g77r-r9qj; fixed ≤ v16.5.3; key machinery code-verified (`use-cache-wrapper.ts:4090+`) |
| N2 | Server Actions `Origin: null` CSRF bypass | **Gate D** | GHSA-mq59-m269-xvcx; fix code-verified (`action-handler.ts:784-788`, abort path `:800-850`) |
| N3 | Server Actions SSRF via `x-forwarded-host` on custom servers | **Gate D** | H1 disclosed 2026-07 (Vercel programme); host/origin comparison enforced in current code |
| N4 | Fetch-cache confusion for requests with bodies | **Gate D** | 2026-07 cache-confusion GHSA family; body bytes hashed into key (`incremental-cache/index.ts:392+`) — variant closed |
| N5 | Image Optimization SVG RCE / content injection | **Gate D** | CVE-2026-96889; GHSA-xv57-4mr9-wg8v; fixed before v16.5.3 per corpus ranges |
| N6 | RSC Flight protocol RCE family | **Gate D** | CVE-2025-55182, CVE-2026-126187 + GHSA set; OSV exact-version query: not affecting v16.5.3 |
| N7 | Windows-hosted path-traversal RCE | **Gate D** | GHSA-p293-qw3h-jr36 / CVE-2026-75604, fixed 16.3.3 |
| N8 | next/og ImageResponse RCE | **Gate D** | GHSA-vcvr-r3jv-pc5j; fixed before v16.5.3 |
| N9 | Cache poisoning via special headers / RSC cache-busting / Vary omission / race | **Gate D** | GHSA-vfv6-92ff-j949, GHSA-wfc6-r584-vfw7, GHSA-r2fc-ccr8-96c4, GHSA-qpjv-v59x-3qc4, GHSA-vvgp-ww4w-46vf — no candidate demonstrated a root cause outside this set |
| N10 | Gap surfaces (no advisory history): upgrade handler, draft/preview tokens, `route-cache-key.ts` composition | Cross-check (pre-gate) | Manual review of bronze leads in these files produced no hypothesis that survived a second-method read; December D1/D3 (preview-mode) verdicts — confirmed logic, standard-production refutation, impractical timing — stand on the identical commit and are reclassified under Gate C as hardening/engineering, not security |
| A2–A8, B1–B8, C1–C9, D1–D3 (27 December candidates, A1 = NC-N1) | Carryover re-run on identical commit `975316f4` | Reproduction/classification, then **Gate C** where applicable | December verdicts stand (refuted / by-design / below-floor / hardening). Gate C classes assigned: none is a *confirmed security issue* at High on the default configuration; the verified-below-floor items (A2 remotePatterns multi-label matching ≈5.3, C1 cookie-parser split ≈4.3 conditional, C4 app-level credential forwarding) are **engineering observations** under programme rules (Tier-1 pays High/Critical only) — recorded, not submitted |

## Turborepo silver candidates (all killed)

| ID | Candidate | Killed at | Record |
|---|---|---|---|
| T-K1 | Code execution via Yarn Berry detection | **Gate D** | CVE-2026-45772 / GHSA-3qcw-2rhx-2726, fixed 2.9.14; fix + adjacent variants code-verified (see map) |
| T-K2 | Login callback CSRF / session fixation | **Gate D** | CVE-2026-45773 / GHSA-hcf7-66rw-9f5r, fixed 2.9.14; login + SSO state validation code-verified; device flow has no callback |
| NC-T1 | Strict Mode credential passthrough | **Gate D** | See negative controls above |
| T2 | Cache restore not confined to declared task outputs (Dec candidate 2) | **Gate C** | Premise re-verified in v2.11.18: `validate_restore_path` still blocks only `.git` metadata components (`restore_directory.rs:35-38`). Gate 3 fails for a High claim: standalone exploitation requires a cache-write-privileged attacker (token holder / compromised cache server) — pre-privileged attacker class the programme excludes. Class: **engineering observation** (defence-in-depth), lifecycle per FindingPolicy; also root-cause-consolidated with NC-T1 if ever chained, per programme consolidation rule. Not submitted |
| T3 | Unbounded artifact download / decompression (Dec candidate 3) | **Gate C** | Class: **performance optimisation / engineering observation** — local availability only, attacker needs cache-write position; below Tier-1 High floor. This is precisely the misclassification Gate C exists to stop. Not submitted |
| — | December refuted surfaces (archive extraction, daemon, devtools, microfrontends proxy, remote-cache auth, artifact signing, token storage, downloads) | Cross-check (pre-gate) | Spot re-verified on v2.11.18: constant-time signature verify present (`signature_authentication.rs:184,227-248`); restore path validation unchanged; no new hypothesis promoted from 1,512 bronze leads in these crates |

## Gold

**Gold records: 0 for both targets.** No candidate holds a recorded
NON-DUPLICATE Gate D verdict, because no candidate survived to need one —
every silver candidate is a DUPLICATE at Gate D, a Gate C non-security
class, or refuted at cross-check. Under pipeline law, gold is only minted
from silver that passed the gates; an empty gold tier is the correct
output of this cycle, not a failure of it.

## Submission drafts

None. `drafts/` is intentionally empty: a draft is written only for a
gold candidate, and there are none. **Nothing was submitted to
HackerOne. The human gate was never reached because no candidate was
eligible to reach it.**
