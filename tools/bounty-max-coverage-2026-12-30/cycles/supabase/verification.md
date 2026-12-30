# Supabase — Batch 1 lane A: deep per-lead verification

Date: 2026-12-30. Method: **code-traced only** (plain file reading at cloned HEAD).
**execution_blocked:** a runtime execution-risk check fired on the clones; no git,
build, test or execution was performed inside cloned content, and it was not worked
around. No live testing of any hosted service. No Python used (shell/web/file reads only).

## Enumeration artefact gap (recorded before any verdict)

The brief states enumeration was done (~6,048 files / ~1,464 leads), but **no
`enumerate.json`, `verification.md` or ledger existed in `cycles/supabase/`** at lane
start — only the 4 clones (auth, cli, postgrest, storage) and the P1 pulls
(`ghsa-*.json` = GitHub rate-limit error bodies; `osv-*.json` = `{}`; `nvd-sb.json`
= 1 of 46 results). This lane therefore deep-verified the **serious,
severity-plausible lead classes** for the cloned components (rebuilt from the
refreshed known-vuln map, `known-vuln-map.md`) rather than 1,464 unrecorded raw
leads. That gap is the lane's first open debt.

## Scope

HackerOne policy_scopes (search-index fetch, 2026-12-30): `https://github.com/supabase`
= Source code, In scope, Critical, **Bounty: Ineligible** (row dated Jul 11, 2024);
`supabase.com` and `api.supabase.com` also listed Ineligible. **Leo decision point:**
even a survivor here may be validity-only. No survivor arose, so the point is moot
this batch but must be re-read live before any future Supabase submission decision.

## Funnel

- Leads deep-verified: **13** (SB-AUTH-1..4, SB-STO-1..6, SB-PGR-1, SB-MISC-1, SB-CLI-1)
- Candidates promoted to gates: **12** (all except SB-CLI-1, which is unresolved pre-candidate)
- Killed at Verify (fix present at HEAD / wrong component): **9** — SB-AUTH-1,2,3; SB-STO-1,2,3,4,5,6 (STO-6 by version+route design, weakest trace, labelled)
- Killed at Gate D (DUPLICATE, ID recorded): **10** — the 9 above plus SB-MISC-1's Studio CVE-2026-144665; SB-AUTH-4 is also a Gate D duplicate set (netlify-gotrue lineage)
- Killed at Gate C (classification): **3** — SB-AUTH-4 (VERSION_SPECIFIC_BEHAVIOUR, fork lineage ≤1.0.1), SB-MISC-1 (CVE-2024-24213 disputed/intended = SECURITY_FALSE_POSITIVE + ENGINEERING_OBSERVATION; CVE-2025-48757 = customer misconfiguration, not product flaw), SB-PGR-1 (misattributed components)
- UNRESOLVED (open debt, not a kill, not a survivor): **1** — SB-CLI-1
- **Survivors: 0. Drafts: none. Submissions: 0 (human gate untouched).**

## Per-lead verdicts

### SB-AUTH-1 — OAuth 2.1 client tokens accepted on user/admin endpoints — KILLED (Verify + Gate D)
GHSA-3vm6-7667-4q5h, fixed 2.200.0 ("require a session for OAuth client tokens").
At HEAD, `clones/auth/internal/api/middleware.go` `requireAdminCredentials` explicitly
rejects OAuth client sessions: "Admin endpoints do not accept OAuth client access
tokens" (`session.IsOAuthClientSession()` → `oauthClientTokenNotAllowedError()`).
Flaw not present at HEAD. Gate D: **DUPLICATE — GHSA-3vm6-7667-4q5h**. Gate C: not reached as a live class; would have been CONFIRMED_SECURITY pre-fix.

### SB-AUTH-2 — Partially-confirmed account takeover — KILLED (Verify + Gate D)
GHSA-r7g6-jjgr-mh3q, fixed 2.199.0 (sign up with the unconfirmed identifier of an
account whose other identifier is confirmed). HEAD is post-2.201.0 (2026-12-29
changelog state; go 1.27.5 matching the 2.200.0 bump), i.e. two releases past the
fix. Supporting trace: `verify.go` `recoverVerify` clears a password set before
confirmation ("a password set before the email was confirmed may belong to someone
who doesn't own the email, so it must not survive confirmation" →
`ClearUnconfirmedPassword`). Gate D: **DUPLICATE — GHSA-r7g6-jjgr-mh3q**.

### SB-AUTH-3 — OIDC id_token arbitrary-issuer authentication — KILLED (Verify + Gate D)
GHSA-9wqv-qhrh-87f4, fixed 2.47.0. At HEAD, `token_oidc.go` `getProvider` default
branch rejects arbitrary issuers unless the issuer is in
`config.External.AllowedIdTokenIssuers` ("Custom OIDC provider %q not allowed"),
with audience and nonce checks downstream. Gate D: **DUPLICATE — GHSA-9wqv-qhrh-87f4**.

### SB-AUTH-4 — GoTrue ≤1.0.1 pre-hijack / auth-bypass set — KILLED (Gate D + Gate C)
CVE-2026-155626 / GHSA-hv6m-2583-55mp, CVE-2026-155627 / GHSA-v7r8-2mmm-8528,
CVE-2026-155628 / GHSA-ph4r-cr55-3pmp. These name **netlify's gotrue fork through
1.0.1**, not supabase/auth (HEAD post-2.201.0). Gate D: **DUPLICATE (IDs above)**.
Gate C: **VERSION_SPECIFIC_BEHAVIOUR**, `suppression_allowed=false`.

### SB-STO-1 — PickBucket: unsigned `x-amz-copy-source` on presigned PUT — KILLED (Verify + Gate D)
GHSA-3m3f-pjv4-x2fp, CVSS 7.1, fixed 1.89.10. At HEAD both PutObject routes in
`src/http/routes/s3/commands/put-object.ts` call
`assertGuardedHeadersSigned(req.Headers, ctx.req.signedHeaders, isGuardedAmzHeaderName)`
before handling; `signed-header-guard.ts` guards every `x-amz-*` header not in a
3-name safe set (`x-amz-content-sha256`, `cache-control`, `x-amz-cf-id`) —
`x-amz-copy-source` is guarded, so an unsigned copy-source is `AccessDenied`.
Gate D: **DUPLICATE — GHSA-3m3f-pjv4-x2fp**.

### SB-STO-2 — Signed URL verified under any trusted JWKS key — KILLED (Verify + Gate D)
GHSA-96wh-5j83-x95c, fixed 1.105.1. At HEAD `src/internal/auth/jwt.ts` has a
dedicated `verifySignedUrlJWT` using `findUrlSigningJWKFromHeader`: kid is
mandatory, must match a key in the **separate URL-signing JWKS**, kty must match
the alg, alg mismatches are denied, and a missing URL-signing JWKS is denied —
signed-URL tokens no longer ride the general JWT_JWKS set. Also present:
signed-URL scope binding (download ≠ upload) and mandatory `exp` on signed tokens.
Gate D: **DUPLICATE — GHSA-96wh-5j83-x95c**.

### SB-STO-3 — SigV4 signed-request / presigned-URL replay past expiry — KILLED (Verify + Gate D)
GHSA-2p28-q2vx-mw6w, CVSS 6.5, fixed 1.84.14. At HEAD `signature-v4.ts`:
`parseAuthorizationHeader` rejects `requestAge(longDate) > MAX_CLOCK_SKEW_MS`
(15 min, `RequestTimeTooSkewed`); `parseQuerySignature` → `checkExpiration`
requires `X-Amz-Expires` matching `^[1-9]\d{0,5}$` and ≤ 604800, and enforces
expiry against the validated request date (round-trip date validation rejects
non-basic/normalised dates). Gate D: **DUPLICATE — GHSA-2p28-q2vx-mw6w**.

### SB-STO-4 — JWT `role:"none"` RLS bypass — KILLED (Verify + Gate D)
GHSA-fgvp-cqg6-q8h2, CVSS 9.8, fixed 1.89.9. At HEAD
`src/internal/database/postgres/scope.ts` `buildScopeStatement` rejects the role
before any `set_config('role', …)`: "PostgreSQL treats `none` as a reset to the
session user which can own Storage tables and bypass their RLS. It must never be
a caller role" → `AccessDenied('Invalid role')` 403; multitenant superuser role
also rejected when configured. Gate D: **DUPLICATE — GHSA-fgvp-cqg6-q8h2**.
Gate 3 note: even pre-fix, exploitation needed a trusted issuer to mint the claim
(custom access-token hook) — minimum-privilege reachability was already narrow.

### SB-STO-5 — Iceberg S3 anon-key read/overwrite — KILLED (Verify + Gate D)
GHSA-67rp-h2mf-ph72, CVSS 9.4, CWE-862, fixed 1.80.1 (service_role required for
Iceberg buckets; anon/authenticated → 403). HEAD is ~32 minor releases past the
fix; the Iceberg PutObject route at HEAD runs only with an internally validated
bucket (`internalIcebergBucketName` from the iceberg plugin context — "We don't
trust the params.Bucket sent from the client"). Gate D: **DUPLICATE — GHSA-67rp-h2mf-ph72**.

### SB-STO-6 — Signed TUS (resumable) upload auth bypass — KILLED (Verify, weaker trace + Gate D)
GHSA-8rrf-w776-x75g, fixed 1.80.2 (signed uploads identified from matched-route
context, not the raw URL). HEAD is far past 1.80.2 on the same release line and
carries the later signed-URL scope/exp hardening traced in SB-STO-2; the specific
route-context line was **not** re-read file-by-file in this lane — trace strength
labelled **version+design**, not line-level. Gate D: **DUPLICATE — GHSA-8rrf-w776-x75g**.

### SB-PGR-1 — "PostgREST injection / access-control" lead class — KILLED (Verify + Gate C)
No PostgREST-core advisory exists in the refreshed map. The circulating IDs are
other components: CVE-2025-58450 / EUVD-2025-27177 is **pREST** (a different
project), CVE-2025-67259 / GHSA-rx88-8j23-4qxx is **ClassroomIO's** RLS-less
deployment, CVE-2026-77071 / GHSA-7vgw-vx83-cq44 is **n8n's** Supabase node.
PostgREST at HEAD (Unreleased over 14.12) delegates authorisation to Postgres
roles/RLS by design. Gate C: **ENGINEERING_OBSERVATION / misattribution**,
`suppression_allowed=false`. Gate D: DUPLICATE for the named downstream IDs, in their own programmes.

### SB-MISC-1 — pg_meta / Studio / RLS-off class — KILLED (Gate D + Gate C)
- CVE-2024-24213 (pg_meta `/query` "SQLi"): **disputed**; vendor position — intended
  feature for an authorised dashboard user; dashboard product, not Postgres product.
  Gate C: SECURITY_FALSE_POSITIVE + ENGINEERING_OBSERVATION + VERSION_SPECIFIC_BEHAVIOUR, `suppression_allowed=false`.
- CVE-2026-144665 / GHSA-q7jx-87x5-376f (Studio Table Editor ARRAY[ SQLi): real and
  High (8.8), but supabase/supabase (Studio) is **not among this lane's clones** and
  the flaw is a published CVE with a named fix commit (0433eeb5f5cc). Gate D: **DUPLICATE — CVE-2026-144665**.
- CVE-2025-48757 (RLS-off Lovable apps): customer misconfiguration of generated
  apps, not a Supabase product flaw. Gate C kill as a product lead.

### SB-CLI-1 — CLI 3.5.0 Local Stack credential exposure — UNRESOLVED (open debt)
Only evidence: a forum post **title** (via a secondary tracker, 2026-12-21) with
"no answer and no detail… impact, cause and credentials involved are unknown", no
vendor advisory. The cloned CLI's own SECURITY.md defines the in-scope classes
(token theft, writes outside intended directory, secret exposure in logs/files,
credentials sent to the wrong place, unverified server identity; local stack is
for the user's own workstation). No code path in the clone was traced to a
concrete flaw in this lane. Gate D: **UNRESOLVED** — failing sources named:
GitHub Advisory API (rate-limited, on-disk pull is an error body), HackerOne
disclosed corpus (supabase = 0 rows, no-feed-rows), forum source (no detail).
Gate C: not classifiable. **Not submittable, not a kill — carried as open debt.**

## Gate D evidence common to all records

Sources queried per candidate (details in `gate-records/`): refreshed known-vuln
map (OSV/NVD/advisory summaries, 2026-12-30); local disclosed corpus (snapshot
2026-12-30, gold sha256 `195d8570cc8beccf80f245a4bc9ba2f14342c637c15d73a0563dbe555690bfa3`,
supabase 0 rows); HackerOne programme page/hacktivity via search index (221 reports
resolved programme-wide; titles not enumerated — live leg still owed).
**Named failing source:** GitHub Advisory REST — HTTP rate-limited; the on-disk
`ghsa-*.json` pulls are the rate-limit error body. GHSA IDs above come from
advisory summaries mirrored in OSV/secondary trackers, not from a successful
GitHub API pull.
Mandatory wording: "The disclosed corpus is a lower bound: programmes disclose
selectively, so absence of a match is not proof of non-duplication."

## Where this lane stopped

All 13 serious lead groups deep-verified; **0 survivors**, so no P4/P5 survivor
run and no draft. Open debt carried forward: (1) the missing enumeration artefact
for the ~1,464 raw leads — only the serious classes were rebuilt and verified;
(2) SB-CLI-1 UNRESOLVED; (3) SB-STO-6 line-level trace; (4) GitHub Advisory API
re-pull (authenticated) and a live HackerOne scope re-read (bounty-eligibility
row) before any future Supabase lane.
