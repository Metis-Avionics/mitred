# Supabase — known-vulnerability map (P1 refresh)

- **Original pull:** 2026-12-30 (on disk in this folder). **Refresh:** 2026-12-30 (same day — not stale by date; stale by *completeness*, see gaps).
- **On-disk pull defects (recorded, not hidden):** `ghsa-auth.json` / `ghsa-storage.json` are GitHub API **rate-limit error bodies**, not advisory data; `osv-auth.json` / `osv-cli.json` are `{}` (empty); `nvd-sb.json` contains **1 of 46** NVD results (`resultsPerPage:1`). The map below therefore rests on the 2026-12-30 web refresh (OSV/NVD/advisory summaries via search) plus code traces at HEAD, and the GHSA leg is named **UNRESOLVED via the GitHub API** (rate-limited) in every gate record that would otherwise cite it.
- **execution_blocked:** a runtime execution-risk check fired on the clones in this lane. No git/build/test/run was performed inside cloned content; all verification below is **code-traced by plain file reading only**. No live testing of any hosted service.
- **Clones at HEAD (as read, no git commands run):** auth (post-v2.201.0 changelog state; go 1.27.5), storage (tag family v1.112.x; `package.json` version field 1.11.2 is a workspace field, not the storage-api release line), postgrest (Unreleased over 14.12, 2026-05-20), cli (current monorepo).
- **Disclosed corpus:** local corpus snapshot 2026-12-30, gold sha256 `195d8570cc8beccf80f245a4bc9ba2f14342c637c15d73a0563dbe555690bfa3`; coverage.csv: **supabase = 0 gold rows, `no-feed-rows`**. "The disclosed corpus is a lower bound: programmes disclose selectively, so absence of a match is not proof of non-duplication."
- **Programme scope note:** HackerOne policy_scopes (fetched 2026-12-30 via search index) lists `https://github.com/supabase` as Source code, In scope, Critical, **Bounty: Ineligible** (last update Jul 11, 2024 on that row). Source-code findings may therefore be validity-only on this programme — a Leo decision point, recorded in verification.md.

## Map (component — ID — class — fixed — status at cloned HEAD)

| Component | ID | Class | Fixed in | At HEAD |
|---|---|---|---|---|
| auth | GHSA-3vm6-7667-4q5h | OAuth 2.1 token accepted on user/admin endpoints, CWE-863 | 2.200.0 | **Fixed** — session required for OAuth client tokens; admin path rejects OAuth client sessions |
| auth | GHSA-r7g6-jjgr-mh3q | Partially-confirmed account takeover (one identifier confirmed, other not) | 2.199.0 | **Fixed** — HEAD is post-2.201.0; unconfirmed-password clearing present in recovery verify |
| auth | GHSA-9wqv-qhrh-87f4 | OIDC id_token arbitrary issuer | 2.47.0 | **Fixed** — arbitrary issuers require `AllowedIdTokenIssuers` allowlist |
| auth (netlify gotrue fork, ≠ supabase/auth) | CVE-2026-155626 / GHSA-hv6m-2583-55mp; CVE-2026-155627 / GHSA-v7r8-2mmm-8528; CVE-2026-155628 / GHSA-ph4r-cr55-3pmp | Pre-hijack / auth bypass, gotrue ≤1.0.1 | fork lineage | Not this repo's HEAD lineage |
| storage | GHSA-3m3f-pjv4-x2fp ("PickBucket") | Unsigned `x-amz-copy-source` on presigned PUT, CVSS 7.1 | 1.89.10 | **Fixed** — signed-header guard on PutObject |
| storage | GHSA-96wh-5j83-x95c | Signed URL accepted under any trusted JWT_JWKS key | 1.105.1 | **Fixed** — dedicated URL-signing JWKS, kid-bound (`verifySignedUrlJWT`) |
| storage | GHSA-2p28-q2vx-mw6w | SigV4 replay past expiry, CVSS 6.5, CWE-294 | 1.84.14 | **Fixed** — 15-min clock-skew check + mandatory bounded `X-Amz-Expires` |
| storage | GHSA-fgvp-cqg6-q8h2 | JWT `role:"none"` → SET ROLE NONE → RLS bypass, CVSS 9.8 | 1.89.9 | **Fixed** — `role === 'none'` explicitly rejected in scope builder |
| storage | GHSA-67rp-h2mf-ph72 | Iceberg S3 anon-key read/overwrite, CVSS 9.4, CWE-862 | 1.80.1 | **Fixed** — HEAD far past fix; Iceberg route requires internally validated bucket context |
| storage | GHSA-8rrf-w776-x75g | Signed TUS upload auth bypass | 1.80.2 | **Fixed by version** — HEAD far past fix (trace note in gate record) |
| studio (not cloned) | CVE-2026-144665 / GHSA-q7jx-87x5-376f | Table Editor `filterLiteral()` ARRAY[ SQLi, CWE-89 | commit 0433eeb5f5cc | Component not in this lane's clones — duplicate on record |
| pg_meta / dashboard | CVE-2024-24213 | Claimed SQLi via /pg_meta/default/query | — | **Disputed** — vendor: intended feature, authorised user, dashboard not Postgres product |
| postgrest | — (no own advisory found) | Downstream misattributions: CVE-2025-58450 is **pREST**, CVE-2025-67259 is **ClassroomIO**, CVE-2026-77071 / GHSA-7vgw-vx83-cq44 is **n8n's** Supabase node | n/a | No PostgREST-core advisory in refreshed map |
| realtime (not cloned) | GHSA-9vjf-j9f7-j42c | Binary broadcast forged protocol messages, anon key | docker 0.8.3 stack | Not cloned — duplicate on record |
| apps built on Supabase | CVE-2025-48757 | RLS-off tables readable with anon key (Lovable-generated apps) | customer config | Not a Supabase product flaw — Gate C class kill |
| cli | — | "CLI 3.5.0 Local Stack credential exposure" — forum title only, no detail, no advisory | — | **UNRESOLVED** open debt |
