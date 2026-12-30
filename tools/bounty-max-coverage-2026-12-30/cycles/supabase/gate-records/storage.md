# Gate records — Supabase Storage (be-1/be-2/be-3 shape)

Common evidence block, mandatory lower-bound wording, execution_blocked and
lead_source: as in `gate-records/auth.md`. `suppression_allowed: false` throughout.
Cloned HEAD: storage tag family v1.112.x — past every fixed version below.

## SB-STO-1 — PickBucket (unsigned x-amz-copy-source)
```json
{"candidate_id": "SB-STO-1", "lead_source": "mitred-cycle", "execution_blocked": true,
 "verify": {"result": "NOT_PRESENT_AT_HEAD", "evidence": "src/http/routes/s3/commands/put-object.ts: both PutObject routes call assertGuardedHeadersSigned(..., isGuardedAmzHeaderName) first; signed-header-guard.ts guards all x-amz-* except x-amz-content-sha256/cache-control/x-amz-cf-id — x-amz-copy-source unsigned => AccessDenied"},
 "gate_d": {"verdict": "DUPLICATE", "duplicate_id": "GHSA-3m3f-pjv4-x2fp", "fixed_in": "1.89.10", "nearest_prior": "Vendor advisory GHSA-3m3f-pjv4-x2fp (2026-11-05) + Act Security PickBucket research (2026-12-14)", "differing_points": "none"},
 "gate_c": {"classification": "SECURITY_VULNERABILITY (pre-fix only)", "at_head": "not classifiable — flaw absent", "labels": ["DUPLICATE"], "suppression_allowed": false}}
```

## SB-STO-2 — Signed URL under any trusted JWKS key
```json
{"candidate_id": "SB-STO-2", "lead_source": "mitred-cycle", "execution_blocked": true,
 "verify": {"result": "NOT_PRESENT_AT_HEAD", "evidence": "src/internal/auth/jwt.ts verifySignedUrlJWT -> findUrlSigningJWKFromHeader: kid mandatory, must match separate URL-signing JWKS, kty/alg checked, missing JWKS denied; signed-URL scope binding (download/upload) and mandatory exp also present"},
 "gate_d": {"verdict": "DUPLICATE", "duplicate_id": "GHSA-96wh-5j83-x95c", "fixed_in": "1.105.1", "nearest_prior": "Vendor advisory GHSA-96wh-5j83-x95c", "differing_points": "none"},
 "gate_c": {"classification": "SECURITY_VULNERABILITY (pre-fix only)", "at_head": "not classifiable — flaw absent", "labels": ["DUPLICATE"], "suppression_allowed": false}}
```

## SB-STO-3 — SigV4 replay past expiry
```json
{"candidate_id": "SB-STO-3", "lead_source": "mitred-cycle", "execution_blocked": true,
 "verify": {"result": "NOT_PRESENT_AT_HEAD", "evidence": "src/storage/protocols/s3/signature-v4.ts: parseAuthorizationHeader enforces MAX_CLOCK_SKEW_MS (15 min); checkExpiration requires X-Amz-Expires ^[1-9]\\d{0,5}$ and <=604800 and enforces it; requestAge round-trip-validates dates"},
 "gate_d": {"verdict": "DUPLICATE", "duplicate_id": "GHSA-2p28-q2vx-mw6w", "fixed_in": "1.84.14", "nearest_prior": "Vendor advisory GHSA-2p28-q2vx-mw6w (2026-11-02), CVSS 6.5, CWE-294", "differing_points": "none"},
 "gate_c": {"classification": "SECURITY_VULNERABILITY (pre-fix only)", "at_head": "not classifiable — flaw absent", "labels": ["DUPLICATE"], "suppression_allowed": false}}
```

## SB-STO-4 — JWT role:"none" RLS bypass
```json
{"candidate_id": "SB-STO-4", "lead_source": "mitred-cycle", "execution_blocked": true,
 "verify": {"result": "NOT_PRESENT_AT_HEAD", "evidence": "src/internal/database/postgres/scope.ts buildScopeStatement: role === 'none' throws AccessDenied('Invalid role') 403 before set_config('role',...), with the SET ROLE NONE / table-owner RLS rationale in comment; multitenant superuser role likewise rejected when configured"},
 "gate_d": {"verdict": "DUPLICATE", "duplicate_id": "GHSA-fgvp-cqg6-q8h2", "fixed_in": "1.89.9", "nearest_prior": "Vendor advisory GHSA-fgvp-cqg6-q8h2 (2026-11-06), CVSS 9.8", "differing_points": "none"},
 "gate_c": {"classification": "SECURITY_VULNERABILITY (pre-fix only)", "gate3_note": "pre-fix reachability required a trusted token issuer (e.g. custom access-token hook) to mint role:none — minimum privilege was already a trusted signer", "at_head": "not classifiable — flaw absent", "labels": ["DUPLICATE"], "suppression_allowed": false}}
```

## SB-STO-5 — Iceberg S3 anon-key access
```json
{"candidate_id": "SB-STO-5", "lead_source": "mitred-cycle", "execution_blocked": true,
 "verify": {"result": "NOT_PRESENT_AT_HEAD", "evidence": "HEAD ~32 minor releases past the 1.80.1 fix (service_role required for Iceberg buckets, anon/authenticated 403); Iceberg PutObject route at HEAD uses only the internally validated internalIcebergBucketName from plugin context, not the client-supplied bucket"},
 "gate_d": {"verdict": "DUPLICATE", "duplicate_id": "GHSA-67rp-h2mf-ph72", "fixed_in": "1.80.1", "nearest_prior": "Vendor advisory GHSA-67rp-h2mf-ph72 (2026-10-14), CVSS 9.4, CWE-862", "differing_points": "none"},
 "gate_c": {"classification": "SECURITY_VULNERABILITY (pre-fix only)", "at_head": "not classifiable — flaw absent", "labels": ["DUPLICATE"], "suppression_allowed": false}}
```

## SB-STO-6 — Signed TUS upload bypass
```json
{"candidate_id": "SB-STO-6", "lead_source": "mitred-cycle", "execution_blocked": true,
 "verify": {"result": "NOT_PRESENT_AT_HEAD (version+design trace — weakest in lane, labelled)", "evidence": "Advisory fix (route-context identification of signed uploads) shipped in 1.80.2; HEAD is far past it on the same line and carries the later signed-URL scope/exp hardening traced in SB-STO-2. The specific TUS route-context line was not re-read file-by-file — open trace debt, does not change the Gate D outcome"},
 "gate_d": {"verdict": "DUPLICATE", "duplicate_id": "GHSA-8rrf-w776-x75g", "fixed_in": "1.80.2", "nearest_prior": "Vendor advisory GHSA-8rrf-w776-x75g (2026-10-14), Critical", "differing_points": "none"},
 "gate_c": {"classification": "SECURITY_VULNERABILITY (pre-fix only)", "at_head": "not classifiable — flaw absent", "labels": ["DUPLICATE"], "suppression_allowed": false}}
```
