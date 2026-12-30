# Gate records — Supabase Auth (be-1/be-2/be-3 shape)

Common evidence block (applies to every record below):
```json
"known_cve_corpus": {"sources": ["NVD", "OSV", "GitHub Advisory Database (via mirrored summaries)"], "snapshot_date": "2026-12-30", "note": "On-disk ghsa-*.json pulls are GitHub rate-limit error bodies — GitHub Advisory REST leg UNRESOLVED (rate-limited); IDs below are from OSV/advisory summaries refreshed 2026-12-30."},
"disclosed_corpus": {"sources": ["reddelexc/hackerone-reports public feed (bronze, byte-identical)", "verified seeds from signed-in HackerOne check"], "snapshot_date": "2026-12-30", "records_pulled": 15316, "gold_records_in_scope": 3668, "sha256_gold": "195d8570cc8beccf80f245a4bc9ba2f14342c637c15d73a0563dbe555690bfa3", "match_result": "NO_MATCH", "programme_rows": 0, "coverage": "no-feed-rows"}
```
Mandatory wording: "The disclosed corpus is a lower bound: programmes disclose selectively, so absence of a match is not proof of non-duplication."
Verification method for all: code-traced at cloned HEAD, `execution_blocked=true` (runtime execution-risk check on clones; nothing executed). `lead_source: "mitred-cycle"`. `suppression_allowed: false` throughout.

## SB-AUTH-1 — OAuth 2.1 client tokens on user/admin endpoints
```json
{"candidate_id": "SB-AUTH-1", "lead_source": "mitred-cycle", "execution_blocked": true,
 "verify": {"result": "NOT_PRESENT_AT_HEAD", "evidence": "clones/auth/internal/api/middleware.go requireAdminCredentials: OAuth client sessions explicitly rejected (oauthClientTokenNotAllowedError); fix commit class 'require a session for OAuth client tokens' (auth 2.200.0) present in tree"},
 "gate_d": {"verdict": "DUPLICATE", "duplicate_id": "GHSA-3vm6-7667-4q5h", "fixed_in": "2.200.0", "nearest_prior": "Vendor advisory GHSA-3vm6-7667-4q5h — same mechanism, same endpoints", "differing_points": "none — candidate is the advisory"},
 "gate_c": {"classification": "SECURITY_VULNERABILITY (pre-fix only)", "at_head": "not classifiable — flaw absent", "labels": ["DUPLICATE"], "suppression_allowed": false}}
```

## SB-AUTH-2 — Partially-confirmed account takeover
```json
{"candidate_id": "SB-AUTH-2", "lead_source": "mitred-cycle", "execution_blocked": true,
 "verify": {"result": "NOT_PRESENT_AT_HEAD", "evidence": "HEAD is post-2.201.0 (changelog state 2026-12-29), two releases past the 2.199.0 fix; verify.go recoverVerify clears unconfirmed passwords via ClearUnconfirmedPassword"},
 "gate_d": {"verdict": "DUPLICATE", "duplicate_id": "GHSA-r7g6-jjgr-mh3q", "fixed_in": "2.199.0", "nearest_prior": "Vendor advisory GHSA-r7g6-jjgr-mh3q — signing up with the unconfirmed identifier of a partially-confirmed account", "differing_points": "none"},
 "gate_c": {"classification": "SECURITY_VULNERABILITY (pre-fix only)", "at_head": "not classifiable — flaw absent", "labels": ["DUPLICATE"], "suppression_allowed": false}}
```

## SB-AUTH-3 — OIDC id_token arbitrary issuer
```json
{"candidate_id": "SB-AUTH-3", "lead_source": "mitred-cycle", "execution_blocked": true,
 "verify": {"result": "NOT_PRESENT_AT_HEAD", "evidence": "clones/auth/internal/api/token_oidc.go getProvider default branch: arbitrary issuer rejected unless in config.External.AllowedIdTokenIssuers; audience + nonce checks follow"},
 "gate_d": {"verdict": "DUPLICATE", "duplicate_id": "GHSA-9wqv-qhrh-87f4", "fixed_in": "2.47.0", "nearest_prior": "Vendor advisory GHSA-9wqv-qhrh-87f4 — POST /token?grant_type=id_token with attacker-controlled issuer", "differing_points": "none"},
 "gate_c": {"classification": "SECURITY_VULNERABILITY (pre-fix only)", "at_head": "not classifiable — flaw absent", "labels": ["DUPLICATE"], "suppression_allowed": false}}
```

## SB-AUTH-4 — GoTrue ≤1.0.1 pre-hijack set (fork lineage)
```json
{"candidate_id": "SB-AUTH-4", "lead_source": "mitred-cycle", "execution_blocked": true,
 "verify": {"result": "WRONG_COMPONENT_LINEAGE", "evidence": "IDs name netlify/gotrue through 1.0.1 (internalExternalProviderCallback); cloned repo is supabase/auth at post-2.201.0, a different lineage and version line"},
 "gate_d": {"verdict": "DUPLICATE", "duplicate_ids": ["CVE-2026-155626 / GHSA-hv6m-2583-55mp", "CVE-2026-155627 / GHSA-v7r8-2mmm-8528", "CVE-2026-155628 / GHSA-ph4r-cr55-3pmp"], "nearest_prior": "NVD/GHSA records for gotrue ≤1.0.1, published 2026-12-18", "differing_points": "none for the fork; not applicable to supabase/auth HEAD"},
 "gate_c": {"classification": "VERSION_SPECIFIC_BEHAVIOUR", "labels": ["SECURITY_FALSE_POSITIVE (for supabase/auth)", "VERSION_SPECIFIC_BEHAVIOUR"], "suppression_allowed": false}}
```
