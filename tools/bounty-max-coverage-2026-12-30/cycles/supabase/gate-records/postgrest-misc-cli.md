# Gate records — PostgREST / misc / CLI (be-1/be-2/be-3 shape)

Common evidence block, mandatory lower-bound wording, execution_blocked and
lead_source: as in `gate-records/auth.md`. `suppression_allowed: false` throughout.

## SB-PGR-1 — "PostgREST injection / access-control" class
```json
{"candidate_id": "SB-PGR-1", "lead_source": "mitred-cycle", "execution_blocked": true,
 "verify": {"result": "WRONG_COMPONENT", "evidence": "No PostgREST-core advisory in the refreshed map; cloned postgrest is Unreleased over 14.12 and delegates authorisation to Postgres roles/RLS by design. Circulating IDs belong to other components (below)"},
 "gate_d": {"verdict": "DUPLICATE", "duplicate_ids": ["CVE-2025-58450 (pREST, not PostgREST)", "CVE-2025-67259 / GHSA-rx88-8j23-4qxx (ClassroomIO deployment)", "CVE-2026-77071 / GHSA-7vgw-vx83-cq44 (n8n Supabase node)"], "nearest_prior": "the three records above", "differing_points": "candidate differs only by misattribution — no PostgREST-core mechanism identified"},
 "gate_c": {"classification": "ENGINEERING_OBSERVATION", "labels": ["SECURITY_FALSE_POSITIVE (as a PostgREST-core lead)", "ENGINEERING_OBSERVATION"], "suppression_allowed": false}}
```

## SB-MISC-1 — pg_meta / Studio / RLS-off class
```json
{"candidate_id": "SB-MISC-1", "lead_source": "mitred-cycle", "execution_blocked": true,
 "verify": {"result": "MIXED — see sub-items", "evidence": "CVE-2024-24213: NVD record itself carries the vendor dispute (intended feature, authorised dashboard user). CVE-2026-144665: Studio (supabase/supabase) is not among this lane's clones — no HEAD trace possible here. CVE-2025-48757: generated-app RLS configuration, not product code"},
 "gate_d": {"verdict": "DUPLICATE", "duplicate_ids": ["CVE-2026-144665 / GHSA-q7jx-87x5-376f (Studio filterLiteral ARRAY[ SQLi, fixed commit 0433eeb5f5cc)"], "nearest_prior": "CVE-2026-144665, published 2026-12-04, fix PR supabase/supabase#45336", "differing_points": "none"},
 "gate_c": {"classification": "SECURITY_FALSE_POSITIVE + ENGINEERING_OBSERVATION + VERSION_SPECIFIC_BEHAVIOUR (CVE-2024-24213); customer misconfiguration, not a product flaw (CVE-2025-48757)", "labels": ["SECURITY_FALSE_POSITIVE", "ENGINEERING_OBSERVATION", "VERSION_SPECIFIC_BEHAVIOUR"], "suppression_allowed": false}}
```

## SB-CLI-1 — CLI 3.5.0 Local Stack credential exposure
```json
{"candidate_id": "SB-CLI-1", "lead_source": "mitred-cycle", "execution_blocked": true,
 "verify": {"result": "UNRESOLVED — no concrete flaw traced", "evidence": "Only a forum-post title via a secondary tracker (2026-12-21): no detail, no answer, no vendor advisory, impact/cause/credentials unknown. Cloned CLI SECURITY.md scope classes noted (token theft, out-of-directory writes, secret exposure, credential redirection, unverified TLS) — no code path traced to a flaw in this lane"},
 "gate_d": {"verdict": "UNRESOLVED", "failing_sources": ["GitHub Advisory REST — rate-limited; on-disk ghsa pull is the error body", "HackerOne disclosed corpus — supabase has 0 rows (no-feed-rows), so NO_MATCH is lower-bound only", "Originating forum source — title only, no technical detail"], "nearest_prior": "none identified", "differing_points": "cannot be stated — candidate itself is undefined"},
 "gate_c": {"classification": "UNRESOLVED — not classifiable", "labels": [], "suppression_allowed": false, "status": "OPEN DEBT — not submittable, not a kill, not a survivor"}}
```
