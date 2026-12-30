# C1 Retry — Outcome Summary (2026-12-30)

**Headline: SURVIVOR.** Candidate C1 (okx/go-wallet-sdk Tron `VerifyMessage` / `VerifyMessageWithAddress` / `VerifyMessageV1` panic on signatures hex-decoding to <65 bytes, HEAD `89c5153f4669b0d81658b37bae902b62d495d574`) cleared every gate on retry. A submission-ready draft is written locally. **Nothing was submitted — Leo submits.** Nothing was disclosed outside the programme (OKG is private).

## What changed vs the original cycle

| Gate | Original cycle | Retry (2026-12-30) |
|---|---|---|
| Gate D (duplicate) | UNRESOLVED — GitHub Advisory API rate-limited, OSV-only corroboration insufficient | **NON-DUPLICATE** — 10 routes queried (table in `gate-records/C1-tron-verify-panic.md` addendum): OSV 0/4 queries, deps.dev 0 advisoryKeys across 43 tron versions, GitHub code search (defect only), GitHub issue search (0 relevant; 3 unrelated), local disclosed corpus 0/34,359 records, HackerOne disclosed negative, NVD negative, Snyk negative |
| Reproduction | CODE-TRACED, harness written, never executed (execution-risk block) | **EXECUTED-CONFIRMED** — sandboxed `go test` (run-sandboxed, go1.25.5, no network): 9/9 short cases panicked (0/1/62 bytes × 3 functions), 65-byte control clean. Output: `harness/execution-output-2026-12-30.txt` |
| Gate C | Genuine defect class, low severity, not promoted | **CONFIRMED_SECURITY** — low, availability only, CWE-248 / CWE-754 |

## Named caveats (not blockers, on record)

1. **One Gate D source still fails:** the repo-scoped GitHub Advisory REST listing (`GET /repos/okx/go-wallet-sdk/security-advisories`, and the global `/advisories` affects query) returned HTTP 403 rate-limit on every attempt in both cycles (shared egress IPs). The NON-DUPLICATE verdict rests on the Advisory Database's global content as mirrored by OSV and deps.dev (both exhaustively negative) plus five further negative routes. A published repo advisory would propagate to those mirrors. Verdict is revisitable if that endpoint ever returns a hit; `suppression_allowed=false` throughout.
2. **Harness case label:** the harness's third "short" string, commented as 64 bytes, actually hex-decodes to 62 bytes. Observed behaviour recorded as-is; the <65-byte claim is unaffected (0, 1, 62 all panic; 65 does not).
3. **P4 tie:** theLiGI rerank saturated at the 1.05 cap — rerank winner V06 with margin 0.0 over the runner-up. The draft therefore follows the P5 exact-selection winner V39 (highest base score 0.9327, combo 1-1-1-1), not the tied rerank.
4. **P5 honesty measurement:** held-out error 0.4286 (before fitting) → 0.0 (after gradient descent) → 0.0 (after boosting — no further decrease, reported as measured). Dataset n=23 after removing C1 itself (a candidate under adjudication must not train its own scorer). Prototype scope; survivorship caveat applies (disclosed outcomes only).

## P4 / P5 survivor run

- Artefacts: `survivor-run/variant-ranking.json`, `survivor-run/matchalgorithm.json`, `survivor-run/SUBMISSION-winner-draft.md`, harness copy at `survivor-run/ranking-harness/` (facts updated to the retry facts, fixed across all 48 variants; dry-run originals untouched).
- 48 variants, seed 20261230, ranking features: triage_clarity, impact_legibility, reproduction_completeness, duplicate_differentiation.
- Matchalgorithm hard feasibility: C1 FEASIBLE (1/6); C2–C6 remain infeasible. Variant evidence-invariance: 48/48 feasible.

## Deliverables

- Draft (local only): `drafts/C1-tron-verify-panic-submission-draft.md`
- Gate record addendum: `gate-records/C1-tron-verify-panic.md` (dated 2026-12-30, history untouched)
- Ledger: 4 entries appended 2026-12-30, all `suppression_allowed=false`
- Harness evidence: `harness/execution-output-2026-12-30.txt`

## For Leo (human gate)

1. Submit the draft via HackerOne `okg` — the programme requires reporting within 24 hours of discovery (per `verification.md`); the executed confirmation is dated 2026-12-30, so same-day submission preserves the strongest position under that rule.
2. Still owed from the original cycle, unchanged: a direct live read of hackerone.com/okg policy before submission (scope so far is mirror-corroborated).
