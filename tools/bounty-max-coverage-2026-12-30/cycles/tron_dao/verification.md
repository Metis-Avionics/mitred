# TRON DAO (HackerOne handle: tron_dao) — Step 1 Scope Verification

Date: 2026-12-30. Sources: H1 bounty policy text in search results (hackerone.com/tron_dao), bugbounty.fyi mirror (policy read 16 Dec 2026, checked word-for-word per that page), vulns.co scope capture 2026-12-15, dataset `candidates.json` (offers_bounties=true, response_efficiency 79%, in_scope_count 1, source_code_assets `https://github.com/tronprotocol/java-tron`). Direct live-page fetch not completed this batch — re-verify before any submission.

## Bounty table (per mirrors)
| Severity | Reward |
|---|---|
| Low | $2,000 |
| Medium | $10,000 |
| High | $25,000 |
| Critical | $100,000 |

## Scope
- **In scope (1)**: `https://github.com/tronprotocol/java-tron` — SOURCE_CODE, bounty-eligible up to Critical. Policy: the bounty applies to the code implementation in **all branches** of java-tron; scope covers protocol integrity (consensus, resource model, TVM, APIs, protocol implementation), classical client security, crypto primitives, and most HTTPS/gRPC/JSON-RPC methods.
- **Out of scope**: DoS/active exploitation against the live TRON networks, clickjacking/CSRF on non-sensitive forms, MITM/physical-access attacks, broken link hijacking, tabnabbing, open redirect without added impact.
- One vulnerability per report.
