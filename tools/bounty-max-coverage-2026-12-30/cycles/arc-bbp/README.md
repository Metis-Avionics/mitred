# Arc (arc-bbp) — mitred bounty cycle, 2026-12-30

**Verdict: cycle completed, ZERO survivors. Nothing submitted (human gate — Leo submits). The one promoted candidate reproduced cleanly and was then killed at Gate D (vendor-known, remedy shipped) with a concurrent Gate C classification failure. That is the pipeline working, not a failed hunt.**

Standing prerequisites applied: (1) known-vulnerability map built before/during enumeration (`known-vuln-map.md`) — a candidate matching a known CVE/advisory is a Gate D duplicate; the map steers enumeration to adjacent variants. (2) Pipeline machinery in Rust (the matchgorithm/variant harness is a Rust crate; shell/Python used only for one-off corpus queries, not pipeline code). (3) Crossfyre as lead-generation input only (see below).

## Scope verification (verification.md)
- HackerOne page fetched 2026-12-30; page crawl date reported by the fetch: **2026-12-23** (7 days old).
- Code assets in scope, Tier A (Chain/Protocol): Extreme up to $1,000,000; Critical $20k–200k; High $10k–20k; Medium $5k–10k; Low up to $5k. Dataset cross-check matches exactly: circlefin/arc-node, circlefin/arc-remote-signer, circlefin/malachite.
- Binding constraints: **Signal ≥ 3.0 required** (trial reports below it) — Leo's account signal NOT verified this cycle, open item for the human gate; testnet/local only, no mainnet (this cycle: local clones only); duplicates first-report-only; previously known vulnerable libraries without PoC out of scope; DoS activity against live service out of scope.

## Funnel
| Stage | Count |
|---|---|
| Repos cloned (depth 1) | 3 — arc-node `493e1328daf68d21f1202a7af96320b819388f12` (956 files, 14.0 MB excl .git du 20M), arc-remote-signer `a95f05b2d8e90af0bc9e890efd9ee7bc8b51b5b0` (258 files), malachite `0a7347f3a73202336459626563dfef1bdf9546d1` (544 files) |
| Files inventoried | 1,758 |
| Raw pattern leads generated | 12,806 (per-repo/class counts in enumerate.json) |
| Leads triaged in depth | ~75 (+78 OSV dependency instances reviewed against the known-vuln map); remainder class-dismissed as pattern noise (test unwraps, keyword hits) |
| Candidates promoted | **1** (ARC-1) |
| Killed at verify | 3 classes: malachite vote-flooding buffer (already FIXED at HEAD — per-key cap present; = H1 #3578199), Arc RPC tracer DoS surface (already disclosed H1 #3966160, not present as a code candidate in these clones), dependency CVEs in lockfiles (64 unique IDs — programme rule: known-lib without PoC is out of scope) |
| Killed at Gate D | **1** — ARC-1: DUPLICATE/vendor-known (arc-node v0.9.0 ships v2 watermark protocol; client source states v1 fallback "would bypass the watermark entirely") |
| Killed at Gate C | **1** (same candidate, concurrent) — classification: engineering observation / version-specific behaviour, not confirmed security vulnerability (exploitation presumes presence on the trusted validator network segment) |
| Survivors (submission-ready drafts in drafts/) | **0** — drafts/ is empty by design |

## Candidate ARC-1 (gate-records/ARC-1.md)
arc-remote-signer v1: `SignRequest` is raw bytes only; `Service.Sign` checks only nil/empty/ready; production config binds 0.0.0.0:10340 with TLS and client-auth disabled → any network-adjacent caller gets validator signatures on arbitrary, mutually conflicting messages. **Reproduction CONFIRMED** with a local harness against the real `Service.Sign` (both conflicting signatures verify; clean controls pass) — `harness/harness_arc1_test.go`, package-scope test run PASS. Framework: CWE-862; defence = mTLS-by-default, loopback/private bind, v2-style watermarked structured signing. Killed at Gate D + Gate C as above. Minimum-privilege note: only network reachability is needed, but reachability itself is inside the vendor's documented trust domain.

## Known-vuln map (known-vuln-map.md)
Corpus pull 2026-12-30: OSV querybatch over 1,682 unique lockfile packages → 78 vuln instances / 64 unique IDs (all dependency-level; no CVE names the three repos themselves); 2 programme-disclosed reports (#3578199 fixed at HEAD, #3966160 different surface); vendor-known v0.9.0 signer hardening. GitHub Advisory REST was rate-limited (unauthenticated, shared egress) — recorded corpus gap. Map steered enumeration: adjacent-variant check on malachite buffers found MessageBuffer capped (1024) and sync per-height caps — no unbounded sibling.

## Crossfyre lane (crossfyre/RECORD.md)
Toolchain v0.1.50 downloaded; tarball verified against release SHA256SUMS (**OK**); SHA256SUMS file sha256 (observed pin; org template pin unset, none invented): `d72616d429ca2b47b9f1110a5b3c4ddc3f4243b75ca8b64325dfc53f3b5075e5`. **All five engines NOT RUN** — toolmark, plessor, voyage, doorward, ambulo: a system security notice flagged the toolchain-binary tool result as failing prompt-injection + execution-risk checks and prohibited executing the delivered binaries further; no daemon was started and no substitute tool was silently used. Per-engine funnel: leads 0 → triaged 0 → survivors 0 (blocker, not coverage). Honest target-mode note: none of the three repos offers a serveable HTTP surface for these web engines (gRPC signer / consensus library / chain node), so even a cleared run would have been the generic loopback fixture = toolchain-contract exercise, zero programme leads.

## Report-variant Monte Carlo + matchgorithm (dry-run/)
No survivor → machinery demonstrated on gated-out ARC-1 as a **DRY RUN** (gate verdict unchanged; drafts watermarked "DRY RUN — NOT SUBMITTED").
- Rust crate `dry-run/matchgorithm/` — real theLiGI `theligi_topic::rank::rank` + graph primitives (BFS/neighbors); feature rubric, graph rerank, GD and boosting are labelled harness substitutes (theLiGI has no rerank/fitter).
- Candidate-level HARD feasibility (exact, CP-SAT-shaped): ARC-1 Gate D fail + Gate C fail → **INFEASIBLE**, excluded regardless of presentation score. Feasibility exclusions: 1 candidate.
- Variants: **120** unique Monte-Carlo variants (seeded; presentation only — titles/impact/structure/evidence-order/severity-phrasing; evidence block FIXED). Variant-level hard filter: **79 feasible, 41 excluded** — all 41 for loss of the network-reachability qualifier (claim-precision constraint); **0** evidence-invariance violations.
- Performance model: SoftMax over triage clarity / impact legibility / reproduction completeness / duplicate-differentiation, fitted on n=5 disclosed/ledger outcomes (2 surviving/resolved Arc reports, 2 Leo duplicates, 1 vendor-rejected FP). **Held-out (leave-one-out) error: baseline uniform 0.60 → after gradient descent 0.00 → after boosting 0.60.** Boosting did NOT improve on GD — it regressed to baseline; that is the settled result, not a tuning invitation. GD's 0.00 on n=5 LOO is prototype-scope only.
- Winner: variant 109, reranked score 0.9861, **margin over runner-up 0.0000** — the fitted model saturates (survival prob ≈1.0) across a 12-variant top tie; winner chosen by exact-selection tie-break (score → theLiGI rank → id). Reported, not hidden. Winner text: `dry-run/winner-variant.md`; all variants: `dry-run/variants/all-variants.md`; full numbers: `dry-run/results.json`.
- Survivorship caveat: the model is fitted on disclosed/ledger outcomes only — undisclosed, never-submitted, and silently-closed reports are invisible to it.

## Files
verification.md · known-vuln-map.md (+ corpus/) · enumerate.json · gate-records/ARC-1.md · harness/harness_arc1_test.go · crossfyre/RECORD.md · dry-run/ · drafts/ (empty — 0 survivors) · ledger.jsonl
