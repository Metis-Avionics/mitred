# December streams attack — master status, 2026-12-29

Plain verdict: **every December stream was attacked in parallel; the buildable local work landed, the blockers are now named proof-debt and human gates, not design gaps.** Nothing pushed, merged, published, sent or submitted in this programme. No workspace cleaning.

Five lanes, each with its own evidence pack:

| Lane | Pack | Result |
|---|---|---|
| A P0 consolidation | `dec-streams-p0-consolidation-2026-12-29/` | State unchanged since 2026-12-26: no repo has one tip + green full gate. theSix/theDAF one-tip-ready locally; directus-rs is the P0 blocker (four unfused tips); theLiGI hard-blocked. Exact union-3 command sequence written. |
| B IR fusion | `dec-streams-ir-fusion-2026-12-29/` | Responders + replay + Swiss-cheese + Caldera stub fused into one DAG-driven prototype. **15/15 tests, prototype-package scope.** |
| C Corpus v8 | `dec-streams-corpus-v8-2026-12-29/` | 325 rows; internally-settled FP 104 → 123 (+19 honest December rows); vendor-settled negatives **15 raw / 14 deduped, +0** — December streams are exhausted for vendor settlements by construction. Learner stays parked. |
| D directus fixes | `dec-streams-directus-fixes-2026-12-29/` | Both owed fixes landed on `fix/directus-next-2026-12-29` @ `654fbf1`: GRC assertion now asserts hashed-at-rest; shares/auth PG 500 root-caused (un-cast timestamptz/uuid binds) and fixed. Scoped gates: grc test-target 5/0, api crate-lib 97/0, clippy crate all-targets clean, fmt workspace clean. PG replay still owed (no PG in sandbox). |
| E DAG + x402 | `dec-streams-dag-x402-2026-12-29/` | Rust `mitred-dag-receipts` re-verified **5/5 crate scope** on rustc 1.101.0; January wiring spec written against the real trees (Step 0: land mitred-agent + mitred-jobs into canonical workspace). x402 mock re-verified **8/8 prototype-package scope**; mainnet blocked on five human gates. |

## What changed today

- directus-rs: the two named full-gate/PG blockers from the 12.8 parity attempt are fixed locally with scoped green gates. Parity itself does **not** move: still ≈50.5% of 39 surfaces on union `a4db087` until union-3 merge + full gate + PG/dual-oracle replay on the new tip.
- IR line: four separate December prototypes (responders, replay, Swiss-cheese, Caldera map) now run as one pipeline — one call, hash-chained receipts, human gates inside, counterfactuals labelled not-a-fact, Caldera output candidate-never-finding.
- Corpus: v8 is a superset of v7 (v7 untouched, hash re-verified). The learner gate did not move and cannot move from internal evidence; the remaining ~35 vendor-settled negatives require external CNA-rejected pools — Leo's choice, recorded in v7 remainder #1.
- DAG: receipts crate green on the pinned toolchain; production wiring is a 19-step spec, not a claim. Canonical mitred contains none of mitred-agent / mitred-jobs / mitred-dag-receipts yet — landing them is Step 0.
- Engineering audit issues filed today against GitHub main (theDAF #73/#74, theSix #18/#19) are logged as new proof debt in Lane A, not conflated with local gate status.

## Human gates only (Leo)

1. **H1 execution-risk approval** — union-3 merge and bundle clone-verify on repo trees (a security notice fired during Lane A; this is a real prerequisite).
2. **H2 GitHub App workflows permission** — or Leo pushes bundles himself.
3. **H3 merge / push / publish** — all draft PRs (mitred #4/#5/#6, directus #9/#10, theSix #16/#17, theDAF #69/#70/#71, economic #12, theLiGI #8).
4. **H4 discard confirmation** — 11 dirty worktrees; do not clean.
5. **H5 decisions** — economic P7 merge, theLiGI theMQL restore/repin, Studio definition, real OAuth IdPs, Directus licence/OIG, MSRV 1.101 raise, corpus vendor-pool choice.
6. **x402 mainnet gates** — receiving entity, tax, KYT/AML policy, refund terms, wallet custody. Engineering is not the blocker.

## January sequence (from Lane A + E packs)

1. Union-3 directus merge (advisory `00580d6` → cherry-pick N+1 `f9366ce` → Lane D tip) → fix fallout → `cargo xtask ci` → PG 16.16 + dual-oracle replay → parity recount.
2. Land mitred-agent + mitred-jobs into canonical mitred; wire DAG receipts (ML-DSA signer, Apalis dag-stage lane, ledger-persisted cycle linkage); closing gates before the Rig skill may describe it as wired.
3. Declare theDAF one tip `fbe961e` (medallion on `e22f1f8`); theSix tip stands at `18d4fb8`.
4. Hardware/Kali proof batch: PG replay, GPU shader-vs-oracle, HSM token, QUIC, Secret Service.
5. Commercial session: pilot fee, Jason send, first wave, LinkedIn post.

## Scope labels

Every number above carries its scope in its lane pack. No workspace-scope gate was run in this programme except directus fmt (clean) on Lane D's tip; the 817/1 partial workspace result on `a4db087` and the green 840/0/2 on older `45fb550` do not transfer to any new tip.
