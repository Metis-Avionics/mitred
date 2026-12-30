# OKG — mitred bounty cycle, 2026-12-30 (bounty-max-coverage)

Plain verdict: **scope confirmed and the SDK is genuinely in scope, but ZERO survivors. The cycle stopped at Gate D (UNRESOLVED) on its one real candidate — nothing is submittable, nothing was submitted (human gate: Leo submits).**

Programme: HackerOne `okg` (OKG Technology Holdings / OKX). Local-harness, code-level verification only; no OKX/OKG live services, chains or testnets touched.

Standing prerequisites applied: P1 known-vuln map first (`known-vuln-map.md`), P2 Crossfyre lead-gen (`crossfyre/README.md`), P3 Rust pipeline machinery only (ranking/matchalgorithm harnesses are Rust; the Crossfyre fixture was a static page served by a stock file server — fixture, not pipeline machinery), P4 MC variants + theLiGI ranking (dry run), P5 matchgorithm hard/soft layering (dry run).

## Clone
| Repo | HEAD | Files |
|---|---|---|
| okx/go-wallet-sdk | `89c5153f4669b0d81658b37bae902b62d495d574` | 1,558 (1,183 .go) |

## Funnel
- Leads generated (pattern scan, 6 wallet-SDK classes): **125 file-hits** — entropy 42, address validation 34, signing entry points 29, verify entry points 12, derivation paths 5, message-prefix binding 3. Crossfyre: **0 programme leads** (fixture mode only, see below).
- Deep-read triage: ~12 files across bip39/bip32/ethereum/tron/bitcoin/cosmos/aptos/avax/solana/zksync.
- Candidates promoted: **6** (C1–C6).
- Kills at Verify: C2 (math/rand is upstream fuzz `Generate`, not key material), C3 (Tron V1 Ethereum-header is a caller-selected compat mode), C5 (bip32 path quirks, same trust domain), C6 (cosmos ValidateAddress matches documented format semantics).
- Kill at Gate C: C4 (Tron `SignTypedMessage` silently ignores its `addPrefix`/`version` args — engineering observation, signer is the key holder).
- Strongest candidate C1: **Tron `VerifyMessage` / `VerifyMessageWithAddress` / `VerifyMessageV1` index `sigTemp[64]` with no length check → panic on any <65-byte signature**, while the Ethereum/Bitcoin/Solana siblings in the same repo all length-check. CWE-248/CWE-754, low severity (integrator-side DoS). **Verification level: code-traced, NOT executed** — reproduction harness written (`harness/tron_verify_panic_test.go`) but an execution-risk flag on the cloned tree prohibited build/test this session.
- Gate D for C1: **UNRESOLVED** — no match in the known-vuln map, but the GitHub Advisory source for the repo was rate-limited, so NON-DUPLICATE cannot be issued. C1 is therefore gated out (open debt), not a survivor.
- Survivors / drafts: **0** (`drafts/` empty by design).

## Crossfyre (leads only, never verdicts)
Pin v0.1.50 verified (observed sums sha256 `d72616d4…b5075e5`; tarball OK vs sums; org pin unset, not invented). Official `extension install` refuses the pin (demands update to 0.1.54) — failed closed, no update; engines run directly from the pinned tarball. Daemons refuse root (wave-1 fact, reproduced) → all five daemons ran **as the postgres user** on ports 4461–4465, token auth on, wrong-token refused. SDK has no HTTP surface → **fixture mode, labelled toolchain-contract exercise**: toolmark scan (tech_count 0), plessor scan (3 fixture header-hygiene findings, not programme leads), voyage active-only probe, doorward probe, ambulo probe — all correct against the generic fixture. Per-engine programme funnel: toolmark 0→0, plessor 0→0, voyage-active 0→0, doorward (parked) 0→0, ambulo (parked) 0→0.

## Report-variant Monte Carlo + Matchgorithm (DRY RUN, prototype scope)
No survivor, so the machinery was demonstrated on gated-out C1 in `dry-run/` — watermarked DRY RUN, gate verdict unchanged.
- Variants: 48 Monte-Carlo samples (seed 20261230, Rust LCG), 16 unique presentation combos; factual content FIXED/identical across variants.
- Ranking: real theLiGI `theligi_topic::rank` + graph-primitive rerank (harness substitute, labelled — theLiGI has no rerank). Rerank winner V28 (score 1.05, margin 0.00 — tie at clamp, reported honestly); exact-selection winner by base score V39 (0.8952).
- Features: triage clarity, impact legibility, reproduction completeness, duplicate-differentiation sharpness.
- Matchgorithm HARD layer (CP-SAT-shaped exact boolean checking, hand-rolled — no solver library; exhaustive exact selection): candidates feasible **0/6**, infeasible excluded 6 (incl. C1 — layer working as designed); variants feasible 48/48 (evidence invariance held), excluded 0.
- SOFT layer held-out error (n=24 dataset, 16 train / 8 held-out, disclosed wallet-CVE genre + ledger outcomes, analyst-scored features): before fitting **0.500** → after gradient descent **0.000** → after boosting **0.000**. **Boosting did NOT further decrease error vs GD — reported as-is.** GD decrease on an 8-entry held-out set is weak evidence.
- Survivorship caveat: model/features derive from disclosed outcomes only (paid/surviving visible; duplicates/informatives under-represented) — prototype scope throughout.

## Open debt
1. **C1 execution**: run `harness/tron_verify_panic_test.go` in a cleared environment (copy into `clones/go-wallet-sdk/coins/tron/`, `go test -run TestTronVerifyShortSignature -v .`). A panic on the 0/1/64-byte cases + clean 65-byte control upgrades C1 from code-traced to executed.
2. **C1 Gate D**: re-run the GitHub Advisory API for `okx/go-wallet-sdk` authenticated; only then can NON-DUPLICATE be issued and C1 promoted for Leo's submit decision (24-hour programme reporting window noted in verification.md — Leo to weigh freshness when/if he submits).
3. **verification.md** rests on mirror-corroborated policy (browser.open failed twice this cycle); re-read hackerone.com/okg directly before any submission.

## Files
verification.md · known-vuln-map.md · enumerate.json · gate-records/C1-tron-verify-panic.md, C2-C6-kills.md · harness/tron_verify_panic_test.go (unexecuted) · crossfyre/README.md + toolchain/ + evidence/ · dry-run/ (Rust ranking-harness, variant-ranking.json, matchalgorithm.json, DRY-RUN-winner-draft.md) · ledger.jsonl · clones/go-wallet-sdk @ 89c5153.
