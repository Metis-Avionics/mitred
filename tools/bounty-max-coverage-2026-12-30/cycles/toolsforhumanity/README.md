# Tools for Humanity (toolsforhumanity) — mitred bounty cycle, 2026-12-30

**Verdict: cycle completed, ZERO survivors. Nothing submitted (human gate — Leo submits).** The one promoted candidate (TFH-1) was killed at Gate C. The in-scope Orb codebase is unusually well hardened at trace level (consistent with the published Trail of Bits audit): every high-value surface checked — update chain, MCU DFU/boot, secure-element attestation, OP-TEE secure storage, pairing verification — implements the expected signature/binding checks, several with explicit downgrade-guard tests.

Standing prerequisites applied: P1 known-vuln map before/during enumeration; P2 Crossfyre as lead-gen only (blocked, named); P3 Rust pipeline machinery (enumeration scanner + matchgorithm harness are Rust crates in this folder; shell/Python used only for one-off corpus queries, output stands as data); P4 MC variants + theLiGI ranking; P5 matchgorithm hard/soft layering.

## Scope verification (verification.md)
- **browser.open of https://hackerone.com/toolsforhumanity failed twice (browser-service exit code 1 — tool failure, not a policy denial) and was not retried.** Verification rests on browser.search results returning the HackerOne programme/policy/scope pages (crawled ~2026-12-29) plus two independent mirrors that agree. **OPEN GAP: parent should re-confirm tiers/scope on the live page before any submission** (human gate anyway).
- Bounty table present, up to $25,000. Primary Assets: Low $100–500 / Med $750–2,000 / High $5,000–12,500 / Critical $15,000–25,000; Secondary roughly half. All 8 code repos from candidates.json are in scope as SOURCE_CODE (orb-core, orb-firmware, orb-rustzone, orb-secure-element, orb-software = Primary; orb-messages = Secondary; provekit added 2026-12-14).
- **Firmware question resolved: firmware is IN scope** (source code). Only orb-hardware is excluded (not cloned). Binding rules: no production fleet/update servers, no production-device key extraction/tamper tests (none done — local clones only), **upstream-dependency vulns out of scope**, DoS ineligible (except World Chain).

## Funnel
| Stage | Count |
|---|---|
| Repos cloned (depth 1) | 8 — orb-core `9c8e1af`, orb-messages `88bb9fd`, orb-relay-messages `2303c25`, orb-software `61fbe14`, orb-firmware `2ef5dd6`, orb-rustzone `d6d7f60`, orb-secure-element `4773bf5`, provekit `88f109d` (full SHAs in clone dirs) |
| Files inventoried | 2,794 total; 1,121 Rust files (orb-firmware is C/Zephyr: 99 .c/100 .h; orb-secure-element is docs/SE API material, ~0 code) |
| Pattern lead hits (Rust scanner, harness/) | 2,681 across 6 classes (per-repo/class in enumerate.json) |
| Leads triaged in depth | 7 surfaces (below) |
| Candidates promoted | **1** (TFH-1) |
| Killed at verify (code-trace) | 5 surfaces — see below |
| Killed at scope/Gate D | 161 dependency vuln IDs (programme upstream-dependency exclusion; corpus/osv-vulns.json) |
| Killed at Gate C | **1** — TFH-1 |
| Survivors | **0** — drafts/ is empty by design |

### Triaged surfaces and why each died
1. **orb-software update chain** (update-agent claim `verify_strict` ed25519 vs pinned prod/stage pubkeys; update-agent-loader signature check; update-verifier dm-verity) — sound at trace. Killed at verify.
2. **orb-firmware DFU** — CRC32 is only a Jetson-requested pre-check; authenticity enforced by MCUboot ECDSA-P256 signed **and encrypted** images (bootloader/release.conf). Killed at verify (CRC ≠ the authenticity mechanism).
3. **orb-rustzone OP-TEE secure-storage TA** — session euid validated against client UUID (`validate_euid`), keys namespaced `v=1,euid=0x…/user_key` with strict parsing + tests. Killed at verify.
4. **orb-software se050 attestation / orb-core QR parsing** — DER-strict parsing with typed errors; QR `try_parse` is Option-based fail-closed (the Trail of Bits ZBar finding is fixed at HEAD — pure-Rust reader). Killed at verify.
5. **provekit** — proving toolkit; verifier TODO found is a comment in the witness generator, not a skipped check; no concrete source→sink story promoted. Killed at verify (no candidate).
6. **TFH-1 orb-relay-messages legacy hash** — promoted, killed at Gate C (gate-records/TFH-1.md). Gate D: NON-DUPLICATE. Reproduction **code-traced only**: `cargo test` blocked in this sandbox (sccache dep-info failure → cc/TMPDIR failure on the full /tmp tmpfs → missing `protoc` for prost build). Vendor's own tests corroborate the behaviour.

## Known-vuln map (known-vuln-map.md)
OSV querybatch over 2,578 lockfile packages → **161 unique vuln IDs (113 RUSTSEC + 48 GHSA), zero repo-direct**; 4 disclosed TFH reports all web/app-side; Trail of Bits audit items both closed at HEAD. GitHub Advisory REST not pulled (shared-egress rate limits in sibling cycles) — recorded gap; OSV aggregates GHSA for crates.io.

## Crossfyre lane (crossfyre/RECORD.md)
v0.1.50 tarball (75,982,518 B) verified against release SHA256SUMS **OK**; tarball sha256 `e46935bc98badfb42ee81c1c4b3e3d1047b542db5458c3c9d971849bf63805f7`; SHA256SUMS observed pin `d72616d429ca2b47b9f1110a5b3c4ddc3f4243b75ca8b64325dfc53f3b5075e5` (org template pin unset, none invented). `toolmark --help` ran. **All five engine daemons NOT RUN** — blockers: session is uid 0 and daemons refuse root; running as `postgres` hit Permission denied traversing the root-owned workspace path; /tmp (512 MB tmpfs) was at 100% under concurrent lanes, blocking relocation. No substitute used silently. Target-mode honesty: no repo here has a serveable HTTP surface, so a cleared run would have been fixture mode = toolchain-contract exercise, **zero programme leads** in any case. Per-engine funnel: 0 → 0 → 0 for toolmark/plessor/voyage/doorward/ambulo.

## Report-variant Monte Carlo + matchgorithm (dry-run/)
No survivor → machinery demonstrated on gated-out TFH-1 as a **DRY RUN** (watermarked, gate verdict unchanged).
- Rust crate `dry-run/matchgorithm/` — real theLiGI `theligi_topic::rank::rank` + graph primitives; feature rubric, graph rerank, GD and boosting are labelled harness substitutes.
- Candidate-level HARD feasibility (exact, CP-SAT-shaped): TFH-1 Gate D pass but **Gate C fail → INFEASIBLE**, excluded regardless of presentation score.
- Variants: **120** unique Monte-Carlo variants (seeded xorshift, seed 0x7F11^0x5EED; presentation only, evidence block FIXED). Variant-level hard filter: **120 feasible, 0 excluded** — every framing retained the legacy-scope qualifier, so the claim-precision constraint never fired (reported, not hidden); 0 evidence-invariance violations.
- Performance model: SoftMax over clarity/impact/repro/dup-differentiation, fitted on n=6 outcomes (3 disclosed paid TFH reports + 2 Leo duplicates + 1 vendor-rejected FP). **Held-out LOO error: baseline uniform 0.50 → after gradient descent 0.00 → after boosting 0.50.** Boosting did NOT improve on GD — it regressed to baseline; that is the settled result. GD's 0.00 on n=6 LOO is prototype-scope only.
- Winner: variant 7, reranked 0.9783, **margin 0.0000 over runner-up with a 27-variant top tie** (fitted model saturates at survival prob ≈ 1.0); winner chosen by exact-selection tie-break (score → theLiGI rank → id). Winner text: `dry-run/winner-variant.md`; all variants: `dry-run/variants/all-variants.md`; numbers: `dry-run/results.json`.
- Survivorship caveat: model fitted on disclosed/ledger outcomes only — undisclosed outcomes invisible by design. Scores are presentation heuristics, not success probabilities.

## Where the cycle stopped
Enumeration + triage complete over all 8 in-scope repos; 0 survivors; cycle stops at the human gate with nothing to submit. Open items for Leo/parent: (1) re-confirm the live HackerOne page (browser-service failure here); (2) TFH-1 could be re-run for an *executed* reproduction on a host with `protoc` installed — expected outcome unchanged (Gate C kill stands on classification, not on repro).

## Files
verification.md · known-vuln-map.md (+ corpus/) · enumerate.json · harness/ (Rust scanner) · gate-records/TFH-1.md · crossfyre/RECORD.md (+ toolchain/) · dry-run/ · drafts/ (empty — 0 survivors) · ledger.jsonl
