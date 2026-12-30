# SUBMISSION DRAFT — C1 SURVIVOR — LOCAL ONLY, NOT SUBMITTED (Leo submits via HackerOne okg)

## "Tron VerifyMessage panics on short signature — no length check (reproduced)"

FACTS-FIXED: In coins/tron/tron.go (okx/go-wallet-sdk @ 89c5153f4669b0d81658b37bae902b62d495d574), VerifyMessage (line 493), VerifyMessageWithAddress (line 522) and VerifyMessageV1 (line 550) hex-decode the caller-supplied signature and index sigTemp[64] / slice sigTemp[32:64] with NO length check, so a signature shorter than 65 bytes panics (index out of range) instead of returning an error. Sibling verify paths DO check: coins/ethereum EcRecoverPubKey/EcRecoverPubKeyBytes return 'signature too short' for len<65, coins/solana VerifySignedMessage* check lengths, coins/bitcoin MPCSignedMessage checks len<compactSigSize. Reproduction EXECUTED 2026-12-30 (sandboxed go1.25.5, harness tron_verify_panic_test.go): all 9 short-signature cases (0, 1 and 62 decoded bytes x the three functions) panicked with runtime index/slice-bounds errors; the 65-byte control did not panic. Gate D NON-DUPLICATE (2026-12-30 retry: OSV 0 across 4 queries, deps.dev 0 advisoryKeys across 43 tron versions, GitHub code/issue search negative, local disclosed corpus 0 hits in 34,359 records, HackerOne disclosed search negative, NVD negative; repo-scoped GitHub Advisory REST endpoint still rate-limited and named as the one non-returning source). Gate C CONFIRMED_SECURITY: CWE-248/CWE-754 panic-on-untrusted-input, low-severity availability only, no key/funds impact.

Impact phrasing: "Impact bounded: availability only — a malformed signature string crashes the calling process; severity low."
Structure: "trace>summary>limits>control"
Evidence order: "advisory-difference first, code-path second"
Winner: "V06" reranked_score=1.05 margin=0
