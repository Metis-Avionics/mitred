# DRY RUN — NOT A SUBMISSION — GATE VERDICT UNCHANGED (Gate D UNRESOLVED, NOT PROMOTED)

## "coins/tron: VerifyMessage / VerifyMessageWithAddress / VerifyMessageV1 index sigTemp[64] without length validation"

FACTS-FIXED: In coins/tron/tron.go (okx/go-wallet-sdk @ 89c5153f4669b0d81658b37bae902b62d495d574), VerifyMessage (line 493), VerifyMessageWithAddress (line 522) and VerifyMessageV1 (line 550) hex-decode the caller-supplied signature and index sigTemp[64] / slice sigTemp[32:64] with NO length check, so a signature shorter than 65 bytes panics (index out of range) instead of returning an error. Sibling verify paths DO check: coins/ethereum EcRecoverPubKey/EcRecoverPubKeyBytes return 'signature too short' for len<65, coins/solana VerifySignedMessage* check lengths, coins/bitcoin MPCSignedMessage checks len<compactSigSize. Code-traced only; reproduction harness written but NOT executed (execution-risk block on the cloned tree this session). Gate D UNRESOLVED (GitHub Advisory API rate-limited), Gate C: CWE-248/CWE-754 panic-on-untrusted-input, low-severity availability, not submittable this cycle.

Impact phrasing: "Impact bounded: availability only — a malformed signature string crashes the calling process; severity low."
Structure: "trace>summary>limits>control"
Evidence order: "advisory-difference first, code-path second"
Winner: "V28" reranked_score=1.05 margin=0
