# `mitred-proof`

Proof-of-concept exploitation (proof, not harm) + per-PoC checklist +
Merkle evidence tree.

**Status: evidence tree implemented; PoC runners scaffold.** The
`evidence` module builds a Merkle tree over post-redaction artifact
hashes (RFC 6962 domain-separated SHA-256, sorted leaves so the root
is insertion-order independent, inclusion proofs, fail-closed
verification; empty and duplicate sets refused). The root is
**UNSIGNED** — this crate has no signing key infrastructure and no
signing is faked (`evidence::ROOT_SIGNING_STATUS` records the
closure). The PoC checklist shape is real design; `run_poc` remains
scaffold — not implemented. See the crate's `lib.rs` doc comment.
