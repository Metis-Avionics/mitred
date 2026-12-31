# Item 1 — Merkle root ML-DSA signing + local transparency anchoring

Lane C, sub-item 1. Status: **built and tested at `mitred-evidence` crate scope**
(canonical mitred tree, `~/workspace/metis/mitred`). Not pushed — the
coordinator pushes the whole pack.

## Prior attempt: partial work found and built on (not replaced)

The prior attempt at this item was killed by an infrastructure restart
before writing this pack section, but it had **already landed its code in
the canonical tree** (file mtimes 2026-12-30 18:20–18:22, uncommitted
working-tree changes vs HEAD `89c5a4f`). This run audited that work,
verified it compiles and passes its tests, ran the end-to-end demo seal,
and wrote this section. Nothing was rewritten; the pack directory itself
contained no item-1 partial work (only item 2's files, `bench-harness/`,
`installer/`).

## 1. Stub location

The NoSigner stub lived in the committed tree at:

- `crates/mitred-evidence/src/signing.rs:55` (HEAD) — `pub struct NoSigner;`,
  module header at `signing.rs:8` declaring "Status: STUB. `daf-crypto`
  does not exist yet… `NoSigner` refuses loudly." Both `sign` and
  `verify` returned `EvidenceError::SigningUnavailable`.

`NoSigner` still exists in the working tree (`signing.rs:80`) but is no
longer the seal path: it is the explicit unsigned-path handle. A manifest
built without a signer records `signature: null`, and `mitred verify`
reports "unsigned root" as an explicit check result — never a silent
pass. The real signer now sits beside it in the same file.

## 2. What was built and where

All in `~/workspace/metis/mitred/crates/mitred-evidence/` unless noted:

- **ML-DSA-65 root signing — `src/signing.rs`** (23,012 bytes; +508 lines
  vs HEAD)
  - `MlDsaRootSigner` (`signing.rs:153`): signs the 32-byte Merkle root
    via daf-crypto (`SigningKeypair`, `SignatureAlgorithm::MlDsa65`,
    aws-lc-rs backend). Path dep on the sibling theDAF checkout's
    `daf-crypto` 0.3.2 (`../../../theDAF/crates/daf-crypto`) — **not**
    the crates.io daf-crypto 0.3.5 line, whose Keyring exposes no
    seed/PKCS#8 export, making file-based custody impossible; rationale
    recorded in `Cargo.toml`.
  - `MlDsaRootVerifier` (`signing.rs:328`): recipient-side,
    public-key-only, refuses to sign. Verification is fail-closed and
    key-pinned: wrong algorithm label, embedded public key ≠ pinned
    key, non-hex/wrong-length signature, or cryptographic failure all
    return `Ok(false)` — never a panic, never a pass.
  - `RootSignature { algorithm, public_key_hex, signature_hex }` is
    recorded in the manifest.
- **Local transparency log — `src/transparency.rs`** (new file,
  21,738 bytes)
  - `LocalTransparencyLog` (`transparency.rs:181`): Rekor-style
    **local** append-only log, JSONL on disk, hash-chained entries
    (each entry commits to the previous entry's hash; genesis prev-hash
    is a named constant). `open()` re-verifies the whole chain and
    refuses a tampered file.
  - `InclusionProof` + `verify_inclusion_proof`
    (`transparency.rs:127`/`:149`): proof carries log size, log root
    (hash-chain head) and the entry hash; verification recomputes the
    entry hash and checks it against the proof — tampered or wrong
    entries fail.
  - `anchor_record()` produces the manifest's `AnchorRecord` naming
    the local log and entry index.
- **Wiring — `src/manifest.rs`, `src/verify.rs`, `src/anchor.rs`,
  `src/lib.rs`, `crates/mitred/src/main.rs`**
  - Manifest carries the optional `RootSignature` and anchor record.
  - `verify::verify_manifest` checks signature (`SignatureCheck`) and
    anchor (`AnchorCheck::LocalTransparencyRecorded`) fail-closed;
    an unsigned manifest is reported `Unsigned`, not passed over.
  - `mitred verify` CLI (`main.rs:512–596`): builds an
    `MlDsaRootVerifier` from the manifest's recorded public key when a
    signature is present, falls back to `NoSigner` for the unsigned
    path, and prints the anchor tier honestly — including the line
    "local transparency log (hash-chained, append-only; NOT a public
    log — live Rekor anchoring is a follow-on)".
- **End-to-end demo — `examples/build_demo.rs`**: builds a 3-artifact
  tree for `tenant-1`, signs the root with a PROTOTYPE key, appends to
  a local transparency log, writes `target/demo-report/`.
- **Docs — `docs/evidence.md`**: trust model updated (signing status,
  PROTOTYPE custody §"Key custody", local-log anchoring section,
  Rekor follow-on). Honest scope note retained: the tree proves
  integrity *since the root was computed*, not truth at capture; leaves
  commit to post-redaction artifacts.

## 3. Key custody — PROTOTYPE labelling

- Custody is **PROTOTYPE file-based only**: a JSON key file labelled
  `PROTOTYPE` (`PROTOTYPE_KEY_LABEL`, `signing.rs`), carrying the
  ML-DSA-65 PKCS#8 v1 private key (hex) + public key (hex), created
  `0600` on Unix, refusing to overwrite an existing key.
- The loader is fail-closed: a key file whose label is not
  `PROTOTYPE`, a wrong algorithm, malformed PKCS#8, or a restored
  keypair whose public key ≠ the recorded public key are all refused.
  A production-labelled key can therefore never be silently used by
  this prototype path.
- The custody labelling travels: in code (module docs + constant), in
  the key file itself (`custody` field text), in CLI/demo output
  ("signature: ML-DSA-65, PROTOTYPE file key …"), and in
  `docs/evidence.md`.
- **Production custody (OS keyring / HSM) is NOT implemented and
  remains Leo's gate. No production key was generated.** The only key
  generated in this work is the labelled PROTOTYPE demo key under the
  gitignored `target/demo-report/`.

## 4. Tests — named, run, scoped

Scope for every number below: **`mitred-evidence` crate only**
(`cargo test -p mitred-evidence`). Not workspace scope, not repo scope.

- Default features: **58 passed; 0 failed** (unit tests across
  signing/transparency/tree/verify/manifest/anchor/compliance).
- `--features rekor`: **58 passed; 0 failed** (includes the Rekor
  payload-construction/parsing fixture tests in `anchor::tests`).

Required cases, by name:

| Requirement | Test(s) | Result |
|---|---|---|
| Signed root verifies | `signing::tests::signed_root_verifies`; `verify::tests::signed_manifest_verifies_valid_and_anchored` | ok |
| Tampered root fails | `signing::tests::tampered_root_fails_verification`; `signing::tests::tampered_signature_fails_verification`; `verify::tests::signed_manifest_with_tampered_root_is_invalid` | ok |
| Inclusion proof verifies for a real entry | `transparency::tests::inclusion_proof_verifies_for_real_entry`; `transparency::tests::chain_links_and_reopen_verifies` | ok |
| Inclusion proof fails for tampered/wrong entry | `transparency::tests::inclusion_proof_fails_for_tampered_entry`; `transparency::tests::inclusion_proof_fails_for_wrong_entry`; `transparency::tests::tampered_log_file_is_refused_on_open`; `transparency::tests::append_refuses_bad_root` | ok |
| Unsigned / wrong-key verification fails closed | `signing::tests::wrong_key_verification_fails_closed`; `verify::tests::signed_manifest_with_wrong_key_verifier_is_invalid`; `signing::tests::malformed_signature_fails_closed_not_panics`; `signing::tests::no_signer_refuses_to_sign`; `signing::tests::no_signer_refuses_to_verify`; `signing::tests::verifier_only_handle_refuses_to_sign` | ok |
| PROTOTYPE key custody | `signing::tests::prototype_key_file_round_trip_and_label` (label present, 0600, reload verifies, overwrite refused); `signing::tests::unlabelled_key_file_is_refused` (label stripped to "PRODUCTION" → loader refuses) | ok |

End-to-end demo run (example, not a test): `cargo run -p
mitred-evidence --example build_demo` produced root
`6d14082fcb27d6cdd8fedeed1b91b385b1e7b7aefd64de684b90e51c6aa733c5`
(3 leaves, tenant-1), transparency-log entry 0 with entry hash
`f26a73142d7d2d01046fcce9355495ea95de010b948a05b652e8c3aebb6d411c`,
and an ML-DSA-65 signature under the PROTOTYPE file key. The follow-on
`mitred verify` CLI run against that demo directory was started but
its compile was cut off by an infrastructure SIGTERM in this session
(not a code failure); the same verify logic is covered at crate scope
by `verify::tests::signed_manifest_verifies_valid_and_anchored`.
`cargo check -p mitred` (the CLI crate) subsequently completed clean:
"Finished `dev` profile" with no errors — the `main.rs` verify wiring
type-checks. Scope: that check covers the `mitred` binary crate and
its dependency graph as compiled for the check profile; it is not a
workspace test run.

## 5. Live Rekor anchoring — follow-on, NOT claimed

- Anchoring delivered here is **local only**. No submission to the
  public Sigstore Rekor log has been made, and none is claimed.
- A Rekor client exists behind the default-off `rekor` feature
  (`anchor::rekor::RekorClient`, `ureq`/rustls): hashedrekord payload
  construction and response parsing are unit-tested against fixtures
  (see §4). Submitting writes permanently to a public log and needs
  **Leo's go-ahead** — that, plus production key custody, is the
  follow-on that turns the local anchor into a public one.
- Until then, `mitred verify` reports a Rekor claim without a live
  check as `RekorClaimed` — "claimed — the live log was NOT
  consulted" — never as verified.
