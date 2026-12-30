# Triage kills L3–L6 (no candidate promoted; Gate D/C not reached except as noted)

## L3 — chiavdf verifier memory safety on untrusted proofs (remote peer → VDF proof verification)
Read of clones/chiavdf/src/verifier.h at HEAD 71411a43cd4e96a466f445c02d4cabbe51218519:
- `CheckProofOfTimeNWesolowski`: rejects null blobs, out-of-range discriminant/disc_size_bits,
  depth > overflow-safe max_depth, and requires proof_blob_len == base_len + depth*segment_len exactly
  before any deserialisation.
- `CheckProofOfTimeNWesolowskiCommon`: requires len >= last_segment and (len-last_segment) % segment_len == 0.
- Repo ships dedicated regression tests for exactly this surface: proof_deserialization_regression_test.cpp,
  discriminant_bounds_regression_test.cpp, fastpow_nucomp_regression_test.cpp, verify_vdf_corpus.cpp.
No length/index defect found by inspection. Reproduction harness: NOT built — libgmp runtime present but
no gmp development headers in this environment, and building the full chiavdf CMake tree exceeds the
cycle's module-scoped resource limit. Kill reason: **no concrete source→sink defect; surface visibly
hardened + regression-covered. Verify outcome: KILLED (infeasible to go further within limits, honestly recorded).**

## L4 — clvm_rs allocator panics on untrusted CLVM (malicious puzzle/solution → panic/DoS)
allocator.rs panics (atom_eq/number "called on pair", ~lines 1000–1127) are internal-invariant assertions
in typed accessor APIs, not deserialisation entry points; no caller path from SerializedProgram
deserialisation to those accessors without a preceding type check was established in triage.
Control run attempted twice, honestly inconclusive as a run: (1) `cargo test --lib` in clones/clvm_rs
failed at compile — /tmp tmpfs full (512 MB, 99% used; rustc temp writes hit ENOSPC on rayon-core/zerocopy);
(2) retry with TMPDIR + CARGO_TARGET_DIR on disk compiled past that point but exceeded the 500 s
module-scoped budget still compiling dev-dependencies (criterion/chia-traits) — no test results were
produced in either attempt, and none are claimed. Kill reason stands on the code-reading triage:
**no reachable source→sink story. KILLED at verify.**

## L5 — chiapos ValidateProof / plot-file parsing
Proof-of-space proofs arriving from peers are verified through chia_rs bindings with fixed-size
structures; plot files themselves are local, operator-supplied files (no remote attacker controls a
victim's plot file in the programme's threat model). No concrete defect found in verifier.hpp triage.
Kill reason: **threat-model mismatch + no defect identified. KILLED at triage.**

## L6 — DataLayer path handling (chia/data_layer/s3_plugin_service.py Path(filename); data_layer_rpc_api foldername)
Filenames/foldernames originate from the local operator's own DataLayer RPC (mTLS, localhost — see L1)
or local plugin configuration; no remote/untrusted source for the path component was established.
Kill reason: **no untrusted source. KILLED at triage.** (Would reopen if a DataLayer store/server mode
is shown to accept remote-supplied filenames — not evidenced this cycle.)

## Framework/defence mapping (applies to the killed classes, for the record)
- L1: CWE-287/306/352 — defence in place: mTLS CERT_REQUIRED + localhost default bind.
- L2: CWE-837 (improper limitation) — defence in place: CAT2 standard supersedes CAT1.
- L3: CWE-191/787 class — defence in place: exact-length + range checks + regression corpus.
- L4: CWE-248 (unhandled exception) — defence in place: typed accessors behind checked callers.
