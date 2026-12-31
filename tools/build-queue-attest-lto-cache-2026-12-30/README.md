# Build-queue lane C — Merkle attestation + fat-LTO installer + daf-cache retirement

Date: 2026-12-30. Source: designed-not-built audit items 4, 5, 6
(`tools/designed-not-built-audit-2026-12-30/` on mitred PR #5).
Three independent sub-items, each with its own evidence file in this pack.
All scopes labelled where a number appears. Nothing merged; pushes are
lossy snapshots for Leo's judgment on the PRs.

## Item 1 — Merkle root ML-DSA signing + local transparency log

Detail: `item1-merkle-attestation.md`.

- The `NoSigner` stub (canonical mitred `crates/mitred-evidence/src/signing.rs:55`
  at HEAD `89c5a4f`) is replaced on the signing path by `MlDsaRootSigner`:
  real ML-DSA-65 signing of the Merkle root via daf-crypto (path dep on the
  sibling theDAF `daf-crypto` 0.3.2), with a key-pinned fail-closed verifier.
  `NoSigner` remains only as the explicit unsigned-path handle; unsigned
  manifests record `signature: null` and verify as `Unsigned`.
- Transparency anchoring: `LocalTransparencyLog` — local append-only
  hash-chained JSONL, chain re-verified on open, inclusion proofs verified
  in tests. **Live Rekor anchoring is a named follow-on, not claimed**
  (client exists behind the default-off `rekor` feature, fixture-tested;
  a live submission needs Leo's go-ahead).
- Key custody: file-based key labelled PROTOTYPE in code, key file, CLI/demo
  output and docs (0600, overwrite refused, production-labelled files refused
  at load). Production custody (keyring/HSM) remains Leo's gate. No
  production key was generated.
- Tests: `cargo test -p mitred-evidence` — **58 passed / 0 failed, crate
  scope** (same with `--features rekor`). Named cases include
  `signed_root_verifies`, `tampered_root_fails_verification`,
  `inclusion_proof_verifies_for_real_entry`,
  `inclusion_proof_fails_for_tampered_entry` / `_for_wrong_entry`,
  `wrong_key_verification_fails_closed`. End-to-end demo seal ran.
  `cargo check -p mitred` clean. A follow-on `mitred verify` CLI run was cut
  off mid-compile by an infrastructure SIGTERM (not a code failure); the same
  logic is covered at crate scope.
- Code state: landed **uncommitted** in the canonical mitred tree
  (`~/workspace/metis/mitred/`) — the tree's multi-tip consolidation (P0)
  still governs when it becomes a committed tip.

## Item 2 — Fat-LTO speed profile installer, applied to theSix

Detail: `item2-fat-lto-installer.md`. Installer source: `installer/install-dist-profile.rs`.

- Fixture profile recovered verbatim from `fat-lto-speed-2026-12-26`
  (cross-checked against `fat-lto-ghcr-2026-12-25`): `[profile.dist]`
  inherits release, `lto="fat"`, `codegen-units=1`, `strip="symbols"`,
  `opt-level=3`, `debug=false`, `incremental=false`, panic unwind.
- Installer: single-file dependency-free Rust (supersedes the 2026-12-26
  Python macro per Leo's no-Python rule, 2026-12-30). Appends when absent,
  replaces an existing `[profile.dist]` body, never touches
  `[profile.release]`, has a `--check` mode.
- Applied to a named copy: `~/workspace/metis/theSix-lto-installer-2026-12-30/`
  (branch `unhappy-path/thesix-2026-12-19` @ `a6b30a0`; original tree
  untouched). **Verdict: deliberately supersedes the manual `[profile.dist]`
  exception** — converges on fat LTO + codegen-units 1, adds the settings the
  manual block lacked (`strip="symbols"`, explicit `opt-level=3`,
  `incremental=false`). Diff +4/−1 lines.
- Idempotence proven: second run is a no-op, sha256 identical before/after.
- Bench (named alternative, scope labelled): theSix's own Criterion bench
  not used (prior 2,900 s timeout; full bench still owed). Standalone
  harness mirroring `cache_operations.rs`, thesix lib default-features,
  20k pairs, 10 runs/variant, checksums identical. Host load 12.63, so **no
  runtime delta is claimed** (medians overlapped: thin-rel 223.2 ms,
  manual-dist 284.5 ms, installed-dist 247.7 ms). Hard delta is size:
  installed binary 616,544 B = **−21.4% vs the manual exception**, −28.9% vs
  thin release (the missing `strip`). `cargo build --profile dist --lib` on
  the real crate finished in 2m 19s.
- Gate (scope labelled): full `cargo test --workspace --all-features` was
  SIGTERM'd at ~35 min under contention — **still owed**. Completed
  fallback: `cargo test -p xtask -p testkit` (member-crate scope, default
  features): **37 passed / 0 failed / 1 ignored** — explicitly not a
  workspace result.
- Follow-on applications listed, NOT applied: theDAF, mitred, directus-rs,
  theLiGI, economic-prv.

## Item 3 — daf-cache retirement (consumers migrated + deprecation live)

Detail: `item3-daf-cache-retirement.md`.

- **Consumer audit corrected the brief.** daf-ffi was the only remaining
  *production-code* consumer, not the only consumer. Full evidence in the
  detail file: daf-application (pinned 0.3.2, tests only, ~35 MemoryCache
  sites), daf-http (dev-dependency, 4 test files + example),
  tools/mitred-security-gates/test-server (standalone crate, path dep).
- Migration: exact equivalent existed, no adapter needed — daf-ffi's two
  sites now use `daf_six::SixCache` via the shared `daf_core::Cache` trait;
  daf-cache dependency dropped from daf-ffi. Behaviour differences named
  (strict 1024-entry LRU → thesix DefaultPolicy tiered placement, no single
  hard LRU cap; TTL unchanged — none in either; `in_memory` is fallible
  where `MemoryCache::new` wasn't — the FFI constructor fails closed).
- Deprecation: `#[deprecated]` coverage completed over every public item in
  daf-cache (crate docs + Cargo.toml `[DEPRECATED since 0.3.2, removal
  planned for 0.4.0]` were already in base). **Nothing yanked; daf-cache
  remains a workspace member and in the published line.**
- Gates (retire worktree `~/workspace/metis/theDAF-cache-retire/`, branch
  `retire/daf-cache-item3`, base `b12a3b2`, toolchain 1.99.0): daf-cache
  crate/default **17/0**; daf-cache crate/--all-features **43/0**; daf-ffi
  crate **18/0**; **workspace scope `cargo test --workspace`: 220 passed /
  0 failed**. Changes are unstaged modifications in that worktree
  (6 files, +96/−6, +1-line Cargo.lock) — not committed, not pushed.
- Removal checklist for 0.4.0 is in the detail file, including one flagged
  verification: confirm the *published* 0.3.2 metadata carries the
  deprecation description, else a metadata-only 0.3.3 (publishing = Leo's
  gate).

## What this pack does not claim

- No live Rekor anchoring. No production signing key. No workspace-scope
  gate for theSix after the LTO install (owed, named above). No runtime
  bench delta for the LTO profile on this contended host. No daf-cache
  removal, yank, or publish. Code for items 1 and 3 sits uncommitted in its
  named trees pending the P0 one-tip consolidation; this pack is the record.
