# Fuzz — inventory and owed runs (Lane A, 2026-12-30)

## Checked
- `cargo-fuzz` in `~/.cargo/bin`: **NOT installed** (directory listing, 2026-12-30).
  No fuzz run was performed in this lane and none is claimed.
- cargo-fuzz also requires a nightly toolchain; installed toolchain here is
  stable `rustc/cargo 1.101.0`.

## theSix — targets EXIST (9), run OWED
Location: `theSix/fuzz/fuzz_targets/` (excluded workspace member, `thesix-fuzz`):
`keys`, `payloads`, `metadata`, `backend_responses`, `capabilities`,
`generation_metadata`, `routing`, `configuration`, `serialized_payloads`.
The crate's own manifest notes the same trust boundaries are covered on stable
by proptest byte strategies in `tests/negative` and `tests/property`, and CI
runs fuzzing as an advisory job — fuzzing there is depth, not sole coverage.

Owed commands (Leo-gated: installs + nightly; run on an uncontended host):
```sh
rustup toolchain install nightly
cargo install cargo-fuzz
cd theSix/fuzz
cargo +nightly fuzz run keys -- -max_total_time=300
cargo +nightly fuzz run payloads -- -max_total_time=300
# …repeat per target; triage any crash artefacts under fuzz/artifacts/
```

## theDAF — NO fuzz targets exist at tip b12a3b2
No `fuzz/` directory, no cargo-fuzz manifest, no `criterion`/`[[bench]]`
anywhere in the workspace (grep over all crate manifests, 2026-12-30).
Scaffolding written in this pack (NOT in the repo, NOT compiled/run):
`fuzz-scaffolding/daf-crypto-fuzz/` — three targets for the highest-value
parsing boundaries in daf-crypto: `envelope_open`, `kem_decaps`, `dsa_verify`.

Owed commands (after Leo approves copying scaffolding to `theDAF/fuzz/`):
```sh
rustup toolchain install nightly
cargo install cargo-fuzz
cd theDAF/fuzz
cargo +nightly fuzz run envelope_open -- -max_total_time=300
cargo +nightly fuzz run kem_decaps   -- -max_total_time=300
cargo +nightly fuzz run dsa_verify   -- -max_total_time=300
```
