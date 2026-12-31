<!-- PROVENANCE (2026-12-30): lifted by copy (source not moved) from `~/workspace/metis/finish/apalis-durable-postgres-2026-12-25/wt/crates/mitred-native` into canonical mitred `~/workspace/metis/mitred/crates/mitred-native`. Deviations recorded in `~/workspace/metis/finish/build-queue-dag-wiring-2026-12-30/LIFT-LOG.md`. -->

# mitred-native

Native Rust scanner subset: ZAP-class passive checks, Nuclei
template-subset executor (pinned YAML stays data; unsupported
templates recorded with reasons, never silently passed), sqlmap-class
SQLi *detection* heuristics, bounded active probes, and the
oracle-differential agreement harness. Loopback IP literals only,
fail-closed, deterministic, `mitred.findings/v1` artifacts under the
documented `tool: "native"` producer extension (`native-` observation
ids, `scan_meta.producer` pin; never oracle impersonation).

Workspace-member crate. Feasibility, licence
evidence, Rust-equivalents evaluation and closures:
`docs/native-scanners.md`.

```sh
cargo test --manifest-path crates/mitred-native/Cargo.toml
cargo clippy --manifest-path crates/mitred-native/Cargo.toml --all-targets -- -D warnings
```
