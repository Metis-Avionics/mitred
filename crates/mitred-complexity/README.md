# mitred-complexity

Complexity engine attached to the Bayesian eval loop: FP/FN/TP/TN
confusion matrices over settled candidates (inconclusive tracked
separately, never forced in), per-slice matrices (framework / severity /
GNN-vs-deterministic source / complexity band), calibration-evidence
export as bounded UNCALIBRATED plain-data suggestions (typed
`InsufficientEvidence` below a configurable minimum settled count,
default 30), graph/code complexity features from N-Quads snapshots or
edge lists, and an FN-risk hypothesis the engine can refute with its own
band-slice FNR intervals.

Standalone non-member crate (own `[workspace]`); coordinator integrates.
Plain data only, no cross-crate dependency. Fail-closed throughout:
typed refusals instead of NaN or fake zeros.

```sh
cargo test --manifest-path crates/mitred-complexity/Cargo.toml
cargo clippy --manifest-path crates/mitred-complexity/Cargo.toml --all-targets -- -D warnings
```

Design, constants, closures, and verification scope:
[`docs/complexity-engine.md`](../../docs/complexity-engine.md).
