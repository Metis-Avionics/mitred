# Dependencies — what mitred builds on, what is pending

## Foundation (pinned, verified 2026-12-10)

| Crate | Version | Source | Used by |
|---|---|---|---|
| `thesix` | `=0.5.0` | crates.io | `mitred-graph` (L5 Oxigraph/HelixDB tiers), `mitred-core` (via daf-core) |
| `daf-core` | `=0.3.1` | crates.io | `mitred-core` (`Actor` = `daf_core::generic::Subject`) |
| `daf-application` | `=0.3.1` | crates.io | `mitred-graph` (DataAccess for the store wiring) |

Exact pins, per the project rule for crypto/framework versions: the
wrapper's semantics follow the pinned upstream, not a range.
Versions were verified on crates.io before pinning — do not guess a
version, and do not bump without recording why.

## Pending — clearly marked, not yet resolvable

| Crate | Status | What unblocks it | How mitred copes today |
|---|---|---|---|
| `daf-six` | Exists locally, path dep active, v0.3.2 (coordinator branch `feat/platform-w0-recovery`, synced into `~/Downloads/theDAF` `feat/w0-recovery-sync` 2026-12-15) | theDAF coordinator publishes it to crates.io | Optional path dep `../../../theDAF/crates/daf-six` v0.3.2 behind the `daf-six` feature (default off) in `mitred-graph`; plain `cargo check` never touches it. With the feature on, cargo resolves the dual-version graph (see warts) and the gate is green |
| `daf-crypto` | Created 2026-12-15, v0.3.2 (path-local alongside daf-six; the ML-KEM/ML-DSA sealed-envelope authority that owns `sealed_canonical_bytes`/keyring/envelope surfaces) | Publish alongside daf-core 0.3.2 (daf-core depends on it) | No mitred use yet; encrypted-tier work lands on it once daf-core 0.3.2 reaches the registry |
| `daf-agents` | Created 2026-12-15, v0.1.0 (rig `=0.48.0-rc.2`, tools over DataAccess only) | Publish last (top of the coordinator graph) | Stub traits; agentic work waits on it |
| `prv-*` (`prv-core`, `prv-filter`, `prv-monte-carlo`, `prv-policy`, `prv-evaluation`, `prv-optimizer`) | Published (`=0.2.1`, `prv-evaluation =0.2.2`) | Nothing — but the convergence harness mitred needs lives on economic-prv PR #9 (OPEN, not merged) | Optional `prv-engine` feature (default off) in `mitred-economics`; the PR-branch work is documented, not depended on, until merged — **and the MITRED-ECON wave implemented the harness NATIVELY with the same discipline (see the reuse decision below)** |
| BetterAuth.rs / `even_better_auth` | Optional daf-http integrations, in progress | Coordinator lands them | Not a mitred dependency; mitred consumes theDAF's auth, it does not implement its own |

### Known warts (recorded, not hidden)

- **MITRED-ECON reuse decision (2026-12-15, the record row for the
  wave brief):** the PR #9 convergence harness is consumed *by
  discipline, not by dependency*. PR #9 is OPEN and unpublished, so
  `mitred-economics` implements the harness natively
  (`src/montecarlo.rs`): streaming Welford, true antithetic pairs,
  an analytic Gaussian control variate (β frozen from the preflight
  batch), deterministic splitmix64 batch seeds, atomic checkpoints
  with manifest-identity resume validation, finite-metric
  rejection. The `prv-engine` feature remains the integration point
  for the merge; when PR #9 lands, the native harness stays the
  correctness reference and the engine takes the 100M-path
  production workload. The decision is recorded in the module docs
  and in docs/economics.md (Status).
- **Dual daf-core versions:** `mitred-graph`'s optional `daf-six`
  path dep pulls daf-core 0.3.2 (local) alongside the registry
  0.3.1. Only when the `daf-six` feature is enabled. Gate-verified
  2026-12-15: cargo resolves it (daf-crypto 0.3.2 and daf-six 0.3.2
  build from the mirror path; `cargo check -p mitred-graph --features
  daf-six` and `cargo test -p mitred-graph` green).
- **prv-* pulls thesix 0.2** alongside thesix 0.5.0 (the prv
  workspace pins the old version). Only when the `prv-engine`
  feature is enabled. The integration must verify/pin that
  dependency before relying on it. The same shape applies to the
  `daf-six` feature: it pulls theSix 0.6.1 (path, from the
  coordinator's mirror workspace; pinned `=0.6.1` in the sibling
  clone's workspace 2026-12-15 by the ONTOLOGY-INGEST wave — 0.6.0
  vanished from the live sibling and the `=0.6.0` pin broke the
  shared resolve) alongside the registry 0.5.0 — cargo resolves it,
  but anything calling into `daf_six` must not mix thesix types
  across both.
- **No `[patch.crates-io]`:** deliberately rejected — it would make
  mitred's plain `cargo check` depend on the coordinator's dirty
  in-progress code.

## economic-prv PR #9 — dependency on an OPEN PR

The convergence machinery mitred's economics needs lives on
economic-prv **PR #9, "Three-session falsifiable PRV research and
convergence harness"** (branch
`feat/prv-convergence-shock-falsification`, OPEN — not merged,
mergeable clean; 133 files / 34,932 additions / 645 deletions, 10
commits). It adds the prv-pipeline contracts, walk-forward replay
with leakage checks, the convergence harness (Welford, antithetic
pairs, control variates, atomic checkpoints/resume, deterministic
seeds), and stress factors including cyber-attack shocks — with an
explicit falsifiable-hypothesis discipline (adversarial fixture
reported `Inconclusive`, no claim the wave model works). It does NOT
contain Almgren-Chriss/BSM/FAIR-U/DCF — those stay new. **Record the
merge status with every use: the dependency is on an open PR, not
master.**

## Other dependencies

- `clap` 4 (derive), `serde` 1 (derive), `serde_json` 1, `toml`
  0.9, `thiserror` 2, `chrono` 0.4 (default-features off, clock +
  serde) — workspace dependencies, all crates.io.
- No PQC, TLS, or Rig dependency is taken by mitred directly: those
  arrive through theDAF (`daf-crypto`, `daf-agents`, TLS in
  `daf-http`/`daf-messaging`/theSix backends). Mitred never
  reimplements them.
- Python: none. TypeScript: none. The Rust workspace is the product;
  the Python scaffold is the prototype reference (docs/prototype.md).

## Repository

- <https://github.com/RAliane-REBORN/mitred> (created by Leo
  2026-12-11; local history not yet pushed there — the remote has a
  divergent initial commit; reconciliation pending).
- License: MIT (Copyright (c) 2026 Rayan Aliane).
