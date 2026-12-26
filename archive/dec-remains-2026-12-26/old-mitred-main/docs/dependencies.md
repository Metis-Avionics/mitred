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

## Screenshot evidence (pinned, verified 2026-12-11)

| Crate | Version | Source | Used by |
|---|---|---|---|
| `chromiumoxide` | `=0.9.1` | crates.io | `mitred-proof` Chromium driver (pure-Rust CDP client; updated 2026-02-25, 6.6M downloads) |
| `png` | `=0.18` | crates.io | `mitred-proof` differential pixel comparison (decode only) |
| `base64` | `=0.23` | crates.io | `mitred-proof` Ladybird WebDriver screenshot decode |
| `sha2` | `=0.11` | crates.io | `mitred-proof` artifact hashing (aligned with `mitred-evidence`, so the lockfile holds one sha2 major) |
| `hex` | `=0.4` | crates.io | `mitred-proof` hash encoding |
| `tokio` | `=1` | crates.io | `mitred-proof` driver runtimes (multi-thread for Chromium, current-thread for Ladybird) + `mitred` binary (differential CLI, feature-gated) |
| `futures` | `=0.3` | crates.io | `mitred-proof` chromiumoxide handler loop |

Driver choice, verified on crates.io 2026-12-11: the `playwright`
crate is STALE (max 0.0.20, last updated 2022-08-20) — do NOT
depend on it. `chromiumoxide` 0.9.1 is the maintained Rust-native
driver; `headless_chrome` 1.0.22 and `thirtyfour` 0.38.3 are the
maintained alternatives if it ever goes stale. Playwright CLI
(Node) is a documented cross-browser fallback only — never a hard
dependency. Ladybird is driven over its W3C WebDriver server
(plain HTTP, no CDP); see docs/screenshots.md. Full rationale in
docs/screenshots.md.

## Pending — clearly marked, not yet resolvable

| Crate | Status | What unblocks it | How mitred copes today |
|---|---|---|---|
| `daf-six` | Exists locally, unpublished | theDAF coordinator publishes it (branch `feat/native-thesix-hierarchy`, now `feat/daf-security-hardening`) | Optional path dep `../../../theDAF/crates/daf-six` v0.3.2 behind the `daf-six` feature (default off) in `mitred-graph`; plain `cargo check` never touches it |
| `daf-crypto` | Does not exist yet | theDAF coordinator builds it (ML-KEM/ML-DSA, encrypted tiers) | Stub traits; encrypted-tier work waits on it |
| `daf-agents` | Does not exist yet | theDAF coordinator builds it (Rig, tools over DataAccess only) | Stub traits; agentic work waits on it |
| `prv-*` (`prv-core`, `prv-filter`, `prv-monte-carlo`, `prv-policy`, `prv-evaluation`, `prv-optimizer`) | Published (`=0.2.1`, `prv-evaluation =0.2.2`) | Nothing — but the convergence harness mitred needs lives on economic-prv PR #9 (OPEN, not merged) | Optional `prv-engine` feature (default off) in `mitred-economics`; the PR-branch work is documented, not depended on, until merged |
| BetterAuth.rs / `even_better_auth` | Optional daf-http integrations, in progress | Coordinator lands them | Not a mitred dependency; mitred consumes theDAF's auth, it does not implement its own |

### Known warts (recorded, not hidden)

- **Dual daf-core versions:** `mitred-graph`'s optional `daf-six`
  path dep pulls daf-core 0.3.2 (local) alongside the registry
  0.3.1. Only when the `daf-six` feature is enabled.
- **prv-* pulls thesix 0.2** alongside thesix 0.5.0 (the prv
  workspace pins the old version). Only when the `prv-engine`
  feature is enabled. The integration must verify/pin that
  dependency before relying on it.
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
