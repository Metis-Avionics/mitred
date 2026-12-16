# Dependencies — what mitred builds on, what is pending

## Foundation (registry-pinned, verified 2026-12-16)

Every foundation row is an exact crates.io version — the path-dep
sibling triangle (`../../../theDAF/...`, `/home/mint/theSix`) is dead;
resolution is index-only. The 2026-12-16 flip paired thesix `=0.6.2`
with daf-core `=0.3.5` deliberately: the 0.3.4 index rows of daf-core
and daf-crypto still pin `thesix =0.6.1`, so `=0.6.2` + `=0.3.4` cannot
resolve together — daf-core 0.3.5 (the theDAF heal band) is the first
index row whose six pin matches. `daf-six =0.3.4` carries no normal
thesix row (its thesix half is dev-only), so it sits beside the `=0.6.2`
pin cleanly.

| Crate | Version | Source | Used by |
|---|---|---|---|
| `thesix` | `=0.6.2` | crates.io | `mitred-graph` (L5 Oxigraph/HelixDB tiers), `mitred-core` (via daf-core) |
| `daf-core` | `=0.3.5` | crates.io | `mitred-core` (`Actor` = `daf_core::generic::Subject`) |
| `daf-application` | `=0.3.4` | crates.io (2026-12-16 tail band) | `mitred-graph` (DataAccess for the store wiring) |
| `daf-six` | `=0.3.4` | crates.io (optional, feature-off by default) | `mitred-graph` L5 store wiring behind the `daf-six` feature |

Exact pins, per the project rule for crypto/framework versions: the
wrapper's semantics follow the pinned upstream, not a range.
Versions were verified on crates.io before pinning — do not guess a
version, and do not bump without recording why.

## Pending — clearly marked, not yet resolvable

| Crate | Status | What unblocks it | How mitred copes today |
|---|---|---|---|
| `daf-six` | **PUBLISHED 2026-12-15 16:21 — mitred consumes it from the registry** (`=0.3.4`, optional row in `mitred-graph`, source flipped from the path dep by the 2026-12-16 pins flip) | Nothing — served | Optional registry row `daf-six = "=0.3.4"` behind the `daf-six` feature (default off) in `mitred-graph`; the E1 path-dep sibling triangle is dead |
| `daf-crypto` | Published 2026-12-15 16:00 (v0.3.4; the 2026-12-16 heal band re-publishes it as 0.3.5 with the `thesix =0.6.2` index row) | Nothing for the 0.6.2 pairing — **0.3.5 on the index (2026-12-16 01:0x)** | No mitred use yet; encrypted-tier work lands on it; mitred's daf-core `=0.3.5` resolves it transitively |
| `daf-agents` | **PUBLISHED 2026-12-16 01:5x–02:1x, v0.1.0 on the index** (rig `=0.48.0-rc.2`, tools over DataAccess only — the last queue row was served by the live timer) | Nothing — the platform line is SERVED end to end | Stub traits; no mitred row yet: a dead dependency row would violate machete's used-dependency discipline, so the native-agentic **integration** (not the pin) is the follow-up wave — **ESCALATION (PINS):** open the agentic lane to design which surface consumes `daf_agents` (the row then lands beside the daf-* pins as an exact registry version) |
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
- **Dual daf-core versions — DEAD (2026-12-16):** the `daf-six` path
  dep is gone (registry `=0.3.4` optional row), and the registry
  daf-six 0.3.4 / daf-core 0.3.5 pair resolves ONE daf-core. The
  dual-version graph mitred tolerated on 2026-12-15 (local daf-core
  0.3.2 beside registry 0.3.1, E1) cannot recur in a registry-only
  manifest: two exact daf-core pins in one graph is a cargo error, not
  a wart.
- **prv-* pulls thesix 0.2** alongside thesix 0.6.2 (the prv
  workspace pins the old version). Only when the `prv-engine`
  feature is enabled. The integration must verify/pin that
  dependency before relying on it. (The `daf-six`-feature leg of
  this wart — theSix 0.6.1 path beside registry 0.5.0 — died with
  the 2026-12-16 pins flip: daf-six's six half is dev-only and the
  daf rows carry no normal thesix pin against the workspace's
  `=0.6.2`.)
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
