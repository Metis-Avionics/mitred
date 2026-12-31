# Item 2 — Fat-LTO speed profile installer, applied to theSix

**Lane C, build-queue sub-item 2. Status: DONE (installer built, applied
to a named theSix copy, idempotence proven, bench + scoped gate run).
Nothing pushed — coordinator pushes.**

Toolchain used: rustc/cargo **1.101.0** (verified in this sandbox:
`rustc 1.101.0 (4fe83d837 2026-12-22)`), edition 2024.

## Target tree

- Copy worked on: `~/workspace/metis/theSix-lto-installer-2026-12-30/`
  — a full copy of `~/workspace/metis/theSix/`, branch
  `unhappy-path/thesix-2026-12-19` @ `a6b30a0`. The original tree was
  not touched. (Pre-existing dirty files in the copy, not mine:
  `README.md`, `theSix.toml`.)
- Only file changed by the installer: `Cargo.toml`.

## 1. The fixture profile (recovered, not invented)

Source: `~/workspace/metis/finish/fat-lto-speed-2026-12-26/fixture/Cargo.toml`
(cross-checked against
`~/workspace/metis/finish/fat-lto-ghcr-2026-12-25/cargo-profile-dist.toml`
— identical settings). The 2026-12-26 fixture verdict: size profile
(`opt-level = "z"`) was ~18% slower for ~3.3% fewer bytes; the
speed profile below won. `panic` stays unwind — abort was measured
separately in the fixture and is never smuggled in.

```toml
[profile.dist]
inherits = "release"
lto = "fat"
codegen-units = 1
strip = "symbols"
opt-level = 3
debug = false
incremental = false
```

## 2. Installer

- Source: `~/workspace/metis/finish/build-queue-attest-lto-cache-2026-12-30/installer/install-dist-profile.rs`
- Built binary: `~/workspace/metis/finish/build-queue-attest-lto-cache-2026-12-30/installer/install-dist-profile`
  (`rustc -O`, single file, no dependencies, no Python — this
  supersedes the 2026-12-26 Python macro `apply-dist-profile.py` in
  the fat-lto-speed pack, per Leo's no-Python rule of 2026-12-30).
- Behaviour: appends the canonical block (with header comment) when
  `[profile.dist]` is absent; replaces the body of an existing
  `[profile.dist]` with the canonical keys (comments above the
  section header are preserved); never touches `[profile.release]`
  (thin LTO stays the day-to-day default; `dist` inherits from it);
  `--check` mode reports WOULD CHANGE without writing.
- Sanity checks before theSix: fixture `Cargo.toml` → no-op
  (already canonical); bare manifest → append, then no-op on rerun.

## 3. Run on theSix — diff vs the manual exception

theSix carried a hand-maintained `[profile.dist]` (the "manual
exception"): `inherits = "release"`, `lto = "fat"`,
`codegen-units = 1`, `debug = 0` — and nothing else.

**Verdict: the installer deliberately SUPERSEDES the manual
exception.** It converges on the two load-bearing settings (fat LTO,
codegen-units 1) but the manual block was missing three fixture
settings: `strip = "symbols"` (the published-artifact guarantee —
no separate strip step to forget), `opt-level = 3` (was only
implicitly inherited), and `incremental = false`. `debug = 0` is
rewritten to the fixture's spelling `debug = false` (same value to
Cargo). Diff of run 1 (`git diff Cargo.toml` in the copy):

```diff
@@ -279,4 +279,7 @@ codegen-units = 1
 inherits = "release"
 lto = "fat"
 codegen-units = 1
-debug = 0
+strip = "symbols"
+opt-level = 3
+debug = false
+incremental = false
```

(4 insertions, 1 deletion; the comment block above `[profile.dist]`
in theSix's Cargo.toml is preserved unchanged.)

## 4. Idempotence evidence

- Before run 1: `Cargo.toml` sha256
  `393c53c27539c3c00188ec804fef46ff450a3335632d84297c228730280a5d56`
- Run 1: `installed canonical [profile.dist] (fat LTO, speed-first)`
- After run 1: sha256
  `9c3277b2ce1cc7292da49e6476025a6e90665a0c23b210de0180d2757f7c3510`
- Run 2: `already canonical [profile.dist] — no-op`; sha256 after
  run 2 identical:
  `9c3277b2ce1cc7292da49e6476025a6e90665a0c23b210de0180d2757f7c3510`
- **Second run is a byte-identical no-op. Idempotence proven.**

## 5. Before/after bench

Scope label: theSix's own Criterion bench (`benches/cache_operations.rs`)
was **not** used — it compiles the full dev-dependency set (incl.
polars) and timed out at 2,900 s in a prior sandbox attempt.
**The full Criterion bench remains owed.**

Named alternative used: a standalone harness binary
(built in `/tmp/lto-bench`; source preserved in
`bench-harness/` beside this file)
that mirrors `cache_operations.rs`'s manager construction and its
uncontended set+get workload — thesix lib via path dep, **default
features only**, L0–L5 stub tiers, 20,000 set+get pairs after 1,000
warmup pairs, self-timed, 10 process runs per variant (2 batches of
5). Checksums identical across all runs and variants (100000 —
determinism gate). Host heavily contended during measurement
(load average 12.63 on a shared-CPU sandbox), so runtime figures
carry wide spread and no runtime delta is claimed from them.

| Variant | Profile | Median of 10 runs | Binary size |
|---|---|---|---|
| rel | theSix `[profile.release]` (thin LTO, cg1, debug 0) | 223.2 ms | 867,424 B |
| dist-before | manual `[profile.dist]` exception (fat, cg1, debug 0) | 284.5 ms | 784,176 B |
| dist-after | canonical installed `[profile.dist]` (fat, cg1, strip, opt 3) | 247.7 ms | **616,544 B** |

Reading:

- Runtime: rel / dist-before / dist-after are indistinguishable
  under this contention (batch medians overlap; per-batch medians
  were rel 201.0, before 290.0, after 223.1 ms). This matches the
  fixture's own finding (fat-speed ≈ thin on runtime). Before vs
  after differ only in strip/explicitness settings, so runtime
  equivalence is expected by construction.
- Size is the hard delta: installed profile is **−21.4% vs the
  manual exception** (616,544 vs 784,176 B) and −28.9% vs the thin
  release binary — that is the `strip = "symbols"` the manual
  exception was missing.
- The installed profile also builds the real crate:
  `cargo build --profile dist --lib` in the copy finished in
  2m 19s, `target/dist/libthesix.rlib` = 1,956,416 B.
- One transient: the first `dist-after` harness build failed inside
  sccache (`failed to parse process output` on a thiserror compile);
  a plain retry succeeded (3m 50s). Recorded as a sandbox/sccache
  flake, not a profile defect.

## 6. Gate after install (scope labelled exactly)

- Attempted full gate: `cargo test --workspace --all-features` in
  the copy — killed by SIGTERM at ~35 min under host contention
  with no result lines captured. **Full workspace all-features gate
  remains owed.**
- Completed gate (fallback, exact scope): `cargo test -p xtask -p testkit`
  — **workspace-member crates xtask + testkit only, default
  features**: **37 passed / 0 failed / 1 ignored**
  (xtask 33 passed + 1 ignored doc-test line; testkit 4 passed).
  This is a member-crate scope result, NOT a workspace result.
- The profile change itself cannot affect test-profile codegen
  (`[profile.dist]` is only used by `--profile dist` builds), and
  the dist lib build above proves the installed profile parses and
  compiles the crate.

## 7. Follow-on applications — NOT applied

The installer is ready to run per repo, but per instructions it was
**not** run on any other repo. Follow-on list:

- theDAF (`~/workspace/metis/theDAF/`)
- mitred (`~/workspace/metis/mitred/`)
- directus-rs (finish-tree under `~/workspace/metis/finish/directus-rs/`)
- theLiGI (finish-tree under `~/workspace/metis/finish/theLiGI/`)
- economic-prv (`~/workspace/metis/economic-prv/`)

Each needs its own run + diff review: repos with an existing
hand-maintained `[profile.dist]` will be superseded the same way
theSix's was, and any repo whose `[profile.release]` differs from
the fixture's thin-LTO baseline should be checked before install
(the installer does not touch `release`).

## Files

- This section: `~/workspace/metis/finish/build-queue-attest-lto-cache-2026-12-30/item2-fat-lto-installer.md`
- Installer source + binary: `~/workspace/metis/finish/build-queue-attest-lto-cache-2026-12-30/installer/`
- Modified tree (uncommitted, not pushed):
  `~/workspace/metis/theSix-lto-installer-2026-12-30/` — `Cargo.toml`
  only, on branch `unhappy-path/thesix-2026-12-19` @ `a6b30a0`.

**Owed:** full Criterion bench on theSix; full workspace
all-features test gate on the copy; per-repo follow-on installs
above (coordinator/Leo to schedule).
