# PIPELINE_PARITY — mitred's CI/CD + governance vs the directus-rs pipeline

Recorded by the MITRED-PARITY agent (2026-12-15, repo @ `9b498fa`). Doctrine:
the pipelines and hooks must be **the same**, with deferred deltas **named**
rather than silent. mitred has no `xtask` (no cargo subcommand), so the
directus-rs "one declaration, every lane a projection" is materialized as
**`scripts/ci-battery.sh`**: the battery declared once; the hooks (`fast`,
`full`) and ci.yml (`gate`) are projections/line-identical mirrors of it.

Reference: `/home/mint/directus-rs/.githooks/{pre-commit,commit-msg,pre-push}`,
`xtask/src/main.rs` (`GATE_FULL` = fmt-check → clippy → test → doc → deny →
loom-compile → contract → policy), `.github/workflows/ci.yml` (`cargo xtask
ci` + loom model run), `xtask/src/lint_rayon.rs` (the rayon/async boundary
lint, `[contract.rayon_boundary]`).

## 1. The hook trio

| lane | directus-rs | mitred | verdict + reason |
|---|---|---|---|
| **pre-commit — fast lane** | `cargo xtask ci --fast` = slots 1–2 verbatim (fmt-check `cargo fmt --all -- --check`, clippy `cargo clippy --workspace --all-targets -- -D warnings`) + slot 3 (`test`) as its compilation-only form (`cargo check --workspace --all-targets`) | `bash scripts/ci-battery.sh fast` = the exact same three slots, same order, no `--locked` in the fast scope (reference parity) | **SAME** (structural: both are the compilation prefix of the full gate — one build, two scopes); the **runner is ADAPTED** (mitred has no xtask; the shared script substitutes) |
| **pre-commit — tetanus quick-greps** | inline `awk` pair over `git diff --cached --unified=0` — rule 7 (no `.unwrap()` added in `crates/` app code outside tests/ffi) + rule 1 (no `unsafe {` outside `crates/*ffi*`); comments inert; violation denied with file:line | identical rules, identical exemptions/comments-inert behavior, factored to `.githooks/lib/tetanus_quick_greps.sh` (sourced by pre-commit; also standalone-runnable so the negative cases are provable without a staged commit). One honest port fix: the new-side line counter no longer advances on deleted lines, so **mixed hunks report the true added-line number** (the reference recorder overshoots a hunk's deletions) | **SAME** rules + **ADAPTED** packaging (lib) + line-counter fix |
| **pre-commit — workflow YAML parse gate** | staged `.github/workflows/*.yml` must `yaml.safe_load` (GitHub "workflow file issue" class) | identical; adds an explicit PyYAML-presence failure (loud, cause-accurate) instead of failing on an import traceback | **SAME** behavior, **ADAPTED** diagnostics |
| **commit-msg — authorship gate** | three bans: (1) normalized pre-colon key == `coauthoredby` (theSix `[verification.attribution]` parity, key-level ban — spellings are ONE rule), (2) `generated with/by` case-insensitive incl. `-`/`_` variants, (3) robot marker U+1F916; offending **value redacted**, only line+rule reported; non-zero on match | awk byte-identical, comments adapted to the mitred foundation (theDAF + theSix per the workspace manifest doctrine) | **SAME** (identical behavior, redaction principle intact) |
| **pre-push — full gate** | `exec cargo xtask ci` (the eight-step program gate) | `exec bash scripts/ci-battery.sh full` (the eight-step battery below) | **SAME** (adapted runner; `--force` runs the same gate and is blocked by the same failure, in both) |
| **hook wiring** | `core.hooksPath .githooks` | set locally; fresh clones need `git config core.hooksPath .githooks` (repo-local config is not inherited — one-liner recorded in `scripts/README.md`) | **SAME** doctrine, mitred-side note carried |
| **self-containedness** | hooks reference `scripts/power_of_ten_rust.py` (the full battery, which lives in theDAF) | the full Power-of-Ten checker ships in-repo, byte-identical, at `.githooks/lib/power_of_ten_rust.py`; quick-greps at `.githooks/lib/tetanus_quick_greps.sh` | **ADAPTED** (mitred is self-contained: no sibling checkout needed for any hook step) |

## 2. The battery (FULL scope) — ci.yml `gate` job ≡ `scripts/ci-battery.sh full` ≡ pre-push

| # | step | directus-rs (`xtask ci`) | mitred (ci.yml `gate` ≡ `ci-battery.sh full` ≡ pre-push) | verdict + reason |
|---|---|---|---|---|
| 1 | metadata | — (not a slot; directus-rs is lock-agnostic) | `cargo metadata --locked --format-version 1` — the resolution probe: the path-dep triangle resolves `--locked` or dies loud. In BOTH ci.yml and `ci-battery.sh full`, line-identical | **ADAPTED** — mitred-only slot (sibling-triangle lock discipline); kept in the battery exactly as ci.yml runs it |
| 2 | fmt-check | `cargo fmt --all -- --check` | same command | **SAME** |
| 3 | clippy | `cargo clippy --workspace --all-targets -- -D warnings` | `cargo clippy --workspace --all-targets --locked -- -D warnings` — identical in ci.yml and `ci-battery.sh full` | **ADAPTED** — `--locked` added (mitred's lock discipline; same in hook and CI) |
| 4 | test | `cargo test --workspace` | `cargo test --workspace --locked` — identical in ci.yml and `ci-battery.sh full` | **ADAPTED** — `--locked` added |
| 5 | rustdoc | `cargo doc --no-deps --all-features` + `RUSTDOCFLAGS="-D warnings"` | `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` — identical in ci.yml and `ci-battery.sh full` | **ADAPTED** — workspace-scoped + `--locked` per mitred ci.yml |
| 6 | deny | `cargo deny check` | `cargo deny --locked check` — identical in ci.yml and `ci-battery.sh full` | **ADAPTED** — `--locked` added |
| 7 | machete | — (no machete slot) | `cargo machete` — identical in ci.yml and `ci-battery.sh full` | **SAME** (as mitred ci.yml; machete is a mitred-gate member with no directus-rs counterpart — kept, since the battery must be the ci.yml `gate` mirror) |
| 8 | contract | `cargo test -p directus-xtest --test contract` | `cargo test --locked -p mitred-matchgorithm --test validated_use_case` (the interchange/findings acceptance test) — identical in ci.yml and `ci-battery.sh full` | **ADAPTED** — the repo's own contract test in the same slot |
| 9 | loom-compile | `cargo check -p directus-xtest --features loom-tests --all-targets` (compile-only; `--loom` extends to model tests) | **DEFERRED** — see delta 1 below | **DEFERRED** |
| 10 | policy | in-process living.toml policy gate (`src/policy.rs`) | absent — and absent from mitred's ci.yml `gate` too | **N/A** — mitred carries no living.toml-style governance record; re-add as a battery slot the day mitred adopts one (not silently) |

ci.yml's remaining `gate`-job steps (the sha256 `Materialize the workspace` +
`Materialize the sibling pins` + toolchain/cache/action installs) are
**CI-environment provisioning, not battery steps**: they have no local-hook
counterpart by design (the local sibling clones exist at the same paths the
committed lock resolves; documented, not duplicated).

## 3. CI deltas checked NOW (mission B) — dead steps refused

| delta | evidence | verdict |
|---|---|---|
| **loom-compile** | `grep -ri loom` over the whole tree → the only matches are prose my own parity files add (PIPELINE_PARITY.md, the .githooks/pre-push header describing the directus-rs lane list). **Zero** `loom` in any `Cargo.toml`, any `.rs`, or `Cargo.lock` — landed **and** in-flight (live-wave dirty copies included in the scan; also zero in the worktree checkout of `9b498fa`'s committed state). No mitred crate carries loom anywhere. The same scan of the committed state is clean | **DEFERRED (delta 1)** — "deferred until a mitred crate adopts loom". Adding the step now would be a dead step. When a crate adopts loom: add to ci.yml `gate` + `ci-battery.sh full` the slot `cargo check -p <crate> --features loom-tests --all-targets` (compile-only) and note this file |
| **lint-rayon** | `grep -ri rayon` over the whole tree → exactly one landed prose mention: `docs/economics.md:294` ("Rayon deterministic execution: immutable batch results computed in parallel") — a **design note in the roadmap sense**, not a dependency. **Zero** `rayon` in any `Cargo.toml`, any `.rs` (import, `par_*` use, or path use), or `Cargo.lock` | **N/A (no rayon) (delta 2)** — the directus-rs rayon/async-boundary lint (`xtask/src/lint_rayon.rs`, `[contract.rayon_boundary]`) has nothing to scan. The economics.md note shows rayon is *planned* — re-add the lint when `rayon` actually lands in a manifest |
| **everything else** | ci.yml `gate` steps 1–8 above | **not touched** — byte-identical to the current state |

## 4. Named-declared pending deltas (silent no; each lands with its owning change)

1. **ci.yml ↔ `ci-battery.sh` cross-reference comment**: the ci.yml `gate`
   job should carry a one-line comment naming `scripts/ci-battery.sh` as the
   mirrored lane ("hook ≡ CI: same commands as scripts/ci-battery.sh full").
   Not added in this pass — the parity commit's contract stages ci.yml only
   alongside a landed `loom-compile` step, so the cross-reference lands with
   the next ci.yml edit instead. Until then the anti-drift guarantee is
   textual: `ci-battery.sh full` copies the ci.yml `gate` run lines
   verbatim (checked against `ci.yml @ 9b498fa`).
2. **loom-compile slot** — deferred per §3, delta 1.
3. **rayon-boundary lint** — N/A per §3, delta 2.
4. **policy slot** — N/A per §2, step 10.

## 5. Enforcement record

- `git config core.hooksPath .githooks` was set in this checkout (repo-local);
  fresh clones run the `scripts/README.md` one-liner.
- `pre-commit`/`pre-push`/`commit-msg` are executable; the battery script is
  not a hook itself and is executable for direct use.
- Bypass class: `--no-verify` exists as the emergency bypass in both repos;
  bypassed pushes are escalated.
