# LIFT-LOG — crates lifted into canonical mitred (2026-12-30)

Destination: `~/workspace/metis/mitred/crates/<name>`
Source root: `~/workspace/metis/finish/apalis-durable-postgres-2026-12-25/wt/crates/<name>`
Method: copy (`cp -a`), source NOT moved/deleted. Content verified with `diff -rq`:
the only differences from source are the provenance headers below.

## Crates copied

Requested:
- mitred-agent (2408 LOC, incl. tests/agent_gateway.rs + tests/unhappy_path.rs)
- mitred-jobs (incl. sql/durable_queue.sql, tests/durable_postgres.rs, postgres_lane.rs, postgres_verify_quantify.rs)

Dependency closure, option (a) — also lifted as additional workspace members:
- mitred-verify (path-dep of mitred-agent and mitred-jobs; absent from canonical)
- mitred-native (path-dep of mitred-jobs; absent from canonical)
- mitred-mc (path-dep of mitred-jobs; absent from canonical)

NOT copied: mitred-quantify — canonical mitred already has its own mitred-quantify.
API compatibility checked before the lift: mitred-jobs' quantify_lane.rs uses
mitred_quantify::{Distribution, FindingQuantification} plus fields lef/lm.primary/
lm.secondary, controls[].lef_multiplier/lm_multiplier, and types LossMagnitude,
ControlEffect, InputQuality with variants Lognormal{median,sigma}, Triangular{min,mode,max},
Normal{mean,std_dev}, Point(..). Canonical mitred-quantify exposes identical types,
fields and variants (it is a superset: adds run_monte_carlo_parallel + mitred-core/rayon
deps). Compatible — no adapter or trim needed.

## Provenance notes added

- A `//! PROVENANCE (2026-12-30)` doc-comment header prepended to src/lib.rs of all
  five lifted crates, stating source path + date.
- mitred-native additionally got an HTML-comment provenance header in its README.md
  (it is the only lifted crate that had a README).

## Deviations / trims

1. mitred-agent standalone `[workspace]` table: the task brief said the source
   Cargo.toml declares its own [workspace] table to remove. In the actual fuller
   source copy there is NO [workspace] table — only header comments describing it
   as a standalone non-member. Same for mitred-verify and mitred-mc (comments only,
   no table). Nothing to remove; membership is conferred solely by the canonical
   root Cargo.toml. Header comments left as-is (historical record).
2. Canonical root Cargo.toml: added the five crates to [workspace] members and
   added [workspace.dependencies] path entries for them (canonical convention).
   The lifted crates keep their own exact pins (they do not use workspace deps),
   per brief.
3. Toolchain: canonical rust-toolchain.toml pins 1.99.0; installed toolchain is
   1.101.0. All builds run with RUSTUP_TOOLCHAIN=1.101.0; the toolchain file was
   NOT edited.
4. No code trimmed, no lanes feature-gated, no source files dropped (pending
   build results — any further deviation will be appended here).

## Test / check results

(appended as gates run)

5. mitred-agent `daf-agents` adapter lane TRIMMED (feature + wiring only, code
   retained): first cargo resolution failed workspace-wide —
   `daf-core =0.3.5` (mitred-agent optional dep; daf-agents 0.1.0 requires
   daf-core ^0.3.5) conflicts with the canonical workspace's pinned
   `daf-core =0.3.1` (via mitred-core). Cargo resolves optional deps, so the
   default-off feature still blocked every build. Changes:
   - crates/mitred-agent/Cargo.toml: removed feature `daf-agents` and optional
     deps daf-agents =0.1.0, daf-core =0.3.5, async-trait =0.1.89; explanatory
     comment left in their place.
   - crates/mitred-agent/src/lib.rs: removed `#[cfg(feature="daf-agents")] pub
     mod daf_adapter;`; comment left in its place.
   - src/daf_adapter.rs itself is RETAINED on disk, uncompiled — no code
     deleted. Restoring the adapter needs a workspace-wide daf-core bump to
     0.3.5 (separate Leo-gated decision), not a local fix.
   The default (feature-off) surface — signed gateway, allowlists, replay,
   approval, audit, ATLAS — is untouched.

5. SUPERSEDED / FINAL for mitred-agent — NOT a workspace member; standalone
   root restored. The trim in the first version of this entry (removing the
   daf-agents feature) was reverted in full: Cargo.toml and lib.rs are back
   to source-identical. Reason membership is impossible, proven by two
   consecutive workspace resolution failures:
   a) daf-core: agent's optional daf-core =0.3.5 (daf-agents 0.1.0 requires
      ^0.3.5) vs workspace-pinned daf-core =0.3.1 (mitred-core).
   b) aws-lc-rs: agent's core dep daf-crypto =0.3.5 (crates.io; the only
      published versions 0.3.4/0.3.5 both pin it) requires aws-lc-rs =1.20.0
      and thesix =0.6.2, vs the workspace's aws-lc-rs =1.19.0 (pinned by the
      local theDAF daf-crypto 0.3.2 path dep used by mitred-evidence) and
      thesix =0.5.0. Swapping agent to the local daf-crypto 0.3.2 is not
      viable: different API (SigningKeypair, no Keyring/MlDsaSuite — the
      gateway and both test files are built on the 0.3.5 Keyring surface).
      Note Leo already rejected the thesix 0.6.2 dependency divergence in
      the 2026-12-29 engineering audit, so forcing it in was not an option.
   Final state: crate copied in full (incl. daf_adapter.rs and the
   daf-agents feature), an empty [workspace] table appended to its
   Cargo.toml (restoring its designed standalone mode; the source copy had
   no actual table, only comments), root Cargo.toml lists it under
   `exclude`, and it is gated standalone via
   `cargo test --manifest-path crates/mitred-agent/Cargo.toml`.
   Making it a true member requires a workspace-wide decision: daf-core
   0.3.1→0.3.5, aws-lc-rs 1.19→1.20, thesix 0.5.0→0.6.2 coexistence/bump.

6. Environment note: first full test run failed with "No space left on
   device" — /tmp is a 512M tmpfs and the separate CARGO_TARGET_DIR=/tmp/
   lift-target filled it. Not a code failure. Target dir moved to
   ~/.cache/lift-target (home volume, 182G free); baseline check was
   stopped to free CPU on the contended host (its partial log remains at
   /tmp/baseline-check.log; it had reached the Checking phase with no
   errors recorded before the lift edits).

7. Supporting file lifted: mitred-native's tests/unhappy_path.rs does
   include_str!("../../../templates/nuclei/mitred-serve-contract.yaml"),
   i.e. it expects the template at the workspace root. Copied that single
   file from the source worktree root
   (~/workspace/metis/finish/apalis-durable-postgres-2026-12-25/wt/templates/nuclei/)
   to ~/workspace/metis/mitred/templates/nuclei/mitred-serve-contract.yaml.
   The other 8 templates in that source directory were NOT lifted (nothing
   in the lifted crates references them).
   Correction to entry 7: after copying the single template, mitred-native's
   lib test `pinned_curated_corpus_subset_coverage_is_three_of_nine` showed
   the crate pins the WHOLE curated corpus at the workspace root (expects 9
   templates in templates/nuclei/). All 9 YAMLs + README.md from the source
   worktree's templates/nuclei/ were therefore copied to
   ~/workspace/metis/mitred/templates/nuclei/. No other root-level files
   were lifted.

8. CONCURRENT LANE ACTIVITY (observed 2026-12-30 ~19:39-19:41 CET, not done
   by the lift): a sibling DAG-wiring lane wrote into the lifted crates in
   canonical — mitred-jobs/src/lib.rs gained `pub mod dag_lane;` (+ new
   src/dag_lane.rs), mitred-agent gained src/run_cycle.rs, a RunCycle tool
   definition (definitions() now returns 7), AGENT_ALLOWLIST and re-exports.
   Consequences for the lift gates:
   - mitred-agent standalone test run (compiled AFTER that wiring landed):
     14 passed / 1 failed — the failure is
     tests/agent_gateway.rs::tool_definitions_cover_pipeline_with_gates_named
     asserting definitions().len() == 6 against the new 7. The same test
     PASSES against the untouched source worktree copy (verified directly:
     1 passed). The stale expectation belongs to the wiring lane's change,
     not to the lift; the lift did not modify it.
   - Everything else in the agent suite passed against the wired code.

## Test / check results (final, 2026-12-30)

All builds: RUSTUP_TOOLCHAIN=1.101.0, sccache as configured,
CARGO_TARGET_DIR=~/.cache/lift-target.

Per-crate tests (crate scope, default features):
- mitred-verify: PASS — 81 passed, 0 failed (58 lib + 2 pipeline_compliance
  + 2 policy_gate + 1 validation_p0 + 18 verification).
- mitred-native: PASS — 93 passed, 0 failed (91 lib + 2 unhappy_path), after
  the templates/nuclei corpus lift (entry 7).
- mitred-mc: PASS — 22 passed, 0 failed.
- mitred-jobs: PASS — 27 passed, 0 failed (lib/integration; the three
  postgres test files are #![cfg(feature = "postgres")] and compile to 0
  tests under default features — the `postgres` and `gpu` features were not
  exercised). This run compiled WITH the sibling lane's dag_lane module
  present and passed.
- mitred-agent (standalone scope, NOT a workspace member — entry 5):
  14 passed / 1 failed in tests/agent_gateway.rs, 0 failed elsewhere in the
  files that ran before the failing suite stopped the run. The single
  failure is the sibling wiring lane's stale count assertion (entry 8):
  test expects definitions().len() == 6, wired code returns 7. Same test
  passes against the untouched source worktree copy (verified: 1 passed).
  NOT a lift defect; not fixed here (the wiring lane is actively editing
  that crate — tools.rs changed again at 19:44 UTC during this session).

Workspace check (workspace scope): `cargo check --workspace` ran ~45 min on
the contended host; it checked 358 units with ZERO errors, including all
four lifted member crates (mitred-verify, mitred-native, mitred-mc,
mitred-jobs) and most pre-existing members, then stalled behind a sibling
lane's concurrent cargo processes (log static from 20:06 UTC; remaining
unchecked at that point: mitred-dashboard, the mitred root binary, and the
sibling lane's new mitred-dag-receipts). No error attributable to the lift
appears in the log (~/.cache/lift-logs/workspace-check.log). The pre-lift
baseline check was stopped early per the priority adjustment (partial log
had reached Checking phase with no errors; /tmp has since been cleared by
the runtime).
