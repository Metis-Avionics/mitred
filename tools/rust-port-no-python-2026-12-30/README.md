# No-Python: Rust policy checker port + bounty enforcement as checker law — 2026-12-30

Leo's directives: (1) no Python — the pipeline machinery is Rust; (2) the
known-CVE prerequisite and Gates D/C are **policy-engine rules**, mechanically
enforced by the checker, not prose. This pack delivers the Rust policy checker
with the bounty-enforcement group implemented, differentially proven against
the Python prototype it supersedes.

## What is here

- `rust/policy-check-rs/` — full Rust port of `policy_check.py` (checker
  version string kept at `0.1.0-prototype` so reports stay comparable):
  repo scan (pot-1..pot-10), policy/complexity evidence rules (pe-1..pe-5),
  maintenance rules (mv-1..mv-4), waivers, hash-chained maintenance ledger,
  HMAC-prototype certificate issuance/refusal — plus the new be-* rules.
  Build: `cargo build --offline` (deps: serde/serde_json/toml/regex/sha2/hmac,
  all from the local registry cache). Tests: **11/11, crate scope**
  (`tests/bounty_enforcement.rs`). Clippy: 11 style warnings, 0 errors
  (collapsible-`if` suggestions; several mirror the Python structure on
  purpose for the differential).
- `spec/org-baseline.spec.toml` — spec **v1.1**: v1.0 unchanged plus the
  bounty-enforcement group and two thresholds (`be_cve_max_age_days = 30`,
  `be_gate_max_age_days = 30`). The v1.0 spec in the certification pack is
  untouched — archived certificates bind its hash; v1.1 is the promotion
  candidate (see Placement).
- `spec/SCHEMA.md` — schema doc updated alongside pot-/pe-/mv-: new
  **Bounty-enforcement rules (BE)** section with the candidate-record schema.
- `fixtures/candidate-evidence/` — eight candidate evidence fixtures
  (complete, three missing-leg, one expired, three regressions) +
  `fixtures/fixture-crate/` (minimal scanned repo for CLI runs).
- `differential/` — the differential harness (`run_differential.sh`, bash/jq)
  and its outputs: Python and Rust reports/certificates for all nine repos,
  plus the candidate-fixture reports.

## The be-* rules (mechanical, fail-closed)

A candidate is evaluated only when the evidence manifest carries a
`submission_candidate` record; otherwise be-1..be-3 are `NOT-APPLICABLE`
(they govern submissions, not repo certification — confirmed in the
differential: all nine repo reports carry them as NOT-APPLICABLE).

| Rule | Pass requires | Refusal |
|---|---|---|
| be-1 known-CVE prerequisite | `known_cve_corpus`: non-empty sources, ISO snapshot ≤ 30 days old, `records_pulled` > 0, `match_result = NO_MATCH`, no matched ids | match → **FAIL**; missing/incomplete/expired pull → **UNPROVABLE** |
| be-2 Gate D | `verdict = NON-DUPLICATE`, checked ≤ 30 days ago, complete search evidence (sources, queries, nearest_prior, difference) | DUPLICATE/UNRESOLVED → **FAIL**; missing/stale/unevidenced → **UNPROVABLE** |
| be-3 Gate C | `classification` exactly `CONFIRMED_SECURITY`, classified ≤ 30 days ago | any other recorded classification → **FAIL**; missing → **UNPROVABLE** |

Any FAIL/UNPROVABLE leg lands in the report's `blocking` set and refuses the
run — the same mechanism as a certificate refusal, with the rule named.

## Fixture results (CLI runs, `differential/candidate-reports/`)

| Fixture | be-1 | be-2 | be-3 | Blocking |
|---|---|---|---|---|
| candidate-complete | PASS | PASS | PASS | — |
| candidate-missing-cve | UNPROVABLE | PASS | PASS | be-1 |
| candidate-expired-cve (snapshot 2026-09-01) | UNPROVABLE | PASS | PASS | be-1 |
| candidate-missing-gate-d | PASS | UNPROVABLE | PASS | be-2 |
| candidate-missing-gate-c | PASS | PASS | UNPROVABLE | be-3 |
| **regression-nextjs-4329581** (duplicate of #3884838) | PASS | **FAIL** | PASS | be-2 |
| **regression-turborepo-4329599** (duplicate of #3750161) | PASS | **FAIL** | PASS | be-2 |
| **regression-directus** (engineering observation, not a security issue) | PASS | PASS | **FAIL** | be-3 |

Each regression refuses on exactly the leg matching its recorded failure
mode, and no other leg — the gates discriminate, they don't just refuse
everything. The cargo tests re-derive the same eight outcomes with
run-time-generated dates, so the proof survives the freshness windows.

## Differential proof (port (a) of the no-Python programme)

Harness: both checkers run over the recorded 9-repo evidence set, same
spec v1.1 file, same starting maintenance ledger, repos at the originally
checked commits (mitred `d439eea`, theDAF `e22f1f8` via
`finish/thedaf-major-2026-12-25`, theSix `18d4fb8` via scratch worktree,
directus-rs `0ae9b29`, theLiGI `921df35`, economic-prv `3970707`;
theMQL/seven/Metis-Avionics no clone, as in the original run).

Result: **9/9 reports identical** on the full v1.0 rule set — verdict,
blocking set, every rule status and detail string, scan counts, version,
commit, evidence hash — after excluding only `ledger_entry` (a hash over a
run-time timestamp in both implementations). **9/9 certificates identical**
on decision + all binding fields (repo, commit, version, spec hash,
evidence hash, refusal reasons), excluding `issued_utc`/`signature`/
`cert_hash`, which are timestamp-derived in both implementations.
Cross-check against the archived 2026-12-30 originals: **9/9 verdicts and
blocking sets unchanged** (all REFUSED, same reasons).

Sanctioned divergences, named: (1) the timestamp-derived fields above;
(2) be-1..be-3 exist only in the Rust checker under spec v1.1 — under the
v1.0 spec the Python checker has no such rules; (3) certificate/report
file bytes use serde_json pretty-printing (Python `json.dumps(indent=2)`
escapes non-ASCII; the Rust writer does not — all current content is
ASCII, so files are byte-identical on this evidence set, but the
guarantee claimed is field-identity, not byte-identity).

Port notes: Rust's `regex` crate has no look-around, so the Python
lookbehind patterns (assertion counting, recursion self-call) are
emulated with explicit preceding-char checks — the differential over
~9 repos' full source trees is the evidence the emulation is faithful.
Python `json.dumps(sort_keys=True)` serialisation (evidence hash, ledger
and certificate chaining) is reimplemented byte-compatibly in
`py_json_dumps`, including ensure-ASCII escaping and Python float repr
for the value shapes this checker handles (the evidence set contains no
floats — verified by grep before the run).

## Placement

- Canonical home for the checker is the certification toolchain
  (policy-complexity pack today; theDAF/mitred crates per the placement
  rules). This pack is the prototype-scope landing; promotion = copy
  `rust/policy-check-rs` + spec v1.1 into the owning repo's PR
  (lossy-labelled, no merges) — not done here, recorded as the follow-on.
- `policy_check.py` is **not deleted**: it is superseded-by-Rust as of
  this pack, with the differential above as the evidence. Deletion goes
  through the demolition process on Leo's call.

## Scope honesty

This run covers port (a) — the policy checker — plus the be-* enforcement
task. The remaining no-Python inventory and ports from the programme
brief (cycle runner/medallion wiring beyond the existing PR #76
quarantine-gate port, corpus tooling, the EKF prototype) were **not**
part of this run and are not claimed here.

---

# Follow-on run — 2026-12-30: inventory + remaining three ports

Completes the rest of the original no-Python brief. All four ports of
the programme now stand with differential evidence; the Python
originals are marked superseded in `supercession/SUPERSESSION.md`,
never deleted.

## Full Python inventory (`INVENTORY.md`)

Two independent passes reconciled: 9,168 `.py` files found, of which
7,481 are third-party/vendored (venvs, toolchain bundles, bounty-target
clones — not port targets). 1,687 programme-authored files dedupe by
SHA-256 to **363 unique canonical contents** (1,324 duplicate/copy
files — e.g. mitred security scripts in 104 identical copies each).
Canonical classification: **71 load-bearing unique files (≈30 distinct
artifacts)**, 292 one-off/superseded. `~/workspace/custom-skills/`
carries **0** `.py` (the mitred skill is Markdown only).

Port status over the load-bearing set: policy checker DONE (first run);
quarantine gate DONE via PR #76 reuse; cycle runner, corpus tools and
EKF DONE in this run (below). **Still NOT PORTED** (ranked in
INVENTORY.md): P0 the mitred security pipeline scripts
(`validate_findings.py`, `normalize_findings.py`,
`aggregate_findings.py`, `baseline_diff.py`, `sqlmap_targets.py` —
live CI machinery, the largest uncovered surface) and
`validate_polars.py` (the medallion dataset's validation verdict stays
Python); P1 `stage_policy_evidence.py`, the quarantine evaluation
harness, cross-corpus builders, `leakage.py`, `gold_lineage_validator.py`,
`power_of_ten_rust.py`; P2/P3 report rendering, ontology, calibration,
bounty enumeration and the cited benchmark harnesses. These are open
debt, named — the no-Python programme is **not** complete estate-wide.

## Port (b) — cycle runner + medallion pipeline (`rust/run-cycles-rs/`)

Full Rust runner (enumeration with artefact exclusion and vendored-data
tagging, pattern scan, git history, hash-chained bronze, HMAC receipts,
uuid5 cycle_ids) with the quarantine gate **reused by path dependency**
on the PR #76 `daf-medallion` crate — not rewritten. `to_gold` ported
faithfully as the distinct B1 substance-binding producer. Gate
field-shape check: no divergence from Python `validate_stream`.

Differential = replay on the recorded 9-repo dataset (fresh re-runs
cannot be byte-identical: wall-clock receipt timestamps, moved repos):
**silver 81/81 parsed-identical, quarantine 0/0, gold 9/9
parsed-identical, zero divergences**; bronze chain ok; receipts
**81/81** verified against the persisted cycle key; gold ⊆ silver
violations 0; cycle_id presence 81/81 and recomputation 9/9. Tests
**10/10, crate scope**. A live smoke run (fixture repo, smoke scope)
executed the full pipeline end-to-end and caught one real bug
(unbounded `/dev/urandom` read, OOM-killed; fixed and re-verified).
Named live-run-only divergences (traversal order, lossy text decoding,
JSONL key order — parsed identity claimed, not byte identity) are in
`differential-cycles/RESULTS.md`.

## Port (c) — corpus v8.1 validator/normaliser (`rust/corpus-tools-rs/`)

One crate, two subcommands (`build-v81`, `validate`), reimplementing
CPython `json.dumps` byte-compatibly. Differential verdict:
**byte-identical on every output, no divergences** — built v8.1
sha256 `856ee131…bed296` matches the recorded file and a fresh Python
build over all 325 rows; stats field-identical (provenance_normalised
35, eligible_backfilled 257, training_dict_created 3, 8 True preserved,
60 False preserved; census 317 False / 8 True). Validator reports
byte-identical to both recorded reports: v8 = 33 passing / 292 failing
(R4/R5/R6 35 each, R7 3, R8 257), v8.1 = **325/325 passing**. Tests
**10/10, crate scope**. Scope note: byte identity is proven on the
corpus's float shapes (226 one-decimal floats); the float-repr code is
unit-tested beyond them but no corpus row exercises scientific ranges.

## Port (d) — quaternion EKF (`rust/quaternion-ekf-rs/`)

Hand-rolled fixed-size matrix ops; numpy's PCG64 stream is **not**
reproducible in Rust, so the differential replays recorded
trajectories: per-step gyro + observations dumped from the Python
original (fixture sha256 recorded), replayed through both
implementations. Anchor check: the Python replay reproduces the
recorded `run.json` with **0.000e+00** deviation — fixtures are
bit-exact. Recorded claims verified in the source pack: quaternion
RMSE 0.3123° vs Euler 1.8544°, Euler diverged 7/20, quaternion 0/20.

Results over 20 trials × 600 steps: quaternion RMSE max deviation
**4.996e-16 deg**; final canonical quats agree to 1.11e-16/component;
divergence counts and diverged-trial sets **identical**. Tests
**9/9, crate scope**; replay determinism byte-identical across runs.

**Tolerance verdict — CORRECTED 2026-12-30 (Leo): per-representation
tolerances; the quaternion leg passes, and the trial-seed-7 blow-up
is the Euler comparator's gimbal-lock divergence, not a port
failure.** This paragraph originally read "PARTIAL FAILURE, stated
plainly", applying the pre-stated flat bound (per-trial RMSE within
1e-4 deg, both filters) to the Euler comparator and failing it on
trial seed 7 (Euler comparator RMSE deviation 2.026e-04 deg = 2.03×
the bound). Leo's correction — *"Should be a quaternion seed not a
Euler seed... Gimbal lock"* — is right: the seeds index the
quaternion-EKF trials (both filters consume the same seeded inputs;
the Euler filter is the comparator baseline), and on trial seed 7
the Euler comparator diverges through the +90° pitch singularity —
gimbal lock, the expected and recorded failure of the Euler
representation, and precisely what the quaternion EKF exists to
avoid (quaternion trials 0/20 diverged; quaternion RMSE max
deviation 4.996e-16 deg, ~12 orders inside the bound; diverged-trial
sets identical). The flat bound was misapplied to a comparator in
chaotic singularity divergence: perturbing the Python original's
own inputs by ±1e-13 reproduces deviations of 2.0e-04–4.2e-04 on
trial seed 7 (the Rust value sits inside that envelope) and ~1e-11
on a non-diverged control. The bound is not retroactively widened;
it is recorded as misapplied to the comparator leg. Full correction,
with the original verdict quoted for audit, in
`differential-ekf/RESULTS.md`.

Speed: Rust ESKF predict + 2 updates, release build, this sandbox
host — pooled median **2.19 µs/step** (per-run medians 1.76–6.36,
high variance on the shared host) vs the recorded Python **888
µs/step** (prototype scope, catalogue-benchmarks pack): ≈405× at the
pooled median, ~140× at the contended median — a cross-host-condition
comparison; the supported claim is two-plus orders of magnitude.

## Placement (follow-on)

Same position as port (a): these crates are the prototype-scope
landing in this pack; promotion into the owning repos' PRs
(lossy-labelled, no merges) is the recorded follow-on, not done here.
run-cycles-rs already depends on the PR #76 daf-medallion staging
copy by path, which is the correct long-term home for the runner as
well.
