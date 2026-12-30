# Supersession register — Python originals superseded by Rust ports

Every Python original below is **marked superseded, never deleted**
(Leo's rule; deletion goes through the demolition process on his call).
Each entry names the Rust successor and the differential evidence that
justifies the supersession. A port without differential evidence does
not appear here.

| Python original | Rust successor | Differential evidence |
|---|---|---|
| `policy-complexity-poweroften-release-2026-12-30/src/policy_check.py` (+ lane copies) | `rust/policy-check-rs/` (this pack) | 9/9 repo reports + 9/9 certificates field-identical; be-* fixture set 8/8 (see pack README, first run) |
| `build-list-execution-2026-12-30/lane1-medallion/src/run_cycles.py` | `rust/run-cycles-rs/` (this pack) | Replay on the recorded 9-repo dataset: silver 81/81 parsed-identical, quarantine 0/0, gold 9/9 parsed-identical; receipts 81/81 verified against the persisted key; bronze chain ok (`differential-cycles/RESULTS.md`) |
| `build-list-execution-2026-12-30/lane1-medallion/src/medallion_quarantine.py` (gate v2) | `daf-medallion` crate, PR #76 (`crates/daf-medallion/src/quarantine.rs`), reused by path dependency from run-cycles-rs | Gate port proven in the medallion-quarantine reinvestigation + PR #76 (17/17 named tests, crate scope); replay above re-confirms field-identical silver output |
| `build-list-execution-2026-12-30/lane3-corpus/src/build_v81.py` | `rust/corpus-tools-rs/` (`build-v81`) | Byte-identical output on the 325-row corpus: v8.1 sha256 `856ee131…bed296` matches the recorded file and a fresh Python build (`differential-corpus/RESULTS.md`) |
| `build-list-execution-2026-12-30/lane3-corpus/src/validate_corpus.py` | `rust/corpus-tools-rs/` (`validate`) | Reports byte-identical to both recorded reports (v8 and v8.1) and to fresh Python runs; v8.1 = 325/325 passing (`differential-corpus/RESULTS.md`) |
| `quaternion-ekf-canonical-2026-12-26/src/quaternion_ekf.py` | `rust/quaternion-ekf-rs/` (this pack) | Recorded-trajectory replay, 20 trials × 600 steps: quaternion RMSE max deviation 4.996e-16 deg; divergence counts and sets identical (Euler comparator diverged on 7/20 trial seeds, quaternion 0/20). **Framing corrected 2026-12-30 (Leo):** the trial-seed-7 deviation (Euler comparator RMSE 2.026e-04 deg vs the pre-stated flat 1e-4 bound) is the Euler comparator's gimbal-lock divergence through the +90° pitch singularity — the recorded phenomenon the quaternion EKF exists to avoid — not a port tolerance failure; under per-representation tolerances the quaternion leg passes (~12 orders inside bound) and the comparator's diverged-trial deviations sit inside the Python original's own ±1e-13 perturbation envelope (2.0e-04–4.2e-04). The original "PARTIAL FAILURE" verdict is preserved, quoted and superseded in `differential-ekf/RESULTS.md` |

Not superseded (still Python, still load-bearing): everything in
`INVENTORY.md` §NOT PORTED — headed by the mitred security pipeline
scripts, `validate_polars.py`, `stage_policy_evidence.py`, the
quarantine evaluation harness, and the cross-corpus builders.
