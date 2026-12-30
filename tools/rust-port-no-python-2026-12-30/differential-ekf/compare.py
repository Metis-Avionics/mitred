"""Compare Rust replay vs Python replay (and Python replay vs the
original pack's recorded evidence/run.json anchor).

Tolerance was pre-stated in RESULTS.md before the Rust replay was run:
per-trial RMSE agreement within 1e-4 deg absolute, identical divergence
counts and identical diverged-trial sets.
"""
from __future__ import annotations

import json
import math

BASE = "/home/hatch/workspace/metis/finish/rust-port-no-python-2026-12-30/differential-ekf"
RUN_JSON = "/home/hatch/workspace/metis/finish/quaternion-ekf-canonical-2026-12-26/evidence/run.json"


def main() -> None:
    py = {t["seed"]: t for t in json.load(open(f"{BASE}/python_replay.json"))["trials"]}
    rs = {t["seed"]: t for t in json.load(open(f"{BASE}/rust_replay.json"))["trials"]}
    anchor = {t["seed"]: t for t in json.load(open(RUN_JSON))["trials"]}

    print("=== anchor: Python replay vs recorded evidence/run.json ===")
    worst = 0.0
    for s in sorted(py):
        for k in ("quat_rmse_deg", "euler_rmse_deg", "quat_max_deg", "euler_max_deg"):
            worst = max(worst, abs(py[s][k] - anchor[s][k]))
    print(f"max per-trial deviation over all 4 metrics, 20 trials: {worst:.3e} deg")

    print("\n=== differential: Rust replay vs Python replay ===")
    print(f"{'seed':>4} {'d_quat_rmse':>12} {'d_euler_rmse':>12} {'d_quat_max':>12} {'d_euler_max':>12} {'d_final_q':>10}")
    max_d = {"quat_rmse_deg": 0.0, "euler_rmse_deg": 0.0, "quat_max_deg": 0.0, "euler_max_deg": 0.0}
    max_final_q = 0.0
    for s in sorted(py):
        row = {}
        for k in max_d:
            row[k] = abs(rs[s][k] - py[s][k])
            max_d[k] = max(max_d[k], row[k])
        d_q = max(abs(a - b) for a, b in zip(rs[s]["final_canonical_q"], py[s]["final_canonical_q"]))
        max_final_q = max(max_final_q, d_q)
        print(f"{s:>4} {row['quat_rmse_deg']:12.3e} {row['euler_rmse_deg']:12.3e} "
              f"{row['quat_max_deg']:12.3e} {row['euler_max_deg']:12.3e} {d_q:10.3e}")
    print("\nmax deviations (deg, except final-quat which is unitless):")
    for k, v in max_d.items():
        print(f"  {k}: {v:.3e}")
    print(f"  final_canonical_q max component deviation: {max_final_q:.3e}")

    div_py_q = {s for s in py if py[s]["quat_max_deg"] > 10}
    div_rs_q = {s for s in rs if rs[s]["quat_max_deg"] > 10}
    div_py_e = {s for s in py if py[s]["euler_max_deg"] > 10}
    div_rs_e = {s for s in rs if rs[s]["euler_max_deg"] > 10}
    print(f"\nquat diverged sets: python={sorted(div_py_q)} rust={sorted(div_rs_q)} equal={div_py_q == div_rs_q}")
    print(f"euler diverged sets: python={sorted(div_py_e)} rust={sorted(div_rs_e)} equal={div_py_e == div_rs_e}")

    tol = 1e-4
    ok_rmse = max_d["quat_rmse_deg"] <= tol and max_d["euler_rmse_deg"] <= tol
    print(f"\nTOLERANCE VERDICT (pre-stated 1e-4 deg RMSE, identical divergence): "
          f"rmse_within_tol={ok_rmse}, divergence_identical={div_py_q == div_rs_q and div_py_e == div_rs_e}")
    # worst relative deviation on euler rmse (the chaotic filter)
    worst_rel = max(abs(rs[s]["euler_rmse_deg"] - py[s]["euler_rmse_deg"]) / py[s]["euler_rmse_deg"] for s in py)
    print(f"worst relative euler RMSE deviation: {worst_rel:.3e}")
    assert math.isfinite(worst_rel)


if __name__ == "__main__":
    main()
