"""Python replay harness: drives the ORIGINAL quaternion_ekf.py filters
with the recorded trajectory inputs (no RNG anywhere) and emits the
Python replay reference for the Rust differential.

Filter initialisation mirrors run_trial exactly: the ESKF starts at the
recorded q_init; the Euler EKF starts from the ZYX angles extracted from
q_init's rotation matrix with run_trial's own formulas. Per step:
predict(gyro, dt) on both filters, then update_vector for each of the
two REFS with noise = vec_sd**2, then geodesic error vs recorded q_true.
"""
from __future__ import annotations

import json
import math
import sys

import numpy as np

sys.path.insert(0, "/home/hatch/workspace/metis/finish/quaternion-ekf-canonical-2026-12-26/src")
from quaternion_ekf import EulerEKF, QuaternionESKF, geodesic_deg, qmat  # noqa: E402

BASE = "/home/hatch/workspace/metis/finish/rust-port-no-python-2026-12-30/differential-ekf"


def replay_trial(trial: dict, params: dict) -> dict:
    dt = params["dt"]
    noise = params["vec_noise_variance"]
    refs = [np.array(r) for r in params["refs"]]
    bias_true = np.array(params["bias_true"])
    q_init = np.array(trial["q_init"])
    r_init = qmat(q_init)
    theta0 = math.asin(max(-1, min(1, -r_init[2, 0])))
    phi0 = math.atan2(r_init[2, 1], r_init[2, 2])
    psi0 = math.atan2(r_init[1, 0], r_init[0, 0])
    eskf = QuaternionESKF(q_init)
    eekf = EulerEKF([phi0, theta0, psi0])
    errs_q, errs_e = [], []
    for step in trial["steps"]:
        gyro = np.array(step["gyro"])
        q_true = np.array(step["q_true"])
        eskf.predict(gyro, dt)
        eekf.predict(gyro, dt)
        for r, o in zip(refs, step["obs"]):
            eskf.update_vector(r, np.array(o), noise=noise)
            eekf.update_vector(r, np.array(o), noise=noise)
        errs_q.append(geodesic_deg(eskf.q, q_true))
        errs_e.append(geodesic_deg(eekf.q, q_true))
    return {
        "seed": trial["seed"],
        "quat_rmse_deg": float(np.sqrt(np.mean(np.square(errs_q)))),
        "euler_rmse_deg": float(np.sqrt(np.mean(np.square(errs_e)))),
        "quat_max_deg": float(np.max(errs_q)),
        "euler_max_deg": float(np.max(errs_e)),
        "final_canonical_q": [float(c) for c in eskf.canonical_q],
        "eskf_bias": [float(c) for c in eskf.bias],
        "bias_err": [float(c) for c in (eskf.bias - bias_true)],
    }


def main() -> None:
    with open(f"{BASE}/trajectories.json") as f:
        data = json.load(f)
    trials = [replay_trial(t, data["params"]) for t in data["trials"]]
    out = {
        "trials": trials,
        "quat_rmse_deg_mean": float(np.mean([t["quat_rmse_deg"] for t in trials])),
        "euler_rmse_deg_mean": float(np.mean([t["euler_rmse_deg"] for t in trials])),
        "quat_diverged_trials_gt10deg": int(sum(t["quat_max_deg"] > 10 for t in trials)),
        "euler_diverged_trials_gt10deg": int(sum(t["euler_max_deg"] > 10 for t in trials)),
    }
    with open(f"{BASE}/python_replay.json", "w") as f:
        json.dump(out, f, indent=2)
    print(json.dumps({k: v for k, v in out.items() if k != "trials"}, indent=2))


if __name__ == "__main__":
    main()
