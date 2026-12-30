"""Second-stage diagnosis for the trial-seed-7 Euler comparator RMSE deviation.

Framing correction, 2026-12-30 (Leo): the seeds are *trial* seeds —
they index the quaternion-EKF trials, and the Euler filter is the
comparator baseline consuming the same seeded inputs. Its divergence
on these trials is gimbal lock (the trajectory sweeps pitch through
+90°), the recorded phenomenon the quaternion EKF exists to avoid.
See the correction in differential-ekf/RESULTS.md. (The filename
retains "seed7" as a historical identifier for trial seed 7.)

A uniform +1e-13 perturbation is a *correlated* kick; the Rust/Python
arithmetic difference is better modelled as *independent* per-value
round-off. This script perturbs every recorded input of a trial by an
independent random-sign relative 1e-13 (numpy rng, diagnostic only),
5 draws each, for: trial seed 7 (Euler comparator diverged — gimbal
lock, Rust deviation 2.026e-04), trial seed 12 (Euler comparator
diverged — gimbal lock, Rust deviation 6.071e-06) and trial seed 2
(Euler comparator did not diverge, Rust deviation 9.047e-11) as
control. If the diverged trials show Python-vs-Python sensitivity of
the same order as the Rust deviation while the control trial does
not, the deviation is intrinsic chaotic amplification in the
diverged Euler comparator near the singularity.
"""
import json
import sys

import numpy as np

sys.path.insert(0, "/home/hatch/workspace/metis/finish/rust-port-no-python-2026-12-30/differential-ekf")
sys.path.insert(0, "/home/hatch/workspace/metis/finish/quaternion-ekf-canonical-2026-12-26/src")
from replay_python import replay_trial  # noqa: E402

BASE = "/home/hatch/workspace/metis/finish/rust-port-no-python-2026-12-30/differential-ekf"
data = json.load(open(f"{BASE}/trajectories.json"))
params = data["params"]

for seed, rust_dev in ((7, 2.026e-04), (12, 6.071e-06), (2, 9.047e-11)):
    trial = next(t for t in data["trials"] if t["seed"] == seed)
    base = replay_trial(trial, params)
    devs = []
    for draw in range(5):
        rng = np.random.default_rng(1000 + draw)
        pert = json.loads(json.dumps(trial))
        for step in pert["steps"]:
            step["gyro"] = [g * (1.0 + rng.choice([-1.0, 1.0]) * 1e-13) for g in step["gyro"]]
            step["obs"] = [[c * (1.0 + rng.choice([-1.0, 1.0]) * 1e-13) for c in o] for o in step["obs"]]
        p = replay_trial(pert, params)
        devs.append(abs(p["euler_rmse_deg"] - base["euler_rmse_deg"]))
    print(f"seed {seed:>2}: python-vs-python random ±1e-13 euler RMSE deviations (deg): "
          f"{['%.3e' % d for d in devs]}  | rust-vs-python: {rust_dev:.3e}")
