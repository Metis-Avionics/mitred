"""Diagnosis for the trial-seed-7 Euler comparator RMSE deviation (2.026e-04 deg).

Framing correction, 2026-12-30 (Leo): seed 7 is a *trial* seed — the
seeds index the quaternion-EKF trials, and the Euler filter is the
comparator baseline consuming the same seeded inputs. On this trial
the Euler comparator diverges through the +90° pitch singularity
(gimbal lock) — the recorded phenomenon the quaternion EKF exists to
avoid — so the deviation measures singularity round-off amplification,
not port fidelity. See the correction in differential-ekf/RESULTS.md.
(The filename retains "seed7" as a historical identifier for trial
seed 7.)

Hypothesis: the diverged Euler filter is chaotic — per-step round-off
(~1e-13 relative) is amplified exponentially during the divergence
episode, so ANY f64 implementation differing only in summation order /
inverse algorithm lands ~1e-4 deg away on this trial, while the
contracting quaternion ESKF stays at 1e-16.

Test: replay seed 7 in pure Python (original code) twice — once with the
recorded inputs, once with every input perturbed by a relative +1e-13
(the size of the Rust/Python per-step arithmetic difference). If the
Python-vs-perturbed-Python Euler RMSE deviation is the same order as
the Rust-vs-Python one, the deviation is intrinsic sensitivity of the
Euler filter on this trial, not a port defect.
"""
import json
import sys

sys.path.insert(0, "/home/hatch/workspace/metis/finish/rust-port-no-python-2026-12-30/differential-ekf")
sys.path.insert(0, "/home/hatch/workspace/metis/finish/quaternion-ekf-canonical-2026-12-26/src")
from replay_python import replay_trial  # noqa: E402

BASE = "/home/hatch/workspace/metis/finish/rust-port-no-python-2026-12-30/differential-ekf"
data = json.load(open(f"{BASE}/trajectories.json"))
params = data["params"]
trial = next(t for t in data["trials"] if t["seed"] == 7)

base = replay_trial(trial, params)

perturbed = json.loads(json.dumps(trial))  # deep copy
for step in perturbed["steps"]:
    step["gyro"] = [g * (1.0 + 1e-13) for g in step["gyro"]]
    step["obs"] = [[c * (1.0 + 1e-13) for c in o] for o in step["obs"]]
pert = replay_trial(perturbed, params)

print(f"seed 7 unperturbed: quat_rmse={base['quat_rmse_deg']:.17g} euler_rmse={base['euler_rmse_deg']:.17g}")
print(f"seed 7 perturbed  : quat_rmse={pert['quat_rmse_deg']:.17g} euler_rmse={pert['euler_rmse_deg']:.17g}")
print(f"python-vs-python(+1e-13) deviations: "
      f"d_quat_rmse={abs(pert['quat_rmse_deg'] - base['quat_rmse_deg']):.3e} deg, "
      f"d_euler_rmse={abs(pert['euler_rmse_deg'] - base['euler_rmse_deg']):.3e} deg")
print("rust-vs-python deviations (from compare.py): d_quat_rmse=1.665e-16 deg, d_euler_rmse=2.026e-04 deg")
