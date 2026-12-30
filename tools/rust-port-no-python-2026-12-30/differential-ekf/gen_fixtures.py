"""Fixture generator for the quaternion-EKF Rust-port differential.

FIXTURE TOOL ONLY — not pipeline machinery. It exists because numpy's
PCG64 stream (and its ziggurat normal sampler) cannot be reproduced in
Rust without reimplementing both, so instead of faking seed-equivalence
we record the actual per-step inputs the original Python filter consumed
and replay those identical inputs in both languages.

For seeds 0..19, with the original run_trial parameters verbatim
(seconds=12.0, dt=0.02, gyro_sd=0.01, vec_sd=0.01,
bias_true=[0.01, -0.008, 0.006]), this reproduces run_trial's exact RNG
draw order (per step: gyro noise (3), obs for REFS[0] (3), obs for
REFS[1] (3)) and dumps, per step:
  gyro   -- the gyro measurement fed to both filters (3 floats)
  obs    -- the two vector observations fed to both filters (2 x 3 floats)
  q_true -- the true orientation AFTER this step's advance (4 floats)
plus per trial: q_init (the shared perturbed initial orientation both
filters start from, derived exactly as run_trial derives it).

Floats are written by json.dump, which uses repr() shortest round-trip
formatting: every f64 is recovered bit-exactly by any conforming JSON
parser (Python json, serde_json).
"""
from __future__ import annotations

import json
import sys

import numpy as np

sys.path.insert(0, "/home/hatch/workspace/metis/finish/quaternion-ekf-canonical-2026-12-26/src")
from quaternion_ekf import REFS, qconj, qexp, qlog, qmat, qmul, qnorm, true_quat  # noqa: E402

SECONDS = 12.0
DT = 0.02
GYRO_SD = 0.01
VEC_SD = 0.01
BIAS_TRUE = np.array([0.01, -0.008, 0.006])
SEEDS = list(range(20))


def gen_trial(seed: int) -> dict:
    rng = np.random.default_rng(seed)
    steps = int(SECONDS / DT)
    q_true = true_quat(0.0)
    q_init = qnorm(qmul(q_true, qexp(np.array([0.05, -0.04, 0.03]))))
    rec_steps = []
    for k in range(steps):
        t = k * DT
        q_next = true_quat(t + DT)
        w = qlog(qmul(qconj(q_true), q_next)) / DT  # exact body rate
        gyro = w + BIAS_TRUE + rng.normal(0, GYRO_SD, 3)
        q_true = q_next
        obs = [qmat(q_true).T @ r + rng.normal(0, VEC_SD, 3) for r in REFS]
        rec_steps.append({
            "gyro": [float(c) for c in gyro],
            "obs": [[float(c) for c in o] for o in obs],
            "q_true": [float(c) for c in q_true],
        })
    return {"seed": seed, "q_init": [float(c) for c in q_init], "steps": rec_steps}


def main() -> None:
    out = {
        "params": {
            "seconds": SECONDS, "dt": DT, "gyro_sd": GYRO_SD, "vec_sd": VEC_SD,
            "bias_true": [float(c) for c in BIAS_TRUE],
            "refs": [[float(c) for c in r] for r in REFS],
            "vec_noise_variance": VEC_SD ** 2,
            "source": "quaternion_ekf.py run_trial draw order, seeds 0..19",
        },
        "trials": [gen_trial(s) for s in SEEDS],
    }
    path = "/home/hatch/workspace/metis/finish/rust-port-no-python-2026-12-30/differential-ekf/trajectories.json"
    with open(path, "w") as f:
        json.dump(out, f)
    print(f"wrote {path}: {len(out['trials'])} trials x {len(out['trials'][0]['steps'])} steps")


if __name__ == "__main__":
    main()
