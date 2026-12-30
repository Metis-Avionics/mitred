"""Python-side catalogue benches (2026-12-30): quaternion alignment,
quaternion EKF step, medallion quarantine gate throughput.
Same-session, median-of-repeats, sandbox host. JSON lines out."""
import json
import sys
import time
from pathlib import Path

import numpy as np

FIN = Path.home() / "workspace/metis/finish"
sys.path.insert(0, str(FIN / "hypercomplex-rotation-canonical-2026-12-26/src"))
sys.path.insert(0, str(FIN / "quaternion-ekf-canonical-2026-12-26/src"))
sys.path.insert(0, str(FIN / "build-list-execution-2026-12-30/lane1-medallion/src"))

from rotation_canonical import align_triad_quaternion, euler_xyz_to_matrix  # noqa: E402
from quaternion_ekf import QuaternionESKF  # noqa: E402
from medallion_quarantine import validate_stream  # noqa: E402


def emit(bench, per_op_ns, iters, note):
    print(json.dumps({"bench": bench, "per_op_ns": per_op_ns,
                      "per_op_us": per_op_ns / 1000.0, "iters": iters, "note": note}))


def bench(name, iters, repeats, fn, note):
    samples = []
    for _ in range(repeats):
        t = time.perf_counter()
        fn(iters)
        samples.append((time.perf_counter() - t) * 1e9 / iters)
    samples.sort()
    emit(name, samples[len(samples) // 2], iters, note)


# --- Quaternion triad alignment at N=2000 (the research pack's scale) ---
rng = np.random.default_rng(7)
src = rng.normal(size=(2000, 7))
R = euler_xyz_to_matrix(0.3, -0.2, 0.5)
tgt = src.copy()
tgt[:, [0, 1, 2]] = src[:, [0, 1, 2]] @ R.T
bench("quat_align_triad_N2000", 20, 5,
      lambda n: [align_triad_quaternion(src, tgt) for _ in range(n)],
      "align_triad_quaternion per call, N=2000 records, 7-dim, triad=3")

# --- Quaternion EKF step (predict + vector update) ---
def ekf_steps(n):
    ekf = QuaternionESKF([1.0, 0.0, 0.0, 0.0])
    gyro = np.array([0.01, 0.02, 0.005])
    ref = np.array([0.0, 0.0, -1.0])
    obs = np.array([0.0, 0.0, -1.0])
    for _ in range(n):
        ekf.predict(gyro, 0.02)
        ekf.update_vector(ref, obs)

bench("quat_ekf_step_predict_update", 2000, 5, ekf_steps,
      "QuaternionESKF predict+update_vector per step, numpy prototype")

# --- Medallion quarantine gate v2 throughput ---
ds = FIN / "mitred-cycles-medallion-polars-2026-12-29/dataset"
bronze = [json.loads(l) for l in (ds / "bronze.jsonl").read_text().splitlines() if l.strip()]
receipts = [json.loads(l) for l in (ds / "receipts.jsonl").read_text().splitlines() if l.strip()]
out = validate_stream(bronze, receipts)
emit("quarantine_gate_real81_outcome", 0.0, len(bronze),
     f"silver={len(out['silver'])} quarantine={len(out['quarantine'])} on archived 81-record set (receipts UNVERIFIABLE, ephemeral key — timing only)")
bench("quarantine_gate_per_record_81", 5, 5,
      lambda n: [validate_stream(bronze, receipts) for _ in range(n)],
      "validate_stream per CALL on 81 records (divide by 81 for per-record)")
# Throughput-only replicated stream (chain breaks by construction; cost
# per record is what is measured, not the verdict).
big = bronze * 20
bench("quarantine_gate_per_call_1620_replicated", 2, 3,
      lambda n: [validate_stream(big, receipts) for _ in range(n)],
      "validate_stream per CALL on 1620 replicated records, throughput only")
