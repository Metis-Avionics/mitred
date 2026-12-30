"""Extension (Lane A, 2026-12-30): residual-gated triad alignment,
fail-closed, wired into the quaternion-ESKF canonicalisation output.

The original 2026-12-26 packs named the residual gate as the safety
property ("residual above threshold -> quarantine/refuse") but only
implemented refusal for degenerate / too-few anchors. This module
implements the residual gate itself and puts it on the path that emits
canonical output from the EKF pack: if the gate refuses, NO canonical
quaternion / canonicalised vector is produced at all.

Residual definition: per-coordinate RMS residual of the anchor triads
after Procrustes alignment. Calibration on the original fixture scale
(anchor coordinates ~N(0,1), noise on both sides): honest anchors give
~sqrt(2)*sigma (0.28 @ sigma=0.2, 0.54 @ 0.4, 0.81 @ 0.6); shuffled
anchor correspondences give ~1.24. Default threshold 0.85 sits between
those bands. It is a fixture-calibrated constant, NOT a universal one:
production use must set it from the declared anchor noise.

Uses numpy and the original packs' modules (this extension is not the
stdlib-only validation script; that is validate_lane_a.py).
"""
from __future__ import annotations

import sys
from pathlib import Path

import numpy as np

_HERE = Path(__file__).resolve()
_ROT = _HERE.parents[2] / "hypercomplex-rotation-canonical-2026-12-26" / "src"
_EKF = _HERE.parents[2] / "quaternion-ekf-canonical-2026-12-26" / "src"
for _p in (_ROT, _EKF):
    sys.path.insert(0, str(_p))

from rotation_canonical import (  # noqa: E402
    TRIAD, align_triad_quaternion, quat_multiply, quat_to_matrix)
from quaternion_ekf import (  # noqa: E402
    canonical_bytes, canonicalise, qmul, run_trial)

DEFAULT_THRESH = 0.85


class AlignmentRefused(ValueError):
    """Fail-closed refusal: no canonical output may be emitted."""


def anchor_residual_rms(source_records, target_records, R7):
    """Per-coordinate RMS residual over the triad anchors after alignment."""
    diff = (np.asarray(source_records, float) @ R7.T - np.asarray(target_records, float))
    tri = diff[:, TRIAD]
    return float(np.sqrt(np.mean(tri * tri)))


def gated_triad_alignment(source_records, target_records, thresh=DEFAULT_THRESH):
    """Return (q, R7, residual) or raise AlignmentRefused.

    Refuses on: too few / degenerate anchors (from the original pack),
    or anchor residual above thresh.
    """
    source_records = np.asarray(source_records, float)
    target_records = np.asarray(target_records, float)
    q, R7 = align_triad_quaternion(source_records, target_records)
    residual = anchor_residual_rms(source_records, target_records, R7)
    if residual > thresh:
        raise AlignmentRefused(
            f"anchor residual {residual:.4f} > gate {thresh}; "
            "canonicalisation refused (fail closed)")
    return q, R7, residual


def gated_eskf_canonicalisation(seed, source_records, target_records,
                                local_vec, thresh=DEFAULT_THRESH):
    """Wire the gate into the EKF canonicalisation output.

    Runs the original pack's ESKF trial (seed), estimates the gated
    source->canonical triad alignment from the anchors, composes it with
    the ESKF's final canonical quaternion, and only then emits a
    canonicalised vector + canonical bytes. On gate refusal the
    AlignmentRefused propagates and nothing is emitted.
    """
    q_align, _R7, residual = gated_triad_alignment(
        source_records, target_records, thresh=thresh)  # raises if refused
    trial = run_trial(seed)
    q_eskf = np.asarray(trial["final_canonical_q"], float)
    q_total = qmul(q_align, q_eskf)
    canon_vec = canonicalise(np.asarray(local_vec, float), q_total)
    return {
        "residual": residual,
        "thresh": thresh,
        "q_total": [float(c) for c in q_total],
        "canonical_bytes": canonical_bytes(q_total).decode(),
        "canonical_vec": [float(c) for c in canon_vec],
        "eskf_quat_rmse_deg": trial["quat_rmse_deg"],
    }
