# Lane A — quaternion frame alignment / quaternion EKF / octonion best-framing: validation + extension — 2026-12-30

Local only. Nothing pushed, merged or published.
Work dir: `~/workspace/metis/finish/research-validate-extend-2026-12-30/lane-a-quaternion-ekf/`

Files: `validate_lane_a.py` (new validation, **stdlib only**, independent
re-implementation), `validation_results.json` (+ `validation_stdout.json`,
`validation_stderr.txt`), `gated_alignment.py` (extension, numpy, built on
the original packs), `test_gated_alignment.py` (extension tests).

## 1. Replication of the original packs (exact, scope-labelled)

| Pack | Runner | Result |
|---|---|---|
| hypercomplex-rotation-canonical-2026-12-26 | `python3 -m unittest discover tests` | **13/13 passed, prototype-package scope** |
| quaternion-ekf-canonical-2026-12-26 | pytest absent in sandbox; direct function runner over `tests/test_quaternion_ekf.py` (same method the pack's own `evidence/tests.txt` records) | **8/8 passed, prototype-package scope** |
| octonion-canonical-data-2026-12-26 | `python3 -m unittest discover tests` | **10/10 passed, prototype-package scope** |

Headline benchmark replication (hypercomplex pack `examples/benchmark.py`,
run in a `/tmp` copy so original evidence was not overwritten): at
k=3, σ=0.2 — quaternion triad RMSE **0.1453**, MRR **0.9929** vs plain
RMSE **1.0149**, MRR **0.1825**. Claimed: 0.145 / 0.993 vs 1.015 / 0.183.
**Matches.** Euler Jacobian condition at pitch 89.9° reproduced at 1145.92;
at exactly 90° the finite-difference condition is 4.1×10¹⁰ (claimed
"singular" — consistent).

The EKF pack's headline (0.31° vs Euler 1.85°, 20 seeds, 12 s, dt=0.02,
numpy) was **not** re-run as a standalone benchmark (its `__main__` would
overwrite its own evidence); it is covered indirectly by the passing
`test_eskf_beats_euler_near_gimbal` (benchmark, 10 seeds) and directly by
the independent re-implementation in §2b, which lands close (0.37° mean)
under harsher conditions. No discrepancy in direction or order of magnitude.

## 2. New strengthened validation (`validate_lane_a.py`, stdlib only)

Independent pure-Python re-implementation (Horn quaternion Procrustes via
Jacobi eigensolver; error-state EKF and Euler EKF with hand-rolled 6×6
matrix code; Cayley–Dickson octonions). Exit code 0, **10/10 checks pass**.

### (a) Frame alignment — larger scale, higher noise, negative control

N=2000 records (original: 400), 10 reps per scenario, anchor noise
σ=0.4–0.6 (original max: 0.2):

| Scenario | Quat RMSE | Plain RMSE | Quat MRR | Plain MRR | Anchor residual (per-coord RMS) |
|---|---|---|---|---|---|
| k=20, σ=0.4 | 0.0694 | 0.6548 | 1.000 | 0.2672 | 0.5381 |
| k=20, σ=0.6 | 0.1078 | 0.6548 | 0.992 | 0.2672 | 0.8051 |
| k=50, σ=0.6 | 0.0804 | 0.6548 | 1.000 | 0.2672 | 0.8127 |
| k=10, σ=0.4 | 0.1054 | 0.6548 | 0.993 | 0.2672 | 0.5582 |

Negative control: shuffled anchor correspondences (k=20, σ=0.4) give
residual **1.2379** vs honest σ=0.2 residual **0.2794** — and the residual
gate (§3, threshold 0.85) **refuses the shuffled set and admits the honest
set**. The alignment advantage survives 2–3× the original noise.

### (b) EKF — more trials, longer trajectory, two incumbents, distributions

30 trials (original: 20), 24 s at dt=0.04 (original: 12 s), pitch sweeping
through the gimbal point repeatedly (min |cos pitch| = 0.0028). Same
trajectory, noise model and measurements for all three filters.

| Filter | RMSE mean | median | p90 | max (trial RMSE) | Worst max error | Trials with max err >10° |
|---|---|---|---|---|---|---|
| **Quaternion ESKF** | **0.3684°** | 0.3687° | 0.3836° | 0.3873° | **1.993°** | **0/30** |
| Euler EKF | 1.2478° | 0.6066° | 2.6662° | 6.9739° | 123.915° | 6/30 |
| Complementary (Mahony-style, kp=2.0, no bias/covariance) | 1.1361° | 1.1377° | 1.1601° | 1.1775° | 3.604° | 0/30 |

Reading: the ESKF is ~3.1× better than the complementary filter on mean
RMSE and never diverges; the Euler EKF's mean hides a bimodal failure —
median 0.61° but a long tail through the gimbal crossings (worst excursion
123.9°). The complementary filter never diverges either (it has no Euler
parameterisation), but its unmodelled gyro bias caps it at ~1.14°. The
original pack's qualitative claim holds; its exact means (0.31° / 1.85°)
are fixture-specific and do not transfer verbatim to this harsher fixture.

### (c) Octonion chained alignment — downgrade re-test

200 random unit-octonion pairs: composition gap ‖L_b·L_a − L_{ba}‖_F
mean **3.1281**, median **3.2315**, min 1.5231, max 3.9691; **100%** of
pairs have gap > 0.5. Quaternion composition gap over the same protocol:
max **1.3×10⁻¹⁵**. The original pack measured a single-instance gap of
1.87; the distribution confirms it was not a cherry-picked case. Chained
octonion alignment is path-dependent in essentially every instance.

## 3. Extension: residual-gated alignment, fail-closed, wired into the EKF output

`gated_alignment.py` implements what the original README specified but did
not build (it refused only degenerate/too-few anchors): alignment is
**refused — `AlignmentRefused`, no canonical output emitted — when the
per-coordinate RMS anchor residual exceeds the threshold (default 0.85)**.
`gated_eskf_canonicalisation()` puts the gate on the emission path: it
composes the gated alignment quaternion with the original EKF pack's final
canonical quaternion and only then produces canonicalised vectors/bytes;
on refusal the exception propagates and nothing is emitted.

Tests (`python3 -m unittest test_gated_alignment`, extension scope):
**7/7 passed** — admits honest anchors at σ=0.2 and σ=0.4; refuses shuffled
anchors; refuses gross noise (σ=2.0); residual matches manual computation;
ESKF canonical output emitted when the gate admits and withheld when it
refuses.

Threshold calibration (fixture scale, anchors ~N(0,1)/coordinate, noise on
both sides): honest residual ≈ √2·σ — 0.28 @ σ=0.2, 0.54 @ 0.4, 0.81 @ 0.6;
shuffled ≈ 1.24. Default 0.85 sits between the σ≤0.6 honest band and the
shuffled band. **It is fixture-calibrated, not universal** — production use
must derive it from declared anchor noise.

## 4. Verdicts per sub-lane

| Sub-lane | Verdict |
|---|---|
| Quaternion triad frame alignment | **VALIDATED + EXTENDED** — replicates exactly; holds at 5× scale and 2–3× noise; residual gate now built and tested |
| Quaternion error-state EKF | **VALIDATED** — beats both Euler EKF and complementary incumbent on the harsher fixture, 0/30 divergences; exact original means are fixture-specific, direction and gap confirmed |
| Octonion alignment / canonical layer | **DOWNGRADED — confirmed, killed for chained alignment** — composition failure is distributional (200/200 pairs), not anecdotal; the earlier discard stands. (Octonion as a bounded associator probe was not re-tested here and remains parked, neither validated nor killed.) |

## 5. Competitive note — what is and is not claimed

Quaternion error-state EKF is **standard aerospace practice** (Solà's
error-state formulation; every serious AHRS/INS stack uses it), and
orthogonal Procrustes/Kabsch alignment is textbook. **No novel maths is
claimed.** What the numbers support is narrower and is the actual mitred
claim: (1) the facet-triad frame problem in mitred canonicalisation is
genuinely rotational in the fixture model, and the constrained 3-dof
alignment beats both no-alignment and (from the original pack) the
unconstrained 21-dof fit; (2) an Euler-parameterised canonical frame would
be a real liability at facet-axis alignment, and the quaternion ESKF avoids
it at complementary-filter-beating accuracy; (3) the residual gate — the
safety property, not the algebra — is now implemented and fail-closed.
Integration into mitred canonicalisation (silver→gold / L5 ingest) is the
contribution; the mathematics is incumbents' mathematics, used correctly.

## 6. Limits

- Still fixture scope: synthetic Gaussian facet scores, true drift exactly
  SO(3)-rotational, anchors exactly identified, Gaussian noise. Real source
  drift with scale/shear will underfit the rotation model — the residual
  gate is the mitigation, and it is now built, but it has only been tested
  against shuffled/noise corruption, not against real Rig/agent handover logs.
- Gate threshold 0.85 is calibrated to this fixture's anchor scale/noise;
  it must be re-derived per deployment (see §3).
- EKF validation is an independent re-implementation at dt=0.04, not the
  original numpy code at dt=0.02; cross-implementation agreement is a
  strength, but the two number sets are not interchangeable.
- Complementary-filter incumbent used fixed kp=2.0 and no bias estimation —
  a fair "plain incumbent", not a tuned Mahony/Madgwick optimum.
- No Rust port, no medallion/theSix wiring, nothing pushed.
