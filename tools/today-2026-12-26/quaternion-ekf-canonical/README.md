# Quaternion rotation canonicalisation → mitred EKF — 2026-12-26

Plain verdict: **Leo is right, refined — quaternions earn their place as the
orientation layer feeding the EKF, not as the storage/identity encoding.**
The earlier benchmark threw out quaternion/octonion *encodings of records*
(collisions, merge non-determinism — that verdict stands). This prototype
tests the different, real job: rotating observations from local 3D facet
frames (graph / vector / relational axes) into one canonical frame, with the
frame orientation itself estimated by an EKF as evidence drifts it. There,
Euler angles hit gimbal lock and quaternions do not. Measured, not asserted.

Local prototype only, nothing pushed.

## Design

- Each entity / hypergraph neighbourhood carries a local 3D facet frame.
  Coupling vectors, embedding projections and relational directions arrive
  in that local frame; canonicalisation rotates them into the global frame
  before dedupe, coupling measurement and hypergraph weighting.
- Frame orientation state: unit quaternion (scalar-first). Only redundancy
  is the double cover q ~ −q, removed deterministically by hemisphere
  canonicalisation (w ≥ 0, equator tie-break) so canonical bytes are stable
  for hashing/dedupe.
- Filter: error-state EKF (ESKF) — nominal quaternion + drift bias, error
  state 3-vector rotation + bias error, 6×6 covariance (minimal, no singular
  4×4 quaternion covariance), Joseph update, covariance reset on injection.
- Measurements, mitred-shaped: angular drift rate of the frame ("gyro",
  coupling structure rotating as evidence arrives) and vector observations
  of known canonical anchor directions seen in the local frame (coupling
  vectors to anchor entities).
- Baseline: Euler-angle EKF (ZYX roll/pitch/yaw + bias), same trajectory,
  same noise seeds, same measurements, numeric measurement Jacobian — the
  baseline is not handicapped.

## Evidence (20 seeds, 12 s at 50 Hz, pitch sweeping through +90°)

Trajectory defined as orientation so the gimbal crossing is exact: pitch
0.2 + 0.45t rad crosses 90° at ~3.1 s and continues past it, roll/yaw
oscillating; principal pitch folds at ±89.8°, min |cos pitch| = 0.0028.

| Metric | Quaternion ESKF | Euler EKF |
|---|---|---|
| Orientation RMSE, mean | **0.31°** | 1.85° |
| Worst max error | **1.37°** | 145.4° |
| Trials diverging >10° | **0/20** | 7/20 |
| Covariance condition, worst | (well-conditioned) | 1.0×10⁸ |

- Gimbal coordinate sensitivity: 0.1° physical perturbation near pitch 90°
  moves Euler roll/yaw coordinates by **9.39°**; quaternion geodesic moves
  exactly 0.1°. Canonical coordinates built on Euler angles are unstable
  precisely where frames align with a facet axis — a plausible, not exotic,
  configuration in mitred.
- Canonicalisation identity: same entity vector observed from 5 random
  rotated local frames canonicalises with spread 4.3×10⁻¹⁶ (exact).
- Double cover: q and −q produce identical canonical bytes (50/50 random).
- Determinism: same seed twice → identical canonical hash.
- Drift bias estimated to ~5×10⁻⁴ rad/s of truth in the example trial.
- Tests: **8/8 passed, prototype-package scope** (`evidence/tests.txt`;
  pytest absent in sandbox, tests run via direct runner, stated plainly).
  Full numbers in `evidence/run.json`.

## Where this sits in mitred

- Canonical identity/storage: plain canonical envelope (medallion gold) —
  unchanged. Quaternion is computation-over-context, like Clifford.
- New layer: per-neighbourhood facet-frame orientation, ESKF-fused from
  coupling-anchor vector observations + drift rate, canonical rotation
  applied before dedupe/coupling/EKF hypergraph weight updates. This is
  the "canonicalisation feeding into the EKF" Leo described: the EKF state
  that was previously scalar weights gains an orientation component whose
  representation cannot singularise.
- Octonions do not extend this: there is no octonion rotation group giving
  SO(7) frame alignment the way unit quaternions give SO(3) (unit octonions
  are not a group under multiplication — non-associativity again). For
  frames beyond 3D, the associative generalisation is Clifford rotors
  (Spin), parked unless facet space genuinely exceeds 3 axes.

## Limits

- Synthetic trajectory/noise; facet-frame semantics (what the 3 axes mean
  per neighbourhood, how anchor directions are chosen from real coupling
  data) are design-next, unproven on real mitred data.
- Vector measurements assumed Gaussian, anchors exactly known; real
  coupling observations will need robust/outlier handling and anchor
  uncertainty in the measurement model.
- Python + numpy prototype, not wired into mitred Rust EKF/hypergraph;
  January work: Rust port behind the compute seam, real-data frame
  extraction, benchmark against incumbent scalar-weight EKF on labelled
  coupling drift.
- Nothing pushed; PR update is Leo's gate per the park-up instruction.

Files: `src/quaternion_ekf.py`, `tests/test_quaternion_ekf.py`,
`evidence/run.json`, `evidence/tests.txt`.
