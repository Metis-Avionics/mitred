# Quaternion/octonion rotation canonicalisation, refined — 2026-12-26

Local prototype only, nothing pushed. Python + numpy/scipy.
Tests **13/13 passed, prototype-package scope**
(`python3 -m unittest discover tests`). Benchmark
`examples/benchmark.py`, evidence `evidence/benchmark.json`.

## Plain verdict

**Leo is right and the previous pack threw out the wrong thing.**
Quaternion/octonion as *storage encoding* loses (measured earlier).
Quaternion as *frame orientation* is real and helps canonicalisation:
each source — agent, tier, scanner, embedding model — presents the
graph/vector/relational triad in its own oriented frame (its own
weighting/mixing of the three axes). Canonicalisation is aligning that
frame to a reference frame defined by shared anchor records, via
orthogonal Procrustes. A unit quaternion parameterises that SO(3)
alignment with **no gimbal lock**, composes exactly for chained
handovers, and needs only 3 anchors. Octonion generalisation to 7
facets still fails, for a sharper reason than before: chained alignment
is path-dependent. Clifford rotor for the triad *is* a quaternion.

**Build:** triad frame-alignment layer at silver→gold / L5 ingest.
**Discard:** octonion alignment; Euler-angle frame descriptors.

## Gimbal lock, measured

Euler XYZ Jacobian condition number vs pitch: 1.0 at 0°, 2.41 at 45°,
11.43 at 80°, 114.59 at 89°, 1145.92 at 89.9°, singular at 90°
(roll and yaw axes align; one degree of freedom vanishes, small frame
changes need huge angle changes). Quaternion steps through the same
region are uniform (step norm 0.008727 per degree at 89/90/91°).
Yes: quaternion rotation prevents gimbal lock, because it never
parameterises orientation as three sequential axis angles.

Double cover handled: q and −q are the same rotation; sign-hemisphere
canonicalisation (w > 0, tie-break on first non-zero vector component)
gives one representative per frame, test-proven. The w = 0 equator
discontinuity is topological (no global continuous section of
S³ → SO(3) exists); streaming frames track continuity against the
previous quaternion instead — implemented and tested.

## Benchmark (fixture scope, seeded, 20 reps averaged)

Scenario A — true drift is an SO(3) triad rotation, anchors noisy.
Cross-source retrieval MRR and reconstruction RMSE, 400 records:

| Anchors / noise | Plain (no align) | Quaternion triad (3 dof) | Full SO(7) Procrustes (21 dof) |
|---|---|---|---|
| k=3, σ=0.2 | RMSE 1.015, MRR 0.183 | **RMSE 0.145, MRR 0.993** | refuses (anchors < 7) |
| k=10, σ=0.2 | RMSE 1.015, MRR 0.183 | **RMSE 0.053, MRR 1.000** | RMSE 0.191, MRR 0.995 |
| k=50, σ=0.2 | RMSE 1.015, MRR 0.183 | **RMSE 0.025, MRR 1.000** | RMSE 0.073, MRR 1.000 |
| k=3, σ=0 | RMSE 1.015, MRR 0.183 | **RMSE 0.000, MRR 1.000** | refuses |

The constrained model wins *because* it is constrained: 3 dof cannot
overfit anchor noise the way 21 dof does (≈3× RMSE at every k), and it
identifies the frame from 3 anchors where full alignment must refuse.
Degenerate anchors refuse by name; reflections are never
canonicalised (det forced +1, test-proven) — a mirrored source is a
different source, not a rotated one.

Scenario B — true drift is full SO(7): plain RMSE 1.476, quaternion
triad 1.296 (partial, honestly insufficient), full SO(7) 0.000. If
all seven facets genuinely mix, use full Procrustes; the quaternion
layer claims the triad only. Model selection by anchor residual:
fit both, residual gate decides, refuse if neither fits.

Scenario C — octonion left-multiplication alignment on 8-d
(authority + 7 facets): recovers its own transform exactly
(RMSE 0.000, as does full SO(8)), **but composition fails**:
‖L_b·L_a − L_{ba}‖ = 1.87, vs quaternion composition gap 0.0.
Chained canonicalisation A→B→canonical would depend on grouping —
exactly the replay/reconciliation determinism the context layer
cannot give up. Unit-octonion left-multiplication is orthogonal
(norm-multiplicative, test-proven via Cayley–Dickson construction),
so single-hop alignment works; the algebra just doesn't compose.
Discard for alignment; associator probe remains parked from before.

Embedding analogue — 32-d space rotated wholesale (model swap):
plain RMSE 1.432, Procrustes-aligned 0.000 from 100 anchors. This is
the same mechanism at embedding scale and the most immediately
useful form: swapping model2vec models or merging two agents'
indexes becomes anchor alignment, not re-embedding everything.

Clifford: Cl(3,0) even subalgebra is isomorphic to ℍ; a rotor is a
quaternion with relabelled basis (test-proven proper rotation). No
extra power for the triad; Clifford's case was grade structure,
already measured and not earned.

## The refined design (where it sits)

- **Canonical basis is defined by anchors, not algebra.** Shared
  entities scored by both source and reference define the reference
  frame; the quaternion is just the singularity-free descriptor of
  source-frame orientation relative to it. Identity/lineage/other
  facets stay plain schema slots — rotation touches triad scores only.
- **At silver→gold / L5 ingest:** estimate source quaternion from
  anchors, store `(source_id, q_canonical, anchor_set_hash, residual,
  frame_version)` in living.toml sync log; apply inverse rotation to
  triad scores before gold projection to Oxigraph/HelixDB. Residual
  above threshold or degenerate anchors → quarantine/refuse, never
  silently serve misaligned context. Frame drift over time = new
  frame_version, replayable, rewindable.
- **Chained handover composes:** agent A→B→canonical is quaternion
  product, path-independent, test-proven — the property octonions lack.
- **Embedding lane:** full Procrustes (not quaternion) for model-swap
  index alignment, same anchor/residual discipline.
- January build: small Rust seam (nalgebra SVD or hand-rolled Kabsch
  3×3), gate = beats plain cross-source retrieval on real Rig/agent
  handover logs, or it parks like everything else.

## Limits

Fixture scope: synthetic Gaussian facet scores, true drift exactly
rotational. Real source drift may include scaling/shear (affine) —
rotation model then underfits, which is why the residual gate, not
the algebra, is the safety property. Facet scores bounded [0,1] make
rotation an approximation of axis-mixing, not literal geometry.
Anchor identity matching is a prerequisite this does not solve.
No Rust, no medallion/theSix wiring, nothing pushed.
