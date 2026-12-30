# P4 + P5 dry run — Airtable cycle (no survivors, so machinery proven on a gated-out candidate)

Subject: K1 — airtable.js `filterByFormula` raw-string passthrough, no
escaping helper. **Killed at Verify** (engineering observation; see
`../gate-records/kills.md`). This dry run changes nothing about that
verdict; the winner artefact is watermarked DRY RUN and lives only here —
`../drafts/` is empty.

## Matchgorithm layer (P5)

- **HARD feasibility (CP-SAT-shaped, exact constraint checking):**
  candidate-level — Gate D pass ✗ (no NON-DUPLICATE verdict), Gate C
  confirmed-security ✗ (engineering observation), scope compliance ✓ →
  candidate **INFEASIBLE**, excluded from selection at any score.
  Variant-level — evidence invariance (fixed evidence block byte-identical),
  Gate C text invariants (victim-application precondition and
  documented-parameter caveat present in framing, no inflation phrases,
  severity ceiling Low/Informative), Gate D text invariant (differentiation
  section unaltered), scope compliance. Violators excluded and counted.
- **SOFT scoring (SoftMax):** 2-class logistic over the four P4 features,
  fitted by gradient descent then stump boosting on the coded corpus.
  Held-out error: **0.5556 before → 0.0000 after GD → 0.0000 after
  boosting** (boosting did NOT decrease it further; reported as the
  result — see performance-model.md).

## Run results (seed 20261230, harness `harness/`, Rust)

- Variants generated (Monte-Carlo, presentation only, facts FIXED): **48**
- Feasible: **38**; infeasible excluded: **10** (generator defect rate 0.2083 — defective templates that inflate severity or drop the caveats)
- theLiGI ranking: real `theligi-topic::rank` for the initial ranking;
  graph-primitive rerank is a **labelled harness substitute** (theLiGI has
  no native rerank). Graph: 70 nodes, 400 edges, BFS reach 70.
- Winner: **variant-25**, reranked score 0.9853; margin over #2 = 0.0013;
  margin over median (0.3038) = 0.6815. Artefact: `winner-DRY-RUN.md`.
- Exact (exhaustive, CP-SAT-shaped) top-3 diverse selection: variants
  [37, 17, 41], total reranked score 2.9227.
- Full data: `ranking.json`; variants in `variants/` (infeasible ones
  segregated in `variants/infeasible/` with violations recorded in
  ranking.json).
