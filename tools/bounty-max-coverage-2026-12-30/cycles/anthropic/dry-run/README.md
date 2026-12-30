# Anthropic — Monte-Carlo report-variant DRY RUN (P4 + P5 matchgorithm), 2026-12-30

> **DRY RUN — NEVER SUBMITTED.** No candidate survived the Anthropic cycle, so per P4 the machinery is demonstrated on ONE gated-out candidate, watermarked, with its gate verdict unchanged.

**Subject candidate:** ANT-1 — residual memory-tool path escape in anthropic-sdk-python's `BetaLocalFilesystemMemoryTool`, **killed at Verify** (gate record `../gate-records/ANT-1.md`): the class is CVE-2026-34450 / CVE-2026-34452 (fixed in 0.87.0) and an executed local reproduction at HEAD showed every escape variant refused. This harness's own candidate-level verdict is **INFEASIBLE**. The winning variant (`winner-DRY-RUN.md`) is a demonstration artefact, never a live draft.

Harness: `harness/` (Rust; adapted from the Plaid cycle's harness — same machinery, new subject facts). Ranking uses real theLiGI `theligi-topic::rank::rank` + `theligi-graph` primitives; the rerank is a **labelled harness substitute** (theLiGI has no native rerank).

## Run summary
| Item | Value |
|---|---|
| Seed (SplitMix64) | 20261230 |
| Variants generated (Monte Carlo) | 48 |
| Feasible variants ranked | 38 |
| Feasibility exclusions (generator defects) | 10 |
| Generator defect rate | 0.2083 (10/48) |
| Candidate-level feasibility verdict | **INFEASIBLE** |
| Winner | variant-25 (`winner-DRY-RUN.md`) |
| Winner reranked score | 0.9853 |
| Winner margin over #2 | **0.0013** (negligible — winner is a member of the top cluster, not uniquely best) |
| Winner margin over median | 0.6815 (median 0.3038) |
| Graph (theligi-graph) | 70 nodes / 400 edges; BFS from first variant reaches 70/70 |
| Exact selection (top-3, diverse) | variants 37, 17, 41 — total reranked 2.9227 |

## HARD layer — CP-SAT-shaped exact feasibility (P5)
Exact constraint checking + exact exhaustive selection over the feasible set (no CP-SAT solver ships in theLiGI; none faked). Violators are **infeasible — excluded, never low-scored**.
- **Candidate level: INFEASIBLE.** Gate D fails (class covered by fixed CVEs; no NON-DUPLICATE verdict); Gate C fails (no vulnerability at HEAD — executed repro refused all variants). Scope compliance passes alone and is insufficient. *That is the layer working:* no presentation quality can make this lead selectable.
- **Variant level:** fixed evidence block byte-identical; refused-at-HEAD result present in framing; fixed-in-0.87.0 caveat present; no inflation phrases; severity at/below the honest Informative ceiling; in-scope asset reference present; Gate D status honestly stated. 10/48 variants violated ≥1 constraint (inflating titles, impact statements claiming live arbitrary-file read, severity claims dropping the fix caveat) and were segregated to `variants/infeasible/` with per-variant violations in `ranking.json`.

## SOFT layer — SoftMax + gradient descent + boosting (P5)
Features: triage clarity, impact legibility, reproduction completeness, duplicate-differentiation sharpness (rubric in `performance-model.md`). Corpus: 27 coded entries (3 real report-level ledger outcomes — H1 #4329581, #4329599, Directus — plus 24 disclosed-corpus pattern archetypes); train 18 / held-out 9. GD logit weights [2.789, 3.801, 3.453, 11.491], bias −14.867; boosting adds 40 stumps.

**Held-out error (mandatory honesty measurement):**
| Stage | Held-out error |
|---|---|
| Before fitting (rubric weights) | 0.5556 (5/9) |
| After gradient descent | 0.0000 (0/9) |
| After boosting | 0.0000 (0/9) |

Error decreased at the GD stage. **Boosting did not decrease held-out error further** (already at floor) — reported as-is. Holdout is small (n=9; one entry = 0.111); corpus is archetype-coded plus 3 real outcomes — prototype scope.

**Survivorship caveat (always stated):** the performance model is trained on disclosed-report outcomes only; undisclosed outcomes are invisible by design. Scores are presentation heuristics, not success probabilities.
