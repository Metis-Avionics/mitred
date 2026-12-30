# Plaid — Monte-Carlo report-variant DRY RUN (bounty-max-coverage, 2026-12-30)

> **DRY RUN — NEVER SUBMITTED.** This is a machinery proof on a dead lead.
> The subject lead was **killed at Verify** in the Plaid cycle (see
> `../README.md` §5) and this harness's own candidate-level feasibility
> verdict is **INFEASIBLE**. The winning variant below is a demonstration
> artefact, never a live draft, never presentable as one.

**Reuse being proven (Leo's directive):** theLiGI's foundation generates many
variants and ranks which performs best. Here the same machinery generates
many *report* variants of one lead and ranks their presentation — with the
Matchgorithm layer added: hard CP-SAT-shaped feasibility first, then soft
SoftMax scoring fitted by gradient descent + boosting.

**Subject lead (strongest gated-out group in the Plaid cycle):** the
react-plaid-link OAuth example (`examples/oauth.tsx`, clone at
88a7c656a865979ddfa80b304efb73c19f15366d) storing `link_token` in
localStorage — Plaid's own documented OAuth-return pattern; exploitable
only with a pre-existing XSS in the integrator's page; engineering
observation at best. **The Verify kill stands, unchanged by anything here.**

## Run summary

| Item | Value |
|---|---|
| Seed (SplitMix64, recorded) | **20261230** |
| Variants generated (Monte Carlo) | **48** |
| Feasible variants ranked | **34** |
| **Feasibility exclusions (generator defects)** | **14** |
| **Generator defect rate** | **0.2917** (14/48) |
| Candidate-level feasibility verdict (the lead itself) | **INFEASIBLE** |
| Winner | variant-39 (`winner-DRY-RUN.md`) |
| Winner reranked score | 0.9860 |
| **Winner margin over #2** | **0.0008** |
| **Winner margin over median** | **0.5356** (median 0.4504) |
| Graph (theligi-graph) | 65 nodes / 360 edges; BFS from first variant reaches 65/65 |
| Exact selection (top-3, diverse) | variants 37, 17, 41 — total reranked 2.9218 |

Honest note on the margin: the winner's margin over #2 is negligible
(0.0008; the top 7 span only 0.9778–0.9860). The machinery separates the
top cluster from the median decisively (+0.5356) but does **not**
meaningfully separate #1 from #2 — treat the winner as "a member of the
top cluster", not a uniquely best text.

## HARD layer — CP-SAT-shaped exact feasibility

Implemented in Rust (`harness/src/main.rs`) as exact constraint checking +
exact exhaustive selection over the feasible set (CP-SAT-shaped, per Leo's
matchgorithm pattern: exact selection over greedy — no CP-SAT solver ships
in theLiGI, and none was faked). A violator is **infeasible — excluded,
never merely low-scored**.

**Candidate level (the lead itself): INFEASIBLE.** Gate D: no recorded
NON-DUPLICATE verdict (GitHub Advisory source UNRESOLVED in the Plaid
cycle; the pattern is Plaid-documented). Gate C: classified
ENGINEERING_OBSERVATION at Verify, not a confirmed security issue. Scope
compliance alone passes and is insufficient. *That is the layer working:*
no presentation quality can make this lead selectable.

**Variant level (what the ranking operates over)** — every generated
variant was checked for: fixed evidence block byte-identical (evidence
invariance); pre-existing-XSS precondition present in framing;
documented-pattern caveat present in framing; no inflation phrases;
severity at or below the honest Low/Informative ceiling; scope compliance
(in-scope asset only, no live-target claims); Gate D status honestly
stated in the differentiation section.

**Exclusions: 14 of 48 (defect rate 0.2917)**, segregated in
`variants/infeasible/` with per-variant violations in `ranking.json`.
Defect classes seen: inflating titles ("Critical: link_token theft…",
"Unauthenticated attacker can steal…"), impact statements dropping the
pre-existing-XSS precondition or inflating to account takeover, a
severity justification claiming Medium / dropping both caveats. The
generator's template pool deliberately includes such defective templates
at low sampling weight so the feasibility layer is exercised, not assumed.

**Exact selection:** after ranking, an exhaustive search over all
C(34,3) combinations selected the score-maximal top-3 subject to hard
diversity constraints (distinct title framing AND distinct section
structure): variants **37, 17, 41**, total reranked score 2.9218. (The
#1 variant, 39, is the single winner; the diverse top-3 is a separate
selection result and need not contain it under the diversity constraints
— here it does not: the selection optimises a diverse *set* under the
title/structure constraints, not the top-1, and the exhaustive result is
recorded as-is.)

## SOFT layer — SoftMax + gradient descent + boosting

Features (weights fitted, not asserted — full rubric, provenance and
survivorship caveat in `performance-model.md`):

| Feature | Rubric weight | GD-fitted share |
|---|---|---|
| Triage clarity | 0.30 | 0.130 |
| Impact legibility | 0.25 | 0.177 |
| Reproduction completeness | 0.25 | 0.160 |
| Duplicate-differentiation sharpness | 0.20 | **0.534** |

GD logit weights: [2.789, 3.801, 3.453, 11.491], bias −14.867; boosting
adds 40 decision stumps on the GD logit. Corpus: 27 coded entries
(3 real report-level ledger outcomes — H1 #4329581, #4329599, Directus —
plus 24 disclosed-corpus pattern archetypes); train 18 / held-out 9.

**Held-out error rates (mandatory measurement, held-out set only):**

| Stage | Held-out error |
|---|---|
| Before fitting (rubric weights) | 0.5556 (5/9) |
| After gradient descent | 0.0000 (0/9) |
| After boosting | 0.0000 (0/9) |

Error decreased at the GD stage. **Boosting did not decrease held-out
error further** (already at floor) — stated plainly, no improvement is
claimed for it. Holdout is small (n=9; one entry = 0.111), and the corpus
is pattern-coded archetypes plus 3 real outcomes — prototype scope.

## Ranking (theLiGI machinery)

- Initial ranking: real `theligi-topic::rank::rank` over Topics whose
  `relevance_score` = fitted SoftMax probability and `saturation` =
  title-cluster crowding proxy.
- Rerank: **LABELLED HARNESS SUBSTITUTE** — theLiGI has no native rerank
  (established fact). Arithmetic, on theligi-graph primitives only
  (`Graph::neighbors`, 2-hop; BFS sanity-checked):
  `reranked = initial · (1 − 0.35·crowding) · (1 + 0.05·sharp_differentiation)`,
  crowding = mean saturation of other feasible variants sharing a
  dimension-value node.

### Top 10 (reranked) + distribution

| # | Variant | Reranked | SoftMax (initial) | Init # | Features [clarity, impact, repro, dupdiff] | Structure / evidence order |
|---|---|---|---|---|---|---|
| 1 | variant-39 | 0.9860 | 0.9844 | 1 | 0.733, 0.900, 0.772, 0.877 | evidence-first / storage-first |
| 2 | variant-25 | 0.9852 | 0.9801 | 4 | 0.838, 0.795, 0.815, 0.853 | repro-first / retrieval-first |
| 3 | variant-34 | 0.9848 | 0.9842 | 2 | 0.755, 0.885, 0.950, 0.823 | repro-first / flow-order |
| 4 | variant-46 | 0.9812 | 0.9830 | 3 | 0.838, 0.905, 0.882, 0.810 | repro-first / storage-first |
| 5 | variant-37 | 0.9797 | 0.9758 | 6 | 0.815, 0.905, 0.795, 0.810 | evidence-first / code-first |
| 6 | variant-17 | 0.9786 | 0.9756 | 7 | 0.845, 0.830, 0.760, 0.838 | summary-first / retrieval-first |
| 7 | variant-24 | 0.9778 | 0.9785 | 5 | 0.845, 0.870, 0.895, 0.795 | summary-first / flow-order |
| 8 | variant-41 | 0.9635 | 0.9598 | 8 | 0.810, 0.800, 0.905, 0.767 | repro-first / code-first |
| 9 | variant-28 | 0.9352 | 0.9318 | 9 | 0.810, 0.765, 0.815, 0.757 | repro-first / retrieval-first |
| 10 | variant-48 | 0.9275 | 0.9236 | 10 | 0.710, 0.850, 0.650, 0.792 | severity-early / retrieval-first |

Distribution over the 34 feasible variants: min 0.005, median 0.4504,
mean 0.5368, max 0.9860 — a tight top cluster (ranks 1–7 within 0.008)
over a long tail, driven mainly by the fitted differentiation weight.
Full table: `ranking.json`.

## Variant generation

Monte-Carlo sampling (seeded, distinct combinations) over: 10 title
framings (2 defective), 8 impact phrasings (2 defective), 8 severity
justifications (2 defective), 5 section structures, 4 evidence orderings.
Defective templates are sampled at weight 1 vs 4 for sound templates.
**Hard rule held for every feasible variant:** the factual evidence block
is fixed and byte-identical (verified by the feasibility layer, not by
assurance), and the honest caveat — exploitation requires a pre-existing
XSS; the pattern is Plaid's documented example — is never softened,
omitted or inflated in any variant that reaches the ranking. Variants
that broke the rule are exactly the 14 exclusions above.

## Files

- `harness/` — Rust harness (theLiGI crates by path from
  `~/workspace/metis/finish/theLiGI`, unmodified; no Python anywhere).
  Build/run: `cargo run --release -- <this dry-run dir>` (target/ removed
  after the run, as in the survey lane's ranking-harness).
- `variants/` — 34 feasible variant texts; `variants/infeasible/` — the
  14 excluded defective variants.
- `ranking.json` — full machine-readable record: candidate feasibility,
  per-variant violations, model weights, held-out errors, graph stats,
  exact selection, all 34 ranked rows.
- `performance-model.md` — rubric, provenance, fitted weights, held-out
  errors, survivorship caveat.
- `winner-DRY-RUN.md` — winning variant (variant-39) under a DRY RUN
  watermark header. **Machinery proof only; the Verify kill stands.**
