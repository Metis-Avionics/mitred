# Monte-Carlo report-variant DRY RUN — SUI-1 (circle-bbp) — PROTOTYPE SCOPE

**DRY RUN — NEVER SUBMITTED.** Candidate SUI-1 remains **gated out**: the Gate C kill
in `../gate-records/SUI-1.md` stands unchanged (privileged-by-design engineering
observation; controller role is master-minter-gated). The winner below is a
demonstration artefact proving the variant-ranking machinery, watermarked as such,
and must never be presented as a live draft. Nothing was submitted anywhere.

Purpose (Leo's reuse directive): theLiGI's ranking foundation generates many variants
and ranks which performs best; here that logic is reused for HackerOne **report**
variants, with the Matchgorithm layer added (hard CP-SAT-shaped feasibility +
SoftMax/GD/boosting soft scoring).

## Run facts
- Seed: **20261230** (SplitMix64, recorded; run is reproducible)
- Variants generated: **48** (Monte-Carlo sample without replacement from
  8 titles × 6 impact phrasings × 4 severity phrasings × 4 section structures ×
  3 evidence orders = 2,304 presentation combinations)
- Variants written to: `variants/V01.md` … `variants/V48.md` (every variant carries
  the DRY RUN watermark and the identical fixed-evidence block)
- HARD RULE held: factual evidence content is **fixed and verbatim-identical** across
  all variants — same code references (`treasury.move`, `configure_minter`,
  `increment_mint_allowance`, `is_controller`), same gate facts, same honest Gate C
  caveat (role is master-minter-gated). Presentation only varied.

## Matchgorithm layer — HARD constraints (CP-SAT-shaped, exact)
Non-negotiable feasibility constraints; a violation means **INFEASIBLE (excluded)**,
never merely low-scored. Implemented in Rust as exact boolean constraint checking
over each variant's text **as read back from disk**, plus exhaustive (exact) argmax
selection over the feasible set — exact selection over greedy, per Leo's
matchgorithm pattern. (Labelled honestly: this is CP-SAT-*shaped* exact feasibility
implemented in harness Rust, not a CP-SAT solver library.)

- **Candidate level — SUI-1: INFEASIBLE as a submission.** Gate D pass
  (NON-DUPLICATE preliminary, no KVM-01..KVM-11 match) ✓; scope compliance ✓;
  evidence invariance ✓; **Gate C confirmed-security ✗** (privileged-by-design).
  That INFEASIBLE verdict **is the layer working** — the dry run ranks variants of a
  demonstration artefact; it does not and cannot rehabilitate the candidate.
- **Variant level:** required-facts/caveat presence + fixed-evidence block verbatim
  + no forbidden inflated claims (e.g. "unprivileged attacker", "critical
  vulnerability", live-exploitation claims) + watermark present.
- **Feasibility exclusions: 0 of 48. Generator defect rate: 0.0** (0/48) — the
  generator emitted no variant that altered or omitted a fixed fact.
- Checker self-test (not a variant, not counted): a probe copy of V01 with the
  master-minter-gating caveat altered was correctly judged INFEASIBLE — the
  constraint layer bites when a violation actually occurs.

## Matchgorithm layer — SOFT constraints (SoftMax scoring, fitted)
Features (weights fitted on the disclosed-corpus + win/loss-ledger set in
`performance-model.md`): triage clarity, impact legibility, reproduction
completeness, duplicate-differentiation sharpness.

**Held-out error (n=10 held out of 33 corpus entries; threshold 0.5):**
| Stage | Held-out error |
|---|---|
| Before fitting (rubric weights [0.30, 0.25, 0.25, 0.20]) | 0.40 |
| After gradient descent | 0.10 |
| After boosting | 0.10 |

Error decreased rubric → GD; **boosting did not decrease it further (tie at 0.10)** —
stated plainly as the settled result. Pre-registered tie-break selected the GD
logistic model. **Final weights:** GD [3.856, −4.648, 4.541, 6.473], bias −7.859;
SoftMax-normalised [0.060, 0.000, 0.119, 0.821]. The negative legibility weight is
flagged in `performance-model.md` as a small-corpus proxy artefact, not a finding.

**Survivorship caveat:** the model is trained on disclosed-report outcomes only —
undisclosed outcomes are invisible, so scores are presentation heuristics, not
success probabilities.

## Ranking (theLiGI machinery)
- Graph (`theligi-graph`): 73 nodes / 480 edges (48 variant nodes + 25 shared
  dimension-value nodes); BFS from the first variant reaches all 73 nodes.
- Initial ranking: real `theligi-topic::rank::rank` over feasible variants by
  fitted model score.
- Rerank: **LABELLED HARNESS SUBSTITUTE** — theLiGI has no native rerank in this
  clone (established fact). Harness arithmetic on theLiGI graph primitives only:
  `final = model_score × (1 − 0.20 × crowding)`, crowding = mean model score of
  other feasible variants sharing a dimension-value node.
- Winner selection: **exact exhaustive argmax over the feasible set** on final score.

### Top 10 (full 48-row table in `ranking.json`)
| Rank | Variant | Final | Model | Initial rank | Crowding |
|---|---|---|---|---|---|
| 1 | V25 | 0.5888 | 0.6368 | 1 | 0.3774 |
| 2 | V14 | 0.5271 | 0.5698 | 2 | 0.3751 |
| 3 | V27 | 0.4816 | 0.5183 | 4 | 0.3544 |
| 4 | V15 | 0.4810 | 0.5200 | 3 | 0.3745 |
| 5 | V16 | 0.4620 | 0.4951 | 6 | 0.3341 |
| 6 | V48 | 0.4595 | 0.4948 | 7 | 0.3566 |
| 7 | V24 | 0.4594 | 0.4964 | 5 | 0.3727 |
| 8 | V17 | 0.4296 | 0.4650 | 8 | 0.3809 |
| 9 | V47 | 0.4192 | 0.4496 | 9 | 0.3371 |
| 10 | V19 | 0.3918 | 0.4237 | 10 | 0.3764 |

Distribution: final scores range 0.0750–0.5888, median 0.2838.
**Winner: V25 — margin over #2 (V14): 0.0617; margin over median: 0.3050.**
Winner text: `winner-DRY-RUN.md` (watermarked; title/structure/impact/severity/
evidence-order dims 0/0/0/1/2 — component-first title, consequence-chain impact,
no-severity-claimed justification, evidence-early structure).

## Files
- `harness/` — Rust harness (theLiGI `theligi-topic` + `theligi-graph` by path from
  `~/workspace/metis/finish/theLiGI`, unmodified; no Python anywhere in the pipeline)
- `variants/` — 48 generated variant texts
- `ranking.json` — full ranking table, fit report (incl. held-out IDs, all weights,
  boosting gains), feasibility record, graph stats
- `performance-model.md` — rubric, provenance, fitting corpus, error measurement,
  survivorship caveat
- `winner-DRY-RUN.md` — winning variant, watermarked demonstration artefact

## Verdict (unchanged)
SUI-1: **killed at Gate C, engineering observation, privileged-by-design.**
Candidate-level feasibility: **INFEASIBLE**. Nothing submitted; submission remains
Leo's human gate in any case.
