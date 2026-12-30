# Performance model — Airtable report-variant DRY RUN (prototype scope)

**DRY RUN — machinery proof only.** The subject lead (K1, `filterByFormula`
passthrough) was killed at Verify in the Airtable cycle; this model ranks
*presentations of a dead lead* to prove the variant-ranking machinery.
Scores are presentation heuristics, **not success probabilities**, and no
score can promote the lead (candidate-level verdict in `ranking.json`:
INFEASIBLE — Gate D pass and Gate C confirmed-security are HARD
feasibility conditions, never scores).

## Features (per variant, each 0–1) — same rubric as the pack's other cycles

| Feature | Formula (rubric-coded template subscores) |
|---|---|
| `triage_clarity` | 0.55·title specificity + 0.45·structure clarity |
| `impact_legibility` | 0.70·impact-statement score + 0.30·severity-phrasing score |
| `reproduction_completeness` | 0.55·structure repro score + 0.45·evidence-ordering score |
| `duplicate_differentiation` | 0.55·severity/differentiation sharpness + 0.25·title differentiation + 0.20·impact differentiation |

Corpus, fitting and holdout protocol are identical to the Plaid cycle's
model (same coded corpus of 27 entries: 3 real report-level ledger
outcomes — H1 #4329581, #4329599 duplicates and the Directus
engineering-observation classification — plus 24 pattern archetypes coded
from the disclosed-corpus pattern; stratified holdout, train 18 / held-out
9; GD lr 0.5 × 2000 epochs from rubric weights; then 40 stump-boosting
rounds at lr 0.3). The harness is `dry-run/harness/` (Rust, P3), adapted
from the Plaid cycle harness with Airtable evidence text.

### Held-out error rates (n = 9, one entry = 0.111)

| Stage | Held-out error |
|---|---|
| Initial rubric weights [0.30, 0.25, 0.25, 0.20], bias −0.50 | **0.5556** (5/9) |
| After gradient descent | **0.0000** (0/9) |
| After boosting | **0.0000** (0/9) |

**Plain reading:** gradient descent decreased held-out error
(0.5556 → 0.0000). **Boosting did not decrease it further** — the error
was already at the floor after GD, so boosting earns no improvement claim
on this corpus. GD-fitted weights: clarity 2.789, impact 3.801, repro
3.453, differentiation 11.491, bias −14.867 (differentiation dominates —
the two real duplicate closures died purely on differentiation).

## Survivorship caveat (mandatory)

Trained on disclosed-report outcomes only; undisclosed outcomes are
invisible by design. Scores rank variants against each other; they are
never probabilities of payment and never evidence about the finding. Here
the point is moot by construction: the lead is Verify-killed and
candidate-INFEASIBLE regardless of score.
