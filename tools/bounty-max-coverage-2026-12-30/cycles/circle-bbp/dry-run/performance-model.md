# Performance model — MC report-variant dry run (SUI-1, circle-bbp) — PROTOTYPE SCOPE

## What this is
Presentation-scoring model for HackerOne report variants, fitted and used **only**
inside this dry run. Scores are **presentation heuristics, not success probabilities**.

## Features (each 0–1)
| Feature | What it rewards | Rubric basis |
|---|---|---|
| triage_clarity | Component/function named up front, title names the exact surface, summary-first or evidence-first structure, no hunting for the point | Disclosed/surviving reports in the corpus pattern name asset + defect in the title; triagers can classify in one pass |
| impact_legibility | Impact stated as a concrete consequence chain (who → what → bounded by which checks), not adjectives | Surviving disclosed reports state the consequence (poisoning, credential leak, disclosure) in plain terms; vague impact language correlates with Informative outcomes |
| reproduction_completeness | Evidence ordered so a reproducer can follow it (code location → caller check → role assignment, or equivalent causal order), all code references present, reproduction status stated honestly | Reports that survive give a followable path; the December lesson adds: honest reproduction status (here: NOT attempted) beats implied testing |
| duplicate_differentiation_sharpness | The text explicitly states how this differs from known prior art and what the nearest known items are | Directly from the two December Vercel duplicate closures: HackerOne #4329581 (Next.js, duplicate of #3884838, Informative original) and #4329599 (Turborepo, duplicate of #3750161, Informative original), both closed same-day 2026-12-19 with no bounty — neither report differentiated itself from a disclosed original that a Gate D check would have found |

## Provenance
- Disclosed-report corpus pattern: `~/workspace/metis/finish/hackerone-disclosed-corpus-2026-12-30/` (gold set, 3,668 rows; same feed vulntel's 14,650-report corpus is built from) and the survey lane's observations in `~/workspace/metis/finish/bounty-max-coverage-2026-12-30/README.md` (disclosed counts as attention signal; duplicates/informatives on crowded programmes are the failure mode).
- Win/loss ledger outcomes (report-level): `~/workspace/metis/finish/bounty-loss-ledger-gates-2026-12-30/ledger-entries.jsonl` — the two December duplicate losses above.
- Gate records: `../gate-records/SUI-1.md`, `../known-vuln-map.md` (KVM-01..KVM-11).

## Fitting corpus (as actually used by the harness)
33 report-level entries, features computed in Rust from title/weakness text by
deterministic proxy heuristics (title specificity/length for clarity, impact-lexicon
hits for legibility, weakness-field presence + causal markers for reproduction
completeness, 1 − max title-token Jaccard vs the rest of the set for
duplicate-differentiation):
- **Positives (label 1, disclosed-survived proxy):** 28 entries sampled by fixed
  stride from the gold disclosed set (title ≥5 words, weakness field present).
- **Negatives (label 0, documented non-paid outcomes):** 5 entries — originals
  #3884838 and #3750161 (Informative), Leo's duplicates #4329581 and #4329599
  (closed Duplicate, no bounty), and the 2026-12-19 Directus collections-create
  report (vendor-rejected, administrator-only / engineering observation).
- SUI-1 itself is **excluded from fitting** — it is the dry-run subject, not training data.
- Split (seed 20261230): 23 train / 10 held out. Held-out IDs are recorded in `ranking.json`.

## Fitting stages and held-out error (MANDATORY measurement)
Misclassification error at threshold 0.5, **on the held-out set only (n=10)**:

| Stage | Held-out error |
|---|---|
| Before fitting — initial rubric weights [0.30, 0.25, 0.25, 0.20] | **0.40** (4/10) |
| After gradient descent (logistic regression, full-batch, lr 0.5, 3000 epochs, L2 0.001) | **0.10** (1/10) |
| After gradient boosting (logistic loss, 60 decision-stump rounds, lr 0.3, on top of the GD-stage comparison) | **0.10** (1/10) |

Plain statement: error **decreased** from rubric weights to GD (0.40 → 0.10).
Boosting did **not** decrease it further — it tied GD at 0.10. Per the pre-registered
selection rule (lowest held-out error; tie → simpler model), the **GD logistic model**
was selected for variant scoring. A tie is the settled result for the boosting stage,
not a defect to hide. With n=10 held out, one entry = 0.10 of error — these rates are
coarse prototype measurements, not precise estimates.

## Final weights
- GD logistic weights [clarity, legibility, repro, dup-diff] =
  [3.856, −4.648, 4.541, 6.473], bias −7.859.
- SoftMax-normalised GD weights = [0.060, 0.000, 0.119, 0.821] — dominated by
  duplicate-differentiation, consistent with the December losses being duplicate deaths.
- Honest flag: the GD **impact-legibility weight is negative** (−4.648). On this tiny,
  proxy-featured corpus that is a fitting artefact (legibility proxies correlate with
  the long, causal titles of the two Informative originals), **not** evidence that
  legible impact hurts a real report. It is recorded, not smoothed away, and is a
  reason these weights must not be reused outside prototype scope.
- Boosting feature gain was concentrated in dup-differentiation (18.98) and clarity
  (10.73), zero on the other two features — consistent with the tie.

## Survivorship caveat (mandatory)
**The model is trained on disclosed-report outcomes only — undisclosed outcomes are
invisible, so scores are presentation heuristics, not success probabilities.**
Programmes disclose selectively; duplicates' originals can sit outside public feeds
(both December originals were absent from the public feed and are in the gold set
only as verified seeds). Absence from the corpus is not proof of anything, and a
high presentation score says nothing about whether the underlying candidate is a
real, in-scope, non-duplicate security issue — that is what the hard gates decide.

## Hard vs soft (Matchgorithm layer)
SoftMax/GD/boosting scores are the **soft** layer only. The **hard** layer
(CP-SAT-shaped exact feasibility — Gate D pass, Gate C confirmed-security,
evidence invariance, scope compliance) runs before ranking and cannot be traded
off against a score: a violating variant is INFEASIBLE and excluded, and SUI-1
itself is candidate-level INFEASIBLE. See README.md.
