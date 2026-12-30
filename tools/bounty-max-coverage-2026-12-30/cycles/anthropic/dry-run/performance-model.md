# Performance model — Anthropic report-variant DRY RUN (prototype scope)

**DRY RUN — machinery proof only.** The subject lead was killed at Verify in the
Anthropic cycle (ANT-1, memory-tool path escape); this model ranks *presentations of a dead lead* to prove the
variant-ranking machinery. Scores are presentation heuristics, **not success
probabilities**, and no score here can promote the lead (see the hard
feasibility layer in `README.md` — the candidate itself is INFEASIBLE).

## Features (per variant, each 0–1)

| Feature | What it measures | Formula (rubric-coded template subscores) |
|---|---|---|
| `triage_clarity` | Can a triager parse asset + mechanism + scope from title and opening structure in seconds? | 0.55·title specificity + 0.45·structure clarity |
| `impact_legibility` | Is the impact concrete, bounded, and precondition-explicit rather than generic risk language? | 0.70·impact-statement score + 0.30·severity-phrasing score |
| `reproduction_completeness` | Are the steps complete and presented in an order a reproducer can follow? | 0.55·structure repro score + 0.45·evidence-ordering score |
| `duplicate_differentiation` | Does the text state, sharply, how this differs from already-known/documented material? | 0.55·severity/differentiation sharpness + 0.25·title differentiation + 0.20·impact differentiation |

Template subscores are assigned at template-authoring time against the rubric
below (specificity of asset/mechanism naming, precondition explicitness,
step order, differentiation explicitness). They are coded judgements, not
measurements of live triage behaviour.

## Rubric provenance — where the pattern comes from

- **Disclosed-report corpus pattern (survey lane).** The bounty-max-coverage
  survey lane built its competition signal from vulntel's corpus of 14,650
  disclosed HackerOne reports (crawled 2026-12-30; see the lane README in
  `../../README.md`). The pattern coded here: disclosed reports that were
  paid / survived exhibit complete reproduction steps, legible bounded
  impact, and explicit differentiation from prior work; disclosed reports
  closed as duplicates characteristically collapse on differentiation
  (the issue was already known, however well written up), and reports
  closed informative characteristically collapse on impact legibility or
  reproduction completeness.
- **The two December Vercel duplicate closures (report-level ledger
  outcomes).** HackerOne #4329581 (Next.js image-optimizer cache-key
  ambiguity/poisoning) and #4329599 (Turborepo Strict Mode credential
  passthrough), both submitted 2026-12-19 and closed the same day as
  duplicates of #3884838 (filed July 2026, Informative) and #3750161
  (filed May 2026, Informative) respectively — see
  `~/workspace/metis/finish/bounty-loss-ledger-gates-2026-12-30/ledger-entries.jsonl`.
  Both findings were real and well-evidenced; both died purely on
  duplicate-differentiation. That is why differentiation carries the
  largest fitted weight (below).
- **Directus collections-create (report-level ledger outcome).** Vendor
  classified it an engineering observation, not a security issue: impact
  legibility *as a security impact* failed classification (Gate C's origin
  case). Coded as a negative outcome with mid differentiation and low
  security-impact legibility.

## Corpus used for fitting (27 entries, coded — prototype scope)

- 3 **real report-level outcomes** (the three cases above; features
  rubric-coded from their recorded evidence; all label 0 = not paid).
- 24 **pattern archetypes** coded from the disclosed-corpus pattern:
  12 paid/surviving archetypes (all four features high) and 12
  duplicate/informative archetypes whose weakness rotates by class
  (differentiation collapse / impact illegibility / incomplete repro /
  triage opacity). Archetype coding rules are implemented verbatim in
  `harness/src/main.rs` (`corpus()`).

Archetypes are pattern-coded exemplars, **not** per-report scrapes of the
14,650-report corpus. Treat fitted numbers accordingly.

## Fitting (Matchgorithm soft layer)

- **SoftMax scoring:** 2-class softmax (logistic) over the four features;
  variant score = fitted P(paid/surviving class).
- **Stage 1 — gradient descent:** full-batch logistic regression, lr 0.5,
  2,000 epochs, initialised at the rubric weights.
- **Stage 2 — boosting:** gradient boosting of the GD logit with decision
  stumps (40 rounds, lr 0.3, logistic loss).
- **Holdout:** stratified deterministic holdout, every 3rd entry per class:
  train 18, held-out 9. All error rates below are **held-out only**,
  classification error at the 0.5 probability threshold.

### Held-out error rates (n = 9, so one entry = 0.111)

| Stage | Held-out error |
|---|---|
| Initial rubric weights [0.30, 0.25, 0.25, 0.20], bias −0.50 | **0.5556** (5/9) |
| After gradient descent | **0.0000** (0/9) |
| After boosting | **0.0000** (0/9) |

**Plain reading:** gradient descent decreased held-out error (0.5556 →
0.0000). **Boosting did not decrease it further** — the held-out error was
already at the floor after GD, so boosting earns no improvement claim on
this corpus; it only re-fits the training residuals. The initial rubric
weights performed worse than chance on the holdout because a linear
weighted sum cannot express the corpus pattern (a report with one
collapsed feature — e.g. near-zero differentiation — is a loss however
strong the other three are); GD learned exactly that asymmetry, loading
differentiation far above the rest.

### Final weights

- Rubric (initial): clarity 0.30, impact 0.25, repro 0.25, differentiation 0.20.
- GD-fitted logit weights: clarity 2.789, impact 3.801, repro 3.453,
  differentiation 11.491, bias −14.867. Normalised shares: clarity 0.130,
  impact 0.177, repro 0.160, **differentiation 0.534**.
- Boosting: +40 stumps applied on top of the GD logit (full stump list is
  reproducible from the harness; held-out effect: none, see above).

## Survivorship caveat (mandatory)

This model is trained on **disclosed-report outcomes only**. Undisclosed
outcomes are invisible by design: reports that were never disclosed
(including rejected, duplicate and informative reports a programme chose
not to disclose, and everything about private programmes) do not appear
in the corpus, so the fitted pattern describes *what disclosed survivors
look like*, not the true base rates of submission outcomes. Scores are
presentation heuristics for ranking variants against each other — never
probabilities that a report will be paid, and never evidence about the
underlying finding. In this dry run the point is moot by construction:
the lead is Verify-killed and candidate-INFEASIBLE regardless of score.
