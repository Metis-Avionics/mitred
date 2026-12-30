# Lead Labelling Protocol — B6 (PREPARED GATE, not yet executed)

Scope: stratified sample of static pattern leads from the 6 full local cycle
repos (mitred, theDAF, theSix, economic-prv, directus-rs, theLiGI), drawn from
the 5,074 pattern leads counted in
`mitred-cycles-medallion-polars-2026-12-29` (bronze/silver scan payloads).
Worksheet: `labelling_worksheet.jsonl` / `.csv` in this lane — 180 leads,
30 per repo, labels **BLANK**.

## Status and honesty rule

- This pack **prepares** the labelling gate. No lead in the worksheet has been
  labelled by this lane, and **an agent's labels are not human ground truth**
  and must never be presented as such.
- The only label run executed so far uses `synthetic_labels_SYNTHETIC.jsonl`
  (deterministic hash placeholders) to prove the precision pipeline runs
  end-to-end. Its output (`synthetic_precision_output.json`) is stamped
  SYNTHETIC and is **not a measurement**.

## Why a sample at all

Per the 2026-12-30 medallion insights pack (§1): 5,074 pattern leads → 0
validated findings, and verify is deterministic re-enumeration (inventory-hash
match), not semantic adjudication. Per-lead truth is therefore UNMEASURED.
This sample is the measurement instrument: once human-labelled, it gives
verify a real TP/FP rate per pattern class and per repo.

## Sampling design (already applied; see `sample_composition.json`)

- Frame: cycle `pattern_counts` per repo (bronze scan stage). Bronze/silver
  carry only aggregate counts, not per-lead file/line, so per-lead context was
  re-enumerated from the local clones with the cycle scanner's exact patterns
  and rules (`run_cycles.py`: PATTERNS, SKIP_DIRS, SRC_EXTS, 512,000-byte cap).
  All 6 clone HEADs matched the cycle scope heads at sampling time; dirty
  working trees are recorded per repo in `sample_composition.json`, so small
  re-enumerated-vs-cycle count deltas are expected and documented there.
- Stratification: 30 leads per repo (180 total), allocated across the pattern
  classes (expect, test_attr, unwrap, unsafe, todo, fixme) proportionally to
  the cycle counts, with a minimum of 3 per non-empty class per repo where the
  class has at least 3 leads (capped at class size). Deterministic RNG seed
  20261230 (`src/build_worksheet.py`), so the sample is reproducible.
- Each worksheet row carries: repo, file, line, pattern class, the matched
  line as snippet, one line of context before/after, the file's churn
  (commit touches, from `git log --name-only` over the clone), and the repo's
  commit count at sampling time.

## Label definitions

Judge the lead **in its context** (snippet + surrounding lines + file role),
not the pattern in the abstract.

- **TP** — the lead points at a real defect or risk worth a finding
  candidate: e.g. an `unwrap`/`expect` on a value that can actually be
  absent/erroneous on a reachable, non-test path; an `unsafe` block whose
  invariants are not demonstrably upheld; a `todo`/`fixme` marking unfinished
  behaviour that is reachable in production use.
- **FP** — benign idiom or style: e.g. `unwrap` on a provably infallible
  value, `expect` with a genuine invariant in initialisation, any pattern
  inside test code (`#[test]` modules / test files) that cannot ship, a
  `test_attr` lead itself (it marks a test, not a defect — label FP unless
  the test itself is the risk, and say so in notes).
- **UNCERTAIN** — context is insufficient to decide (generated code, unclear
  reachability, missing invariant evidence). UNCERTAIN is a debt marker, not
  a verdict: it is excluded from the precision denominator and reported
  separately, and a high UNCERTAIN rate is itself a finding about the lead
  format (leads need more context), not about the code.

One label per lead: `human_label` ∈ {TP, FP, UNCERTAIN}. Use
`labeller_notes` for the one-line reason, especially for TP and UNCERTAIN.

## Who labels

- A **human** labels. Leo labels only if he chooses to; this gate does not
  require him — any competent human reader of Rust who was not the sampler
  may label. Until a human completes the sheet, per-lead precision remains
  UNMEASURED and no downstream claim may cite this pack as a measurement.
- Agent labels, if ever produced for triage, must live in a separate file,
  be marked agent-generated, and must not be merged into `human_label`.

## Double-labelling and adjudication

- A second human independently labels a fixed subset: **every lead whose
  pattern class is `unsafe` or `todo`/`fixme` in the sample, plus a random
  20% of the remaining leads** (same seed discipline; subset is derivable
  from the worksheet). Second labels go in `second_label`, blind to
  `human_label`.
- Agreement is reported as raw agreement % and Cohen's κ over the
  double-labelled subset (TP/FP only; UNCERTAIN pairs reported separately).
- Disagreements are adjudicated by discussion between the two labellers (or
  a third human if they cannot agree); the outcome goes in
  `adjudicated_label`. Precision is computed on `adjudicated_label` where
  present, else `human_label`. Un-adjudicated disagreements stay visible in
  the output — they are never silently dropped.

## How precision is computed (script ready: `src/precision_pipeline.py`, Polars)

- Per pattern class, per repo, per repo×class, and overall:
  **precision = TP / (TP + FP)**. UNCERTAIN excluded from the denominator,
  counted and reported alongside. Unlabelled rows count as coverage loss.
- Wilson 95% intervals should accompany any per-class precision quoted
  outside this pack (n=30/repo is a calibration sample, not a census);
  classes with TP+FP < 10 are reported as low-n and must not drive weighting
  changes alone.
- The pipeline has been proven end-to-end against SYNTHETIC placeholder
  labels only (`synthetic_precision_output.json`, stamped SYNTHETIC).

## What a completed sheet would change

1. **Churn-weighting fit** — verify-stage prioritisation currently has
   nothing to fit. Per-class precision (especially the expected low
   precision of `expect`/`test_attr`, 75.4% of all leads) is the input that
   justifies down-weighting noise classes, and per-file churn can then be
   tested as a precision predictor on labelled data instead of asserted.
2. **Learner gate re-evaluation** — a real per-pattern precision table is
   one input to re-evaluating the learner gate; it does **not** by itself
   un-park the learner. The corpus-side gate is unchanged by this pack:
   provenance.source-only leakage on corpus v8.1 is still 0.9231 and
   vendor-settled negatives are still 15 raw / 14 deduped (see this lane's
   B7 results). Learner stays parked.
3. **Verify semantics** — if a class's precision is near zero at adequate n,
   that class is a candidate for demotion from lead to inventory statistic;
   if a class (e.g. `unsafe`) shows real precision, it earns deeper
   per-lead context in the next cycle run.

## Rules carried from the corpus discipline

- `suppression_allowed=false` everywhere: a labelled FP lead is calibration
  evidence, never a suppression or a permanent exemption for that pattern,
  file, or repo.
- No lead in this sample is a finding. Labels calibrate the funnel; they do
  not promote any individual lead to a validated finding.
