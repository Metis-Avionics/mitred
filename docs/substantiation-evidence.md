# Substantiation evidence — engine-side spec

Status: record type + validation implemented in
`crates/mitred-calibrate/src/substantiation.rs` (branch
`pack/jason-substantiation-2026-12-18`, local only, not pushed).
Observer/transport/persistence are **not** implemented here; this is
the contract an independent observer (e.g. OpsWatch driving Chromium)
ingests against.

## Idea

A remediation projection claims a mitigation trajectory: by checkpoint
day *d*, *x*% of baseline exposure should be mitigated, leaving a
projected remaining exposure and cost of delay. Independent
operational evidence checks whether the outcome actually changed.
Expected vs substantiated reduction is compared, divergence is named,
remaining exposure and cost of delay are repriced from the
substantiated figure, and the settled checkpoint feeds calibration —
under the existing rule that calibration upgrades only on settled
outcomes, above a minimum settled floor
(`MIN_SETTLED_DEFAULT = 30`).

## Record

`SubstantiationRecord`: `action_ref`, optional `finding_ref`,
`checkpoint_day`, `expected_mitigated_pct`,
`substantiated_mitigated_pct`, `evidence[]` (`reference` +
`sha256_hex`), `observer`, `observer_independent` (caller attestation),
`verdict` (`substantiated` / `partial` / `refuted` / `inconclusive`),
`remaining_exposure` repricing inputs (`baseline_expected_loss`,
`currency`, `cost_of_delay_per_day_at_baseline`,
`delay_horizon_days`), and `provenance` (`source_system`, `method`,
`recorded_at`).

## Validation (fail-closed)

- Percentages finite, in `[0, 100]`; monetary inputs finite,
  non-negative; refs/observer/provenance non-empty; evidence hashes
  64 hex chars.
- Any verdict except `inconclusive` requires ≥1 evidence reference
  and an independent observer. Unevidenced or self-attested
  substantiation is refused, not downgraded.
- Verdict must agree with the numbers within a tolerance (default
  5 percentage points, caller-overridable): `substantiated` = met or
  exceeded projection; `partial` = real but materially short;
  `refuted` = materially no mitigation where material mitigation was
  projected. A verdict the numbers contradict is refused.
- Divergence is named: `AsProjected` / `Shortfall` / `Exceeded` /
  `Inconclusive`, with the gap in percentage points.
- `inconclusive` is inert: it cannot count toward the settled floor,
  cannot move a calibration parameter, and cannot reprice remaining
  exposure. Any number of inconclusive records is still zero settled
  outcomes.
- Batch ingest validates every record (one invalid record refuses the
  batch) and refuses a repeated `(action_ref, checkpoint_day,
  observer)` checkpoint, so one checkpoint cannot inflate the floor.

## Repricing

From the substantiated percentage, against the projected trajectory:
remaining exposure `baseline × (1 − substantiated%)` vs projected
`baseline × (1 − expected%)`, their divergence, and cost of delay per
day at each remaining fraction plus the divergence totalled over the
delay horizon. Positive divergence = worse than projected. Refused
for inconclusive checkpoints.

## Calibration ingestion

Eligible (validated, non-inconclusive) records are settled outcomes.
`calibrate_mitigation_effectiveness` folds the mean mitigation ratio
`substantiated / expected` into a mitigation-effectiveness parameter,
bounded per update to `[0.5, 2]`, refused below the settled floor
with the parameter untouched; a fitted parameter is
`FITTED_UNVERIFIED` until held-out evidence verifies it, as elsewhere
in `mitred-calibrate`. The record is deliberately not converted into
a binary `SettledOutcome`: an expected mitigation percentage is not a
probability, and partial magnitude is retained, not flattened.

## Open integration decisions (not claimed here)

- Who attests observer independence, and how that attestation is
  signed/anchored (evidence hashes are shape-checked only; verifying
  artifacts hash to them is the integrator's job at ingest).
- Cross-batch deduplication and persistence of settled checkpoints.
- Observer implementation (OpsWatch/Chromium journeys, probe design,
  checkpoint scheduling) and report rendering of divergence/repricing.
- Whether mitigation-effectiveness calibration also feeds the
  Almgren–Chriss duration/accrual parameters, or stays separate.
