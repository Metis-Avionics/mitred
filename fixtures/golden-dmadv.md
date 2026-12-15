# DMADV report — the mitred CI self-dogfood pipeline (DMADV onboarding)

- phase: Verify

## Define

- opportunity: the mitred repository CI (raw-git sha256 materialization + sibling pins) is the new process
- requirement 'the pipeline resolves byte-exactly everywhere' -> metric locked resolve target cargo metadata --locked green on every run (traced: the pinned sibling clones, the sha256 raw materialization)
- requirement 'the readout lands without rewriting history' -> metric rolling commit target fast-forward-only, [skip ci] (traced: the retry loop)
- stakeholders: the wave runners, the consumer watch pipeline
- GRC linkage: client grc-client-mitred-self / process grc-process-ci-onboarding

## Measure

- baseline: pipeline cycle time [minutes] n=24
- MSA: Gage R&R: %GRR 12.0 (acceptable), 11 distinct categories — PASS = true

## Analyze

- concept one materialization module shared by both jobs: the lowest residual risk: one doctrine, two callers
- concept per-job inline scripts: rejected: the doctrine drifts between jobs
- direction: one materialization doctrine, inline but byte-identical, pinned per living.toml cadence

## Design

- scorecard reproducibility: weight 0.40 score 5.00 -> weighted 2.0000
- scorecard loudness of failure: weight 0.30 score 4.50 -> weighted 1.3500
- scorecard bump cost (one commit): weight 0.30 score 4.00 -> weighted 1.2000
- scorecard total (weighted): 4.5500
- tolerance the mitred materialization: 64-hex pin byte-equal assert (the pin is the identity of the run — zero tolerance)
- tolerance the sibling pins: 40-hex + version-string asserts (the version strings carry the lock contract)

## Verify

- capability: Cp 2.5000, Cpk 2.4673 (CI [1.9803, 3.0891]), Pp 2.4767, Ppk 2.4443, sigma level 7.4019
- criterion: Cpk >= 1.00 -> PASS true
- derivation: capability: mu=22.59813431171828, sigma_within (from the passed SPC baseline), sigma_overall=1.0093956874300956, LSL=15, USL=30; Cpk CI=monte-carlo splitmix64/seed 42 (95%, N=2000 resamples)

## Transition record

- Define -> Measure (the upstream chain re-verified at the gate)
- Measure -> Analyze (the upstream chain re-verified at the gate)
- Analyze -> Design (the upstream chain re-verified at the gate)
- Design -> Verify (the upstream chain re-verified at the gate)
