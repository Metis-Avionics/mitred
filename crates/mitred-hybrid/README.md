# mitred-hybrid

Bayesian-Financial Informed GNN Hybrid: GNN-proposed candidates ranked
by expected loss — Bayesian posterior × company-size-scaled exposure
mean — so probe order follows quantified exposure, not model confidence
alone.

Hard caveat, enforced in the types: **uncalibrated financial outputs
are never presented as results.** Every figure carries a
`CalibrationState` (`Calibrated { evidence }` /
`Uncalibrated { reason }` / `Refused { reason }`) that propagates
worst-first through scaling, ranking, rendering, and quad emission
(`urn:mitred:graph:economics`). The company-size multipliers
(×0.25/×0.5/×1.0/×2.5/×6.0) are documented UNCALIBRATED placeholder
constants, so every size-scaled figure is labelled `Uncalibrated` until
a loss dataset fits them. Fail-closed throughout: missing, non-finite,
mixed-currency, or refused inputs refuse the computation with a typed
error.

Plain-data standalone crate (own `[workspace]`, serde/serde_json only,
no sibling-crate dependencies). Design and honesty record:
`docs/bayesian-financial-gnn-hybrid.md`.
