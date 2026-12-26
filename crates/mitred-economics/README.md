# `mitred-economics`

The risk-financial suite: CVSS correlation onto the ontology crosswalk,
Monte-Carlo loss quantification with the convergence harness, BSM/Black-76
pricing with contracted assumptions, Almgren-Chriss mitigation scheduling
under hard regulatory deadline constraints, the regulation deadline
registry, the machine-checked GRC tenant, the deterministic risk-financial
report, and the `mitred gate economic` gate set.

**Status: ECONOMIC GATES IMPLEMENTED (`mitred gate economic` +
`mitred report risk-financial`, 2026-12-15).** The DCF/NPV per-market
builder (`run_dcf`), the three-statement effects
(`three_statement_effect`), and the whole-engagement executive summary
(`executive_summary` / `executive_summary_for`) are implemented; the
discount rates they consume are UNCALIBRATED placeholders, and the
summary's `inconclusive` section names every input it could not prove.
See `docs/economics.md` (Status — MITRED-ECON wave) for
the full inventory, the PR #9 reuse decision (the convergence harness is
native, the prv engine stays behind the `prv-engine` feature for the 100M
production run), the contracted pricing assumptions, and the Almgren-Chriss
mapping table with its honest limits.

## CLI

```text
mitred gate economic
  → seven PASS/FAIL gates against the embedded validated GRC tenant
    (the healthcare data-centre operator): convergence, monotonicity,
    deadline feasibility, ALE ≤ asset, control coverage, registry
    markets, cost sum. Exits non-zero on any failure.

mitred report risk-financial --tenant fixtures/econ/healthcare-dc.toml \
    --out reports/risk-financial.md --json-out reports/risk-financial.json
  → deterministic markdown + JSON: per surface (severity table → loss
    curve → BSM premium + implied vol → AC schedule → 800-53 controls
    to execute next), then the deadline calendar and the cents-exact
    cost breakdown. Two-run byte equality asserted before the write.
```

Every number in the report carries its provenance; every schedule carries
its preregistered baselines; every assumption is in the contract, never
implied.
