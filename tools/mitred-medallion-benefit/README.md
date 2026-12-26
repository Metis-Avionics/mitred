# mitred benefits from daf-medallion — 2026-12-26

Local prototype. Leo authorised; draft-PR lossy update attempted
separately (see Push status). Nothing merged or published.

## Plain verdict

**mitred now consumes daf-medallion gold end-to-end, not just stores
it:** bronze evidence → silver canonicalise/quarantine → gold quality
gate → hybrid index → Rig focus working set (rest externalised,
counted) → living.toml sync history with replay → deterministic
evidence-report annex citing only report-ready gold with full
bronze→silver→gold lineage. That is the benefit Leo asked for:
curated, lineage-carrying context in the agent loop and the report,
with everything not cited accounted for by name.

Built by importing the proven prototypes, copying none:
`medallion-gold-wiring-2026-12-25` (bronze→gold→index+living),
which itself imports `thedaf-medallion`, the hybrid index, and
living.toml. The Rust `daf-medallion` crate (theDAF PR #69, unmerged)
is the production contract this mirrors; gold shape is the same.

## What the join adds (`src/mitred_medallion.py`)

- `benefit_run(records, tenant, base_living, store, focus_query)` —
  one Rig-loop pass. Working set = top gold hits for the focus query;
  remaining gold stays externalised in index/living and is counted.
  Replay upto the decision proves gold arrival is in history.
  Re-running identical inputs is a proven no-op (`applied: 0`).
- `evidence_annex(...)` + `annex_markdown(...)` — deterministic
  annex section (byte-identical markdown, annex hash) for the
  evidence report. Annex altitude: framework names allowed here,
  never at board altitude.
- Fail-closed contract:
  - Only `report_ready` gold (framework-mapped, quality-gated) is
    cited. Unmapped gold is named under "Excluded from citation".
  - Quarantined and held records named with reasons; never reach
    index, living history, or citations. Nothing silently dropped,
    nothing silently promoted.
  - Tenant mismatch anywhere refuses the whole run by name;
    unknown-tenant query returns zero hits.
  - Calibration label on every annex: **AP-labelled context, not a
    verdict**; signed FindingPolicy gate still arbitrates promotion
    to a finding. Gold never scores itself.

## Evidence (scoped)

- `python3 -m unittest discover -s tests`: **5/5 passed,
  prototype-package scope** (Python stdlib, zero-dependency).
- Fixture accounting: bronze 4 → silver 2 → gold 2, cited 1
  (attack=T1190, cwe=CWE-862, completeness 1.0, lineage
  brz→slv→gld with content hash), excluded-unmapped 1,
  quarantined 2 (duplicate + invalid), held 0.
- Focus set 1, externalised gold 1, living sync logs 2,
  idempotent re-run, annex hash stable across runs.
- Example output: `evidence/example-output.txt`.

## Honest limits

- Prototype join over the Python medallion/hybrid/living prototypes;
  not yet wired into the mitred Rust workspace or report renderer,
  and not consuming the Rust `daf-medallion` crate directly
  (cross-repo; PR #69 unmerged, so `main` does not carry it).
- Vector lane is deterministic hashing, not semantic embedding
  (model2vec seam exists separately, off by default).
- Bronze/silver persistence tiers and PQC envelope remain
  design/metadata only in daf-medallion; gold is AP context.
- Fixture scale; ranking demonstrated, not relevance-measured.

## Push status

Draft-PR lossy update: see final report to parent (attempted under
Leo's push-all-work authorisation; lossy-labelled, no merge).

## Human gates

Merge theDAF PR #69 (daf-medallion) and mitred draft PRs; wire the
Rust crate into mitred workspace/report renderer as the production
follow-on; workflows permission or bundle push for full history.
