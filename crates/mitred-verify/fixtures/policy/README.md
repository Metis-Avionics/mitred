# Policy evidence fixture — dataset v2 (2026-12-25)

Policy evidence reference for `mitred_verify::policy`. Not training data
for a promoted learner: the advisory model is parked (provenance and
missingness leakage — see the source pack's NEGATIVE-CORPUS.md).

- `dataset-v2.jsonl` — 232 records: 111 Directus advisory true
  positives, 100 core semantic negatives, 14 fixture controls, 7
  excluded from training. Includes Leo's collections-create case
  (`MITRED-DIRECTUS-COLLECTIONS-CREATE-2026-12-19`) as the single
  vendor-settled Directus negative, labelled
  SECURITY_FALSE_POSITIVE + ENGINEERING_OBSERVATION +
  VERSION_SPECIFIC_BEHAVIOUR, `is_cve: false`.
- `schema-v2.json`, `summary-v2.json` — schema and composition summary.

Source pack: `directus-cve-policy-classifier-2026-12-25` (harvested
2026-12-25 from OSV, GitHub advisories and NVD, plus settled internal
negatives; provenance per record, conflicts retained). Refresh by
re-harvesting there and copying the versioned files; never edit records
in place to make a model look better.
