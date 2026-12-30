# Corpus v8 — December-streams attack on the learner gate (2026-12-29)

Lane C, local only. Nothing pushed, published, sent or submitted.
v7 was **not** overwritten: this is a new pack. Source dataset:
`../full-scope-corpus-2026-12-25/corpus-v7.jsonl` (306 rows,
sha256 `90cdf50039212a146accd18319ec305fc162b7087dda606db3a2af8409a4b8c1`,
recomputed and matched before building).

## Plain verdict

**The learner gate does not move. Learner still parked; hard gate remains
the product.** Mining every December stream named for this lane (DAG
directus-rs run 2026-12-27, IR replay, Swiss-cheese forensics, incident
responders, threat hunts, Node-CVE / GraphQL / nested / schema / writer
differentials, reinvestigation) produced **zero new vendor/CNA-settled
negatives** — no December pack contains a vendor or CNA settlement that
is not already in v7, and none was fabricated here. What the streams do
contain is **19 genuinely new internally-settled FP rows** (differential
or hunt probes with a recorded outcome, not in v7, distinct mechanisms),
which grow the corpus honestly without touching the vendor gate, plus a
large ineligible pool (static candidates, inconclusives, duplicates,
synthetic fixtures) that must not be counted by anyone.

## Dataset

- `corpus-v8.jsonl`: **325 records** = v7 306 + 19 new internal rows,
  IDs unique (asserted), `suppression_allowed=false` on all 325 rows
  (asserted programmatically), sha256
  `ae79d2cbce0bdfe9c6b1b8b17b4ddd0a872f7faa647dac0182e51775fb030512`.
- `candidates.jsonl`: 52 extracted candidate records from the December
  streams that were **not** admitted as new corpus rows, each with its
  classification and reason (duplicates, ineligible, synthetic, and the
  one internally-settled run-level record).
- New rows follow the v5–v7 convention for internal rows:
  `training.eligible=false`, settled_by `internal_differential_settled` /
  `internal_threat_hunt_settled` / `internal_dag_run_settled`, never
  vendor-gate rows. Provenance, privilege and execution context are
  transcribed from the source pack row for every new row; where a source
  row bundled several sub-claims (DOS-B-11, DOS-B-12) the row is counted
  **once** and flagged as bundled in its settlement reason.

## Recount table (programmatic, corpus-v8 scope)

| Measure | v7 (2026-12-25) | v8 (2026-12-29) | Δ |
|---|---|---|---|
| Total records | 306 | 325 | +19 |
| SECURITY_TRUE_POSITIVE | 125 | 125 | 0 |
| SECURITY_FALSE_POSITIVE | 119 | 138 | +19 |
| ENGINEERING_OBSERVATION | 54 | 54 | 0 |
| DISPUTED_VENDOR_POSITION (ineligible) | 6 | 6 | 0 |
| VERSION_SPECIFIC_BEHAVIOUR | 2 | 2 | 0 |
| **Vendor/CNA-settled semantic negatives (raw)** | **15** | **15** | **0** |
| Vendor/CNA-settled, mechanism-deduped (0765/0766) | 14 | 14 | 0 |
| Internally-settled FP (bounty/campaign/differential/hunt/DAG) | 104 | 123 | +19 |
| FP with privilege known | 30/119 | 46/138 | +16 known of 19 new |
| FP with performance context (execution.contexts field) | 15 (v7 headline: 16, broader basis) | 18 | +3 |
| FP with minimum privilege = admin (all settlement classes) | 10 | 13 | +3 |
| Vendor-settled FP with minimum privilege = admin | 7 | 7 | 0 |
| Settled ex-ante probabilities | 0/306 | 0/325 | 0 |

### Learner gate, honestly

| Gate component | Target | v8 actual | Gap |
|---|---|---|---|
| Vendor/CNA-settled semantic negatives | ~50 | **15 raw / 14 mechanisms** | **35 raw / 36 deduped** |
| Admin-context negatives (v7 headline basis: all FP, min-priv = admin) | ≥15 | 13 | 2 |
| Admin-context, vendor-settled only (strict) | ≥15 (implied) | 7 | 8 |
| Performance-context negatives | ≥15 | 18 (mostly internal, not advisory-standard) | numerically met, quality not |
| Ex-ante probability capture | required for calibration | 0/325 | unchanged — corpus growth alone cannot fix this |

The December streams were the wrong place to look for vendor settlements
and the right place to look for internal ones: every December run was
mitred testing Leo's own code or a local oracle, so by construction its
outcomes can only settle internally. Closing the remaining 35-row vendor
gap still requires the route Leo has not yet chosen (v7 README, Leo-only
remainder #1): primary-verified CNA-rejected pools beyond Open WebUI
(already at its one-third per-product cap, 5/15) and the kernel, with
per-record downstream-contest checks — the contested kernel
CVE-2025-0927 exclusion from v7 stands and was not revisited.

## The 19 new internally-settled rows

GraphQL differential (3): `GQL-02` (non-admin, functional),
`GQL-05` (non-admin, functional), `GQL-07` (mixed, functional).
Schema diff/apply (2): `SCHEMA-03`, `SCHEMA-04` (both admin, functional).
Nested relational (1): `NEST-05` (non-admin, functional).
Node-CVE differential (1): `NODECVE-08` (admin, performance — Node
11.17.4 admin relations PATCH crash, FP because admin-only, no boundary
crossed).
Threat hunt DoS/race (9): `DOS-A-01`, `DOS-A-12`, `DOS-A-15`,
`DOS-A-16` (unauthenticated), `DOS-B-11` (unknown, performance,
bundled), `DOS-B-12` (non-admin), `DOS-B-13` (non-admin, performance),
`DOS-C-08`, `DOS-C-09` (unknown; source privilege n/a).
Threat hunt injection/auth (2): `THIA-04` (non-admin/read-granted,
CWE-89), `THIA-07` (unauthenticated, CWE-347).
DAG directus-rs run 2026-12-27 (1): `DAG27-01` — the first run's anon
GraphQL GET 405 denial was misclassified as a candidate; the
classification fix (only unauthenticated success or 5xx creates a
candidate) and the clean 22/22 re-run settle it internally. This is the
only new semantic negative in that pack: the re-run's 22 probes are
controls over surfaces already in the corpus, **not** 22 negatives.

## What was refused, and why (see `candidates.jsonl` for all 52)

- **Duplicates of v7 (11):** `SI-01..08` are exact title/summary
  duplicates of v7 `SI-SI-01..08` under shorter IDs;
  `DRS-CORPUS-001` is the already-counted vendor Directus
  collections-create row; `WMG-03` is the same mechanism as v7
  `FGPG-04` (writer create read-back `secret:null`, no leak). The
  reinvestigation pack's privilege/performance variants are evidence
  *for* that same Directus row, not new rows.
- **Static, reproduction owed (23):** all 14 `THC-*` privesc rows —
  the source rows themselves state `reproduction=owed_live…` and
  `clean_control=owed_live`, including the 7 `control_static` rows (a
  static control is not a settled negative) — and all 9 `GQL-PERM-*`
  rows, which are static/unit test *expectations* with no verdict.
- **Inconclusive = debt, excluded (11):** `NODECVE-03..07, 09`,
  `NDT-GQLFULL-01`, `NDT-NESTED-01`, `DOS-A-18`, `DOS-B-14`,
  `DOS-C-10`.
- **Absence is not settlement (3):** `NDT-WS-01` (no ws route in tree),
  `THIA-05` (surface unrouted, seam debt owed), `THIA-06` (FP label
  with an open symlink-canonicalisation residual).
- **Synthetic fixtures (3 groups, 0 rows):** IR replay (7 fixture
  events), Swiss-cheese forensics (7 fixture events), incident
  responders fixture. Both packs state the discipline themselves:
  counterfactuals never enter the factual corpus, and branches are
  labelled `counterfactual_not_a_fact`. Synthetic negatives remain
  refused, as in every prior corpus version.
- **Run-level, not a row (1):** the DAG 2026-12-27 run as a whole —
  internally settled (0 candidates, 0 validated findings, submit gate
  deliberately not approved), recorded in `candidates.jsonl` so the run
  is not lost, but not inflated into probe-count rows.
- Not negative candidates at all (excluded by source label, not
  itemised): the TP / TP-fixed / engineering / documented-by-design
  rows in the same packs (e.g. `DAUTH-*`, `DOS-A/B/C` TP rows,
  `NDT-*` TP-fixed rows, strangler-audit non-FP rows, `WS-*`).

## Leakage notes (v8, programmatic recount)

- Boundary: FP with empty `boundary_crossed` **138/138** vs TP
  117/125 with a boundary recorded — total separation, unchanged in
  kind from v7 (119/119 vs 117/125 on the same basis).
- CVSS present: TP **111/125** vs FP **6/138** — unchanged; all 19 new
  rows carry no CVSS, so this separator *worsens* slightly.
- Privilege unknown: FP **92/138** (was 89/119) vs TP 13/125 — the one
  separator that improved, because 16 of the 19 new internal rows have
  a recorded minimum privilege; proportionally FP unknown fell from
  74.8% to 66.7%.
- New-row provenance is itself a separator: all 19 new FP rows share
  `stratum=dec_streams_v8_internal`, internal `settled_by` values and
  `training.eligible=false`, none of which any TP row has. A learner
  trained on v8 would still learn provenance and missingness, not
  vulnerability semantics — the v7 leakage verdict stands verbatim.
- Concentration: vendor-settled class unchanged (Open WebUI 5/15 at
  the one-third cap; Strapi 3; rest singletons). The internal class is
  now even more single-product: 123/123 internal FP rows are
  directus / directus-rs.
- Calibration: 0/325 rows carry an ex-ante probability. No calibration
  upgrade is available from this growth; the ML packs
  (bayesian-lastlayer, lambda-centred, matchgorithm-valley) still cite
  the superseded 232-record / 7-vendor-settled corpus and remain
  superseded by v8 (325 / 15 / admin-all-FP 13).

## Rules applied

Genuine settled only; vendor settlement only from a vendor/CNA record
or Leo's documented vendor case — never inferred from an internal
probe; internal settlement only from a source row recording an outcome
(differential match, probe result, or verdict FP), never from a static
candidate, an expectation, an inconclusive, or a fixture;
`suppression_allowed=false` everywhere; mechanism dedupe before
counting (0765/0766, WMG-03/FGPG-04, SI/SI-SI, DRS-001/Directus);
three labels keep separate lifecycles; disputed rows (6, from v7)
remain ineligible and uncounted.

## Leo-only remainder

Unchanged from v7, plus one sharpening: (1) choose the hunt route for
the remaining **35** vendor-settled negatives — December's own streams
are now demonstrably exhausted for that purpose (this pack is the
evidence); (2) any learner promotion, suppression, or ex-ante
calibration claim remains unsupported and Leo-gated.
