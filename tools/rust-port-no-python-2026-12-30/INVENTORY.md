# No-Python programme — full Python inventory — 2026-12-30

Leo's directive: no Python — all pipeline machinery in Rust. This inventory
classifies **every** Python artifact across the mitred programme. It ports
nothing and deletes nothing.

## Method and scope

- Scanned: all `*.py` under `~/workspace/metis/finish/` (all dated packs),
  `~/workspace/custom-skills/`, and the top-level `~/workspace/metis/`
  tooling dirs that contain `.py` producing cited numbers (`theDAF/`,
  `theSix/`, `threat-graph/`, `mitred-py-91dd6b5/`, `bounty/calibration-ledger/`;
  top-level `mitred/` itself contains **0** `.py` — it is already Rust).
- `find` pruned `target/`, `node_modules/`, `.git/`; `__pycache__` excluded.
- Deduplication is by **SHA-256 content hash**: files with identical bytes
  are one canonical artifact; every other location is a copy.
- `~/workspace/custom-skills/` contains **0** `.py` files (the mitred skill
  is Markdown + references only; it *invokes* the pipeline below, it is not
  itself Python).

## Summary counts (reconciled, see Verification)

| Category | Count |
|---|---|
| Total `.py` files found (finish/ + custom-skills/, pass 2) | **9,168** |
| Third-party / vendored environment (not programme-authored, not a port target) | 7,481 |
| Programme-authored `.py` files | 1,687 |
| — unique canonical contents (by SHA-256) | **363** |
| — duplicate/copy files (identical bytes elsewhere) | **1,324** |
| Canonical: **LOAD-BEARING** | **71** unique files (≈30 distinct artifacts) |
| Canonical: **ONE-OFF / SUPERSEDED** | **292** unique files |

Third-party/vendored breakdown (excluded from classification, listed so the
total reconciles): `.venv`/`venv` site-packages (theDAF-unhappy 2,335;
medallion-cycles-insights 1,313; others), CPython 3.13 stdlib inside the
Crossfyre/plessor toolchain bundles (scanner-lanes 534; bounty-max-coverage
toolchain), and bounty-target clones under `bounty-max-coverage-2026-12-30/
cycles/*/clones/` (Chia/Arc/Circle/Plaid target code — targets, not machinery).
Top-level equivalents (Podman image layers under `security-gates/` and
`helix-dev/`, OWASP ZAP's own scripts under `security-gates/tools/ZAP_2.16.1/`)
are likewise third-party and excluded.

Copy hotspots: the mitred Python tree (`scripts/security/`, `scripts/dogfood/`,
`tools/`) is snapshotted into ~42–104 packs each — e.g. `validate_findings.py`,
`normalize_findings.py`, `baseline_diff.py` exist in **104 identical copies**
each, `aggregate_findings.py` in 104 (98+6 variant), `sqlmap_targets.py` in 62,
`power_of_ten_rust.py` in 49. The theDAF Python prototype tree exists in 7
identical pack copies. In `thedaf-build-list-pr-2026-12-30`, the `stage/` and
`push/` dirs are exact duplicates of each other (4 files × 2: 
`gold_lineage_validator.py`, `medallion_quarantine.py`, `quarantine_v2.py`
— a renamed copy of `medallion_quarantine.py`, identical hash — and
`stage_policy_evidence.py`); counted once, locations as listed there.

## LOAD-BEARING table (71 unique files, grouped by artifact)

Port status key: **DONE** = Rust port exists · **IN PROGRESS** = sibling lane
in this pack (`rust/run-cycles-rs`, `rust/corpus-tools-rs`,
`rust/quaternion-ekf-rs` + differentials) · **NOT PORTED** = no Rust equivalent found.

| # | Artifact (canonical path under `finish/`) | Produces | Cited by | Port status | Priority |
|---|---|---|---|---|---|
| 1 | `policy_check.py` — `policy-complexity-poweroften-release-2026-12-30/src/` (+2 variants: `build-list-execution-2026-12-30/lane2-policy/`, incl. `harness.py`, `attestation.py`, `rerun_real_repos.py`, `stage_policy_evidence.py` copy) | Repo verdicts, blocking sets, hash-chained maintenance ledger, HMAC certificates/refusals for 9 repos | policy-complexity pack; this pack's README | **DONE** (`rust/policy-check-rs`, 9/9 differential) | — |
| 2 | `stage_policy_evidence.py` — `thedaf-build-list-pr-2026-12-30/stage/crates/daf-medallion/reference/` (+push copy) | The pe-2/pe-5 evidence the policy checker consumes (TP/FP rates, corpus/learner state) | build-list execution pack (B5) | **NOT PORTED** | P1 — checker is Rust but its evidence producer is still Python |
| 3 | `run_cycles.py` — `mitred-cycles-medallion-polars-2026-12-29/src/` (+ lane-1 variant in `build-list-execution-2026-12-30/lane1-medallion/originals/`, + `run_cycles_original_2026-12-29.py` in the quarantine-reinvestigation pack; + `test_cycles.py`) | The 9-repo cycle runs: 81 HMAC stage receipts, bronze/silver/gold medallion dataset, win/loss ledger entries | mitred-cycles pack; MEMORY 2026-12-29 nine-repo cycles | **IN PROGRESS** (`rust/run-cycles-rs`, differential-cycles/) | — |
| 4 | `medallion_quarantine.py` — cycles pack `src/` (renamed copy `quarantine_v2.py` in thedaf-build-list-pr; v2 as `quarantine.py` + `test_quarantine.py` in `medallion-quarantine-reinvestigation-2026-12-30/src/`) | Bronze→silver quarantine gate (Q1–Q7 invariant rules); nothing silently dropped | cycles pack; quarantine-reinvestigation pack | **DONE** — reused from Rust `daf_medallion::quarantine` (PR #76), per run-cycles-rs header; the Python v2 in the reinvestigation pack is the evaluation reference | — |
| 5 | `validate_polars.py` — cycles pack `src/` (+ lane-1 variant) | Medallion validation verdict: bronze=silver+quarantine counts, hash-chain, gold exactness, ledger checks; writes `validation.json`, silver/gold parquet | cycles pack ("Polars 2.2.0 validation passed") | **NOT PORTED** | **P0** — the dataset's validation verdict still comes from Python even when the Rust cycle runner lands |
| 6 | `gold_lineage_validator.py` — `build-list-execution-2026-12-30/lane5-gold-lineage/` (+ test, + stage/push copies) | Bronze→silver→gold lineage verdicts/quarantine (Leo's 2026-12-30 lineage ruling) | build-list execution pack (lane 5) | **NOT PORTED** | P1 |
| 7 | Corpus lane-3 set — `build-list-execution-2026-12-30/lane3-corpus/src/`: `build_v81.py`, `validate_corpus.py` | Corpus v8.1 dataset (from v8) and its 9-rule (R1–R9) validation verdict | build-list execution pack; corpus v8 pack | **IN PROGRESS** (`rust/corpus-tools-rs` — build_v81 + validate only) | — |
| 8 | Corpus lane-3 remainder — same dir: `leakage.py`, `precision_pipeline.py`, `build_worksheet.py` (`make_synthetic_labels.py` is a fixture generator, one-off) | Leakage accuracy (the cited 0.9231 v8 recount), labelling worksheet, lead-precision pipeline | build-list execution pack (B6/B7) | **NOT PORTED** | P1 (leakage), P2 (precision/worksheet — blocked on human labels anyway) |
| 9 | `quaternion_ekf.py` — `quaternion-ekf-canonical-2026-12-26/src/` (+ test) | Quaternion error-state EKF frame canonicalisation; the vindicated rotation/EKF numbers | quaternion-ekf pack; research-validate-extend lane A | **IN PROGRESS** (`rust/quaternion-ekf-rs`, differential-ekf/ incl. `replay_python.py`, `gen_fixtures.py`) | — |
| 10 | mitred security pipeline — `mitred/scripts/security/`: `validate_findings.py`, `normalize_findings.py`, `aggregate_findings.py`, `baseline_diff.py` (104 copies each; copies also under `directus-rs/scripts/security/`) | `mitred.findings/v1` normalisation (nuclei/zap/sqlmap), schema validation, aggregate findings doc + CI summary, strict weekly ZAP baseline gate (exit code = gate) | ci-proof-package-2026-12-19; every mitred CI/dogfood pack; mitred repo CI contract | **NOT PORTED** | **P0** — this is live CI machinery, the largest uncovered load-bearing surface |
| 11 | `sqlmap_targets.py` — `mitred/scripts/security/` (62 copies) | sqlmap target enumeration feeding the security pipeline | mitred CI packs | **NOT PORTED** | P1 (with #10) |
| 12 | Dogfood orchestration — `mitred/scripts/dogfood/`: `normalize.py`, `orchestration_verify.py` (+ both test files; 42 copies each) | Dogfood loop-closure assertions: aggregate → real `mitred ingest-findings` → verified | ci-proof-package; mitred dogfood CI | **NOT PORTED** | P1 (with #10) |
| 13 | Cross-corpus / framework data builders — `mitred/tools/`: `cross_corpus_union.py`, `cross_corpus_tables.py`, `build_d3fend_counters.py` (42 copies each) | UNION interchange/consumer docs (deterministic, byte-identical two-run proof); `data/d3fend-counters.json` consumed by `mitred_ingest::d3fend` | mitred cross-corpus / MAP-RENDERER packs | **NOT PORTED** | P1 — outputs are committed data the Rust ingest consumes |
| 14 | `render.py` — `mitred/tools/pages/` (42 copies) | Deterministic, byte-identical report-page rendering ("People pay for the report") | mitred disposition/executor/hypergraph packs ("stdlib-only deterministic engine") | **NOT PORTED** | P2 |
| 15 | `power_of_ten_rust.py` — `theDAF/scripts/` + `.githooks/lib/` in mitred copies (49 copies) | Power-of-Ten checker over Rust code, wired into git hooks across repos | theDAF/mitred packs; policy-complexity (pot-*) lineage | **NOT PORTED** | P1 — a Python gate over the Rust estate itself |
| 16 | Unified DAG prototypes — `unified_dag_enforced.py` (`unified-dag-enforced-2026-12-26/src/` + copy in nplus1 pack, + tests), `run_cycle_evidence.py` (`unified-dag-cycle-evidence-2026-12-26/src/`) | Signed stage receipts, human-gate tokens, bypass-refusal proof (7/7, 9/9 prototype scope) | unified-dag packs; MEMORY 2026-12-26 | **NOT PORTED** as a standalone (function partly absorbed by run-cycles-rs + Rust receipts crate) | P2 — port only if the receipts crate does not already cover it; verify before building |
| 17 | Customer ontology — `customer-ontology-2026-12-20/build_ontology.py`, `deepen_economics.py` | The 76-org ontology and the modelled TAM €13.94m/yr figures | customer-ontology pack; MEMORY commercial section | **NOT PORTED** | P2 — numbers are cited in commercial material; rerun requires Rust or the figures freeze at 2026-12-20 |
| 18 | `fair_quant.py` — `directus-numbers-2026-12-19/` | FAIR ALE quantification (seeded Monte Carlo, per-quantity calibration) behind the Directus numbers | directus-numbers pack (finding itself later reclassified by vendor — numbers, not the security claim, are the artifact) | **NOT PORTED** | P3 |
| 19 | `calibration.py` (+ `test_calibration.py`) — top-level `~/workspace/metis/bounty/calibration-ledger/` | Per-quantity calibration ledger; `calibration.py validate` folds records | full-scope-mitred pack (14/14, pack scope) | **NOT PORTED** | P2 |
| 20 | `enumerate.py` — `bounty-retry-nextjs-turborepo-2026-12-30/src/` | Bronze lead enumeration: 2,803 leads from 6,777 raw, 18 surface classes (`evidence/nextjs-bronze.jsonl`) | bounty-retry pack | **NOT PORTED** | P2 — distinct from run_cycles enumeration (bounty targets, not own repos) |
| 21 | Quarantine evaluation harness — `medallion-quarantine-reinvestigation-2026-12-30/src/`: `gen_eval.py`, `evaluate.py`, `regression.py` | The 212-case evaluation corpus, per-class rates and ablations, real-dataset regression behind the quarantine v2 verdicts | quarantine-reinvestigation pack; medallion-cycles-insights pack | **NOT PORTED** (gate itself DONE, #4) | P1 — without it the Rust gate cannot be re-evaluated |
| 22 | Medallion insights analytics — `medallion-cycles-insights-2026-12-30/src/`: `polars_analytics.py`, `confusion_matrix.py`, `graph_sparql.py` (+ `queries/` variants) | The insights pack's analytics: confusion-matrix rates, SPARQL graph queries, Polars analytics over the cycle dataset | medallion-cycles-insights pack (2026-12-30) | **NOT PORTED** | P2 |
| 23 | `verify_receipts.py` — `build-list-execution-2026-12-30/lane1-medallion/src/` | HMAC receipt verification for cycle outputs | build-list execution pack (lane 1) | **NOT PORTED** (may be subsumed by run-cycles-rs — verify) | P2 |
| 24 | Benchmark/ranking harnesses with cited numbers — `cyber-risk-sharpe-2026-12-26/src/cyber_sharpe.py` + `benchmark.py` (+ test); `catalogue-benchmarks-2026-12-30/scripts/bench_python.py`; `per-surface-benchmarks-2026-12-30/scripts/bench_sqs.py`, `bench_s3.py`; `hybrid-query-benchmark-2026-12-25/benchmark.py` (+ test); `boosting-epochs-stability-2026-12-26/src/boosting_epochs.py` (+ test) | Sharpe companion panel, catalogue benchmark numbers, per-surface benchmark numbers, hybrid-query ranking numbers, boosting-stability numbers — all cited in their pack READMEs/`evidence/` | respective packs | **NOT PORTED** | P2–P3 (port only if the benchmark must be rerun; numbers otherwise stand as recorded) |
| 25 | `ci_trust.py` — `ci-authenticated-mitred-2026-12-29/src/` (+ test) | Authenticated-CI prototype: HMAC-signed hash-chained stage receipts, 14/14 prototype scope | ci-authenticated-mitred pack | **NOT PORTED** | P3 (prototype scope; production path is Sigstore/ML-DSA in the gateway) |
| 26 | `ingest.py` — `framework-full-ingestion-2026-12-25/prototype/` | Framework (ATT&CK/ATLAS/D3FEND/CAPEC/CWE) full ingestion producing the framework datasets | framework-full-ingestion pack | **NOT PORTED** | P2 |

## ONE-OFF / SUPERSEDED (292 unique canonical files, grouped by pack)

Test files are classified with their parent artifact throughout.

- **theDAF Python prototype tree (~46 files)** — `theDAF/src/daf/**`, `tests/**`,
  `examples/fastapi_app.py`, `scripts/graphify_*.py`, `scripts/power_of_ten.py`:
  the Python prototype of theDAF itself, superseded by the Rust theDAF;
  its tests are Rust-parity tests for a port that already happened.
- **mitred-py early scaffold (14 files, top-level `mitred-py-91dd6b5/src/mitred/`)** —
  the early wrong-turn Python mitred (analysis/cli/economics/graph/ingest/
  quantify/report/scanners…), superseded by Rust mitred.
- **threat-graph prototype (~14 files)** — `theSix/mitred/src/{gates,clusters,deps,
  validate_surface,run-mitred}.py`, top-level `threat-graph/src/threatgraph/**`,
  `theDAF/tools/mitred-threat-graph/**`: early threat-graph gate prototype,
  superseded by mitred's Rust hypergraph work.
- **Directus parity lanes (~55 files, all the `directus-*-2026-12-25/26` packs)** —
  `differential.py`, `pg_proof.py`, `pg_differential.py`, `probe*.py`,
  `oracle_probe*.py`, `mock_idp.py`, `mock_s3.py`, `*_replay*.py`, `twin-diff.py`,
  `ndt_harness.py`, `ramp_full.py`, `crossfyre_lanes.py`, reinvestigation
  `harness{,2,3}.py`: one-off loopback differential/PG proof harnesses run once
  per parity rung; their verdicts are recorded in pack evidence, the harnesses
  are not standing machinery.
- **Prototype packs, one per idea (~70 files)** — caldera adapter
  (`caldera_adapter.py` + tests, 13/13 prototype scope; adapter candidate,
  containment human-gated), IR fusion/replay/Swiss-cheese
  (`fusion.py`, `ir_replay.py`, `swiss_cheese.py`, `mitred_ir.py` + tests),
  x402 meter (`x402_meter.py` + test), hypercomplex/octonion/quaternion
  explorations (`hypercomplex_context.py`, `rotation_canonical.py`,
  `octonion_data.py`, `quaternion_qkv.py`, `quaternion_matchalgorithm.py` +
  tests/examples), research-validate-extend lanes A–E validators, DAG
  threat-intel (`unified_dag.py`), digital twins (`twins.py`, `live_view.py`),
  hybrid index (`hybrid_index.py`), Helix/Oxigraph prototypes
  (`helix_adapter.py`, `gateway.py`, context-cache, gold-wiring,
  medallion benefit/wiring joins, startup-db, living-toml): each built to
  answer one question, numbers recorded in its pack, none is standing pipeline.
- **economic-prv evidence scripts (8 files)** — `analyze_falsifiability.py`,
  `ireland_evidence.py`, `run_ireland_evidence.py`, `check_contracts.py`,
  `make_falsifiability_fixtures.py`, `tetanus-check.py` + tests: one-off
  evidence generation for that repo's packs.
- **Crossfyre adapter fixtures (~25 files)** — `crossfyre-remaining-proof/`
  and `plessor-proof/`, `toolmark-proof/` `run_proof.py`/`dom_validate.py`,
  scanner-lanes oracle fixtures/mutants (`tests/oracles/**`), `notices.py`,
  `check_adaptive_parity.py`, `linux_python.py`: fixture target apps and
  one-off proof runners for parked/external adapters (inputs, not verdicts).
- **Single-pack analysis/CI scripts (~45 files)** — demolition `analyse{,2}.py`
  + `push_pack.py`, CI validate scripts (`ci-proof-package/validate.py`,
  `fat-lto-ghcr/validate.py`, `full-scope-ci-binary/validate.py`),
  `lint_skill_links.py`, `audit.py`/`migrate_fixtures.py` (edition-2024 audit),
  `make_batches.py`, `apply-dist-profile.py`, framework `releases.py`/`signer.py`,
  corpus `make_synthetic_labels.py`, lane scratch (`gen_eval.py`/`evaluate_lane.py`/
  `enumerate_diff.py` in build-list lane 1, helix lane compare/export scripts),
  hypergraph-scratch `stress*.py`/`probes.py`, node-oracle `stress_node.py`,
  bounty lane scratch (`mc_dataset.py`, `arbitrate.py`, `mc_arbitrate.py`,
  `guardrails.py` + tests, arc fixture/setup scripts), `charts.py`
  (plotting helper for `render.py`), `bench_sqs/bench_s3` variants and other
  single-run bench scripts not cited beyond their pack, and the EKF
  differential diagnostics added during this pack's own work
  (`differential-ekf/compare.py`, `diag_seed7_*.py` — differential helpers,
  classified one-off; the EKF artifact itself is #9).
- **Vendored-in-repo copies classified once** — `node-oracle-scratch/node22/
  share/doc/node/lldb_commands.py` is Node.js's own file, not programme code.

## Top-level tooling annex (outside finish/, counted separately)

- `~/workspace/metis/theDAF/` — 58 `.py`: the canonical theDAF Python prototype
  tree (same contents as the finish/ copies, plus `cache/helix.py`,
  `cache/oxigraph.py`, `core/tier.py` and their tests, which exist only here).
  Superseded by Rust theDAF.
- `~/workspace/metis/threat-graph/` — 9 `.py`: canonical threat-graph prototype
  (see one-off group above).
- `~/workspace/metis/theSix/` — 5 `.py`: the thesix-failopen mitred prototype copies.
- `~/workspace/metis/mitred-py-91dd6b5/` — 14 `.py`: early Python mitred, superseded.
- `~/workspace/metis/bounty/calibration-ledger/` — 2 `.py`: `calibration.py`
  (load-bearing #19) + its test.
- `~/workspace/metis/mitred/` — 0 `.py`. Already Rust.

## Residual "not yet ported" list, ranked

1. **P0 — mitred security pipeline** (#10+#11+#12): `validate_findings.py`,
   `normalize_findings.py`, `aggregate_findings.py`, `baseline_diff.py`,
   `sqlmap_targets.py`, dogfood `normalize.py`/`orchestration_verify.py`.
   Live CI machinery; no Rust equivalent exists.
2. **P0 — `validate_polars.py`** (#5): medallion dataset validation verdict.
3. **P1 — `stage_policy_evidence.py`** (#2): evidence producer for the
   already-ported policy checker.
4. **P1 — quarantine evaluation harness** (#21): `gen_eval.py`, `evaluate.py`,
   `regression.py` (gate ported, its evaluation is not).
5. **P1 — cross-corpus builders** (#13): `cross_corpus_union.py`,
   `cross_corpus_tables.py`, `build_d3fend_counters.py`.
6. **P1 — corpus remainder** (#8): `leakage.py` (precision/worksheet P2).
7. **P1 — `gold_lineage_validator.py`** (#6) and **`power_of_ten_rust.py`** (#15).
8. **P2** — `render.py` (#14), customer ontology (#17), calibration (#19),
   bounty `enumerate.py` (#20), medallion insights analytics (#22),
   `verify_receipts.py` (#23, verify subsumption first), unified-DAG
   standalone (#16, verify subsumption first), framework `ingest.py` (#26).
9. **P2–P3** — cited benchmark harnesses (#24), `ci_trust.py` (#25),
   `fair_quant.py` (#18).

## Verification (second pass, different method)

- Pass 1: `find … -name '*.py'` (pruning target/node_modules/.git/__pycache__)
  → **9,159** files.
- Pass 2: independent Python `os.walk` count by directory → **9,168** files.
- Reconciled: the +9 delta is entirely inside this pack — sibling lanes added
  9 `.py` between passes (differential-corpus `python/build-src/` copies ×6,
  differential-ekf `compare.py` + 2 diagnostics; pass 1 had caught only the
  first 2 EKF files). No other pack changed. Per-directory pass-2 counts match
  pass 1 for the top packs (bounty-max-coverage 3,246; theDAF-unhappy 2,380;
  medallion-cycles-insights 1,319; scanner-lanes 556).
- Arithmetic check: 7,481 third-party + 1,687 programme-authored = 9,168;
  363 unique + 1,324 copies = 1,687; 71 load-bearing + 292 one-off = 363. ✓
