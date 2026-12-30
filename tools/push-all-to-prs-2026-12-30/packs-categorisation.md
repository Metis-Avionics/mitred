# Finish-pack push categorisation — push-all-to-PRs programme

Generated 2026-12-30. **Read-only inventory — nothing pushed, deleted, moved or modified in the source packs.**

## Method & definitions

- Sweep: `find ~/workspace/metis/finish -type f -printf '%s\t%p'` — 475,140 files. Per-pack size/file-count are exact sums of file sizes (not disk blocks).
- **Text vs binary/oversize is by extension + size, not by reading file contents** (reading contents was prohibitively slow at this scale): binary extensions = png/jpg/pdf/zip/gz/bundle/pack/idx/bin/exe/so/rlib/rmeta/o/a/wasm/parquet/pyc/db/sqlite/npy/pt/onnx/etc.; **oversize = any single file >5 MiB**, counted in the binary/oversize column regardless of extension. Everything else counts as UTF-8-text-plausible. This will misclassify a small number of extensionless binaries / text files with unusual extensions — treat the split as a push-planning estimate, not a byte audit.
- Most binary/oversize weight is **embedded repo copies' `target/`, `node_modules/`, `.git/` and bundle artefacts** inside packs, not pack-authored content. Snapshot pushes should push the text subset only.
- Sync/pushed check: root-level `*.muse-github-snapshot-sync.json` files (7), sync records inside packs, and the three named stage dirs (`mitred-today-push-2026-12-26`, `ci-caldera-push-stage`, `mitred-medallion-benefit-push-stage`) — see §4. Also noted: the parent programme's own in-progress stage `push-all-to-prs-2026-12-30/stage-mitred-dec29/` (not a sync record, not proof of push).
- `push-all-to-prs-2026-12-30` itself is the programme's output directory (contains other lanes' inventories and `stage-mitred-dec29/`); it is listed in the appendix for completeness but is **not a source pack**.

## Headline numbers

- **268 entries** at `~/workspace/metis/finish/`: **231 pack directories + 37 loose root files**.
- **Total size 157.2 GiB (168,807,780,581 bytes), 475,140 files.** Text-plausible bytes (packs): 15.3 GiB; binary/oversize bytes (packs): 141.9 GiB (90.2% of pack bytes).
- **Focus packs (2026-12-29 / 2026-12-30 / dec-streams-* / corpus v8): 21** — detailed in §2. All other packs: 210, grouped in §3, one-line appendix in §5.
- **Sync-record / known-pushed packs: 33** = 7 packs with a root-adjacent sync record + 8 packs with a sync record inside them (incl. `mitred-today-push-2026-12-26`) + 18 source packs pushed via the three stage dirs — §4.
- Largest pack: `directus-12-8-parity-complete-2026-12-26` at 21.7 GiB; top 10 packs account for 97.5 GiB.
- **Suggested-target totals (all packs):** mitred PR #5: 123 packs, 6.0 GiB; directus-rs PR #9: 37 packs, 6.2 GiB; local-only binary-heavy: 29 packs, 144.7 GiB; no repo home — mitred #5 archive section: 26 packs, 5.7 MiB; theDAF PR #69: 7 packs, 265.7 MiB; theLiGI PR #8: 3 packs, 1.9 MiB; economic-prv PR #12: 3 packs, 5.1 MiB; theSix PR #16: 3 packs, 8.5 MiB.

## 2. Focus packs — detailed (2026-12-29, 2026-12-30, dec-streams-*, corpus v8)

### `caldera-adapter-prototype-2026-12-29`
- Size: **67.1 KiB** (68,720 B) · Files: **6** · Text: 30.1 KiB · Binary/oversize: 37.0 KiB (binary files: 2, oversize >5 MiB: 0)
- Pushed/sync: pushed via `ci-caldera-push-stage` (see above) — contents under `tools/ci-caldera-lanes-2026-12-29/` in mitred snapshot commit `752f1c7e…`
- **Suggested target: mitred PR #5**
- Binary files (first 20): `src/__pycache__/caldera_adapter.cpython-312.pyc`, `tests/__pycache__/test_caldera_adapter.cpython-312.pyc`

### `ci-authenticated-mitred-2026-12-29`
- Size: **17.9 KiB** (18,341 B) · Files: **5** · Text: 17.9 KiB · Binary/oversize: 0 B (binary files: 0, oversize >5 MiB: 0)
- Pushed/sync: pushed via `ci-caldera-push-stage` — mitred snapshot commit `752f1c7e…`
- **Suggested target: mitred PR #5**

### `ci-caldera-lanes-push-2026-12-29`
- Size: **5.6 KiB** (5,763 B) · Files: **1** · Text: 5.6 KiB · Binary/oversize: 0 B (binary files: 0, oversize >5 MiB: 0)
- Pushed/sync: staged (text copy, in progress, NOT a sync record / not proven pushed) in `push-all-to-prs-2026-12-30/stage-mitred-dec29/tools/dec-streams-2026-12-29/`
- **Suggested target: mitred PR #5**

### `ci-crossfyre-uniform-2026-12-29`
- Size: **130.2 KiB** (133,368 B) · Files: **4** · Text: 130.2 KiB · Binary/oversize: 0 B (binary files: 0, oversize >5 MiB: 0)
- Pushed/sync: pushed via `ci-caldera-push-stage` — mitred snapshot commit `752f1c7e…`
- **Suggested target: mitred PR #5**

### `ci-fixes-local-2026-12-29`
- Size: **67.9 KiB** (69,574 B) · Files: **11** · Text: 67.9 KiB · Binary/oversize: 0 B (binary files: 0, oversize >5 MiB: 0)
- Pushed/sync: pushed via `ci-caldera-push-stage` — mitred snapshot commit `752f1c7e…`
- **Suggested target: mitred PR #5**

### `dec-streams-corpus-v8-2026-12-29`
- Size: **796.5 KiB** (815,571 B) · Files: **3** · Text: 796.5 KiB · Binary/oversize: 0 B (binary files: 0, oversize >5 MiB: 0)
- Pushed/sync: staged (text copy, in progress, NOT a sync record / not proven pushed) in `push-all-to-prs-2026-12-30/stage-mitred-dec29/tools/dec-streams-2026-12-29/`
- **Suggested target: mitred PR #5**

### `dec-streams-dag-x402-2026-12-29`
- Size: **18.5 KiB** (18,952 B) · Files: **1** · Text: 18.5 KiB · Binary/oversize: 0 B (binary files: 0, oversize >5 MiB: 0)
- Pushed/sync: staged (text copy, in progress, NOT a sync record / not proven pushed) in `push-all-to-prs-2026-12-30/stage-mitred-dec29/tools/dec-streams-2026-12-29/`
- **Suggested target: mitred PR #5**

### `dec-streams-directus-fixes-2026-12-29`
- Size: **4.5 GiB** (4,849,843,549 B) · Files: **8,205** · Text: 423.3 MiB · Binary/oversize: 4.1 GiB (binary files: 2069, oversize >5 MiB: 176)
- Pushed/sync: staged (text copy, in progress, NOT a sync record / not proven pushed) in `push-all-to-prs-2026-12-30/stage-mitred-dec29/tools/dec-streams-2026-12-29/`
- **Suggested target: directus-rs PR #9 (text subset only — pack as a whole is local-only binary-heavy: 4.1 GiB is `wt/target/` build artefacts)**
- Binary files (first 20): `wt/target/debug/deps/libunicode_ident-11c27b721fc34f5d.rmeta`, `wt/target/debug/deps/libunicode_ident-11c27b721fc34f5d.rlib`, `wt/target/debug/deps/libproc_macro2-ef5a9fddbf31f188.rlib`, `wt/target/debug/deps/libproc_macro2-ef5a9fddbf31f188.rmeta`, `wt/target/debug/deps/libquote-dad3076d4996990f.rlib`, `wt/target/debug/deps/libquote-dad3076d4996990f.rmeta`, `wt/target/debug/deps/liblibc-627987c539c1b649.rlib`, `wt/target/debug/deps/liblibc-627987c539c1b649.rmeta`, `wt/target/debug/deps/libcfg_if-1e9c5a118a245144.rlib`, `wt/target/debug/deps/libcfg_if-1e9c5a118a245144.rmeta`, `wt/target/debug/deps/libversion_check-371b5f2dedfc9d12.rlib`, `wt/target/debug/deps/libversion_check-371b5f2dedfc9d12.rmeta`, `wt/target/debug/deps/libserde_core-3ba1d87a53ba14d5.rmeta`, `wt/target/debug/deps/libpin_project_lite-1dbfea3bace813fa.rlib`, `wt/target/debug/deps/libpin_project_lite-1dbfea3bace813fa.rmeta`, `wt/target/debug/deps/libmemchr-1173d60047f80122.rmeta`, `wt/target/debug/deps/libmemchr-1173d60047f80122.rlib`, `wt/target/debug/deps/libserde-24004de154eade44.rmeta`, `wt/target/debug/deps/libsyn-f6b9df4be3bda7d0.rmeta`, `wt/target/debug/deps/libserde-24004de154eade44.rlib` … +2049 more
- Oversize files (first 20): `wt/target/debug/deps/libsyn-7792f14fa257ea3c.rmeta (5257908)`, `wt/target/debug/deps/libsyn-7792f14fa257ea3c.rlib (13022340)`, `wt/target/debug/deps/libserde_core-3ba1d87a53ba14d5.rlib (5377216)`, `wt/target/debug/deps/libserde_derive-2b1231fd86cb6c4d.so (10388544)`, `wt/target/debug/deps/libsyn-f6b9df4be3bda7d0.rlib (12519672)`, `wt/target/debug/deps/libfutures_macro-86c3e9940a966028.so (8553144)`, `wt/target/debug/deps/libfutures_util-2288427cbc12a730.rlib (7058606)`, `wt/target/debug/deps/libfutures_util-2288427cbc12a730.rmeta (6088601)`, `wt/target/debug/deps/libthiserror_impl-37377add9ecad27e.so (9391808)`, `wt/target/debug/deps/libtracing_attributes-b16448e6d47dcb3c.so (9786624)`, `wt/target/debug/deps/libtokio_macros-6a8b92f19b5c7789.so (8878512)`, `wt/target/debug/deps/librustversion-dfbcdaf54cbf9081.so (6084160)`, `wt/target/debug/deps/libserde_json-a8efac4f92359b12.rlib (5516862)`, `wt/target/debug/deps/libzerofrom_derive-b74191e8b62fda6e.so (10101456)`, `wt/target/debug/deps/libyoke_derive-73c3d563c27f140b.so (9710904)`, `wt/target/debug/deps/libtokio-5711fb7f3db5aaa6.rmeta (8464511)`, `wt/target/debug/deps/libtokio-5711fb7f3db5aaa6.rlib (25793920)`, `wt/target/debug/deps/libdisplaydoc-0d4b7a4f63c27b6f.so (8980880)`, `wt/target/debug/deps/libzerovec_derive-c81366fccaa49c2a.so (9271120)`, `wt/target/debug/deps/libtokio_util-25921efcabc7d77d.rlib (5946174)` … +156 more

### `dec-streams-ir-fusion-2026-12-29`
- Size: **43.0 KiB** (44,016 B) · Files: **5** · Text: 22.5 KiB · Binary/oversize: 20.5 KiB (binary files: 1, oversize >5 MiB: 0)
- Pushed/sync: staged (text copy, in progress, NOT a sync record / not proven pushed) in `push-all-to-prs-2026-12-30/stage-mitred-dec29/tools/dec-streams-2026-12-29/`
- **Suggested target: mitred PR #5**
- Binary files (first 20): `src/__pycache__/fusion.cpython-312.pyc`

### `dec-streams-p0-consolidation-2026-12-29`
- Size: **13.5 KiB** (13,778 B) · Files: **3** · Text: 13.5 KiB · Binary/oversize: 0 B (binary files: 0, oversize >5 MiB: 0)
- Pushed/sync: staged (text copy, in progress, NOT a sync record / not proven pushed) in `push-all-to-prs-2026-12-30/stage-mitred-dec29/tools/dec-streams-2026-12-29/`
- **Suggested target: mitred PR #5**

### `december-streams-attack-2026-12-29`
- Size: **4.8 KiB** (4,895 B) · Files: **1** · Text: 4.8 KiB · Binary/oversize: 0 B (binary files: 0, oversize >5 MiB: 0)
- Pushed/sync: staged (text copy, in progress, NOT a sync record / not proven pushed) in `push-all-to-prs-2026-12-30/stage-mitred-dec29/tools/dec-streams-2026-12-29/`
- **Suggested target: no repo home — mitred #5 archive section**

### `engineering-audit-issues-2026-12-29`
- Size: **5.7 KiB** (5,847 B) · Files: **1** · Text: 5.7 KiB · Binary/oversize: 0 B (binary files: 0, oversize >5 MiB: 0)
- Pushed/sync: staged (text copy, in progress, NOT a sync record / not proven pushed) in `push-all-to-prs-2026-12-30/stage-mitred-dec29/tools/dec-streams-2026-12-29/`
- **Suggested target: mitred PR #5**

### `github-resolve-all-2026-12-29`
- Size: **9.4 KiB** (9,614 B) · Files: **1** · Text: 9.4 KiB · Binary/oversize: 0 B (binary files: 0, oversize >5 MiB: 0)
- Pushed/sync: staged (text copy, in progress, NOT a sync record / not proven pushed) in `push-all-to-prs-2026-12-30/stage-mitred-dec29/tools/dec-streams-2026-12-29/`
- **Suggested target: no repo home — mitred #5 archive section**

### `mitred-caldera-map-2026-12-29`
- Size: **10.3 KiB** (10,545 B) · Files: **1** · Text: 10.3 KiB · Binary/oversize: 0 B (binary files: 0, oversize >5 MiB: 0)
- Pushed/sync: pushed via `ci-caldera-push-stage` (README only in stage) — mitred snapshot commit `752f1c7e…`
- **Suggested target: mitred PR #5**

### `mitred-cycles-medallion-polars-2026-12-29`
- Size: **176.1 KiB** (180,365 B) · Files: **15** · Text: 149.0 KiB · Binary/oversize: 27.1 KiB (binary files: 3, oversize >5 MiB: 0)
- Pushed/sync: staged (text copy, in progress, NOT a sync record / not proven pushed) in `push-all-to-prs-2026-12-30/stage-mitred-dec29/tools/dec-streams-2026-12-29/`
- **Suggested target: mitred PR #5**
- Binary files (first 20): `src/__pycache__/run_cycles.cpython-312.pyc`, `dataset/silver.parquet`, `dataset/gold.parquet`

### `mitred-incident-responders-2026-12-29`
- Size: **34.0 KiB** (34,818 B) · Files: **5** · Text: 20.1 KiB · Binary/oversize: 13.9 KiB (binary files: 1, oversize >5 MiB: 0)
- Pushed/sync: pushed via `ci-caldera-push-stage` — mitred snapshot commit `752f1c7e…`
- **Suggested target: mitred PR #5**
- Binary files (first 20): `src/__pycache__/mitred_ir.cpython-312.pyc`

### `mitred-ir-replay-2026-12-29`
- Size: **48.4 KiB** (49,607 B) · Files: **5** · Text: 25.0 KiB · Binary/oversize: 23.5 KiB (binary files: 1, oversize >5 MiB: 0)
- Pushed/sync: pushed via `ci-caldera-push-stage` — mitred snapshot commit `752f1c7e…`
- **Suggested target: mitred PR #5**
- Binary files (first 20): `src/__pycache__/ir_replay.cpython-312.pyc`

### `mitred-swiss-cheese-forensics-2026-12-29`
- Size: **42.4 KiB** (43,456 B) · Files: **6** · Text: 24.8 KiB · Binary/oversize: 17.6 KiB (binary files: 1, oversize >5 MiB: 0)
- Pushed/sync: pushed via `ci-caldera-push-stage` — mitred snapshot commit `752f1c7e…`
- **Suggested target: mitred PR #5**
- Binary files (first 20): `src/__pycache__/swiss_cheese.cpython-312.pyc`

### `push-all-to-prs-2026-12-30`
- Size: **3.3 MiB** (3,497,188 B) · Files: **33** · Text: 3.3 MiB · Binary/oversize: 0 B (binary files: 0, oversize >5 MiB: 0)
- Pushed/sync: — none found
- **Suggested target: no repo home — mitred #5 archive section**

### `quaternion-unpushed-audit-2026-12-30`
- Size: **8.6 KiB** (8,812 B) · Files: **1** · Text: 8.6 KiB · Binary/oversize: 0 B (binary files: 0, oversize >5 MiB: 0)
- Pushed/sync: staged (text copy, in progress, NOT a sync record / not proven pushed) in `push-all-to-prs-2026-12-30/stage-mitred-dec29/tools/dec-streams-2026-12-29/`
- **Suggested target: no repo home — mitred #5 archive section**

### `research-validate-extend-2026-12-30`
- Size: **518.8 KiB** (531,241 B) · Files: **74** · Text: 478.5 KiB · Binary/oversize: 40.3 KiB (binary files: 7, oversize >5 MiB: 0)
- Pushed/sync: — none found
- **Suggested target: no repo home — mitred #5 archive section**
- Binary files (first 20): `lane-d-dag-ir-caldera/src/__pycache__/extensions.cpython-312.pyc`, `lane-e-medallion-x402-corpus/work/x402-copy/src/__pycache__/x402_meter.cpython-312.pyc`, `lane-e-medallion-x402-corpus/work/medallion-copy/dataset/silver.parquet`, `lane-e-medallion-x402-corpus/work/medallion-copy/dataset/gold.parquet`, `lane-a-quaternion-ekf/__pycache__/test_gated_alignment.cpython-312.pyc`, `lane-a-quaternion-ekf/__pycache__/gated_alignment.cpython-312.pyc`, `lane-c-sharpe-parallel/src/__pycache__/panel_extension.cpython-312.pyc`

## 3. Older / undated packs — grouped summary by date

| Date in name | Packs | Files | Total | Text | Binary/oversize | Target breakdown |
|---|---:|---:|---:|---:|---:|---|
| 2026-12-19 | 5 | 47 | 381.1 KiB | 233.8 KiB | 147.2 KiB | directus-rs PR #9: 3; mitred PR #5: 2 |
| 2026-12-20 | 3 | 52 | 1.5 MiB | 1.5 MiB | 0 B | mitred PR #5: 3 |
| 2026-12-25 | 116 | 290,039 | 102.3 GiB | 10.8 GiB | 91.5 GiB | mitred PR #5: 62; local-only binary-heavy: 24; directus-rs PR #9: 15; no repo home — mitred #5 archive section: 12; theDAF PR #69: 2; theSix PR #16: 1 |
| 2026-12-26 | 33 | 52,566 | 40.8 GiB | 2.7 GiB | 38.1 GiB | mitred PR #5: 19; no repo home — mitred #5 archive section: 9; local-only binary-heavy: 3; directus-rs PR #9: 1; theDAF PR #69: 1 |
| 2026-12-27 | 3 | 14 | 148.9 KiB | 99.5 KiB | 49.3 KiB | mitred PR #5: 2; directus-rs PR #9: 1 |
| undated | 50 | 123,998 | 9.6 GiB | 1.4 GiB | 8.2 GiB | mitred PR #5: 20; directus-rs PR #9: 16; theDAF PR #69: 4; theLiGI PR #8: 3; economic-prv PR #12: 3; local-only binary-heavy: 2; theSix PR #16: 2 |

Group member names (for traceability):

- **2026-12-19 (5):** `ci-proof-package-2026-12-19`, `directus-full-report-2026-12-19`, `directus-numbers-2026-12-19`, `disclosure-directus-2026-12-19`, `mitred-sales-2026-12-19`
- **2026-12-20 (3):** `customer-ontology-2026-12-20`, `gtm-competitor-linkedin-2026-12-20`, `integration-architecture-2026-12-20`
- **2026-12-25 (116):** `agent-context-oxigraph-helix-2026-12-25`, `apalis-durable-postgres-2026-12-25`, `bundle-refresh-2026-12-25`, `bundle-refresh-all-2026-12-25`, `cap-tradeoffs-2026-12-25`, `ci-failures-mitred-theligi-2026-12-25`, `corpus-hunt-widen-2026-12-25`, `corpus-v4-migration-2026-12-25`, `corpus-v5-2026-12-25`, `corpus-v6-2026-12-25`, `corpus-vendor-hunt-2026-12-25`, `crossfyre-adapters-merge-2026-12-25`, `crossfyre-remaining-merge-2026-12-25`, `crossfyre-remaining-proof-2026-12-25`, `daemonless-architecture-2026-12-25`, `daf-medallion-rust-2026-12-25`, `digital-twins-live-view-2026-12-25`, `directus-12-8-licence-2026-12-25`, `directus-12-8-sync-2026-12-25`, `directus-cve-policy-classifier-2026-12-25`, `directus-digital-twins-2026-12-25`, `directus-donkey-work-2026-12-25`, `directus-files-assets-2026-12-25`, `directus-full-gate-pg-2026-12-25`, `directus-graphql-2026-12-25`, `directus-item-update-delete-2026-12-25`, `directus-management-surfaces-2026-12-25`, `directus-merge-rungs-2026-12-25`, `directus-ndt-parity-2026-12-25`, `directus-nested-relational-2026-12-25`, `directus-node-cve-differential-2026-12-25`, `directus-parity-100-2026-12-25`, `directus-parity-continue-2026-12-25`, `directus-remaining-defensive-2026-12-25`, `directus-rs-name-empty-fix-2026-12-25`, `directus-rs-reinvestigation-2026-12-25`, `directus-schema-diff-apply-2026-12-25`, `directus-schema-identity-rungs-2026-12-25`, `directus-strangler-audit-2026-12-25`, `directus-writer-masking-gate-2026-12-25`, `external-engines-eval-2026-12-25`, `failopen-merge-sign-policy-2026-12-25`, `fat-lto-ghcr-2026-12-25`, `framework-dataset-releases-2026-12-25`, `framework-full-ingestion-2026-12-25`, `full-scope-ci-binary-2026-12-25`, `full-scope-commercial-2026-12-25`, `full-scope-corpus-2026-12-25`, `full-scope-directus-2026-12-25`, `full-scope-final-2026-12-25`, `full-scope-finish-2026-12-25`, `full-scope-mitred-2026-12-25`, `full-scope-platform-repos-2026-12-25`, `github-batch-snapshots-2026-12-25`, `github-new-prs-2026-12-25`, `github-push-finishing-2026-12-25`, `github-push-prs-2026-12-25`, `github-retry-daf-six-2026-12-25`, `github-snapshot-prs-2026-12-25`, `github-write-test-2026-12-25`, `helix-auth-l5-2026-12-25`, `helix-context-proof-2026-12-25`, `hybrid-query-benchmark-2026-12-25`, `hybrid-semantic-embedding-2026-12-25`, `l5-claim-correction-2026-12-25`, `l5-l6-reconciliation-2026-12-25`, `living-oxigraph-live-2026-12-25`, `living-toml-rust-2026-12-25`, `medallion-gold-wiring-2026-12-25`, `medallion-oxigraph-live-2026-12-25`, `merge-failopen-sign-policy-2026-12-25`, `mitred-hybrid-search-index-2026-12-25`, `mitred-merge-lines-skill-2026-12-25`, `mitred-parallel-recommend-2026-12-25`, `mitred-skill-2026-12-25`, `mitred-skill-dryrun-2026-12-25`, `mitred-skill-package-2026-12-25`, `mitred-skill-repo-copy-2026-12-25`, `mitred-skill-repo-dryrun-2026-12-25`, `mitred-startup-db-2026-12-25`, `mitred-startup-rust-2026-12-25`, `mitred-training-corpus-migration-2026-12-25`, `ml-bayesian-lastlayer-2026-12-25`, `ml-lambda-centred-2026-12-25`, `ml-matchgorithm-valley-2026-12-25`, `model2vec-wire-2026-12-25`, `native-scan-apalis-2026-12-25`, `oxigraph-networked-auth-multiwriter-2026-12-25`, `plessor-proof-2026-12-25`, `policy-gate-merge-2026-12-25`, `policy-keyring-hsm-2026-12-25`, `policy-pkcs11-root-cli-2026-12-25`, `policy-signer-custody-2026-12-25`, `policy-trust-signing-2026-12-25`, `rayon-wgpu-compute-2026-12-25`, `recon-compute-integration-2026-12-25`, `remaining-work-2026-12-25`, `repo-decisions-2026-12-25`, `rig-executor-gate-2026-12-25`, `rig-living-toml-2026-12-25`, `storage-cleanup-2026-12-25`, `thedaf-major-2026-12-25`, `thedaf-medallion-2026-12-25`, `thesix-rebase-2026-12-25`, `thesix-rig-context-cache-2026-12-25`, `threat-hunt-dos-race-2026-12-25`, `threat-hunt-fix-thc01-04-2026-12-25`, `threat-hunt-injection-auth-2026-12-25`, `threat-hunt-privesc-2026-12-25`, `toolchain-repair-2026-12-25`, `toolmark-proof-2026-12-25`, `unhappy-failopen-2026-12-25`, `unpushed-work-audit-2026-12-25`, `validation-p0-2026-12-25`, `validation-p0-wiring-2026-12-25`, `verify-quantify-apalis-2026-12-25`
- **2026-12-26 (33):** `blockers-improvements-2026-12-26`, `boosting-epochs-stability-2026-12-26`, `cyber-risk-sharpe-2026-12-26`, `daf-medallion-push-verify-2026-12-26`, `dec-remains-push-2026-12-26`, `dec-worktree-audit-2026-12-26`, `directus-12-8-parity-complete-2026-12-26`, `directus-parity-automate-2026-12-26`, `early-dec-prs-2026-12-26`, `early-dec-unpushed-2026-12-26`, `fat-lto-speed-2026-12-26`, `github-daf-six-2026-12-26`, `github-push-all-2026-12-26`, `github-push-verify-2026-12-26`, `github-snapshot-directus-2026-12-26`, `github-snapshot-mitred-2026-12-26`, `hypercomplex-context-2026-12-26`, `hypercomplex-rotation-canonical-2026-12-26`, `linkedin-mitred-one-paragraph-2026-12-26`, `matchgorithm-parallel-benchmark-2026-12-26`, `mitred-medallion-benefit-2026-12-26`, `mitred-today-push-2026-12-26`, `mitred-win-loss-book-2026-12-26`, `nplus1-blockers-fix-2026-12-26`, `octonion-canonical-data-2026-12-26`, `quaternion-ekf-canonical-2026-12-26`, `quaternion-matchgorithm-2026-12-26`, `quaternion-qkv-memory-2026-12-26`, `rust-1-101-update-2026-12-26`, `rust-edition-2024-audit-2026-12-26`, `unified-dag-cycle-evidence-2026-12-26`, `unified-dag-enforced-2026-12-26`, `unified-dag-threat-intel-2026-12-26`
- **2026-12-27 (3):** `dag-directus-rs-run-2026-12-27`, `market-alpha-validation-2026-12-27`, `x402-agent-revenue-2026-12-27`
- **undated (50):** `ci-caldera-push-stage`, `directus-failopen`, `directus-harden6a`, `directus-harden6b`, `directus-harden6c`, `directus-merge-final`, `directus-ops-bridge-d`, `directus-out-a`, `directus-out-b`, `directus-out-c`, `directus-out-d`, `directus-out-int`, `directus-round5`, `directus-rs`, `directus-scaffold`, `directus-unhappy`, `directus-watch-poc`, `economic-prv`, `economic-prv-cli-tests`, `economic-prv-merge-final`, `hypergraph-scratch`, `mitred`, `mitred-disposition`, `mitred-executor`, `mitred-failopen`, `mitred-hypergraph`, `mitred-mc-rule`, `mitred-medallion-benefit-push-stage`, `mitred-merge-final`, `mitred-oscp`, `mitred-out-a`, `mitred-out-b`, `mitred-out-int`, `mitred-r5-lane-b`, `mitred-rules`, `mitred-submit`, `mitred-unhappy`, `mitred-watch-poc`, `node-oracle-scratch`, `scanner-lanes`, `theDAF`, `theDAF-failopen`, `theDAF-repository-tests`, `theDAF-unhappy`, `theLiGI`, `theLiGI-failclosed`, `thedaf-merge-final`, `theligi-merge-final`, `thesix-failopen`, `thesix-merge-final`

## 4. Sync records & known-pushed evidence

- Root adjacent records found (7): `ci-caldera-push-stage`, `economic-prv-merge-final`, `mitred-medallion-benefit-push-stage`, `theLiGI-failclosed`, `thedaf-major-2026-12-25`, `theligi-merge-final`, `thesix-rebase-2026-12-25` — details in the pushed/sync column of §2/§5 for each.
- In-pack records (8 packs, checked across all 475,140 files): `mitred-today-push-2026-12-26/stage.muse-github-snapshot-sync.json` (mitred snapshot @ `35a755ef…`); `full-scope-mitred-2026-12-25/wt.…json` (mitred snapshot @ `5d484789…`); `living-toml-rust-2026-12-25/wt.…json` (mitred snapshot @ `cd685d23…`); `daf-medallion-rust-2026-12-25/wt.…json` (theDAF snapshot @ `f2c75201…`); `directus-remaining-defensive-2026-12-25/auth-wt.…json` (directus-rs snapshot @ `887171d1…`); `directus-12-8-parity-complete-2026-12-26/lanes/oauth-ext-studio/wt.…json` (directus-rs snapshot @ `a109d8fa…`, sub-worktree only); `remaining-work-2026-12-25/worktrees/lane6-economic-prv.…json` (economic-prv snapshot @ `29581771…`, sub-worktree only); `early-dec-prs-2026-12-26/` has two: `stage-daf-ts.…json` (theDAF branch `early-dec/daf-ts-2026-12-26` @ `cac25897…`) and `stage-python.…json` (theDAF snapshot @ `d4ebed9a…`). These prove only the recorded sub-tree/stage was pushed, not the whole pack.
- `ci-caldera-push-stage` (mitred snapshot @ `752f1c7e…`, branch `snapshot/finishing-2026-12-25`) contains staged copies of 8 source packs: caldera-adapter-prototype, ci-authenticated-mitred, ci-crossfyre-uniform, ci-fixes-local, mitred-caldera-map (README only), mitred-incident-responders, mitred-ir-replay, mitred-swiss-cheese-forensics — all dated 2026-12-29. Those source packs are therefore **already pushed as snapshot content**; do not re-push them as new packs.
- `mitred-medallion-benefit-push-stage` (mitred snapshot @ `e139f0f3…`) = source pack `mitred-medallion-benefit-2026-12-26`.
- `mitred-today-push-2026-12-26/stage` (mitred snapshot @ `35a755ef…`) = 9 source packs dated 2026-12-26: octonion-canonical-data, hypercomplex-context, hypercomplex-rotation-canonical, quaternion-ekf-canonical, quaternion-qkv-memory, quaternion-matchalgorithm, boosting-epochs-stability, matchalgorithm-parallel-benchmark, cyber-risk-sharpe.
- All sync records point at branch `snapshot/finishing-2026-12-25`, i.e. the snapshot PRs (mitred #5 / directus-rs #9 / theSix #16 / theDAF #69 / economic-prv #12 / theLiGI #8 as applicable per repo in each record), **not** at main.
- Parent programme staging (in progress at inventory time, no sync record yet): `push-all-to-prs-2026-12-30/stage-mitred-dec29/tools/dec-streams-2026-12-29/` holds text copies of 11 focus packs (listed in §2 rows). For `dec-streams-directus-fixes-2026-12-29` the stage holds **README only** versus 8,205 files / 4.52 GiB in the source pack — staging is partial for that pack.

## 5. Appendix — every non-focus pack, one line

| Pack | Date | Size | Files | Text | Binary/oversize | Bin files | Oversize | Pushed/sync | Suggested target |
|---|---|---:|---:|---:|---:|---:|---:|---|---|
| `agent-context-oxigraph-helix-2026-12-25` | 2026-12-25 | 575.6 MiB | 767 | 53.5 MiB | 522.1 MiB | 128 | 19 | — none found | mitred PR #5 (binary-heavy: push text subset only) |
| `apalis-durable-postgres-2026-12-25` | 2026-12-25 | 85.3 MiB | 602 | 11.8 MiB | 73.4 MiB | 4 | 2 | — none found | mitred PR #5 |
| `blockers-improvements-2026-12-26` | 2026-12-26 | 11.4 KiB | 1 | 11.4 KiB | 0 B | 0 | 0 | — none found | no repo home — mitred #5 archive section |
| `boosting-epochs-stability-2026-12-26` | 2026-12-26 | 130.0 KiB | 5 | 108.8 KiB | 21.2 KiB | 1 | 0 | pushed via `mitred-today-push-2026-12-26/stage` — mitred snapshot commit `35a755ef…` | mitred PR #5 |
| `bundle-refresh-2026-12-25` | 2026-12-25 | 2.9 KiB | 1 | 2.9 KiB | 0 B | 0 | 0 | — none found | no repo home — mitred #5 archive section |
| `bundle-refresh-all-2026-12-25` | 2026-12-25 | 3.0 KiB | 1 | 3.0 KiB | 0 B | 0 | 0 | — none found | no repo home — mitred #5 archive section |
| `cap-tradeoffs-2026-12-25` | 2026-12-25 | 153.7 KiB | 6 | 153.7 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `ci-caldera-push-stage` | undated | 326.4 KiB | 38 | 326.4 KiB | 0 B | 0 | 0 | adjacent sync record `ci-caldera-push-stage.muse-github-snapshot-sync.json` — mitred `snapshot/finishing-2026-12-25` @ `752f1c7e75a9fee8856406004cbb84d1aeedffb846bee897f7a1da0ff645d9fb` (SHA-256) | mitred PR #5 |
| `ci-failures-mitred-theligi-2026-12-25` | 2026-12-25 | 2.3 KiB | 1 | 2.3 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `ci-proof-package-2026-12-19` | 2026-12-19 | 53.3 KiB | 12 | 53.3 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `corpus-hunt-widen-2026-12-25` | 2026-12-25 | 717.7 KiB | 2 | 717.7 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `corpus-v4-migration-2026-12-25` | 2026-12-25 | 676.7 KiB | 2 | 676.7 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `corpus-v5-2026-12-25` | 2026-12-25 | 699.6 KiB | 2 | 699.6 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `corpus-v6-2026-12-25` | 2026-12-25 | 699.2 KiB | 2 | 699.2 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `corpus-vendor-hunt-2026-12-25` | 2026-12-25 | 16.0 KiB | 4 | 16.0 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `crossfyre-adapters-merge-2026-12-25` | 2026-12-25 | 1.2 GiB | 3,733 | 261.1 MiB | 930.4 MiB | 1216 | 45 | — none found | local-only binary-heavy |
| `crossfyre-remaining-merge-2026-12-25` | 2026-12-25 | 799.4 MiB | 1,962 | 73.7 MiB | 725.7 MiB | 880 | 30 | — none found | mitred PR #5 (binary-heavy: push text subset only) |
| `crossfyre-remaining-proof-2026-12-25` | 2026-12-25 | 5.9 GiB | 20,142 | 662.4 MiB | 5.3 GiB | 7978 | 240 | — none found | local-only binary-heavy |
| `customer-ontology-2026-12-20` | 2026-12-20 | 747.9 KiB | 19 | 747.9 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `cyber-risk-sharpe-2026-12-26` | 2026-12-26 | 35.7 KiB | 7 | 25.4 KiB | 10.3 KiB | 1 | 0 | pushed via `mitred-today-push-2026-12-26/stage` — mitred snapshot commit `35a755ef…` | mitred PR #5 |
| `daemonless-architecture-2026-12-25` | 2026-12-25 | 20.7 KiB | 6 | 20.7 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `daf-medallion-push-verify-2026-12-26` | 2026-12-26 | 2.8 KiB | 1 | 2.8 KiB | 0 B | 0 | 0 | — none found | theDAF PR #69 |
| `daf-medallion-rust-2026-12-25` | 2026-12-25 | 4.3 MiB | 508 | 3.0 MiB | 1.3 MiB | 2 | 0 | sync record inside: wt.muse-github-snapshot-sync.json | theDAF PR #69 |
| `dag-directus-rs-run-2026-12-27` | 2026-12-27 | 113.0 KiB | 8 | 71.7 KiB | 41.3 KiB | 2 | 0 | — none found | directus-rs PR #9 |
| `dec-remains-push-2026-12-26` | 2026-12-26 | 1009.7 KiB | 55 | 1009.7 KiB | 0 B | 0 | 0 | — none found | no repo home — mitred #5 archive section |
| `dec-worktree-audit-2026-12-26` | 2026-12-26 | 78.2 KiB | 2 | 78.2 KiB | 0 B | 0 | 0 | — none found | no repo home — mitred #5 archive section |
| `digital-twins-live-view-2026-12-25` | 2026-12-25 | 35.7 KiB | 5 | 18.3 KiB | 17.5 KiB | 1 | 0 | — none found | mitred PR #5 |
| `directus-12-8-licence-2026-12-25` | 2026-12-25 | 9.1 KiB | 1 | 9.1 KiB | 0 B | 0 | 0 | — none found | directus-rs PR #9 |
| `directus-12-8-parity-complete-2026-12-26` | 2026-12-26 | 21.7 GiB | 22,102 | 977.8 MiB | 20.7 GiB | 4722 | 541 | sync record inside: lanes/oauth-ext-studio/wt.muse-github-snapshot-sync.json | local-only binary-heavy |
| `directus-12-8-sync-2026-12-25` | 2026-12-25 | 5.4 GiB | 73,377 | 897.5 MiB | 4.6 GiB | 1579 | 225 | — none found | local-only binary-heavy |
| `directus-cve-policy-classifier-2026-12-25` | 2026-12-25 | 26.3 MiB | 222 | 1.5 MiB | 24.7 MiB | 165 | 2 | — none found | directus-rs PR #9 |
| `directus-digital-twins-2026-12-25` | 2026-12-25 | 124.4 KiB | 6 | 109.8 KiB | 14.5 KiB | 2 | 0 | — none found | directus-rs PR #9 |
| `directus-donkey-work-2026-12-25` | 2026-12-25 | 2.4 GiB | 6,334 | 295.3 MiB | 2.1 GiB | 729 | 72 | — none found | local-only binary-heavy |
| `directus-failopen` | undated | 4.7 MiB | 403 | 4.7 MiB | 0 B | 0 | 0 | — none found | directus-rs PR #9 |
| `directus-files-assets-2026-12-25` | 2026-12-25 | 363.8 MiB | 1,119 | 148.0 MiB | 215.8 MiB | 122 | 14 | — none found | directus-rs PR #9 (binary-heavy: push text subset only) |
| `directus-full-gate-pg-2026-12-25` | 2026-12-25 | 8.4 MiB | 563 | 6.4 MiB | 1.9 MiB | 2 | 0 | — none found | directus-rs PR #9 |
| `directus-full-report-2026-12-19` | 2026-12-19 | 200.8 KiB | 3 | 59.3 KiB | 141.5 KiB | 1 | 0 | — none found | directus-rs PR #9 |
| `directus-graphql-2026-12-25` | 2026-12-25 | 5.2 MiB | 434 | 5.2 MiB | 0 B | 0 | 0 | — none found | directus-rs PR #9 |
| `directus-harden6a` | undated | 4.7 MiB | 405 | 4.7 MiB | 0 B | 0 | 0 | — none found | directus-rs PR #9 |
| `directus-harden6b` | undated | 4.8 MiB | 407 | 4.8 MiB | 0 B | 0 | 0 | — none found | directus-rs PR #9 |
| `directus-harden6c` | undated | 4.7 MiB | 405 | 4.7 MiB | 0 B | 0 | 0 | — none found | directus-rs PR #9 |
| `directus-item-update-delete-2026-12-25` | 2026-12-25 | 6.5 MiB | 438 | 5.3 MiB | 1.2 MiB | 6 | 0 | — none found | directus-rs PR #9 |
| `directus-management-surfaces-2026-12-25` | 2026-12-25 | 5.8 MiB | 430 | 5.2 MiB | 576.0 KiB | 2 | 0 | — none found | directus-rs PR #9 |
| `directus-merge-final` | undated | 4.8 MiB | 411 | 4.8 MiB | 0 B | 0 | 0 | — none found | directus-rs PR #9 |
| `directus-merge-rungs-2026-12-25` | 2026-12-25 | 1.0 GiB | 2,207 | 201.6 MiB | 841.1 MiB | 376 | 42 | — none found | local-only binary-heavy |
| `directus-ndt-parity-2026-12-25` | 2026-12-25 | 4.0 GiB | 13,705 | 644.7 MiB | 3.3 GiB | 2119 | 151 | — none found | local-only binary-heavy |
| `directus-nested-relational-2026-12-25` | 2026-12-25 | 6.6 MiB | 443 | 5.4 MiB | 1.2 MiB | 6 | 0 | — none found | directus-rs PR #9 |
| `directus-node-cve-differential-2026-12-25` | 2026-12-25 | 72.6 KiB | 14 | 72.6 KiB | 0 B | 0 | 0 | — none found | directus-rs PR #9 |
| `directus-numbers-2026-12-19` | 2026-12-19 | 31.1 KiB | 5 | 25.4 KiB | 5.7 KiB | 1 | 0 | — none found | directus-rs PR #9 |
| `directus-ops-bridge-d` | undated | 4.6 MiB | 397 | 4.6 MiB | 0 B | 0 | 0 | — none found | directus-rs PR #9 |
| `directus-out-a` | undated | 4.4 MiB | 391 | 4.4 MiB | 0 B | 0 | 0 | — none found | directus-rs PR #9 |
| `directus-out-b` | undated | 4.4 MiB | 392 | 4.4 MiB | 0 B | 0 | 0 | — none found | directus-rs PR #9 |
| `directus-out-c` | undated | 4.4 MiB | 391 | 4.4 MiB | 0 B | 0 | 0 | — none found | directus-rs PR #9 |
| `directus-out-d` | undated | 4.4 MiB | 391 | 4.4 MiB | 0 B | 0 | 0 | — none found | directus-rs PR #9 |
| `directus-out-int` | undated | 4.5 MiB | 392 | 4.5 MiB | 0 B | 0 | 0 | — none found | directus-rs PR #9 |
| `directus-parity-100-2026-12-25` | 2026-12-25 | 63.2 KiB | 5 | 63.2 KiB | 0 B | 0 | 0 | — none found | directus-rs PR #9 |
| `directus-parity-automate-2026-12-26` | 2026-12-26 | 15.9 GiB | 25,795 | 1.3 GiB | 14.5 GiB | 4811 | 529 | — none found | local-only binary-heavy |
| `directus-parity-continue-2026-12-25` | 2026-12-25 | 6.9 GiB | 11,911 | 666.3 MiB | 6.3 GiB | 1899 | 248 | — none found | local-only binary-heavy |
| `directus-remaining-defensive-2026-12-25` | 2026-12-25 | 1.0 GiB | 2,913 | 395.0 MiB | 669.9 MiB | 373 | 44 | sync record inside: auth-wt.muse-github-snapshot-sync.json | directus-rs PR #9 (binary-heavy: push text subset only) |
| `directus-round5` | undated | 4.7 MiB | 403 | 4.7 MiB | 0 B | 0 | 0 | — none found | directus-rs PR #9 |
| `directus-rs` | undated | 152.5 MiB | 1,178 | 8.4 MiB | 144.1 MiB | 1 | 1 | — none found | directus-rs PR #9 (binary-heavy: push text subset only) |
| `directus-rs-name-empty-fix-2026-12-25` | 2026-12-25 | 5.7 GiB | 11,797 | 437.6 MiB | 5.3 GiB | 6043 | 222 | — none found | local-only binary-heavy |
| `directus-rs-reinvestigation-2026-12-25` | 2026-12-25 | 2.8 MiB | 46 | 530.4 KiB | 2.3 MiB | 8 | 0 | — none found | directus-rs PR #9 |
| `directus-scaffold` | undated | 4.6 MiB | 397 | 4.6 MiB | 0 B | 0 | 0 | — none found | directus-rs PR #9 |
| `directus-schema-diff-apply-2026-12-25` | 2026-12-25 | 6.2 MiB | 445 | 5.4 MiB | 908.0 KiB | 3 | 0 | — none found | directus-rs PR #9 |
| `directus-schema-identity-rungs-2026-12-25` | 2026-12-25 | 2.0 GiB | 3,973 | 303.6 MiB | 1.7 GiB | 669 | 88 | — none found | local-only binary-heavy |
| `directus-strangler-audit-2026-12-25` | 2026-12-25 | 2.9 GiB | 5,244 | 422.2 MiB | 2.5 GiB | 859 | 147 | — none found | local-only binary-heavy |
| `directus-unhappy` | undated | 4.6 MiB | 401 | 4.6 MiB | 0 B | 0 | 0 | — none found | directus-rs PR #9 |
| `directus-watch-poc` | undated | 4.7 MiB | 403 | 4.7 MiB | 0 B | 0 | 0 | — none found | directus-rs PR #9 |
| `directus-writer-masking-gate-2026-12-25` | 2026-12-25 | 8.7 MiB | 595 | 6.7 MiB | 1.9 MiB | 2 | 0 | — none found | directus-rs PR #9 |
| `disclosure-directus-2026-12-19` | 2026-12-19 | 23.4 KiB | 7 | 23.4 KiB | 0 B | 0 | 0 | — none found | directus-rs PR #9 |
| `early-dec-prs-2026-12-26` | 2026-12-26 | 275.8 KiB | 62 | 272.2 KiB | 3.6 KiB | 4 | 0 | sync record inside: stage-daf-ts.muse-github-snapshot-sync.json, stage-python.muse-github-snapshot-sync.json | no repo home — mitred #5 archive section |
| `early-dec-unpushed-2026-12-26` | 2026-12-26 | 3.9 KiB | 1 | 3.9 KiB | 0 B | 0 | 0 | — none found | no repo home — mitred #5 archive section |
| `economic-prv` | undated | 2.0 MiB | 279 | 1.6 MiB | 396.2 KiB | 19 | 0 | — none found | economic-prv PR #12 |
| `economic-prv-cli-tests` | undated | 1.5 MiB | 210 | 1.5 MiB | 29.0 KiB | 17 | 0 | — none found | economic-prv PR #12 |
| `economic-prv-merge-final` | undated | 1.5 MiB | 210 | 1.5 MiB | 29.0 KiB | 17 | 0 | adjacent sync record — economic-prv `snapshot/finishing-2026-12-25` @ `0830ac7ccb4cb3a4e1cec83320ae73269826721c` | economic-prv PR #12 |
| `external-engines-eval-2026-12-25` | 2026-12-25 | 124.9 KiB | 11 | 124.9 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `failopen-merge-sign-policy-2026-12-25` | 2026-12-25 | 5.2 KiB | 1 | 5.2 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `fat-lto-ghcr-2026-12-25` | 2026-12-25 | 43.7 KiB | 9 | 43.7 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `fat-lto-speed-2026-12-26` | 2026-12-26 | 8.7 KiB | 7 | 8.7 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `framework-dataset-releases-2026-12-25` | 2026-12-25 | 37.3 KiB | 23 | 37.3 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `framework-full-ingestion-2026-12-25` | 2026-12-25 | 9.0 MiB | 18 | 6.1 MiB | 2.9 MiB | 4 | 0 | — none found | mitred PR #5 |
| `full-scope-ci-binary-2026-12-25` | 2026-12-25 | 73.7 KiB | 15 | 73.7 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `full-scope-commercial-2026-12-25` | 2026-12-25 | 15.4 KiB | 7 | 15.4 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `full-scope-corpus-2026-12-25` | 2026-12-25 | 729.8 KiB | 2 | 729.8 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `full-scope-directus-2026-12-25` | 2026-12-25 | 15.7 GiB | 16,853 | 724.7 MiB | 15.0 GiB | 3412 | 421 | — none found | local-only binary-heavy |
| `full-scope-final-2026-12-25` | 2026-12-25 | 5.3 KiB | 1 | 5.3 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `full-scope-finish-2026-12-25` | 2026-12-25 | 3.6 KiB | 1 | 3.6 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `full-scope-mitred-2026-12-25` | 2026-12-25 | 3.0 GiB | 3,622 | 257.5 MiB | 2.7 GiB | 914 | 81 | sync record inside: wt.muse-github-snapshot-sync.json | local-only binary-heavy |
| `full-scope-platform-repos-2026-12-25` | 2026-12-25 | 6.4 KiB | 1 | 6.4 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `github-batch-snapshots-2026-12-25` | 2026-12-25 | 43.5 KiB | 21 | 7.0 KiB | 36.5 KiB | 18 | 0 | — none found | no repo home — mitred #5 archive section |
| `github-daf-six-2026-12-26` | 2026-12-26 | 1.0 KiB | 1 | 1.0 KiB | 0 B | 0 | 0 | — none found | no repo home — mitred #5 archive section |
| `github-new-prs-2026-12-25` | 2026-12-25 | 3.4 KiB | 1 | 3.4 KiB | 0 B | 0 | 0 | — none found | no repo home — mitred #5 archive section |
| `github-push-all-2026-12-26` | 2026-12-26 | 2.0 KiB | 1 | 2.0 KiB | 0 B | 0 | 0 | — none found | no repo home — mitred #5 archive section |
| `github-push-finishing-2026-12-25` | 2026-12-25 | 3.7 KiB | 1 | 3.7 KiB | 0 B | 0 | 0 | — none found | no repo home — mitred #5 archive section |
| `github-push-prs-2026-12-25` | 2026-12-25 | 5.7 KiB | 1 | 5.7 KiB | 0 B | 0 | 0 | — none found | no repo home — mitred #5 archive section |
| `github-push-verify-2026-12-26` | 2026-12-26 | 27.4 KiB | 2 | 27.4 KiB | 0 B | 0 | 0 | — none found | no repo home — mitred #5 archive section |
| `github-retry-daf-six-2026-12-25` | 2026-12-25 | 1.0 KiB | 1 | 1.0 KiB | 0 B | 0 | 0 | — none found | no repo home — mitred #5 archive section |
| `github-snapshot-directus-2026-12-26` | 2026-12-26 | 6.5 KiB | 5 | 4.7 KiB | 1.8 KiB | 3 | 0 | — none found | directus-rs PR #9 |
| `github-snapshot-mitred-2026-12-26` | 2026-12-26 | 2.8 KiB | 3 | 2.6 KiB | 128 B | 1 | 0 | — none found | no repo home — mitred #5 archive section |
| `github-snapshot-prs-2026-12-25` | 2026-12-25 | 3.6 KiB | 1 | 3.6 KiB | 0 B | 0 | 0 | — none found | no repo home — mitred #5 archive section |
| `github-write-test-2026-12-25` | 2026-12-25 | 1.7 KiB | 1 | 1.7 KiB | 0 B | 0 | 0 | — none found | no repo home — mitred #5 archive section |
| `gtm-competitor-linkedin-2026-12-20` | 2026-12-20 | 326.3 KiB | 15 | 326.3 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `helix-auth-l5-2026-12-25` | 2026-12-25 | 6.1 KiB | 2 | 6.1 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `helix-context-proof-2026-12-25` | 2026-12-25 | 38.8 KiB | 5 | 17.5 KiB | 21.3 KiB | 2 | 0 | — none found | mitred PR #5 |
| `hybrid-query-benchmark-2026-12-25` | 2026-12-25 | 54.0 KiB | 5 | 54.0 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `hybrid-semantic-embedding-2026-12-25` | 2026-12-25 | 29.5 MiB | 13 | 718.0 KiB | 28.8 MiB | 1 | 1 | — none found | mitred PR #5 |
| `hypercomplex-context-2026-12-26` | 2026-12-26 | 14.4 KiB | 4 | 14.4 KiB | 0 B | 0 | 0 | pushed via `mitred-today-push-2026-12-26/stage` — mitred snapshot commit `35a755ef…` | mitred PR #5 |
| `hypercomplex-rotation-canonical-2026-12-26` | 2026-12-26 | 59.0 KiB | 8 | 32.9 KiB | 26.1 KiB | 2 | 0 | pushed via `mitred-today-push-2026-12-26/stage` — mitred snapshot commit `35a755ef…` | mitred PR #5 |
| `hypergraph-scratch` | undated | 25.6 MiB | 152 | 387.4 KiB | 25.2 MiB | 1 | 1 | — none found | mitred PR #5 |
| `integration-architecture-2026-12-20` | 2026-12-20 | 422.7 KiB | 18 | 422.7 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `l5-claim-correction-2026-12-25` | 2026-12-25 | 2.2 KiB | 1 | 2.2 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `l5-l6-reconciliation-2026-12-25` | 2026-12-25 | 12.1 MiB | 63 | 112.2 KiB | 12.0 MiB | 1 | 1 | — none found | mitred PR #5 |
| `linkedin-mitred-one-paragraph-2026-12-26` | 2026-12-26 | 7.4 KiB | 1 | 7.4 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `living-oxigraph-live-2026-12-25` | 2026-12-25 | 41.0 KiB | 6 | 41.0 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `living-toml-rust-2026-12-25` | 2026-12-25 | 85.6 MiB | 617 | 12.2 MiB | 73.4 MiB | 4 | 2 | sync record inside: wt.muse-github-snapshot-sync.json | mitred PR #5 |
| `market-alpha-validation-2026-12-27` | 2026-12-27 | 13.6 KiB | 1 | 13.6 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `matchgorithm-parallel-benchmark-2026-12-26` | 2026-12-26 | 32.5 KiB | 8 | 32.5 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `medallion-gold-wiring-2026-12-25` | 2026-12-25 | 34.9 KiB | 7 | 16.0 KiB | 18.9 KiB | 3 | 0 | — none found | mitred PR #5 |
| `medallion-oxigraph-live-2026-12-25` | 2026-12-25 | 49.5 KiB | 18 | 49.5 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `merge-failopen-sign-policy-2026-12-25` | 2026-12-25 | 2.7 GiB | 6,554 | 291.5 MiB | 2.4 GiB | 2010 | 102 | — none found | local-only binary-heavy |
| `mitred` | undated | 102.5 MiB | 2,361 | 18.5 MiB | 84.0 MiB | 6 | 3 | — none found | mitred PR #5 (binary-heavy: push text subset only) |
| `mitred-disposition` | undated | 83.7 MiB | 513 | 10.4 MiB | 73.3 MiB | 3 | 2 | — none found | mitred PR #5 |
| `mitred-executor` | undated | 84.4 MiB | 567 | 11.0 MiB | 73.4 MiB | 4 | 2 | — none found | mitred PR #5 |
| `mitred-failopen` | undated | 84.2 MiB | 558 | 10.8 MiB | 73.4 MiB | 4 | 2 | — none found | mitred PR #5 |
| `mitred-hybrid-search-index-2026-12-25` | 2026-12-25 | 3.5 MiB | 10 | 3.4 MiB | 22.6 KiB | 2 | 0 | — none found | mitred PR #5 |
| `mitred-hypergraph` | undated | 83.9 MiB | 538 | 10.5 MiB | 73.4 MiB | 4 | 2 | — none found | mitred PR #5 |
| `mitred-mc-rule` | undated | 84.4 MiB | 568 | 11.0 MiB | 73.4 MiB | 4 | 2 | — none found | mitred PR #5 |
| `mitred-medallion-benefit-2026-12-26` | 2026-12-26 | 35.1 KiB | 7 | 18.6 KiB | 16.5 KiB | 2 | 0 | pushed via `mitred-medallion-benefit-push-stage` — mitred snapshot commit `e139f0f3…` | mitred PR #5 |
| `mitred-medallion-benefit-push-stage` | undated | 18.5 KiB | 5 | 18.5 KiB | 0 B | 0 | 0 | adjacent sync record — mitred `snapshot/finishing-2026-12-25` @ `e139f0f34faf8441ee34633e7670be3e807251b5a1b69a4fb545123d754787ae` (SHA-256) | mitred PR #5 |
| `mitred-merge-final` | undated | 84.3 MiB | 564 | 10.9 MiB | 73.4 MiB | 4 | 2 | — none found | mitred PR #5 |
| `mitred-merge-lines-skill-2026-12-25` | 2026-12-25 | 2.0 KiB | 1 | 2.0 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `mitred-oscp` | undated | 83.7 MiB | 527 | 10.4 MiB | 73.3 MiB | 3 | 2 | — none found | mitred PR #5 |
| `mitred-out-a` | undated | 82.9 MiB | 487 | 9.8 MiB | 73.1 MiB | 1 | 2 | — none found | mitred PR #5 |
| `mitred-out-b` | undated | 82.9 MiB | 489 | 9.8 MiB | 73.1 MiB | 1 | 2 | — none found | mitred PR #5 |
| `mitred-out-int` | undated | 82.9 MiB | 489 | 9.8 MiB | 73.1 MiB | 1 | 2 | — none found | mitred PR #5 |
| `mitred-parallel-recommend-2026-12-25` | 2026-12-25 | 37.3 KiB | 6 | 37.3 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `mitred-r5-lane-b` | undated | 83.9 MiB | 541 | 10.5 MiB | 73.4 MiB | 4 | 2 | — none found | mitred PR #5 |
| `mitred-rules` | undated | 84.3 MiB | 564 | 10.9 MiB | 73.4 MiB | 4 | 2 | — none found | mitred PR #5 |
| `mitred-sales-2026-12-19` | 2026-12-19 | 72.4 KiB | 20 | 72.4 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `mitred-skill-2026-12-25` | 2026-12-25 | 3.1 KiB | 1 | 3.1 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `mitred-skill-dryrun-2026-12-25` | 2026-12-25 | 50.5 KiB | 8 | 50.5 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `mitred-skill-package-2026-12-25` | 2026-12-25 | 37.4 KiB | 9 | 26.8 KiB | 10.6 KiB | 1 | 0 | — none found | mitred PR #5 |
| `mitred-skill-repo-copy-2026-12-25` | 2026-12-25 | 44.5 KiB | 10 | 32.5 KiB | 12.0 KiB | 1 | 0 | — none found | mitred PR #5 |
| `mitred-skill-repo-dryrun-2026-12-25` | 2026-12-25 | 94.1 KiB | 8 | 94.1 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `mitred-startup-db-2026-12-25` | 2026-12-25 | 41.2 KiB | 11 | 23.0 KiB | 18.2 KiB | 3 | 0 | — none found | mitred PR #5 |
| `mitred-startup-rust-2026-12-25` | 2026-12-25 | 39.9 KiB | 9 | 39.9 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `mitred-submit` | undated | 84.3 MiB | 566 | 10.9 MiB | 73.4 MiB | 4 | 2 | — none found | mitred PR #5 |
| `mitred-today-push-2026-12-26` | 2026-12-26 | 329.7 KiB | 49 | 329.7 KiB | 0 B | 0 | 0 | sync record inside: `stage.muse-github-snapshot-sync.json` — mitred `snapshot/finishing-2026-12-25` @ `35a755ef0fdc22810a0312ea2f4db44dd6dbd8019e49a27391cfb15184e3790a` (SHA-256); sync record inside: stage.muse-github-snapshot-sync.json | mitred PR #5 |
| `mitred-training-corpus-migration-2026-12-25` | 2026-12-25 | 6.5 MiB | 426 | 6.5 MiB | 11.8 KiB | 1 | 0 | — none found | mitred PR #5 |
| `mitred-unhappy` | undated | 83.8 MiB | 532 | 10.4 MiB | 73.4 MiB | 9 | 2 | — none found | mitred PR #5 |
| `mitred-watch-poc` | undated | 14.0 KiB | 4 | 14.0 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `mitred-win-loss-book-2026-12-26` | 2026-12-26 | 9.6 KiB | 1 | 9.6 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `ml-bayesian-lastlayer-2026-12-25` | 2026-12-25 | 5.7 KiB | 1 | 5.7 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `ml-lambda-centred-2026-12-25` | 2026-12-25 | 5.8 KiB | 1 | 5.8 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `ml-matchgorithm-valley-2026-12-25` | 2026-12-25 | 11.0 KiB | 2 | 11.0 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `model2vec-wire-2026-12-25` | 2026-12-25 | 54.3 KiB | 8 | 54.3 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `native-scan-apalis-2026-12-25` | 2026-12-25 | 2.3 GiB | 3,677 | 361.6 MiB | 2.0 GiB | 550 | 94 | — none found | local-only binary-heavy |
| `node-oracle-scratch` | undated | 940.3 MiB | 69,949 | 468.0 MiB | 472.3 MiB | 114 | 22 | — none found | mitred PR #5 (binary-heavy: push text subset only) |
| `nplus1-blockers-fix-2026-12-26` | 2026-12-26 | 3.3 GiB | 4,384 | 418.8 MiB | 2.9 GiB | 811 | 132 | — none found | local-only binary-heavy |
| `octonion-canonical-data-2026-12-26` | 2026-12-26 | 40.8 KiB | 7 | 17.6 KiB | 23.2 KiB | 2 | 0 | pushed via `mitred-today-push-2026-12-26/stage` — mitred snapshot commit `35a755ef…` | mitred PR #5 |
| `oxigraph-networked-auth-multiwriter-2026-12-25` | 2026-12-25 | 32.2 KiB | 4 | 32.2 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `plessor-proof-2026-12-25` | 2026-12-25 | 1.9 GiB | 4,720 | 243.8 MiB | 1.7 GiB | 2196 | 78 | — none found | local-only binary-heavy |
| `policy-gate-merge-2026-12-25` | 2026-12-25 | 328.9 MiB | 1,395 | 73.9 MiB | 255.0 MiB | 477 | 14 | — none found | mitred PR #5 (binary-heavy: push text subset only) |
| `policy-keyring-hsm-2026-12-25` | 2026-12-25 | 85.2 MiB | 597 | 11.8 MiB | 73.4 MiB | 4 | 2 | — none found | mitred PR #5 |
| `policy-pkcs11-root-cli-2026-12-25` | 2026-12-25 | 85.3 MiB | 597 | 11.9 MiB | 73.4 MiB | 4 | 2 | — none found | mitred PR #5 |
| `policy-signer-custody-2026-12-25` | 2026-12-25 | 5.7 KiB | 1 | 5.7 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `policy-trust-signing-2026-12-25` | 2026-12-25 | 85.3 MiB | 597 | 11.8 MiB | 73.4 MiB | 4 | 2 | — none found | mitred PR #5 |
| `quaternion-ekf-canonical-2026-12-26` | 2026-12-26 | 71.2 KiB | 7 | 37.2 KiB | 33.9 KiB | 2 | 0 | pushed via `mitred-today-push-2026-12-26/stage` — mitred snapshot commit `35a755ef…` | mitred PR #5 |
| `quaternion-matchgorithm-2026-12-26` | 2026-12-26 | 41.1 KiB | 5 | 21.1 KiB | 20.0 KiB | 1 | 0 | — none found | mitred PR #5 |
| `quaternion-qkv-memory-2026-12-26` | 2026-12-26 | 69.0 KiB | 6 | 31.7 KiB | 37.3 KiB | 2 | 0 | pushed via `mitred-today-push-2026-12-26/stage` — mitred snapshot commit `35a755ef…` | mitred PR #5 |
| `rayon-wgpu-compute-2026-12-25` | 2026-12-25 | 85.1 MiB | 588 | 11.7 MiB | 73.4 MiB | 4 | 2 | — none found | mitred PR #5 |
| `recon-compute-integration-2026-12-25` | 2026-12-25 | 2.6 GiB | 5,198 | 261.0 MiB | 2.4 GiB | 1463 | 87 | — none found | local-only binary-heavy |
| `remaining-work-2026-12-25` | 2026-12-25 | 2.5 GiB | 7,717 | 233.9 MiB | 2.3 GiB | 2028 | 74 | sync record inside: worktrees/lane6-economic-prv.muse-github-snapshot-sync.json | local-only binary-heavy |
| `repo-decisions-2026-12-25` | 2026-12-25 | 3.7 KiB | 1 | 3.7 KiB | 0 B | 0 | 0 | — none found | no repo home — mitred #5 archive section |
| `rig-executor-gate-2026-12-25` | 2026-12-25 | 836.7 MiB | 2,539 | 185.3 MiB | 651.4 MiB | 649 | 30 | — none found | mitred PR #5 (binary-heavy: push text subset only) |
| `rig-living-toml-2026-12-25` | 2026-12-25 | 58.8 KiB | 12 | 26.0 KiB | 32.8 KiB | 5 | 0 | — none found | mitred PR #5 |
| `rust-1-101-update-2026-12-26` | 2026-12-26 | 10.9 KiB | 6 | 10.9 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `rust-edition-2024-audit-2026-12-26` | 2026-12-26 | 1.6 MiB | 8 | 1.6 MiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `scanner-lanes` | undated | 2.5 GiB | 21,168 | 405.2 MiB | 2.1 GiB | 1593 | 59 | — none found | local-only binary-heavy |
| `storage-cleanup-2026-12-25` | 2026-12-25 | 13.5 KiB | 6 | 13.5 KiB | 0 B | 0 | 0 | — none found | no repo home — mitred #5 archive section |
| `theDAF` | undated | 4.2 MiB | 517 | 2.8 MiB | 1.3 MiB | 2 | 0 | — none found | theDAF PR #69 |
| `theDAF-failopen` | undated | 2.2 MiB | 220 | 2.2 MiB | 0 B | 0 | 0 | — none found | theDAF PR #69 |
| `thedaf-major-2026-12-25` | 2026-12-25 | 4.4 GiB | 8,119 | 230.0 MiB | 4.2 GiB | 5729 | 114 | adjacent sync record — theDAF `snapshot/finishing-2026-12-25` @ `5c719241db860ade386a971bb6eb5d06d1fa6139` | local-only binary-heavy |
| `thedaf-medallion-2026-12-25` | 2026-12-25 | 38.8 KiB | 6 | 18.1 KiB | 20.7 KiB | 2 | 0 | — none found | theDAF PR #69 |
| `thedaf-merge-final` | undated | 4.4 GiB | 8,119 | 230.0 MiB | 4.2 GiB | 5729 | 114 | — none found | local-only binary-heavy |
| `theDAF-repository-tests` | undated | 2.0 MiB | 204 | 2.0 MiB | 0 B | 0 | 0 | — none found | theDAF PR #69 |
| `theDAF-unhappy` | undated | 252.8 MiB | 5,165 | 50.8 MiB | 202.0 MiB | 464 | 9 | — none found | theDAF PR #69 (binary-heavy: push text subset only) |
| `theLiGI` | undated | 950.1 KiB | 201 | 584.7 KiB | 365.4 KiB | 2 | 0 | — none found | theLiGI PR #8 |
| `theLiGI-failclosed` | undated | 500.1 KiB | 134 | 500.1 KiB | 0 B | 0 | 0 | adjacent sync record — theLiGI `snapshot/finishing-2026-12-25` @ `7070044d0bf2557c69ce6fa28db7f1d9e27d9528` | theLiGI PR #8 |
| `theligi-merge-final` | undated | 500.1 KiB | 134 | 500.1 KiB | 0 B | 0 | 0 | adjacent sync record — theLiGI `snapshot/finishing-2026-12-25` @ `2e668162d19f6932fc4712d153e9f04e5d3790a8` | theLiGI PR #8 |
| `thesix-failopen` | undated | 4.2 MiB | 129 | 4.2 MiB | 0 B | 0 | 0 | — none found | theSix PR #16 |
| `thesix-merge-final` | undated | 4.2 MiB | 129 | 4.2 MiB | 0 B | 0 | 0 | — none found | theSix PR #16 |
| `thesix-rebase-2026-12-25` | 2026-12-25 | 2.1 GiB | 11,775 | 93.7 MiB | 2.0 GiB | 8288 | 98 | adjacent sync record — theSix `snapshot/finishing-2026-12-25` @ `11dfd9c9fb1f21b5f8b39675971d05d2bc0d3de3` | local-only binary-heavy |
| `thesix-rig-context-cache-2026-12-25` | 2026-12-25 | 64.3 KiB | 6 | 26.3 KiB | 38.0 KiB | 2 | 0 | — none found | theSix PR #16 |
| `threat-hunt-dos-race-2026-12-25` | 2026-12-25 | 8.9 GiB | 13,778 | 769.2 MiB | 8.1 GiB | 2599 | 269 | — none found | local-only binary-heavy |
| `threat-hunt-fix-thc01-04-2026-12-25` | 2026-12-25 | 314.9 MiB | 985 | 121.2 MiB | 193.7 MiB | 97 | 12 | — none found | mitred PR #5 (binary-heavy: push text subset only) |
| `threat-hunt-injection-auth-2026-12-25` | 2026-12-25 | 1.0 GiB | 2,207 | 201.6 MiB | 841.1 MiB | 376 | 42 | — none found | local-only binary-heavy |
| `threat-hunt-privesc-2026-12-25` | 2026-12-25 | 24.0 MiB | 1,711 | 18.2 MiB | 5.8 MiB | 6 | 0 | — none found | mitred PR #5 |
| `toolchain-repair-2026-12-25` | 2026-12-25 | 3.0 KiB | 1 | 3.0 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `toolmark-proof-2026-12-25` | 2026-12-25 | 2.9 GiB | 8,472 | 287.7 MiB | 2.6 GiB | 4216 | 113 | — none found | local-only binary-heavy |
| `unhappy-failopen-2026-12-25` | 2026-12-25 | 6.8 GiB | 11,739 | 725.6 MiB | 6.1 GiB | 2575 | 284 | — none found | local-only binary-heavy |
| `unified-dag-cycle-evidence-2026-12-26` | 2026-12-26 | 42.5 KiB | 4 | 42.5 KiB | 0 B | 0 | 0 | — none found | mitred PR #5 |
| `unified-dag-enforced-2026-12-26` | 2026-12-26 | 30.7 KiB | 6 | 18.1 KiB | 12.6 KiB | 1 | 0 | — none found | mitred PR #5 |
| `unified-dag-threat-intel-2026-12-26` | 2026-12-26 | 22.2 KiB | 5 | 14.0 KiB | 8.2 KiB | 1 | 0 | — none found | mitred PR #5 |
| `unpushed-work-audit-2026-12-25` | 2026-12-25 | 340.7 KiB | 12 | 70.0 KiB | 270.6 KiB | 5 | 0 | — none found | no repo home — mitred #5 archive section |
| `validation-p0-2026-12-25` | 2026-12-25 | 364.1 MiB | 1,496 | 74.0 MiB | 290.1 MiB | 562 | 16 | — none found | mitred PR #5 (binary-heavy: push text subset only) |
| `validation-p0-wiring-2026-12-25` | 2026-12-25 | 2.7 GiB | 9,130 | 300.1 MiB | 2.4 GiB | 4848 | 117 | — none found | local-only binary-heavy |
| `verify-quantify-apalis-2026-12-25` | 2026-12-25 | 85.2 MiB | 592 | 11.8 MiB | 73.4 MiB | 4 | 2 | — none found | mitred PR #5 |
| `x402-agent-revenue-2026-12-27` | 2026-12-27 | 22.2 KiB | 5 | 14.2 KiB | 8.0 KiB | 1 | 0 | — none found | mitred PR #5 |

Binary filenames for non-focus packs are not enumerated row-by-row here (thousands of `target/`/`node_modules/` artefacts); the per-pack binary counts above plus the focus-pack lists in §2 are the planning signal. Full per-file data was derived from the `find` sweep described in §1.

## 6. Loose root files (37, not packs)

| File | Size | Kind (extension) |
|---|---:|---|
| `AUDIT-2026-12-18.md` | 9.0 KiB | text |
| `BOARD-MATERIALS-REFERENCE-2026-12-18.md` | 8.5 KiB | text |
| `CAMPAIGN-2026-12-18.md` | 2.5 KiB | text |
| `CAMPAIGN-INTEL-2026-12-18.md` | 16.4 KiB | text |
| `CAMPAIGN-METHODOLOGY-UPDATE-2026-12-18.md` | 14.4 KiB | text |
| `CAMPAIGN-REPORT-2026-12-18.md` | 11.7 KiB | text |
| `CAMPAIGN-REPORT-2026-12-18.pdf` | 129.2 KiB | binary (pdf) |
| `CAMPAIGN-REPORT-INPUT-2026-12-18.json` | 50.7 KiB | text |
| `CASE-STUDY-directus-rs.md` | 33.6 KiB | text |
| `DISPOSITION-2026-12-19.md` | 41.8 KiB | text |
| `FAILOPEN-SWEEP-2026-12-19.md` | 6.9 KiB | text |
| `HYPERGRAPH-CLUSTER-EVAL-2026-12-19.md` | 6.1 KiB | text |
| `LITERATURE-REVIEW-hypergraph-2026-12-19.md` | 22.0 KiB | text |
| `LIVE-PROOF-READINESS.md` | 10.1 KiB | text |
| `METHODOLOGY-2026-12-18.md` | 9.5 KiB | text |
| `Metis-Avionics-Board-Report-2026-12-18.pdf` | 151.8 KiB | binary (pdf) |
| `Metis-Avionics-HL-Board-Case-Study-2026-12-18.pdf` | 76.0 KiB | binary (pdf) |
| `Metis-Avionics-Hypergraph-Board-Report-2026-12-19.pdf` | 96.6 KiB | binary (pdf) |
| `Metis-Avionics-Sample-Report.pdf` | 167.8 KiB | binary (pdf) |
| `OPS-BRIDGE-ANALYSIS.md` | 34.3 KiB | text |
| `OUTSTANDING-2026-12-18.md` | 4.1 KiB | text |
| `RECORD-2026-12-18.md` | 4.5 KiB | text |
| `THELIGI-GNN.md` | 28.7 KiB | text |
| `TOOLKIT-INDEX-2026-12-19.json` | 1.3 KiB | text |
| `TOOLKIT-INDEX-2026-12-19.md` | 21.4 KiB | text |
| `TOOLKIT-USAGE-LEDGER.jsonl` | 20.3 KiB | text |
| `ci-caldera-push-stage.muse-github-snapshot-sync.json` | 3.8 KiB | sync record (json) |
| `economic-prv-merge-final.muse-github-snapshot-sync.json` | 7.5 KiB | sync record (json) |
| `mitred-medallion-benefit-paths.nul` | 268 B | text |
| `mitred-medallion-benefit-push-stage.muse-github-snapshot-sync.json` | 591 B | sync record (json) |
| `six-test-2026-12-25.log` | 20.5 KiB | text |
| `six-test2-2026-12-25.log` | 31.9 KiB | text |
| `theLiGI-failclosed.muse-github-snapshot-sync.json` | 4.0 KiB | sync record (json) |
| `thedaf-major-2026-12-25.muse-github-snapshot-sync.json` | 8.3 KiB | sync record (json) |
| `theligi-merge-final.muse-github-snapshot-sync.json` | 4.1 KiB | sync record (json) |
| `thesix-rebase-2026-12-25.muse-github-snapshot-sync.json` | 3.3 KiB | sync record (json) |
| `workspace-test.log` | 62.4 KiB | text |

Loose total: 1.1 MiB. The 7 sync-record JSONs among them are the pushed evidence in §4; the 5 PDFs (CAMPAIGN-REPORT-2026-12-18.pdf, Metis-Avionics-Board-Report-2026-12-18.pdf, Metis-Avionics-HL-Board-Case-Study-2026-12-18.pdf, Metis-Avionics-Hypergraph-Board-Report-2026-12-19.pdf, Metis-Avionics-Sample-Report.pdf) are binary and belong, if anywhere, in the mitred #5 archive section, not in a code PR.

## 7. Caveats

- Text/binary split is extension+size based (see §1) — verify any individual pack with a content sniff before pushing it.
- 'Known pushed' means a snapshot sync record naming that pack/stage exists locally; it was not re-verified against live GitHub in this lane.
- Target suggestions are name-based heuristics: `directus*`→#9, `thedaf*/daf-*`→#69, `thesix*`→#16, `economic-prv*`→#12, `theligi*`→#8, process/audit/github packs→mitred #5 archive section, huge >75%-binary packs→local-only binary-heavy, everything else→mitred #5. Packs whose name mixes repos (e.g. full-scope-*, github-*) default to the archive section / mitred #5 and need a parent decision if their text subset belongs in a specific repo.
