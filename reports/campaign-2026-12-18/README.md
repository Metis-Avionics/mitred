# Adversarial dogfood campaign — 2026-12-18 (worker A)

mitred run end-to-end against Leo's own local directus-rs clone + a
throwaway loopback fixture. Authorised scope only: the local clone
(read-only enumeration) and a fixture this campaign booted on
127.0.0.1. No production, third-party, or live-oracle (Node Directus)
contact. Proof, not harm; non-destructive probes; cleanup below.

**Candidate ≠ verified.** Every candidate in `candidates.json` is
`candidate-unverified`; posteriors are UNCALIBRATED. The one
verification judgement (GRC privilege candidate) is **Inconclusive**
— potentially caught, not verified, exactly as Leo framed it.

## Exact commands

Fixture (prebuilt `directus_api` binary from the clone, throwaway
seeded sqlite in /tmp using the scan-target seed shape, loopback only):

```sh
# seed /tmp/mitred-campaign-fixture/fixture.db from xtask scan_target SEED/SEED_ROWS
HOST=127.0.0.1 PORT=18057 SECRET=<throwaway> DB_CLIENT=sqlite \
  DB_FILENAME=/tmp/mitred-campaign-fixture/fixture.db \
  ../directus-rs/target/debug/directus_api
```

Campaign:

```sh
cargo run -p mitred -- campaign \
  --target-repo ../directus-rs \
  --interchange ../directus-rs/reports/interchange.json \
  --findings ../directus-rs/crates/api/tests/goldens/grc/findings-apply-path.json \
  --loopback http://127.0.0.1:18057 \
  --out reports/campaign-2026-12-18
# campaign: 392 files, 16 crates, 21 routes, 13 candidates
# (candidate-unverified), 442 quads, verification=inconclusive
```

sqlmap oracle lane (outside the runner; see `sqlmap-lane.json`):

```sh
uvx --from sqlmap==1.10.12 sqlmap \
  -u "http://127.0.0.1:18057/items/blog_posts?search=blog" -p search \
  --batch --level=1 --risk=1 --technique=BE --timeout=10 --threads=1
# 'search' does not seem injectable; 403 x36 (auth wall — see FN note)
```

Determinism: a second identical campaign run to a different out dir
produced byte-identical artifacts (`diff -r` clean), and the live
graph's hash-chained log replay equals the live snapshot
(`replay_equal: true`, asserted in-run).

## Scope labels (read before quoting any number)

- Enumeration scope: directus-rs **working tree** at campaign time
  (HEAD `1ba2c33` plus a parallel worker's uncommitted changes —
  392 files walked, `target/`+`.git/` skipped, symlinks not followed).
  Not a clean-commit enumeration.
- Fixture scope: prebuilt binary (built 2026-12-18 01:49) + seeded
  blog-schema sqlite, anonymous probes only. Authenticated surface
  untested.
- Framework scope: embedded **sample** catalog (ATT&CK 6 techniques /
  D3FEND 6 / CAPEC 2 / CWE 2 / ATLAS 5), not the full bundles.
  Unknown framework ids recorded unknown, never invented.
- Intel scope: **empty snapshot** by construction (no live feed
  fetched in the runner). NoMatch-against-empty is labelled unknown;
  eval prior uses NotChecked, so absence moved nothing.

## What ran

Enumeration (crates/routes/capability seams/markers) → interchange
surfaces (21 nodes/19 edges) + matchgorithm framework mapping →
native passive checks on 5 paths + sqli/reflected-marker/open-redirect
probes on `/items/blog_posts?search={value}` → 13 candidates
(10 GRC register + 3 native) through intel lookup + Bayesian eval
(priors 0.50–0.79, posteriors 0.73–0.91, all Inconclusive at
0.95/0.05) → verification of the recorded GRC first case
(Inconclusive, LLR 0) → live Oxigraph quad graph (442 quads,
per-source named graphs) + SPARQL candidate query (13 rows) →
complexity features (116 IRI nodes/182 edges, band High,
calibration correctly **refused**: 0 settled, 30 required) →
GNN (seed 42, 97 epochs early-stopped) 11 surface-restricted
proposals + deterministic baseline top-12. GNN proposes; nothing
here is a finding.

Native observations (candidates): `native-csp-missing`,
`native-frame-protection-missing` (both on `/server/ping`
text/html — likely posture noise/FP for a pong endpoint, recorded
as candidates not findings), `native-x-content-type-options-missing`
(all 5 captures). Anonymous `/items/blog_posts` and `/server/health`
answered 403 — the auth wall held for these probes.

## Gaps found and sharpened in mitred (this campaign)

1. **No campaign runner existed**: CLI `enumerate/graph/analyse/scan`
   are scaffold and the finishing-programme crates had no wiring.
   Added `mitred-campaign` + `mitred campaign` subcommand.
2. **GRC register could not ingest** (false negative at the trust
   boundary): `mitred-scanners` aggregate validation rejected
   non-tool-prefixed ids (`grc2-…`). Fixed: register observations
   ingest generically; tool-prefixed ids keep strict per-tool rules
   (impersonation still fails). Named test:
   `aggregate_register_observations_ingest_but_tool_impersonation_fails`.
3. **Route enumeration FN**: line-local scan missed multiline
   `.route(\n "/items/{collection}", …)` and counted test/doc routes.
   Fixed: bounded multiline literal scan, `#[cfg(test)]` tail and
   doc-comment lines excluded. Routes 13 → 21 (incl. items routes,
   console/web routes).
4. **Leaf-only quad graph**: kind literals only ⇒ GNN proposed 0.
   Fixed: `rdf:type` IRIs + structural crate→route/seam and
   candidate→framework edges; GNN proposals then nominated kind
   nodes, so proposals are surface-kind restricted (11 proposals).

## False positive / false negative observations

- FP-leaning: CSP/frame candidates on `/server/ping` (pong, not a
  browser surface); GNN "crates missing capability-seam edge"
  proposals are structural queue order, not exposures.
- FN risk (explicit): sqli/reflected/redirect probes and sqlmap all
  hit the anonymous 403 wall — authenticated param surface untested,
  `not-observed` is not safety. Sample catalog maps only 6 surfaces
  to techniques; CAPEC/CWE surface sections empty because the
  interchange declares no CWEs. Intel empty ⇒ no known-vuln signal
  either way. Enumeration is lexical (route literals, seam filename
  heuristics), not AST/dataflow.

## Closures (fail-closed, recorded in summary.json)

ZAP, Nuclei, QUIC, GPU lanes closed in this runner (not invoked, no
claim). sqlmap ran as an external oracle lane only (above). Live
Node oracle not contacted. Full-bundle framework catalog not loaded
(sample only; `--catalog` snapshot path exists). Authenticated
scanning closed (no fixture token used).

## Cleanup

Fixture process killed and `/tmp/mitred-campaign-fixture` (seeded
sqlite, sqlmap output, logs) deleted after the run. directus-rs tree
was not edited by this campaign. Nothing committed/pushed/published
by the worker; coordinator commits.

## Artifacts

`summary.json` (counts+closures), `enumeration.json`,
`framework-mapping.json`, `native-scan.json`, `sqlmap-lane.json`,
`candidates.json`, `intel.json`, `verification.json`, `graph.nquads`,
`sparql-results.json`, `complexity.json`, `gnn-proposals.json`,
`eval-log.jsonl`, `eval-state.nquads`.
