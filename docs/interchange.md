# The directus-rs interchange contract — `mitred.interchange.v1`

Status: **DEFINED and machine-checked** (MITRED-ONTOLOGY wave,
2026-12-15). The directus-rs **schema emitter** (a later wave) must
produce this shape; the validator in `crates/mitred-matchgorithm/src/
interchange.rs` is the machine check, and `fixtures/interchange/v1.json`
is the versioned example the tests always run against.

## The scanner-findings ingest (consumer side)

The ONTOLOGY-INGEST wave (2026-12-15) closed the loop between the
scanning pipeline and this ontology. The scanning contract
`mitred.findings/v1` (slash form — the *scanner* schema, authoritative
in directus-rs's `.scanning/findings-schema.json`; pinned in
`mitred.toml [contracts.scanning]`) is consumed by
`crates/mitred-scanners/src/findings.rs` + `ontology.rs` — the
consumer side the schema's `x-mitred-ontology` statement defers to
mitred. The mapping it defines:

1. **TESTED_BY coverage edges** — one scan-run node per contributing
   tool (label carrying tool/posture/timestamp/scan_meta provenance),
   `surface → Tests → test` edges per surface the run touched
   (`mitred-graph`'s documented TESTED_BY mirror, surface → test).
   Surfaces: the loopback scan target (`urn:mitred:surface:<host-port>`)
   and the directus-rs collection surfaces observed through the
   `/items/<collection>` route (`col:<name>` — in the graph as
   `urn:mitred:surface:col:<name>`, in the consumer document verbatim,
   joining the interchange surface vocabulary 1:1).
2. **EXPLOITS anchors** — only `active` + severity ≥ high + confidence
   high + request-evidence observations anchor
   `test → Exploits → <CWE/CAPEC/ATT&CK node>`; passive observations
   anchor only the TESTED_BY surface claim. The one tool-native
   cross-walk the schema documents is implemented: sqlmap's confirmed
   injection classes anchor `CAPEC-66` (SQL Injection), recorded
   `derived` everywhere it appears.
3. **Cross-references** — every `cwe_id`/`capec_id`/`attack_ids` value
   is a recorded row checked against the `mitred-ingest` catalog
   (`known: false` stays recorded, never invented).
4. **Consumer emission** — the ingest also emits the SAME edges in the
   `mitred.findings.v1` (dot form) document this file describes above,
   so `mitred report attack-surface` renders findings the scanners
   produced without a hand-authored fixture: the machine-checked loop
   security CI → findings v1 → ontology edges → report
   (`fixtures/scanning/findings-loop.json` +
   `fixtures/scanning/interchange-scan-surfaces.json`; severity
   `info` → `informational`; `unknown` severities are recorded
   unlabelled, never graded).
5. **Trust boundary** — [`mitred_scanners::findings::parse`]: JSON
   shape → version pin (other versions are loud rejections naming
   `mitred.findings/v1`) → enum vocabularies → field patterns →
   bounds (2000-char excerpts, provenance-sized scan_meta) → per-tool
   adapter invariants (ZAP pluginid/CAPEC-never-emitted, Nuclei
   template_id≡tool_id, sqlmap technique classes + CWE-89 rule,
   aggregate per-tool id prefixes). Loopback-only targets are
   machine-checked (the scope guardrail travels in the data parse).

## Open-methodology statement

MITRED's ontology mapping is deliberately open — MIT licence lineage
(the `matchgorithm` app this is ported from carries `license = "MIT"`
in its own `Cargo.toml`; see docs/MATCHGOITHM.md). The interchange is
a plain JSON document, versioned by contract string, with no runtime
dependency on Directus itself: any directus-rs engine (or any other
schema source) that emits this shape can feed the report. Consumer
rule: **producers validate, consumers reject** — the validator runs on
every ingest of the document, fail-closed.

## The contract

- **Contract discriminators** (exact strings, checked on parse):
  - `mitred.interchange.v1` — the hypergraph
  - `mitred.findings.v1` — findings + TESTED_BY scan-ran edges
  - `mitred.heatmap.v1` — the heatmap-vector formula row
    (`mitred.toml [contracts.heatmap]`)

- **Node kinds** (`nodes[].kind`): `collection`, `field`,
  `relation`, `policy`, `permission`, `agent`.

- **Node fields**: `id` (unique, non-empty), `label`,
  `tactics` (ATT&CK `TA####` ids the emitter rates the surface
  exposed to), `cwes` (weaknesses the surface's schema can embody),
  plus references: `parent` (field/relation → owning collection),
  `target` (relation → referenced collection), `policy` +
  `collection` + `action` (permission).

- **Edge kinds** (`edges[].kind`): `fan-out` (collection → its
  fields/relations), `fan-in` (relation → referenced collection),
  `policy-coverage` (permission → policy, policy → governed
  collection).

- **Validation rules** (all typed rejections, never silent skips):
  1. contract string matches;
  2. node ids unique and non-empty;
  3. every edge endpoint, `parent`, `target`, `policy` and
     `collection` reference resolves to an existing node;
  4. tactic ids match `TA####`, CWE ids match `CWE-*`;
  5. fan-in/fan-out per node stay inside
     `[contracts.interchange] max_fan_in` / `max_fan_out` (defaults
     mirror the `[gates]` blast-radius/coupling bounds);
  6. findings v1: severities from `[contracts.findings] severities`,
     technique ids `T*`, CWE ids `CWE-*`; every TESTED_BY edge names
     a surface that exists in the interchange.

## The mapping (what mitred-matchgorithm does with it)

- **Techniques → surfaces**: optimal assignment
  (`assignment::solve`, Hungarian/JV) over a `surfaces × techniques`
  affinity matrix — cost `0.0` when the surface's `tactics` include
  the technique's tactic, `2.0` otherwise. Injective when
  techniques ≤ surfaces; leftover techniques are **recorded**
  (`unmapped_techniques`), never dropped.
- **Defenses → mitigations**: per surface, the D3FEND defenses whose
  published-inference edges counter the surface's assigned
  techniques (from `mitred-ingest`'s catalog).
- **CAPEC / CWE**: a surface's declared `cwes` map transitively to
  CAPEC patterns whose related weaknesses they touch
  (catalog-backed).
- **Heatmap vector**: per technique,
  `covered = 1.0` (TESTED_BY evidence ingested from findings v1),
  `mitigated = 0.5` (defense, no test evidence),
  `uncovered = 0.0` — the aggregate is the mean. Machine-checked
  against `[contracts.heatmap]` values in the test suite.
- **Gap ranking (the matchgorithm analytics)**: K-means risk tiers
  over surface features (seed 42) + a gradient-boosted-tree exposure
  prediction trained on findings-v1 severity labels + the λ blend
  between them calibrated by gradient descent minimising its squared
  error against the recorded exposures.

## Machine checks (where to find them)

- `interchange::parse` / `interchange::validate` — the contract
  rules above (negative suites included).
- `tests/validated_use_case.rs` — the executable acceptance:
  golden-report byte match, per-surface technique+defense mapping
  presence, TESTED_BY ingestion + rendering, heatmap stability
  proptest, computed (not claimed) D3FEND coverage line.
- `fixtures/golden/attack-surface-v1.md` — the golden report the
  acceptance compares byte-for-byte; regenerate (with a justifying
  contract change in the same commit) via
  `cargo test -p mitred-matchgorithm --test validated_use_case -- --nocapture`.

## What the emitter wave must satisfy

The directus-rs schema emitter (pending wave) produces the same
document from live engine surfaces and must:

1. emit `contract: "mitred.interchange.v1"` (bump the version string
   only with a validator rev — the reject-on-mismatch rule is the
   versioning mechanism);
2. carry `generated_by` naming the emitter + its run (recorded in the
   report header);
3. tag every surface node with the tactic ids its exposure analysis
   rates it open to (the mapping's affinity signal);
4. keep fan-in/fan-out inside the configured bounds or fail its own
   run — the validator refuses oversized graphs;
5. pass `interchange::validate` before writing the file;
6. keep determinism: same engine state → same document (the report is
   byte-stable by construction, so a re-emitted graph must not churn
   the golden).
