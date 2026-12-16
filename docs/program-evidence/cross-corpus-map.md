# Cross-corpus threat map — evidence record

The MAP-RENDERER wave's chain, every step machine-checked, the inputs
committed by the surface-emitter (`5ac563b`) and scan-orchestrator
(`5ac563b` absorbed + `ca4c270` sidecar; mitred-self extension
`bfa1107`) lanes:

## The chain

1. **Union interchange** — `tools/cross_corpus_union.py interchange`
   merges the five committed fixtures in fixed order (directus-rs,
   theDAF, thesix, economic-prv, mitred-self), remaps the documented
   `ext:` merge keys onto their owning nodes (`ext:thesix` →
   `crate:thesix`, `ext:daf-core` → `crate:daf-core`) and drops the
   placeholder anchors: **270 nodes / 221 edges**, fan-in max 11
   (`crate:directus-core`), fan-out max 6 — inside the contract's 12/10
   bounds. Two-run byte equality asserted (`selftest`).
2. **Per-target ingests** — six `mitred ingest-findings` runs, each
   ledger against the union interchange
   (`--interchange reports/cross-corpus/union-interchange.json`),
   emitting per-target consumer + graph rows under
   `reports/cross-corpus/in-runs/` (generated, not committed — the
   committed proofs ride `fixtures/scanning/cross-repo/cli-ingest/`).
   **Cross-check: 5 of 6 consumer/graph emissions are byte-equal to the
   committed orchestrator proofs; the mitred-serve pair differs only in
   the ledger's regenerated `generated_at` stamp (content-identical).**
   The union carries **19 findings / 5 TESTED_BY (Tests) edges + 1
   EXPLOITS anchor** (the fork's high NoSQL-injection observation, typed
   CWE-943) — the union consumer merged with no ids renamed and no rows
   dropped (19 == 19 against the ledger counts, asserted).
3. **Full-corpus ontology** — `mitred ingest --attack
   data/enterprise-attack.json --counters data/d3fend-counters.json
   --catalog-out …`: 26,698 objects — **867 techniques / 15 tactics /
   44 mitigations / 224 deprecated stubs** (the M-id invariant: 268 =
   44 + 224, every course-of-action accounted); **12,921 counter
   bindings → 9,926 resolved counters edges over 149 defenses**; skips
   recorded, never silent: offense-only 1,534, internal-counter ids
   456, technique-not-in-catalog 1,005.
4. **The union report** — `mitred report attack-surface --catalog …
   --analytics …`: 270 surface rows, assignment cost 476.0000, **597
   techniques recorded unmapped** (injective at full-corpus scale), λ
   1.0, 270 surfaces tiered (all exposures 0.0 — no TESTED_BY evidence
   resolves onto interchange surfaces in this corpus); **two-run
   byte-identical** (in-run assert + external re-render `cmp`).
5. **The economic gates** — `mitred gate economic`: **7/7 PASS** on the
   embedded validated tenant (convergence, monotonicity, deadline
   feasibility, ALE sanity, control coverage, registry markets, cost
   sum).
6. **The directus example, priced** — `fixtures/econ/cross-corpus.toml`
   (the healthcare-DC framing over ten of-record cross-corpus surfaces;
   every CWE/technique/dependency cites its fixture node, union-report
   assignment line or scanner ledger) → `mitred report risk-financial
   --findings <union-consumer>`: 10 surfaces, schedule cost
   **156,073.58 EUR** (disruption 154,872.80 + accrual 1,200.78,
   cents-exact), deadline calendar on the same NIS2/72-hour registry;
   **two-run byte-identical** (md + json, external `cmp`).

## The coverage tables (the deliverable)

`tools/cross_corpus_tables.py` derives `reports/cross-corpus/
coverage-tables.md` from the rendered report + the five fixtures + the
union consumer + the six ledgers, and **errors** rather than printing a
number on any disagreement with:

- the report's honesty line (`31.1% computed (84/270 …)` — the table's
  N/N matches),
- the ledger observation counts (mitred-serve 3, fork 14, engine 2,
  theDAF 0, theSix 0, economic-prv 0 == 19 consumer findings),
- the heatmap contract range (every per-surface heat ∈ {0.0, 0.5,
  1.0}; all 270 checked),
- the union interchange row counts (270 == fixture-derived surfaces).

Per-repo heatmap vectors (mean of surface heats, the contract's
aggregate): directus-rs **0.2941** (60 mitigated / 42 uncovered), theDAF
**0.0000** (0 / 71), theSix **0.0714** (1 / 6), economic-prv **0.1275**
(13 / 38), mitred-self **0.1282** (10 / 29). Corpus-wide: **0
test-covered, 84 mitigated, 186 uncovered**. The uncovered list per
repo is the punchline: theDAF's 71 assigned techniques
(T1584/T1585/T1586/T1587 …) have no resolvable D3FEND counter — the
C-ABI/TLS seams' classes are outside the published-counter coverage the
mappings provide; directus-rs's assigned techniques (T1028, T1192,
T1193, T1194, T1564.* …) split 60/42.

## Site + figures

- `docs/blog/06-the-cross-repo-threat-map.md` (order 6) — the wave's
  public record, figure-embedded.
- `docs/site/index.md` — the "cross-repo threat map" section linking the
  post + the headline figures.
- `tools/pages/charts.py` — `heat-cross-repo.svg`, the five-repo
  heatmap-vector figure whose only source is the committed
  `reports/cross-corpus/coverage-tables.md` (fail-closed table parser).
- The full site (render.py + charts.py) rebuilds **byte-identically
  across two runs** (both selftests, plus an out-of-band full-tree
  `diff -r`).

## Committed artifact set (the whitelisted rolling mechanism)

`reports/cross-corpus/latest.md` (the assembled readout: header + union
report + econ + tables, commit-anchored, not timestamped),
`attack-surface.md`, `econ.md`, `econ.json`, `coverage-tables.md` —
whitelisted in `.gitignore` exactly like the self-dogfood readout; the
union interchange/consumer/graph, catalog snapshot, analytics and
per-target in-runs stay generated-uncommitted (regenerable from the
committed fixtures via the committed tools + the CLI chain above).

## Recorded, not feigned

- The battery's 19 findings ride instance URNs; the union interchange
  carries code surfaces only — so **0 TESTED_BY lands on code surfaces**
  and the coverage table says so (the [loop sample remains the only
  interchange-verified TESTED_BY pairing](../fixtures/scanning/
  findings-loop.json)).
- The full-bundle catalog snapshot carries 0 CAPEC patterns / 0 CWE
  weaknesses (the landed ingest options load ATT&CK + counters only):
  CAPEC typing is the sample catalog's capability; the report prints the
  counts and nothing is invented.
- The econ module's defense→800-53 control crosswalk rides its embedded
  sample corpus, so full-corpus-only techniques render "no controls to
  execute next" per surface — the report's `ontology:` header line says
  why; the module's byte-stable goldens are untouched.
- The :8057 port is shared between the directus-rs engine boot and the
  three sentinel ledgers (the orchestrator's recorded fallback) — the
  union graph keeps one shared origin-surface node and keeps the
  same-id collision rows (fork/engine test ids) verbatim, recorded in
  its `generated_by`.
- The poll-timeout escalation of this lane's TRAIN-WAIT resolved as a
  criterion artifact: the two lane commits landed ~30 minutes into the
  wait under message wording the literal-path grep did not match; not a
  missing-input condition.
