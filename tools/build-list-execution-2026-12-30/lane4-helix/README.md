# Lane 4 — B10: Real HelixDB evaluation — 2026-12-30 (LOCAL ONLY — do not push)

## Item status: **DONE** (embedded mode) — server/container mode blocked in sandbox, evidence filed

The networkx substitute numbers from `medallion-cycles-insights-2026-12-30`
are now **replaced by real HelixDB engine outputs, and every comparable
number CONFIRMED**. The graph lane is no longer substitute-evidenced for
the embedded route. What remains unproven is only the server/container
deployment mode (no `/dev/fuse` in this sandbox) — that was already the
2026-12-25 closure and stays a Kali item, but it no longer blocks B10's
proof obligation, which was about the query results.

## What was attempted, in order (full log: `logs/install.log`)

1. **Official CLI install** — `curl -sSL https://install.helix-db.com | bash`:
   **SUCCESS**, Helix CLI **3.10.1** (`~/.local/bin/helix`).
2. **`cargo install helix-cli`**: **FAILED** — crate is not on crates.io
   (`error: could not find 'helix-cli' in registry 'crates-io'`;
   `logs/cargo-install-helix-cli.log`). Documented alternatives are the
   install script or `cargo install --path crates/cli` from a clone.
3. **`helix init local`**: SUCCESS — scaffolds `helix.toml` +
   `examples/request.json` and **no `.hx` files**. Observed reality: the
   v3 CLI has no HelixQL compile/check step; queries are SDK operation
   trees or Cypher sent to `POST /v2/query`. The classic HelixQL `.hx`
   sources are filed in `helixql/` for completeness and are explicitly
   **not** the executed form.
4. **`helix start dev`** (runtime switched docker→podman in helix.toml):
   **FAILED at container start** — image `ghcr.io/helixdb/helixdb:v0.0.23`
   pulled, then `fuse-overlayfs: cannot mount / fuse: device not found`
   (no `/dev/fuse` in sandbox); `podman info` also hangs >75 s. Server
   mode blocked here, same class as 2026-12-25.
5. **Embedded engine** — `pip install helix-db==0.5.0 helix-db-embedded==0.4.0`
   (the route proven 2026-12-25 in `helix-context-proof-2026-12-25/`):
   **SUCCESS**. Real HelixDB ran in-process, Disk-backed. All queries
   below executed against it. (Lane `.venv` and DB dir were removed
   after the run to keep the system clean; recreate per Reproduce.)

## Graph loaded (from the insights pack's exact inputs)

Nodes: Repo 11, Stage 9, Rule 19, Record 299 (81 bronze + 9 gold + 209
rule evals). Edges: HAS_RECORD 81, AT_STAGE 81, PRECEDES 11, EVALUATED
209, HAS_STATUS 209, EVIDENCE_FROM 3, HAS_GOLD 9. EVIDENCE_FROM is 3/5
by design: pe-2/pe-5 point at the `stage:NONE` sentinel (no producing
stage — the §2 finding), so those two edges have no target node.
Load-ready exports: `data/nodes_*.{csv,json}`, `data/edges_*.{csv,json}`
(regenerate: `python3 src_export_data.py`).

## Comparison vs networkx substitute (`outputs/comparison.json`)

| Query | networkx (substitute) | HelixDB (real) | Verdict |
|---|---|---|---|
| Q1 betweenness — scan | 0.143 | 0.143 | **CONFIRMED** |
| Q1 betweenness — enumerate | 0.125 | 0.125 | **CONFIRMED** |
| Q1 betweenness — verify | 0.107 | 0.107 | **CONFIRMED** |
| Q1 betweenness — assess / intel | 0.089 / 0.089 | 0.089 / 0.089 | **CONFIRMED** |
| Q1 betweenness — framework | 0.071 | 0.071 | **CONFIRMED** |
| Q1 betweenness — quantify | 0.036 | 0.036 | **CONFIRMED** |
| Q1 betweenness — scope / report | 0.0 / 0.0 | 0.0 / 0.0 | **CONFIRMED** |
| Q2 SPOF scope→report | `[enumerate]` | `[enumerate]` | **CONFIRMED** |
| Q0 stage graph shape | 11 edges | 9 nodes / 11 edges | **CONFIRMED** |
| Q3 rule PASS total, 9 real repos | SPARQL sum 52 | Cypher sum 52 | **CONFIRMED** |
| Q3 per-repo PASS counts | (not filed per-repo) | Cypher, 11 subjects | NEW |
| Q4 report dependency closure | all 8 other stages | all 8 other stages | **CONFIRMED** |

Engines per query: Q1 `NativeGraph.betweenness_centrality` (in-engine
analytic); Q2 `NativeGraph.induced_subgraph` + `shortest_path` per
removal; Q3 **Cypher executed embedded** (`helixql/queries.cypher`);
Q4 transitive `NativeGraph.predecessors` walk (the DSL `repeat()` form
failed on API shape — recorded in `outputs/q4_report_closure.json`).

Two traps found and recorded, both in my code, not the engine's:
`shortest_path` returns a truthy `NoPath()` object (first Q2 run falsely
reported no SPOFs; fixed with an `isinstance(FoundPath)` test), and the
Disk root must pre-exist or embedded open fails on canonicalisation.

## Verdict — HelixDB fit for this use (observed only)

- **Expressiveness:** for the coupling questions B10 actually asks,
  HelixDB is *stronger* than the substitute setup in one specific way:
  betweenness, shortest path, induced subgraphs and community analytics
  are native engine operations (`NativeGraph`), so the headline numbers
  no longer need an external graph library at all. Cypher works embedded
  and handled the grouped rule-status counts in one query. The traversal
  DSL is the weak surface: no betweenness in the query language itself,
  and `repeat()`/closure ergonomics were clumsy enough that the closure
  query fell back to the NativeGraph API.
- **HelixQL as specified in B10 no longer exists as a workflow.** CLI
  3.10.1 scaffolds no `.hx`, there is no compile step, and `helix-cli`
  is not on crates.io. Any plan written against "write .hx files and
  `helix push`" is written against the v2 product. Budget for SDK
  operation trees / Cypher instead.
- **Operational cost:** embedded mode is genuinely zero-ops (pip
  install, in-process, Disk persistence) and fits the standalone/
  daemonless ruling — same conclusion as 2026-12-25, now with the
  analytics workload proven, not just event replay. Server mode costs a
  container runtime and ships **no authentication** (per upstream docs
  and the 2026-12-25 pack) — loopback + auth proxy if ever adopted.
- **Fit call:** keep HelixDB embedded as the derived graph/analytics
  tier for exactly this class of question; do not adopt the server
  mode, and do not write new HelixQL `.hx` expecting a current
  toolchain to run it. Oxigraph/SPARQL remains the better surface for
  the policy-gap queries (Q3-style SPARQL in the insights pack had no
  Helix equivalent advantage).

## Kali remainder (small, optional)

Only if server mode is ever wanted: on Leo's Kali machine run
`helix init local && helix start dev` (Podman works there), then replay
`helixql/queries.cypher` and `run_helix_queries.py` against
`Client.server("http://localhost:6969")`. No numbers depend on it —
the embedded outputs above are the B10 evidence.

## Reproduce

```
python3 src_export_data.py
python3 -m venv .venv && .venv/bin/pip install helix-db==0.5.0 helix-db-embedded==0.4.0
mkdir -p helixdb-data
HELIX_TELEMETRY_LEVEL=off .venv/bin/python run_helix_queries.py
python3 compare.py
```

## Files

- `logs/install.log`, `logs/cargo-install-helix-cli.log`, `logs/run_final.log`
- `helixql/schema.hx`, `helixql/queries.hx` (filed, NOT executed — see header), `helixql/queries.cypher` (executed)
- `run_helix_queries.py`, `src_export_data.py`, `compare.py`
- `outputs/` — ingest counts, Q1–Q4 raw outputs, comparison.json
- `data/` — load-ready node/edge CSV+JSON exports
- `helix-project/` — `helix init local` scaffold (helix.toml set to podman)
- `results.json`, `win_loss.jsonl` (`suppression_allowed=false`)
