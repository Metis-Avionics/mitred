# Architecture

## Why Rust (greenfield)

Leo confirmed (2026-12-10 23:59) the Rust rework is **greenfield**:
build fresh, as Rust should be designed. The Python scaffold and the
PoC designs are reference only — the pipeline, the guardrails, the
config shape, the module concepts, the economics/OSINT/threat-graph
designs carry over as design. The Python module layout, file
structure and stub shapes do **not** constrain the crate layout.

Why Rust fits, in the first place:

- The 100M-path Monte Carlo needs the Rust prv engine (Python stdlib
  cannot do it).
- Mitred's own threat graph lives in theSix's L5 Oxigraph/HelixDB
  tiers — dogfooding theDAF's framework.
- The scanners/proof tooling needs real performance.
- Mitred is a high-performance (HPA) pentesting and reporting tool,
  built on theDAF's framework after theDAF gets PQC + agentic support
  and native theSix support.

## Pipeline — enumerate → assess → pentest → report

> Disposition 2026-12-19 (docs/disposition-2026-12-19.md): the
> `mitred-enumerate`/`mitred-graph`/`mitred-teams`/`mitred-disclosure`
> scaffold crates were discarded. Enumeration is the feroxbuster
> lane (`mitred-native`) + campaign repo walk; the real graph is
> `mitred-live` (vocabulary in `mitred_core::graph_vocab`); the
> findings register lives in `mitred-report`. Rows below updated;
> the stage model itself is unchanged.

Leo's operating model (2026-12-10 23:40), and the whole point of the
tool:

```
enumerate ──► assess ──► pentest ──► report
   │            │           │            │
   │   codebases│ graph +   │ scanners + │ quantified
   │   + DBs    │ analysis  │ PoC proof  │ whitehat report
   │            │           │ + governor │ + disclosure
   ▼            ▼           ▼            ▼
enumeration  threat      findings +   REPORT.md
.json        graph +     risk cases   findings.json
             heatmaps    + economics  heatmaps
```

| Stage | Crates | Input artifact | Output artifact |
|---|---|---|---|
| **Enumerate** | `mitred-native` (feroxbuster lane), `mitred-campaign`, `mitred-osint` | `mitred.toml` (repos, scope) | discovered routes / repo inventory, OSINT entities |
| **Assess** | `mitred-ingest`, `mitred-live`, `mitred-analysis` | enumeration + pinned MITRE data | threat graph (Oxigraph), heatmaps, clusters |
| **Pentest** | `mitred-scanners`, `mitred-proof`, `mitred-gates`, `mitred-quantify`, `mitred-economics` | threat graph + analysis | findings + PoCs + risk cases + governor schedule |
| **Report** | `mitred-report`, `mitred-pdf`, `mitred-board` | findings + risk cases + economics | `REPORT.md`, `findings.json`, board PDF |

Each stage's output is the next stage's input — state the boundary
explicitly, and a stage that cannot find its input refuses to run
rather than re-running the previous stage silently. Stages are
independently runnable (`mitred ingest`, `mitred scan`, …) so a repo
can adopt the graph without the scanners, or the scanners without the
proof stage. The Python scaffold's pipeline order (…prove →
quantify → economics → teams → report → disclose) is reconciled
here: **enumerate and assess come first; they are not implicit.**

## Repo-agnostic, config-driven

Mitred runs against **any** repo — theSix, theDAF, economic-prv, or a
future repo — because a repo is a configuration, never hardcoded:

- The repo under test is a config input: `[[repos]]` paths,
  languages, thresholds (`[gates]`), scope (`[scope]`), guardrails.
- The threat-graph PoC proved the pattern: its generic core lifts
  as-is and only `config.yaml` + `surface.yaml` are
  instance-specific. Mitred mirrors that: the generic core is the
  workspace; the instance-specific parts are `mitred.toml` and the
  per-repo surface file.
- The OSINT design and the economics module follow the same shape:
  same pipeline, same config-driven form, per-repo surface files,
  markets in Leo's rollout order (UK/IE → EU → EMEA → NA → APAC).

No crate hardcodes a repo path. The example `mitred.toml` lists the
current repos as an example only.

## Crate layout (greenfield)

17 crates. The layout is a Rust design, not a mirror of the Python
package: leaf crates per pipeline stage, one binary, shared types in
`mitred-core`, real implementations where the logic is pure and
testable (scope, quantify, gates), stubs where the work needs the
outside world (scanners, live stores, prv engine).

| Crate | Role | Status |
|---|---|---|
| `mitred` | Binary / CLI (clap, 14 subcommands) | Scaffold dispatch; `scope`, `gate`, `osint sources` real |
| `mitred-core` | Shared types, errors, `Actor` (= daf-core `Subject`) | Real types |
| `mitred-config` | `mitred.toml` loading + validation | Real |
| `mitred-scope` | Fail-closed scope gate | Real |
| `mitred-osint` | OSINT candidate entities | Design integrated (types, markets, sectors, config validation real) |
| `mitred-ingest` | MITRE dataset ingest (pinned) | Scaffold |
| `mitred-live` | Threat graph (Oxigraph, SPARQL, event log) | Real |
| `mitred-analysis` | AST hypergraph, fan-in/fan-out, clusters | Scaffold |
| `mitred-scanners` | sqlmap / ZAP / Nuclei gates | Scaffold |
| `mitred-proof` | PoC exploitation (proof, not harm) | Scaffold |
| `mitred-gates` | CI regression gates G1–G6 | **Real** (ported from PoC `gates.py`) |
| `mitred-quantify` | FAIR Monte Carlo | **Real** (seeded sampler) |
| `mitred-economics` | Governor, BSM, DCF/NPV, three-statement | Scaffold (types + market tables real) |
| `mitred-report` | Heatmaps, REPORT.md, findings.json | Scaffold |

Dependencies: theDAF framework crates are the foundation —
`daf-core` `=0.3.5`, `daf-application` `=0.3.1`, `daf-six` `=0.3.4`
(optional, feature-off) — all registry-pinned crates.io rows (see
[docs/dependencies.md](dependencies.md)); `daf-crypto` rides the daf-core
band (0.3.5 on the index), `daf-agents` is the one pending row (stub
traits, lands when the index carries it — never pretended published);
`thesix` `=0.6.2` for the L5 graph tiers; `prv-*` for
economics behind the optional `prv-engine` feature.

## Stores — dogfooding

The threat graph lives in the same L5 tiers the PoC assesses:
Oxigraph (RDF quads, SPARQL) and HelixDB (Cypher nodes/edges). The
graph is the product's own evidence store, not a sidecar database.
The graph schema is the PoC's schema, so the Rust graph is
compatible with the PoC outputs:

- Node IRIs: `urn:mitred:<kind>:<id>` — kinds `attack`, `tactic`,
  `mitigation`, `capec`, `cwe`, `d3fend`, `surface`, `test`,
  `component`, `cluster`, `db`.
- Predicates: `exploits`, `mitigates`, `counters`, `has-tactic`,
  `exploited-by`, `tests`, `contains`, `depends-on`, plus literal
  properties `kind`, `label`, `hub`, `on-attack-path`, `rls-mapped`,
  `covered-by-test`, and `fan-in` / `fan-out` as node properties.
- HelixDB mirror: label `MitredNode`, edges `EXPLOITS`,
  `TESTED_BY`, `CONTAINS`. The Oxigraph store is the durable copy;
  the HelixDB mirror is operational only (in-memory).

See `mitred_core::graph_vocab` (`NodeKind`, `Predicate`, `GraphNode`, `GraphEdge`).

## The scope gate

Every stage that touches a target calls `mitred-scope::validate_run`
before doing anything (see docs/guardrails.md). The gate is the one
enforcement point; stages do not implement their own allowlists. The
gate is implemented and tested — unlike the Python prototype, where
enforcement was designed but not implemented.

## CI gates — the product story

`mitred gate` is the CI gate: it reads the pipeline artifacts
(`graph/surface-stats.json`, `graph/build-stats.json`,
`graph/deps.json`, `graph/clusters.json`), compares them with
`gates/baseline.json`, and writes the machine-readable report to
`gates/last-run.json`.

- Exit 0 when all gates pass, 1 when any gate fails.
- A missing artifact is an error, not a pass — a gate that cannot
  run is never green.
- Baselines only shrink: the unmapped DB set may only shrink,
  coverage may only grow, no new hubs / critical nodes / risky
  clusters / cycles. The first run (or `--record-baseline`) records
  the baseline; later runs compare against it.
- The theSix/theDAF PRs are adopting the PoC gates now; the Rust
  implementation replaces them natively later.

Gates (ported from PoC `gates.py`): G1 surface mapped, G2 DB
unmapped (vs baseline), G3 coverage (vs baseline), G4 hubs /
fan-growth / cycles / thresholds, G5 risky clusters (vs baseline),
G6 CWE validated. See `mitred-gates`.

## Config

One file, `mitred.toml`: repos, dataset pins, stores, gates, outputs,
scope, disclosure, osint, quantification, economics. Generic core;
the instance-specific parts are the `[repos]`, `[scope]` and
`[disclosure]` sections, plus the per-repo surface file. See
docs/migration.md for the PoC `config.yaml` field mapping.

## Status

Rust scaffold, v0.1.0. `mitred-core`, `mitred-config`,
`mitred-scope`, `mitred-quantify` (sampler) and `mitred-gates` are
implemented; `mitred-osint` and `mitred-economics` carry real types
and tables; the rest are stubs. The PoC directories under
`~/workspace/metis/` are the working reference implementation; the
Python scaffold they produced is the design prototype (see
docs/prototype.md).
