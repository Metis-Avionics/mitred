# Migration — PoC outputs into mitred (Rust)

The PoC lives in `~/workspace/metis/` and the workers own it. This
document is the migration path: when a PoC output is done, it moves
as below. The workers were told to design outputs portable /
repo-agnostic so the move is a lift, not a rewrite — the generic
core lifts as-is; only the config + surface file are
instance-specific per repo.

> **Greenfield note (Leo, 2026-12-10 23:59):** the Rust workspace is
> built fresh, as Rust should be designed. The Python scaffold is
> the **design prototype** (see docs/prototype.md) — its pipeline,
> guardrails, config shape and module concepts carry over; its file
> structure does **not** constrain the crate layout. So this table
> maps PoC outputs to Rust crates by **concept**, not by file name.

## Mapping

| PoC location | Lands in mitred as | Status |
|---|---|---|
| `threat-graph/src/threatgraph/ingest.py` | `crates/mitred-ingest` | **Working** PoC — produces `graph/normalized/*.json`; Rust crate is scaffold |
| `threat-graph/src/threatgraph/build.py` (graph schema) | `crates/mitred-graph` | **Schema ported** — `urn:mitred:` IRIs, PoC predicates, fan-in/fan-out properties |
| `threat-graph/src/threatgraph/gates.py` (G1–G6) | `crates/mitred-gates` | **Ported, implemented** — same gates, same `baseline.json` / `last-run.json` shapes |
| `threat-graph/src/threatgraph/deps.py`, `clusters.py` | `crates/mitred-analysis` | Working PoC; Rust crate is scaffold |
| `threat-graph/config.yaml` | `mitred.toml` | Working PoC config; field mapping below |
| `threat-graph/data/` (ATT&CK, D3FEND, CAPEC, CWE) | `data/` (fetched, never committed) | Downloaded; pins in `mitred.toml` |
| `threat-graph/graph/` | `crates/mitred-graph` + `graph/` | Normalized JSON exists; store loading pending |
| `threat-graph/heatmaps/` | `crates/mitred-report` + `heatmaps/` | Pending |
| `threat-graph/gates/` | `crates/mitred-gates` + `gates/` | **Gates ported**; baselines interchangeable |
| `threat-graph/tools/`, `reports/` | `tools/`, `reports/` | Pending |
| `security-gates/run-sqlmap.sh` | `crates/mitred-scanners` | **Working** PoC (shell runner; mitred orchestrates, never reimplements) |
| `security-gates/run-zap.sh` | `crates/mitred-scanners` | **Working** PoC (ZAP container via Podman) |
| `security-gates/run-nuclei.sh` | `crates/mitred-scanners` | **Working** PoC (nuclei 3.11.1) |
| `security-gates/check-headers.sh`, `check-idor.sh` | `crates/mitred-scanners` | **Working** PoC |
| `security-gates/common.sh` | `crates/mitred-scanners` | **Working** PoC |
| `security-gates/test-server/` (Rust Axum fixture) | `fixtures/test-server/` | **Working** PoC |
| `team-analysis/REPORT.md` + findings register | `crates/mitred-teams`, `crates/mitred-report` | REPORT.md v0.3 DRAFT (2026-12-11); Rust crates are scaffold |
| `osint/` (5 design docs) | `crates/mitred-osint` | **Design integrated** (types, markets, sectors, config validation) |
| `economic-prv` (+ PR #9) | `crates/mitred-economics` (`prv-engine` feature) | PR #9 OPEN, not merged — see docs/economics.md |

## Config field mapping (config.yaml → mitred.toml)

Same fields, TOML form. `repos`, `datasets` (attack/capec/cwe/d3fend
with file/version/source), `stores` (oxigraph/helixdb), `gates`
(max_fan_in, max_fan_out, max_cycle_length, min_surface_mapped,
min_surface_test_covered, max_unmapped_cwe_in_diff), `outputs`
(graph_json, heatmap_dir, reports_dir). New in mitred.toml, not in
the PoC config: `[scope]` (authorization + allowlist),
`[disclosure]` (recipient, channel, embargo), `[osint]`,
`[quantification]`, `[economics]` — the guardrail and
quantification/economics additions.

## Graph schema mapping (PoC → Rust)

The PoC schema is ported verbatim so the Rust graph stays
compatible with the PoC outputs:

| PoC | Rust (`mitred-graph`) |
|---|---|
| Node IRIs `urn:mitred:<kind>:<id>` | `NodeKind::iri(id)` |
| Kinds `attack`, `tactic`, `mitigation`, `capec`, `cwe`, `d3fend`, `surface`, `test`, `component`, `cluster`, `db` | `NodeKind` enum |
| Predicates `exploits`, `mitigates`, `counters`, `has-tactic`, `exploited-by`, `tests`, `contains`, `depends-on` | `Predicate` enum (+ `cypher()` for the HelixDB mirror: `EXPLOITS`, `TESTED_BY`, `CONTAINS`) |
| Literal properties `kind`, `label`, `hub`, `on-attack-path`, `rls-mapped`, `covered-by-test`, `fan-in`, `fan-out` | `GraphNode` fields |
| HelixDB label `MitredNode` | Same label in the mirror |

## What is generic vs instance-specific

- **Generic (lifts as-is):** ingest, graph stores + schema, analysis
  methods, scanner runners, team synthesis structure, report
  template, gates, guardrails, disclosure workflow, OSINT types,
  economics shapes.
- **Instance-specific (stays behind):** the repo list in config, the
  attack-surface map for theSix/theDAF, their test names, their
  findings, the PoC's absolute paths (`/home/hatch/workspace/metis/…`
  becomes the configured `repos[].path`).

## Rules for the move

1. The PoC worker finishes and reports; the move happens after, not
   during.
2. Move code, not results: normalized data and reports are regenerated
   by mitred runs, not copied in.
3. MITRE datasets are never vendored — `data/` is fetched by ingest
   from the pinned sources.
4. No PoC output is copied into mitred before its worker reports it
   done.
5. The Rust crate layout is greenfield: port the **concept**, not the
   file. If a better Rust shape exists, use it and record the
   decision here.
