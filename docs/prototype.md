# Prototype — the Python scaffold (design reference)

The Python scaffold was the wrong call for the product — Leo
corrected it (2026-12-10 23:34): mitred is a **Rust** implementation
in the first place. But the Python scaffold was the right call for
the **design**: it captured the pipeline, the guardrails, the config
shape, the quantification and economics designs, and the docs, while
the PoC workers were still proving them out. This document records
where that design lives now that the Rust workspace is the product.

## Where the Python code lives

- **In git history, not in the tree.** The Python package was removed
  from the working tree by the Rust rework (commit: see `git log` —
  the rework commit). It remains in history at:
  - `3473d1c` — mitred 0.1.0: scaffold (12 modules, CLI, config, docs)
  - `499f9c8` — quantification module (FAIR dataclasses, CLI subcommand)
  - `91dd6b5` — economic engine (Almgren-Chriss/BSM/DCF/three-statement)
- Recover it with `git show 3473d1c:src/mitred/cli.py` (or any other
  path at those commits). Do not re-add it to the tree: the Rust
  workspace is the product, and a second implementation would drift.
- The **docs** from the Python scaffold were ported, not deleted:
  `docs/architecture.md`, `docs/economics.md`,
  `docs/quantification.md`, `docs/migration.md` and the rest were
  rewritten for Rust in the rework commit. Where a doc still says
  "Python", it is stale — fix it, don't follow it.

## What carried over (design)

- The pipeline: enumerate → assess → pentest → report (with
  enumerate/assess first-class, not implicit).
- The guardrails: "proof, not harm", fail-closed scope, disclosure /
  delivery, evidence hygiene.
- The config shape: `mitred.toml` (`[scope]`, `[disclosure]`,
  `[quantification]`, `[economics]`, gates) — same fields, now loaded
  by `mitred-config` for real.
- The module concepts: ingest, graph, analysis, scanners, proof,
  quantify, economics, teams, report, disclose, scope, osint.
- The economics and quantification designs (formulas, mappings,
  limits, honesty rules).
- The "Why the name?" story (MITRE + Maître d').

## What did NOT carry over (greenfield)

- The Python module layout, file structure and stub shapes do not
  constrain the Rust crate layout (Leo, 2026-12-10 23:59). The
  workspace is designed as Rust: 17 crates, leaf crates per pipeline
  stage, real implementations where the logic is pure and testable
  (scope, quantify, gates), stubs where the work needs the outside
  world.
- The Python CLI's subcommand set is preserved in shape (plus `gate`
  and the `osint` subcommand group), but the dispatch is clap, and
  the exit codes are Rust's: 0 done, 1 config/scope/gate failure,
  2 scaffold.
- The subprocess/JSON bridge to the prv engine (the Python design)
  becomes a native crate dependency in Rust (`prv-engine` feature)
  — the JSON schema remains the contract either way.

## The PoC (still live, still the reference)

The PoC directories under `~/workspace/metis/` are the working
reference implementation and are **not** the prototype: the
threat-graph PoC (gates 9/9, 20,896 Oxigraph quads, live HelixDB
subgraph), the security-gates shell scripts, the team-analysis
REPORT.md v0.3, the OSINT design docs, and the economic-prv
workspace. The Rust crates port them (see docs/migration.md).
