<!--
title: MITRED in your pipeline
date: 2026-12-16
order: 9
slug: pipeline
summary: The three enforcement points — pre-commit, pre-push, CI — and the finding classes the loop surfaces.
-->

# MITRED in your pipeline

MITRED is tooling for codebases, not a service you send data to. It
installs as three enforcement points and one evidence loop. Nothing
leaves your machine but your own committed evidence.

## 1. `pre-commit` — the fast lane

Wired with `git config core.hooksPath .githooks`. Runs in seconds, on
the staged diff only:

- format check and lint with warnings fatal,
- the Power-of-Ten structural greps — `.unwrap()` on fallible runtime
  paths and `unsafe` blocks refuse with a true line number, even inside
  hunks clippy cannot flag,
- a workflow-YAML syntax gate (a malformed GitHub workflow is rejected
  before a push can trigger it),
- an authorship gate (machine-authorship trailers and emoji are
  refused; values are never echoed).

## 2. `pre-push` — the full battery, the same one CI runs

One shared script so local and CI cannot drift:

```
cargo metadata --locked          # resolution probe, dies loudly first
cargo fmt --all -- --check       # format
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked  # the whole suite + contract tests
cargo doc  -D warnings           # rustdoc
cargo deny --locked check        # dependency + license policy
cargo machete                    # crate hygiene
the report contract tests        # goldens, byte-stability, acceptance
```

## 3. CI — scanners cadenced by cost

- per push: the gate above plus a **passive** ZAP baseline against your
  bootable surface,
- weekly + dispatched: **ZAP full strict** diffed against a committed
  baseline (the baseline decides, never a blanket), **nuclei** over a
  curated template set, **SQLMap** against parameterized surfaces,
- each scanner's absence is recorded as a typed `missing_tools` row —
  never feigned, never silent.

## The loop

Your surface facts become interchange nodes; scanner output becomes
typed findings-v1 rows; ingestion writes TESTED_BY/EXPLOITS evidence
edges; the heatmap marks covered/mitigated/uncovered per technique; the
report ranks outstanding defense gaps and prices the residual risk
against your regulatory clocks. Then it rolls back into the repo as a
readout.

## What it surfaces, honestly

Authorization and injection-class defects (the create-gate bug in the
reference implementation is the worked example), contract and hygiene
violations, dependency-policy drift, untestable surfaces. What it does
**not** claim: magic zero-day discovery — it reports *tested* evidence
and *computed* coverage, and states what is uncovered. The ontology is
there so the uncovered has a name: which technique, which defense, what
gap rank.

Integration is deliberately boring: files in `.githooks/`, one script
in `scripts/`, two workflow files in `.github/workflows/` — no vendor
lock, no outbound service, no JavaScript.
