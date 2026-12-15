# mitred

> **mitred** — pentesting and automated security reporting across all your repos.
> MITRE-mapped threat graphs, scanner gates, and red/blue/purple team analysis,
> orchestrated into one report. The CI gate for every Metis-Avionics repo.

**Status: Rust workspace scaffold — v0.1.0.** This repository holds the
shape of the reusable core, now in Rust. The scope gate
(`mitred-scope`), the FAIR Monte Carlo sampler (`mitred-quantify`)
and the CI regression gates (`mitred-gates`, G1–G6) are implemented;
the rest is scaffold — every other module is a documented stub, and
the real implementation is being proven out in the PoC running on
Metis-Avionics/theSix and Metis-Avionics/theDAF (see
[PoC relationship](#poc-relationship) below). Nothing in it pentests
anything yet. Do not use mitred against any system until the scope
gate is satisfied — which, unlike the Python prototype, it now is:
`mitred scope` validates the record for real (see
[docs/guardrails.md](docs/guardrails.md)).

Repository: <https://github.com/RAliane-REBORN/mitred> (created by Leo
2026-12-11; local history not yet pushed there — see
[docs/prototype.md](docs/prototype.md)). License: MIT.

## Why the name?

`mitred` is **MITRE + Maître d'**.

The maître d' is the orchestrator of the entire fine-dining show — the one
who runs the room so every course, every table, every member of staff lands
exactly where and when it should. That is what this tool does for a security
assessment: it orchestrates the whole show — ATT&CK, D3FEND, CAPEC, CWE, the
scanners, the red team, the blue team, the purple team, the reporting — the
way a maître d' orchestrates the dining room. The name fits the job: one
orchestrator, every act in its place, and a single report at the end of the
evening.

## What mitred is

- A **repo-agnostic** pentesting and reporting tool: point it at a repo (or
  several), and it builds a MITRE-mapped threat graph of that codebase,
  runs the scanner gates, synthesises the red/blue/purple analysis, and
  emits a report with a findings register. A repo is a configuration
  (`[[repos]]` in `mitred.toml`), never hardcoded — the same pipeline
  runs against theSix, theDAF, economic-prv, or any future repo.
- The **CI gate** for every Metis-Avionics repo: `mitred gate` runs the
  regression gates (G1–G6) and fails the build on a new unmapped surface
  entry, a new unmapped DB element, dropping coverage, a new hub or
  risky cluster, or a dependency cycle. Baselines only shrink.
- **Evidence-first**: every claim in a report cites a test, a scan, a graph
  query, or a red-team scenario. Coverage is counted, not asserted. A clean
  scan is reported as "no findings at [tool, version, date, target,
  config]" — never as "provably secure".
- **Fail-closed by design**: nothing runs without an explicit scope +
  authorization record (see [Guardrails](#guardrails)).

## What mitred is not

- Not a scanner bundle. SQLMap, OWASP ZAP and Nuclei are *runners* mitred
  orchestrates; mitred's own value is the graph, the mapping, and the
  synthesis.
- Not a weapon. Mitred proves vulnerabilities — including severe ones
  (RCE, credential theft, C2, zero-days) — because a report that proves
  a vuln is worth acting on and worth paying for. But proof is not harm:
  PoCs are non-destructive, minimal, time-boxed, and cleaned up after
  (see [docs/guardrails.md](docs/guardrails.md)). There is no
  destructive payload, no mass exfiltration, no persistent backdoor.
- Not a replacement for the underlying tools' own guarantees. D3FEND covers
  only ~51% of live ATT&CK techniques in the PoC (363/706 — a lower bound),
  ATT&CK does not enumerate every technique, and coverage does not
  guarantee defensive coverage. Mitred reports that honestly.

## Guardrails

Mitred is a pentesting tool. That only works if it cannot be pointed at the
wrong thing. The guardrails are a design requirement of mitred, not a
footnote — full design in [docs/guardrails.md](docs/guardrails.md):

- **Scope + authorization, fail-closed.** No scan, probe, or red-team
  scenario runs without an explicit scope + authorization record in
  `mitred.toml` (`[scope]`: authorized targets, owner, authorization
  basis, expiry). Missing record, target not allowlisted, expired scope,
  or a target that looks like production → the run is refused with a
  non-zero exit and a clear message.
- **Target allowlist.** Only targets listed in scope may be touched —
  including localhost services. The allowlist is the enforcement point,
  not a suggestion.
- **Proof, not harm.** Proof is the product: mitred develops and
  demonstrates proof-of-concept exploitation for severe findings — RCE,
  credential theft, C2, zero-days — because an asserted vuln is worthless
  and a proven one gets fixed and paid. The safety line is harm, not
  proof: PoCs are non-destructive and minimal (a single record, a
  redacted credential, a canary file), no persistent backdoors, no
  lateral movement beyond what proves the finding, time-boxed sessions,
  and cleanup of every artefact afterwards.
- **Evidence hygiene.** Reports carry findings with evidence excerpts and
  secrets redacted — tokens, passwords, keys, PII never in reports or
  logs, except the minimal PoC evidence needed to prove impact, which is
  handled under the proof-not-harm rules.

**Honest status:** the scope gate itself is now **implemented**
(`mitred-scope`: allowlist, expiry, test-only, program out-of-scope
and allowed-types rules — all tested; `mitred scope` exercises it).
The scanner/PoC runners that the gate guards are still scaffold, so
the gate refuses nothing in practice yet — because nothing in it runs
yet.

## Authorized use

Mitred is **whitehat tooling for proving vulnerabilities and reporting
them for bounty and remediation**. It is used only within authorized
scope — systems you own, or a bug-bounty program's published scope and
rules of engagement — and only with coordinated disclosure: prove,
report to the right recipient, give the vendor time, track it to triage
and payment. Before any run: confirm the scope record, stay inside it,
respect the program's out-of-scope list and allowed testing types. If
mitred is later open sourced, this section plus the scope gate are what
make that defensible — the tool cannot run without a recorded
authorization, and it cannot cause harm even with one.

## Layout

```
mitred/
├── Cargo.toml             # workspace (edition 2024), 17 crates
├── rust-toolchain.toml    # channel 1.99.0
├── mitred.toml            # example config: repos, dataset pins, gates, scope, osint, economics
├── crates/
│   ├── mitred/            # the `mitred` binary (clap CLI, 14 subcommands)
│   ├── mitred-core/       # shared types + errors (Actor = daf-core Subject)
│   ├── mitred-config/     # mitred.toml loading + validation (real)
│   ├── mitred-scope/      # fail-closed scope gate (real)
│   ├── mitred-enumerate/  # stage 1: codebases + databases
│   ├── mitred-osint/      # OSINT candidate entities (design integrated)
│   ├── mitred-ingest/     # MITRE dataset ingest (pinned versions)
│   ├── mitred-graph/      # threat graph, PoC schema (urn:mitred: IRIs)
│   ├── mitred-analysis/   # AST hypergraph, fan-in/fan-out, clusters
│   ├── mitred-scanners/   # sqlmap / ZAP / nuclei gates
│   ├── mitred-proof/      # PoC exploitation (proof, not harm)
│   ├── mitred-gates/      # CI regression gates G1-G6 (real)
│   ├── mitred-quantify/   # FAIR Monte Carlo (real sampler)
│   ├── mitred-economics/  # Almgren-Chriss governor, BSM, DCF/NPV
│   ├── mitred-teams/      # white/black/red/blue/purple synthesis
│   ├── mitred-report/     # Navigator heatmaps, REPORT.md, findings.json
│   ├── mitred-matchgorithm/ # Matchgorithm algorithm suite (MoreTrash/Matcher lineage) + ontology mapping
│   └── mitred-disclosure/ # coordinated disclosure + payout tracking
├── data/                  # MITRE datasets (fetched by ingest, never committed)
├── graph/ heatmaps/ reports/ gates/  # runtime outputs (generated, never committed)
└── docs/                  # architecture, threat model, gates, guardrails, …
```

**Language choice — why Rust (greenfield, Leo 2026-12-10):** mitred is a
high-performance pentesting and reporting tool built on theDAF's
framework. The 100M-path Monte Carlo needs the Rust prv engine
(Python stdlib cannot do it); mitred's own threat graph lives in
theSix's L5 Oxigraph/HelixDB tiers; the scanners/proof tooling needs
real performance. The Python scaffold was the design prototype — its
pipeline, guardrails, config shape and module concepts carry over;
its file structure does not constrain the Rust layout. See
[docs/architecture.md](docs/architecture.md) and
[docs/prototype.md](docs/prototype.md).

## How to use it on a repo

```bash
cargo run -- --help
mitred scope                                  # validate the scope record (works today)
mitred enumerate --config mitred.toml         # stage 1: codebases + databases
mitred osint enumerate --market ie            # OSINT candidate list (feeds enumerate)
mitred ingest --config mitred.toml            # fetch + normalize pinned MITRE data
mitred graph  --config mitred.toml            # build the threat graph in Oxigraph/HelixDB
mitred analyse --config mitred.toml           # AST hypergraph, fan-in/fan-out, clusters
mitred scan   --config mitred.toml            # sqlmap / ZAP / nuclei gates (scope-checked)
mitred gate --record-baseline                 # CI regression gates G1-G6 (works today, given PoC artifacts)
mitred prove  --config mitred.toml            # PoC exploitation (scope-checked, proof-not-harm)
mitred quantify --config mitred.toml          # FAIR-style risk case per finding
mitred economics --config mitred.toml         # Almgren-Chriss governor, BSM, DCF/NPV, C-suite summary
mitred teams  --config mitred.toml            # white/black/red/blue/purple synthesis
mitred report --config mitred.toml            # Navigator heatmaps + REPORT.md + findings.json
mitred report attack-surface \
  --interchange fixtures/interchange/v1.json \
  --findings fixtures/findings/v1.json \
  --out reports/attack-surface.md   # VALIDATED USE CASE: interchange + findings v1 -> deterministic report
mitred disclose --config mitred.toml          # send the whitehat report, track status + payout
```

Exit codes: 0 = done (including all gates passing), 1 = config/scope
error or a failed regression gate, 2 = scaffold (the subcommand is
designed, not implemented). Today `scope`, `gate` (given artifacts),
`osint sources`, the ingest loaders' sample pipeline, the
matchgorithm suite, and `report attack-surface` (the validated use
case, docs/MATCHGOITHM.md § Validated use case) do real work; every
other subcommand prints the scaffold notice and exits 2 — the shape
is real, the implementation is not.

## PoC relationship

This workspace is the home for the reusable core being proven in the
hardening work on Metis-Avionics/theSix and Metis-Avionics/theDAF. The
PoC lives in `~/workspace/metis/` and the workers own it. The migration
path is [docs/migration.md](docs/migration.md):

| PoC location | Lands in mitred as |
|---|---|
| `threat-graph/src/threatgraph/ingest.py` | `crates/mitred-ingest` |
| `threat-graph/src/threatgraph/build.py` (graph schema) | `crates/mitred-graph` (PoC IRIs + predicates, ported) |
| `threat-graph/src/threatgraph/gates.py` (G1–G6) | `crates/mitred-gates` (**ported, implemented**) |
| `threat-graph/src/threatgraph/deps.py`, `clusters.py` | `crates/mitred-analysis` |
| `threat-graph/config.yaml` | `mitred.toml` (same fields, TOML form) |
| `threat-graph/graph/`, `heatmaps/`, `gates/` | `graph/`, `heatmaps/`, `gates/` outputs + `mitred-report` |
| `security-gates/*.sh`, `test-server/` | `crates/mitred-scanners` (external binaries, not reimplemented) |
| `team-analysis/REPORT.md` + findings register | `crates/mitred-teams`, `crates/mitred-report` |
| `osint/` (5 design docs, verified 2026-12-10) | `crates/mitred-osint` (design integrated) |
| `economic-prv` (+ PR #9 convergence harness) | `crates/mitred-economics` (`prv-engine` feature for the 100M production run) — **MITRED-ECON wave implemented the gates end to end natively** (CVSS correlation, convergence-harness Monte Carlo, BSM pricing, Almgren-Chriss scheduling under NIS2/CER/SG/ID deadline clocks, regulation registry, GRC tenant, `mitred gate economic`, deterministic `mitred report risk-financial`) |

## Roadmap — market rollout order (Leo, 2026-12-10 23:45)

mitred's go-to-market order, and the order the compliance matrices
and economics per-market work are built in:

1. **UK + Ireland** (Phase 1) — Irish NIS2/CER; UK NIS Regulations 2018,
   Cyber Essentials, Cyber Security and Resilience Bill.
2. **EU** (Phase 2) — NIS2, CER, DORA, GDPR.
3. **Wider EMEA** (Phase 3) — slot.
4. **North America** (Phase 4) — slot.
5. **APAC** (Phase 5) — Singapore and Hong Kong first (they invest in
   this constantly), then the rest of APAC.

UK/IE are populated first; later markets are scaffolded as slots with
status, never invented mappings. See
[docs/economics.md](docs/economics.md) for the verified framework
tables.

## Development

Rust 1.99.0 (see `rust-toolchain.toml`), edition 2024. Verify with:

```bash
cargo check --workspace --all-targets
cargo test --workspace
cargo clippy --workspace --all-targets
cargo run -- --help
```

Nothing is published anywhere. Crates.io publishing needs a merge, a
version bump, production-readiness certification, and Leo's
per-version approval — none of which has happened.

## License

MIT — Copyright (c) 2026 Rayan Aliane. See [LICENSE](LICENSE).
