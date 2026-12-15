# mitred

> **mitred** — the orchestrator of a security assessment: it maps a codebase's
> attack surface onto the MITRE ontologies (ATT&CK, D3FEND, CAPEC, CWE),
> ranks the surfaces with quantitative analytics, prices the residual risk in
> money and time under real regulatory deadlines, and emits one report that
> says what to defend, when, and why — with every number traceable to
> evidence, and every limitation stated rather than hidden.

**Status: 18-crate Rust workspace, CI-gated and self-dogfooding.**
Repository: <https://github.com/Metis-Avionics/mitred> · License: MIT ·
The program record (`living.toml`, private) carries the methodology,
decisions, and evidence chain behind every claim on this page.

## Why the name?

`mitred` is **MITRE + Maître d'**. The maître d' runs the entire
fine-dining show — every course, every table, every member of staff lands
exactly where and when it should. This tool does the same for a security
assessment: ATT&CK, D3FEND, CAPEC, CWE, the scanners, the red/blue/purple
teams, the economics, the reporting — one orchestrator, every act in its
place, one report at the end of the evening.

## What it actually does now

The loop, end to end, on the instrument's own author's codebase as well as
anyone else's:

1. **`mitred scope`** — the fail-closed gate: the tool refuses to run
   against a target whose scope record is not satisfied (this is why a dog
   can't be pointed at strangers). Validates for real.
2. **`mitred enumerate` / the matchgorithm analytics** — the target's
   surfaces become interchange-v1 nodes; k-means++ ranks risk tiers,
   the Hungarian solver maps tactics to surfaces, gradient descent and a
   50-stage GBDT model exposure — all deterministic under the shared
   `splitmix64` fixed-vector seed **42**.
3. **findings ingress** — scanner output rides `mitred.findings/v1`
   (ZAP / nuclei / SQLMap adapters), ingested as TESTED_BY/EXPLOITS
   evidence edges.
4. **`mitred report attack-surface`** — the MITRE-mapped report:
   heatmap vectors per surface (covered **1.0** / mitigated **0.5** /
   uncovered **0.0**, contract-enforced), matchgorithm-ranked defense
   gaps, D3FEND countermeasures.
5. **`mitred gate economic` / `mitred report risk-financial`** —
   CVSS v3.1+v4.0 → NVD correlation; Monte-Carlo loss-exceedance
   (Welford + antithetic + control-variate, convergence-gated) against
   the asset gate; BSM/Black-76 pricing with contracted assumptions;
   Almgren-Chriss optimal mitigation scheduling with regulatory
   deadlines as *hard constraints*; NIST 800-53 ↔ D3FEND
   crosswalk → a priority-ranked control list.
6. **One report, one chain** — heat rank → urgency → AC schedule →
   premium (two independent engines agree, or the divergence is printed
   loudly) → controls to execute.

## The workspace

| crate | role |
|---|---|
| `mitred` | CLI: scope, enumerate, ingest-findings, gates, reports |
| `mitred-analysis` | analytical core over the graph |
| `mitred-config` | the record/config contract, fail-closed |
| `mitred-core` | interchange + ontology types |
| `mitred-disclosure` | disclosure policy lanes |
| `mitred-economics` | MITRE risk-financial: CVSS → MC → BSM → AC → controls |
| `mitred-enumerate` | surface enumeration |
| `mitred-gates` | CI regression gates (G1–G6) |
| `mitred-graph` | the ontology graph + hypergraph emitter |
| `mitred-ingest` | STIX + findings-v1 ingest (ATT&CK/D3FEND loaders) |
| `mitred-lean` | Lean Six Sigma Black Belt (below) |
| `mitred-matchgorithm` | k-means++ / Hungarian / GD / GBDT (designed, not ported — see the blog) |
| `mitred-osint` | OSINT lanes |
| `mitred-proof` | proof/artifact lanes |
| `mitred-quantify` | FAIR-aligned Monte-Carlo sampler |
| `mitred-report` | rendering (attack-surface, risk-financial) |
| `mitred-scanners` | scanner adapters + the findings contract |
| `mitred-scope` | the scope gate |
| `mitred-teams` | red/blue/purple teaming lanes |

## The self-dogfood

`mitred` analyzes `mitred` on every CI push: its own nine battery crates
are interchange nodes built from real committed `Cargo.toml` dependency
truth — **31 surface rows, 10,484 bytes, byte-identical on re-render**
— plus `mitred gate economic` (7/7 gates) and a risk-financial report
on the instrument's own estate (a `mitred-self` tenant: the workspace,
the CI pipeline, the published evidence page, the ontology corpus; CI
sabotage modeled as CWE-494 / T1557-class). Determinism is a contract:
[`ANALYSIS_SEED = 42`], fixed vectors, byte-stable goldens with
regeneration deliberate and loud (`MITRED_LEAN_WRITE_GOLDEN=1`).

## The validated use case

Ardmore Regional Health Data Centre (healthcare-DC): CER critical
entity, EMEA + ASEAN, EUR. The knowledge ontology's D3FEND mapping
**caused** the adversarial-persona test design that caught a real
privilege-escalation bug (HIGH — a create gate answering `200` instead
of `403`, 47 rows byte-asserted): the first empirical security finding
of the methodology, recorded in `docs/program-evidence/`. Five
acceptance criteria, passed; byte-stable golden report.

Golden excerpt (from `fixtures/golden/risk-financial-v1.md`):

- tenant: NIS2 health — CER critical entity — markets EMEA, ASEAN — EUR
- front-load clock **24 h** (earliest notice), horizon **720 h / 30 d**
- quarterly loss **65,983.32 EUR** (SE ±112.68; convergence-gated)
- BSM premium **0.87** (vega 18.3832) by Black-Scholes/Black-76 across
  the loss-exceedance curve — with a *second* engine pricing the same
  surface and the delta published when they disagree >20%
- Almgren-Chriss optimal schedule: day-1 disruption **295.10 EUR** on
  the backup-gateway surface under preregistered baselines
- **AC-3 Access Enforcement** satisfies NIS2 + CER + GDPR + SG-PDPA
  simultaneously in the crosswalk — one control, four regimes

## The Lean Six Sigma Black Belt suite

`mitred-lean` 0.1.0: DMAIC and DMADV as **phase-legal state machines**
(illegal transitions refuse loudly, naming every missing artifact), SPC
(X̄/R, I-MR, p/np/c/u, EWMA, CUSUM; WECO W1–W4 + Nelson N1–N8), Cp/Cpk
with Monte-Carlo CIs, 2^k DOE with computed defining relations + ANOVA +
curvature, and crossed Gage R&R with Fleiss/Cohen kappa — where **the
honest Black Belt rule is computed from evidence** (MSA pass derives
from %GRR band and kappa verdicts; no stored flags). 35 tests incl.
7 boundary proptests; golden DMAIC + DMADV reports byte-stable.

## CI/CD

`.github/workflows/ci.yml` — two jobs: **gate** (fmt → clippy `-D
warnings` → workspace tests `--locked` → rustdoc `-D` → `cargo deny` →
`cargo machete` → the validated-use-case contract) and **self-dogfood**
(gate-gated; builds the binary, scope→ingest→report→gate→economic over
its own codebase, rolls `reports/` to main fast-forward-only).
`.github/workflows/pages.yml` — this site: deterministic render
(stdlib-only, two-run byte-proof in CI), artifact + `deploy-pages`
(the sha256-object-format repo materializes raw-git — `checkout@v4`
cannot fetch 64-hex ids). The `.githooks` trio + a shared battery
script land with the pipeline-parity wave so local enforcement equals
runner enforcement — parity ledger: `PIPELINE_PARITY.md`. Doctrine: **no
PRs** — direct, evidence-linked pushes to `main`, forward-only.

The scanner lanes (ZAP passive per-push; ZAP full-strict + nuclei +
SQLMap weekly) deploy over a serve surface under the recorded
security lane — the same posture as Metis-Avionics/directus-rs.

## The blog

`docs/blog/` — five evidence-sourced posts (the matchgorithm lineage,
the heatmap vectors, the quantitative gates, the scanner→ontology
loop, the validated use case) + `docs/site/methodology.md`, rendered
by a stdlib-only deterministic engine (`tools/pages/render.py`).

## Docs

`docs/` carries the architecture, the guardrails (the scope record),
the interchange + findings contracts, `economics.md`, `gates.md`,
`capabilities.md`, `dependencies.md`, and the reference survey that
motivated a designed-not-ported analytics crate.

## Honest limitations (state of the tree, not the slide deck)

- The **full ATT&CK/D3FEND catalog loader** is landing with its own
  wave; catalog pins of record: ATT&CK 20.1 / D3FEND 1.6.0.
- The scanner lane is **in deployment** — until its workflow's first
  runner pass, the dogfood carries the passive findings ledger with
  honest `missing_tools` rows.
- The daf-*/thesix platform pins materialize as pinned sibling
  checkouts in CI; the durable fix (publishing) belongs to platform
  coordination and is of record.
- Two prose-vs-code flags published in the blog and kept here: the
  tier-modulated AC coefficient (0.5×–2.0×) and the >20% dual-engine
  divergence rule are **contracted spec**; the committed tree carries
  the fixed-η and convergence-gate hooks respectively until their
  coupling wave lands.

## License

MIT. The program record and evidence chain live in the private
`metis-program` repository; this repository carries the public results
with the honesty layer inline.
