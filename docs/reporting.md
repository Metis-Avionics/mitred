# Client reporting — the printable PDF (`mitred-pdf`)

Leo, 2026-12-18: "People pay for the report. Not the scans." This is
the deliverable layer: a branded, print-ready A4 PDF a prospective
client can be sent, generated from a validated report schema with a
validated dictionary of plain-language definitions. Implementation:
`crates/mitred-pdf` (standalone crate, own `[workspace]`, plain data,
serde only). Sample: `reports/sample/Metis-Avionics-Sample-Report.pdf`
with its input at `reports/sample/sample-input.json`; regenerate with
`cargo run -- sample <out.pdf>` inside the crate, or render any
`mitred.report/v1` JSON with `cargo run -- render <in.json> <out.pdf>`.

## Adopt-vs-build: PDF engine evaluation (2026-12-18, evidence)

| Option | Evidence gathered | Verdict |
|---|---|---|
| Typst binary | No `typst`/`pandoc`/`chromium`/`wkhtmltopdf`/`weasyprint` on PATH on this VM. Release tarball URL answers (HTTP 302 to download), so a binary *could* be fetched — but a client deliverable pipeline that downloads a typesetter at runtime is a supply-chain and reproducibility liability, and vendoring the binary into the repo is worse. | Rejected: external binary dependency. |
| Typst as a crate (`typst` + `typst-pdf` 0.15.1) | Current and maintained, excellent output. Also a full typesetting system: a very large dependency tree and compile cost to render a fixed-template text report, plus font assets to embed for the brand macron. | Rejected: weight disproportionate to a fixed template. Revisit if reports need arbitrary layout/maths. |
| Chromium print-to-PDF via `chromiumoxide` 0.9.1 (cached) | The crate is only a DevTools-protocol client; it needs a Chromium binary. None is on PATH as a product dependency (the only Chrome on this VM is agent infrastructure under `/opt`, not something mitred may rely on or ship against). HTML→PDF also makes byte-determinism and exact pagination someone else's problem. | Rejected: no shippable browser; nondeterministic. |
| `genpdf` 0.2.0 | Last published 2021-06-17 (crates.io). Unmaintained for five years. | Rejected: stale. |
| `printpdf` 0.13.4 | Actively maintained (published 2026-12-17). Probe build with default features resolved **141 crates** including a GUI stack (`azul-css`, `gl-context-loader`, `allsorts-azul`) and filled the 512 MB `/tmp` during compilation. Feature-trimming might cut this, but the default shape is the wrong centre of gravity for a text report. | Rejected on dependency weight; recorded as the fallback if embedded-font fidelity ever becomes a requirement. |
| **Hand-rolled writer (chosen)** | ~1 module, zero PDF dependencies, exact AFM glyph metrics for the PDF core Type1 fonts (Helvetica/Times families — no font files embedded or redistributed), deterministic bytes (no clock/randomness; trailer ID is a content hash), typed refusal on unsupported characters. | **Adopted-by-building**: the template is fixed, so the layout engine only needs headings, paragraphs, bullets, tables, callouts and key-values. |

The one brand glyph core WinAnsi lacks is ē (Mētis). The core
Helvetica/Times glyph sets contain `/emacron` and `/Emacron` (Adobe
AFM, 315 glyphs), so fonts carry a `Differences` encoding remapping
two unused WinAnsi slots, plus a `ToUnicode` CMap so extraction
returns correct Unicode — verified with `pdftotext` (brand, SAMPLE
label and calibration labels all extract) and `pdftoppm` visual
inspection of every page.

## The validated dictionary

`src/dictionary.rs` is the controlled vocabulary (version pinned:
`DICTIONARY_VERSION = "1.3.0"`; 43 terms at v1.0.0, 62 at v1.1.0, 63 at v1.2.0,
65 at v1.3.0):
ATT&CK,
D3FEND, ATLAS, CAPEC, CWE, privilege escalation, posterior, candidate,
verified, exposure, expected loss, calibration, named graph, oracle,
strangler fig, and every other technical term the sample uses, each
defined in department-crossing plain language. Report text references
terms as `[[term-id]]`; the builder refuses — typed
`ReportError::UnknownTerm` — any reference not in the dictionary, and
the glossary appendix prints exactly the terms used, so completeness
is by construction. The dictionary itself is validated (no duplicate
ids or display terms, no empty/insubstantial definitions, kebab-case
ids) at build time and in tests. A definition change bumps the
version; reports record the version they were rendered against.
v1.1.0 (2026-12-18) added 19 terms for the payment worked example
and board timeline — half-open failure, policy engine, payment
processor, reconciliation, replay, double-processing, idempotency,
worked example, Almgren-Chriss, execute-by date, cost of delay,
mitigation trajectory, disruption cost, volatility, hazard rate,
risk aversion, consequences of inaction, PCI DSS, NIS2 — with no
v1.0.0 definition changed. The seven board-timeline definitions
adopt mitred-board's `PROPOSED_DICTIONARY_TERMS` wording so both
artefacts speak one vocabulary. v1.2.0 (2026-12-18) added
`recommended-action` for the board layer; no earlier definition changed.
v1.3.0 (2026-12-18) added `black-scholes-merton` and `greeks` for the
value-of-waiting leg of the Hargreaves Lansdown board case study; no
earlier definition changed.

## Board-first structure (client feedback, 2026-12-18)

Bao-Y, on the 18-page campaign sample: "If this is meant for board
it's way too technical. Executive summary needs first things
recommendation of actions. Executive summary needs solution before
the 'how' opposite to academia." The template is therefore
board-first by construction, not by editorial habit:

1. **Decisions required** (board layer, required in the schema —
   a report without it is refused): verdict in director language,
   recommended actions ranked by expected loss where money is
   defensibly quantified (order enforced by validation) or by
   stated basis where it is not, each with owner, execute-by date
   and its derivation, cost of delay (statement mandatory, figures
   calibration-labelled), consequences of inaction, already-fixed
   versus still-open with honesty labels preserved.
2. **What we found** — executive summary and findings at a glance.
3. **Findings — solution first**: each finding leads with the fix,
   then meaning, technical detail, framework IDs, evidence.
4. **Quantified exposure**; 5. **Worked example** (optional).
Annexes carry the academia: A how to read, B methodology and the
five framework maps, C verification & honesty, D glossary,
E references and provenance.

## Worked examples (`worked_example`, optional)

A report may carry one worked example: a hypothetical scenario
answering a board question, tied to a finding entry, with the
disagreeing records tabulated, an exposure build-up whose
components must sum to the headline (validated), an
Almgren-Chriss execution-timeline summary (stated inputs,
mitigation trajectory, execute-by date with its derivation,
cost-of-delay curve whose components must sum to each total and
never decrease), and stated consequences of inaction. It is
illustrative by construction: the honesty label must contain
"ILLUSTRATIVE" or the build refuses, the finding cross-reference
must exist, and every figure is an `ExposureFigure` carrying its
calibration state in the data (table money columns carry the
label in the column header, repeated in full in the surrounding
callouts). Timeline figures arrive as plain input data with
provenance; when mitred-board is integrated, its output maps
into `TimelineSummary` at the call site.

## The validated schema (`mitred.report/v1`)

`ReportInput`: client, engagement, provenance (sources mandatory),
board layer (required), executive summary, methodology sections,
findings, optional exposure
section, verification paragraphs, references. Each finding carries
framework IDs (shape-validated: `T1068`, `AML.T0051`, `CAPEC-1`,
`CWE-862`, `D3-…`), status (`candidate` / `verified` /
`inconclusive`), severity, plain summary, technical detail, posterior
with mandatory basis, exposure figure, known-vulnerability reference
("none recorded" is a value, silence is refused), evidence references
(mandatory, non-empty), glossary terms, recommendation.

Fail-closed typed refusals include: unknown/malformed dictionary
term, missing evidence/provenance/verification reference, duplicate
finding ids, malformed framework IDs, posterior outside the open
interval (0, 1) or without a basis, **`Verified` with posterior
< 0.90** and **`Inconclusive` with posterior outside [0.05, 0.95]**
(status/posterior inconsistency), wrong schema version, unsupported
character. Two honesty rules are type-level, not editorial:

- Money exists only inside `ExposureFigure`, which cannot be
  constructed or deserialised without a `CalibrationState`
  (`Calibrated { evidence }` / `Uncalibrated { reason }` /
  `Refused { reason }`, mirroring mitred-hybrid). The label prints
  adjacent to every figure; a `Refused` figure refuses the build.
- `Verified` requires a named verification reference.

Output validation (`validate_pdf`) checks `%PDF-` header, `%%EOF`,
page count > 0, and extractable text (text-show operators +
ToUnicode); rendering is byte-deterministic for identical input
(asserted in tests).

## Template

Cover (Mētis Avionics masthead, SAMPLE badge when `sample: true`),
1 decisions required (board layer: verdict, ranked recommended
actions with owners and execute-by dates, cost of delay,
consequences of inaction, already-fixed vs still-open),
2 what we found (executive summary + findings-at-a-glance),
3 findings solution-first (status callout, solution, plain meaning,
technical detail, framework/posterior/exposure/evidence key-values),
4 quantified exposure explained, 5 worked example when present,
Annex A how to read, Annex B methodology (enumerate→assess→test→
report, knowledge ontology + live graph, oracle/strangler-fig,
Bayesian loop, known-vuln intel, five-framework table), Annex C
verification & honesty + what remains open, Annex D glossary,
Annex E references & provenance. A4, running header, footer with
SAMPLE label + date, "Page X of Y" on every page.

## The sample

Built from `CASE-STUDY-directus-rs.md` facts with the case study's own
caveats: strangler-fig migration against the Node oracle, mitred-watch
readouts (6 bot commits), GRC register 10 rows / 7 fixed / 3 residuals,
golden-parity graduation met **on the fixture** (21 nodes, 19 edges,
byte-identical), ext-host default-deny seam (W1 on main, W2–W4
unmerged). The privilege-escalation item (CWE-862 / CAPEC-1 / T1068)
is labelled **CANDIDATE — UNVERIFIED** with an illustrative posterior
of 0.72: the fix and the CO-G regression gate are recorded, the live
differential capture that would verify it has not been run. Exposure
figures (EUR 120,000 mean × 0.72 = EUR 86,400 expected loss at the
medium band; ×0.25/×0.5/×1/×2.5/×6 across size bands, the
mitred-hybrid placeholder multipliers) are illustrative and labelled
UNCALIBRATED at every appearance. Client name is the author's own
product; no third-party client is implied.

### Worked example: the payment half-open scenario (Leo, 2026-12-18)

Section 5 of the sample works Leo's scenario: payment processor
shows payment as not received; policy engine failed half-open
(degraded enforcement, inconsistent state); bank confirms the
transaction never went through. Board question: consequences if
not dealt with for a month? Finding F-05 is **CANDIDATE —
UNVERIFIED**, labelled ILLUSTRATIVE WORKED EXAMPLE — NOT A CLIENT
FINDING, with no posterior assigned to a hypothetical and CWE-636
(not failing securely) as the only framework mapping claimed
(ATT&CK/D3FEND/ATLAS/CAPEC: none recorded). The explicit line is
printed in the report: half-open is the boundary failure the
fail-closed ruling prevents.

Stated illustrative assumptions: ~1,500 payment attempts/day at
EUR 80 average; exposure build-up EUR 55,000 + 35,000 + 40,000 +
50,000 = **EUR 180,000 [UNCALIBRATED]** mean if a month of
inconsistency crystallises. Almgren-Chriss inputs: hazard rate
0.003/day (~8.6% incident chance over 30 days at full exposure),
volatility 0.05, risk aversion 1.0, one-day emergency cutover
disruption EUR 120,000, 45-day window, board delay threshold
EUR 10,000. Trajectory (started 2026-12-18): EUR 180,000 open at
day 0, 88,894 at day 7 (51% mitigated), 34,512 at day 14 (81%),
cleared day 27 (2027-01-14). **Execute-by 2026-12-28** (day 10;
cost of delay EUR 9,820 within threshold, EUR 10,793 a day
later — threshold binds, not the horizon). Cost of delay:
EUR 0 / 2,963 / 6,891 / 13,703 / 20,445 / **29,646** at
0 / 3 / 7 / 14 / 21 / 30 days [all UNCALIBRATED], the 30-day
figure split EUR 15,492 expected loss + 13,500 variance penalty
+ 654 compression. Consequences of inaction stated in the
report: reconciliation inconsistency compounding daily,
replay becoming double-processing without idempotency,
PCI DSS / NIS2-class regulatory clocks where those regimes
apply (neither claimed to apply to the hypothetical; not legal
advice), customer-trust spend, and compression of the eventual
fix. Provenance: mitred-board had no library API when checked
(2026-12-18, concurrent workstream), so these timeline numbers
are plain illustrative input data computed for the sample from
the stated inputs — no board-crate output is claimed; the
coordinator can swap in mitred-board output when integrated.

## Closures

- **No embedded fonts / no compression.** Core Type1 fonts only;
  content streams are uncompressed (sample 153,737 bytes for
  20 pages with the worked example, regenerated 2026-12-18).
  Charset is Latin-1 + WinAnsi punctuation + macron vowels; anything
  else is a typed refusal. If a client report ever needs embedded
  brand fonts, arbitrary Unicode or images, that is the point to
  re-evaluate printpdf (feature-trimmed) or Typst — recorded here so
  the decision is revisited on evidence, not drift.
- **Not a workspace member yet.** Standalone crate like mitred-hybrid /
  mitred-verify; coordinator integrates (workspace member, CLI wiring
  from producers: readout/eval/verify/hybrid types map into
  `ReportInput` at the call site).
- **Figures and posteriors in the sample are illustrative.** Nothing
  in the sample is a measured loss or a calibrated probability; the
  labels say so wherever the numbers stand.
- **`reports/sample/` is gitignored** by the repo's `reports/*` rule, so the
  sample PDF/JSON exist on disk but will not be committed without a
  coordinator decision (force-add or a `.gitignore` exception — both
  outside this workstream's scope). The PDF at the programme root is the
  sendable copy either way.
- **No push/merge/publish** performed for this workstream.

## Can the report write itself? (Leo, 2026-12-18)

Yes — and it does. The generation core is deterministic: structured
evidence in (findings register, posteriors, Almgren-Chriss timeline,
known-vulnerability intel, validated dictionary) under the
`mitred.report/v1` schema, branded PDF out, every number traced to
its basis and calibration state, schema validation on input and
output, byte-identical for identical input. No AI agent writes,
edits or approves wording today; Annex C of every generated report
states this in the document itself.

An AI agent layer is optional narrative polish only, and gated if
ever added: dictionary-bound wording (unknown terms refused),
candidate/calibration labels immutable by the agent (schema
validation rejects any output that breaks them — the same typed
refusals that guard human-authored input), and human approval
before sending. The agent may make it sing; it must never be what
makes it true. What would need the agent layer: free-prose verdicts
and decision wording for novel finding shapes, tone adaptation per
audience. What must never need it: any number, label, ranking,
date, or claim of verification.

## Board paper mode (`mitred.board-paper/v1`, 2026-12-18)

Round-two client feedback (Bao-Y): the board-first report was still
operational — "the board cares about really high level decisions...
it would be a board matter if there is immediate threat and cyber
needs 2m new budget. Otherwise the risk is catastrophic." A board
artefact is therefore a different shape from a client report, and
`mitred-pdf` now renders it as one: `board-paper <in.json> <out.pdf>`
produces (1) a one-page board deck item — a single length-capped
decision line, budget with calibration state, execute-by with
derivation, risk-appetite position, quantified do-nothing
consequence, owner, reporting-back cadence; (2) a short risk
assessment — position, vulnerability in business language,
quantified exposure table, roadmap as board-visible outcomes,
options including a mandatory do-nothing option, consequences of
inaction; (3) an optional reality-check section for case studies;
and an annex with numbers, methodology, stated unknowns (mandatory,
non-empty) and at least three sources. Validation refuses typed: a
hypothetical without a CASE STUDY / PUBLIC DATA label, an overlong
decision line, missing do-nothing, refused-calibration money.
Format modelled on decision-first board papers, CISO-to-board
reporting (posture vs appetite; risk accepted if the board chooses
otherwise) and the UK Cyber Governance Code of Practice
(DSIT/NCSC, April 2025). First instance:
`reports/hargreaves-lansdown-2026-12-18/` — public-data case study
of the December 2026 Hargreaves Lansdown breach, numbers computed
by mitred-quantify (seeded Monte Carlo) and mitred-board
(Almgren-Chriss) via `crates/mitred-board/examples/hl_numbers.rs`.

### Audience-suitability gate (Leo, 2026-12-18)

"we need a verification pipeline if it is suitable to the audience
member it is presented to." Artefacts declare an audience (board,
executive, management, technical); `mitred-pdf` verifies suitability
against that profile and refuses rendering with named violations —
fail-closed, like the required board layer. Enforced today over
board papers (`crates/mitred-pdf/src/audience.rs`, CLI
`audience-check <in.json>`): board/executive require a
decision/budget ask, no operational lead vocabulary (merge, patch,
ticket, scanner...), quantified do-nothing consequence,
risk-appetite position, calibration labels present,
solution-before-how, dictionary-bound text, stated unknowns,
roadmap outcomes owned and dated, and a reading-time word bound
(board 1,800 words for deck item + risk paper; executive 3,000;
management 5,000). A board paper declared for a technical audience
fails by design (evidence references and framework identifiers are
annexed or omitted at board altitude) — suitability is
audience-relative and the gate proves it both ways. Specified, not
yet enforced: reading-grade/sentence-length scoring, per-audience
dictionary subsets, visual-density checks, executive/management/
technical renderers, gate over `ReportInput` (evidence/framework
presence is already schema-enforced there). Proof: the HL case
study passes the board gate with 0 violations; the same artefact
declared technical, or with an operational decision line, is
refused with named rules.

### QCA clarity pipeline and the no-technique-names rule (Leo, 2026-12-18)

"we also need a QCA pipeline to rank our documentation for clarity
per each audience member, if it drives the point according to said
audience... If we gonna be doing reporting to the board we can't be
naming the techniques like BSM, AC, MC, or any other techniques
which would not be directly relevant."

Both readings of QCA are served: the Quoted Companies Alliance
Corporate Governance Code is source material for what board
reporting owes its readers (sourced reference note:
`BOARD-MATERIALS-REFERENCE-2026-12-18.md` in the finish record),
and `crates/mitred-pdf/src/clarity.rs` is the quality/clarity
assessment pipeline. It ranks the decision-bearing layer 0–100 per
audience (board/executive/management/technical) from
machine-checkable signals — decision presence and position,
money/date/owner presence, reading time, sentence length, jargon
density, operational-vocabulary leakage, technique-name leakage,
solution-before-how ordering, calibration labels — every point lost
a named deduction. CLI: `mitred-pdf clarity-check <input.json>
[audience]` ranks all four audiences and exits non-zero below
threshold for the declared/named audience (board 80, executive 75,
management 70, technical 60). The audience gate enforces the same
threshold at render time (`clarity-below-threshold`), fail-closed.

Hard rule: board reporting does not name techniques. BSM, AC, MC,
Black-Scholes-Merton, Almgren-Chriss, Monte Carlo, Bayesian, GNN,
framework names (ATT&CK/D3FEND/ATLAS/CAPEC/CWE) and technique IDs
(T####) are banned in the board layer — deck item, risk paper,
reality check, client-report board layer — unless directly relevant
to the decision; default banned, relevance explicit, no artefact
has needed the exception. Annexes name methods freely. Enforced as
`board-no-technique-names` violations in the audience gate and in
report schema validation, and as heavy clarity deductions, so the
ranking and the gate agree. Executive language only.

First run, honestly: HL case study board 78/100 (two technique
names in the board layer), campaign board report 59/100
(operational leakage, late ask, no money figure), sample 49/100
(no decision verb, technique term in board layer). All three board
layers were rewritten to executive language and re-scored: HL 98,
campaign 85 (money honestly absent, −15), sample 100. Specified,
not yet enforced: reading-grade scoring beyond sentence length,
per-audience dictionary subsets, visual-density checks.

### Self-healing estimation and estimate provenance (Leo, 2026-12-18)

An inconclusive, unsupported or uncalibrated estimate escalates
evidence automatically instead of reaching a board as a bare
"inconclusive": `mitred-mc::escalate` buys more antithetic paths
under a bounded budget (rounds, growth factor, path cap, optional
wall-clock), triangulates Monte Carlo / Black-Scholes-Merton /
Almgren-Chriss figures for the same exposure, and returns a
best-effort estimate with value, interval, labelled confidence
(`CONVERGED` or `BEST_EFFORT_INCONCLUSIVE`), escalation rounds and
named divergences. Past budget under a require-converged policy it
refuses typed. Two honesty rules are structural: escalation and
cross-engine agreement never raise the calibration state (internal
consistency is not empirical calibration; upgrades only on settled
outcomes), and divergences are named findings with an owning engine
per quantity — delay cost is owned by Almgren-Chriss, expected loss
by Monte Carlo, value of waiting by Black-Scholes-Merton — never
averaged into a blended figure. The record flows into
`mitred.report/v1` as `estimate_provenance` and renders in Annex C
only; the board layer keeps the decision in executive language.
