# Case study — Hargreaves Lansdown board paper (2026-12-18)

Directed by Leo 2026-12-18 09:52 GMT after Bao-Y's round-two
feedback: a board cares about high-level decisions — immediate
threat, catastrophic risk, a significant vulnerability needing board
interference such as a new budget. Operational items are
management's job. Properly addressed pre-hack, HL would have been
(1) one line in the board deck requiring budget approval, or (2) a
risk assessment with roadmap and budget required.

**Public data only.** No HL system probed, scanned or contacted.
Hypothetical advisory, labelled as such on every page.

## Verified facts (public reporting)

- **9 Dec 2026**: HL confirmed an unauthorised third party obtained
  some client data; began emailing affected clients. Taken: names,
  dates of birth, National Insurance numbers, contact details,
  account information such as balances of holdings. No evidence
  bank details, ID documents, passwords or Secure Numbers taken.
  Client money/investments stated safe; incident contained and
  resolved; further protections; authorities notified. (HL
  statement/client email via BBC, Reuters, Sky, PA, The Register.)
- **10 Dec**: BBC — affected clients struggled to access the
  TransUnion TrueIdentity monitoring link, some locked out; HL said
  reports blaming its AI chatbot were **incorrect**.
- **11 Dec**: former clients also being contacted (City AM).
- **14 Dec**: HL confirmed all affected customers contacted
  (MoneySavingExpert). Same day AJ Bell confirmed its own incident
  (understood 11 Dec; small number of customers; ICO/FCA/NCSC
  informed; shares −3.2%, The Times).
- **16–17 Dec**: FCA to meet platform/wealth executives 17 Dec
  (City AM via BreachNews); HL paused research-panel activity for
  December.
- **Regulators**: ICO received breach report, assessing; FCA
  engaging with the firm.
- **Unknown**: affected-client count, entry point, intrusion dates,
  attacker, ransom. No figure for these is asserted anywhere.

## Scale used for sizing (public)

- FY2026 (filed accounts as reported): ~2.2m active clients,
  £204.6bn AUA, £992m revenue. FY2025 annual report: 2.018m
  clients, £172.7bn, £860.6m, 91.5% retention.
- Derived: revenue yield 0.485% of AUA; £451 revenue/client/yr;
  £93,000 AUA/client. ICO fine ceilings on £992m revenue: £19.8m
  (2% lower tier) / £39.7m (4% higher tier) — ceilings, not
  predictions.

## Numbers run (mitred crates, deterministic)

Runner: `crates/mitred-board/examples/hl_numbers.rs`
(mitred-quantify Monte Carlo + mitred-board Almgren-Chriss),
output archived as `numbers.json` beside the board-paper input.
All UNCALIBRATED/ILLUSTRATIVE; frequency input quality Guessed.

- Single-event loss scenarios (bottom-up: £32/affected client
  variable + £6m response + £4m remediation + £8m fine scenario +
  £14.9m 3-yr attrition revenue): £36.1m @100k clients, £48.9m
  @500k, £64.9m @1m, £103.3m @2.2m. IBM 2025 cross-check: USD
  5.56m average financial breach; USD 160/customer-PII record
  (USD 80m @500k) brackets from above.
- Monte Carlo (200,000 runs, seed 20261218): expected annual loss
  £7.7m; residual after £2.0m programme (freq ×0.55, magnitude
  ×0.75) £3.2m; expected saving £4.5m/yr; payback ~0.44 yr.
  Break-even annual probability ~4.5% (1-yr) / ~2.3% (2-yr).
  Sensitivity saving: £0.9m/yr @2%, £2.2m @5%, £3.6m @8%,
  £6.7m @15%.
- Almgren-Chriss (paper date 21 Oct 2026 counterfactual, exposure
  £75.7m mean magnitude, hazard 0.0005/day, threshold £2.5m):
  execute-by start **15 Nov 2026**; 30-day cost of delay £2.94m
  certainty-equivalent (£1.13m expected-loss + £1.82m risk
  penalty, components printed separately).

### BSM leg (Leo, 2026-12-18 10:12 GMT)

MC, AC and BSM inform each other; the BSM leg was missing and is
now run (mitred-economics; theta/gamma added to the engine with
finite-difference proving tests). Assumptions contracted/disclosed:
BSM/Black-76, quarter horizon, risk-free proxy 3% placeholder,
lognormal loss process. Volatility σ=0.753 fitted to the MC
annualised-loss percentiles (p50/p90, p50/p95, p50/p99 fits agree
within 0.003). All UNCALIBRATED/ILLUSTRATIVE; self-calibration
harness closed until the settled corpus reaches its evidence floor.

- Board lens (S=£75.7m mean single-event exposure, K=£2.0m
  programme, T=25 days to execute-by): premium £73.67m = intrinsic
  to the pound, delta 1.00, vega nil, theta ≈ −£164/day carry.
  Waiting carries no time value; the exposure is an unpriced short
  position, not an option.
- Engine lens (S=£1.93m expected quarterly loss, K=£2.0m, T=quarter):
  point premium £0.267m, delta 0.546, vega ≈£3,827/vol point,
  theta ≈ −£1,644/day. Pathwise over the same 200,000 MC paths
  (seed 20261218; convergence £0.614m@10k → £0.613m@200k, SE
  £3,006): mean premium £0.613m, mean delta 0.388, mean vega
  ≈£1,596/vol point, mean theta ≈ −£711/day. Residual after
  programme: premium ≈£1,183 — the decision stops being close.
- Cross-check verdict: engines agree on direction and decision
  (value of waiting a quarter, £0.61m pathwise, is ~54% of one
  month of AC expected-loss delay cost, £1.13m); BSM theta
  understates cash delay cost >10× vs AC accrual (£37,551/day,
  ratio 22.8×) and MC accrual (£21,152/day, ratio 12.9×) because
  theta carries no hazard accrual — cyber loss jumps, BSM diffuses.
  BSM used for value-of-waiting and Greek sensitivities only;
  delay cost stays with AC/MC. Board layer gained two executive
  sentences; BSM detail in annex; audience gate re-run: Board,
  0 violations. Dictionary v1.3.0 (65 terms: black-scholes-merton,
  greeks). PDF now 12 pages, deterministic byte-identical render.

## Artefact

`board-paper.pdf` in this directory; copy at
`~/workspace/metis/finish/Metis-Avionics-HL-Board-Case-Study-2026-12-18.pdf`.
9 pages: cover (case-study label), p.2 one-page board deck item
(single decision line: approve £2.0m starting by 15 Nov 2026 or
accept the exposure), pp.3–5 risk assessment (position,
vulnerability, quantified exposure, roadmap outcomes, options
including do-nothing, consequences of inaction), p.6 reality
check against the actual December events, pp.7–9 annex (numbers,
methodology, unknowns, sources, glossary).

Pipeline change: `mitred-pdf` gained a board-paper mode
(`mitred.board-paper/v1`, CLI `board-paper <in.json> <out.pdf>`)
that refuses — typed — a hypothetical without a case-study/public-
data label, an overlong decision line, a missing do-nothing
option, refused-calibration money, or fewer than three sources.
Board altitude by construction, same discipline as the board-first
report layer. Numbers deterministic (seeded Monte Carlo,
caller-supplied dates, byte-identical render asserted in tests);
prose authored for the case study and dictionary-checked. No agent
narrative layer involved in the render.

Format modelled on: decision-first board papers (for-decision
header, recommendation before position, options with do-nothing),
CISO-to-board reporting (posture vs appetite, business-language
scenarios, risk accepted if the board chooses otherwise), UK Cyber
Governance Code of Practice (DSIT/NCSC, Apr 2025).

## Closures / unknowns

- Affected count, entry point, regulatory outcome, actual cost and
  attrition unknown at writing; scenarios used instead of invented
  precision.
- No claim the £2m programme would have prevented this breach, nor
  anything about HL's actual controls, budgets or board reporting.
- FY2026 scale figures are secondary reporting of filed accounts;
  FY2025 annual-report figures are the firmer anchor and are cited
  alongside.
- Calibration remains open: frequency is a labelled guess until a
  settled corpus exists. The break-even framing is the honest
  substitute for a fitted probability.

## Audience-suitability gate (Leo, 2026-12-18 09:56 GMT)

Implemented in `crates/mitred-pdf/src/audience.rs`; board papers
declare an audience and rendering refuses typed with named
violations when the artefact fails its declared profile. Enforced:
board decision/budget ask, no operational lead, quantified
do-nothing, risk-appetite position, calibration labels,
solution-before-how, dictionary-bound text, stated unknowns,
roadmap outcomes owned/dated, reading-time bound (board 1,800
words). Proof on this artefact: `audience-check` → suitable for
declared Board audience, 0 violations. Negative proofs: same input
declared technical → refused (`technical-evidence-required`);
decision line replaced with "Merge the 11 vulnerabilities fixed
this week" → refused (`board-decision-ask`,
`board-no-operational-lead` x2). Specified not enforced:
reading-grade scoring, per-audience dictionary subsets, visual
density, non-board renderers, gate over ReportInput.
