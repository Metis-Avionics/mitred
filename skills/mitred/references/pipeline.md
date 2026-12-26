# mitred pipeline — stage contracts

Each stage feeds the next. A stage that cannot run closes its lane with
a typed refusal recorded in the run ledger; it never silently passes
and never blocks unrelated lanes.

## 0. Scope

- Input: authorised scope record (targets, allowed types, rate limits,
  programme rules where bounty). Validate with `mitred scope`.
- Fail-closed: missing, expired or ambiguous scope = no run. Allowed
  types are enforced as written; no wildcard inference.
- OSINT enumeration (`mitred osint enumerate|enrich|list|show|sources|verify`)
  produces candidates only. A candidate list is never authorisation.

## 1. Enumerate

- Tool: `mitred.enumerate {target, max_depth 1..=16}` (read-only).
- CLI: `mitred campaign` enumerates an authorised local repo read-only;
  `mitred ingest` loads pinned ATT&CK/D3FEND catalogues (fetch half is
  scaffold — committed pinned files load; do not claim live fetch).
- External discovery lanes (e.g. Voyage) are optional subprocess
  adapters: scope/apex fence, wildcard-DNS pre-check mandatory, passive
  third-party sources consent-gated and off by default, raw output
  hashed, results lead-only.

## 2. Assess (hypergraph centre)

- CLI: `mitred analyse`; `mitred ingest-findings` ingests findings v1
  into ontology edges; `mitred report attack-surface` renders the
  deterministic attack-surface report from interchange + findings v1.
- Hypergraph traversal over shared state, trust boundaries, auth spans,
  coupling. Output: candidates (hypotheses) each carrying ATT&CK/ATLAS
  technique, CAPEC, CWE, D3FEND defence mapping — or an explicit
  not-applicable with reason. Missing mapping blocks reportability later;
  record it now.
- Known-vuln lookup (KEV/NVD/OSV priors via `mitred-intel`) informs
  priors; finding nothing is evidence, not absence of risk.
- GNN/matchgorithm proposes; verification arbitrates. Learner scores are
  UNCALIBRATED and parked behind the corpus gate; never suppression.

## 3. Scan / prove

- Tool: `mitred.scan {target, mode}`; passive reads collected data,
  active probing needs an approval token. CLI: `mitred scan`,
  `mitred prove`.
- Native lane (`mitred-native`): loopback/authorised scope only,
  announced user-agent, evasive defaults inverted off, wall-clock kill,
  truncated streams are unknown — never clean.
- External engines (Toolmark, Plessor, Dalfox, feroxbuster; Doorward
  and Ambulo parked — native wins) are optional short-lived subprocess
  lanes, pinned versions, token mandatory where the engine supports it,
  template/scope allowlists, raw NDJSON hashed, malformed quarantined,
  `scoring_allowed=false` until independent verification. Daemon +
  mandatory-Postgres engine architecture is retired by the daemonless
  ruling; migrate to subprocess or park.
- Write methods (PATCH/PUT/DELETE/POST proofs) are held back in the
  native job lane: recorded held, zero requests, never reported clean.
- Proof, not harm: minimal evidence, non-destructive, cleanup after,
  coordinated disclosure. Persistence/lateral-movement are proof-of-route
  lanes inside authorised scope, not blanket refusals and not free play.

## 4. Verify

- Tool: `mitred.verify {finding_id, probe}` — named pre-authorised
  probe only, always approval-gated. Daemonless verify job rebuilds the
  FindingPolicy hard gate at the handler and compares against payload;
  forged, detached or suppression-claiming payloads refuse.
- Promotion requires all of: reproduction + clean control, independent
  cross-check that could refute, minimum-privilege proof, complexity
  matrix context (privilege × performance/non-performance × detection ×
  resilience) as part of candidate identity, framework/defence mapping,
  per-quantity calibration, scope compliance, and fix regression
  failing-before/passing-after where a fix is in scope.
- Outcomes: promoted / refuted / security-FP + engineering-observation +
  version-specific labels (separate lifecycles) / inconclusive-debt
  escalated to quantification. No other verdicts.

## 5. Quantify

- CLI: `mitred quantify`, `mitred economics`; daemonless quantify job
  with hash-checked guidance inputs.
- FAIR ALE with Monte Carlo: seeded, antithetic, hypergraph-guided
  strata, doubling to 1,000,000 paths, convergence diagnostics, Rayon
  ordered reduction bit-identical to serial. Exhaustion returns
  estimate + CI95 + provenance + calibration state — never bare
  "inconclusive". Evidence found during escalation returns the
  candidate to verification.
- Almgren-Chriss execute/mitigate timeline and cost of inaction for
  board altitude; BSM/DCF/three-statement/VaR/CVaR where inputs support
  them; refuse the specific quantity whose inputs are missing and name
  the missing input.

## 6. Report

- Tool: `mitred.report {report_id, mode, recipient}`; draft local,
  send approval-gated and re-checked against validated promotion at
  send time. CLI: `mitred report`, `mitred report attack-surface`,
  `mitred report risk-financial`, `mitred gate` (regression gates).
- Board altitude first: catastrophic risk, budget, board interference;
  actions and solution before mechanism; executive language; technique
  names only in annexes. Deterministic byte-identical render; agent
  narrative layer is gated and unimplemented by design — do not claim it.
- Audience/QCA clarity fail-closed per audience. People pay for the
  report, not the scans: the report is the product surface.

## 7. Submit / disclose

- Tool: `mitred.submit {finding_id, platform, program, mode}`; draft
  renders from the promoted record only (no free-form body), submit is
  approval-gated and human-gated.
- Executor order: route → id → promote → duplicate → approval → exact
  scope/weakness → authorise re-check → burn grant → ledger intent →
  create. Create never auto-retried; ambiguous outcome blocks the
  fingerprint; write budget and 429 handling typed; vault token per
  request, scrubbed.
- Settlement (accepted/duplicate/rejected/paid) feeds the calibration
  ledger; payout is a recorded fact, never a promise. Live platform API
  shape is unproven until exercised with Leo's token in sandbox —
  label it so.

## Run ledger

Every substantial run records: scope record id, tree/branch and tip,
tools considered/used/rejected with reasons, lane closures by name,
gate verdict per candidate, quantities with calibration state, test
counts with scope labels, and the human gates outstanding. Consolidate
parallel lanes into one picture: promoted, refuted, still running, and
the one or two decisions only Leo can clear.
