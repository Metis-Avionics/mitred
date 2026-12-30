# Standing prerequisites for every programme attack

Recorded 2026-12-30, Leo's directive. These bind every cycle in this pack and
every future programme attack, not just the current queue.

## P1 — Known-vulnerability map BEFORE/DURING enumeration (Leo, 2026-12-30)

Ripped from the Directus playbook, where known CVEs were pulled first.

For each target programme, before or during enumeration:

1. Pull the known CVE/advisory corpus for the target: CVE databases
   (NVD/OSV), the GitHub Advisory Database, the project's own security
   advisories, and fixed-in changelogs / security release notes.
2. Build the programme's **known-vulnerability map**: per known
   CVE/GHSA/advisory — affected component, affected version range, fixed
   version, class.
3. Record the corpus pull as evidence: sources queried, hit counts per
   source, pull date. (Per-programme artefact: `known-vuln-map.md`/`.json`
   in the programme's cycle folder.)
4. Match EVERY candidate against the map:
   - A candidate that IS a known CVE/advisory is a **Gate D duplicate** —
     killed, CVE/GHSA ID logged in its gate record.
   - The map steers enumeration toward **adjacent unpatched variants** and
     **inter-advisory gaps**: same component/different code path, same class
     in a sibling repo or sibling chain/platform implementation, incomplete
     fixes.

## P2 — Crossfyre engines as lead-generation inputs (Leo, 2026-12-30)

Every programme cycle runs the Crossfyre toolchain as a lead-generation
input, per the uniform template
(`~/workspace/metis/finish/ci-crossfyre-uniform-2026-12-29/templates/crossfyre.yml`):

- Pin **v0.1.50**; tarball verified against the release SHA256SUMS, sums
  hash recorded as the observed pin (the template's org pin is unset —
  never invent one). Loopback targets only; token auth on; evasive modes
  off.
- Engines: toolmark, plessor, voyage **active only** (passive sources
  contact third parties — forbidden), doorward + ambulo parked/advisory
  (exercised, never presented as coverage).
- Engine output enters the cycle as **leads in bronze, tagged with the
  engine source — never verdicts**. mitred verification arbitrates.
  Every engine lead's death at verify / cross-check / Gate D / Gate C is
  logged with its engine source, so per-engine lead quality
  (leads → survivors per engine) is measurable; CYCLES.md reports the
  per-engine funnel.
- Target-mode honesty: engines probe a programme target only where the
  in-scope code has a locally serveable loopback HTTP surface; otherwise
  the run is labelled toolchain-contract exercise against a generic
  fixture (zero programme leads claimed) or recorded not-run.
- If an engine cannot run in the sandbox, **name the engine and the
  blocker** — never substitute another tool silently.

## P4 — Monte-Carlo report variants + theLiGI ranking (Leo, 2026-12-30)

Reuse of theLiGI's ranking/reranking foundation (generate many variants,
rank which performs best — in its home domain, social-media copies) for
HackerOne reports:

- For any candidate that survives all gates: Monte-Carlo-generate many
  report variants — title framings, impact statements, structure,
  evidence ordering, severity-justification phrasings. **The factual
  evidence content is FIXED and identical across variants; only
  presentation varies; no variant may add, soften or inflate a claim.**
- Rank + rerank with theLiGI ranking machinery (real theligi-topic
  rank(); graph-primitive rerank is a labelled harness substitute —
  theLiGI has no native rerank) against a performance model: triage
  clarity, impact legibility, reproduction completeness,
  duplicate-differentiation sharpness — features derived from the
  disclosed-report corpus (paid/surviving vs duplicate/informative).
- The top-ranked variant becomes the submission draft Leo reviews.
- Record: variant count, seed, ranking features, winner's margin.
- **Survivorship caveat (always stated):** the performance model is
  trained on disclosed-report outcomes only; undisclosed outcomes are
  invisible by design. Scores are presentation heuristics, not success
  probabilities.
- If no candidate survives in a programme, demonstrate the machinery on
  ONE gated-out candidate as a labelled **dry run** (watermarked, never
  submitted, gate verdict unchanged) so the mechanism is proven before
  it is needed.

## P5 — Matchgorithm layer: hard feasibility + fitted soft scoring (Leo, 2026-12-30)

Applied in report selection (P4) and in candidate adjudication where it
fits. The combination — SoftMax + CP-SAT + Gradient Descent + Boosting —
gives soft AND hard constraints with a decreasing error rate.

- **HARD constraints (CP-SAT-shaped exact feasibility):** Gate D pass,
  Gate C confirmed-security, evidence invariance across variants, and
  scope compliance are feasibility constraints, never scores. Any
  variant/candidate violating one is **INFEASIBLE** — excluded, not
  low-ranked. Implemented as exact constraint checking + exact selection
  over the feasible set (matchgorithm's validated December pattern:
  exact selection over greedy).
- **SOFT constraints (SoftMax):** ranking features (P4's four) scored
  via SoftMax over fitted weights.
- **Fitting:** gradient descent, then boosting, fitting the performance
  model on disclosed-corpus outcomes (paid/surviving vs
  duplicate/informative) plus win/loss ledger outcomes, so the error
  rate — mis-ranking survivors vs duplicates/informatives,
  mis-predicting triage outcomes — measurably decreases as settled
  outcomes accumulate.
- **Mandatory honesty measurement:** error rate reported BEFORE fitting
  vs after gradient descent vs after boosting, on HELD-OUT corpus
  entries. If the error does not decrease, that is reported as the
  result. Prototype scope + survivorship caveat labels throughout.

## P3 — Pipeline machinery in Rust (Leo, 2026-12-30)

All pipeline machinery is Rust. No Python pipeline code. (A one-off
Python enumeration snippet in the Plaid cycle, run before this directive
arrived, is flagged in that cycle's README; its output stands as data,
the snippet is not pipeline code and is not reused.)

## Pipeline position

P1 feeds Gate D (duplicate check AOT, pipeline law #10) — the map is Gate
D's primary local evidence source, ahead of per-candidate searching.
Gate C (classification, pipeline law #11) is unchanged and still applies to
every survivor. Human gate at submission is unchanged: nothing is
submitted by any cycle; Leo submits.
