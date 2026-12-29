# Worked fixture example — FIXTURE mechanics only

A complete pass through the pipeline using `FixtureExecutor`
(`crates/mitred-agent/src/tools.rs`). Every result is labelled
**FIXTURE**: no target is touched, nothing here is evidence about a
real system, and no number from this example may be quoted as a
finding, a parity figure or a calibration input. It proves the
mechanics — tool shapes, approval posture, gate refusals — and
nothing else.

## Scenario

Authorised scope record `scope-fixture-001` covers one synthetic
target, `fixture://demo-service`, passive and active modes, named
probe `fixture-probe-header-check` pre-authorised. One candidate,
`finding-fixture-001`, will be carried through; a second,
`finding-fixture-002`, demonstrates a gate refusal.

## Stage by stage

1. **Scope.** Validate `scope-fixture-001` before any tool call.
   No scope record, no run — refuse and record the closure.
2. **Enumerate** (read-only, no approval):
   `mitred.enumerate { target: "fixture://demo-service", max_depth: 4 }`
   → FIXTURE inventory. `max_depth` outside 1..=16 is refused, never
   clamped.
3. **Scan, passive** (no approval):
   `mitred.scan { target: "fixture://demo-service", mode: "passive" }`
   → FIXTURE observations; external-engine-style output enters as a
   lead with `scoring_allowed=false`, raw bytes hashed at the boundary.
4. **Scan, active** (approval token, exact args, single-use):
   `mitred.scan { target: "fixture://demo-service", mode: "active" }`
   Without the token, or with a token minted for different args, the
   call refuses before execution. Approval never waives a gate.
5. **Analyse** (read-only):
   `mitred.analyse { finding_ids: ["finding-fixture-001", "finding-fixture-002"] }`
   → hypergraph candidates with framework mapping. An empty
   `finding_ids` list is refused.
6. **Verify** (always approval; named probe only, never raw payload):
   `mitred.verify { finding_id: "finding-fixture-001", probe: "fixture-probe-header-check" }`
   Promotion requires reproduction plus clean control, independent
   cross-check, minimum-privilege proof, and a signed FindingPolicy
   whose trust file verifies against the pinned root anchor.
   `finding-fixture-002` is admin-only with no boundary crossed:
   minimum privilege is not proven below admin, so scoring is blocked
   and it settles as a security false positive plus an engineering
   observation — separate labels, `suppression_allowed=false`, never
   silently dropped.
7. **Quantify.** FAIR ALE with per-quantity calibration state,
   interval and provenance. If the estimate is inconclusive, escalate
   seeded Monte Carlo toward the million-path ceiling and return the
   estimate with its interval — never a bare "inconclusive". Fixture
   numbers stay labelled FIXTURE and uncalibrated.
8. **Report, draft** (no approval):
   `mitred.report { report_id: "report-fixture-001", mode: "draft" }`
   Board altitude first: decision, actions, solution; technique names
   and framework mapping (ATT&CK/ATLAS/D3FEND/CAPEC/CWE) plus defence
   in the annex. Missing mapping or defence = not reportable.
   **Send** needs the approval token and `recipient`:
   `mitred.report { report_id: "report-fixture-001", mode: "send", recipient: "<named recipient>" }`
   Report-send re-checks signed-policy promotion at send time; a
   revoked or expired policy refuses even with approval.
9. **Submit, draft** (ungated render):
   `mitred.submit { finding_id: "finding-fixture-001", platform: "<platform>", program: "<program>", mode: "draft" }`
   **Submit** is the human gate: approval token plus the human's own
   go-ahead, exact platform scope/weakness or refuse, credentials
   executor-injected from the vault (never in args), create never
   auto-retried, ambiguous outcome blocks the fingerprint. In this
   fixture example the run stops at draft — that is the correct
   ending, not an incomplete one.

## Refusals this example must produce

- Active scan or verify without an exact-args approval token: refuse.
- Verify with raw payload text instead of a named probe: refuse.
- Scoring `finding-fixture-002` (admin-only, no boundary): blocked.
- Report-send under an expired/revoked/unsigned policy: refuse.
- Any result quoted without its FIXTURE label and scope: a reporting
  bug, fix the report, not the label.

## What this proves, and what it does not

Proves: tool argument shapes, approval posture, gate order, label
discipline. Does not prove: detection quality, executor behaviour
against a real target, platform API shape, or calibration. Those need
their own named, scoped evidence.
