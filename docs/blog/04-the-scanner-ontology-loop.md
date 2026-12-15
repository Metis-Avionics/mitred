<!--
title: The scanner→ontology loop
date: 2026-12-15
order: 4
slug: the-scanner-ontology-loop
summary: security CI → mitred.findings/v1 → TESTED_BY/EXPLOITS edges → the attack-surface report — and the create-gate bug the D3FEND mapping caused to be caught.
-->

# The scanner→ontology loop

MITRED's ontology is not a static diagram; it is a loop the scanners
close. The chain, each link machine-checked:

1. Security CI runs the scanners (ZAP, Nuclei, sqlmap, aggregate
   reports) against the loopback target and emits
   **`mitred.findings/v1`** — the scanning contract pinned in
   `mitred.toml [contracts.scanning]`: tools exactly
   `["zap", "nuclei", "sqlmap", "aggregate"]`, scan kinds
   passive/active, severities `critical…unknown`, confidences
   `high…false-positive`, request excerpts bounded at 2000 chars.
2. `crates/mitred-scanners/src/findings.rs` + `ontology.rs` consume
   it: **TESTED_BY coverage edges** (one scan-run node per tool,
   `surface → Tests → test` edges per touched surface) and
   **EXPLOITS anchors** — only `active` + severity ≥ high +
   confidence high + request-evidence observations anchor
   `test → Exploits → technique/CWE/CAPEC node`; passive observations
   anchor only the TESTED_BY claim. sqlmap's confirmed injection
   classes anchor `CAPEC-66`, recorded `derived` everywhere it
   appears.
3. Every cross-reference (`cwe_id`, `capec_id`, `attack_ids`) is a
   recorded row checked against the ingest catalog — a
   `known: false` stays recorded, never invented.
4. The ingest emits the same edges in the dot-form
   `mitred.findings.v1` document the report consumes, so
   `mitred report attack-surface` renders findings the scanners
   produced without a hand-authored fixture.
5. The trust boundary is the parse itself: version pin (other
   versions are loud rejections naming `mitred.findings/v1`),
   enum vocabularies, field patterns, size bounds, per-tool adapter
   invariants (ZAP never emits CAPEC; Nuclei `template_id ≡ tool_id`;
   sqlmap's technique classes + the CWE-89 rule), and loopback-only
   targets machine-checked.

The first live run of the mitred-watch CI pipeline consumed the real
security-first-green findings artifact and rendered the report per
commit: 1 observation, 1 TESTED_BY edge, 0 EXPLOITS anchors, and
1 unknown cross-ref recorded loudly.

## The create-gate bug

The loop's first empirical catch is recorded in
`docs/program-evidence/create-gate-bug.md`: **HIGH severity,
privilege escalation**, discovered 2026-12-15 during the GRC
control-test wave.

The bug: the engine's `run_gate` passed action `"read"` on the create
path — any principal with read rows could create/write every
collection. The GRC pack's auditor persona (read-only, field-level
masked) exposed it: the auditor attempted to create a findings record
and received a **200 instead of a 403**. Root cause:
`gate.rs::run_gate` passed `action = "read"` for all requests, not
just read-method HTTP verbs. The fix passes the fork's action per
operation (`"read"` for GET, `"create"` for POST), and the GRC pack's
3-persona × 7-collection matrix asserts the fix through the live
router gate — 47 permission rows, all byte-asserted.

What the ontology contributed: the D3FEND mapping
(`d3f:AccessControl`, `d3f:Authorization`) had flagged the permission
surface as a defense-critical area needing a strict-permission
persona test. Without that signal, the test would likely have only
exercised admin access — which passes trivially. In the mitred
catalog the same surface carries technique T1078 (Valid Accounts) and
weakness CWE-916, mapped to the users surface; the defense
`d3f:MultiFactorAuthentication` was mapped with no TESTED_BY evidence
at finding time, and the heatmap row `col:users` showed 0.50 — *mitigated, no evidence* — until the GRC test
provided the scan evidence that closes it to 1.00.

## Why the loop matters

The bug fix lives in the sibling engine; the *method* is what this
record documents. A defense surface that is mapped is a surface that
gets a strict test designed for it; a scan that runs is an edge that
lands in the graph; an edge is a heatmap vector that changes from 0.5
to 1.0 in a byte-stable report. Evidence in, evidence out — and the
untested remainder stays honestly visible at 0.5 or 0.0.
## The graph, drawn

![the ontology graph map — 30 nodes, 21 edges, node kinds colored, dependency truth as edges](charts/graph-self-ontology.svg)

This is mitred's own interchange rendered as a map: collections, relations,
fields, the agent and the policy, with fan-in/fan-out/policy-coverage edges —
deterministic ring layout, never a force simulation. Interactive panels on the
[data visuals](charts.html) page.
