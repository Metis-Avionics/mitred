<!--
title: The cross-repo threat map
date: 2026-12-16
order: 6
slug: the-cross-repo-threat-map
summary: The healthcare-DC framing priced over five real repos — one union interchange, 19 typed findings, and a coverage table whose uncovered list is computed, not claimed.
-->

# The cross-repo threat map

The validated use case proved the ontology loop on one committed
fixture corpus. This wave runs the same instrument across **five
real repos** — the program's own workspace (mitred), the directus-rs
data platform, theDAF, theSix, and economic-prv — and prices the
union through the healthcare-DC framing. Nothing was asserted in
prose that is not a cell read back from an artifact.

## One union, built from five cited fixtures

The surface-emitter wave committed five `mitred.interchange.v1`
fixtures (102 + 72 + 7 + 53 + 39 = 273 nodes, 191 + 30 edges), every
tactic/CWE row carrying a `basis` citation and every absence of
record recorded rather than invented. Their documented cross-repo
merge keys (`ext:thesix` → `crate:thesix`, `ext:daf-core` →
`crate:daf-core`) are what let one union graph exist: the
`tools/cross_corpus_union.py` builder merges the five in fixed order,
remaps the placeholder anchors onto their owning nodes and drops the
placeholders — **270 nodes, 221 edges**, every fan-in/fan-out inside
the contract's 12/10 bounds, the whole merge deterministic (two-run
byte equality asserted by the builder's selftest).

The scan-orchestrator wave committed the battery's per-target
ledgers — six `mitred.findings/v1` aggregates (the directus-rs target
is two boots, fork :8056 and engine :8057, reported as the union they
are): **19 observations**, 2 of them high-severity and
exploit-qualified (a real EXPLOITS anchor rides the union graph). Five
of the six committed per-target consumer proofs reproduce
byte-for-byte from the union rebuild; the sixth differs only in a
regenerated ledger's timestamp stamp, content-identical.

## The report, and the punchline

`mitred report attack-surface` renders the union against the
**full-bundle catalog** — 867 ATT&CK techniques / 149 D3FEND defenses
resolved from 12,921 published counter bindings (2,995 skips
recorded: offense-only 1,534, internal-counter 456,
technique-not-in-catalog 1,005; the M-id invariant held: 268
courses-of-action = 44 mitigations + 224 deprecated stubs). The
mapping is injective at that scale: one technique per surface, 597
techniques left recorded unmapped, never dropped.

![the five-repo heatmap — contract states per repo, values = mitred.heatmap.v1](charts/heat-cross-repo.svg)

The heatmap is the report's honesty in five rows:

| repo | surfaces | mean heat | 0.5 rows | 0.0 rows |
|---|---|---|---|---|
| directus-rs | 102 | 0.2941 | 60 | 42 |
| theDAF | 71 | 0.0000 | 0 | 71 |
| theSix | 7 | 0.0714 | 1 | 6 |
| economic-prv | 51 | 0.1275 | 13 | 38 |
| mitred-self | 39 | 0.1282 | 10 | 29 |

Corpus-wide: **84/270 surface techniques countered by ≥ 1 defense —
31.1% computed** — a computed figure, not a claim. **0
test-covered**: the battery's findings ride the booted instance URNs
(:8056/:8057/:8857), and no committed interchange row is one of
those instances, so no TESTED_BY edge resolves onto a code surface —
which is exactly the kind of gap the map exists to say out loud.
The coverage tables (`reports/cross-corpus/coverage-tables.md`, the
committed artifact) carry the uncovered list per repo itself,
and the worst stretch is theDAF: all 71
assigned techniques (T1584/T1585/T1586/T1587 …) sit at 0.00 with no
defense mapped — the C-ABI and TLS seams have no published D3FEND
counter that the mapping could resolve.

## The directus example, priced

The healthcare-DC framing applied to these surfaces is the risk-financial
rerun: `fixtures/econ/cross-corpus.toml` prices ten of-record rows —
the platform core (whose CWE list carries the battery's real types,
CWE-943/CWE-693), the `/mcp` tool lane, the flows op lane, the
ext-host capability seam, the deploy rails, the TLS edge, the C-ABI
lane, the theSix crypto face, the economic-prv data loader, and the
instrument's own evidence serve. Every CWE, technique and dependency
cites its committed source inline; the loss numbers are calibration
placeholders, disclosed as such. The schedule lands inside the same
NIS2 Art. 23(3) 720-hour window: total cost **156,073.58 EUR**
(cents-exact), and the deadline calendar carries the 24-hour early
warning and 72-hour notification clocks. Two-run byte equality,
asserted at the CLI boundary.

What the rerun does *not* claim: the defense→800-53 control
crosswalk rides the sample corpus (the econ module's embedded
catalog), so full-corpus-only techniques yield no control rows —
the report says none, the tables say why. That is the same honesty
rule everywhere else on this site: covered/covered-not/uncovered is
**counted**; everything else is recorded, never dressed up.
