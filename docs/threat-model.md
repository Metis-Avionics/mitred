# Threat model — how mitred maps attack and defence

## Frameworks

- **MITRE ATT&CK** — adversary tactics and techniques (the attack
  side). Enterprise domain is the default.
- **MITRE D3FEND** — defensive countermeasures (the defence side),
  linked to ATT&CK techniques through the ontology's inference output.
- **CAPEC** — attack patterns, linking techniques to weaknesses.
- **CWE** — software weaknesses, linking patterns to code.

The four together give one graph: technique → pattern → weakness →
countermeasure, with code components, DB schema elements, and tests
attached. See docs/sources.md for the pinned dataset versions.

## Honest limits

- D3FEND covers only ~40% of ATT&CK techniques (about 369 of 918).
  Uncovered techniques are expected, not a failure of the run.
- ATT&CK does not enumerate every technique.
- Coverage does not guarantee defensive coverage.
- The gate is therefore: **every technique in *our* attack surface is
  mapped and either covered by a test/countermeasure or explicitly
  recorded as uncovered with a reason** — not "100% of ATT&CK covered".

## Attack surface

Every entry point of the analysed system is enumerated and mapped:
HTTP routes (including auth routes), FFI C ABI, CLI, cache backends,
messaging, Rig/agent tool calls, auth flows, network backends. An
entry point with no mapping is a finding, not a pass.

## Heat mapping

Coverage is computed from the graph and rendered as ATT&CK Navigator
layers plus per-CWE and per-component heatmaps: covered-by-test /
mitigated-by-implemented-countermeasure / uncovered. Numbers are
counted, not asserted.

## Status

Scaffold — the mapping method is defined here; the data and the
heatmaps come from the PoC (`~/workspace/metis/threat-graph/`).
