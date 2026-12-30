# seven — state propagation / degraded-mode model costs

Status: **OWED in full.** seven has no local clone (GitHub is
frontier), no code surface was available to any lane, and its
contribution to the catalogue is an operating model, not a library.
No numbers are fabricated for it.

What exists as evidence today is the model's *application* inside
the GNC host demo (reversal demo pack, host scope): during a
primary-link outage window the mesh backup carried telemetry
(labelled degraded / non-authoritative) and a safety-critical
command arriving over the mesh was refused — behaviour, not a
performance measurement.

## OWED — exact commands (once cloned)

From `~/workspace/metis/finish/scalability-all-repos-2026-12-30/lane-c-rest`:

- `cargo bench -p seven-core` (in the seven clone)
- Replay-throughput harness — **none exists in tree at head; to be
  authored**: state-update propagation across N simulated edge
  nodes at degraded-link rates, reporting updates/s and staleness
  (freshness lag) percentiles — the two quantities seven's model
  actually trades in.
- Canonical codec fuzz target (natural pair to its existing codec
  bench): `cargo fuzz run codec` after `cargo install cargo-fuzz`
  (nightly).

Until a clone exists, every seven performance quantity — propagation
cost, degraded-mode convergence time, conflict-resolution cost —
is UNMEASURED, and the catalogue says so rather than estimating.
