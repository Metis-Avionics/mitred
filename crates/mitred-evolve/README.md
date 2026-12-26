# mitred-evolve

Genetic architecture evolution for the MITRED cybersecurity GNN —
**specification proof crate**, not a self-modifying GNN.

Leo's initial uncommitted GNN research (2026-12-18) proposed a GNN that
trims, grows and prunes itself through a genetic algorithm, in his words
"grossly underspecified". The fresh, independent specification is
`docs/genetic-gnn-spec.md` (dated 2026-12-18, written for later diffing
against Leo's own research when he commits it). This crate proves its
small cases:

- `Genome` with bounds validation, deterministic repair, complexity units
  and a hard cap, canonical hash;
- operators `trim` / `grow` / `prune` / `mutate` / `crossover`, seeded
  (splitmix64) and fail-closed;
- fitness from settled verification outcomes only (confusion counts, F1,
  Brier, complexity penalty) with hand-computed tests;
- evolution loop on a labelled synthetic landscape, byte-identical replay,
  refusal below the settled-evidence floor, all four stopping conditions;
- hash-linked provenance event chain with quad emission into
  `urn:mitred:graph:gnn`;
- promotion gate: held-out settled evidence, margin + Brier guard, no
  auto-promotion, recorded human approval, rollback.

No GNN, no training, no verdict type: the GNN proposes, evidence disposes,
and an evolved architecture cannot mint verdicts. Evolution on real
evidence is closed until settled verification outcomes exist above the
spec's floors; every number in this crate's tests is synthetic-fixture
arithmetic.

Standalone non-member crate (own `[workspace]`), plain data, no sibling
dependencies:

```sh
cargo test --manifest-path crates/mitred-evolve/Cargo.toml
```
