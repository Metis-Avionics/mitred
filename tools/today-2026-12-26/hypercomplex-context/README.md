# Hypercomplex canonical context — quaternion vs Clifford vs octonion vs plain — 2026-12-26

Local prototype only, nothing pushed. Python stdlib, zero-dependency.
Tests **8/8 passed, prototype-package scope**
(`python3 -m unittest discover tests`). Evidence `evidence/run.json`,
source `src/hypercomplex_context.py`.

## Plain verdict

**Build plain canonical; discard quaternion and octonion as context
encodings; Clifford does not earn its place on this evidence.**
Leo's previous quaternion version, now tested, loses three of seven
facets, collides records that differ only there, and its product merge
is order-sensitive. Octonion retrieval is literally plain cosine in
permuted coordinates — no gain — while its merge is the most
order-sensitive of all. Clifford Cl(3,0) with additive merge is
deterministic, but its grade-interaction features *hurt* fixture
ranking. The new thing worth trying was measured; it loses to schema.

## Measured comparison (fixture scope)

Same 7-facet gold records (graph, vector, relational, temporal,
provenance, quality, authority), identity always outside the encoding.

| Encoding | Merge spread, 3 records, all orders/groupings | Collisions, probe differing in temporal/provenance/quality | Hybrid fixture MRR / R@5 (60 docs, 12 queries) |
|---|---|---|---|
| **Plain canonical** (schema slots, max-merge) | **0.0** | 0 | **1.000 / 1.000** |
| Quaternion (authority, graph, vector, relational; product merge) | 3.117 | **2 of 3** | 0.743 / 0.917 |
| Clifford Cl(3,0), additive merge | **0.0** | 0 | 0.826 / 0.917 |
| Clifford Cl(3,0), product merge | 3.549 | 0 | 0.826 / 0.917 |
| Octonion (Re=authority, Im=facets, e7 pad; product merge) | 5.878 | 0 | 1.000 / 1.000 |

Reading the table honestly:

- **Merge determinism** is the canonical-layer requirement (replay,
  rewind, dedupe, L5↔L6 reconciliation). Only plain max-merge and
  Clifford addition are order/grouping invariant. Every product merge —
  quaternion (associative but non-commutative), Clifford product,
  octonion (neither) — gives different context for the same records
  merged in different orders. Spread magnitudes are unnormalised
  coordinates; the qualitative fact is zero vs non-zero, test-proven.
- **Quaternion collisions are structural**: 4 slots cannot hold 7
  facets, so temporal/provenance/quality differences vanish. That is
  presumably why the earlier version felt untested — it could not
  distinguish records a context layer must distinguish.
- **Octonion = plain for retrieval**: cosine over permuted facet
  coordinates with a zero pad is identical ranking. The algebra adds
  only merge non-determinism. Its one unique signal, associator norm
  (1.270 on the fixture trio), remains a possible triadic-coupling
  probe for mitred's hypergraph lane — input, never verdict, and it
  must beat plain coupling features on labelled data or be discarded.
- **Clifford grades distort**: pairwise/triad blade terms reweight
  similarity away from facet closeness and cost ~0.17 MRR here.
  Associativity saves its product grouping but not commutativity,
  and additive merge is just ℝ⁸ with extra steps.

## What gets built / discarded

- **Build (already the design)**: medallion gold canonical envelope —
  schema slots + identity hash + lineage — projected to Oxigraph /
  HelixDB L5 and Postgres L6, hybrid ranking over plain facet/vector
  lanes. This pack is evidence for that choice, not new machinery.
- **Discard**: quaternion context encoding; octonion canonicalisation;
  Clifford grade features for ranking (revisit only with a labelled
  benchmark where interaction terms are the relevance signal, e.g.
  real Rig query logs — fixture triad queries here did not rescue it).
- **Park as probe**: octonion associator norm as a coupling checksum,
  January experiment gated on beating incumbent coupling features.

## Limits

Fixture scope: 60 synthetic docs, 12 queries, lexical lane deliberately
uninformative so encodings separate; relevant item is a specific doc,
not a topic. This measures encoding behaviour, not real-corpus
relevance — the 65-query hybrid benchmark (held-out MRR 0.719) remains
the ranking bar any feature must clear on real labels. Facet choice is
assumed, not validated. No Rust, no theSix/medallion wiring, nothing
pushed.
