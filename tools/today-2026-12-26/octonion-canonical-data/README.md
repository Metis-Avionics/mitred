# Octonion bases as canonicalisation for a unified data layer — 2026-12-26

Local design/prototype only. Nothing pushed, published or sent. Fixture data only.

## Plain verdict

**No for the canonical layer; interesting as a bounded interaction probe.**
An octonion basis does not canonicalise graph + vector + relational data,
and its one distinctive operation — multiplication — actively fights the
properties context management needs (order-independent merge, replay,
dedupe). The unified layer Leo already has is the right shape: medallion
gold canonical envelope → projections (Oxigraph RDF/SPARQL, HelixDB
graph/vector, Postgres L6 relational authority) under theSix L0–L6.
Canonicalisation there is schema + identity + provenance, not algebra.
If a hypercomplex flavour is wanted, Clifford (geometric) algebra is the
associative, graded alternative; octonions earn at most an experimental
7-facet coupling checksum lane, gated like every other external signal —
input, never verdict.

Tests: **10/10 passed, prototype-package scope** (Python stdlib,
zero-dependency; `python3 -m unittest discover tests`). Example:
`examples/example.py`, output `evidence/run.txt`.

## The maths, honestly

Octonions 𝕆 are the last normed division algebra (Hurwitz: ℝ, ℂ, ℍ, 𝕆):
8-dimensional, norm multiplicative `|ab| = |a||b|`, every non-zero element
invertible, no zero divisors. Price of the last doubling
(Cayley–Dickson): ℂ loses ordering, ℍ loses commutativity, **𝕆 loses
associativity**. What survives is *alternativity* — `(aa)b = a(ab)`,
`(ba)a = b(aa)` — and Moufang identities. All test-proven here, including
the explicit counterexample: `(e1·e2)·e4 = +e7` but `e1·(e2·e4) = −e7`,
associator norm 2.0. Inside the quaternion subalgebra e0–e3 everything is
associative; the failure needs the e4–e7 half.

Three consequences kill it as a canonicalisation basis:

1. **No canonical basis.** The automorphism group is G₂ (14-dimensional),
   acting transitively on unit imaginary octonions. So (a) any choice of
   which facet is e1 vs e7 is a convention, not canonical — 480 signed
   basis permutations even before continuous G₂ rotations; and (b) the
   genuine canonical form under G₂ is just `(Re, |Im|)` — test-proven to
   identify a graph-heavy record with a quality-heavy one. Canonical in
   the algebraic sense = information-destroying here.
2. **Merge is parenthesisation- and order-dependent.** If context merge
   is octonion product (the only operation that uses octonion structure),
   `(a·b)·c ≠ a·(b·c)` and `a·b ≠ b·a` — fixture records differ by 1.62
   in a coordinate purely from regrouping. That breaks replay/rewind
   determinism, CRDT-style convergence, dedupe and L5↔L6 reconciliation,
   all of which need merge to be a commutative/associative (or explicitly
   sequenced) operation. Recording parenthesisation in living.toml would
   make it *deterministic* but never *canonical*: two agents merging the
   same three gold records in different groupings hold different context
   with equal claim to correctness.
3. **8 coordinates cannot carry the data.** Graph topology, relational
   tuples/keys, embedding vectors (256-d in the model2vec lane),
   identity, tenant, lineage, timestamps: projecting to 8 facet scores
   collides distinct records (test-proven: host-a ≡ host-b). That is a
   feature vector, and addition of feature vectors — the only canonical
   merge available — is just ℝ⁸; the octonion product adds nothing the
   sum doesn't, except non-associativity. Calling ℝ⁸ slots "octonion
   bases" is labelling, not structure.

What octonions genuinely offer: the 7 imaginary units carry the Fano
plane — 7 triads, each unit on 3 lines (derived and test-proven here:
(1,2,3),(1,4,5),(1,6,7),(2,4,6),(2,5,7),(3,4,7),(3,5,6) up to sign).
That is a real, elegant encoding of *triadic interaction among 7 facets*:
which triples of {graph, vector, relational, temporal, provenance,
quality, authority} couple. As a hypergraph-coupling *probe* — e.g. an
associator-norm score flagging facet triples whose interaction is
order-sensitive — it is a legitimate research lane. It is not a storage
or identity layer, and norm-multiplicativity is not integrity protection
(not cryptographic; SHA-256 chain already does that job).

## Alternatives, compared on the properties that matter

| Candidate | Assoc. | Comm. | Canonical slots | Verdict for unified layer |
|---|---|---|---|---|
| ℝⁿ feature vector | ✓ (add) | ✓ | by schema | what facet scores already are |
| ℂ / ℍ | ✓ | ✗ (ℍ) | phase/rotation | no data-layer gain |
| **𝕆 octonion** | **✗** | ✗ | none (G₂) | probe only, above |
| Clifford Cl(p,q) | ✓ | ✗ | **grades 0..n** | best hypercomplex option |
| RDF/SPARQL + property graph + relations (current) | n/a | merge by identity | schema/IRI/PK | **the canonical layer** |

Clifford/geometric algebra deserves the note: Cl(3,0) is also
8-dimensional (blades by grade 0,1,2,3 — scalar, vector, bivector,
trivector), but associative (test-proven here), and grade is a genuine
canonical slot type: scalar = authority/confidence, grade-1 = vector
embedding direction, grade-2 = relational/graph pairwise interaction
(antisymmetric, like an oriented edge), grade-3 = triadic hyperedge.
That maps onto graph/vector/relational *shapes* far better than octonion
facets, and merge parenthesisation is free. Still a representation for
computation over context, not a replacement for identity/provenance —
and unproven to beat plain typed records + hybrid index, so adopt-don't-
build applies: prototype only if a measured ranking/coupling gain appears.

## Where it would sit, if built (theSix / medallion)

- **Canonical layer unchanged**: bronze immutable → silver canonical/
  deduped/quarantined → gold quality-gated envelope (tenant, entity,
  lineage, framework refs, completeness) → L6 Postgres authority (CP),
  L5 Oxigraph named-graph RDF + HelixDB graph/vector (AP labelled,
  rebuildable), L0–L2 focus working set. Context is better managed
  because identity, lineage and freshness are explicit — that is the
  unification, and it already exists in prototype.
- **Octonion/Clifford lane, if ever**: a derived L5 feature computed
  from gold facet scores, freshness-stamped, AP-labelled, never served
  as identity, never a verdict; associator/grade features feed hybrid
  ranking or coupling analysis only after a labelled-query benchmark
  (same bar as the model2vec lane: measured gain or it parks).
- Fail-closed rules carry over: tenant mismatch refuses, unmapped gold
  never report-ready, quarantine never silently dropped — an algebra
  feature must not launder any of those.

## Limits

- Prototype maths/fixture scope only; no Rust crate, no theSix/medallion
  wiring, no benchmark on real context corpora, no claim that facet
  scores are the right 7 facets.
- G₂ transitivity and Hurwitz cited as standard results, not re-proven;
  everything load-bearing for the verdict (non-associativity,
  alternativity, norm, Fano triads, canonical-form collapse, merge
  divergence, encoding collision, Cl(3,0) associativity) is test-proven
  in this pack.
- Sedenions (16-d) are worse: zero divisors, not a division algebra —
  not considered further.

## Recommendation

Park octonions as core; keep the medallion-gold + L5 projections design.
Optional January experiment, in order: (1) Clifford grade features vs
current hybrid ranking on the 65-query benchmark; (2) octonion
associator coupling probe on hypergraph facet triples. Either must beat
the incumbent on measured evidence or be discarded — scaffolded tools
are built or discarded.
