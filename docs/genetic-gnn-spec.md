# Genetic architecture evolution for the MITRED cybersecurity GNN — specification

Date: **2026-12-18**. Author: Tempo, for Leo (Metis Avionics).
Status: **specification before build. Nothing in this document is
implemented as a self-modifying GNN, and nothing here may be quoted as
landed capability.**

**Independent provenance (Leo, 2026-12-18 01:07):** this document was
written fresh and independently, from Leo's one-sentence description of his
idea only. Leo holds his own uncommitted research on a GA trim/grow/prune
GNN and will commit it later; the two documents are then to be **compared
and diffed**, and independence is the point. Nothing here guesses at,
reconstructs, or paraphrases Leo's version — where this spec settles a
question, it settles it on its own reasoning so the later diff is
meaningful. To make that diff mechanical, every substantive choice is
recorded in the decision log (§13) as: decision, rationale, alternatives
considered and rejected with reasons, and status — **settled** (this
document's position) or **open** (named question for Leo, §11). Fitness,
operators, growth/pruning criteria, stopping, determinism, and provenance
are each either settled in their section or explicitly left open there;
none is silently assumed.

## 0. Provenance and honesty label

Leo's context (2026-12-18 01:06): his initial, **uncommitted** GNN research
proposed a GNN that trims, grows and prunes itself through a genetic
algorithm — his words, "grossly underspecified". That research is held by
Leo and was **not** read for this document. This specification is written
fresh from that one-sentence description plus the committed design record in
`THELIGI-GNN.md` (sparse CSR GNN, degree cap 32, latent dim 8, GeLU,
matchgorithm Adam, splitmix64 seeding, recommendation-only authority,
promotion gate, cold-start honesty). Where this document settles a question,
it settles it as a proposal for Leo to overrule; §11 lists the questions only
Leo can close. No self-modifying GNN is invented here: evolution is an
offline, human-gated search over architecture descriptions, never a model
rewriting itself at inference time.

Companion proof crate: `crates/mitred-evolve/` — plain data, no sibling
dependencies, standalone workspace. It proves the small cases named in §10
(genome validity, operators, fitness arithmetic, deterministic replay,
refusals, provenance chain, stopping conditions). It contains no GNN, no
training, and no verdict type.

## 1. What evolves, and what never does

Evolves: the **architecture genome** (§3) — layer count, latent width,
degree cap, head count, activation, feature-group mask, edge-type mask.
A genome is a description of a model that *could* be trained; it is not a
model, carries no weights, and scores nothing by itself.

Never evolves, never negotiable by fitness:

- The hard rule from `THELIGI-GNN.md` §3.1: **the GNN proposes, evidence
  disposes.** An evolved architecture's outputs are candidates with priors.
  Evolution cannot mint verdicts, findings, severities, or evidence, and
  the evolve crate exports no type that could represent one.
- Authorised scope, prior clamping `[ε, 1−ε]`, no-suppression of the
  deterministic lane, and readout origin labelling. Fitness pressure must
  never be able to buy its way around a safety boundary, so those are not
  genes.
- The complexity hard cap (§3.3) and the minimum-evidence floors (§2.3).
  These are configuration with floors, not genes.

Evolution runs offline against a frozen dataset snapshot (§7). It does not
run during a scan, does not adapt to a target, and its output is a
*challenger architecture recommendation* that still has to pass the
promotion gate (§9) and a human decision.

## 2. Fitness

### 2.1 Source: settled verification outcomes only

Fitness is computed **only** from settled verification outcomes: candidates
the verification layer has disposed of as verified or refuted, each with the
probability the candidate carried *before* the verdict (the prior the
architecture under evaluation assigned, recorded pre-verdict). Inconclusive
outcomes are excluded from fitness and kept for calibration accounting,
matching `THELIGI-GNN.md` §3.4.

Explicitly forbidden as fitness inputs, fail-closed:

- **The GNN's own scores as ground truth.** A genome is never rewarded for
  agreeing with itself, with its parent, or with the incumbent. Self-score
  fitness is the classic way a genetic loop learns to flatter itself; the
  type boundary enforces this — fitness inputs are `SettledPrediction`
  values (probability + settled boolean outcome), and there is no API that
  accepts an unlabelled score.
- Synthetic-fixture outcomes for any promotion-relevant fitness. Synthetic
  landscapes exist in the proof crate to test the loop mechanics and are
  labelled `EvidenceKind::SyntheticFixture` end-to-end; a synthetic run
  cannot promote (§9) and its numbers may never be quoted as detection
  performance.
- Vuln-intel weak labels (KEV/NVD/OSV) as outcomes. They remain features
  and priors, per `THELIGI-GNN.md` §3.4; intel circularity would otherwise
  let the genome evolve toward predicting its own inputs.
- Outcomes whose features were snapshotted post-verdict (leakage,
  `THELIGI-GNN.md` §3.4). The dataset snapshot hash (§7) pins the
  pre-verdict feature state; fitness evidence carries that hash.

### 2.2 Components and scalarisation (multi-objective handling)

Fitness is multi-objective and the components are **always reported
separately**; the scalar below is for selection only and never replaces the
components in any readout, event, or promotion decision.

From `n` settled predictions at decision threshold 0.5 (`p ≥ 0.5` predicts
positive):

- Confusion counts TP/FP/TN/FN; precision, recall, and F1 (F1 = 0 when
  there are no predicted positives or no actual positives — defined, not
  NaN).
- Brier score: mean of `(p − outcome)²`, outcome ∈ {0, 1}. Lower is
  better; it punishes confident wrongness, which is exactly the failure
  mode a prior-assigning GNN must not evolve toward.
- Complexity units of the genome (§3.3).

Selection scalar (higher is better):

```
fitness = 0.5 · F1 + 0.5 · (1 − Brier) − λ · (complexity / complexity_cap)
```

with `λ = 0.05` by default. Rationale: F1 rewards finding real candidates
without flooding the probe queue; `1 − Brier` rewards calibrated priors,
which is what the Bayesian loop actually consumes; the complexity term is a
tie-breaker-scale pressure toward smaller architectures, deliberately too
small to trade a real F1/Brier gain for shrinkage. The Pareto front over
(max F1, min Brier, min complexity) is retained in the run report so a
scalarisation artefact is visible rather than hidden. Known weakness,
recorded: raw Brier rewards prevalence, so fitness values are comparable
only within one pinned snapshot — which is the only comparison evolution
ever makes (§7). A Brier-skill variant against the prevalence baseline is
an open question (§11), not silently adopted.

### 2.3 Minimum settled evidence — evolution refuses below it

Evolution is a stronger claim than one training run, so its evidence floor
is higher than the wide-CI guard (`flagged_below_20_updates`) in the theLiGI
spec:

- `min_settled` defaults to **100** settled outcomes and **cannot be
  configured below 20** (hard floor in code; a lower value is refused, not
  clamped silently).
- At least **10 verified and 10 refuted** outcomes must be present;
  a one-class "fitness" is meaningless and F1 degenerate.
- Below any floor, `run_evolution` returns a typed refusal
  (`InsufficientSettledEvidence`) before evaluating a single genome.
  There is no partial run, no "evolve anyway and label it", no cold-start
  exception. At today's corpus size (~10-row register, zero general
  verification outcomes per `THELIGI-GNN.md` §3.6) **evolution is closed**
  and this specification is the deliverable, exactly as intended.

Fitness arithmetic itself (components from a handful of predictions) is a
pure function usable for reporting, but any number computed below the floor
must be labelled with its `n` and may not drive selection or promotion.

## 3. Genome encoding

### 3.1 Genes and bounds

| Gene | Type / allowed values | Default | Bounds rationale |
|---|---|---|---|
| `layers` | integer 1–4 | 2 | PR #7 design is 2-layer; 1 is the ablation floor, 4 the oversmoothing ceiling at codegraph scale |
| `latent_width` | {4, 8, 16, 32, 64} | 8 | Spec default 8; powers of two keep parameter counts and head divisibility tractable |
| `degree_cap` | {4, 8, 16, 32, 64} | 32 | Spec cap 32; aggregation fan-in bound, also a memory-cap input |
| `heads` | {1, 2, 4, 8} | 1 | Attention-head count if/when heads exist; must divide `latent_width` |
| `activation` | `gelu` \| `relu` | `gelu` | The two activations the design record names (GeLU default, ReLU switchable); no others invented |
| `feature_mask` | 16-bit mask, non-empty | all 16 | One bit per feature group (§3.2); pruning features is a first-class operator |
| `edge_type_mask` | 12-bit mask, non-empty | all 12 | One bit per relation (§3.2); pruning relations is a first-class operator |

Fixed, not genes (changing any of these is a design decision, not
evolution): mean aggregation, f64 arithmetic, seeded He init, z-scored
features, Adam from matchgorithm, prior clamping, memory caps fail-closed.

### 3.2 Feature groups and edge types

Feature groups (bit order is part of the encoding version; reordering is a
breaking change): 0 type one-hot, 1 degree per relation, 2 fan-in/fan-out,
3 auth attributes, 4 CRUD verb mask, 5 field-sensitivity flags, 6 churn,
7 oracle/port diff, 8 vuln-intel, 9 framework coverage, 10 policy coverage,
11 role/principal structure, 12 dependency structure, 13 schema drift,
14 technique-mapping, 15 candidate-origin. Groups 10–15 split out signals
named in `THELIGI-GNN.md` §3.2 so pruning can remove them independently;
Leo may re-cut this list (§11) — what matters is that the list is versioned
and a mask bit never silently changes meaning.

Edge types (the 12 relations of `THELIGI-GNN.md` §3.2): `contains`,
`reads`, `writes`, `guards`, `grants`, `calls`, `imports`, `depends_on`,
`maps_to`, `weakness_of`, `known_vuln_in`, `differs_from`.

### 3.3 Complexity units and the hard cap

Deterministic integer estimate of parameter scale:

```
complexity = active_edge_types · (active_features · latent_width
                                  + (layers − 1) · latent_width²)
             + heads · latent_width
```

`complexity_cap` defaults to **65,536** units. The default genome costs
12 · (16·8 + 64) + 8 = 2,312 units; the maximal genome
(4 layers, width 64, all masks) costs 12 · (16·64 + 3·4096) + 512 =
160,256 and is therefore **unreachable** — the cap is a real constraint,
not decoration. The cap is hard: no operator, crossover, repair, or
promotion may produce or accept a genome above it (§4.3, §9). It exists so
"grow" cannot evolve a model the laptop profile and memory caps cannot
hold, and so complexity claims stay checkable arithmetic.

### 3.4 Validity and repair

`Genome::validate` is fail-closed: out-of-bounds layers, non-allowed
width/cap/heads, heads not dividing width, empty masks, mask bits beyond
the defined groups/relations, or complexity over cap are typed errors.

Repair is a separate, explicit, deterministic operation used after
crossover/mutation, and every repair is recorded in provenance (§8):

- Snap `latent_width`, `degree_cap`, `heads` to the nearest allowed value,
  ties toward the **smaller** value (complexity pressure wins ties).
- Clamp `layers` into 1–4.
- Clear undefined mask bits; an empty mask is repaired by restoring bit 0
  only (minimal, visible — never silently restoring the full mask).
- Reduce `heads` stepwise until it divides `latent_width`.
- If still over the complexity cap, trim `latent_width` stepwise; if even
  the minimal genome exceeds the cap, repair fails with a typed error
  rather than returning an over-cap genome.

Validation never repairs and repair never validates silently: callers see
both steps, and the event log records the operator that necessitated repair.

## 4. Operators

All operators are seeded (§7), pure functions of (genome(s), rng state,
config), and return typed errors instead of no-op clones when they cannot
apply — a silently unchanged child would corrupt lineage accounting.

### 4.1 Trim (shrink capacity)

Seeded choice among applicable moves: `latent_width` one allowed step down,
or `heads` one step down. Refused (`OperatorNotApplicable`) when both are
already minimal. Trim is the operator the complexity penalty selects for;
it is also applied by repair under cap pressure (§3.4).

### 4.2 Grow (add capacity)

Seeded choice among applicable moves: `layers` +1 (to max 4), or
`latent_width` one step up. **Grow that would exceed the complexity cap is
refused** (`ComplexityCapExceeded`), not trimmed back — the refusal is
evidence that the cap binds, and §6 uses it as a stopping signal. Grow is
never automatic: it happens only as a mutation/selection event inside a
run a human started, on evidence above the §2.3 floor.

### 4.3 Prune (remove inputs)

Seeded choice of one active feature bit or one active edge-type bit to
clear. Refused when it would empty a mask (the last feature group and last
relation are unprunable; a genome with no inputs is not a smaller model,
it is a broken one). Pruning is how evolution can discover that a feature
group or relation is noise — or leakage — and the provenance event names
the exact bit removed so the discovery is auditable.

### 4.4 Mutate and crossover

- **Mutate:** seeded choice of one gene to perturb: layers ±1, width/cap/
  heads one step either way, activation flip, or one mask bit flipped
  (subject to non-empty masks). Then repair (§3.4).
- **Crossover:** uniform per-gene inheritance from two parents (seeded coin
  per gene; masks inherit per-bit). Then repair. Crossover of a genome
  with itself is refused — it manufactures fake diversity.
- Selection: tournament of 3, seeded, ties broken by genome hash
  (lexicographic) then population index. Elitism: the single best genome
  survives unchanged each generation, so best fitness is monotone and
  plateau detection (§6) is well-defined.

Population 4–64, generations 1–200, mutation/crossover rates as integer
permille (0–1000) — integer rates keep the run free of float-config
ambiguity. All bounds validated fail-closed before generation 0.

### 4.5 Growth/pruning criteria (when each pressure applies)

There is no separate hand-written "grow if X, prune if Y" rule engine; that
would be the underspecified self-modification Leo flagged. Criteria are
exactly: (a) operators propose structural change, (b) fitness on settled
evidence (§2) plus the complexity penalty disposes, (c) the hard cap and
mask floors bound the space, (d) the promotion gate (§9) decides whether
any of it matters. A grow that does not pay for itself in F1/Brier on
settled outcomes is selected against; a prune that removes signal likewise.
Any future directed-growth heuristic (e.g. grow on plateau) is an open
question for Leo (§11), not assumed here.

## 5. The evolution loop

One run = one pinned dataset snapshot hash, one seed, one config, one
initial population (seeded around a stated incumbent/default genome).
Each generation: evaluate every genome in population-index order against
the same settled evidence; record fitness components; select, crossover,
mutate; emit provenance events for every structural change (§8). The run
report contains the full config, seed, snapshot hash, per-generation best
components, the Pareto front, the final population, the event chain head
hash, and the stopping reason. The report's output is a **challenger
recommendation** (best genome + its evidence), never an installed model.

## 6. Stopping conditions

A run stops at the first of:

1. **Generation limit** — configured `max_generations` reached.
2. **Fitness plateau** — best fitness improves by less than `plateau_epsilon`
   (default 1e-4) for `plateau_patience` (default 5) consecutive
   generations. Elitism makes "best" monotone, so this is exact.
3. **Complexity cap** — the best genome sits at the cap and grow pressure
   is being refused; further generations can only reshuffle at the ceiling.
   (Proof crate triggers the simplified form: best complexity ≥ cap.)
4. **Settled-evidence exhaustion** — two forms, both fail-closed:
   - *Within a run:* if the evidence snapshot hash or settled count changes
     mid-run, the run aborts (`EvidenceChanged`). Fitness comparisons
     across different evidence are invalid; there is no "continue and note
     it".
   - *Across runs:* re-running evolution on the same snapshot as the
     previous run is refused unless at least `min_new_settled` (default 25)
     new settled outcomes have arrived. Evolving twice on identical
     evidence manufactures novelty from RNG noise; new evidence is the
     only legitimate reason to re-evolve.

## 7. Determinism and reproducibility

- **RNG:** splitmix64 only, seeded from the run seed, one stream consumed
  in a fixed order (initial population, then per-generation selection,
  crossover, mutation, operator choices). Same seed + same snapshot + same
  config ⇒ byte-identical run report. The proof crate tests this by
  serialising two runs and comparing bytes.
- **Ordered evaluation:** population-index order, fixed f64 accumulation
  order in Brier; no parallelism in the loop (the model is KB-scale;
  Rayon ordered collection remains available to training, not needed here).
- **Dataset snapshot hash pinned per run:** SHA-256 of the canonical
  settled-evidence serialisation, recorded in the config, every provenance
  event, and the report; checked on every evaluation (§6.4).
- **Genome hash:** SHA-256 of the canonical encoding
  `mitred-evolve/genome/v1|layers|width|degree_cap|heads|activation|feature_mask|edge_mask`.
  Encoding version bumps on any gene/bit-meaning change.
- **Replay:** a run is replayable from (seed, config, snapshot hash,
  initial genome) alone; replay must reproduce the event chain head hash
  or the run's evidence is considered broken, fail-closed.

## 8. Architecture-change provenance (knowledge graph)

Every structural change is an event, hash-linked into a chain, and emitted
as quads in the named graph **`urn:mitred:graph:gnn`**:

- Event fields: sequence number, generation, operator
  (`trim|grow|prune|mutate|crossover|repair|initial|elite`), parent genome
  hash(es), child genome hash, fitness evidence (components + settled
  count + dataset snapshot hash), previous event hash, event hash
  (SHA-256 over the canonical event serialisation including the previous
  hash — tampering with any earlier event breaks every later hash).
- Quad emission (N-Quads, deterministic order): subject
  `urn:mitred:gnn:genome:<child_hash>`, predicates under
  `urn:mitred:gnn:` — `derivedFrom` (parent hash), `viaOperator`,
  `inGeneration`, `datasetSnapshot`, `settledCount`, `fitness`, `f1`,
  `brier`, `complexity`, `eventHash`, `previousEventHash` — all in graph
  `urn:mitred:graph:gnn`, consistent with the live-graph design (named
  graphs per source, hash-chained event log).
- The chain is the audit trail for "why does this architecture exist":
  any promoted genome can be walked back to the incumbent/default through
  named operators and the exact evidence each step was judged on. A genome
  with no chain is not promotable (§9).

## 9. Promotion gate

Evolution proposes; the gate and a human dispose. **No auto-promotion,
ever** — the loop has no code path that installs a model, matching
`recommendation_only = true, automatic_publish = false`.

- Challenger and incumbent are evaluated on **held-out** settled outcomes:
  a snapshot whose hash differs from the evolution snapshot (same-hash is
  refused — that would be grading on the training set), meeting the same
  evidence floors as §2.3 (min settled, both classes present), synthetic
  evidence refused outright.
- Promotion-eligible iff, on held-out evidence: challenger fitness exceeds
  incumbent fitness by at least `promotion_margin` (default 0.01), **and**
  challenger Brier is not worse than incumbent by more than 0.005 (a
  fitness win bought with worse calibration is refused — the Bayesian loop
  eats the priors), **and** challenger complexity ≤ cap, **and** the
  challenger's provenance chain verifies.
- The gate returns a recommendation (`PromoteEligible` / `RetainIncumbent`
  / `Refused(reason)`). Applying it requires a recorded human approval
  naming the challenger hash; approval for a different hash is refused.
- **Rollback:** the registry retains the previous incumbent genome hash;
  rollback restores it and records the event in `urn:mitred:graph:gnn`.
  Rollback needs no fitness argument — reverting to a known architecture
  is always permitted by a human.

## 10. Safety invariants (summary, all enforced in the proof crate)

1. GNN proposes, evidence disposes — inherited, not weakened by evolution.
2. An evolved model cannot mint verdicts: no verdict/finding type exists
   in the evolve crate; outputs are architecture recommendations.
3. Fitness from settled verification outcomes only; never GNN self-score,
   never synthetic for promotion, never intel weak labels as outcomes.
4. Minimum settled evidence floors; evolution refuses below them.
5. Complexity hard cap on every genome, operator, and promotion.
6. Snapshot hash pinned per run; evidence change aborts; re-evolution
   needs new evidence.
7. Deterministic seeded replay, byte-identical; hash-linked provenance
   for every structural change in `urn:mitred:graph:gnn`.
8. No auto-promotion; held-out gate + recorded human approval; rollback
   always available.
9. Fail-closed everywhere: invalid genome, inapplicable operator,
   over-cap grow, empty mask, self-crossover, insufficient evidence —
   typed refusals, never silent clones or clamps.
10. No accuracy claim: until fitness is measured on held-out real
    verification outcomes with `n` attached, every number from this
    programme is synthetic-fixture arithmetic and labelled as such.

## 11. Open questions for Leo

1. **Your uncommitted research:** does it settle any of this differently —
   especially fitness definition, gene set, or operator semantics? This
   spec was written without it, by design; where it disagrees, yours wins
   and this document gets amended, not defended.
2. **Evidence floors:** `min_settled = 100` (floor 20), ≥10 per class,
   `min_new_settled = 25`, held-out same floors — right orders of
   magnitude, or do you want evolution gated harder (e.g. hundreds, ≥2
   targets, mirroring the supervised-head gate in `THELIGI-GNN.md` §3.6)?
3. **Fitness scalarisation:** 0.5·F1 + 0.5·(1−Brier) − 0.05·complexity
   fraction — or Brier skill vs prevalence baseline, log-loss instead of
   Brier, precision@probe-budget instead of F1? Weights are policy; they
   decide what evolution *wants*.
4. **Gene set:** heads as a gene before an attention variant exists —
   keep (forward-compatible encoding) or drop until real? Aggregation
   (mean/max/sum), dropout, learning rate, epoch budget as genes, or
   firmly fixed? Feature-group cut (§3.2) as proposed?
5. **Bounds and cap:** layers ≤4, width ≤64, complexity cap 65,536 —
   sized to the laptop profile, or do you want the cap tied to measured
   memory/param bytes once the encoder exists?
6. **Directed growth:** pure selection pressure as specified, or do you
   want plateau-triggered grow / complexity-triggered prune heuristics
   from the original research? (Not assumed here.)
7. **Promotion margin:** fitness +0.01 with Brier guard 0.005 — or a
   statistical test (paired bootstrap on held-out) once `n` supports it?
8. **Where evolution lives:** this standalone crate graduating into the
   workspace beside `mitred-gnn`, or folded into it? And who/what runs it
   — manual invocation only, or mitred-watch scheduling a *proposal* run
   when new settled evidence crosses the threshold (still no auto-promote)?

## 12. Closures

- **Self-modifying / self-trimming-growing-pruning GNN as running code:
  absent.** No such implementation exists in any committed tree inspected
  for `THELIGI-GNN.md`; Leo's research is uncommitted and unread here.
  This document specifies the idea; it does not claim it.
- **Evolution on real evidence: closed** until settled verification
  outcomes exist above the §2.3 floors. Today's corpus cannot support it
  and no number in the proof crate is a detection result.
- **Weight inheritance across structural change** (e.g. widening a trained
  layer without retraining): not specified, closed. Genomes are
  architecture descriptions; a challenger is trained from seeded init like
  any model until Leo specifies otherwise.
- **GPU / nondeterministic evaluation:** closed, inherited from
  `THELIGI-GNN.md` §3.5.
- **Auto-promotion / auto-publication:** closed permanently, not deferred.

## 13. Decision log (for diffing against Leo's research)

Each decision: what was settled, why, what was rejected and why, and
whether it is settled or open. Section references point at the full text.

| # | Decision (settled unless marked open) | Rationale | Alternatives considered and rejected |
|---|---|---|---|
| D1 | Evolution searches **architecture descriptions offline**; no model rewrites itself at inference time (§1) | A self-modifying model at scan time is unauditable and breaks determinism/replay; offline search keeps every change an event | Online/self-modifying GNN (rejected: unproven, unreplayable, contradicts fail-closed); no evolution at all (rejected: Leo asked for the spec; architecture search is legitimate once evidence exists) |
| D2 | Fitness **only from settled verification outcomes** with pre-verdict probabilities; GNN self-score, synthetic, and intel weak labels forbidden as promotion fitness (§2.1) | Only ground truth we mint; self-score fitness teaches flattery; intel circularity predicts its own inputs | Structural-autoencoder loss as fitness (rejected as *promotion* fitness: unsupervised, rewards reconstructing the graph incl. its bugs; may still pretrain); synthetic-fixture fitness (rejected for promotion: not the real distribution; retained labelled for loop mechanics); KEV/NVD labels (rejected: weak labels about dependencies, not our code) |
| D3 | Multi-objective components (F1, Brier, complexity) always reported; selection scalar `0.5·F1 + 0.5·(1−Brier) − 0.05·complexity/cap`; Pareto front retained (§2.2) | F1 = queue quality, Brier = prior calibration the Bayesian loop consumes, small complexity pressure; scalar alone would hide trade-offs | Pure Pareto/NSGA-II selection (rejected for v1: more machinery, harder replay/audit at our scale; front still reported); accuracy (rejected: prevalence-dominated); log-loss instead of Brier (**open**, §11.3 — harsher on confident error, less interpretable); precision@probe-budget instead of F1 (**open**, §11.3); Brier skill vs prevalence baseline (**open**, §11.3) |
| D4 | Evidence floors: `min_settled = 100` default, hard floor 20, ≥10 per class; evolution refuses below (§2.3) | Evolution is a stronger claim than one training run; one-class fitness is degenerate; floors must not be configurable away | No floor / evolve-and-label (rejected: manufactures architecture claims from noise at today's ~10-row corpus); floor at exactly 20 default (rejected as default, kept as hard floor: matches wide-CI guard but thin for selection over generations); hundreds + ≥2 targets (**open**, §11.2) |
| D5 | Genome = layers 1–4, width {4,8,16,32,64}, degree cap {4,…,64}, heads {1,2,4,8} dividing width, activation {gelu, relu}, 16-bit feature mask, 12-bit edge-type mask (§3) | Bounds from the committed design record (2-layer, latent 8, cap 32, GeLU/ReLU); powers of two keep params/head-divisibility tractable; masks make prune first-class | Continuous/unbounded genes (rejected: un-auditable space, cap arithmetic breaks); weight-level genes / NEAT-style topology genomes (rejected: weight inheritance unspecified and closed, §12; topology beyond masks is a different research claim); learning-rate/epoch/dropout/aggregation genes (**open**, §11.4 — fixed for now); heads gene before attention exists (**open**, §11.4 — kept for encoding stability) |
| D6 | Complexity units `edges·(features·width + (layers−1)·width²) + heads·width`, hard cap 65,536 (§3.3) | Checkable integer arithmetic; maximal genome (160,256) unreachable so cap binds; ties grow to laptop/memory profile | No cap, penalty only (rejected: penalty can be outbid by fitness; memory caps need a hard bound); measured param bytes as units (**open**, §11.5 — once encoder exists); cap as gene (rejected: safety bound must not evolve) |
| D7 | Trim/grow/prune as distinct named operators + mutate + uniform crossover; inapplicable operator = typed refusal, never silent clone; grow over cap refused, not trimmed back (§4) | Leo's trim/grow/prune vocabulary preserved as auditable events; refusals are evidence (cap binding, mask floor) and feed stopping | Single generic mutate only (rejected: loses the trim/grow/prune semantics and provenance granularity); silent no-op children (rejected: corrupts lineage); grow-then-repair-to-cap (rejected: hides cap pressure) |
| D8 | Growth/pruning criteria = selection pressure only; no hand-written grow-if/prune-if rule engine (§4.5) | A directed rule engine is exactly the underspecified self-modification being specified away; fitness on settled evidence disposes | Plateau-triggered grow / complexity-triggered prune heuristics (**open**, §11.6 — may exist in Leo's research; not assumed); scheduled grow-then-prune cycles (rejected: no evidence basis) |
| D9 | Repair explicit and recorded: snap ties-to-smaller, clamp layers, clear undefined bits, empty mask → bit 0 only, heads reduced to divide width, width trimmed under cap, fail if minimal genome over cap (§3.4) | Deterministic, complexity-biased, visible in provenance; validation and repair never conflated | Reject-invalid-children instead of repair (rejected: crossover of valid parents routinely needs repair, e.g. heads∤width; rejection wastes evaluations and biases search); restore-full-mask repair (rejected: silently undoes pruning) |
| D10 | Stopping: generation limit, fitness plateau (ε=1e-4, patience 5), complexity cap, evidence exhaustion — mid-run snapshot change aborts; re-run on same snapshot needs ≥25 new settled (§6) | Each stop is exact under elitism/ordered evaluation; re-evolving on identical evidence manufactures novelty from RNG noise | Time/wall-clock budget (rejected: nondeterministic); fitness-target stop (rejected: no defensible target before real data); continue-on-evidence-change with a note (rejected: cross-evidence fitness comparisons invalid) |
| D11 | Determinism: splitmix64 single stream, ordered evaluation, integer permille rates, snapshot hash pinned per run, genome/event canonical encodings versioned, byte-identical replay (§7) | House discipline; replay is the audit mechanism | `rand`/thread RNG (rejected: extra dependency, stream discipline weaker); parallel evaluation (rejected for the loop: KB-scale, ordering risk for no gain); float mutation rates (rejected: config ambiguity) |
| D12 | Provenance: hash-linked event chain, every structural change an event + quads in `urn:mitred:graph:gnn` with parent hash, operator, fitness evidence (§8) | "Why does this architecture exist" must be walkable to the incumbent on named evidence; matches live-graph named-graph design | Log-file-only provenance (rejected: not queryable in the knowledge graph, not hash-linked); recording only promoted genomes (rejected: selection history is the evidence) |
| D13 | Promotion: held-out settled snapshot ≠ evolution snapshot, same floors, fitness margin 0.01 + Brier guard 0.005 + cap + verified chain; recommendation only, recorded human approval, rollback always available (§9) | No auto-promotion is inherited policy; Brier guard stops calibration regressions buying fitness | Auto-promote on margin (rejected permanently, §12); same-snapshot promotion (rejected: grading on the training set); statistical test instead of fixed margin (**open**, §11.7 — paired bootstrap once n supports it) |
| D14 | Safety invariants are not genes: scope, prior clamping, no-suppression, origin labelling, cap, floors (§1, §10) | Fitness pressure must never buy its way around a safety boundary | Evolvable ε/clamp or exploration slice (rejected: safety parameters under selection pressure is how guardrails erode) |
| D15 | Proof crate standalone, plain data, no sibling deps, synthetic landscape labelled end-to-end (§10) | Disjoint scope while other workstreams land; synthetic numbers must never read as detection performance | Building into `mitred-gnn` now (**open**, §11.8 — graduation decision for Leo); real-data evolution now (rejected/closed: corpus cannot support it, §12) |
