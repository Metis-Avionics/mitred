# Round five lane B — monomorphised domains + parallelisable components (2026-12-19)

Leo directed 2026-12-19 03:41 GMT. Branch
`round5/lane-b-monomorph-parallel-2026-12-19` off
`hypergraph/coupling-stress-2026-12-19` (`ad0548c`), own worktree
`mitred-r5-lane-b`. Directus trees read-only (lane A owns fix work).
Nothing pushed/merged/published.

## Plain English first

Two questions. (1) Which parts of the stack can safely run in
parallel — same answer, bit for bit, just faster — and which are
serial by nature? (2) The six code families from round three were
candidate "monomorphisation domains" (specialise the hub, share
the shells): would replacing dynamic dispatch (`dyn Trait`) with
compile-time generics measurably help?

Answers: the parallel wins that matter were already taken
(Monte Carlo, hypergraph extraction); I took one more cheap one
(hypergraph scoring) and proved the output is bit-identical.
Everything else parallelisable is either too small to matter at
current scale or I/O-bound, and the load-bearing hub is serial
by nature — parallelising it is a correctness risk, not a speedup.
On monomorphisation: **the domain hypothesis is refuted as an
optimisation lever for directus-rs.** The hub modules contain
essentially no polymorphism to specialise; the `dyn` sites live
in heterogeneous registries and async service boundaries where
generics cannot apply, and measured dispatch cost is ~0–2 ns per
call against microsecond-to-millisecond boundary work. I
implemented the polymorphic-function hyperedge anyway — as a
coupling/monomorphization-cost *measurement* fact, excluded from
the pre-registered scores — and its first run corrected the
round-three grep counts materially.

## 1. Parallelisable components inventory

Fan-in/fan-out context (round three, directus-rs 178 modules,
k=6): hub cluster 5 modules (collections H3=401, query engine
212), security 18, working 58, quiet 85, shells 7+5. The hub is
state (schema registry re-seal — round four's state variable);
shells have no work to parallelise; the working cluster is
per-request async already.

### Already parallel (verified in source)

| Component | Mechanism | Determinism |
|---|---|---|
| mitred-mc batches | Rayon, ordered reduction | bit-identical serial/parallel (tested in crate) |
| mitred-analysis extraction | Rayon `par_iter().collect()` over path-sorted files | ordered collection; hash-identical 1 vs 4 threads (below) |
| mitred-analysis scoring | **new this lane**: membership index + Rayon ordered collect | bit-identical to previous serial scan (hash below) |
| directus xtest loadgen | Rayon scope inside `spawn_blocking`, chunk sort + stable k-way merge; `lint-rayon` gate enforces rayon never inside async except that boundary | stable merge |
| directus api/db/flows | Tokio async (I/O concurrency, not CPU parallelism) | n/a |
| economic-prv prv-cli | Rayon convergence harness (outside this tree, 0 tests) | unverified here |

### Parallelisable with determinism preserved — not built, with reasons

| Component | Shape | Why not now |
|---|---|---|
| mitred-intel parsers (KEV/NVD/OSV/ExploitDB) | per-record parse, ordered collect | no Rayon dep in crate; feed sizes unmeasured — adding a dep for an unmeasured win violates dont-build-if-not-worth-it. Spec: parallelise per-record when a feed parse exceeds ~100 ms. |
| mitred-ingest loaders (ATT&CK/D3FEND/CAPEC/CWE/ATLAS) | 5 independent loaders, ordered merge into BTree catalog | loads are one-shot startup; unmeasured. Same spec trigger. |
| mitred-matchgorithm k-means assignment / GBDT stump scan | per-point / per-feature; centroid & residual sums need chunked ordered reduction to stay bit-identical | n=178 points in the only current use; benefit nil at this scale. Discard until n ≳ 10⁵. |
| mitred-gnn node scoring | per-node embedding/score | proposals only, synthetic scale. Discard. |
| mitred-economics Greeks bump-revalue, scenario sweeps | per-bump/per-scenario independent | closed-form BSM is cheap; MC already parallel covers the expensive path. Discard. |
| mitred-proof Merkle leaf hashing | per-artifact hash, ordered pairwise reduction | artifact counts small today. Spec trigger: ≳10⁴ artifacts/report. |
| mitred-scanners/native checks | per-tool/per-route | I/O-bound (loopback/subprocess); concurrency, not Rayon. Already lane-shaped. |
| mitred-pdf page render | per-page independent, serial xref assembly | render is cheap vs MC/report inputs; byte-identity risk for nil gain. Discard. |
| mitred-eval/complexity/calibrate scoring | per-case/per-hypothesis | small n. Discard. |
| mitred-evolve population fitness | per-individual | GA closed below evidence floor — do not build around the gate. |

### Serial by nature (parallelising = correctness risk)

Schema registry re-seal and DB single-writer (the hub; round
four state variable), hash-chained event log (mitred-live),
Merkle root reduction order, AC schedule recursion, EKF
sequential update, GBDT stage sequence, k-means iteration
sequence, flow chain execution semantics, ext-host bridge
ordering/policy gate, auth session state, report schema/QCA
validation. Fan-in hubs belong here: high fan-in means many
dependents on one serialised state transition — that is the
blast radius, and it is not a thread pool away from safe.

### Measurement: hypergraph scoring (the one cheap win taken)

Previous scoring was serial O(modules × edges × `contains`).
Now: membership index built once + Rayon ordered collect; float
addition order per module unchanged (edge indices ascending =
original iteration order).

Bit-identity (scope: `parallel_bench`, release, FNV-1a hash of
JSON scores+hyperedges, directus-rs/crates, 177 modules, 1207
hyperedges): hash `61520d3de1326466` **before and after** the
change, at RAYON_NUM_THREADS=1 and 4. Scores are bit-identical,
not approximately equal.

Timing (same scope; shared cell 1.5 CPU quota, other lanes
running — treat as noisy, min-of-9-reps): before, 1 thread min
0.332 s / 4 threads min 0.394 s; after, 1 thread min 0.322–0.336 s
/ 4 threads min 0.216–0.316 s across three invocations. Honest
read: at 177 modules extraction (syn parsing) dominates, the
parallel ceiling on a 1.5-CPU cell is low, and the scoring win
is asymptotic (linear vs quadratic in modules×edges) rather
than a headline speedup today. It is kept because it removes
the quadratic term before tree size makes it the bottleneck,
at zero output change. Mitred tree (202 modules): min 0.408 s
→ 0.395 s (1 thread), 0.333 s → 0.291 s (4 threads); hash
changed because the source tree itself changed (this lane's
code), edges 1386 → 1387.

Discarded measurement: first monomorphisation micro-benchmark
reported 0.00 ns/call for generic dispatch — compiler
const-evaluated the loop. Invalid, discarded, rerun with
runtime seed + dependent accumulator (below).

## 2. Monomorphised domains

### AST-accurate polymorphism counts (new `poly_profile` example)

Round-three grep counts were wrong in an instructive way:
`impl Trait` grep (289) mostly counted impl blocks.

| Tree | modules | generic fn defs | generic type defs | `impl Trait` sites | `dyn Trait` sites | polymorphic edges |
|---|---|---|---|---|---|---|
| directus-rs/crates | 177 | 34 | 16 | 53 | 103 | 14 |
| mitred/crates | 203 | 61 | 13 | 44 | 13 | 17 |

Directus `dyn` concentration: flows/src/ops/mod.rs 12,
db/src/engine.rs 10, ext-host/src/engine.rs 10,
flows/src/engine.rs 9 — heterogeneous registries
(`Arc<dyn FlowOperation>`, `Arc<dyn BridgeExecutor>`,
`Arc<dyn DataAccess>`, `Arc<dyn LogSink>`, `Box<dyn ToDbValue>`),
async service boundaries. The round-three hub/working/security
headline modules (collections.rs, query/engine.rs, items.rs,
permissions.rs, login.rs, bridge.rs) have **zero** `dyn` sites
and zero generic fn defs. Shells (web pages, lib stubs) have
nothing to share. So "hub specialise, shells share" has no
material to act on: the hub is already monomorphic concrete
code, and the polymorphism that exists is exactly where
heterogeneity is the point (plugin/op registries, extension
bridge) — generics cannot replace a runtime registry; only
enum dispatch could, at the cost of closing the registry.

### Bounded experiment (`mono_dispatch_bench` example, release, best-of-5)

| Dispatch | trivial op | heavy op (~200 hash rounds, ~1 µs) |
|---|---|---|
| generic monomorphised | 2.33 ns/call | 1024 ns/call |
| `&dyn Op` / `Arc<dyn Op>` | 2.28 / 2.34 ns/call | 856 ns/call (noise; ≤ generic) |
| registry `Arc<dyn>` ×16 | 4.16 ns/call | 977 ns/call |
| registry enum ×16 | 3.69 ns/call | 986 ns/call |

Dispatch cost is ~0 ns single-target (predicted vtable call,
latency-bound chain) and ~1.8 ns in a 16-way heterogeneous
registry; enum dispatch recovers ~0.5 ns of that on a trivial
op and nothing measurable on a ~1 µs op. Directus boundaries
do JSON, DB, JS-engine or HTTP work per call — dispatch is
four-plus orders of magnitude below the work. Compile/binary
bloat side: 16 instantiations of a 60-round generic body vs one
`dyn` version: +18,224 bytes (+0.85%, ICF folds identical
bodies), compile 8.82 s vs 8.32 s (within contention noise).
Monomorphisation is neither a measurable win nor a measurable
bloat risk at this scale — it is simply not the lever. The
lever the hypergraph actually found is state accumulation in
the hub (rounds three/four), which is serial-by-nature above.

Verdict: **specified-not-implemented** for any dyn→generic
conversion in directus (read-only here anyway) and mitred
(13 dyn sites, mostly this lane's own bench + scanners adapter
table). No conversion justified by measurement.

### Polymorphic-function hyperedge: implemented

`HyperedgeKind::PolymorphicFunction` in mitred-analysis:
definers + callers of the same generic fn name (type/const
params or `impl Trait` args; lifetimes alone don't
monomorphise and don't count), ≥2 modules with ≥1 external
caller. Stored in `Hypergraph::polymorphic_edges`, **excluded
from pre-registered H2/H3 scores** — folding it into a formula
needs a new pre-registered revision. Per-module
`ModulePolymorphism` profile (generic fn/type defs, impl/dyn
sites, polymorphic fn names) rides along, path-sorted,
serde-defaulted for old JSON.

First-run honesty: bare-name matching produces mega-edges
(`new` joins 131 directus modules, `get` 79) — the same
generic-name inflation H3's qualified resolution fixed for
coupling. The tail is meaningful (`execute` 12, `dispatch` 10,
`register` 5 in directus) but the head is noise. Recorded
limitation: qualified-name resolution (or a pre-registered
stoplist) is required before any formula use; not silently
filtered here.

Tests: mitred-analysis 20 passed / 0 failed, crate scope
(19 before +1 polymorphic-edge/profile test: definers+callers
joined, local-only generic excluded, dyn/impl counts,
lifetime-only excluded, scored hyperedges contain no
PolymorphicFunction).

## Quantitative + qualitative summary

Quantitative: scoring bit-identical (hash match before/after,
1 vs 4 threads); parallel speedup at 177 modules 1.0–1.5×
noisy on a 1.5-CPU shared cell, asymptotic quadratic term
removed; dispatch cost 0–1.8 ns/call, enum recovery ~0.5 ns
trivial / nil at 1 µs; 16× monomorphisation +0.85% binary;
AST counts directus 34 generic fns / 53 impl-Trait / 103 dyn
vs grep 26 / 289 / 107.

Qualitative: the stack's parallelism story is already
disciplined where it counts (MC ordered reduction, directus
rayon-boundary lint keeping Rayon out of async) — the inventory
mostly confirms prior decisions rather than finding missed
wins, which is itself the finding. The monomorphisation-domain
idea survives as a measurement lens (polymorphic hyperedges,
profile) and dies as an optimisation programme for this
codebase: polymorphism lives in registries by design, the hub
is concrete and serial, and dispatch cost is noise against
boundary work. Dont-build-if-not-worth-it applied three times:
intel/ingest Rayon deps, k-means/GBDT parallelisation at n=178,
dyn→generic conversions.

## Closures

- No dyn→generic conversion anywhere (measured no-benefit;
  directus read-only this lane regardless).
- Polymorphic hyperedges excluded from H2/H3 pending
  pre-registered formula revision + qualified-name resolution
  for mega-edges (`new`/`get`).
- Intel/ingest/Merkle parallelisation spec-only with named
  size triggers; k-means/GBDT/GNN/PDF parallelisation discarded
  at current scale.
- Timing measured under shared-CPU contention (1.5 CPU cell,
  parallel lanes); ratios, not absolutes, are the claim.
- Workspace-wide test run not claimed; crate scope only
  (mitred-analysis 20/0).
