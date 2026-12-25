# Hypergraph core + coupling-stress experiment — report (2026-12-19)

Branch `hypergraph/coupling-stress-2026-12-19` (worktree
`mitred-hypergraph`, scanner lane held the main tree). Nothing
pushed/merged/published. Pre-registration committed first
(`b5e5371`), core second (`13fd157`): git history proves ordering.

## Built

- **Hypergraph core** (`mitred-analysis::hypergraph`): syn AST
  extraction (not regex), nodes = modules, hyperedges =
  shared-state / auth-span / shared-type / common-callee /
  import-group multi-party interactions. Deterministic ordered
  output; Rayon-parallel extraction, serial-identical (ordered
  collect, asserted in tests). `analyse()` no longer scaffold:
  real fan-in/fan-out + gates; clusters/DB-schema return empty
  (recorded closure).
- **Coupling ranking** with pre-registered formula
  H(m) = Σ w(kind)·(|e|−1) + fan_in·fan_out, pairwise-degree and
  LOC baselines alongside. On directus-rs `crates/`:
  177 modules, 1,207 hyperedges. Hypergraph top:
  `api/src/collections.rs` H=6071 (fan_in 34, fan_out 6;
  hyperedge_sum 5867 + 34·6 = 6071, recomputable via
  `MathsProvenance::verify_coupling`). Pairwise top surface module
  is the same collections.rs (deg 40) — ablation degenerate on
  this fixture, recorded. LOC top surface: `auth/src/login.rs`.
  Honest weakness: common-callee/shared-type hyperedges are huge
  (generic names), inflating all scores into the thousands and
  compressing discrimination. Formula was pre-registered; not
  tuned after seeing this.
- **Agent-facing view** (`agent_view`): SPARQL over Oxigraph
  chosen (Leo: SPARQL or suitable format). Hyperedge reified as
  node with `hg:member` predicates — standard n-ary RDF encoding,
  semantics survive without pairwise distortion. N-Quads emitted
  into named graph per source; three canned queries (auth spans,
  shared state ≥3, top coupling) execute against in-memory
  Oxigraph in tests. `AttackPathCandidate` is candidate-unverified
  by construction; `AutonomousFinding` carries MITRE mapping
  (ATT&CK technique/tactic, D3FEND, ATLAS/CAPEC/CWE, defence) and
  maths provenance (formula, inputs, recomputable result).
- **Unhappy paths**: malformed/hostile/fuzz-lite inputs never
  panic; hostile SPARQL refused; proptest determinism + formula
  invariants. Tests: `cargo test -p mitred-analysis`
  **11 passed / 0 failed, crate scope**. Loom: no new shared-state
  concurrency beyond Rayon ordered collect — loom closure recorded
  (nothing to model). Soak: stress ramp below is bounded, not a
  soak; closure recorded.

## Experiment (loopback directus-rs fixture, proof-not-harm)

Arms declared before running: hypergraph → POST /collections;
LOC → POST /auth/login; random (seeded) → GET /server/ping.
Ramp concurrency 1/4/8/16/32/64, 4 s/step. Results
(`hypergraph-scratch/stress-results.json`):

| arm | onset | err rate | p95 @64 | cascade | recovery |
|---|---|---|---|---|---|
| hypergraph /collections | none | 0.0 all steps | 271 ms (base 57 ms) | 1 | 0.06 s |
| loc /auth/login | none | 0.0 | 568 ms (base 518 ms, designed 500 ms stall) | 0 | 1.51 s |
| random /server/ping | none | 0.0 | 108 ms (base 98 ms) | 1 | 0.0 s |

**Verdict per pre-registered criteria: INCONCLUSIVE-BY-CEILING.**
No arm reached error onset (≥5% errors or p95 ≥10× baseline) at
the ramp ceiling, so criterion 1 cannot be met and support cannot
be claimed. Cascade: hypergraph 1 = random 1, not ≥ baseline+1.
Additional honesty notes: /collections requests returned 400
(duplicate collection) — a fast rejection path, not deep coupled
work; the surface shape understates the stress the hypothesis
means. Login latency is a designed stall, a confound for the LOC
arm. The hypergraph arm did show the largest relative p95 growth
(4.8× baseline vs ping 1.1×), recorded as observation, explicitly
not support under the pre-registered criteria.

What would settle it: authenticated deep-work surfaces (items
query with joins/permissions), higher ramp ceiling, longer soak,
and a second fixture. No tuning of formula or criteria after the
fact.

## Agent attack-path question

Built: representation, queries, candidate/finding types. Specified,
not built: autonomous loop wiring through the signed allowlisted
gateway, live-ontology loading, report-pipeline emission. In this
run no agent proposed a path a human missed; the hypergraph top
point (collections) coincides with known campaign surface. Claim
not made.

## Node Directus differential / zero-trust comparison

Closures with evidence: Podman image pulled
(`directus/directus:11`, digest recorded in session) but containers
cannot run in this sandbox — `fuse-overlayfs: cannot mount` even
for postgres:16-alpine. npm install of directus@11 exceeded the
100 s bound still fetching. So no Node oracle ran; the long-standing
live-oracle closure stands. Leo's Kali/CI run would prove:
same probes/stress on Node original vs Rust port, fail-closed vs
fail-open outcomes, cascade/blast-radius differences.

Rust-side zero-trust probe baseline measured on the fixture
(anon/bad-token/spoofed-XFF): POST /collections 403 anon, 401 bad
token, 403 spoofed x-forwarded-for (post-campaign ip_access fix
holds); POST /permissions 403 anon; wrong-password login 401;
deep query-string brackets 403. Fail-closed on every probe tried.
Without the Node arm this is a baseline, not a comparison verdict.

## Closures

Clusters/DB-schema analysis empty; loom/soak as above; Node
differential unrun; autonomous loop specified not wired;
hypergraph score discrimination compressed by generic-name
hyperedges (fix is a new pre-registered formula revision, not
silent tuning).

## Faux CTF + pathfinding (Leo 2026-12-19 01:26 GMT)

Built (`pathfind`): BFS, DFS, Dijkstra, A* (coupling heuristic,
optimality caveat recorded in code) and seeded Monte Carlo path
sampling over hyperedge adjacency. Step cost = effort
1/(1+ln|e|) + detectability w(kind)/3 + defence resistance
(auth-span 2.0, shared-state 0.5). Every path carries per-step
cost derivation; total recomputes in tests. Planted-flag fixture
(entry -> helper -> vault via auth-span, decoy unreachable):
all four deterministic arms capture the flag, Monte Carlo reaches
it with stated sampled fraction; unreachable goal and zero budget
return honest None. Paths are candidate-unverified until
verification arbitrates; MITRE mapping + defence via
`AutonomousFinding`. Specified not built: full autonomous loop
(query -> propose -> signed execution -> verify -> report) wiring,
Monte Carlo over all possibilities beyond bounded walks —
exhaustion coverage is the sampled fraction, stated.

## Ports/networking lane (Leo 2026-12-19 01:27 GMT, approved build)

Built (`ports`): clean-room native TCP-connect subset — RustScan
is GPL-3.0, subprocess-only if ever scoped, never embedded.
Loopback-only scope guard fail-closed before any socket (non-IP
and non-loopback refused typed, tested); banner grab passive-first
with one bounded HTTP HEAD; service guess; MITRE T1046 Network
Service Discovery + defence guidance per node; service nodes emit
N-Quads into the ontology named graph. Proving test finds a real
listening loopback service. UDP closure: sandbox UDP send is
EPERM-blocked, Kali/CI proof.
