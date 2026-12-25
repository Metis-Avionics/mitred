# Hypergraph coupling-stress round three — report (2026-12-19)

Pre-registration `4f8f276`, arms + EKF evaluation `d293173`,
fixture-shape amendment `ccab574` — all committed before valid
measurement. Raw: `hypergraph-scratch/stress-round3*.log/json`,
`cluster-pca-r3.log`, `mc-r3.log`.

## Plain English first

**What we predicted.** Our map of the codebase says one part —
the bit that creates new collections — is connected to
everything else more than any other part. Round two, hammering
that part broke the server completely. We predicted it would
break first and worst again, and that our improved map
(sharper names, fairer scoring) would point at it even more
clearly. It did point there: the improved map ranks it nearly
twice as connected as the runner-up, where the old map barely
separated them.

**What we hammered.** Four doors into the same test server,
each picked by a different method, with up to 256 simultaneous
visitors, then a minute of sustained hammering. Plus a second,
smaller test server as a sanity check. Baselines were measured
properly this time — a hundred quiet visits per door, not five.

**What broke.** Nothing broke. No door returned a single error
all run. The collections door, which collapsed last round,
handled 577 requests a second without blinking. The door that
struggled most was the one a simpler method picked — fetching
items with a complicated query slowed to a crawl (p95 nearly
5 seconds) but never failed. On the small server, same story:
slowdowns, no failures.

**Who won.** Nobody, and that's the honest result:
**INCONCLUSIVE** under the rules we fixed in advance. Why did
collections not collapse this time? Last round the test server
had been running with thousands of accumulated collections and
its internal registry re-sealed on every create; this round it
started fresh. So the weakness is real but conditional — it
appears as state accumulates, not on a clean system. That is a
genuinely useful thing to know: the risk grows with the
customer's data, which is exactly when it matters. But it also
means our map predicted a break that a fresh system didn't
deliver, while a simpler method found the slowest door. The
claim "our map finds the breaking point first" remains
unproven. The claim "our map finds where failure will be
catastrophic when it comes" survived round two and wasn't
tested to destruction this round because nothing reached
destruction.

**The clusters, in English.** Grouping the 178 parts of the
codebase into six families at our chosen resolution: a tiny
"everything hub" family (5 parts, including collections and
the query engine — the load-bearing core); a security-sensitive
family (18 parts, login and the extension bridge — where
permission checks live); a large working family (58 parts,
items and permissions — the everyday machinery); a big quiet
family (85 parts, low connection — background code); and two
near-empty shell families (web pages and library stubs —
almost no coupling, almost no risk). That separation is the
point: "everything is connected" is true and useless; these
six families are where you actually look, guard, or relax.

## Numbers per arm (directus-rs fixture, fresh boot)

Robust baselines p95 (100 samples/arm, median of block-p95s):
hypergraph 77 ms, pairwise 185 ms, LOC 583 ms, random 78 ms.
Fixture pinned CPUs 0–1, generator 2–3; load average recorded
per step (start 14.7, falling to ~1–8 — parallel lanes; pinning
held, contention measured not eliminated).

| arm | surface | failure onset | latency onset | effective onset | err @256 | p95 @256 | cascade | recovery |
|---|---|---|---|---|---|---|---|---|
| hypergraph r3+r2 | POST /collections | none | none | ∞ | 0% | 617 ms (8.0×) | 1 | 0.01 s |
| pairwise | GET /items deep query | none | 128 | 512 | 0% | 4,825 ms (26×) | 2 | 0.2 s |
| LOC | POST /auth/login wrong-pw | none | none | ∞ | 0% | 1,097 ms (1.9×) | 2 | 1.53 s |
| random | GET /server/info | none | 256 | 1024 | 0% | 798 ms (10.2×) | 2 | 0.02 s |

Soak 60 s @128: hypergraph 0% errors, p95 500 ms, cascade 3;
pairwise 0% errors, p95 3,490 ms, cascade 2.

Second fixture (mitred-serve): hypergraph surface /heat no
onset (p95 511 ms @256, 6.7×), random /healthz latency onset
256 (effective 1024), zero errors both. Replication of
"slowdown, no failure", not of superiority.

**Verdict: INCONCLUSIVE** per pre-registered criteria
(hypergraph effective onset ∞, best baseline 512; SUPPORTED
and REFUTED conditions both unmet). Monte Carlo escalation
ran: reached fractions pairwise 0.154 / LOC ~0.150 at
100–200k walks, converged, entry indifference persists under
bare-name graph — best-effort estimate labelled
`BEST_EFFORT_INCONCLUSIVE`: coupling predicts severity when
state accumulates (round two), not onset on a fresh system.

Key confound, named: fixture state accumulation. Round two's
collapse (~3 rps, 100% errors) vs round three's 577 rps on
the same surface and binary. The difference is accumulated
collections/schema re-seal cost. A round four must control
state size as an explicit variable (seed N collections, ramp
at each N) — that is the experiment that settles it.

## Full-stack assessment (Leo 02:27 GMT: quantitative + qualitative)

Quantitative: H3 discrimination 1.89× top/second vs H2 1.09×;
clusters k=6 inertia 327.8 converged; PCA PC1 48.3% (all
coupling features together), PC2 26.0% (fan-in vs size),
PC3 13.6% (fan-out); softmax graded hypergraph arm 0.751
probability of being the breaking door — outcome wrong,
Brier 1.359 (bad; one epoch, uncalibrated); GBDT residual
correction holdout MSE 0.327 vs mean baseline 1.936
(predicting lnH3 from other features — the map is learnable,
which cuts both ways: features carry the signal, formula
choice matters less than extraction); EKF posterior collapsed
toward measurement floor (prior 6.00 → posterior 1.99) —
measurement scale mismatched to prior scale, exploratory only,
measurement model needs calibration before belief means
anything. Scanner/intel/Bayesian/BSM-AC layers: not re-run
this round; their round-two/campaign state stands, and
claiming fresh numbers would be fabrication. Audience/QCA:
this report opens plain-English per Leo's direction.

Qualitative: the architecture worked as a system in the ways
that matter — pre-registration caught two invalid attempts
before they became results; the improved map sharpened
discrimination exactly as designed; clusters separated
meaningfully; every layer that produced a number also
produced its own caveat. It failed as a system in one way:
state accumulation, the variable that actually decided the
outcome, was in nobody's model — not the hypergraph's, not
the baselines'. The toolkit is strong at structure and weak
at state. That is the next design lesson.

## Toolkit inventory, honestly (Leo 02:32–02:39 GMT)

Real in source: matchgorithm k-means (k-means++, used here),
GBDT gradient boosting (pure Rust, used here), hard-constraint
solver (closed-form bound intersection, OR-Tools lineage),
gradient descent, attack-surface analytics; economic-prv EKF
(8-dim domain state — lineage, not adoptable as-is; diagonal
scalar EKF implemented here instead). Absent in source: kNN,
softmax (implemented in-example, 10 lines), random forest.
Original third-party matchgorithm had no softmax and no
XGBoost model (optimizer audit) — Leo's recalled pipeline
(softmax grades → hard requirements → boosting correction →
GA movement) is the design intent; in mitred today the middle
two are real, softmax now exists in-example, and GA evolution
remains closed below evidence floors — that gate binds, so no
GA arm ran. Hard requirements = fail-closed constraints
(scope/authorisation/proof-not-harm, enforced); soft
requirements = weighted preferences (coupling/cost/
detectability, softmax-graded); error correction = boosting
residuals + EKF/Bayesian updates from verification outcomes.

Quaternion/octonion evaluation: quaternion rotation preserved
norm exactly (3.741657 → 3.741657) — as does any orthogonal
rotation; it adds no structure for real feature vectors.
Octonion associator |(e1e2)e4 − e1(e2e4)| = 2.0, non-zero:
composition is order-ambiguous, a defect for path maths.
Verdict per dont-build-if-not-worth-it: do not adopt either;
PCA orthogonal directions carry the same information without
the algebra risk. Revisit only if a representation with
genuine rotational symmetry (e.g. orientation state) enters.

## Verification and closures

mitred-analysis tests: 19 passed / 0 failed, crate scope
(includes EKF + H3 tests; one pre-existing parallel temp-dir
race found and fixed). Clippy: killed under sandbox contention
after tests passed — no clippy claim. Fixtures cleaned up
(mitred-serve stopped; directus fixture hold expires).
Closures: state-size variable uncontrolled (round-four
design named above); EKF measurement model uncalibrated;
softmax single-epoch Brier; GA closed below evidence floor;
BSM/AC/Bayesian/intel/scanner layers not re-run this round.
Nothing pushed/merged/published.

## Sidebar: compiler-optimisation dual-use lens (Leo 02:54 GMT)

Recorded: hypergraph analysis is also a compiler-like
optimisation lens — domain-based monomorphization,
function-level polymorphism checking, parametric
queries/mutations. Same structure, second use: a hyperedge
joining modules through a shared generic function is both an
attack-coupling fact and a monomorphization-cost fact;
clusters found above are candidate domains for
monomorphization boundaries (hub cluster = monomorphize
aggressively, shell clusters = share one instantiation);
parametric query/mutation surfaces (items deep query,
collections create) are simultaneously the stress surfaces
measured here and the parametric-instantiation surfaces a
compiler would specialise.

Cheap counts on directus-rs crates (grep-level, labelled):
26 generic function signatures, 289 `impl Trait` sites, 107
`dyn Trait` sites; generic density concentrated in
flows/src/exec.rs (5), loom_model.rs (3), mcp handler,
flows marshal, ext-host engine, api state (2 each) — largely
the security-sensitive and working clusters, not the shells.
Polymorphic-function hyperedges and per-cluster
monomorphization candidates are specified, not implemented:
extraction would add generic-parameter facts to ModuleFacts
and a Polymorphic hyperedge kind under a new pre-registered
formula revision. No claim made from grep counts beyond
where polymorphism lives.
