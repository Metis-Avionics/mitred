# Designed-vs-Built Audit — 2026-12-30

Leo's question: *"What else did we design and not build?"* — asked after the intel DB
turned out to be designed on 2026-12-10 and never built, while bounty cycles ran for
days pulling vulnerability data ad hoc instead of from it.

**Method.** Three parallel harvests: (1) every design artefact in
`~/workspace/metis/finish/` (299 entries), `~/workspace/metis/osint/`, the mitred skill
references, and spec files; (2) every design ruling, park and gate recorded in
`~/MEMORY.md` + `~/memory/topics/`; (3) a code-evidence verification pass over the
local trees (`~/workspace/metis/mitred`, `theDAF`, `theSix`, `economic-prv`,
`finish/directus-rs`, `finish/theLiGI`) for twelve named suspects. States below rest
on code/tests/run records, never on a design doc's own claims.

**States.** BUILT-AND-PROVEN (named evidence) · BUILT-PROTOTYPE (exists, prototype
scope) · SCAFFOLD-ONLY (crate slot / stubs / fictional samples) · DESIGN-ONLY
(documents, no code) · PARKED-BY-DECISION (Leo parked it — not a gap) ·
SUPERSEDED (a later build replaced the design).

**The audit trap, stated once:** canonical tree ≠ worktree. `mitred-intel`,
`mitred-agent` and `mitred-jobs` exist only in non-canonical worktrees (chiefly
`finish/apalis-durable-postgres-2026-12-25/wt/`). Anything citing them as "mitred
has X" is worktree scope. This audit scores the canonical tree unless stated.

**Headline.** One in-flight exemplar (intel), six material E57-buildable gaps that
unblock live work (ranked in §3), and a long tail of prototype-scope builds whose
*production* wiring was designed and never landed. Parked items (§4) are Leo's
decisions and are not failures; Leo gates (§5) are not E57's to clear.

---

## 1. Master table

| # | Item | Designed (where, when) | State | Evidence | What's missing | Whose move |
|---|---|---|---|---|---|---|
| 1 | Intel DB + `mitred-intel` ingest (KEV / Exploit-DB / OSV / GHSA / NVD) | OSINT design 2026-12-10; build brief 2026-12-30 | **IN-FLIGHT** | Parsers real in ≥10 non-canonical worktrees (`mitred-intel` 3,636 LOC, 45 tests, apalis wt). Today's pack `intel-db-build-2026-12-30/`: 399-line builder, bronze partially pulled (KEV 2.0 MB, Exploit-DB 11 MB, NVD 89 MB, OSV-npm 73 MB) | Pack's Cargo.toml path-deps `../../mitred/crates/mitred-intel`, which **does not exist in canonical mitred** — pack cannot build as-is; GHSA bronze + 3 of 4 OSV dirs empty; silver/gold empty; no run record yet | E57 (finish: copy crate to canonical, complete pulls, run) |
| 2 | `mitred-osint` crate + OSINT live collection (Shodan/GreyNoise/Censys/FOFA/ZoomEye/crt.sh/CRO) | `~/workspace/metis/osint/` 2026-12-10 | **SCAFFOLD-ONLY** | Canonical crate exists (1,572 LOC, 20 tests) but is a provider registry-as-data; **no HTTP/fetch code anywhere**; `enumerate`/`enrich`/`list_entities`/`show`/`verify` all return `MitredError::Closed` ("no provider API keys and no authorised collection brief") | Provider clients, live collection, entity list build-out | Leo gate (API keys via secure storage) + E57 (clients) |
| 3 | OSINT provenance-first data model (Entity/Asset/Finding/Obligation/Source) | `osint/schema.md` 2026-12-10 | **DESIGN-ONLY** (partially mirrored in crate types) | Schema doc states "No Rust code exists for this model yet"; crate carries entity/provenance modules (243-line sectors, registry) but not the full contract | Full contract implementation + Oxigraph/HelixDB mirror sync | E57 |
| 4 | OSINT market rollout lists (EU/EMEA/NA/APAC) | `osint/README.md` 2026-12-10 | **PARKED-BY-DECISION** | Leo directed 2026-12-10: do NOT build EU/EMEA/NA/APAC lists yet; IE+UK is phase 1 | — | Parked (Leo) |
| 5 | DAG receipts production wiring — ML-DSA `ReceiptSigner` v2, `ToolKind::RunCycle` in gateway allowlist, `dag-stage` DurableQueue lane; Step 0: land `mitred-agent`/`mitred-jobs` in canonical mitred | January wiring spec, `dec-streams-dag-x402-2026-12-29` (crate 2026-12-26) | **DESIGN-ONLY** (production wiring); parts BUILT-PROTOTYPE in worktree | Canonical mitred: **no `mitred-agent`, no `mitred-jobs`, zero `run_cycle`/`StageReceipt` hits**. Worktree: `mitred-jobs` 3,258 LOC, durable-Postgres tests 3/3 on real PG 16.16; `mitred-agent` 1,789 LOC, 18 tests — but its gateway has **no run_cycle / receipt chain**. Enforced DAG is the Python prototype (bypass refused, run.json evidence); Rust receipts crate 5/5 crate scope, HMAC, in-memory stores | Canonical landing of both crates; ML-DSA signer replacing HMAC; gateway wiring | E57 |
| 6 | Merkle evidence root ML-DSA signing + transparency-log (Rekor) anchoring | Approved design 2026-12-11; `mitred-evidence` built | **SCAFFOLD-ONLY** (stub) | Merkle trees/inclusion proofs proven (40 tests, 2026-12-11); signing is a `NoSigner` stub that refuses; gates-and-evidence.md: "root ML-DSA signing + transparency-log anchoring is UNBUILT — integrity-since-root proven, attestation absent" | Signer wiring (daf-crypto exists); live Rekor submission needs Leo approval + a key | E57 (signer) / Leo gate (live Rekor) |
| 7 | theLiGI SPARQL executor | theLiGI design; L5 Oxigraph ontology rulings 2026-12-19 | **SCAFFOLD-ONLY** | `finish/theLiGI/crates/sparql/` = 175 LOC; `StubSparqlExecutor::execute` echoes the query text back as its single solution row; no Oxigraph/spargebra dep; **0 tests**. Adjacent `crates/knowledge/src/oxigraph_backend.rs` is real but not wired as the executor | Real executor over the Oxigraph backend | E57 |
| 8 | `daf-cache` retirement (theDAF native theSix support) | Ruling 2026-12-10/25; demolition pack P1 2026-12-30 | **DESIGN-ONLY** (retirement not executed) | `theDAF/crates/daf-cache/` is a full workspace member with real backends + 4 integration test files; **three consumers pin it at 0.3.2** (`daf-application`, `daf-ffi`, `daf-http`); no deprecation marker anywhere | Migrate the one remaining functional consumer path to `daf-six`, deprecate, remove at next major | E57 (migration) / Leo gate (major-version removal) |
| 9 | Apalis HelixDB backend (jobs queue over theSix L5, AP-labelled) | `apalis-durable-postgres-2026-12-25/HELIXDB-BACKEND-DESIGN.md` 2026-12-25 | **DESIGN-ONLY** | Pack README: "HelixDB remains design-only AP-labelled". Postgres durable queue is built+proven (16.16) in worktree; no Helix backend code | Backend implementation; partition/heal + CAS proof | E57 |
| 10 | Fat-LTO speed profile installer on real repos | `fat-lto-speed-2026-12-26` | **DESIGN-ONLY** as applied (installer BUILT-PROTOTYPE, fixture scope) | Installer is real and idempotent, tested on fixture + bare toml only; README verbatim: "Not run against the real repos in this lane (parked until January, PRs open)", real-workspace gains "unmeasured — owed". Exception: `theSix/Cargo.toml` carries `[profile.dist]` (fat LTO) added manually, not by the installer | Run installer per repo + measure real gains | E57 |
| 11 | QUIC wire proof (GraphQL-WS over QUIC, directus-rs live view) | Digital-twins/live-view packs 2026-12-25; transport rulings | **DESIGN-ONLY** (proof); transport BUILT-PROTOTYPE in twin pack only | In `finish/directus-rs` (16 crates): **zero** hits for quinn/QUIC/graphql-ws/tungstenite — no GraphQL-WS transport exists there at all. Twin pack: prototype GraphQL-WS subset + negotiation (quic>graphql-ws>https), 4/4 prototype scope, "QUIC wire proof is owed on Leo's Kali/CI… No QUIC claim is made". Sandbox UDP blocked (dashboard F-QUIC-1 closure) | Wire transport into directus-rs; wire proof on Kali/CI | E57 (wiring) / Leo environment (Kali/CI proof) |
| 12 | Authenticated CI — production shape (Sigstore keyless + ML-DSA-65 receipts + live Actions run) | `ci-authenticated-mitred-2026-12-29` | **DESIGN-ONLY** (production shape); BUILT-PROTOTYPE 14/14 pack scope | Pack: "Production shape (not built, not claimed)"; "No GitHub Actions run is claimed — Actions execution remains UNPROVEN" | Live Actions run; Sigstore/ML-DSA receipt wiring | Leo gate (workflows permission) + E57 |
| 13 | Uniform Crossfyre CI template landing (all repos) | `ci-crossfyre-uniform-2026-12-29`, pin v0.1.50 | **BUILT-PROTOTYPE, NOT PUSHED** | Template YAML-validated in pack; grep for `crossfyre` across theDAF/theSix/economic-prv/directus-rs workflows = **zero hits**; canonical mitred has no `.github/workflows` locally | Push to every repo's workflows | Leo gate (GitHub App workflows permission) |
| 14 | ML-DSA-65 HSM / PKCS#11 hardware token proof | `policy-keyring-hsm-2026-12-25`, `policy-pkcs11-root-cli-2026-12-25` | **PARKED-BY-DECISION** (until hardware) + software wiring BUILT-PROTOTYPE | Real cryptoki 0.12.1 signer + keyring custody in pack worktrees; both READMEs: no ML-DSA token in sandbox, SoftHSM2 exposes no CKM_ML_DSA; "mechanism-probe refusal on a real token and an in-token root sign remain owed proof" (Luna ≥7.9 / CloudHSM class). Leo parked token proof until hardware, 2026-12-25 | Hardware run | Parked (Leo, hardware) |
| 15 | Production ML-DSA signer for release certificates | `policy-complexity-poweroften-release-2026-12-30` spec v1.1 | **DESIGN-ONLY** | Checker ships a prototype HMAC signer labelled NOT-PRODUCTION; pack states "ML-DSA-65 signer is the January wiring already owed". Certificates 0 issued / 9 refused stands | Signer wiring; production key custody is Leo's gate | E57 (wiring) / Leo gate (custody) |
| 16 | pe-4 instrumentation (candidates carry complexity matrix) | Build-list B5 finding, 2026-12-30 | **DESIGN-ONLY** | B5 record: pe-4 stays unproducible — candidates carry no complexity-matrix fields; missing instrumentation named | Add matrix fields to candidate records + producer | E57 |
| 17 | `daf-mql` (theMQL composition crate) | Big-daddy pack 2026-12-30 | **BUILT-PROTOTYPE** (demo workspace); canonical landing DESIGN-ONLY | Big-daddy pack: "designed, not prototyped". Reversal-demo lane then built daf-mql in its scratch workspace via the published-crate route (`themql-gnc` 0.2.0 pinned by version) | Land in `theDAF/crates/` after tip fusion + foundation pin fix (F-5) | E57 |
| 18 | `daf-ligi` (theLiGI composition crate) | Big-daddy pack 2026-12-30 | **BUILT-PROTOTYPE** (demo workspace); canonical landing DESIGN-ONLY | Big-daddy pack: "designed, blocked" (theLiGI path layout). Demo built it path-wired in scratch; theLiGI's own CI path fix (`9ef15b3`) remains unlanded behind workflows permission | Canonical landing; theLiGI layout fix | E57 / Leo gate (workflows) |
| 19 | `daf-prv`, `daf-mitred` canonical landing | Big-daddy pack 2026-12-30 | **BUILT-PROTOTYPE** (scratch workspace, 8/8); landing DESIGN-ONLY | Composition prototype proven in scratch because theDAF tree is mid-P0-consolidation (three daf pins 0.3.1/0.3.2/0.3.4-5) | Land after one-tip fusion; F-5 one-pin fix; F-6 thesix pin cleanup | E57 |
| 20 | F-1 fix — move `Generation` wrapper from `daf-core` into `daf-six` | Big-daddy manifest audit 2026-12-30 | **DESIGN-ONLY** | `daf-core` depends on `thesix` (`crates/daf-core/Cargo.toml:19`); theSix cannot depend on daf-core without a cycle. Options recorded: move wrapper (breaking, version bump) or written substrate exception | Decision, then the move | **Leo decision** |
| 21 | themql-* no_std / thumbv7em Embassy target build (GNC drone loop) | Reversal-demo brief 2026-12-30 | **DESIGN-ONLY / NOT FOUND locally** | No theMQL clone under `~/workspace/metis/`; workspace-wide grep for `thumbv7em` = **zero files**; demo ran embassy-executor on std (host), labelled host-demo. themql-* are no_std-capable per demo audit; daf-core is not | Embedded target build + record (exact command owed in demo pack) | E57 |
| 22 | k6 load runs (all repos) | Scalability programme 2026-12-30 | **DESIGN-ONLY** (scripts built, runs owed) | k6 absent from sandbox; two production k6 scripts delivered with boot/run commands marked OWED; **no k6 numbers exist** | Runs on Kali/CI | E57 (environment-bound) |
| 23 | Fuzz runs (theSix 9 targets, daf-crypto 3 targets, composition target) | Scalability + big-daddy packs 2026-12-30 | **DESIGN-ONLY** (targets built, runs owed) | cargo-fuzz not installed; host is stable (fuzz needs nightly); **zero fuzz runs estate-wide** | Nightly + cargo-fuzz runs | E57 (environment-bound) |
| 24 | theSix Criterion bench compile + full `just` matrix (loom/soak/fuzz) | Scalability pack; HANDOVER 2026-12-11 | **DESIGN-ONLY** (owed runs) | Repo's own Criterion bench never compiled inside 2,900 s of sandbox timeouts; owed command recorded. Full just matrix "not run" since 2026-12-11 | Runs on CI/Kali | E57 (environment-bound) |
| 25 | mitred cycle stage timing instrumentation | Catalogue-benchmarks finding 2026-12-30 | **DESIGN-ONLY** | "No cycle stage timings — not instrumented; authoring the flag is the owed work" | Instrumentation flag + stage timers in the Rust cycle runner | E57 |
| 26 | Agent narrative layer (report generation) | 2026-12-18; pipeline.md | **DESIGN-ONLY — deliberately unimplemented behind a gate** | Deterministic render is the shipped path; narrative layer documented as gated/absent by design | Build only if Leo opens the gate | Leo gate (deliberate) |
| 27 | Integration architecture — mitred above EDR/XDR/SIEM/SOAR/ERP (connectors, canonical schema, prototype slice) | `integration-architecture-2026-12-20` | **DESIGN-ONLY** | Pack: "Architecture only: no code built"; prototype slice costed 15–24 person-days, 33 named unhappy-path tests, 8 acceptance gates — none built. Sub-designs (bitemporal assertions, identity tiers, crypto-shredding, OCSF interchange) all design-only. Named gap inside the design itself: "snapshot evidence root unsigned — ML-DSA root signing is build work" (= item 6) | First-slice build (needs Leo's lighthouse/first-slice decisions, open since 2026-12-20) | Leo decision + E57 |
| 28 | SOC OSS conformance lab; reverse-engineering suite | `integration-architecture-2026-12-20` extensions | **PARKED-BY-DECISION** | Leo parked both as roadmap, 2026-12-20 | — | Parked (Leo) |
| 29 | Genetic-GNN hypergraph traversal spec | Snapshot docs `docs/genetic-gnn-spec.md` (repeated across mitred snapshot trees) | **DESIGN-ONLY** | Spec present identically in snapshot docs; no separate build/evidence pack; GNN-proposes-verification-arbitrates is the standing rule; supervised GNN was fail-closed 2026-12-18 pending corpus | Implementation beyond matchgorithm's built parts | E57 (partially learner-gated) |
| 30 | directus-rs parity remainder (~50.5% of 39 surfaces on union `a4db087`) | Parity programme; repo decisions 2026-12-25 | **BUILT-PARTIAL; remainder DESIGN-ONLY** | Remaining by record: SAML/LDAP/mail, ext-host completion, Studio modules/definition, real IdPs, non-S3 storage drivers, versions/panels completion, HelixDB evidence, 30-day zero-fallback run. M5 Node retirement "SCOPED, NOT BUILDABLE YET" (strangler audit) | January P0: union-3 merge (H1 approval), full gate, PG + dual-oracle replay, then remainder surfaces | E57 / H1 = Leo approval |
| 31 | `mitred.submit` live transport (agentic HackerOne submission) | 2026-12-19 | **BUILT-PROTOTYPE** (mock-only) | Executor built with mock transport; live API shape unproven until run with Leo's token in sandbox | Live run | Leo gate (token) |
| 32 | Caldera instance run (adapter is built) | Caldera map + adapter packs 2026-12-29 | **BUILT-PROTOTYPE** (adapter 18/18 after gold-lineage fix); instance run DESIGN-ONLY | "No Caldera instance run" in every record; adapter prototype only | Run a real Caldera instance against the adapter on Kali/CI | E57 (environment-bound) |
| 33 | x402 production rails (payer custody, hot key, mainnet) | Leo directive 2026-12-27 | **BUILT-PROTOTYPE** (seller-side mock 8/8); production DESIGN-ONLY | Mock facilitator, HMAC stands in for EIP-712; five gates unmet (entity, tax, KYT/AML, refunds/terms, wallet custody) | Production rails after gates | Leo gates (×5) |
| 34 | Compute substrate migration (hand-rolled pools → substrate v1) | `thedaf-apalis-scale-floci-2026-12-30` | **DESIGN-ONLY** (migration); substrate BUILT-PROTOTYPE | Substrate implemented prototype-scope (in-process lane 4/4 + 4/4, process pool 8/8 security tests, loom 4/4 bounded); MIGRATION-INVENTORY flags six hand-rolled pool sites (daf-messaging M1 strongest) — inventory only, no migration. daf-messaging → Apalis likewise design-only: hand-rolled substrate not ripped out without differential proof (standing ruling) | Differential proof per site, then migration | E57 |
| 35 | Live encrypted tiers L3–L6 (theSix) + L3 `rediss://` | theSix hardening, 2026-12-11 closures | **CLOSED fail-closed (not parked, not a gap)** | `LiveTierGate` refuses; L3 TLS blocked on redis 1.x (redis 0.24 cannot do TLS 1.3-only/hybrid). Closures recorded under Leo's 2026-12-11 fail-closed ruling | redis 1.x upgrade + tier proofs | E57 |
| 36 | theSix L5↔L6 live reconciliation — clean-main re-run + restart durability + partition/heal | L5 claim correction 2026-12-25; scope definitions | **BUILT-PROTOTYPE** (live-once) — *corrects the older "live wiring unproven" line* | `theSix/src/tier/backends/l5_helix.rs` (541 lines) is a real server-mode HTTP client (openCypher `/v2/cypher`, TLS 1.3, remote-plaintext refusal); live roundtrip passed 2026-12-10 against a real HelixDB container — **on the dirty `feat/hierarchy-alignment` checkout, server in-memory**; capability stays `Delegated`, never `Verified`. Reconciliation/CAS proven at model scope + L6 contract | Re-run on clean merged main; durability across server restart; partition/heal proof | E57 |
| 37 | HelixDB embedded tier | B10 / insights work 2026-12-30 | **BUILT-AND-PROVEN** (embedded analytics scope) — listed to close the question | Embedded HelixDB ran the insights graph (338 nodes / 603 edges); every comparable number confirmed the networkx substitute. Server mode not owed per B10 recommendation. No embedded HelixDB *in the product trees* (verification: embedded store in mitred is Oxigraph; HelixDB clients are server-mode) | — | Done |
| 38 | Rig agent in `daf-agents` (rig-core pinned, ML-DSA-signed tool calls) | Original mandate 2026-12-10 | **BUILT-AND-PROVEN** (crate scope) — listed because it is often assumed unbuilt | rig-core `=0.47.1` exact pin, feature-gated; `signed.rs` enforces ML-DSA verification before DataAccess, replay window + mutation allowlist; 15 tests; compiles in all-features gate. Caveat: no live LLM-driven run record (no provider configured, by design) | Live model run (needs provider/key — Leo) | Done at crate scope |
| 39 | Release tags for published crates (0/122 aligned) | Certification programme 2026-12-30 | **DESIGN-ONLY** (process step never executed) | Crates-sync audit: no clone carries a tag for its current version; "tagging is the cheapest fix in the pack" | Tag per repo at current versions | E57 (under standing push rule) |
| 40 | `sc-1` scalability certificate rule | Scalability programme 2026-12-30 | **DESIGN-ONLY** | Cert spec has no rule consuming benchmark data (grep-verified); sc-1 recommended, explicitly flagged as Leo's decision, not added to org law | Decision | **Leo decision** |
| 41 | Certificate remediation (0/9 issued) | Certification programme 2026-12-30 | **DESIGN-ONLY** (remediation paths designed per repo) | Blocking rules named per repo (discipline counts, stale evidence, missing gates); checker + be-* rules now mechanical in Rust port | Per-repo remediation work | E57 |
| 42 | economic-prv FAIR/ALE module | mitred quantification spine | **DESIGN-ONLY** (in prv) | Scalability pack: "no FAIR/ALE module exists in-repo" for economic-prv; ALE cost is measured under mitred-quantify instead | Module or formal reliance on mitred-quantify | E57 |
| 43 | GHCR / binary publishing of fat-LTO builds | Fat-LTO design 2026-12-25/26 | **DESIGN-ONLY** | Standalone tarball primary, GHCR optional; connector has no packages scope, so registry publishing runs elsewhere (Actions token) | CI publishing lane | Leo gate (workflows) + E57 |
| 44 | Directus dashboard WASM build; mitred dashboard integration tests run | HANDOVER 2026-12-11 (F-WASM-1, F-DEPTH-1) | **CLOSED / owed** | WASM build blocked (dx/closure compile); dashboard integration tests written but unrun at handover (sibling breakage then; tree since fixed by stub-fix worker — re-run owed, never re-claimed) | Re-run on current tree | E57 |
| 45 | B6 human-labelled lead sample (180-lead worksheet) | Build-list B6, 2026-12-30 | **DESIGN-ONLY** (prepared gate) | Worksheet cross-checked against 5,074 cycle leads, labels blank 180/180; per-lead precision UNMEASURED until a human labels | Labelling | Leo choice |
| 46 | Corpus vendor-settled negatives growth (15 raw / 14 deduped → ~50) | Corpus v8/v8.1, 2026-12-29/30 | **DESIGN-ONLY** (route designed: external CNA-rejected pools) | December streams tested only Leo's own code — cannot produce vendor settlements by construction; vendor-pool choice is an open H5 decision | External pool engagement | Leo decision |
| 47 | Matchgorithm Random Forest component | Matchgorithm design 2026-12-21 | **PARKED-BY-DECISION** | RF absent from the built engine (softmax/GBDT/exact solver/GA built); parked adopt-don't-build | — | Parked |
| 48 | PE light architecture; hypergraph risk-vector layer | Assistant proposals 2026-12-20 | **PARKED (unapproved proposals — not Leo designs)** | Recorded as unapproved/parked in memory harvest; included so nobody mistakes them for Leo-directed designs | — | Parked |


---

## 2. Designed AND built — so the audit isn't read as all-gap

Verified built with named evidence (not exhaustive): theDAF 1.0.0 workspace
(314/0/0, workspace scope); theSix one-tip candidate (415/0/17 all-features);
daf-six native integration; daf-crypto (ML-KEM/ML-DSA, raw-storage proof);
daf-agents Rig enforcement (item 38); FindingPolicy + signed policy/trust chain;
policy checker + be-1/be-2/be-3 bounty rules in Rust (9/9 differential vs Python);
medallion pipeline + quarantine gate v2 (Rust port in theDAF PR #76, 17/17 crate
scope); nine-repo run_cycle set (81 receipts, gold via silver_parent_hash);
corpus v8.1 (325 rows, validator 325/325); unified DAG Python prototype
(bypass refused) + Rust receipts crate (5/5 crate scope); IR DAG / replay /
Swiss-cheese / Caldera adapter / authenticated-CI prototypes (10/10, 11/11,
11/11, 18/18, 14/14 — all prototype-package scope); quaternion EKF + triad
alignment (prototype scope, Rust port 2.19 µs/step); matchgorithm built parts
(softmax, GBDT, exact solver, GA feasibility); Crossfyre adapters (Toolmark /
Plessor / Voyage / Dalfox adopted-optional with proofs); daf-licence +
issuer (13/13 + payment-flow tests, pack scope); compute substrate prototype;
per-surface + catalogue benchmarks; HackerOne disclosed corpus (3,668 gold)
and the be-* gate machinery that caught both December duplicates AOT on retry.

## 3. Ranking — E57-buildable DESIGN-ONLY / SCAFFOLD items, by live work unblocked

1. **Finish the intel DB (item 1).** The exemplar: cycles ran for days without it.
   The crate exists in worktrees; the canonical copy + completed pulls + one run
   close it. Unblocks: every P1 known-vuln map and Gate D check estate-wide.
2. **DAG production wiring, Step 0 first (item 5).** Land `mitred-agent` /
   `mitred-jobs` in canonical mitred, then ML-DSA ReceiptSigner + gateway
   allowlist. Unblocks: the entire January gateway spec; today the enforced
   cycle still runs on a Python prototype with HMAC receipts.
3. **theLiGI SPARQL executor (item 7).** 175 LOC of echo-stub currently sits
   under every SPARQL claim (L5 ontology, agent context, corpus queries).
   The Oxigraph backend exists one crate over; wiring it closes the claim.
4. **Merkle root ML-DSA signing (item 6).** daf-crypto's signer exists; the
   evidence crate's stub is the only thing between "integrity proven" and
   "attestation present" — and the integration-architecture design names
   exactly this as its blocking gap.
5. **Fat-LTO installer on real repos (item 10).** Cheapest item on this list:
   the installer exists and is idempotent; running it + measuring converts a
   fixture claim into a repo claim and feeds the publish pipeline.
6. **`daf-cache` retirement (item 8).** Three consumers, one crate, demolition
   P1. Migration is mechanical; removal waits on the major bump.
7. **pe-4 complexity instrumentation (item 16).** Small producer change that
   makes a whole policy rule family producible instead of permanently
   UNPROVABLE.
8. **Apalis HelixDB backend (item 9).** The "HelixDB when Postgres is
   unavailable" ruling currently has no jobs-queue implementation behind it —
   Postgres-only durable queue is the silent single point.
9. **Cycle stage instrumentation (item 25).** One flag + timers; without it,
   cycle scalability claims stay unmeasurable.
10. **themql no_std target build (item 21).** One build record converts the
    GNC/Embassy story from host-demo to embedded evidence.
11. **Release tags (item 39) + certificate remediation (item 41).** Process
    debt, not design debt — listed because both were designed as steps in the
    certification programme and neither has ever executed.
12. **Environment-bound runs (items 22–24, 32).** k6, fuzz, Criterion, Caldera
    instance: all designed, scripted and owed; they close on CI/Kali, not in
    this sandbox, and stay queued behind the workflows-permission gate.

## 4. Parked by Leo's decision — NOT gaps

Doorward and Ambulo adapters (verdicts 2026-12-25, fixture-proven inferior);
ML learner (parked 2026-12-25 behind the ~50 vendor-settled-negatives gate —
15 raw / 14 deduped on hand); ML-DSA/HSM token proof (parked until hardware,
2026-12-25); SOC conformance lab + RE suite (roadmap parks, 2026-12-20);
Voyage passive mode (consent-gated off); Shopify / Intigriti-live / Spark /
Immunefi bounty fronts (HackerOne-only ruling, 2026-12-19); lossy snapshot PRs
(do-not-merge by their own text); NS-Pro (ignore for now, 2026-12-11);
Matchgorithm Random Forest (adopt-don't-build park); OSINT non-IE/UK rollout
lists (item 4); Stellar C2 candidate (proven-unpromoted); BA-01 (Leo's machine
or parked). Fail-closed closures (live encrypted tiers, wgpu in sandbox,
Podman in sandbox, VulnHub live, feroxbuster authenticated mode) are **not**
parks and **not** gaps — they are the 2026-12-11 fail-closed ruling working.

## 5. Leo gates — work that may be ready but cannot proceed without him

Production ML-DSA signer custody (item 15); API keys for OSINT providers
(item 2); GitHub App `workflows` permission (items 12, 13, 18, 43 — also the
theLiGI CI fix and the harness factory workflow); F-1 decision (item 20);
sc-1 rule decision (item 40); integration-architecture first-slice decisions
(item 27, open since 2026-12-20); agent narrative gate (item 26); live Rekor
submission (item 6); `mitred.submit` live token run (item 31); x402's five
gates (item 33); union-3 execution-risk approval H1 (item 30); B6 labelling
(item 45); corpus vendor-pool choice (item 46); MSRV 1.101 raise; pilot fees;
crates.io publish (104 commands prepared); Jason pack send; LinkedIn posting;
Directus licence/OIG application (identity gate).

## 6. Ledger

Every DESIGN-ONLY / SCAFFOLD-ONLY item above carries a line in
`ledger-lines.jsonl` (this pack) and those lines are appended to
`~/workspace/metis/finish/TOOLKIT-USAGE-LEDGER.jsonl` under lane
`designed-not-built-audit`, so the next "why aren't we using X" is answered by
the ledger, not by memory. Parked items cite their parking decision in the
line's result field and are not recorded as gaps.

## 7. Corrections this audit makes to earlier records

- **theSix L5 live HelixDB wiring is not "unproven"** — a real server-mode
  client exists and passed a live roundtrip on 2026-12-10 (dirty checkout,
  in-memory server). The honest state is BUILT-PROTOTYPE live-once with
  clean-main re-run and restart durability owed (item 36). The 2026-12-25
  correction stands for *reconciliation* claims, not for the client's existence.
- **"No intel ingest exists" is wrong in both directions**: canonical mitred
  has none (the December audit's claim), but a full `mitred-intel` parser
  crate (3,636 LOC, 45 tests) has existed in worktrees since the Apalis pack —
  the failure was canonical landing, not authorship. Same shape as
  `mitred-agent` / `mitred-jobs`.
- **QUIC/GraphQL-WS in directus-rs**: absence is established by direct tree
  search of the only local directus-rs tree (zero transport hits), not by
  connector search — the prototype lives in the digital-twins pack only.
