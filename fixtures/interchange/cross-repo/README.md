# cross-repo interchange fixtures — the surface-emitter wave

ONE multi-repo `mitred.interchange.v1` fixture set enumerating the threat surface of each
of the program's five repos, for the cross-repo threat-mapping program. The fixture
contract is the shipped v1 contract exactly — node kinds `collection|field|relation|
policy|permission|agent`, edge kinds `fan-out|fan-in|policy-coverage`, validated by
`mitred_matchgorithm::interchange::validate` with the contract limits (fan-in ≤ 12,
fan-out ≤ 10, the `mitred.toml [contracts.interchange]` bound).

No pushes; the orchestrator rolls. Commits touch `fixtures/` only.

## The fixture set

| fixture | repo of record | target tree | nodes | edges | fan-in max | fan-out max |
|---|---|---|---|---|---|---|
| [directus-rs.json](directus-rs.json) | directus-rs (R Aliane fork port) | `/home/mint/directus-rs` | 102 | 87 | 11 (`crate:directus-core`) | 5 |
| [theDAF.json](theDAF.json) | theDAF (Metis-Avionics) | `/home/mint/theDAF` | 72 | 63 | 8 (`crate:daf-core`) | 5 |
| [thesix.json](thesix.json) | theSix (Metis-Avionics) | `/home/mint/theSix` | 7 | 5 | 1 (`crate:thesix`) | 3 |
| [economic-prv.json](economic-prv.json) | economic-prv (Metis-Avionics) | `/tmp/opencode/econ-surface` (gh clone of Metis-Avionics/economic-prv) | 53 | 36 | 7 (`crate:prv-core`) | 3 |
| **Σ cross-repo (4)** | | | **234** | **191** | | |
| [../mitred-self.json](../mitred-self.json) | mitred (itself) | this repo | 39 (was 30 of record; +9 extension rows) | 30 (was 21; +10) | 8 (`crate:mitred-core`) | 8 |

Every row: fan-in/fan-out maxima verified under the shipped `ContractLimits::default()`
by the CLI cross-check below; every edge endpoint and parent/target resolves; ids unique.

## Contract extensions (documented per-file in `contract_notes`, all serde-ignored
by the shipped parser — the contract structs carry no `deny_unknown_fields`)

1. `node.basis` — object keyed by tactic or CWE id → the citation string for that
   mapping. REQUIRED wherever `tactics`/`cwes` are non-empty (every new row of this
   wave carries it; no speculative padding — a tactic id maps only where a technique
   genuinely rides the seam, e.g. mounted HTTP rows carry TA0001 with the T1190/T1078
   basis spelled out, parser/loader rows carry TA0007 with the external-artifact basis).
2. `node.source` — repo-relative path(s) (or `branch <name>:<path>`) the row was read
   from — `;`-separated.
3. Top-level `contract_notes` + `sourcing` — the per-file documentation pair demanded
   by the mission ("document any new fields at the top of each file as comments";
   JSON has no comments, so the fields are real serde-ignored keys instead).
4. `ext:` ids — cross-repo join anchors. economic-prv and theDAF depend on PUBLISHED
   upstream crates (thesix; daf-core). A fixture must validate standalone, so a
   fixture cannot edge into another fixture's graph: the upstream is declared once per
   consuming fixture as an `ext:` collection node whose label names the owning repo +
   pin, and the relation edges land there (fan-in). Cross-repo merge key of record:
   `ext:thesix` ↔ the theSix fixture's `crate:thesix`; `ext:daf-core` ↔ the theDAF
   fixture's `crate:daf-core`. Never re-defined inside a consumer fixture.

Kind semantics used by this wave (vocabulary unchanged): crates → `collection`;
routes/ops/tools/bindings/module groups → `field` (`parent` = owner; groups split
whenever a owner would exceed the fan-out bound); dependency edges → `relation`
nodes (`parent` = dependent, `target` = dependency) + one fan-in edge; binaries/CLI
lanes → `agent`; repo policies/doctrines of record → `policy` + policy-coverage edges.

## Sourcing table (what was read to build each fixture)

| fixture | surface truths | dependency truth |
|---|---|---|
| directus-rs.json | `crates/api/src/server.rs` (the mounted route table + middleware order + console/mcp merges), `ladder.rs` (valve → 503), `crates/flows/src/ops/mod.rs` (17 op ids: 10 ported + 7 valves), `crates/mcp/src/{inventory.rs,router.rs}` (12 catalog tools + 2 registry root tools + the `/mcp` mount gate + limiter), `crates/ext-host/src/scope.rs` (request/log/sleep capability gates, fork-deny messages), `crates/web/src/router.rs` (`/console` nest) | each workspace crate's `[dependencies]` (dev-deps excluded — `directus-core`'s testkit is a dev-dep, no edge); deploy crate: `branch feat/deploy-port:crates/deploy` (13-method DeployDriver + netlify/vercel adapters + webhooks + env-only `DEPLOY_*` credentials). **Not landed of record**: flows/files/users HTTP routes (none mounted), license-layer seam (no branch), `directus-deploy` on main (branch-only) — absences recorded, no nodes invented |
| theDAF.json | `crates/daf-http/src/lib.rs` (facade router: `/query/{resource_id}`, `/data`, `/data/{resource_id}`) + `tls.rs` (TLS13-only, pq-first groups, WebPkiClientVerifier mTLS, `MtlsConnector`), `crates/daf-ffi/src/{lib.rs,pqc.rs}` (the **17 C-ABI bindings of record** — 8 data-lane + 9 PQC), `crates/daf-messaging/src/worker/{topic.rs,registry.rs,pool.rs,runner.rs}` (5 JobTopic lane domains + the sealed-envelope worker substrate) | 12 workspace members' `[dependencies]` + the workspace `thesix` pin (5 real dependents here); `crates/daf-parity` exists on disk but is NOT a member — no node |
| thesix.json | `src/lib.rs` (the 17 pub modules, grouped 6/5/6), `src/manager.rs` (CacheManager face), `src/crypto.rs` (FIPS-203/204 surface), `xtask/src/main.rs` (contract/gates CLI), `.github/workflows/ci.yml` (doc + doctest lanes), `theSix.toml` (shipped contract) | `xtask → thesix` path dep (features faults); testkit member noted. **Absence of record**: no wasm lane in the tree — recorded here, never invented |
| economic-prv.json | `crates/cli/src/main.rs` (spec/living/session/experiment/status), `crates/data/src/loader.rs` (`File::open` of operator paths), `scripts/check_schema.sh` + `SCHEMA.md` + `examples/helix-query.json` + `specs/helixdb.toml` + `helix.toml` (the HelixDB contract/gate), `scripts/{publish-pending.sh,publish-next-crate.sh}` (the rails + 10-crate publish order), the py evidence lane | `[dependencies]` + workspace pins: `thesix 0.2` (cache/cli/data), `thesix-latest` (= thesix 0.5.0, pipeline), `daf-core 0.3.1` (osint_db). **Absence of record**: the `db/` query dir `helix.toml` names does not exist — recorded as `fld:eph.helix-dangling` |
| ../mitred-self.json (extension) | the serve seam: `crates/mitred-serve/src/lib.rs` (six routes of record on 127.0.0.1:8857, one reject shape, two-run byte-equal) + the CLI options of record: `crates/mitred/src/main.rs` (ingest `--attack/--counters/--catalog-out`; report `--catalog/--analytics/--findings`) | unchanged from the landed 2026-12-15 rows (nine-crate slice); the serve crate is standalone-non-member (no internal deps — modeled leaf) and enters the graph via the self-scan-guardrails policy-coverage edge |

### Cross-repo lineage rows of record (labels, not edges — future join material)

- directus-rs `crates/cache` names the **daf-six** platform backing as its intended seam;
  `crates/store` models **daf-repository** semantics; the flows `request` op optionally
  rides the node's **daf-crypto** mTLS identity; the flows `mail`/`trigger` lanes use the
  **daf-messaging** worker taxonomy — all `intended seam`/parity language, NOT manifest
  deps yet (recorded inside node labels of directus-rs.json).
- theDAF pins **thesix** in five crates (real deps, `ext:thesix`).
- economic-prv pins **thesix** twice (0.2 + 0.5.0 via `thesix-latest`) and **daf-core**
  0.3.1 (real deps, `ext:*` nodes).
- mitred's scanning contract (`mitred.findings/v1`) descends from directus-rs's
  `.scanning/` posture (the committed fixture lineage the scanners crate documents).

## Tactic / CWE tallies (claims of record, each with a cited `basis`)

| fixture | tactics (nodes carrying) | cwes (nodes carrying) |
|---|---|---|
| directus-rs.json | TA0001 ×20 (mounted routes + lane + deploy adapters), TA0002 ×2 (ext-host, exec op) | CWE-20 ×4, CWE-285 ×1, CWE-287 ×2, CWE-307 ×1, CWE-502 ×1, CWE-770 ×2, CWE-798 ×2, CWE-918 ×3, CWE-94 ×1 |
| theDAF.json | TA0001 ×5 (facade routes + router group) | CWE-415 ×1, CWE-125 ×1, CWE-476 ×2, CWE-502 ×1, CWE-295 ×2, CWE-326 ×1, CWE-798 ×1 |
| thesix.json | TA0002 ×1 (xtask runner) | CWE-20 ×1, CWE-798 ×1 |
| economic-prv.json | (none — honest rows: dev/analysis tooling, no mapped technique rides the seams) | CWE-20 ×4, CWE-22 ×2 |
| ../mitred-self.json | TA0001 ×3, TA0002 ×2, TA0007 ×9 | CWE-20 ×1, CWE-78 ×1, CWE-338 ×1, CWE-502 ×2 |

Discipline: TA0001 only where a genuinely mounted/reachable HTTP(-protocol) surface
exists; TA0002 only where binaries execute authored content; TA0007 only where external
artifacts load; no TA0006/8/9 padding rows anywhere. CWEs attach only where the code
pattern implies the typed risk (untrusted JSON → CWE-502-class; operator paths →
CWE-22-class; secret-carrier seams → CWE-798-class; raw-pointer C ABI → CWE-415/125/476
-class; TLS/limiting seams get the class they must hold: CWE-295/CWE-326/CWE-770/CWE-918).

## CLI cross-check (the parse-cleanliness test)

Each fixture parses + validates through the workspace CLI:

```
mitred ingest-findings \
  --findings fixtures/findings/v1.json \
  --interchange fixtures/interchange/cross-repo/<fixture>.json \
  --out /tmp/opencode/ingest/<fixture>.consumer.json
```

`ingest-findings` runs `interchange::parse` + full `validate` (limits 12/10) on every
`--interchange` path it accepts, then resolves the findings' tested-by rows against its
surface ids. The same fixtures ride the validated use case end-to-end where checked with
`mitred report attack-surface --interchange … --findings fixtures/findings/v1.json …`.
Committed node/edge counts equal this README's table (verified programmatically at
commit time).
