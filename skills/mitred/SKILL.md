# mitred — Rig agent pipeline skill

Operate mitred as a pipeline, not a scanner. You are the agent driving
typed tools through gates; mitred owns judgement, you own orchestration.
External engine output is a lead, never a verdict. A candidate is a
hypothesis until the gates promote it.

Read `references/pipeline.md` for stage contracts,
`references/gates-and-evidence.md` for promotion, policy, evidence and
calibration rules, and `references/worked-fixture-example.md` for a
labelled FIXTURE pass through every stage before your first run. Companion skills:
`parallel_verification_pipeline`, `scoped_code_verification`,
`use_existing_toolkit` (optional companion skills, if installed alongside).

## The six tools — nothing else is callable

Defined in `crates/mitred-agent/src/tools.rs` (`ToolKind`, typed args,
`deny_unknown_fields`; a variant/kind mismatch is refused, never coerced).
There is no generic "run" tool and no free-form command surface.

| Tool | Args | Approval |
|---|---|---|
| `mitred.enumerate` | `target`, `max_depth` 1..=16 | read-only |
| `mitred.scan` | `target`, `mode: passive\|active` | active = approval token |
| `mitred.analyse` | `finding_ids` (non-empty) | read-only |
| `mitred.verify` | `finding_id`, `probe` (named pre-authorised probe, never raw payload text) | always |
| `mitred.report` | `report_id`, `mode: draft\|send`, `recipient` iff send | send = approval token |
| `mitred.submit` | `finding_id`, `platform`, `program`, `mode: draft\|submit` | submit = approval token + human gate |

Approval tokens are exact-args, single-use, ML-DSA-signed, audited;
approval never waives a gate. Credentials are executor-injected from the
vault at call time — never put credentials or a free-form body in args.
The only in-crate executor is `FixtureExecutor`, labelled FIXTURE in
every result; a fixture result touches no target and proves mechanics
only. Real execution goes through the gateway/executor seams
(`crates/mitred-agent/src/gateway.rs`, `daf_adapter.rs`) and the
daemonless job lanes below.

## Pipeline order

1. **Scope first, fail-closed.** No authorised scope record, no run.
   `mitred scope` validates the record. An OSINT candidate list is not
   authorisation. Out-of-scope proof promotes nothing.
2. **Enumerate** (`mitred.enumerate`, CLI `mitred osint`, `mitred campaign`
   for authorised local repos). Passive by default; passive third-party
   lookups need explicit consent.
3. **Assess** — hypergraph analysis is the centre (`mitred analyse`,
   `mitred ingest` for ATT&CK/D3FEND catalogues, `mitred ingest-findings`
   for findings v1). Traverse shared state, trust boundaries, auth spans
   and coupling; output candidates with framework mapping.
4. **Scan / prove** (`mitred.scan`, CLI `mitred scan`, `mitred prove`).
   Proof, not harm: minimal, non-destructive, cleanup after. Write
   methods are held back in the native lane — recorded held, never clean.
5. **Verify** (`mitred.verify`). Reproduction plus clean control,
   independent cross-check, minimum-privilege proof, server-completion
   proof for performance claims. See gates reference.
6. **Quantify** (CLI `mitred quantify`, `mitred economics`). FAIR ALE,
   Monte Carlo escalation, per-quantity calibration state. Inconclusive
   is a debt: escalate seeded simulation to the million-path ceiling and
   return estimate + interval + provenance, never a bare "inconclusive".
7. **Report** (`mitred.report`). Board altitude first: decision, actions
   and solution before the "how", no technique names at board altitude;
   technical annex carries ATT&CK/ATLAS/D3FEND/CAPEC/CWE mapping and
   defence. Missing mapping or defence = not reportable, fail-closed.
8. **Submit** (`mitred.submit`). Draft renders locally ungated; submit is
   the human gate. Exact platform scope/weakness or refuse; create is
   never auto-retried; ambiguous outcome blocks the fingerprint.

## Execution model — daemonless

Tokio workers + Apalis MQ (`crates/mitred-jobs`, on the jobs branches —
see provenance note). No daemon, no container image, no mandatory
PostgreSQL for core: standalone native binary first. External engines
and PostgreSQL are optional adapters; their absence closes only that
lane, never core. Jobs are typed, gated at payload and handler,
idempotent on `(tenant, idempotency_key)`, at-least-once — exactly-once
is refused as a claim. Durable backend is PostgreSQL (claim/lease,
SKIP LOCKED, atomic evidence+done); HelixDB fallback is design-only,
AP-labelled, unbuilt; SQLite is refused as backend and as test
substitute. Rayon runs inside `spawn_blocking` with ordered collection
(serial == parallel, bit-identical); wgpu is optional detection with
labelled CPU fallback — GPU dispatch is unbuilt, no GPU requirement.

## Hard rules

- **Fail closed wholesale.** Cannot prove it, say no, close the surface,
  record the closure. A typed refusal is a result; a silent pass is a bug.
- **Signed policy gates promotion.** FindingPolicy is ML-DSA-65 signed
  (domain `mitred/finding-policy/v1`), trust file root-signed and
  verified against a pinned anchor on load. Unsigned, tampered, expired,
  revoked or forged-but-consistent records refuse at scoring, promotion,
  report-send, campaign and executor seams. `suppression_allowed=false`
  always: false positives are reviewable policy evidence, never automatic
  suppression. Security FP, engineering observation and version-specific
  behaviour are separate labels with separate lifecycles.
- **Minimum privilege before scoring.** "Authenticated" is not
  low-privilege. Admin-only behaviour with no boundary crossed is not a
  security finding, however real the degradation.
- **Server completion before "wedge".** Client timeout, queue depth,
  throughput and server progress are separate measurements.
- **Calibration per quantity.** No blanket UNCALIBRATED; every number
  carries state, interval, assumptions, provenance. Internal consistency
  is not empirical calibration; grades upgrade only on settled outcomes.
  The learner (matchgorithm) is parked behind the corpus gate — hard
  gate is the product until vendor-settled negatives suffice.
- **Evidence is hashed at the boundary.** Raw engine output hashed,
  malformed output quarantined, external severity never becomes
  mitred's verdict (`scoring_allowed=false` until verification).
  Merkle evidence root signing is unbuilt — integrity proven,
  attestation absent; do not claim signed evidence.
- **Scope-label every number.** Test counts, parity percentages and
  corpus counts carry their scope where they appear (crate / workspace /
  fixture / loopback). A partial count never stands as a repo result.
- **Human gates stay human.** Push, merge, publish, send, post, submit,
  fees, identity/KYC, account creation, production key generation.
  Automate everything before and around them; prepare the exact
  artefact so the human faces one approval, not a preparation task.
- **Secrets never in chat, args or logs.** Vault/env-name indirection
  only; PINs by env-var name, never value. Audit records carry ids and
  actions only.

## Provenance note — which tree has what

This copy lives in the local merged finishing tree
(`merge/full-scope-mitred-2026-12-25`, tip `fd0f762` at copy time,
unpushed), which records the tools/policy line (`0b043d0`), the
daemonless jobs line (`7f4c88a`) and the matchgorithm line
(`c6a5af7`) as ancestors — `crates/mitred-agent`, `crates/mitred-jobs`
and `crates/mitred-matchgorithm` are all present in that tree.
Still check the tree you are actually in before claiming a surface
exists: older local trees (for example the `27a969a` finish tree) have
the six tools and CLI stages but not jobs/policy-signing, and GitHub
main is the frontier Leo built — local trees are snapshots, never
claim equivalence, and nothing here is pushed until Leo pushes it.
Toolkit inventory: the toolkit index shipped with the mitred tree
(labelled stale where superseded) plus per-lane evidence packs.
Update the usage ledger for substantial runs: tools considered, used,
rejected and why.
