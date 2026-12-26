# Verification / cross-check layer (`mitred-verify`)

Workstream 4 of the finishing programme (2026-12-18). Leo's directive: a
candidate recording is not a verified finding. The real Node Directus fork
is the oracle and ground truth; the Rust port is the test case; verification
outcomes feed the Bayesian eval loop as evidence. This layer generalises the
directus-rs fork-replay pattern into a reusable crate:
`crates/mitred-verify/` (standalone, own `[workspace]`, like `mitred-serve`;
not a workspace member, root `Cargo.toml` untouched).

## 1. What the existing directus-rs battery actually verifies

Read from source (`crates/api/tests/grc2_apply_path.rs`, the goldens,
`.scanning/findings-schema.json`, `docs/CONFORMANCE.md`), not from summaries:

- **The battery itself is hermetic and in-process.** `grc2_apply_path.rs`
  seeds an in-memory sqlite fixture (five adversarial personas: `plain`,
  `read`, `service`, `anonymous`, `bad-token`, plus admin as control) and
  dispatches through the Axum router via `tower::ServiceExt::oneshot`.
  No socket, no live fork, no live port process is contacted at test time.
  Ten control objectives CO-A…CO-J plus `contract_apply_path_controls`
  (an `include_str!` machine-check that `CONTRACT-apply-path.toml`, the
  battery test names, the persona tokens, and the findings register agree).
- **The oracle evidence is golden captures, recorded earlier, live.**
  `apply-path-captures.json` (97 rows, fork on `127.0.0.1:8070`, captured
  2026-12-15, fork head `4302fe6e…`) and `apply-path-fork-replay.json`
  (64 rows, private fork boot on `127.0.0.1:8074`, same head) record
  persona/method/path/request/status/response-body per row, with one
  normalisation: dev-mode `extensions.stack` stripped. A third artifact,
  `apply-path-vitest-oracle.json`, records the fork's own vitest envelope
  specs. The battery's assertions are byte-pinned *against these captures*
  by citation (row numbers in comments) — the captures are not re-read or
  re-diffed by the test code; the expected bytes are transcribed into
  assertions.
- **CO-E** pins the `/permissions` escalation ladder on the current port:
  no create row → 403 collection-forbidden bytes; create-only row → 204
  no-payload read-back; +read row → 200 with CSV-cast fields.
- **CO-G** is the regression gate: every non-entitled principal
  (`plain`/`read`/`service`) × every schema-apply create route
  (`/collections`, `/relations`, `/permissions`, `/policies`) answers 4xx
  FORBIDDEN, never 200, plus the batch lane. Its doc comment records the
  precedent: wave 1's create gate ran with action `read`, read-row-only
  principals could write, answered 200; fixed to action `create`.
- **The register** (`findings-apply-path.json`, `mitred.findings/v1` per
  `.scanning/findings-schema.json`) lists 10 rows: 7 fixed, 3 residuals.
  The schema carries severity/confidence/CWE/CAPEC/ATT&CK and a
  `request_excerpt`/`remediation_ref` — prose evidence fields. It has no
  verdict state, no capture pair, no oracle-vs-port structure.
- **CONFORMANCE.md** describes the fuller design (blackbox request replay
  fork-vs-candidate, shadow-diff, golden capture plan, `crates/xtest`
  harness) — subsets implemented; the GRC apply-path battery is the
  worked instance for the write path, not a general candidate settler.

### What it does not settle for `grc2-create-gate-read-action-403-parity`

The candidate (CWE-862 / CAPEC-1 / T1068, severity/confidence high):
`POST /permissions {policy, collection, action:create}` as the read-only
persona → fork 403, pre-fix port 200 with the inserted row.

1. **The port side was never captured.** The goldens record only oracle
   (fork) rows. The pre-fix 200 exists solely as prose: the register's
   `request_excerpt`/`remediation_ref` and CO-G's doc comment. No status/
   body/digest capture of the vulnerable port exists to replay. A verdict
   of Verified built on that would be built on prose.
2. **Current-port parity is asserted hermetically, not captured live.**
   CO-E stage 1 / CO-G prove the *current* port answers 403 in-process
   against a seeded sqlite fixture whose persona shapes are a subset
   reconstruction of the capture wave's. That is strong regression
   evidence; it is not a live differential capture against a running port
   instance beside a running oracle with identical seeding.
3. **Persona seeding drifted between capture waves.** In
   `apply-path-captures.json` the same probe as `read` answered 401 at
   row 44 (`permissions-read-arbiter`, stale/invalid token state) and 403
   at row 60 (`permissions-read-arbiter-v6`). The `:8074` fork replay has
   no `read`-persona row for this probe at all (rows 37/39/43 are
   plain/anonymous/service, all 403). Which seeding state a re-run
   reproduces decides what it proves; the register does not pin it.
4. **Scope is the tested matrix only.** Other principals (e.g. app-access
   with narrowed fields, cross-policy), other routes/actions
   (update/delete/share), the batch lane beyond CO-G's one cell, and
   non-sqlite dialects are not settled by this battery for this candidate.
5. **No general verdict machinery existed**: no candidate type, no
   Verified/Refuted/Inconclusive judgement, no evidence-carrying verdict,
   no LLR for the Bayesian loop, no gate generation. That is this layer.

Both facts stand, as the audit recorded: the register claims
fixed-with-evidence for this row, and Leo's position is potentially
caught, not verified. This layer encodes the second without erasing the
first.

## 2. Design

```
CandidateFinding ──probe──▶ oracle (ground truth) ──▶ Capture ─┐
        │                                                      ├─▶ judge ─▶ Verdict
        └──────────probe──▶ port (test case) ───────▶ Capture ─┘     │
                                          Verified ─▶ RegressionGateSpec (CO-G pattern)
                                          any verdict ─▶ LLR suggestion (UNCALIBRATED)
                                          any verdict ─▶ quads → urn:mitred:graph:verification
```

- **`CandidateFinding`** — id (kebab-case), time-scoped claim, framework
  ids (`cwe`, `capec`, `attack[]`, `atlas[]`; shapes validated fail-closed,
  absence recorded as absence), severity/confidence (the
  `mitred.findings/v1` enums), `ProbeSpec` (method/path/persona,
  body template with `{{placeholder}}` substitution, credential *slot name*
  only — never a secret), `ExpectedBehaviour` (expected oracle status,
  expected port status, claimed divergence direction), `source_ref`.
- **`Capture`** — side (`Oracle`|`Port`, never interchangeable), persona/
  method/path echo, status, SHA-256 `body_digest`, optional excerpt,
  caller-supplied `recorded_at` (this crate reads no clock — replay is
  deterministic), and `provenance` (file+row, live instance, boot recipe,
  normalisation applied). A capture that was never recorded is represented
  by absence, never fabricated.
- **`DifferentialCheck`** trait, two implementations sharing one `judge`
  so they cannot drift:
  - `HermeticFixtureCheck` — recorded captures in, verdict out. No I/O.
  - `LoopbackHttpCheck` — std::net only, no HTTP dependency. Minimal
    HTTP/1.1, `Connection: close`, Content-Length + chunked decoding,
    connect/read/write timeouts, 1 MiB response cap. Targets must be
    `http://` loopback **IP literals** (`127.0.0.0/8`, `::1`); hostnames
    (including `localhost` — resolver-dependent), non-loopback IPs, and
    https are refused with typed errors (`NonLoopbackHost`,
    `UnsupportedScheme`). For Leo's local oracle/port instances
    (e.g. fork `:8074`); loopback fixtures only, never production.
- **`judge`** — fail-closed, in order: invalid candidate → Inconclusive;
  malformed digest → Inconclusive; missing side → Inconclusive
  (`MissingCapture`); conflicting statuses on one side → Inconclusive
  (`AmbiguousCaptures`); either side 5xx → Inconclusive (`ServerError` —
  infrastructure, not behaviour); oracle-as-expected + port-as-expected +
  claimed direction → **Verified**; parity / port-matching-oracle /
  opposite divergence → **Refuted**; anything else → Inconclusive
  (`UnexpectedPair`). **Inconclusive is never coerced.**
- **`Verdict`** — outcome, human reason naming statuses and what remains
  open, deterministically ordered capture evidence, and an
  `LlrSuggestion` for the Bayesian loop as plain data. Constants are
  **UNCALIBRATED** placeholders: Verified +ln 19 ≈ +2.944, Refuted
  −ln 19, Inconclusive exactly 0.0 (inconclusive evidence must not move a
  posterior). The eval loop owns calibration and must score these
  suggestions (Brier/log-loss) before trusting them; until then the
  `calibration: "UNCALIBRATED"` label rides every verdict.
- **Regression-gate generation** — from a **Verified** verdict only
  (anything else is a typed refusal: an unverified candidate must not mint
  a gate that later reads as proof), `regression_gate` emits a
  serializable `RegressionGateSpec`: `CO-G-<candidate-id>`, principals ×
  routes matrix (candidate's own cell always included, caller expands),
  expectation 4xx-never-2xx (200/201/204 explicitly forbidden — 204 is a
  write too), framework ids, source-evidence digest, plus a deterministic
  markdown rendering.
- **Quad emission** — `emit_quads` writes candidate + verdict + evidence
  as sorted, deduped N-Quads into `urn:mitred:graph:verification`,
  following the `urn:mitred:<kind>:<id>` scheme (candidate, verdict,
  capture nodes; `exploits` edges to `urn:mitred:cwe:…` / `capec:` /
  `attack:` / `atlas:`). No framework id → no edge invented.

Guardrails held throughout: proof, not harm (probes are the candidate's
own recorded probe spec; nothing is invented or escalated here);
authorised scope fail-closed (loopback IP literals only); deterministic
(sorted evidence/quads, no clock, no randomness); named tests; scoped
verification reporting (§4).

## 3. First case: `grc2-create-gate-read-action-403-parity`

Encoded as `crates/mitred-verify/fixtures/grc2-create-gate-read-action-403-parity.json`
(candidate + recorded captures + named absences), loaded by
`fixture::grc2_first_case()`.

- Candidate claim is explicitly **historical/pre-fix**, framework ids
  CWE-862 / CAPEC-1 / T1068 (no ATLAS id — none is claimed), severity/
  confidence high *as the register claims them*, probe
  `POST /permissions` as `read` with body template
  `{"policy":"{{policy}}","collection":"grc2_authors","action":"create","fields":"*","permissions":null,"validation":null}`,
  expected oracle 403 / port 200, direction `port_more_permissive`.
- Recorded capture (the only one): oracle, 403, from
  `apply-path-captures.json` row 60 (`permissions-read-arbiter-v6`, fork
  `127.0.0.1:8070`, head `4302fe6e…`, captured 2026-12-15T22:35:00Z).
  `body_digest` is SHA-256 of the recorded body with `extensions.stack`
  stripped (the captures normalisation), computed 2026-12-18:
  `c73effb6…e264`. Corroborating oracle rows (`:8074` replay 37/39/43,
  plain/anonymous/service 403) are cited in provenance, not encoded as
  captures for this persona's probe.
- Absent, named in the fixture: the pre-fix port capture (prose only) and
  any live current-port capture.

**Fixture replay verdict: Inconclusive (`MissingCapture{Port}`), LLR 0.**
That is the verdict the recorded evidence supports. It does not say the
bug was not real — CO-G's precedent note and the fix in `permissions.rs`
are real work — it says the *differential evidence pair* was never
recorded, so this layer will not call it verified. Pinned by test
`grc2_first_case_replay_is_inconclusive_missing_port_capture`, which also
asserts no regression gate can be minted from it. (directus-rs's own CO-G
already exists as the hand-built gate; this layer's generator is proven
on a synthetic Verified candidate in
`regression_gate_from_verified_is_co_g_pattern`, principals
plain/read/service/anonymous/bad-token × the four apply routes.)

### What would settle it

1. **Historical claim**: irrecoverable as a capture unless a pre-fix port
   build is re-run — check out the pre-fix rung (or revert the
   `permissions.rs` create-gate fix on a throwaway branch), boot it on
   loopback beside the fork at the pinned head with identical seeding
   (read persona with a read row on `grc2_authors`, no create row on
   `directus_permissions`), run the probe through `LoopbackHttpCheck`,
   record both captures with provenance. Verified or Refuted then means
   something.
2. **Current-port claim** (the operationally important one): same live
   pairing with the current port. Expected outcome is Refuted-by-parity
   (both 403) for this cell — which, recorded as captures, converts
   CO-E/CO-G's hermetic assertion into differential evidence and is the
   input the Bayesian loop should actually consume.
3. **Matrix completion**: repeat across principals (plain, service,
   anonymous, bad-token, narrowed-fields) and routes (`/collections`,
   `/relations`, `/policies`, batch `/permissions`, update/delete
   actions), each cell its own candidate/verdict, before claiming the
   escalation class — rather than this one cell — is settled.
4. Pin the seeding recipe in the capture provenance (the row-44 401 vs
   row-60 403 drift is what unpinned seeding looks like).

None of this was run here: no live instance was contacted by this
workstream (tests use in-test `TcpListener` fixtures on `127.0.0.1:0`
only). The live re-run is Leo's to schedule against his oracle instances.

## 4. Verification (scoped)

Scope: **this crate only** (`crates/mitred-verify`, standalone manifest),
2026-12-18. Not a workspace result; the mitred workspace was not built.

- `cargo test --offline` in `crates/mitred-verify`: **18 passed, 0
  failed** (integration tests in `tests/verification.rs`; 0 unit/doc
  tests), including the in-test loopback fixture-server tests
  (chunked decoding, credential/body-template on the wire,
  unreachable-side Inconclusive) and the non-loopback refusal table.
- `cargo clippy --offline --all-targets -- -D warnings`: **clean**.
- `cargo fmt` applied to this crate.
- Dependencies (exact pins): `serde =1.0.228` (derive), `serde_json
  =1.0.157`, `sha2 =0.10.9`. Edition 2024, `#![forbid(unsafe_code)]`.
  Own `Cargo.lock` in the crate, per the `mitred-serve` pattern.

## 5. Closures (fail-closed, recorded)

- **Non-loopback targets**: closed. IP-literal loopback only; hostnames
  refused even when they would resolve locally.
- **TLS**: closed. Plain HTTP on loopback only; no TLS dependency.
- **Gate minting from unverified candidates**: closed, typed refusal.
- **LLR calibration**: open by design and labelled UNCALIBRATED on every
  verdict; the Bayesian workstream owns measuring it.
- **Live differential run for the first case**: not run (no instance
  contacted); §3 names exactly what settles it.
- **Workspace integration**: deliberately not done — standalone crate,
  root `Cargo.toml` untouched, no commit/push/merge/publish. Wiring into
  the autonomy loop (findings ingest → candidate → check → readout) is
  the autonomy workstream's call.
- **Body-byte parity**: verdicts judge status pair + direction, with body
  digests as evidence anchors. Byte-exact body comparison (the
  CONFORMANCE.md target) is a stricter judgement this layer does not yet
  make; a status-parity Refuted does not claim envelope parity.
