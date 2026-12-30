# Lane D validation — unified DAG receipts, IR replay, Swiss-cheese forensics, Caldera adapter (2026-12-30)

Local only. Nothing pushed, merged, published, sent or submitted. **No
Caldera instance was run** — the adapter was exercised only against its
in-memory mock client, as in the original pack. All fixtures are
synthetic; all numbers below are actual re-runs from this session,
each labelled with its scope.

## 1. Original suites re-run (verbatim results)

| Pack | Command | Result |
|---|---|---|
| unified-dag-enforced-2026-12-26 | `python3 tests/test_unified_dag_enforced.py` | **9/9 passed** (prototype-package scope) |
| dec-streams-ir-fusion-2026-12-29 | `python3 tests/test_fusion.py` | **15/15** (prototype-package scope) |
| mitred-ir-replay-2026-12-29 | `python3 tests/test_ir_replay.py` | **11/11** (prototype-package scope) |
| mitred-swiss-cheese-forensics-2026-12-29 | `python3 tests/test_swiss_cheese.py` | **11/11 passed** (prototype-package scope) |
| caldera-adapter-prototype-2026-12-29 | `python3 -m unittest discover -s tests` | **13/13, OK** (prototype-package scope) |

Total: **59/59, each at prototype-package scope** — never a workspace
or repo result. Transcript: `evidence/original_suites_rerun.txt`.

Note on a claim in the task brief: the DAG pack's own README records a
bypass battery of **5/5** by name (plus forged-terminal and token-reuse
cases inside its 9 tests), not 7/7; the 7/7 figure belongs to a
different pack's history. This lane reports the pack's own numbers.

## 2. Adversarial validation (new, stdlib only)

`src/adversarial_validation.py` — **19/19 must-hold attacks held**:
13 refused by name, 3 detected, 2 neutralised by design, 1 generalised.
Full JSON: `evidence/adversarial_run.json`.

### A — Unified DAG (5/5 refused)
- **A1a/A1b receipt forgery**: one-byte tamper of the terminal receipt's
  evidence hash, and separately of its signature → next cycle refused
  (`previous_cycle_terminal_invalid` path).
- **A2 stage-skip**: direct stage call → refused
  `stage_not_agent_callable:use_mitred.run_cycle`.
- **A3 receipt replay**: a cycle-1 receipt planted as a cycle-2
  predecessor → refused `invalid_predecessor` (cycle binding checked).
- **A4 gate-token reuse across cycles**: a consumed cycle-1 approval
  token presented in cycle 2 → refused
  `approval_token_unknown_or_reused` (tokens are single-use and popped).

### B — IR replay + Swiss-cheese (8/8 held)
- **B1/B2 missing framework mapping**: event with no ATT&CK/ATLAS, and
  event with no D3FEND → both refused at record entry (`MappingError`).
- **B3/B4 tampered events**: Swiss event title rewritten post-chain →
  `verify_chain()=False`; replay custody event €/h rewritten →
  `CustodyChain.verify()=False`. Detected, both.
- **B5 causal order violation**: parent timestamped after its child →
  refused (`parent not earlier in chain`).
- **B6 late/out-of-order arrival** (honest result): **not refused —
  neutralised**. The custody chain is append-ordered and the replay
  fold sorts by (t, id), so a shuffled intake produced the identical
  replay state hash as in-order intake. Arrival disorder is a
  non-attack against this design; causal disorder (B5) is refused.
- **B7 duplicate event**: second append of the same (source, event_id)
  returns False; one copy stored.
- **B8 leverage not fixture-fitted**: a second, differently-shaped
  fixture (4 layers, 5 events, new hole ids) ranked the origin hole
  top (5 prevented), the impact-only hole 1, an unused hole 0, in
  descending order — the ranking follows the causal graph, not the
  original fixture's H-GOV/H-ENG ids.

### C — Caldera adapter (3/3 held)
- **C1 destructive ability** (even with its id on the allowlist) →
  `DestructiveAbilityRefusedError`.
- **C2 out-of-scope target** → `ScopeViolationError`.
- **C3 promotion attack**: mock Caldera "success, undetected" produced
  a candidate with `status=CANDIDATE`,
  `classification=defence-hole-candidate`, `is_clean=False`;
  `attempt_promotion()` refused naming the missing gates
  (reproduction, control, min-privilege, framework:D3FEND). Every
  evidence record carried `suppression_allowed=False`. A Caldera
  success remained a candidate, never a finding.

### D — Fused pipeline spot-attacks (3/3 held)
Direct stage call refused; a cycle carrying an unmapped event refused
(`MappingError`); the Caldera stub refused the destructive ability and
returned the benign one as `candidate_never_finding` with
`verdict=None`.

## 3. Extensions (one per sub-lane, tested — 6/6)

`src/extensions.py`, `tests/test_extensions.py` —
**6/6 passed (lane-d extension scope)**. Transcript:
`evidence/extensions_run.txt`.

1. **DAG — receipt-chain verification across reiteration**
   (`ReiterationLedger`): hash-linked ledger over terminal receipts of
   3 consecutive cycles verifies; tampering the middle entry's hash
   and deleting the middle cycle are both detected (link mismatch /
   cycle gap). The prototype validated the terminal before cycle N+1
   but kept no auditable cross-cycle chain; this adds one.
2. **IR replay — intake-order invariance certificate**: the fixture's
   7 events appended in 4 different arrival orders (including fully
   reversed) all verify and fold to one identical state hash at
   t=1800s.
3. **Swiss-cheese — rerouting adversary** (`next_best_trajectory`):
   after a hole closes, survivors are recomputed and a root→impact
   trajectory is searched instead of claiming prevention. On a new
   branched fixture, closing route A's hole left route B intact:
   next-best trajectory `b1 → b2 → i3`, `prevention_claim_allowed=
   False`, next leverage = shared origin hole (3 survivors), then
   route B hole (2). On the original linear fixture, closing H-ID at
   −3600s left only the bug event, no trajectory — prevention allowed
   *for that chain only*, still labelled `counterfactual_not_a_fact`.
   Two honest findings from building this: (i) if the origin event
   itself uses the closed hole, both routes die at the root — leverage
   belongs to whoever holds the origin; (ii) the original
   `close_hole` "all parents prevented" rule is exactly what makes
   redundant-parent rerouting representable.
4. **Caldera — allowlist diffing** (`diff_allowlist`): against a
   changed upstream list (one benign + one destructive ability added,
   one allowlisted ability removed), the diff reports both additions
   as not-allowlisted, flags the destructive addition separately,
   marks the removed ability stale, and never extends the allowlist
   (default-deny). The adapter itself still refused the new upstream
   ability afterwards.
5. **Fusion — exported-chain verifier** (`verify_exported_chain`):
   standalone verification of an exported receipt list (8 receipts,
   valid); grafting another incident's replay receipt into the chain
   and tampering a payload in place are both detected outside the
   pipeline object.

## 4. Verdicts per sub-lane

| Sub-lane | Verdict |
|---|---|
| Unified DAG receipts | **Validated** at prototype scope: forgery, skip, replay and token-reuse attacks all refused; cross-cycle audit chain now exists (extension). |
| IR replay | **Validated** at prototype scope: tamper-evident, deduped, arrival-order-invariant fold. Arrival disorder is neutralised by design, not refused — recorded as such. |
| Swiss-cheese forensics | **Validated** at prototype scope: mapping fail-closed, leverage generalises to a differently-shaped fixture, and the rerouting extension stops the model over-claiming prevention where an alternate route survives. |
| Caldera adapter | **Validated** at prototype (mock) scope: destructive/out-of-scope refused, success never a finding. Says nothing about a real Caldera server. |
| Fused pipeline | **Validated** at prototype scope: inherits the above disciplines; exported chains are third-party verifiable (extension). |

## 5. Limits

- **Synthetic fixtures throughout**: causality, holes, embeddings and
  €/h are declared, not discovered. No live incident, EDR/SIEM feed or
  customer data was touched.
- **Declared causality**: both replay counterfactuals and Swiss
  leverage inherit the recorded parent graph. If the real graph has
  unrecorded alternate paths, prevention numbers overstate — the
  rerouting extension only searches paths *inside the record*.
- **Signers are prototypes**: the DAG pack signs with HMAC-SHA256 on
  an ephemeral key; the fusion pack uses plain SHA-256 hash-chaining
  with no signing at all. Neither is the production ML-DSA-65 signer;
  nothing here proves key management, persistence or expiry behaviour
  beyond the DAG pack's own TTL test.
- **No live Caldera**: mock client only, scripted `detected` flags, no
  REST transport, no real ability catalogue — the allowlist-diff
  extension was tested against a hand-built "upstream v2" list, not a
  real Caldera release.
- **In-process enforcement**: the DAG's stage-skip refusal is an API
  surface property of the prototype object; a caller with module-level
  access can still invoke internals (as this lane's own A3 attack did
  to *test* predecessor validation). Process/gateway isolation is the
  January Rust wiring, not proven here.
- Alignment index remains a count ratio, not a probability (carried
  over from the original packs' own limits).

## 6. Competitive summary (evidence-based only)

- **vs MITRE Caldera itself**: Caldera is an adversary-emulation
  engine — it deploys agents and executes abilities on real endpoints.
  This lane's evidence supports only the narrower claim the original
  packs made: mitred's adapter treats Caldera as an engine *below* it.
  The adapter adds what Caldera's own output does not provide in these
  prototypes — a scope-receipt precondition, a per-engagement ability
  allowlist with destructive refusal, hashed/redacted evidence intake,
  and a verification bridge under which an emulation "success" is a
  candidate that cannot self-promote to a finding (C3, proven against
  the mock). No claim is made about Caldera's emulation quality, and
  none could be: no Caldera instance was run in either pack.
- **vs incumbent IR case tooling**: the differentiated, test-backed
  behaviours in these prototypes are (i) one deterministic,
  hash-chained event log folding to identical state hashes across
  viewers and arrival orders (B6, extension 2), (ii) framework mapping
  enforced fail-closed at record entry rather than annotated later
  (B1/B2), (iii) board-altitude output with technique names test-proven
  absent, and (iv) counterfactual containment/hole-closure branches
  that stay labelled counterfactual and — after this lane's extension —
  report the adversary's next-best surviving trajectory instead of a
  bare prevention claim. These are prototype-scope properties of
  mitred's own code; no incumbent product was run or measured here, so
  no comparative performance, coverage or maturity claim is made.

## Files

- `src/adversarial_validation.py` — adversarial battery (19 attacks)
- `src/extensions.py` — five extensions
- `tests/test_extensions.py` — 6 extension tests
- `evidence/original_suites_rerun.txt` — original suites transcript
- `evidence/adversarial_run.json` — adversarial results, machine-readable
- `evidence/extensions_run.txt` — extension test transcript
- `win_loss.jsonl` — settled outcomes, `suppression_allowed:false` throughout

Reproduce: `python3 src/adversarial_validation.py` and
`python3 tests/test_extensions.py` from this directory.
