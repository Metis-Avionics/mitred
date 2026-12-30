# Caldera adapter prototype for mitred (2026-12-29)

Local only. Nothing pushed, no network, no real Caldera instance, no
real target. Python stdlib only, with an in-memory **mock** Caldera
client. Implements the adapter design from
`../mitred-caldera-map-2026-12-29/README.md`: Caldera is the
adversary-emulation engine; mitred is the decision / evidence /
quantification layer above it. Caldera output is input, never verdict.

## Verdict

Prototype works end-to-end against the mock: **13/13 tests passed,
prototype-package scope** (see `evidence/run.txt`). This proves the
adapter contract in miniature — scope gating, allowlist/cleanup rules,
hashed + redacted evidence intake, candidate-only verification bridge,
agent-removal exit gate, lane closure, Response-plugin attribution.
It proves nothing about a real Caldera server, a real endpoint, or
commercial readiness.

## Layout

- `src/caldera_adapter.py` — adapter + `MockCalderaClient` (in-memory).
- `tests/test_caldera_adapter.py` — stdlib `unittest` suite.
- `evidence/run.txt` — captured test run.

Run it:

```sh
python3 -m unittest discover -s tests -v
```

## Design points implemented

1. **Stage placement / scope receipt** — adapter serves only the
   `emulation/scan` DAG stage. `run_operation` with no scope receipt
   raises `ScopeReceiptMissingError` by name and creates nothing;
   targets outside the receipt raise `ScopeViolationError`.
2. **Ability allowlist** — explicit per-engagement allowlist on the
   receipt. Impact/destructive abilities (or ban-listed ids) raise
   `DestructiveAbilityRefusedError`; off-allowlist abilities raise
   `AbilityNotAllowlistedError`; a profile with no cleanup ability
   raises `CleanupMissingError`.
3. **Evidence intake** — operation report + per-ability results are
   sha256-hashed (canonical JSON) at the boundary and stored as bronze
   records; the gold copy is produced by `redact_facts`, which replaces
   credential/token/secret/password/api-key/auth/session values with
   `[REDACTED]`. `suppression_allowed=False` on every record.
4. **Verification bridge** — every executed technique becomes a
   `Candidate` with `status="CANDIDATE"`, never a finding.
   `attempt_promotion()` raises `PromotionGateError` naming the missing
   gates (reproduction, control, min-privilege, ATT&CK mapping, D3FEND
   mapping; ATLAS mapping is seeded for AI techniques and D3FEND is
   still owed). Classification: success + no detection =
   `defence-hole-candidate`; failure = `inconclusive-debt`, and
   `Candidate.is_clean` is always `False` — failure is never clean.
5. **Agent lifecycle** — deployment and removal are receipted
   (`agent-deploy` / `agent-remove` receipts with hashes);
   `close_operation()` runs the agent-inventory exit gate and raises
   `AgentLeftoverError` naming the leftover agent(s) — a failed cycle.
6. **Lane closure** — client `None` or unreachable raises
   `LaneClosedError` naming lane `caldera`; `lane_status` reports
   `closed:caldera`. Core is unaffected by construction (adapter holds
   no core state).
7. **Response plugin** — autonomous actions are imported only as
   `ExternalAction(actor="caldera:response-plugin",
   is_mitred_decision=False)`; executing one as mitred's decision
   raises `AdapterError` by name.

## Test coverage (13 tests, prototype-package scope)

Required cases: happy-path mock operation → candidates + hashed
evidence; no-scope-receipt refusal; destructive-ability refusal;
missing-cleanup refusal; agent-leftover exit-gate failure;
adapter-absent lane closure; credential-fact redaction;
failure-ability → inconclusive, not clean. Plus: unreachable-adapter
lane closure, off-allowlist refusal, promotion-gate refusal,
clean-close receipts, Response-plugin external-only import.

## Honest limits

- Mock only: no REST transport, no real Caldera API v2 shapes, no
  version/digest pinning, no SIEM/EDR detection correlation (the mock
  scripts `detected` per ability).
- Redaction is key-name based; free-text secrets inside fact values
  are not scrubbed.
- Receipts are in-memory hashes, not signed stage receipts / ML-DSA
  transparency-log entries — that wiring is the Rust DAG's job.
- Promotion gates are state flags on the candidate; nothing in the
  prototype performs an actual reproduction or min-privilege check.
