# Mitred Swiss-cheese forensics — defence holes, framework mapping, bug→exploit traceability

Date: 2026-12-29. Local prototype only; nothing pushed or sent.
Scope label: **11/11 tests, prototype-package scope**, synthetic fixture.

## Verdict

Yes — Leo's aviation borrowing works as a forensic model, not just a metaphor.
Reason's Swiss-cheese model gives mitred the missing *why* layer above the IR
replay: the replay shows what happened and when; the cheese shows which
defence layers had holes, which were latent (organisational) versus active
failures, when they aligned into a trajectory, and which single fix would
have broken the chain. Framework mapping (ATT&CK + ATLAS for AI systems +
D3FEND defence + CWE) is enforced fail-closed at record entry, so the
bug → vuln → exploit → impact chain is traceable end to end with evidence
references and a hash chain, or it does not enter the record at all.

## Model

- **Layers** (fixture): governance and secure engineering as *latent*
  conditions; identity, network segmentation, detection and AI guardrails as
  *active* layers. Each hole carries open/close times and the D3FEND
  countermeasure that should have covered it.
- **Events**: staged `bug → vuln → exploit → escalation → lateral →
  ai_abuse → impact`, each with causal parents, holes used, ATT&CK and/or
  ATLAS technique, D3FEND defence, CWE where applicable, and an evidence
  reference. Unmapped or evidence-free events are refused (`MappingError`) —
  Leo's obligatory framework/defence logging rule, mechanised.
- **Forensic chain**: events are hash-chained over all mapped fields;
  tampering with any recorded event breaks verification (test-proven).
  `trace(impact)` walks causal ancestry back to the originating bug.
- **Alignment**: at any replay instant, which layers have open holes, the
  alignment index (breached/total), latent layers breached, and whether a
  trajectory passes through every layer.
- **Counterfactuals**: closing a hole at time *t* recomputes prevented
  downstream events (direct use, or all parents prevented). Labelled
  `counterfactual_not_a_fact`; the factual chain is untouched.
- **Hole leverage**: holes ranked by events prevented if closed from opening.
- **Board view**: layers, alignment, highest-leverage fix, decision sentence —
  no technique names (test-proven); framework detail lives in the annex data.

## Measured (fixture)

- At exploit time (t=0) all 6 layers breached, alignment index **1.0**,
  trajectory through; latent layers governance + engineering both breached —
  the incident was loaded 90 days before it fired.
- Closing the identity/token hole (t=7200) drops alignment to **0.8333** and
  breaks the trajectory: any one layer holding is enough, which is the
  operational content of defence-in-depth.
- Counterfactual: closing the identity hole before the vuln stage prevents
  **6 of 7** events (all but the originating bug); late closure of the
  detection hole saves strictly less than early closure (test-proven).
- Leverage ranking: latent engineering and governance holes **7/7** events
  prevented, identity 6, detection 5, network 3, AI guardrails 2. Reason's
  point falls out of the arithmetic: fix latent conditions first.
- Framework coverage: 7/7 events D3FEND-mapped, 6 ATT&CK, 1 ATLAS
  (AML.T0051 LLM prompt injection for the AI-abuse stage), 4 CWE.
- Replay is a deterministic fold: identical state hash on re-fold, events
  correctly time-scoped.

## Why this matters for IR + execs

- **Holes, not just events**: responders and executives see the same picture —
  which layers failed, which failures were latent organisational conditions
  versus active misses, and when alignment became a trajectory.
- **Forensic traceability of weaponisation**: bug (commit evidence) → vuln
  (probe) → exploit (log) → escalation → lateral → AI abuse (trace) → impact
  (case), each step framework-mapped and hash-linked. That is the auditable
  answer to "how did a bug become an exploit here?" for board, regulator and
  insurer, with ATLAS covering the AI-system leg that ATT&CK alone misses and
  D3FEND naming the defence that should have held at each hole.
- **Priced, prioritised remediation**: leverage ranking turns the cheese into
  a fix order; combined with the IR replay's priced blast radius and the
  Sharpe/CVaR panel, the board decision is "close this hole, prevent this
  much of the chain, for this cost" — companion metrics, never headline alone.

## Limits

- Synthetic fixture: layers, holes, timings and causality are declared, not
  discovered. Real hole detection (config/code/control telemetry per layer)
  is the hard part and is unbuilt.
- Alignment index is a count ratio, not a probability; hole sizes/severities
  and partial controls are not modelled. Do not quote it as risk.
- Framework IDs are fixture mappings; production must resolve against the
  signed framework dataset releases (full-ingestion pack) and refuse unknown
  IDs, not merely absent ones.
- Hash chain proves integrity since recording, not truth at capture; evidence
  references are strings here, not verified artifacts.
- Python prototype, HMAC-free plain SHA-256 chaining; Rust wiring onto the
  DAG spine (signed receipts, ML-DSA) is January work after P0 consolidation.
- Counterfactual prevention assumes the recorded causal graph is complete;
  alternate attacker paths around a closed hole are not modelled — closing a
  hole prevents *this* chain, not the adversary.

## Files

- `src/swiss_cheese.py` — model, alignment, replay, counterfactuals, fixture
- `tests/test_swiss_cheese.py` — 11 tests, direct runner
- `evidence/run.json` — full fixture run output
- `evidence/tests.txt` — test transcript
