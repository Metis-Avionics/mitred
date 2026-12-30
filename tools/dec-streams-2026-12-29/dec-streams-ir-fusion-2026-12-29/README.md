# December IR fusion — one prototype pipeline (2026-12-29)

Local prototype only. Nothing pushed, merged, published, sent or submitted.
Scope label: **15/15 tests, prototype-package scope**, synthetic fixture.

## Plain verdict

**Yes — the five December lanes fuse cleanly into one pipeline.** A single
`FusionPipeline.run_cycle(incident, contain_approved=...)` call drives the
whole chain; stages are not individually callable (`stage_not_agent_callable`).
Each stage mints a hash-chained receipt bound to its predecessor, so the
fusion inherits the unified-DAG discipline rather than re-describing it.

## Pipeline

```
declare → preserve → triage (human gate) → replay → swiss → caldera → quantify → report
```

| Stage | Fused from | Behaviour |
|---|---|---|
| declare | IR responders + unified DAG | Fail-closed: empty scope refuses |
| preserve | IR responders / replay custody | Dedupe by (source, event_id), clock-offset-corrected order, hash custody; framework mapping validated at entry |
| triage | IR responders | Containment is a human gate; approval cannot waive missing preservation (no chain → refuse before gate) |
| replay | IR replay | Hyperedge reachability (graph) + centroid drift / cosine-nearest (vector); deterministic fold, identical state hash on re-fold; €/h exposure integrated over window |
| swiss | Swiss-cheese forensics | Hole alignment at replay end, latent vs active, leverage ranking, framework coverage; mapping fail-closed (no D3FEND / no evidence / no ATT&CK-or-ATLAS → `MappingError`) |
| caldera | Caldera map (design only) | Mock stub, no network/execution: non-destructive abilities → `candidate_never_finding` (verdict None); destructive abilities refused by name; no scope receipt → refuse |
| quantify | IR responders | Interval only [low, mid, high], labelled `UNCALIBRATED_SYNTHETIC`, no bare point estimate |
| report | All | Board altitude: money, processes at risk, layers failed, decision, NIS2 clock (24h / 72h / 30d) — **no technique names or framework IDs** (test-proven); mappings live in the annex |

Counterfactual containment branch sits inside the Swiss stage output:
containing `host:ws-114` at t=900s prevents 3/5 events with modelled exposure
avoided — labelled `counterfactual_not_a_fact` everywhere it appears, and
the factual chain is untouched.

## Measured (fixture, `evidence/run.txt`)

- Tests **15/15 prototype-package scope**.
- Receipt chain valid; tamper breaks linkage (test-proven).
- Replay: seed identity reaches orders process + egress; exposure €13,333
  (€40,000/h active over the replay window); centroid drift 1.1576.
- Swiss: alignment **1.0** (6/6 layers), latent governance + engineering
  breached, top leverage = engineering hole (5 events prevented).
- Caldera stub: 1 candidate, 1 destructive ability refused.
- Quantify interval: [€8,000, €13,333, €21,333] `UNCALIBRATED_SYNTHETIC`.

## Limits

- Synthetic fixture only: causality, holes, embeddings (hand-set 3-d) and
  €/h are declared, not discovered; no live incident, Caldera instance,
  EDR/SIEM or customer data touched.
- Receipts are plain SHA-256 hash-chaining (no HMAC/ML-DSA signing,
  persistence, or expiry as in the Rust DAG design); signing is January work.
- Alignment index is a count ratio, not a probability. Counterfactual
  prevention assumes the recorded causal graph is complete.
- Caldera stub proves the adapter contract (scope gate, candidate bridge,
  destructive refusal), not any real operation.
- Python prototype; Rust wiring onto the DAG spine remains January work
  after P0 consolidation.

## Files

- `src/fusion.py` — single-module prototype + fixture + demo
- `tests/test_fusion.py` — 15 tests, direct runner (`python3 tests/test_fusion.py`)
- `evidence/run.txt` — test transcript + demo summary

## Sources fused

`mitred-incident-responders-2026-12-29/`, `mitred-ir-replay-2026-12-29/`,
`mitred-swiss-cheese-forensics-2026-12-29/`, `mitred-caldera-map-2026-12-29/`
(design only — no Caldera run), `unified-dag-enforced-2026-12-26/`.
