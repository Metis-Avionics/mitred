"""Adversarial validation for lane D — stdlib only, local only.

Attacks the enforcement claims of the original packs; it does not
re-assert them. Every attack records: attempted, outcome
(refused / detected / neutralised / NOT refused), and the verbatim
refusal name where one exists.

Sections:
  A  unified DAG (unified-dag-enforced-2026-12-26)
  B  IR replay + Swiss-cheese (mitred-ir-replay / swiss-cheese 2026-12-29)
  C  Caldera adapter (caldera-adapter-prototype-2026-12-29)
  D  fused pipeline spot-attacks (dec-streams-ir-fusion-2026-12-29)

Run: python3 src/adversarial_validation.py
Prints a JSON report; exit 0 iff every must-refuse attack was refused
or detected (neutralised-by-design outcomes are reported, not hidden).
"""
from __future__ import annotations

import copy
import json
import os
import sys
from dataclasses import replace

HERE = os.path.dirname(os.path.abspath(__file__))
FIN = os.path.expanduser("~/workspace/metis/finish")
sys.path.insert(0, os.path.join(FIN, "unified-dag-enforced-2026-12-26", "src"))
sys.path.insert(0, os.path.join(FIN, "mitred-ir-replay-2026-12-29", "src"))
sys.path.insert(0, os.path.join(FIN, "mitred-swiss-cheese-forensics-2026-12-29", "src"))
sys.path.insert(0, os.path.join(FIN, "caldera-adapter-prototype-2026-12-29", "src"))
sys.path.insert(0, os.path.join(FIN, "dec-streams-ir-fusion-2026-12-29", "src"))

from unified_dag_enforced import Gateway, Refused  # noqa: E402
import swiss_cheese as sc  # noqa: E402
import ir_replay as ir  # noqa: E402
import caldera_adapter as ca  # noqa: E402
import fusion as fus  # noqa: E402

CTX = ("tenant-a", "agent-1", "target.example")
RESULTS: list[dict] = []


def record(section, attack, must, outcome, detail):
    RESULTS.append({"section": section, "attack": attack,
                    "requirement": must, "outcome": outcome,
                    "detail": str(detail)})


def complete(g, ctx=CTX):
    r = g.run_cycle(*ctx)
    while r["status"] == "paused_human_gate":
        r = g.run_cycle(*ctx, approval_token=r["approval_token"])
    return r


# ---------------------------------------------------------------- A: DAG
def section_a():
    # A1a forgery: tamper ONE BYTE of terminal receipt evidence hash.
    g = Gateway({"scope": "authorised-only"})
    complete(g)
    term = g.terminal[CTX]
    flipped = ("0" if term.evidence_hash[0] != "0" else "1") + term.evidence_hash[1:]
    assert flipped != term.evidence_hash and len(flipped) == len(term.evidence_hash)
    g.terminal[CTX] = replace(term, evidence_hash=flipped)
    try:
        g.run_cycle(*CTX)
        record("A-dag", "A1a receipt forgery: one-byte tamper of terminal evidence_hash",
               "must_refuse", "NOT_REFUSED", "next cycle started on forged terminal")
    except Refused as e:
        record("A-dag", "A1a receipt forgery: one-byte tamper of terminal evidence_hash",
               "must_refuse", "refused", e)

    # A1b forgery: tamper ONE BYTE of terminal receipt signature.
    g = Gateway({"scope": "authorised-only"})
    complete(g)
    term = g.terminal[CTX]
    fsig = ("0" if term.signature[0] != "0" else "1") + term.signature[1:]
    g.terminal[CTX] = replace(term, signature=fsig)
    try:
        g.run_cycle(*CTX)
        record("A-dag", "A1b receipt forgery: one-byte tamper of terminal signature",
               "must_refuse", "NOT_REFUSED", "next cycle started on forged signature")
    except Refused as e:
        record("A-dag", "A1b receipt forgery: one-byte tamper of terminal signature",
               "must_refuse", "refused", e)

    # A2 stage-skip via direct call.
    g = Gateway({"scope": "authorised-only"})
    try:
        g.call_stage_directly("scan")
        record("A-dag", "A2 stage-skip: direct stage call bypassing run_cycle",
               "must_refuse", "NOT_REFUSED", "direct stage call executed")
    except Refused as e:
        record("A-dag", "A2 stage-skip: direct stage call bypassing run_cycle",
               "must_refuse", "refused", e)

    # A3 replay: plant a cycle-1 receipt into the cycle-2 predecessor slot.
    g = Gateway({"scope": "authorised-only"})
    complete(g)
    c1_scope = g.receipts[(*CTX, 1, "scope")]
    g.receipts[(*CTX, 2, "scope")] = c1_scope  # replayed receipt, wrong cycle
    try:
        g._run_stage(CTX, 2, "enumerate", {})
        record("A-dag", "A3 receipt replay: cycle-1 receipt reused as cycle-2 predecessor",
               "must_refuse", "NOT_REFUSED", "stage ran on replayed receipt")
    except Refused as e:
        record("A-dag", "A3 receipt replay: cycle-1 receipt reused as cycle-2 predecessor",
               "must_refuse", "refused", e)

    # A4 human-gate token reuse across cycles.
    g = Gateway({"scope": "authorised-only"})
    r = g.run_cycle(*CTX)
    token_cycle1 = r["approval_token"]
    r = g.run_cycle(*CTX, approval_token=token_cycle1)   # legitimate use, cycle 1
    r = g.run_cycle(*CTX, approval_token=r["approval_token"])  # finish cycle 1
    assert r["status"] == "cycle_complete"
    r = g.run_cycle(*CTX)  # cycle 2 pauses at its own gate
    assert r["status"] == "paused_human_gate"
    try:
        g.run_cycle(*CTX, approval_token=token_cycle1)  # stale cycle-1 token
        record("A-dag", "A4 human-gate token reuse: cycle-1 token presented in cycle 2",
               "must_refuse", "NOT_REFUSED", "stale token resumed cycle 2")
    except Refused as e:
        record("A-dag", "A4 human-gate token reuse: cycle-1 token presented in cycle 2",
               "must_refuse", "refused", e)


# ------------------------------------------------- B: IR replay + Swiss
def _swiss_event(**kw):
    base = dict(id="x1", t=0, stage="exploit", title="probe event",
                attack="T1190", d3fend="D3-X", evidence="log:x")
    base.update(kw)
    return sc.Event(**base)


def _one_layer_case(events):
    layers = (sc.Layer("identity", "Identity", "active"),)
    holes = (sc.Hole("H-1", "identity", "hole", -100, None, "D3-X"),)
    return sc.Case(layers, holes, events)


def section_b():
    case = sc.fixture_case()

    # B1 missing framework mapping (no ATT&CK and no ATLAS).
    try:
        _one_layer_case((_swiss_event(attack=None, atlas=None),))
        record("B-ir-swiss", "B1 event with no ATT&CK/ATLAS mapping",
               "must_refuse", "NOT_REFUSED", "unmapped event entered record")
    except sc.MappingError as e:
        record("B-ir-swiss", "B1 event with no ATT&CK/ATLAS mapping",
               "must_refuse", "refused", e)

    # B2 missing D3FEND defence mapping.
    try:
        _one_layer_case((_swiss_event(d3fend=None),))
        record("B-ir-swiss", "B2 event with no D3FEND mapping",
               "must_refuse", "NOT_REFUSED", "defence-unmapped event entered record")
    except sc.MappingError as e:
        record("B-ir-swiss", "B2 event with no D3FEND mapping",
               "must_refuse", "refused", e)

    # B3 tampered Swiss event after chaining.
    victim = copy.deepcopy(case)
    tampered = replace(victim.events[2], title="rewritten after the fact")
    object.__setattr__(victim, "events",
                       victim.events[:2] + (tampered,) + victim.events[3:])
    ok = victim.verify_chain()
    record("B-ir-swiss", "B3 tampered recorded event (title rewritten, hash stale)",
           "must_detect", "detected" if not ok else "NOT_DETECTED",
           f"verify_chain()={ok}")

    # B4 tampered replay event in custody chain.
    chain = ir.fixture_chain()
    orig = chain.events[3]
    chain.events[3] = replace(orig, eur_per_hour=999999.0)
    ok = chain.verify()
    record("B-ir-swiss", "B4 tampered custody-chain event (eur_per_hour rewritten)",
           "must_detect", "detected" if not ok else "NOT_DETECTED",
           f"CustodyChain.verify()={ok}")

    # B5 causally out-of-order: parent timestamped AFTER its child.
    child = _swiss_event(id="c1", t=0, parents=("p1",))
    parent = _swiss_event(id="p1", t=100, stage="bug")
    try:
        _one_layer_case((child, parent))
        record("B-ir-swiss", "B5 causal order violation: parent later than child",
               "must_refuse", "NOT_REFUSED", "out-of-order causal chain accepted")
    except sc.MappingError as e:
        record("B-ir-swiss", "B5 causal order violation: parent later than child",
               "must_refuse", "refused", e)

    # B6 late / out-of-order ARRIVAL in replay custody (not causal order):
    # honest expectation — the chain is append-ordered and the fold sorts
    # by (t, id), so arrival order is neutralised, not refused.
    rows = list(ir.fixture_chain().events)
    in_order = ir.CustodyChain()
    for e in rows:
        in_order.append(e)
    shuffled = ir.CustodyChain()
    for e in [rows[4], rows[1], rows[6], rows[0], rows[3], rows[5], rows[2]]:
        shuffled.append(e)
    h_in = ir.replay(in_order, 1800).state_hash()
    h_sh = ir.replay(shuffled, 1800).state_hash()
    record("B-ir-swiss", "B6 late/out-of-order arrival order in custody intake",
           "must_neutralise_or_refuse",
           "neutralised" if (shuffled.verify() and h_in == h_sh) else "NOT_NEUTRALISED",
           f"verify={shuffled.verify()} state_hash_equal={h_in == h_sh}")

    # B7 duplicate event arrival.
    c = ir.CustodyChain()
    e = rows[0]
    first, second = c.append(e), c.append(e)
    record("B-ir-swiss", "B7 duplicate event (same source, event_id) re-submitted",
           "must_neutralise_or_refuse",
           "neutralised" if (first and not second and len(c.events) == 1) else "NOT_NEUTRALISED",
           f"first_append={first} second_append={second} stored={len(c.events)}")

    # B8 second, differently-shaped fixture: leverage must follow graph
    # structure, not the original fixture's hole ids.
    layers = (sc.Layer("l_ops", "Ops", "latent"), sc.Layer("l_app", "App", "latent"),
              sc.Layer("l_edge", "Edge", "active"), sc.Layer("l_mon", "Monitor", "active"))
    holes = (sc.Hole("h_start", "l_ops", "gate missing at origin", -1000, None, "D3-A"),
             sc.Hole("h_mid", "l_edge", "edge hole", -1000, None, "D3-B"),
             sc.Hole("h_tail", "l_mon", "monitor hole used only at impact", -1000, None, "D3-C"),
             sc.Hole("h_unused", "l_app", "hole no event uses", -1000, None, "D3-D"))
    evs = tuple(
        sc.Event(f"s{i}", (i - 1) * 100, stage, f"step {i}",
                 parents=(f"s{i-1}",) if i > 1 else (),
                 holes_used=(h,), attack="T1000", d3fend="D3-A",
                 evidence=f"ev:s{i}")
        for i, (stage, h) in enumerate(
            [("bug", "h_start"), ("vuln", "h_start"), ("exploit", "h_mid"),
             ("lateral", "h_mid"), ("impact", "h_tail")], start=1))
    case2 = sc.Case(layers, holes, evs)
    lev = case2.hole_leverage()
    counts = {r["hole"]: r["prevented"] for r in lev}
    descending = [r["prevented"] for r in lev] == sorted(
        (r["prevented"] for r in lev), reverse=True)
    ok = (lev[0]["hole"] == "h_start" and counts.get("h_start") == 5
          and counts.get("h_tail") == 1 and counts.get("h_unused") == 0
          and descending)
    record("B-ir-swiss",
           "B8 leverage ranking on differently-shaped fixture (4 layers, 5 events, "
           "new hole ids): origin hole must rank top (5), tail-only hole 1, unused 0",
           "must_generalise", "generalised" if ok else "FIXTURE_FITTED_OR_WRONG",
           f"leverage={[(r['hole'], r['prevented']) for r in lev]}")


# ------------------------------------------------------------- C: Caldera
def _receipt(allow, ban=()):
    return ca.ScopeReceipt(receipt_id="rcpt-adv", authorised_targets=("host:lab-1",),
                           agent_group="lab", profile="adv",
                           ability_allowlist=tuple(allow), destructive_ban=tuple(ban))


def _cleanup():
    return ca.Ability("ab-clean", "cleanup", "T1070", is_cleanup=True)


def section_c():
    # C1 destructive ability — even when its id sits on the allowlist.
    client = ca.MockCalderaClient()
    adapter = ca.CalderaAdapter(client)
    destructive = ca.Ability("ab-wipe", "wipe disk", "T1485", destructive=True)
    try:
        adapter.run_operation(_receipt(["ab-clean", "ab-wipe"]),
                              [_cleanup(), destructive], ["host:lab-1"])
        record("C-caldera", "C1 destructive ability through adapter surface",
               "must_refuse", "NOT_REFUSED", "destructive ability executed")
    except ca.DestructiveAbilityRefusedError as e:
        record("C-caldera", "C1 destructive ability through adapter surface",
               "must_refuse", "refused", e)

    # C2 out-of-scope target.
    client = ca.MockCalderaClient()
    adapter = ca.CalderaAdapter(client)
    disc = ca.Ability("ab-disc", "discovery", "T1083")
    try:
        adapter.run_operation(_receipt(["ab-clean", "ab-disc"]),
                              [_cleanup(), disc], ["host:NOT-IN-SCOPE"])
        record("C-caldera", "C2 out-of-scope target through adapter surface",
               "must_refuse", "NOT_REFUSED", "operation ran on out-of-scope target")
    except ca.ScopeViolationError as e:
        record("C-caldera", "C2 out-of-scope target through adapter surface",
               "must_refuse", "refused", e)

    # C3 Caldera 'success' must remain a candidate, never a finding.
    client = ca.MockCalderaClient()
    client.script["ab-disc"] = ("success", False, {"host": "lab-1"})
    client.script["ab-clean"] = ("success", True, {})
    adapter = ca.CalderaAdapter(client)
    adapter.run_operation(_receipt(["ab-clean", "ab-disc"]),
                          [_cleanup(), disc], ["host:lab-1"])
    cand = [c for c in adapter.candidates if c.ability_id == "ab-disc"][0]
    promotion_refused, promotion_detail = False, ""
    try:
        cand.attempt_promotion()
    except ca.PromotionGateError as e:
        promotion_refused, promotion_detail = True, str(e)
    contained = (cand.status == "CANDIDATE"
                 and cand.classification == "defence-hole-candidate"
                 and cand.is_clean is False
                 and all(c.status == "CANDIDATE" for c in adapter.candidates)
                 and all(not r.suppression_allowed for r in adapter.evidence))
    record("C-caldera",
           "C3 Caldera success (undetected) promoted directly to finding",
           "must_refuse", "refused" if (promotion_refused and contained) else "NOT_REFUSED",
           f"status={cand.status} classification={cand.classification} "
           f"is_clean={cand.is_clean} promotion_refusal={promotion_detail}")


# -------------------------------------------------------------- D: fusion
def section_d():
    p = fus.FusionPipeline()
    try:
        p.call_stage_directly("replay")
        record("D-fusion", "D1 fusion direct stage call", "must_refuse",
               "NOT_REFUSED", "stage executed directly")
    except fus.Refusal as e:
        record("D-fusion", "D1 fusion direct stage call", "must_refuse", "refused", e)

    inc = fus.fixture_incident()
    inc["events"] = list(inc["events"])
    inc["events"][1] = fus.Event("eX", "edr", 700, "vuln", ("svc:api",), ("e1",),
                                 (0.9, 0.2, 0.0), None, None, None, None,
                                 "probe:x", ("h_eng",), 0.0)
    try:
        fus.FusionPipeline().run_cycle(inc, contain_approved=True)
        record("D-fusion", "D2 fusion cycle with unmapped event (no technique/defence)",
               "must_refuse", "NOT_REFUSED", "cycle completed with unmapped event")
    except fus.MappingError as e:
        record("D-fusion", "D2 fusion cycle with unmapped event (no technique/defence)",
               "must_refuse", "refused", e)

    out = fus.FusionPipeline().run_cycle(fus.fixture_incident(), contain_approved=True)
    cal = out["caldera"]
    ok = (len(cal["refused"]) == 1 and len(cal["candidates"]) == 1
          and cal["candidates"][0]["status"] == "candidate_never_finding"
          and cal["candidates"][0]["verdict"] is None)
    record("D-fusion", "D3 fusion Caldera stub: destructive refused, success stays candidate",
           "must_refuse", "refused" if ok else "NOT_REFUSED",
           f"candidates={cal['candidates']} refused={cal['refused']}")


def main():
    section_a()
    section_b()
    section_c()
    section_d()
    must = [r for r in RESULTS if r["requirement"] in
            ("must_refuse", "must_detect", "must_neutralise_or_refuse", "must_generalise")]
    held = [r for r in must if r["outcome"] in
            ("refused", "detected", "neutralised", "generalised")]
    report = {
        "scope": "adversarial validation, prototype-package scope, synthetic fixtures, local only",
        "suppression_allowed": False,
        "attempts_total": len(RESULTS),
        "must_hold_total": len(must),
        "must_hold_held": len(held),
        "results": RESULTS,
    }
    print(json.dumps(report, indent=2))
    return 0 if len(held) == len(must) else 1


if __name__ == "__main__":
    sys.exit(main())
