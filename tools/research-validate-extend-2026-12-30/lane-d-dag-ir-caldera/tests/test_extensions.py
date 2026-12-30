"""Extension tests for lane D — one extension per sub-lane.
Run: python3 tests/test_extensions.py  (stdlib only)"""
import copy
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
FIN = os.path.expanduser("~/workspace/metis/finish")
sys.path.insert(0, os.path.join(FIN, "unified-dag-enforced-2026-12-26", "src"))
sys.path.insert(0, os.path.join(FIN, "caldera-adapter-prototype-2026-12-29", "src"))
sys.path.insert(0, os.path.join(FIN, "dec-streams-ir-fusion-2026-12-29", "src"))
sys.path.insert(0, os.path.join(FIN, "mitred-swiss-cheese-forensics-2026-12-29", "src"))
sys.path.insert(0, os.path.join(FIN, "mitred-ir-replay-2026-12-29", "src"))

from unified_dag_enforced import Gateway  # noqa: E402
import caldera_adapter as ca  # noqa: E402
import fusion as fus  # noqa: E402
import swiss_cheese as sc  # noqa: E402
import ir_replay as ir  # noqa: E402
from extensions import (ReiterationLedger, intake_order_invariance,  # noqa: E402
                        next_best_trajectory, diff_allowlist,
                        verify_exported_chain)

CTX = ("tenant-a", "agent-1", "target.example")


def complete(g, ctx=CTX):
    r = g.run_cycle(*ctx)
    while r["status"] == "paused_human_gate":
        r = g.run_cycle(*ctx, approval_token=r["approval_token"])
    return r


# 1. DAG extension ---------------------------------------------------------
def test_dag_reiteration_ledger_verifies_and_detects_tamper():
    g = Gateway({"scope": "authorised-only"})
    led = ReiterationLedger(CTX)
    for _ in range(3):
        complete(g)
        led.observe(g)
    v = led.verify(g)
    assert v["valid"] and v["cycles"] == 3, v
    # tamper a middle entry's terminal hash -> link mismatch
    bad = copy.deepcopy(led)
    bad.entries[1]["terminal_hash"] = "f" * 64
    assert not bad.verify(g)["valid"]
    # drop the middle cycle -> contiguity failure
    gap = copy.deepcopy(led)
    del gap.entries[1]
    r = gap.verify(g)
    assert not r["valid"] and "cycle_gap" in r["reason"], r


# 2. Replay extension ------------------------------------------------------
def test_replay_intake_order_invariance():
    events = list(ir.fixture_chain().events)
    orders = [list(range(7)), list(reversed(range(7))),
              [3, 0, 6, 1, 4, 2, 5], [5, 2, 0, 4, 6, 3, 1]]
    out = intake_order_invariance(events, 1800, orders)
    assert out["orders_tested"] == 4 and out["all_chains_verify"], out
    assert out["all_state_hashes_equal"], out


# 3. Swiss extension -------------------------------------------------------
def _branched_case():
    layers = (sc.Layer("eng", "Engineering", "latent"),
              sc.Layer("edge", "Edge", "active"),
              sc.Layer("mon", "Monitor", "active"))
    holes = (sc.Hole("H-A", "edge", "route A hole", -1000, None, "D3-A"),
             sc.Hole("H-B", "edge", "route B hole", -1000, None, "D3-B"),
             sc.Hole("H-C", "mon", "monitor hole", -1000, None, "D3-C"),
             sc.Hole("H-ROOT", "eng", "origin hole shared by both routes",
                     -1000, None, "D3-R"))
    events = (
        sc.Event("b1", -500, "bug", "origin bug", holes_used=("H-ROOT",),
                 attack="T1190", d3fend="D3-R", evidence="ev:b1"),
        sc.Event("a2", 0, "exploit", "route A exploit", parents=("b1",),
                 holes_used=("H-A",), attack="T1190", d3fend="D3-A",
                 evidence="ev:a2"),
        sc.Event("b2", 0, "exploit", "route B exploit", parents=("b1",),
                 holes_used=("H-B",), attack="T1190", d3fend="D3-B",
                 evidence="ev:b2"),
        sc.Event("i3", 500, "impact", "impact via either route",
                 parents=("a2", "b2"), holes_used=("H-C",),
                 attack="T1486", d3fend="D3-C", evidence="ev:i3"),
    )
    return sc.Case(layers, holes, events)


def test_swiss_rerouting_adversary_finds_alternate_route():
    case = _branched_case()
    out = next_best_trajectory(case, "H-A", -1000)
    # Route A falls; the adversary reroutes through route B to impact.
    assert out["trajectory_still_exists"] and out["impact_survives"], out
    assert out["next_best_trajectory"] == ["b1", "b2", "i3"], out
    assert out["prevention_claim_allowed"] is False, out
    # Next leverage among survivors: the shared origin hole H-ROOT
    # prevents all 3 survivors, route B's hole H-B prevents 2 (b2, i3).
    assert out["next_leverage"][0]["hole"] == "H-ROOT", out
    assert out["next_leverage"][0]["prevented_among_survivors"] == 3, out
    assert out["next_leverage"][1]["hole"] == "H-B", out
    assert out["next_leverage"][1]["prevented_among_survivors"] == 2, out


def test_swiss_no_reroute_on_original_fixture_honest_prevention():
    case = sc.fixture_case()
    out = next_best_trajectory(case, "H-ID", -3600)
    # Linear chain: closing the identity hole early leaves only the bug;
    # no surviving trajectory — prevention claim allowed FOR THIS CHAIN
    # only (function labels it counterfactual, never a fact).
    assert out["survived"] == ["e1"], out
    assert out["trajectory_still_exists"] is False, out
    assert out["prevention_claim_allowed"] is True, out
    assert out["label"] == "counterfactual_not_a_fact", out


# 4. Caldera extension -----------------------------------------------------
def test_caldera_allowlist_diff_default_deny():
    receipt = ca.ScopeReceipt(
        receipt_id="rcpt-1", authorised_targets=("host:lab-1",),
        agent_group="lab", profile="p",
        ability_allowlist=("ab-disc", "ab-clean", "ab-legacy"))
    upstream_v2 = [
        ca.Ability("ab-disc", "discovery", "T1083"),
        ca.Ability("ab-clean", "cleanup", "T1070", is_cleanup=True),
        ca.Ability("ab-new", "new discovery", "T1046"),               # added upstream
        ca.Ability("ab-wipe2", "new destructive", "T1485", destructive=True),  # added, destructive
        # ab-legacy removed upstream
    ]
    d = diff_allowlist(receipt, upstream_v2)
    assert d["new_upstream_not_allowlisted"] == ["ab-new", "ab-wipe2"], d
    assert d["new_upstream_destructive_not_allowlisted"] == ["ab-wipe2"], d
    assert d["stale_allowlisted_missing_upstream"] == ["ab-legacy"], d
    assert d["unchanged_allowlisted"] == ["ab-clean", "ab-disc"], d
    assert d["allowlist_extended"] is False, d
    assert d["effective_allowlist_after_diff"] == ["ab-clean", "ab-disc"], d
    # And the adapter itself still refuses the new upstream ability:
    adapter = ca.CalderaAdapter(ca.MockCalderaClient())
    try:
        adapter.run_operation(receipt,
                              [upstream_v2[1], upstream_v2[2]], ["host:lab-1"])
        assert False, "new upstream ability must not be allowlisted by drift"
    except ca.AbilityNotAllowlistedError:
        pass


# 5. Fusion extension ------------------------------------------------------
def _export(pipe):
    return [{"stage": r.stage, "prev_hash": r.prev_hash,
             "payload": r.payload, "hash": r.hash} for r in pipe.receipts]


def test_fusion_exported_chain_verifier_and_graft_detection():
    pa = fus.FusionPipeline()
    pa.run_cycle(fus.fixture_incident(), contain_approved=True)
    exp_a = _export(pa)
    v = verify_exported_chain(exp_a)
    assert v["valid"] and v["receipts"] == 8, v

    inc_b = fus.fixture_incident()
    inc_b["incident_id"] = "INC-FIXTURE-2"
    pb = fus.FusionPipeline()
    pb.run_cycle(inc_b, contain_approved=True)
    exp_b = _export(pb)
    assert verify_exported_chain(exp_b)["valid"]
    # Graft incident B's replay receipt into incident A's chain.
    grafted = copy.deepcopy(exp_a)
    grafted[3] = exp_b[3]
    r = verify_exported_chain(grafted)
    assert not r["valid"], r
    # Tamper a payload in place.
    tampered = copy.deepcopy(exp_a)
    tampered[0]["payload"] = {"incident": "FORGED", "scope": []}
    assert not verify_exported_chain(tampered)["valid"]


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    passed = 0
    for f in fns:
        f()
        passed += 1
        print("ok", f.__name__)
    print(f"{passed}/{len(fns)} passed (extension tests, lane-d scope)")
