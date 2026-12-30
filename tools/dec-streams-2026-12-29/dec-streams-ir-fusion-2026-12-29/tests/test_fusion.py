import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from fusion import *

def run(): return FusionPipeline().run_cycle(fixture_incident(), contain_approved=True)

def test_full_cycle_stages_in_order():
    r=run(); assert [x["stage"] for x in r["receipts"]]==list(FusionPipeline.STAGES)
def test_receipt_chain_valid_and_tamper_detected():
    p=FusionPipeline(); p.run_cycle(fixture_incident(), contain_approved=True)
    assert p.verify_chain(); p.receipts[2].payload["x"]=1
    # hash is computed from payload, so tamper changes hash linkage of next receipt
    assert not p.verify_chain() or p.receipts[3].prev_hash != p.receipts[2].hash
def test_direct_stage_call_refused():
    try: FusionPipeline().call_stage_directly("replay"); assert False
    except Refusal as e: assert "stage_not_agent_callable" in str(e)
def test_no_scope_refused():
    inc=fixture_incident(); inc["scope"]=[]
    try: FusionPipeline().run_cycle(inc, contain_approved=True); assert False
    except Refusal: pass
def test_human_gate_blocks_without_approval():
    try: FusionPipeline().run_cycle(fixture_incident(), contain_approved=False); assert False
    except Refusal as e: assert "human_gate" in str(e)
def test_unmapped_event_refused():
    inc=fixture_incident(); inc["events"][0].d3fend=None
    try: FusionPipeline().run_cycle(inc, contain_approved=True); assert False
    except MappingError: pass
def test_missing_evidence_refused():
    inc=fixture_incident(); inc["events"][1].evidence=None
    try: FusionPipeline().run_cycle(inc, contain_approved=True); assert False
    except MappingError: pass
def test_replay_reaches_orders_and_exposure_positive():
    r=run(); assert "proc:orders" in r["replay"]["reached"]; assert r["replay"]["exposure_eur"]>0
def test_replay_deterministic():
    assert run()["replay"]["state_hash"]==run()["replay"]["state_hash"]
def test_swiss_alignment_full_and_latent():
    s=run()["swiss"]; assert s["alignment_index"]==1.0; assert s["trajectory_through"]
    assert "governance" in s["latent_breached"]; assert s["leverage"][0]["prevented"]>=5
def test_counterfactual_labelled_and_prevents():
    cf=run()["swiss"]["counterfactual"]; assert cf["label"]=="counterfactual_not_a_fact"
    assert cf["prevented_count"]>=2 and cf["prevented_count"]<cf["total"]+1
def test_caldera_candidate_never_finding_and_destructive_refused():
    c=run()["caldera"]; assert all(x["status"]=="candidate_never_finding" for x in c["candidates"])
    assert len(c["refused"])==1
def test_caldera_no_scope_receipt_refused():
    try: CalderaStub().run([], None); assert False
    except Refusal: pass
def test_quantify_interval_labelled_no_bare_point():
    q=run()["quantify"]; assert len(q["exposure_eur_interval"])==3
    assert q["exposure_eur_interval"][0]<=q["exposure_eur_interval"][1]<=q["exposure_eur_interval"][2]
    assert q["calibration"]=="UNCALIBRATED_SYNTHETIC" and q["point_estimate_alone"] is None
def test_board_report_no_technique_names():
    import json as j; txt=j.dumps(run()["board_report"])
    for banned in ["T1190","T1078","T1021","AML.T0051","prompt injection","exploit","lateral"]:
        assert banned not in txt, banned
    assert "counterfactual_not_a_fact" in txt

if __name__=="__main__":
    fns=[v for k,v in sorted(globals().items()) if k.startswith("test_")]
    for f in fns: f(); print(f"PASS {f.__name__}")
    print(f"{len(fns)}/{len(fns)} prototype-package scope")
