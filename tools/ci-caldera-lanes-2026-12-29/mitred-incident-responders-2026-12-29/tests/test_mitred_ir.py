import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parents[1] / "src"))
from mitred_ir import *

def fixture_cycle():
    c = IncidentCycle("INC-1", "tenant-a", authority="CISO-declared")
    evs = [Event("edr", "e2", 2000, "process", "host-1", "svc", clock_offset_s=120),
           Event("siem", "e1", 1000, "auth", "vpn-1", "alice"),
           Event("edr", "e2", 2000, "process", "host-1", "svc", clock_offset_s=120),  # dup
           Event("idp", "e3", 1500, "auth", "host-1", "alice")]  # late arrival
    for e in evs: c.custody.ingest(e)
    return c

def test_custody_dedupe_late_and_timeline_clock_corrected():
    c = fixture_cycle()
    assert c.custody.duplicates == 1 and len(c.custody.entries) == 3
    assert [e["event_id"] for e in c.custody.timeline()] == ["e1", "e3", "e2"]  # 1880 corrected
    assert c.custody.entries[-1]["late_arrival"] is True and c.custody.verify()

def test_custody_tamper_detected():
    c = fixture_cycle(); c.custody.entries[0]["event"]["asset"] = "host-9"
    assert not c.custody.verify()

def test_no_authority_refuses_declare():
    c = IncidentCycle("INC-2", "t", authority="")
    try: c.run_stage("declare", {}); assert False
    except Refusal as r: assert "no_response_authority" in str(r)

def test_stage_order_forced():
    c = fixture_cycle(); c.run_stage("declare", {})
    try: c.run_stage("scope_blast", {}); assert False
    except Refusal as r: assert "missing_predecessors" in str(r)

def test_human_gate_containment_and_single_use():
    c = fixture_cycle()
    for s in ["declare", "preserve", "triage", "scope_blast"]: c.run_stage(s, {})
    try: c.run_stage("contain_decision", {}); assert False
    except Refusal as r: assert "human_gate" in str(r)
    tok = c.issue_approval("contain_decision")
    c.run_stage("contain_decision", {"action": "isolate host-1 via customer EDR"}, tok)
    try: c.run_stage("contain_decision", {}, tok); assert False
    except Refusal: pass  # token burned / stage already receipted path refuses reuse

def test_approval_cannot_waive_missing_preserve():
    c = fixture_cycle(); c.run_stage("declare", {})
    try: c.issue_approval("contain_decision"); assert False
    except Refusal as r: assert "approval_cannot_waive" in str(r)

def test_blast_radius_prices_process():
    b = blast_radius({"host-1": ["svc-pay"], "svc-pay": ["orders"],
                      "alice": ["host-1"]}, ["alice"], {"orders": 40000})
    assert b["processes_at_risk"] == ["orders"] and b["cost_per_hour_at_risk"] == 40000

def test_quantify_interval_and_calibration_label():
    q = quantify((2, 6, 24), 40000, 30000, (0, 1000, 5000), (10, 100))
    assert q["total_eur"][0] < q["total_eur"][1] < q["total_eur"][2]
    assert q["calibration"] == "UNCALIBRATED_SYNTHETIC"

def test_nis2_clocks_from_awareness():
    k = nis2_clocks(0)
    assert k["early_warning_by"] == 24 * 3600 and k["incident_notification_by"] == 72 * 3600

def test_full_cycle_and_board_report():
    c = fixture_cycle()
    for s in ["declare", "preserve", "triage", "scope_blast"]: c.run_stage(s, {"s": s})
    c.run_stage("contain_decision", {}, c.issue_approval("contain_decision"))
    for s in ["eradicate_verify", "quantify", "notify_clock"]: c.run_stage(s, {"s": s})
    c.run_stage("report", {}, c.issue_approval("report"))
    c.run_stage("lessons", {"detection_gap": "vpn MFA"})
    assert len(c.receipts) == 10 and c.verify_chain()
    b = blast_radius({"host-1": ["orders"]}, ["host-1"], {"orders": 40000})
    q = quantify((2, 6, 24), 40000, 30000, (0, 1000, 5000), (10, 100))
    txt = board_report("INC-1", b, q, nis2_clocks(0), contained=True)
    assert "contained" in txt and "UNCALIBRATED_SYNTHETIC" in txt

if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for f in fns: f(); print("PASS", f.__name__)
    print(f"{len(fns)}/{len(fns)} prototype-package scope")
