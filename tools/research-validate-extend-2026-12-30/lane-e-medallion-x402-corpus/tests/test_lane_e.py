"""Lane E assertions over evidence/*.json (run src/validate_lane_e.py and
src/x402_adversarial.py first). Stdlib only."""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
V = json.loads((HERE/"evidence"/"validation.json").read_text())
X = json.loads((HERE/"evidence"/"x402_adversarial.json").read_text())

def test_medallion_reconciliation_exact():
    m = V["medallion_reconciliation"]
    assert (m["bronze"], m["silver"], m["quarantine"], m["gold"], m["receipts"]) == (81, 81, 0, 9, 81)
    assert m["bronze_eq_silver_plus_quarantine"] and m["hash_chain_intact"]
    assert m["content_hash_recomputes_from_payload_all_bronze"] and m["gold_eq_report_stage_silver"]
    assert all(not v for v in m["stage_coverage_missing_per_repo"].values())
    assert m["ledger_suppression_all_false"] and m["ledger_settled"]["seven"] is False

def test_medallion_adversarial_original_downgraded_hardened_catches():
    a = V["medallion_adversarial"]
    assert a["original_to_silver"]["quarantine"] == 2  # duplicate + secret only
    assert a["original_to_silver"]["corrupted_record_reached_silver"] is True
    assert a["original_to_silver"]["late_forked_record_reached_silver"] is True
    assert a["hardened_pipeline"]["quarantine"] == 4 and a["hardened_pipeline"]["gold_unchanged"] is True

def test_medallion_extension_rebuild_reproduces_gold():
    e = V["medallion_extension_rebuild"]
    assert e["gold_hashes_reproduced_exactly"] and e["second_run_identical"] and e["rebuild_silver"] == 81

def test_corpus_recount_and_suppression():
    c = V["corpus_recount"]
    assert c["rows"] == 325 and c["unique_ids"] == 325
    assert c["sha256_file"] == "ae79d2cbce0bdfe9c6b1b8b17b4ddd0a872f7faa647dac0182e51775fb030512"
    assert c["suppression_allowed_false_all_rows"] is True
    assert c["vendor_cna_settled_negatives_raw"] == 15 and c["vendor_cna_settled_negatives_deduped"] == 14

def test_corpus_leakage_provenance_perfectly_separates():
    f = V["corpus_leakage_audit"]["features"]
    assert f["provenance.source"]["single_feature_majority_accuracy_TP_vs_FP"] == 1.0
    assert f["settlement.settled_by"]["single_feature_majority_accuracy_TP_vs_FP"] == 1.0

def test_corpus_extension_split_no_group_leakage():
    s = V["corpus_extension_provenance_blind_split"]
    assert s["group_leakage_between_splits"] == 0 and s["train_rows"] + s["test_rows"] == 325

def test_x402_adversarial_all_refused():
    assert X["replayed_proof"]["refused"] and X["payment_for_verdict_or_scope"]["refused"]
    assert X["amount_mismatch"]["refused"] and X["tampered_proof"]["refused"]

def test_x402_extension_idempotency():
    assert X["extension_idempotency_ledger"]["double_settlement_prevented"] is True

if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in fns: fn(); print("PASS", fn.__name__)
    print(f"{len(fns)}/{len(fns)} passed, lane-e pack scope")
