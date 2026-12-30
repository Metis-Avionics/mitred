"""Lane 1 tests (B1/B2/B3/B8 + Leo ruling gold-subset-of-silver).

Scope: lane dataset + generated eval corpus + synthetic unit cases,
prototype HMAC signer. Run: python3 tests/test_lane1.py
"""
import hashlib
import hmac
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from medallion_quarantine import validate_stream  # noqa: E402
from run_cycles import cycle_substance, gold_subset_violations, make_cycle_id, to_gold  # noqa: E402

DS = ROOT / "dataset"
ARCHIVED = Path.home() / "workspace/metis/finish/mitred-cycles-medallion-polars-2026-12-29/dataset"


def load(ds, name):
    p = ds / name
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()] if p.exists() else []


def sha(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()


# ---------------------------------------------------------------- ruling
def test_gold_subset_of_silver_by_hash():
    """Ruling (2): every gold record's silver_parent_hash is in silver's
    output set — gold input set is exactly a subset of silver output."""
    silver, gold = load(DS, "silver.jsonl"), load(DS, "gold.jsonl")
    assert gold, "gold empty"
    assert gold_subset_violations(gold, silver) == []
    report_hashes = {r["content_hash"] for r in silver if r["stage"] == "report"}
    assert {g["silver_parent_hash"] for g in gold} == report_hashes


def test_ci_evidence_passes_through_typed_silver():
    """Ruling (1): CI-evidence gold comes only from distinctly-typed
    silver (mode="ci_evidence" on the silver record); its gold carries
    the same type and names that silver parent."""
    silver, gold = load(DS, "silver.jsonl"), load(DS, "gold.jsonl")
    ci = {"theMQL", "seven", "Metis-Avionics"}
    for repo in ci:
        srecs = [r for r in silver if r["repo"] == repo]
        assert srecs and all(r["mode"] == "ci_evidence" for r in srecs), repo
        grec = [g for g in gold if g["repo"] == repo][0]
        parent = [r for r in srecs if r["content_hash"] == grec["silver_parent_hash"]]
        assert parent and parent[0]["mode"] == "ci_evidence"
        assert grec["mode"] == "ci_evidence" and grec["gold_type"] == "ci_evidence"
    for repo in {r["repo"] for r in silver} - ci:
        assert all(r["mode"] == "full" for r in silver if r["repo"] == repo)


def test_gold_without_silver_parent_refused_and_counted():
    """Ruling (3): an orphan gold candidate (no silver parent) is
    detected by the mechanical checker, and the run's refused count is
    recorded in the dataset (gold_refused.jsonl) and run summary —
    counted and reported, never silently dropped or promoted."""
    silver, gold = load(DS, "silver.jsonl"), load(DS, "gold.jsonl")
    orphan = {"repo": "ghost", "silver_parent_hash": "0" * 64,
              "content_hash": "0" * 64, "mode": "full"}
    assert gold_subset_violations(gold + [orphan], silver) == [orphan]
    refused = load(DS, "gold_refused.jsonl")
    run = json.loads((ROOT / "evidence" / "run.json").read_text())
    assert run["gold_refused_no_silver_parent"] == len(refused) == 0
    assert run["gold_subset_of_silver_violations"] == 0


# ---------------------------------------------------------------- B1
def _silver_for(repo, enum_p, scan_p, quant_p, mode="full", producer="full_local_static"):
    recs = []
    for stage, payload in (("enumerate", enum_p), ("scan", scan_p),
                           ("quantify", quant_p), ("report", {"report_ready": True})):
        recs.append({"repo": repo, "stage": stage, "payload": payload, "mode": mode,
                     "cycle_id": "cid-1", "content_hash": sha(payload),
                     "lineage": {"bronze_hash": sha(payload)}})
    return recs, {repo: {"mode": producer}}


def test_payload_empty_full_cycle_gets_no_ready_gold():
    silver, outcomes = _silver_for(
        "emptyrepo", {"file_count": 0}, {"files_scanned": 0, "pattern_counts": {"unwrap": 0}},
        {"commits": 0, "pattern_leads": 0})
    gold, refused = to_gold(silver, outcomes)
    assert len(gold) == 1 and gold[0]["report_ready"] is False
    assert gold[0]["gold_type"] == "empty_cycle" and refused == []


def test_full_cycle_with_substance_gets_full_gold():
    silver, outcomes = _silver_for(
        "realrepo", {"file_count": 12}, {"files_scanned": 9, "pattern_counts": {"unwrap": 3}},
        {"commits": 4, "pattern_leads": 3})
    gold, _ = to_gold(silver, outcomes)
    assert gold[0]["gold_type"] == "full" and gold[0]["report_ready"] is True


def test_ci_evidence_gold_is_distinct_type():
    silver, outcomes = _silver_for(
        "cirepo", {"lane_closed": "local_clone_absent"}, {"candidates": 0}, {"candidates": 0},
        mode="ci_evidence", producer="ci_evidence_only")
    gold, _ = to_gold(silver, outcomes)
    assert gold[0]["mode"] == "ci_evidence" and gold[0]["gold_type"] == "ci_evidence"


def test_real_dataset_gold_binds_substance():
    gold = load(DS, "gold.jsonl")
    full = [g for g in gold if g["mode"] == "full"]
    assert len(full) == 6 and all(g["gold_type"] == "full" and g["substance"] for g in full)
    ci = [g for g in gold if g["mode"] == "ci_evidence"]
    assert len(ci) == 3


# ---------------------------------------------------------------- B2
def test_cycle_id_deterministic_per_repo_run():
    a = make_cycle_id("theDAF", "2026-12-30T00:00:00+00:00", "abc123")
    assert a == make_cycle_id("theDAF", "2026-12-30T00:00:00+00:00", "abc123")
    assert a != make_cycle_id("theDAF", "2026-12-30T01:00:00+00:00", "abc123")
    assert a != make_cycle_id("theSix", "2026-12-30T00:00:00+00:00", "abc123")


def test_cycle_id_present_on_all_record_kinds():
    for name in ("bronze.jsonl", "silver.jsonl", "gold.jsonl", "receipts.jsonl"):
        recs = load(DS, name)
        assert recs and all(r.get("cycle_id") for r in recs), name
    bronze = load(DS, "bronze.jsonl")
    assert len({r["cycle_id"] for r in bronze}) == 9  # one per repo+run


def test_new_cycle_replay_not_quarantined():
    """B2 core: two cycles for the SAME repo under DIFFERENT cycle_ids,
    with byte-identical constant payloads, both promote (no Q5 boundary
    quarantine). Same payload under the SAME cycle_id still quarantines."""
    key = b"lane-test-key"
    bronze, receipts = [], []

    def emit(repo, stage, payload, cid, sign=True):
        prev = bronze[-1]["content_hash"] if bronze else "GENESIS"
        rec = {"tenant": "metis-avionics", "source": f"mitred-cycle/{stage}",
               "repo": repo, "stage": stage, "received_at": "2026-12-30T00:00:00+00:00",
               "payload": payload, "cycle_id": cid,
               "content_hash": sha(payload), "prev_hash": prev}
        bronze.append(rec)
        if sign:
            body = {"tenant": "metis-avionics", "agent": "mitred.run_cycle", "target": repo,
                    "stage": stage, "predecessors": [], "evidence_hash": rec["content_hash"],
                    "cycle_id": cid, "issued_at": 1.0}
            receipts.append({**body, "hash": sha(body),
                             "signature": hmac.new(key, sha(body).encode(), hashlib.sha256).hexdigest()})

    const = {"frameworks": ["attack"], "mapping": "constant"}
    emit("repo-x", "framework", const, "cycle-A")
    emit("repo-x", "framework", const, "cycle-B")  # new cycle: benign replay
    res = validate_stream(bronze, receipts=receipts, key=key)
    assert len(res["silver"]) == 2 and res["quarantine"] == [], res["quarantine"]
    # same-cycle duplicate replaying cycle-B's existing receipt (no new
    # signature — the T5/T8 replay shape) must quarantine exactly once (Q5)
    emit("repo-x", "framework", const, "cycle-B", sign=False)
    res2 = validate_stream(bronze, receipts=receipts, key=key)
    assert len(res2["quarantine"]) == 1 and res2["quarantine"][0]["reason"] == "exact_duplicate"


def test_eval_corpus_boundary_column_zero():
    ev = json.loads((ROOT / "evidence" / "eval_results_lane.json").read_text())
    assert ev["test"]["boundary_cases"] == 0 and ev["test"]["boundary_quarantined"] == 0
    assert ev["test"]["attack_cases"] == "100/100", ev["test"]
    assert ev["test"]["benign_records_false_quarantined"] == 0


# ---------------------------------------------------------------- B3
def test_new_dataset_receipts_verify_with_persisted_key():
    v = json.loads((ROOT / "evidence" / "receipt_verification.json").read_text())
    assert v["receipts_verified"] == v["receipts_total"] == 81
    assert "PROTOTYPE HMAC" in v["key_label"] and "NOT production" in v["key_label"]


def test_archived_dataset_stays_unverifiable():
    assert not (ARCHIVED / "cycle_key.json").exists()
    v = json.loads((ROOT / "evidence" / "receipt_verification.json").read_text())
    assert "UNVERIFIABLE" in v["archived_2026_12_29"]["status"]


# ---------------------------------------------------------------- B8
def test_thedaf_enumerate_excludes_artefacts():
    d = json.loads((ROOT / "evidence" / "thedaf_enumerate_diff.json").read_text())
    assert d["before_original_logic"]["file_count"] == 406
    after = d["after_patched_logic"]
    assert after["artefact_file_count"] > 0 and after["artefact_bytes"] > 0
    assert after["file_count"] + after["artefact_file_count"] >= d["before_original_logic"]["file_count"]
    assert all(e["reason"].startswith("artefact_dir:") for e in d["excluded_paths"])
    # delta = exactly the bytes of the paths the old logic counted and the
    # new logic excludes; total artefact bytes are >= that (they also cover
    # dirs the old logic already skipped, e.g. target/).
    assert d["bytes_delta"] == sum(e["bytes"] for e in d["excluded_paths"])
    assert after["artefact_bytes"] >= d["bytes_delta"]


def test_inventory_hash_semantics_documented():
    bronze = load(DS, "bronze.jsonl")
    enum = [r for r in bronze if r["repo"] == "theDAF" and r["stage"] == "enumerate"][0]
    assert "inventory_semantics" in enum["payload"]
    assert "artefact" in enum["payload"]["inventory_semantics"]
    assert enum["payload"]["vendored_data_bytes"] > 0  # byte class tagged, not hidden


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    failed = 0
    for fn in fns:
        try:
            fn()
            print("PASS", fn.__name__)
        except AssertionError as e:
            failed += 1
            print("FAIL", fn.__name__, "->", e)
    print(f"{len(fns) - failed}/{len(fns)} passed, lane-package scope")
    sys.exit(1 if failed else 0)
