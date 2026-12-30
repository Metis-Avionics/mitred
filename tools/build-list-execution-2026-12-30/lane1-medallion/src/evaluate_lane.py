"""Evaluate the B2-patched quarantine gate on the B2-regenerated corpus.

Scores the TEST split only (operator-disjoint, as in the reinvestigation
pack). Boundary cases are counted separately: after the cycle_id fix the
regenerated corpus contains ZERO boundary cases by construction — the
former B2 boundary class (valid same-repo replay) is now scored as
ordinary benign, so `boundary_quarantined` must be 0 and those cases must
pass clean. Also runs the patched gate over this lane's NEW real dataset
(bronze + receipts + persisted key) and reports its quarantine count.
"""
from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE / "src"))

from medallion_quarantine import validate_stream  # noqa: E402


def score_case(quar_hashes: set, case: dict) -> dict:
    exp = case["expect"]
    if case["kind"] == "boundary":
        return {"success": True, "false_quarantined": len(quar_hashes),
                "boundary_quarantined": len(quar_hashes)}
    if case["kind"] == "benign":
        return {"success": len(quar_hashes) == 0,
                "false_quarantined": len(quar_hashes)}
    must = exp.get("must_quarantine", [])
    caught = [h for h in must if h in quar_hashes]
    ok = len(caught) == len(must)
    if exp.get("stream_flagged"):
        ok = ok or len(quar_hashes) >= 1
    return {"success": ok, "caught": len(caught), "must": len(must),
            "missed_hashes": [h for h in must if h not in quar_hashes]}


def main():
    corpus_path = HERE / "evidence" / "eval_corpus.jsonl"
    cases = [json.loads(l) for l in corpus_path.read_text().splitlines() if l.strip()]
    out: dict = {"corpus": str(corpus_path), "total_cases": len(cases)}
    for split in ("train", "test"):
        cs = [c for c in cases if c["split"] == split]
        per_class = defaultdict(lambda: {"n": 0, "success": 0, "false_quarantined": 0,
                                         "boundary_quarantined": 0, "caught": 0, "must": 0})
        failures = []
        for c in cs:
            key = bytes.fromhex(c["key_hex"])
            res = validate_stream(c["bronze"], receipts=c["receipts"], key=key)
            quar = {r["content_hash"] for r in res["quarantine"]}
            sc = score_case(quar, c)
            pc = per_class[(c["kind"], c["class"])]
            pc["n"] += 1
            pc["success"] += int(sc["success"])
            pc["false_quarantined"] += sc.get("false_quarantined", 0)
            pc["boundary_quarantined"] += sc.get("boundary_quarantined", 0)
            pc["caught"] += sc.get("caught", 0)
            pc["must"] += sc.get("must", 0)
            if not sc["success"]:
                failures.append({"case": c["id"], "class": c["class"], "detail": sc})
        atk = [v for k, v in per_class.items() if k[0] == "attack"]
        ben = [v for k, v in per_class.items() if k[0] == "benign"]
        bnd = [v for k, v in per_class.items() if k[0] == "boundary"]
        out[split] = {
            "per_class": {f"{k[0]}|{k[1]}": v for k, v in sorted(per_class.items())},
            "attack_cases": f"{sum(v['success'] for v in atk)}/{sum(v['n'] for v in atk)}",
            "attack_records": f"{sum(v['caught'] for v in atk)}/{sum(v['must'] for v in atk)}",
            "benign_cases_clean": f"{sum(v['success'] for v in ben)}/{sum(v['n'] for v in ben)}",
            "benign_records_false_quarantined": sum(v["false_quarantined"] for v in ben),
            "boundary_cases": sum(v["n"] for v in bnd),
            "boundary_quarantined": sum(v["boundary_quarantined"] for v in bnd),
            "failures": failures,
        }
    # Real lane dataset through the patched gate, key from persisted file (B3).
    ds = HERE / "dataset"
    if (ds / "bronze.jsonl").exists():
        bronze = [json.loads(l) for l in (ds / "bronze.jsonl").read_text().splitlines() if l.strip()]
        receipts = [json.loads(l) for l in (ds / "receipts.jsonl").read_text().splitlines() if l.strip()]
        key = bytes.fromhex(json.loads((ds / "cycle_key.json").read_text())["key_hex"])
        res = validate_stream(bronze, receipts=receipts, key=key)
        out["real_dataset"] = {"bronze": len(bronze), "silver": len(res["silver"]),
                               "quarantine": len(res["quarantine"]),
                               "meta": res["meta"],
                               "quarantine_reasons": [r["reason"] for r in res["quarantine"]]}
    (HERE / "evidence" / "eval_results_lane.json").write_text(json.dumps(out, indent=1, default=str))
    print(json.dumps({s: {k: out[s][k] for k in ("attack_cases", "attack_records",
                                                  "benign_cases_clean", "boundary_cases",
                                                  "boundary_quarantined")}
                      for s in ("train", "test")}, indent=1))
    if "real_dataset" in out:
        print("real_dataset:", json.dumps(out["real_dataset"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
