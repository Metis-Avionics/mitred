#!/usr/bin/env python3
"""Corpus row schema validator (Lane 3, B7). Stdlib only.

Rules (each counted independently; a row passes iff it fails no rule):
  R1_id                id present, non-empty str
  R2_id_unique         id unique across the file (file-level; failing rows = dup rows)
  R3_primary_label     primary_label present, non-empty str
  R4_provenance_dict   provenance is a dict (not a bare string / other)
  R5_provenance_source provenance.source present, non-empty str (dict rows only;
                       string rows fail R4 and are counted here too as no valid source)
  R6_provenance_shape  provenance dict carries source_refs (list) and stratum (str or null)
  R7_training_dict     training is a dict
  R8_training_eligible training.eligible is an explicit bool (True/False, not absent/null/str)
  R9_suppression       policy.suppression_allowed is exactly False
Usage: validate_corpus.py <corpus.jsonl> <report.json>
"""
import json, sys, collections
from pathlib import Path

def main():
    src, out = Path(sys.argv[1]), Path(sys.argv[2])
    rows = [json.loads(l) for l in src.read_text().splitlines() if l.strip()]
    fails = collections.defaultdict(list)
    seen = {}
    for i, r in enumerate(rows):
        rid = r.get("id")
        if not (isinstance(rid, str) and rid): fails["R1_id"].append(rid or f"<row{i}>")
        if rid in seen: fails["R2_id_unique"].append(rid)
        seen[rid] = i
        if not (isinstance(r.get("primary_label"), str) and r["primary_label"]):
            fails["R3_primary_label"].append(rid)
        prov = r.get("provenance")
        if not isinstance(prov, dict):
            fails["R4_provenance_dict"].append(rid); fails["R5_provenance_source"].append(rid); fails["R6_provenance_shape"].append(rid)
        else:
            if not (isinstance(prov.get("source"), str) and prov["source"]):
                fails["R5_provenance_source"].append(rid)
            if not (isinstance(prov.get("source_refs"), list) and ("stratum" in prov) and (prov.get("stratum") is None or isinstance(prov.get("stratum"), str))):
                fails["R6_provenance_shape"].append(rid)
        tr = r.get("training")
        if not isinstance(tr, dict):
            fails["R7_training_dict"].append(rid); fails["R8_training_eligible"].append(rid)
        elif not isinstance(tr.get("eligible"), bool):
            fails["R8_training_eligible"].append(rid)
        pol = r.get("policy")
        if not (isinstance(pol, dict) and pol.get("suppression_allowed") is False):
            fails["R9_suppression"].append(rid)
    failing_rows = set()
    for ids in fails.values(): failing_rows.update(ids)
    report = {"corpus": str(src), "scope_rows": len(rows),
              "rules": {k: {"failures": len(v), "example_ids": v[:5]} for k, v in sorted(fails.items())},
              "all_rules": ["R1_id","R2_id_unique","R3_primary_label","R4_provenance_dict","R5_provenance_source","R6_provenance_shape","R7_training_dict","R8_training_eligible","R9_suppression"],
              "rows_passing_all_rules": len(rows) - len(failing_rows),
              "rows_failing_any_rule": len(failing_rows)}
    for rule in report["all_rules"]:
        report["rules"].setdefault(rule, {"failures": 0, "example_ids": []})
    out.write_text(json.dumps(report, indent=1))
    print(json.dumps(report, indent=1))

if __name__ == "__main__":
    main()
