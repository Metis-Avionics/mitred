#!/usr/bin/env python3
"""Export the insights-pack graph in load-ready form (CSV + JSON per
node/edge type). Sources are the exact inputs of src/graph_sparql.py in
medallion-cycles-insights-2026-12-30: medallion dataset (bronze/receipts/
gold) + policy-checker reports (19 rules x 11 subjects incl. 2 fixtures).
Stage predecessor edges are derived from receipts exactly as the
networkx substitute did (predecessor hash -> stage of that receipt).
"""
import csv, json
from pathlib import Path

F = Path.home() / "workspace/metis/finish"
OUT = Path(__file__).resolve().parent / "data"
DS = F / "mitred-cycles-medallion-polars-2026-12-29/dataset"
POL = F / "policy-complexity-poweroften-release-2026-12-30/reports"
OUT.mkdir(exist_ok=True)

def load(p):
    return [json.loads(l) for l in Path(p).read_text().splitlines() if l.strip()]

bronze, receipts, gold = load(DS/"bronze.jsonl"), load(DS/"receipts.jsonl"), load(DS/"gold.jsonl")
reports = {}
for f in sorted(POL.glob("*.report.json")):
    r = json.loads(f.read_text()); reports[r["repo"]] = r

REPOS = sorted({r["repo"] for r in bronze} | set(reports))
STAGES = ["scope","enumerate","assess","intel","framework","scan","verify","quantify","report"]
RULES = sorted({rule for rep in reports.values() for rule in rep["rules"]})
PRODUCES = {"pe-1":"verify","pe-2":None,"pe-3":"quantify","pe-4":"framework","pe-5":None}

nodes = {"Repo": [], "Stage": [], "Rule": [], "Record": []}
edges = {"HAS_RECORD": [], "AT_STAGE": [], "PRECEDES": [], "EVALUATED": [], "HAS_STATUS": [], "EVIDENCE_FROM": [], "HAS_GOLD": []}

for repo in REPOS:
    nodes["Repo"].append({"id": f"repo:{repo}", "name": repo})
for s in STAGES:
    nodes["Stage"].append({"id": f"stage:{s}", "name": s})
for rule in RULES:
    nodes["Rule"].append({"id": f"rule:{rule}", "name": rule,
                          "evidence_stage": PRODUCES.get(rule, "") or "NONE"})

for r in bronze:
    rid = f"record:bronze:{r['repo']}:{r['stage']}"
    nodes["Record"].append({"id": rid, "kind": "BronzeRecord", "repo": r["repo"],
                            "stage": r["stage"], "content_hash": r["content_hash"]})
    edges["HAS_RECORD"].append({"from": f"repo:{r['repo']}", "to": rid})
    edges["AT_STAGE"].append({"from": rid, "to": f"stage:{r['stage']}"})
for g in gold:
    rid = f"record:gold:{g['repo']}"
    nodes["Record"].append({"id": rid, "kind": "GoldRecord", "repo": g["repo"],
                            "stage": "", "content_hash": g["content_hash"]})
    edges["HAS_GOLD"].append({"from": f"repo:{g['repo']}", "to": rid})
for repo, rep in reports.items():
    for rule, v in rep["rules"].items():
        eid = f"record:eval:{repo}:{rule}"
        nodes["Record"].append({"id": eid, "kind": "RuleEval", "repo": repo,
                                "stage": "", "content_hash": "",
                                "rule": rule, "status": v["status"]})
        edges["EVALUATED"].append({"from": f"repo:{repo}", "to": eid})
        edges["HAS_STATUS"].append({"from": eid, "to": f"rule:{rule}", "status": v["status"]})
for rule, st in PRODUCES.items():
    edges["EVIDENCE_FROM"].append({"from": f"rule:{rule}", "to": f"stage:{st}" if st else "stage:NONE"})

by_hash = {rc["hash"]: rc for rc in receipts}
stage_edges = set()
for rc in receipts:
    for p in rc["predecessors"]:
        if p in by_hash:
            stage_edges.add((by_hash[p]["stage"], rc["stage"]))
for a, b in sorted(stage_edges):
    edges["PRECEDES"].append({"from": f"stage:{a}", "to": f"stage:{b}"})

summary = {}
def fields(rows):
    f = []
    for r in rows:
        for k in r:
            if k not in f: f.append(k)
    return f

for kind, rows in nodes.items():
    with open(OUT/f"nodes_{kind}.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fields(rows)); w.writeheader(); w.writerows(rows)
    (OUT/f"nodes_{kind}.json").write_text(json.dumps(rows, indent=1))
    summary[f"nodes_{kind}"] = len(rows)
for kind, rows in edges.items():
    with open(OUT/f"edges_{kind}.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fields(rows)); w.writeheader(); w.writerows(rows)
    (OUT/f"edges_{kind}.json").write_text(json.dumps(rows, indent=1))
    summary[f"edges_{kind}"] = len(rows)
(OUT/"export_summary.json").write_text(json.dumps(summary, indent=1))
print(json.dumps(summary, indent=1))
