#!/usr/bin/env python3
"""B10 — real HelixDB run (embedded engine, helix-db 0.5.0 /
helix-db-embedded 0.4.0, in-process; the same engine proven 2026-12-25).

Loads the exported insights graph (data/nodes_*.json, data/edges_*.json)
into HelixDB and runs the coupling queries:
  Q1 stage betweenness (NativeGraph.betweenness_centrality, in-engine)
  Q2 pipeline SPOF: remove each stage, test scope->report path in-engine
     (NativeGraph.induced_subgraph + shortest_path)
  Q3 per-repo rule-status counts (Cypher if available, else DSL group_count)
  Q4 stage dependency closure of `report` (DSL repeat/in traversal)
Outputs raw JSON to outputs/. Comparison vs networkx is a separate step.
"""
import json, os, sys
from pathlib import Path

os.environ.setdefault("HELIX_TELEMETRY_LEVEL", "off")
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / ".venv/lib/python3.12/site-packages"))
from helixdb import Client, Disk, g, readBatch, writeBatch

DATA, OUT = HERE / "data", HERE / "outputs"
OUT.mkdir(exist_ok=True)
DBROOT = HERE / "helixdb-data"

def load(kind, name):
    return json.loads((DATA / f"{kind}_{name}.json").read_text())

client = Client.embedded(Disk(str(DBROOT), "insights"))
def write(name, trav):
    return client.query(writeBatch().var_as(name, trav).returning([name]).to_query_request())
def read(name, trav):
    return client.query(readBatch().var_as(name, trav).returning([name]).to_query_request())[name]

# ---- ingest -------------------------------------------------------------
key2id = {}
counts = {}
for label in ("Repo", "Stage", "Rule", "Record"):
    rows = load("nodes", label)
    for r in rows:
        props = {"key": r["id"]}
        for k, v in r.items():
            if k != "id" and v not in ("", None):
                props[k] = v
        write("n", g().add_n(label, props))
    fetched = read("rows", g().n_with_label(label).value_map())
    for row in fetched:
        key2id[row["key"]] = row["$id"]
    counts[f"nodes_{label}"] = len(fetched)
    print(f"nodes {label}: {len(fetched)}")

edge_counts = {}
for label in ("HAS_RECORD","AT_STAGE","PRECEDES","EVALUATED","HAS_STATUS","EVIDENCE_FROM","HAS_GOLD"):
    rows = load("edges", label)
    n = 0
    for e in rows:
        src, dst = key2id.get(e["from"]), key2id.get(e["to"])
        if src is None or dst is None:
            continue  # stage:NONE sentinel for pe-2/pe-5 evidence edges
        props = {k: v for k, v in e.items() if k not in ("from", "to")}
        write("e", g().n(src).add_e(label, dst, props))
        n += 1
    edge_counts[label] = n
    print(f"edges {label}: {n}")
(OUT / "ingest_counts.json").write_text(json.dumps({"nodes": counts, "edges": edge_counts}, indent=1))

# ---- Q1+Q2: native graph analytics over the stage subgraph --------------
stage_ids = {r["name"]: key2id[f"stage:{r['name']}"] for r in load("nodes", "Stage")}
from helixdb import GraphSelection
sel = GraphSelection(
    node_traversal=g().n_with_label("Stage"),
    edge_traversal=g().e_with_label("PRECEDES"),
    kind="digraph", node_properties=("key", "name"))
ng = client.graph(sel)
# Map native node ids -> stage names via stored properties
native_name = {}
for node in ng.nodes():
    native_name[node.id] = node.attributes.get("name") or node.attributes.get("key", str(node.id)).replace("stage:", "")
(OUT / "native_node_map.json").write_text(json.dumps({str(k): v for k, v in native_name.items()}, indent=1, default=str))
print("NativeGraph:", type(ng), "nodes:", ng.node_count, "edges:", ng.edge_count)
(OUT / "native_graph_meta.json").write_text(json.dumps(
    {"node_count": ng.node_count, "edge_count": ng.edge_count}, indent=1))

rev_stage_ids = {v: k for k, v in stage_ids.items()}
def stage_key(node_id):
    if node_id in native_name: return native_name[node_id]
    return rev_stage_ids.get(node_id, str(node_id))
# NativeGraph works on its own node ids; resolve them by name:
native_id = {v: k for k, v in native_name.items()}

# betweenness (in-engine, normalized like networkx default)
try:
    bc = ng.betweenness_centrality()
    bc_map = {}
    for ns in bc:  # tuple of NodeScore(node_id, score)
        bc_map[stage_key(ns.node_id)] = round(float(ns.score), 3)
    q1 = {"betweenness": bc_map, "engine": "NativeGraph.betweenness_centrality"}
except Exception as e:
    q1 = {"betweenness": None, "error": f"{type(e).__name__}: {e}"}
print("Q1", q1)
(OUT / "q1_betweenness.json").write_text(json.dumps(q1, indent=1))

# SPOF: remove each stage, scope->report path?
spofs, detail = [], {}
for name in stage_ids:
    if name in ("scope", "report"): continue
    keep = [native_id[k2] for k2 in stage_ids if k2 != name]
    sub = ng.induced_subgraph(keep)
    try:
        from helixdb import FoundPath
        p = sub.shortest_path(native_id["scope"], native_id["report"])
        has = isinstance(p, FoundPath)  # NoPath() is truthy — isinstance is the test
    except Exception:
        has = False
    detail[name] = {"scope_to_report_path_after_removal": bool(has)}
    if not has: spofs.append(name)
q2 = {"single_points_of_failure_scope_to_report": sorted(spofs), "detail": detail,
      "engine": "NativeGraph.induced_subgraph + shortest_path"}
print("Q2", q2)
(OUT / "q2_spof.json").write_text(json.dumps(q2, indent=1))

# ---- Q3: per-repo rule-status counts ------------------------------------
q3 = {}
try:
    rows = client.cypher(
        "MATCH (r:Repo)-[:EVALUATED]->(e:Record)-[s:HAS_STATUS]->(ru:Rule) "
        "RETURN r.name AS repo, s.status AS status, count(*) AS n ORDER BY repo, status")
    q3 = {"engine": "Cypher (embedded)", "rows": rows}
except Exception as e:
    q3 = {"engine": "Cypher (embedded)", "error": f"{type(e).__name__}: {e}"}
    # DSL fallback: group_count over RuleEval records
    try:
        recs = read("rows", g().n_with_label("Record").has("kind", "RuleEval").value_map())
        from collections import Counter
        c = Counter((r["repo"], r["status"]) for r in recs)
        q3["dsl_fallback"] = [{"repo": k[0], "status": k[1], "n": v} for k, v in sorted(c.items())]
        q3["dsl_note"] = "grouping done client-side over engine-returned rows (value_map scan)"
    except Exception as e2:
        q3["dsl_error"] = f"{type(e2).__name__}: {e2}"
print("Q3 engine:", q3.get("engine"), "error:", q3.get("error"))
(OUT / "q3_rule_status_counts.json").write_text(json.dumps(q3, indent=1, default=str))

# ---- Q4: dependency closure of report (all stages report depends on) ----
try:
    from helixdb import RepeatConfig, sub
    rows = read("rows", g().n(stage_ids["report"])
                .repeat(RepeatConfig(sub(g().in_("PRECEDES")), times_value=20))
                .dedup().value_map(["name"]))
    closure = sorted(r["name"] for r in rows)
    q4_engine = "DSL repeat(RepeatConfig(in PRECEDES, times=20))"
except Exception as e:
    # Fallback: transitive predecessor walk over the NativeGraph (in-engine data)
    seen, frontier = set(), [native_id["report"]]
    while frontier:
        cur = frontier.pop()
        for pred in ng.predecessors(cur):
            pid = pred.id if hasattr(pred, "id") else pred
            if pid not in seen:
                seen.add(pid); frontier.append(pid)
    closure = sorted(native_name[p] for p in seen)
    q4_engine = f"NativeGraph.predecessors transitive walk (DSL repeat failed: {type(e).__name__}: {e})"
q4 = {"report_dependency_closure": closure, "engine": q4_engine}
print("Q4", q4)
(OUT / "q4_report_closure.json").write_text(json.dumps(q4, indent=1, default=str))

# full stage edge list as stored in Helix (provenance for betweenness input)
edges_back = read("rows", g().n_with_label("Stage").out_e("PRECEDES").value_map())
(OUT / "stage_edges_from_helix.json").write_text(json.dumps(edges_back, indent=1, default=str))
client.close()
print("DONE")
