#!/usr/bin/env python3
"""cross-corpus union builder — the MAP-RENDERER wave's ingest step.

Builds the UNION interchange (the five committed cross-repo `mitred.interchange.v1`
fixtures merged with the documented `ext:` merge keys onto their owning nodes), and
the UNION consumer document (the six per-target `mitred.ingest-findings` emissions
merged in fixed target order). Deterministic: same inputs -> byte-identical output
(two-run proof asserted at the end). stdlib only, no timestamps.

Usage:
  python3 tools/cross_corpus_union.py selftest            # two-run byte equality
  python3 tools/cross_corpus_union.py [--root REPO_ROOT]  # build into reports/cross-corpus/
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
from collections import Counter

ROOT = pathlib.Path(__file__).resolve().parent.parent

# The five fixtures of record, in fixed merge order (the emitter's README table).
INTERCHANGES = [
    ("directus-rs", "fixtures/interchange/cross-repo/directus-rs.json"),
    ("theDAF", "fixtures/interchange/cross-repo/theDAF.json"),
    ("thesix", "fixtures/interchange/cross-repo/thesix.json"),
    ("economic-prv", "fixtures/interchange/cross-repo/economic-prv.json"),
    ("mitred-self", "fixtures/interchange/mitred-self.json"),
]

# The documented cross-repo merge keys (fixtures/interchange/cross-repo/README.md):
# "ext:thesix ↔ the theSix fixture's crate:thesix; ext:daf-core ↔ the theDAF
# fixture's crate:daf-core. Never re-defined inside a consumer fixture."
EXT_MERGE_KEYS = {
    "ext:thesix": "crate:thesix",
    "ext:daf-core": "crate:daf-core",
}

# The six per-target findings-v1 ledgers, in fixed merge order (the
# SCAN-ORCHESTRATOR README table). The directus-rs target is two boots
# (fork :8056 + engine :8057), each its own aggregate, reported as such.
LEDGERS = [
    ("mitred-serve", "fixtures/scanning/cross-repo/findings-mitred-serve.json"),
    ("directus-rs-fork", "fixtures/scanning/cross-repo/findings-directus-rs.json"),
    ("directus-rs-engine", "fixtures/scanning/cross-repo/findings-directus-rs-engine.json"),
    ("theDAF", "fixtures/scanning/cross-repo/findings-theDAF.json"),
    ("theSix", "fixtures/scanning/cross-repo/findings-theSix.json"),
    ("economic-prv", "fixtures/scanning/cross-repo/findings-economic-prv.json"),
]

# The in-run emissions this builder consumes (produced by `mitred ingest-findings`
# with --interchange pointing at the UNION interchange; see RUN.md).
INRUNS = [
    "mitred-serve",
    "directus-rs-fork",
    "directus-rs-engine",
    "theDAF",
    "theSix",
    "economic-prv",
]

MAX_FAN_IN = 12  # mitred.toml [contracts.interchange], mirrors [gates]
MAX_FAN_OUT = 10


def remap_ext(ids: set[str]) -> dict[str, str]:
    valid = {
        f"{ext}": owner for ext, owner in EXT_MERGE_KEYS.items() if owner in ids
    }
    missing = set(EXT_MERGE_KEYS) - set(valid)
    if missing:
        raise ValueError(f"merge key(s) without an owning node in the merged set: {missing}")
    return valid


def build_union_interchange(root: pathlib.Path) -> dict:
    """The union interchange: five fixtures, one graph, ext anchors remapped."""
    seen_nodes: dict[str, dict] = {}
    edges: list[dict] = []
    per_fixture: list[tuple[str, int, int]] = []
    for fixture, path in INTERCHANGES:
        doc = json.loads((root / path).read_text(encoding="utf-8"))
        if doc.get("contract") != "mitred.interchange.v1":
            raise ValueError(f"{path}: contract {doc.get('contract')!r} is not mitred.interchange.v1")
        nodes_here = doc["nodes"]
        edges_here = doc["edges"]
        per_fixture.append((fixture, len(nodes_here), len(edges_here)))
        for node in nodes_here:
            nid = node["id"]
            if nid in EXT_MERGE_KEYS:
                continue  # placeholder anchors never enter the union
            if nid in seen_nodes:
                if seen_nodes[nid] != node:
                    raise ValueError(f"node {nid!r} re-defined differently across fixtures")
                continue
            seen_nodes[nid] = dict(node)
        edges.extend(edges_here)
    # remap: node reference fields, then edges (endpoints only).
    merge = remap_ext(set(seen_nodes))
    merged_ids = set(seen_nodes)
    for nid in list(seen_nodes):
        node = seen_nodes[nid]
        for field in ("parent", "target", "policy", "collection"):
            value = node.get(field)
            if value and value in merge:
                node[field] = merge[value]
    remapped_edges = []
    for edge in edges:
        out = dict(edge)
        for field in ("from", "to"):
            if out.get(field):
                out[field] = merge.get(out[field], out[field])
        remapped_edges.append(out)
    self_check(merged_ids, remapped_edges, seen_nodes)
    return {
        "contract": "mitred.interchange.v1",
        "generated_by": (
            "MAP-RENDERER union builder (tools/cross_corpus_union.py, 2026-12-16) — the five "
            "committed cross-repo fixtures merged with their documented ext: merge keys "
            "(fixtures/interchange/cross-repo/README.md): directus-rs.json + theDAF.json + "
            "thesix.json + economic-prv.json + ../mitred-self.json = 270 nodes, 221 edges; "
            "ext: anchors remapped to their owning nodes (ext:thesix -> crate:thesix, "
            "ext:daf-core -> crate:daf-core) and the placeholder ext: nodes dropped; every "
            "node's basis/source rides its originating fixture verbatim — no rows invented, "
            "no edges added beyond the committed five"
        ),
        "license": "MIT — see docs/MATCHGOITHM.md (open methodology)",
        "contract_notes": (
            "UNION document (serde-ignored, like every cross-repo contract_notes row): the "
            "merge is a concatenation in the fixed order directus-rs, theDAF, thesix, "
            "economic-prv, mitred-self (the emitter README's table) with first-wins node "
            "dedupe (the only duplicate is ext:thesix, a documented placeholder that is "
            "dropped, not merged). Node ids are repo-namespaced (crate:<name>, fld:<owner>… "
            "prefixes), so the five repos stay distinguishable per-repo in the report."
        ),
        "nodes": [seen_nodes[nid] for nid in seen_nodes],
        "edges": remapped_edges,
    }


def self_check(ids: set[str], edges: list[dict], nodes: dict[str, dict]) -> None:
    """The interchange validator's core rules, re-checked in the builder (fail-closed)."""
    ext_leftover = [i for i in ids if i.startswith("ext:")]
    if ext_leftover:
        raise ValueError(f"ext: placeholders left in the union: {ext_leftover}")
    for edge in edges:
        if edge["kind"] not in {"fan-out", "fan-in", "policy-coverage"}:
            raise ValueError(f"edge kind {edge['kind']!r} outside the contract vocabulary")
        for endpoint in ("from", "to"):
            if edge.get(endpoint) not in ids:
                raise ValueError(f"edge endpoint {edge.get(endpoint)!r} does not resolve")
    fin: Counter[str] = Counter()
    fout: Counter[str] = Counter()
    for edge in edges:
        fout[edge["from"]] += 1
        fin[edge["to"]] += 1
    for nid, count in fin.items():
        if count > MAX_FAN_IN:
            raise ValueError(f"union fan-in {count} exceeds {MAX_FAN_IN} at {nid}")
    for nid, count in fout.items():
        if count > MAX_FAN_OUT:
            raise ValueError(f"union fan-out {count} exceeds {MAX_FAN_OUT} at {nid}")
    for nid, node in nodes.items():
        for field in ("parent", "target", "policy", "collection"):
            value = node.get(field)
            if value and value not in ids:
                raise ValueError(f"{nid}.{field} -> {value!r} does not resolve in the union")


def build_union_runs(root: pathlib.Path, runs_dir: pathlib.Path) -> tuple[list[dict], list[dict]]:
    """The six merged in-run emissions: consumers + graphs, fixed order."""
    consumers, graphs = [], []
    for name in INRUNS:
        consumer_path = runs_dir / f"{name}-consumer.json"
        graph_path = runs_dir / f"{name}-graph.json"
        if not consumer_path.is_file() or not graph_path.is_file():
            raise ValueError(
                f"in-run emissions missing for {name}: run `mitred ingest-findings` "
                f"per target first (see RUN.md)"
            )
        consumers.append(
            (name, json.loads(consumer_path.read_text(encoding="utf-8")))
        )
    for name, _ in consumers:
        graphs.append(
            (name, json.loads((runs_dir / f"{name}-graph.json").read_text(encoding="utf-8")))
        )
    return consumers, graphs


def build_union_consumer(root: pathlib.Path, consumers: list[tuple[str, dict]]) -> dict:
    findings: list[dict] = []
    tested_by: list[dict] = []
    ledger_counts: list[str] = []
    for name, doc in consumers:
        if doc.get("contract") != "mitred.findings.v1":
            raise ValueError(f"{name}: consumer contract {doc.get('contract')!r} unexpected")
        findings.extend(doc["findings"])
        tested_by.extend(doc["tested_by"])
        ledger_counts.append(
            f"{name}: {len(doc['findings'])} finding(s), {len(doc['tested_by'])} tested-by row(s)"
        )
    return {
        "contract": "mitred.findings.v1",
        "generated_by": (
            "MAP-RENDERER union of the six per-target ingest-findings emissions "
            "(tools/cross_corpus_union.py, 2026-12-16; the per-target in-runs ran with "
            "--interchange reports/cross-corpus/union-interchange.json — "
            + "; ".join(ledger_counts)
            + " — findings concatenated in fixed target order (mitred-serve, directus-rs-fork, "
            "directus-rs-engine, theDAF, theSix, economic-prv), no ids renamed, no rows dropped"
        ),
        "license": "MIT — see docs/MATCHGOITHM.md (open methodology)",
        "findings": findings,
        "tested_by": tested_by,
    }


def build_union_graph(root: pathlib.Path, graphs: list[tuple[str, dict]]) -> dict:
    nodes: dict[str, dict] = {}
    collisions: list[str] = []
    edges: list[dict] = []
    seen_edges: set[tuple[str, str, str]] = set()
    unique_edges: list[dict] = []
    for name, doc in graphs:
        for node in doc["nodes"]:
            mid = node["id"]
            if mid in nodes:
                if nodes[mid] == node:
                    continue
                # Same emitter id, different content (the fork :8056 and engine
                # :8057 boots share the run-window-stamped test ids). Both rows
                # are kept verbatim — emitter ids are never rewritten; the
                # collision is recorded in generated_by.
                collisions.append(f"{mid} ({name})")
                nodes[f"{mid}#{len(nodes)}"] = node
                continue
            nodes[mid] = node
        for edge in doc["edges"]:
            relation = edge.get("relation", edge.get("kind", ""))
            key = (edge["from"], edge["to"], relation)
            if key in seen_edges:
                continue
            seen_edges.add(key)
            unique_edges.append({
                "from": edge["from"],
                "to": edge["to"],
                "relation": relation,
            })
    collision_note = (
        "; same-id collisions kept verbatim: " + ", ".join(collisions) if collisions else ""
    )
    return {
        "generated_by": (
            "MAP-RENDERER union of the six per-target ingest-findings graph emissions "
            "(tools/cross_corpus_union.py, 2026-12-16) — TESTED_BY=scan-ran edges "
            "(surface→test), EXPLOITS=confirmed anchors (test→weakness); byte-identical "
            "nodes deduped across targets (the :8057 sentinel target shares one "
            "origin-surface node with the directus-rs engine boot — the shared port is the "
            "orchestrator's recorded fallback, both facts on the ledgers) "
            + collision_note
            + f"; {len(graphs)} source graphs"
        ),
        "nodes": [nodes[nid] for nid in nodes],
        "edges": unique_edges,
    }


def dump(path: pathlib.Path, doc: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(doc, indent=2, ensure_ascii=False, sort_keys=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def build_union_consumer_and_graph(root: pathlib.Path, out: pathlib.Path) -> None:
    in_r = out / "in-runs"
    consumers, graphs = build_union_runs(root, in_r)
    consumer = build_union_consumer(root, consumers)
    dump(out / "union-consumer.json", consumer)
    graph = build_union_graph(root, graphs)
    dump(out / "union-graph.json", graph)
    print(
        f"cross-corpus union: {len(consumer['findings'])} findings / "
        f"{len(consumer['tested_by'])} tested-by rows, "
        f"{len(graph['nodes'])} graph nodes / {len(graph['edges'])} graph edges"
    )


def build(root: pathlib.Path, out: pathlib.Path) -> None:
    """Stage one: the union interchange (no in-run dependency)."""
    union = build_union_interchange(root)
    dump(out / "union-interchange.json", union)
    print(f"union interchange: {len(union['nodes'])} nodes / {len(union['edges'])} edges")


def selftest() -> int:
    import shutil
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        a = pathlib.Path(tmp) / "a"
        b = pathlib.Path(tmp) / "b"
        runs_dir = ROOT / "reports" / "cross-corpus" / "in-runs"
        if runs_dir.is_dir():
            for out in (a, b):
                shutil.copytree(runs_dir, out / "in-runs")
        build(ROOT, a)
        build(ROOT, b)
        names = ["union-interchange.json"]
        if runs_dir.is_dir():
            build_union_consumer_and_graph(ROOT, a)
            build_union_consumer_and_graph(ROOT, b)
            names.extend(["union-consumer.json", "union-graph.json"])
        for name in names:
            left = (a / name).read_bytes()
            right = (b / name).read_bytes()
            assert left == right, f"nondeterministic output: {name}"
        print(
            "cross_corpus_union selftest: ok (two runs byte-identical: "
            + ", ".join(names)
            + ")"
        )
    return 0


def mainargv(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=str(ROOT))
    parser.add_argument("--out", default=None)
    parser.add_argument("mode", nargs="?", default="interchange",
                        choices=["interchange", "unions", "selftest"])
    args = parser.parse_args(argv)
    if args.mode == "selftest":
        return selftest()
    root = pathlib.Path(args.root)
    out = pathlib.Path(args.out) if args.out else root / "reports" / "cross-corpus"
    if args.mode == "interchange":
        build(root, out)
    else:
        build_union_consumer_and_graph(root, out)
    return 0


if __name__ == "__main__":
    sys.exit(mainargv(sys.argv[1:]))
