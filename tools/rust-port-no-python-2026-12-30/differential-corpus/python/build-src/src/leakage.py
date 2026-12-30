#!/usr/bin/env python3
"""Source-only leakage classifier: predict primary_label by the majority label
per provenance.source (string provenance counts as its own source value, as in
the 0.9231 v8 recount). In-sample majority accuracy. Stdlib only.
Usage: leakage.py <corpus.jsonl>  -> prints JSON."""
import json, sys, collections
from pathlib import Path
rows = [json.loads(l) for l in Path(sys.argv[1]).read_text().splitlines() if l.strip()]
def source(r):
    p = r.get("provenance")
    return p.get("source") if isinstance(p, dict) else p
by = collections.defaultdict(collections.Counter)
for r in rows: by[source(r)][r["primary_label"]] += 1
correct = sum(by[s].most_common(1)[0][1] for s in by)
print(json.dumps({"corpus": sys.argv[1], "scope_rows": len(rows), "distinct_sources": len(by),
                  "correct": correct, "accuracy": round(correct/len(rows), 4)}, indent=1))
