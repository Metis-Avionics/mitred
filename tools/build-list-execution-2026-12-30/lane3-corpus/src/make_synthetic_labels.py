#!/usr/bin/env python3
"""Generate SYNTHETIC placeholder labels (deterministic hash rule) solely to
prove the precision pipeline executes end-to-end. These are NOT measurements,
NOT human labels, and must never be presented as precision results."""
import json, hashlib
from pathlib import Path
OUT = Path(__file__).resolve().parent.parent
rows = [json.loads(l) for l in (OUT/"labelling_worksheet.jsonl").read_text().splitlines() if l.strip()]
lab = []
for r in rows:
    h = int(hashlib.sha256(("SYNTHETIC:"+r["sample_id"]).encode()).hexdigest(), 16) % 10
    lab.append({"sample_id": r["sample_id"], "label": "TP" if h < 3 else ("UNCERTAIN" if h == 9 else "FP"),
                "synthetic": True})
(OUT/"synthetic_labels_SYNTHETIC.jsonl").write_text("".join(json.dumps(x)+"\n" for x in lab))
print(f"wrote {len(lab)} SYNTHETIC labels")
