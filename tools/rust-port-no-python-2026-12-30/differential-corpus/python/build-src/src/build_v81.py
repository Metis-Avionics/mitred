#!/usr/bin/env python3
"""Build corpus v8.1 from v8 (v8 untouched). Stdlib only.
- String provenance -> dict {source: <original string>, source_refs: [], stratum: null,
  normalised: true, original_shape: "bare_string", original_value: <original string>}
- training.eligible backfilled explicitly on every row: existing bool preserved
  (the 8 True stay True, the 60 False stay False); absent -> False with
  training.eligible_backfilled=true; training null -> {eligible: False, ...} dict.
  No documented per-row eligibility criteria exist in the v8 pack, so no row is
  promoted to True. primary_label is never touched.
"""
import json, hashlib
from pathlib import Path
SRC = Path.home()/"workspace/metis/finish/dec-streams-corpus-v8-2026-12-29/corpus-v8.jsonl"
DST = Path(__file__).resolve().parent.parent/"corpus-v8.1.jsonl"
rows = [json.loads(l) for l in SRC.read_text().splitlines() if l.strip()]
stats = {"provenance_normalised": 0, "eligible_backfilled": 0, "training_dict_created": 0,
         "eligible_true_preserved": 0, "eligible_false_preserved": 0}
out = []
for r in rows:
    r = dict(r)
    prov = r.get("provenance")
    if isinstance(prov, str):
        r["provenance"] = {"source": prov, "source_refs": [], "stratum": None,
                           "normalised": True, "original_shape": "bare_string", "original_value": prov}
        stats["provenance_normalised"] += 1
    tr = r.get("training")
    if not isinstance(tr, dict):
        r["training"] = {"eligible": False, "eligible_backfilled": True,
                         "reason": "training was null/absent in corpus v8; backfilled ineligible in v8.1 hygiene fix"}
        stats["training_dict_created"] += 1; stats["eligible_backfilled"] += 1
    elif not isinstance(tr.get("eligible"), bool):
        tr = dict(tr); tr["eligible"] = False; tr["eligible_backfilled"] = True
        tr.setdefault("reason", "training.eligible absent in corpus v8; backfilled false in v8.1 (no documented eligibility criteria in the v8 pack; only the original 8 True rows are eligible)")
        r["training"] = tr; stats["eligible_backfilled"] += 1
    elif tr["eligible"] is True:
        stats["eligible_true_preserved"] += 1
    else:
        stats["eligible_false_preserved"] += 1
    out.append(r)
DST.write_text("".join(json.dumps(r, sort_keys=True)+"\n" for r in out))
print(json.dumps({"rows": len(out), **stats,
                  "v81_sha256": hashlib.sha256(DST.read_bytes()).hexdigest(),
                  "v8_sha256": hashlib.sha256(SRC.read_bytes()).hexdigest()}, indent=1))
