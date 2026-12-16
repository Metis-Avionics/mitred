#!/usr/bin/env python3
"""Build `data/d3fend-counters.json` — the merged D3FEND published
inferred-relationship rows (`off_to_def` SPARQL 1.1 JSON bindings).

D3FEND publishes its inferred counter mappings as one SPARQL-JSON
result document per offensive technique on d3fend.mitre.org (mirrored
in github.com/d3fend/d3fend under `api/offensive-technique/`). This
script merges those per-technique documents into ONE document the
mitred-ingest D3FEND loader consumes
(`mitred_ingest::d3fend::load_counter_mappings`).

Inputs:
  <src>  the checkout of github.com/d3fend/d3fend (or any directory
         carrying `api/offensive-technique/attack/*.json`).

Output:
  data/d3fend-counters.json — {"head": {...}, "results": {"bindings":
  [...]}} with every binding verbatim from the published results
  (nothing invented, nothing dropped; the loader does the
  resolve-or-record-skips accounting).

Deterministic: bindings are assembled in sorted-filename order and the
document carries no timestamp. Run offline after the fetch; see
data/README.md — since the graduation data commit (2026-12-16) the
merge IS committed (reproducible inputs; a rebuild must reproduce the
recorded sha256 or it is a conscious pin update).
"""

import argparse
import json
import sys
from pathlib import Path

DEFAULT_SOURCE = "api/offensive-technique/attack"


def merge(src: Path) -> dict:
    attack_dir = src if (src / "off_to_def").exists() or (src / "T1003.json").exists() else src / "api/offensive-technique/attack"
    files = sorted(attack_dir.glob("*.json"))
    if not files:
        sys.exit(f"no offensive-technique result files under {attack_dir}")
    head = {}
    bindings = []
    bad = []
    for path in files:
        try:
            doc = json.loads(path.read_text())
        except (json.JSONDecodeError, UnicodeDecodeError) as e:
            bad.append((path.name, str(e)))
            continue
        off = doc.get("off_to_def", {})
        if not head and isinstance(off.get("head"), dict):
            head = off["head"]
        results = off.get("results", {})
        rows = results.get("bindings", [])
        bindings.extend(rows)
    if bad:
        raise SystemExit(
            "refusing to merge: unparsable result files — the trust "
            "boundary refuses to silently drop source artifacts: "
            + "; ".join(f"{n}: {e}" for n, e in bad)
        )
    return {"head": head, "results": {"bindings": bindings}}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("source", nargs="?", default=DEFAULT_SOURCE,
                    help="d3fend/d3fend checkout root or api/offensive-technique/attack dir")
    ap.add_argument("--out", default="data/d3fend-counters.json")
    args = ap.parse_args()

    doc = merge(Path(args.source))
    out = Path(args.out)
    out.write_text(json.dumps(doc, separators=(",", ":"), sort_keys=False))
    print(f"wrote {out}: {len(doc['results']['bindings'])} bindings")


if __name__ == "__main__":
    main()
