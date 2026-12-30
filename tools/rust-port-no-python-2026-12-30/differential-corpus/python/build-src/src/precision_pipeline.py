#!/usr/bin/env python3
"""B6 precision pipeline (Polars). Computes lead precision from a COMPLETED
labelling sheet: precision = TP / (TP + FP); UNCERTAIN rows are excluded from
the denominator and reported separately; blank labels are reported as coverage.
Usage: precision_pipeline.py <worksheet.jsonl> <labels.jsonl> <output.json> [--synthetic]
labels.jsonl rows: {"sample_id": ..., "label": "TP"|"FP"|"UNCERTAIN"}
Outputs are measurements ONLY if the labels are real human labels. With
--synthetic the output is stamped SYNTHETIC and must never be cited as a result."""
import json, sys
import polars as pl
from pathlib import Path

ws_path, labels_path, out_path = sys.argv[1], sys.argv[2], sys.argv[3]
synthetic = "--synthetic" in sys.argv
ws = pl.read_ndjson(ws_path).select(["sample_id", "repo", "pattern_class"])
lab = pl.read_ndjson(labels_path)
df = ws.join(lab, on="sample_id", how="left")
def agg(frame, keys):
    g = (frame.group_by(keys).agg(
        pl.col("label").filter(pl.col("label") == "TP").count().alias("tp"),
        pl.col("label").filter(pl.col("label") == "FP").count().alias("fp"),
        pl.col("label").filter(pl.col("label") == "UNCERTAIN").count().alias("uncertain"),
        pl.col("label").is_null().sum().alias("unlabelled"),
        pl.len().alias("n"))
        .with_columns((pl.col("tp") / (pl.col("tp") + pl.col("fp"))).alias("precision"))
        .sort(keys))
    return g.to_dicts()
result = {"synthetic": synthetic,
          "warning": "SYNTHETIC PLACEHOLDER LABELS — pipeline proof only, NOT a measurement" if synthetic else "human labels",
          "overall": agg(df, [])[0] if len(df) else None,
          "per_pattern_class": agg(df, ["pattern_class"]),
          "per_repo": agg(df, ["repo"]),
          "per_repo_per_pattern_class": agg(df, ["repo", "pattern_class"])}
Path(out_path).write_text(json.dumps(result, indent=1, default=str))
print(json.dumps(result, indent=1, default=str))
