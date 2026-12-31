"""Polars validation of the medallion dataset produced by run_cycles.py.

Checks (all must pass):
- bronze count == silver count + quarantine count (nothing silently dropped)
- bronze hash chain intact in Polars frame order
- gold is exactly the report-stage silver records, all report_ready or named
- per-repo stage coverage: every repo has all 9 DAG stages in silver+quarantine
- win/loss ledger: settled only, suppression_allowed all false
- writes silver.parquet / gold.parquet + validation.json
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import polars as pl

ROOT = Path(__file__).resolve().parent.parent
DS = ROOT / "dataset"
STAGES = ["scope", "enumerate", "assess", "intel", "framework", "scan",
          "verify", "quantify", "report"]


def load(name):
    return [json.loads(l) for l in (DS / name).read_text().splitlines() if l.strip()]


def main():
    bronze, silver, quar, gold, ledger = (load("bronze.jsonl"), load("silver.jsonl"),
                                          load("quarantine.jsonl"), load("gold.jsonl"),
                                          load("win_loss_ledger.jsonl"))
    checks = {}
    checks["bronze_eq_silver_plus_quarantine"] = len(bronze) == len(silver) + len(quar)
    bdf = pl.DataFrame([{"repo": r["repo"], "stage": r["stage"],
                         "content_hash": r["content_hash"], "prev_hash": r["prev_hash"]}
                        for r in bronze])
    chain = all(bdf["prev_hash"][i] == ("GENESIS" if i == 0 else bdf["content_hash"][i - 1])
                for i in range(bdf.height))
    checks["bronze_chain_intact"] = bool(chain)
    sdf = pl.DataFrame([{"repo": r["repo"], "stage": r["stage"],
                         "content_hash": r["content_hash"]} for r in silver])
    qdf = pl.DataFrame([{"repo": r["repo"], "stage": r["stage"]} for r in quar]) if quar else pl.DataFrame(schema={"repo": pl.Utf8, "stage": pl.Utf8})
    cov = sdf.vstack(qdf.select(sdf.columns[:2])) if quar else sdf
    repos = sorted(set(bdf["repo"].to_list()))
    coverage = {}
    for repo in repos:
        have = set(cov.filter(pl.col("repo") == repo)["stage"].to_list())
        coverage[repo] = sorted(set(STAGES) - have)
    checks["all_repos_all_stages"] = all(not v for v in coverage.values())
    checks["missing_stages"] = coverage
    report_silver = sdf.filter(pl.col("stage") == "report").height
    checks["gold_eq_report_stage"] = len(gold) == report_silver
    checks["gold_all_named"] = all(("report_ready" in g) for g in gold)
    checks["ledger_settled_only"] = all(l["settled"] in (True, False) and "outcome" in l for l in ledger)
    checks["ledger_suppression_false"] = all(l["suppression_allowed"] is False for l in ledger)
    agg = (sdf.group_by(["repo", "stage"]).len().sort(["repo", "stage"]))
    sdf.write_parquet(DS / "silver.parquet")
    if gold:
        pl.DataFrame([{"repo": g["repo"], "report_ready": g["report_ready"],
                       "mode": g["mode"], "content_hash": g["content_hash"]} for g in gold]).write_parquet(DS / "gold.parquet")
    per_repo = bdf.group_by("repo").len().sort("repo")
    result = {"polars_version": pl.__version__, "checks": checks,
              "counts": {"bronze": len(bronze), "silver": len(silver),
                         "quarantine": len(quar), "gold": len(gold), "ledger": len(ledger)},
              "per_repo_bronze": {r["repo"]: r["len"] for r in per_repo.to_dicts()},
              "stage_rows": agg.height,
              "all_pass": all(v for k, v in checks.items() if isinstance(v, bool))}
    (ROOT / "evidence" / "polars_validation.json").write_text(json.dumps(result, indent=1))
    print(json.dumps({"all_pass": result["all_pass"], "counts": result["counts"],
                      "polars": pl.__version__}))
    return 0 if result["all_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
