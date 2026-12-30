"""Lane 5 dataset lineage check on the archived 2026-12-29 dataset.

Mechanical, read-only. For each gold record: does a silver record exist
that it derives from (content_hash / lineage.bronze_hash match against
silver, scoped per repo+stage=report)? Per-repo substance audit of the
silver records behind gold, and a silver pass-through check
(silver payload == bronze payload for every record).

Writes results.json beside this script. Scope label: archived dataset
at mitred-cycles-medallion-polars-2026-12-29/dataset/ ONLY (files dated
2026-12-29 21:27, run.json bronze=81/silver=81/gold=9/receipts=81).
"""
import json
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
DS = Path.home() / "workspace/metis/finish/mitred-cycles-medallion-polars-2026-12-29/dataset"


def load(name):
    return [json.loads(l) for l in (DS / name).read_text().splitlines() if l.strip()]


def substance(stages: dict) -> dict:
    en, sc, q = stages.get("enumerate", {}), stages.get("scan", {}), stages.get("quantify", {})
    return {
        "enumerate_file_count": en.get("file_count"),
        "enumerate_lane_closed": en.get("lane_closed"),
        "scan_files_scanned": sc.get("files_scanned"),
        "scan_candidates": sc.get("candidates"),
        "verify": stages.get("verify"),
        "report": stages.get("report"),
        "has_substance": bool(en.get("file_count") or sc.get("files_scanned")
                              or q.get("commits") or q.get("pattern_leads")),
    }


def main():
    bronze, silver, gold = load("bronze.jsonl"), load("silver.jsonl"), load("gold.jsonl")
    silver_hashes = {r["content_hash"] for r in silver}
    silver_report = {(r["repo"], r["content_hash"]) for r in silver if r["stage"] == "report"}
    by_repo_stage = defaultdict(dict)
    for r in silver:
        by_repo_stage[r["repo"]][r["stage"]] = r["payload"]

    per_repo = {}
    for g in gold:
        repo = g["repo"]
        in_silver_any = g["content_hash"] in silver_hashes
        in_silver_report_same_repo = (repo, g["content_hash"]) in silver_report
        lineage_in_silver = g.get("lineage", {}).get("bronze_hash") in silver_hashes
        per_repo[repo] = {
            "gold": 1,
            "with_silver_parent_hash_match_any_repo": int(in_silver_any),
            "with_silver_parent_same_repo_report_stage": int(in_silver_report_same_repo),
            "lineage_bronze_hash_in_silver": int(lineage_in_silver),
            "orphaned": int(not in_silver_report_same_repo),
            "gold_mode": g.get("mode"), "gold_report_ready": g.get("report_ready"),
            "gold_names_silver_parent_hash_field": "silver_parent_hash" in g,
            "silver_substance": substance(by_repo_stage[repo]),
        }
    dup = {h: n for h, n in Counter(r["content_hash"] for r in silver).items() if n > 1}
    results = {
        "scope": "archived 2026-12-29 dataset only: "
                 "mitred-cycles-medallion-polars-2026-12-29/dataset/{bronze,silver,gold}.jsonl",
        "counts": {"bronze": len(bronze), "silver": len(silver), "gold": len(gold)},
        "gold_total": len(gold),
        "gold_with_silver_parent_same_repo_report_stage":
            sum(v["with_silver_parent_same_repo_report_stage"] for v in per_repo.values()),
        "gold_orphaned": sum(v["orphaned"] for v in per_repo.values()),
        "gold_records_naming_silver_parent_hash_field":
            sum(v["gold_names_silver_parent_hash_field"] for v in per_repo.values()),
        "silver_passthrough": {
            "silver_payload_identical_to_bronze_payload":
                sum(1 for b, s in zip(bronze, silver) if b["payload"] == s["payload"]),
            "of_silver": len(silver),
            "note": "original to_silver (run_cycles_original_2026-12-29.py:226-242) "
                    "copies payload unchanged; only secret-pattern + exact-duplicate "
                    "filtering. No canonicalisation/transformation is applied.",
        },
        "silver_content_hashes_shared_across_records": {
            h: [(r["repo"], r["stage"]) for r in silver if r["content_hash"] == h]
            for h in dup},
        "per_repo": per_repo,
    }
    (HERE / "results.json").write_text(json.dumps(results, indent=1))
    print(json.dumps({k: results[k] for k in
                      ("counts", "gold_with_silver_parent_same_repo_report_stage",
                       "gold_orphaned",
                       "gold_records_naming_silver_parent_hash_field")}, indent=1))
    for repo, v in per_repo.items():
        print(repo, "substance:", v["silver_substance"]["has_substance"],
              "| report:", v["silver_substance"]["report"])


if __name__ == "__main__":
    main()
