"""Lane 6 adapter-specific export for Lane 5's gold-lineage harness.

Runs one fixture Caldera adapter operation (mock client, scripted
credential fact included so redaction is exercised), then exports the
adapter's evidence as a bronze/silver/gold JSONL triple in the record
shape gold_lineage_validator.py consumes:

  bronze: {"content_hash": <bronze hash>, "kind": ..., "payload": <raw>}
  silver: {"content_hash": <silver hash>, "kind": ...,
           "lineage": {"bronze_hash": ...}, "payload": <canonical>}
  gold:   {"content_hash": <gold hash>, "kind": ...,
           "silver_parent_hash": <silver hash>,
           "lineage": {"bronze_hash": ..., "silver_hash": ...},
           "payload": <redacted silver>}

Quarantined records produce no silver/gold rows (the fixture run has
none). Usage: python3 export_triple.py [out_dir]
"""
import hashlib
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
CANONICAL_SRC = (Path.home() / "workspace/metis/finish/"
                 "caldera-adapter-prototype-2026-12-29/src")
sys.path.insert(0, str(CANONICAL_SRC))

from caldera_adapter import (  # noqa: E402
    Ability, CalderaAdapter, MockCalderaClient, ScopeReceipt,
)


def sha(obj) -> str:
    return hashlib.sha256(json.dumps(
        obj, sort_keys=True, separators=(",", ":"), default=str
    ).encode()).hexdigest()


def main() -> int:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE
    out.mkdir(parents=True, exist_ok=True)
    target = "lab-host-01"
    discovery = Ability("ab-discovery", "Host discovery", "T1082",
                        tactic="discovery")
    cleanup = Ability("ab-cleanup", "Cleanup", "T1070",
                      tactic="defense-evasion", is_cleanup=True)
    receipt = ScopeReceipt(
        receipt_id="scope-001", authorised_targets=(target,),
        agent_group="lab-group", profile="lab-profile",
        ability_allowlist=("ab-discovery", "ab-cleanup"),
        destructive_ban=("ab-wipe",))
    adapter = CalderaAdapter(MockCalderaClient())
    adapter.client.script["ab-discovery"] = (
        "success", False,
        {"Host Name": target, "credential": "hunter2-secret",
         "note": "  fixture   run "})
    adapter.run_operation(receipt, [discovery, cleanup], [target])
    adapter.close_operation()

    bronze, silver, gold = [], [], []
    silver_by_hash = {s.silver_hash: s for s in adapter.silver}
    for rec in adapter.evidence:
        bronze.append({"record_id": rec.record_id, "kind": rec.kind,
                       "content_hash": rec.sha256, "payload": rec.bronze})
        if rec.quarantined:
            continue  # no silver/gold rows for quarantined records
        parent = silver_by_hash[rec.silver_parent_hash]
        silver.append({"record_id": rec.record_id, "kind": rec.kind,
                       "silver_id": parent.silver_id,
                       "content_hash": parent.silver_hash,
                       "lineage": dict(parent.lineage),
                       "quality": parent.quality, "payload": rec.silver})
        gold.append({"record_id": rec.record_id, "kind": rec.kind,
                     "content_hash": sha(rec.gold),
                     "silver_parent_hash": rec.silver_parent_hash,
                     "lineage": {"bronze_hash": rec.sha256,
                                 "silver_hash": rec.silver_parent_hash},
                     "payload": rec.gold})
    for name, rows in (("bronze", bronze), ("silver", silver), ("gold", gold)):
        (out / f"{name}.jsonl").write_text(
            "\n".join(json.dumps(r) for r in rows) + "\n")
    print(json.dumps({"bronze": len(bronze), "silver": len(silver),
                      "gold": len(gold),
                      "quarantined": len(adapter.quarantine)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
