"""Fixture pass: daf-medallion gold -> mitred focus set + evidence annex."""
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).parent.parent / "tests"))
from mitred_medallion import benefit_run  # noqa: E402
from test_mitred_medallion import BASE_LIVING, RECORDS  # noqa: E402

if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        out = benefit_run(RECORDS, "metis-lab", BASE_LIVING,
                          Path(tmp) / "events.jsonl",
                          "payments-api exposure T1190", focus_top=1,
                          upto_decision="dec-context")
        print(json.dumps({k: out[k] for k in
                          ("applied", "gold_hash", "focus_working_set",
                           "externalised_gold", "living_sync_logs",
                           "accounting")}, indent=1))
        print(out["annex_markdown"])
