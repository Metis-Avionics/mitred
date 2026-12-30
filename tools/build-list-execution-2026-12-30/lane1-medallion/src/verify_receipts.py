"""B3 proof: verify this lane dataset's receipts end-to-end with the
persisted cycle key (dataset/cycle_key.json, PROTOTYPE HMAC).

For every receipt: recompute body hash and HMAC signature with the
persisted key, and check the receipt binds exactly one bronze record
(evidence_hash + target + stage + cycle_id). Also verifies the ARCHIVED
2026-12-29 dataset is still honestly labelled: no key file exists for it,
so its receipts are reported UNVERIFIABLE (never retro-claimed).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
DS = HERE / "dataset"
ARCHIVED = Path.home() / "workspace/metis/finish/mitred-cycles-medallion-polars-2026-12-29/dataset"
BODY_KEYS = ("tenant", "agent", "target", "stage", "predecessors",
             "evidence_hash", "issued_at", "cycle_id")


def sha(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()


def load(ds: Path, name: str):
    return [json.loads(l) for l in (ds / name).read_text().splitlines() if l.strip()]


def main():
    key_meta = json.loads((DS / "cycle_key.json").read_text())
    key = bytes.fromhex(key_meta["key_hex"])
    bronze = load(DS, "bronze.jsonl")
    receipts = load(DS, "receipts.jsonl")
    verified, failures = 0, []
    for r in receipts:
        body = {k: r[k] for k in BODY_KEYS if k in r}
        ok_hash = sha(body) == r.get("hash")
        expect = hmac.new(key, sha(body).encode(), hashlib.sha256).hexdigest()
        ok_sig = hmac.compare_digest(expect, str(r.get("signature", "")))
        bound = [b for b in bronze if b["content_hash"] == r["evidence_hash"]
                 and b["repo"] == r["target"] and b["stage"] == r["stage"]
                 and b.get("cycle_id") == r.get("cycle_id")]
        if ok_hash and ok_sig and len(bound) == 1:
            verified += 1
        else:
            failures.append({"target": r.get("target"), "stage": r.get("stage"),
                             "hash_ok": ok_hash, "sig_ok": ok_sig, "bound": len(bound)})
    archived_key_exists = (ARCHIVED / "cycle_key.json").exists()
    result = {"dataset_scope": "lane1-medallion/dataset (new run, 2026-12-30)",
              "key_label": key_meta["label"],
              "receipts_total": len(receipts), "receipts_verified": verified,
              "failures": failures,
              "archived_2026_12_29": {
                  "key_file_present": archived_key_exists,
                  "status": "UNVERIFIABLE — ephemeral key never persisted; not retro-claimed"
                            if not archived_key_exists else "key file unexpectedly present"}}
    (HERE / "evidence" / "receipt_verification.json").write_text(json.dumps(result, indent=1))
    print(json.dumps(result, indent=1))
    return 0 if verified == len(receipts) and not failures else 1


if __name__ == "__main__":
    sys.exit(main())
