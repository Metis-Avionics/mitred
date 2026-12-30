#!/usr/bin/env python3
"""B9 — pot-6 signed-attestation intake (PROTOTYPE, NOT-PRODUCTION).

Attestation record format (JSON object):
  {subject, rule: "pot-6", claim, signer, issued_at, expires,
   evidence_hash, signature}
- evidence_hash = policy_check.repo_inventory_hash(subject tree) — binds the
  attestation to the exact checked tree.
- signature = HMAC-SHA256(ATTEST_KEY, canonical JSON of the record without
  the signature field). ATTEST_KEY is a labelled prototype key in
  policy_check.py; production requires the ML-DSA-65 signer (owed).
- expires is an ISO date; an expired or forged attestation makes pot-6 FAIL
  in the checker; a missing attestation leaves pot-6 UNPROVABLE.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import sys
from datetime import date, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import policy_check as pc


def sign(subject: str, root: Path, signer: str, days: int = 30,
         claim: str = "data is declared at the smallest scope (pot-6 review)",
         key: bytes = pc.ATTEST_KEY) -> dict:
    att = {
        "subject": subject,
        "rule": "pot-6",
        "claim": claim,
        "signer": signer,
        "issued_at": date.today().isoformat(),
        "expires": (date.today() + timedelta(days=days)).isoformat(),
        "evidence_hash": pc.repo_inventory_hash(root),
        "signer_class": "HMAC-SHA256 PROTOTYPE — NOT-PRODUCTION",
    }
    att["signature"] = hmac.new(key, pc.attestation_payload(att), hashlib.sha256).hexdigest()
    return att


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--subject", required=True)
    ap.add_argument("--repo-path", required=True)
    ap.add_argument("--signer", default="lane2-fixture-signer")
    ap.add_argument("--days", type=int, default=30, help="validity window; negative = already expired")
    ap.add_argument("--forge", action="store_true", help="sign with the WRONG key (forged-attestation fixture)")
    ap.add_argument("--out")
    args = ap.parse_args()
    key = b"wrong-key-forgery-fixture" if args.forge else pc.ATTEST_KEY
    att = sign(args.subject, Path(args.repo_path), args.signer, args.days, key=key)
    text = json.dumps(att, indent=2, sort_keys=True) + "\n"
    if args.out:
        Path(args.out).write_text(text)
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
