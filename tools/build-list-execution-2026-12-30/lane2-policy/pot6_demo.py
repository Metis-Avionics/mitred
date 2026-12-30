#!/usr/bin/env python3
"""B9 demonstration: pot-6 produces PASS (valid attestation), FAIL (forged),
FAIL (expired) and UNPROVABLE (missing) on fixture subjects.
Outputs pot6/demo-results.json. Uses the fx-pot-6-clean fixture repo tree so
the attestation evidence_hash binds a real checked tree."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

LANE = Path(__file__).resolve().parent
sys.path.insert(0, str(LANE))
import attestation as att_mod  # noqa: E402


def run_case(case: str, atts: list) -> str:
    repo = LANE / "fixtures" / "fx-pot-6-clean"
    name = f"pot6-{case}"
    head = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"],
                          capture_output=True, text=True).stdout.strip()
    ev = {"commit": head, "gates": [], "policy_applies": False, "attestations": atts}
    ev_path = LANE / "pot6" / f"{name}.evidence.json"
    ev_path.write_text(json.dumps(ev, indent=2, sort_keys=True) + "\n")
    pack = LANE / "pot6" / "packs" / name
    if pack.exists():
        shutil.rmtree(pack)
    (pack / "spec").mkdir(parents=True)
    (pack / "reports").mkdir()
    (pack / "certificates").mkdir()
    shutil.copy(LANE / "rerun/spec/org-baseline.spec.toml", pack / "spec/org-baseline.spec.toml")
    r = subprocess.run([sys.executable, str(LANE / "policy_check.py"),
                        "--repo-path", str(repo), "--repo-name", name,
                        "--evidence", str(ev_path), "--pack", str(pack)],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(r.stderr)
    rep = json.loads((pack / "reports" / f"{name}.report.json").read_text())
    return rep["rules"]["pot-6"]["status"] + " — " + rep["rules"]["pot-6"]["detail"]


def main():
    repo = LANE / "fixtures" / "fx-pot-6-clean"
    cases = {
        "valid": [att_mod.sign("pot6-valid", repo, "lane2-demo-signer")],
        "forged": [att_mod.sign("pot6-forged", repo, "lane2-demo-signer",
                                key=b"wrong-key-forgery-fixture")],
        "expired": [att_mod.sign("pot6-expired", repo, "lane2-demo-signer", days=-1)],
        "missing": [],
    }
    results = {case: run_case(case, atts) for case, atts in cases.items()}
    out = {"scope": "pot-6 attestation demo scope: fx-pot-6-clean fixture tree, checker 0.2.0-lane2-prototype, "
                    "prototype HMAC signer labelled NOT-PRODUCTION",
           "results": results}
    (LANE / "pot6" / "demo-results.json").write_text(json.dumps(out, indent=2, sort_keys=True) + "\n")
    for k, v in results.items():
        print(f"{k:8s} {v}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
