#!/usr/bin/env python3
"""Re-run the fixed checker across the same 9 real repos as the certification
pack, in the lane-local rerun/ pack (fresh ledger — mv-3 bootstrap semantics
apply and are noted in the delta). mitred's evidence is the canonical
evidence MERGED with the policy_evidence stage's pe2/pe5 blocks (B5).
Emits rerun/reports + rerun/certificates via policy_check.py itself, plus
certificate_delta.json (before = canonical pack's final reports)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

LANE = Path(__file__).resolve().parent
CANON = Path.home() / "workspace/metis/finish/policy-complexity-poweroften-release-2026-12-30"
WS = Path.home() / "workspace/metis"
REPOS = {  # same subject paths as run_cycles.py / the certification pack
    "mitred": WS / "mitred",
    "theDAF": WS / "theDAF",
    "theSix": WS / "theSix",
    "economic-prv": WS / "economic-prv",
    "directus-rs": WS / "finish/directus-rs",
    "theLiGI": WS / "finish/theLiGI",
    "theMQL": None, "seven": None, "Metis-Avionics": None,
}


def main():
    pack = LANE / "rerun"
    (pack / "reports").mkdir(exist_ok=True)
    (pack / "certificates").mkdir(exist_ok=True)
    (pack / "evidence").mkdir(exist_ok=True)
    stage_ev = json.loads((LANE / "pe_evidence/mitred.policy-evidence.json").read_text())
    delta = {"scope": "9 real repos, same subjects/paths as certification pack; before = canonical pack "
                      "final reports (checker 0.1.0-prototype); after = lane rerun pack (checker "
                      "0.2.0-lane2-prototype, fresh lane ledger, mitred evidence merged with B5 stage "
                      "pe2/pe5 blocks; no other evidence changed; no attestations fabricated for real repos)",
             "before_totals": {"issued": 0, "refused": 9}, "repos": {}}
    issued = 0
    for name, path in REPOS.items():
        ev = json.loads((CANON / "evidence" / f"{name}.evidence.json").read_text())
        if name == "mitred":
            ev["policy_records"]["pe2"] = stage_ev["policy_records"]["pe2"]
            ev["policy_records"]["pe5"] = stage_ev["policy_records"]["pe5"]
            ev["policy_records"]["summary"] = stage_ev["policy_records"]["summary"]
        ev_path = pack / "evidence" / f"{name}.evidence.json"
        ev_path.write_text(json.dumps(ev, indent=2, sort_keys=True) + "\n")
        cmd = [sys.executable, str(LANE / "policy_check.py"), "--repo-name", name,
               "--evidence", str(ev_path), "--pack", str(pack)]
        if path is not None:
            cmd += ["--repo-path", str(path)]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"{name}: {r.stderr}")
        before = json.loads((CANON / "reports" / f"{name}.report.json").read_text())
        after = json.loads((pack / "reports" / f"{name}.report.json").read_text())
        changed = {}
        for rid in sorted(set(before["rules"]) | set(after["rules"])):
            b = before["rules"].get(rid, {}).get("status", "—")
            a = after["rules"].get(rid, {}).get("status", "—")
            if b != a:
                changed[rid] = {"before": b, "after": a}
        if after["certificate"] == "ISSUED":
            issued += 1
        delta["repos"][name] = {
            "before_blocking": before["blocking"], "after_blocking": after["blocking"],
            "before_verdict": before["verdict"], "after_verdict": after["verdict"],
            "certificate_after": after["certificate"], "rule_status_changes": changed,
            "pot10_legs_after": {k: after["rules"][k]["status"] for k in ("pot-10c", "pot-10e")}}
        print(f"{name}: before blocking={len(before['blocking'])} after={len(after['blocking'])} "
              f"changed={list(changed)}")
    delta["after_totals"] = {"issued": issued, "refused": 9 - issued}
    (LANE / "certificate_delta.json").write_text(json.dumps(delta, indent=2, sort_keys=True) + "\n")
    print(json.dumps(delta["after_totals"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
