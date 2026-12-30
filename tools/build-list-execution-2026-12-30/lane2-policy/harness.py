#!/usr/bin/env python3
"""B4 — per-rule ground-truth fixture harness (Lane 2).

For each of the 19 spec rules (21 rows counting the pot-10 legs) builds:
  - a CLEAN twin: minimal Rust repo + evidence set satisfying the rule, and
  - a PLANTED twin: identical except for exactly one targeted violation.
Runs the fixed policy_check.py against every fixture in its own pack dir
(own spec copy, own maintenance ledger) and emits the TP/FP/TN/FN table.

Ground-truth convention: clean twin must PASS (TN when it does, FP when it
blocks); planted twin must FAIL (TP when it does, FN when it passes).
pe-1's designed violation outcome is UNPROVABLE (missing/stale evidence is
fail-closed UNPROVABLE in the spec), so its planted expectation is
UNPROVABLE, labelled as such — it counts as a blocking TP.
pot-6's planted twin carries a FORGED attestation (FAIL); missing and
expired attestations are exercised separately in tests/ and pot6/.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

LANE = Path(__file__).resolve().parent
CANON_SPEC = Path.home() / "workspace/metis/finish/policy-complexity-poweroften-release-2026-12-30/spec"
FIX = LANE / "fixtures"
sys.path.insert(0, str(LANE))
import attestation as att_mod  # noqa: E402
import policy_check as pc  # noqa: E402

BASE_RS = """#![deny(warnings)]

pub fn bounded_sum(limit: u32) -> u32 {
    assert!(limit <= 100_000);
    assert!(limit == limit);
    let mut total = 0u32;
    for i in 0..limit {
        total += i;
    }
    assert!(total <= u32::MAX);
    total
}
"""

CARGO = '[package]\nname = "fixture"\nversion = "0.1.0"\nedition = "2021"\n'


def git(repo: Path, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)


def build_repo(name: str, rs_text: str, cargo: str = CARGO) -> Path:
    repo = FIX / name
    if repo.exists():
        shutil.rmtree(repo)
    (repo / "src").mkdir(parents=True)
    (repo / "Cargo.toml").write_text(cargo)
    (repo / "src" / "lib.rs").write_text(rs_text)
    git(repo, "init", "-q")
    git(repo, "config", "user.email", "lane2@metis.local")
    git(repo, "config", "user.name", "Lane 2 Fixtures")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "fixture")
    head = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"],
                          capture_output=True, text=True).stdout.strip()
    repo_head[name] = head
    return repo


repo_head: dict[str, str] = {}


def base_evidence(name: str, repo: Path) -> dict:
    head = repo_head[name]
    return {
        "commit": head,
        "gates": [{"name": "cargo test (fixture)", "conclusion": "pass",
                   "scope": "fixture scope: single-crate synthetic repo, cargo test",
                   "source": "lane2 harness"}],
        "policy_applies": True,
        "fail_closed_attested": True,
        "policy_records": {
            "consistent": True,
            "suppression_allowed": False,
            "summary": "fixture policy records: structured pe2/pe5 consistent, pe4 complexity identity present",
            "pe2": {
                "summary": "per-quantity rates recorded; privilege/performance contexts separate",
                "per_quantity_rates": {
                    "tp": {"count": 3, "calibration_state": "counted_uncalibrated"},
                    "fp": {"count": 1, "calibration_state": "counted_uncalibrated"},
                    "tn": {"count": 2, "calibration_state": "counted_uncalibrated"},
                    "fn": {"count": 0, "calibration_state": "counted_uncalibrated"}},
                "label_counts": {"SECURITY_TRUE_POSITIVE": 3, "SECURITY_FALSE_POSITIVE": 1,
                                 "TRUE_NEGATIVE": 2},
                "corpus_total": 6,
                "privilege_context": {"recorded": True, "fp_with_privilege_known": "1/1"},
                "performance_context": {"recorded": True, "fp_with_performance_context": "1/1"},
                "contexts_recorded_separately": True},
            "pe4": {"complexity_identity_in_candidate": True,
                    "complexity_matrix_hash": "fixture-matrix-hash-0001"},
            "pe5": {
                "summary": "corpus v8 fixture slice, internally consistent",
                "corpus_version": "v8-fixture",
                "corpus_total": 6,
                "label_counts": {"SECURITY_TRUE_POSITIVE": 3, "SECURITY_FALSE_POSITIVE": 1,
                                 "TRUE_NEGATIVE": 2},
                "settled_negatives": {"raw": 1, "deduped": 1},
                "learner_state": "parked"}},
        "attestations": [att_mod.sign(name, repo, "lane2-fixture-signer")],
    }


def ledger_entry(repo_name: str, commit: str, ts: datetime, verdict="REFUSED", tamper=False):
    e = {"ts": ts.isoformat(), "repo": repo_name, "commit": commit,
         "checker_version": pc.CHECKER_VERSION, "verdict": verdict, "blocking": [],
         "cost_centre": "leo-self-funded", "prev_ledger_hash": ""}
    e["entry_hash"] = "0" * 64 if tamper else pc.sha256(json.dumps(e, sort_keys=True).encode())
    return e


def run_fixture(name: str, repo: Path, evidence: dict, seed_ledger: list | None = None) -> dict:
    pack = FIX / "packs" / name
    if pack.exists():
        shutil.rmtree(pack)
    (pack / "spec").mkdir(parents=True)
    (pack / "reports").mkdir()
    (pack / "certificates").mkdir()
    shutil.copy(CANON_SPEC / "org-baseline.spec.toml", pack / "spec" / "org-baseline.spec.toml")
    if seed_ledger:
        (pack / "maintenance-ledger.jsonl").write_text(
            "".join(json.dumps(e, sort_keys=True) + "\n" for e in seed_ledger))
    ev_path = FIX / f"{name}.evidence.json"
    ev_path.write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n")
    r = subprocess.run([sys.executable, str(LANE / "policy_check.py"),
                        "--repo-path", str(repo), "--repo-name", name,
                        "--evidence", str(ev_path), "--pack", str(pack)],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"checker failed on {name}: {r.stdout} {r.stderr}")
    return json.loads((pack / "reports" / f"{name}.report.json").read_text())


# ---- planted mutations: (rule) -> fn(rs_text, evidence, ctx) -----------------
def add_fn(body: str):
    return BASE_RS + "\n" + body + "\n"


def mut_pot1(rs, ev, ctx):
    return add_fn("pub fn risky(x: i32) -> i32 {\n    assert!(x >= 0);\n    assert!(x == x);\n    let y = unsafe { std::mem::transmute::<i32, i32>(x) };\n    y\n}"), ev


def mut_pot2(rs, ev, ctx):
    return add_fn("pub fn spin() -> u32 {\n    assert!(true);\n    assert!(1 == 1);\n    let mut n = 0u32;\n    loop {\n        n += 1;\n        if n > 3 { break; }\n    }\n    n\n}"), ev


def mut_pot3(rs, ev, ctx):
    return add_fn("pub fn leak_it() -> &'static mut u32 {\n    assert!(true);\n    assert!(2 == 2);\n    Box::leak(Box::new(7u32))\n}"), ev


def mut_pot4(rs, ev, ctx):
    lines = "\n".join("    assert!(true);" for _ in range(65))
    return add_fn("pub fn long_fn() -> u32 {\n" + lines + "\n    0\n}"), ev


def mut_pot5(rs, ev, ctx):
    rs = ("#![deny(warnings)]\n\npub fn a(x: u32) -> u32 { x + 1 }\n\n"
          "pub fn b(x: u32) -> u32 { x + 2 }\n\npub fn c(x: u32) -> u32 { x + 3 }\n")
    return rs, ev


def mut_pot6(rs, ev, ctx):
    ev["attestations"] = [att_mod.sign(ctx["name"], ctx["repo"], "lane2-fixture-signer",
                                       key=b"wrong-key-forgery-fixture")]
    return rs, ev


def mut_pot7(rs, ev, ctx):
    un = "\n".join("    let _v = Some(1u32).unwrap();" for _ in range(10))
    return add_fn("pub fn unwraps() {\n    assert!(true);\n    assert!(3 == 3);\n" + un + "\n}"), ev


def mut_pot8(rs, ev, ctx):
    macros = "\n".join(f"macro_rules! m{i} {{ () => {{ {i} }}; }}" for i in range(41))
    return BASE_RS + "\n" + macros + "\n", ev


def mut_pot9(rs, ev, ctx):
    return add_fn("pub fn deref_it(p: *const u32) -> u32 {\n    assert!(!p.is_null());\n    assert!(p.is_aligned());\n    (*p).clone()\n}"), ev


def mut_pot10c(rs, ev, ctx):
    return rs.replace("#![deny(warnings)]\n", ""), ev


def mut_pot10e(rs, ev, ctx):
    ev["gates"] = [{"name": "cargo test (fixture)", "conclusion": "fail",
                    "scope": "fixture scope: single-crate synthetic repo, cargo test",
                    "source": "lane2 harness"}]
    return rs, ev


def mut_pe1(rs, ev, ctx):
    ev["commit"] = "0000000stale"
    ev["gates"] = [{"name": "cargo test (fixture)", "conclusion": "pass",
                    "scope": "fixture scope: single-crate synthetic repo, cargo test",
                    "source": "lane2 harness"}]
    return rs, ev


def mut_pe2(rs, ev, ctx):
    ev["policy_records"]["pe2"]["contexts_recorded_separately"] = False
    ev["policy_records"]["pe2"]["performance_context"] = {}
    return rs, ev


def mut_pe3(rs, ev, ctx):
    ev["policy_records"]["suppression_allowed"] = True
    return rs, ev


def mut_pe4(rs, ev, ctx):
    ev["policy_records"]["pe4"]["complexity_identity_in_candidate"] = False
    return rs, ev


def mut_pe5(rs, ev, ctx):
    ev["policy_records"]["pe5"]["settled_negatives"] = {"raw": 1, "deduped": 5}
    return rs, ev


def mut_mv1(rs, ev, ctx):
    ctx["cargo"] = '[package]\nname = "fixture"\nversion = "0.1"\nedition = "2021"\n'
    return rs, ev


MUTS = {"pot-1": mut_pot1, "pot-2": mut_pot2, "pot-3": mut_pot3, "pot-4": mut_pot4,
        "pot-5": mut_pot5, "pot-6": mut_pot6, "pot-7": mut_pot7, "pot-8": mut_pot8,
        "pot-9": mut_pot9, "pot-10c": mut_pot10c, "pot-10e": mut_pot10e,
        "pe-1": mut_pe1, "pe-2": mut_pe2, "pe-3": mut_pe3, "pe-4": mut_pe4, "pe-5": mut_pe5}

# mv-2/mv-3/mv-4 are evidence/ledger-side mutations, handled specially below.
RULES = [f"pot-{i}" for i in range(1, 11)] + ["pot-10c", "pot-10e"] + \
        [f"pe-{i}" for i in range(1, 6)] + [f"mv-{i}" for i in range(1, 5)]
EXPECTED_DIRTY = {r: "FAIL" for r in RULES}
EXPECTED_DIRTY["pe-1"] = "UNPROVABLE"  # designed fail-closed outcome for stale evidence


def main():
    only = set(sys.argv[1:])
    FIX.mkdir(parents=True, exist_ok=True)
    rows = []
    for rule in RULES:
        if only and rule not in only:
            continue
        # clean twin
        cname = f"fx-{rule}-clean"
        crepo = build_repo(cname, BASE_RS)
        cev = base_evidence(cname, crepo)
        creport = run_fixture(cname, crepo, cev)
        clean_status = creport["rules"][rule]["status"]
        # planted twin
        dname = f"fx-{rule}-dirty"
        ctx = {"name": dname, "repo": None, "cargo": CARGO}
        rs_dirty, dev_extra = BASE_RS, None
        if rule in MUTS:
            # build repo first with base (ctx.repo needed by pot-6 signer after mutation of evidence;
            # sign dirty attestation after repo exists — mut_pot6 signs inside using ctx repo)
            drepo = build_repo(dname, BASE_RS)
            ctx["repo"] = drepo
            dev = base_evidence(dname, drepo)
            rs_dirty, dev = MUTS[rule](BASE_RS, dev, ctx)
            if rs_dirty != BASE_RS or ctx["cargo"] != CARGO:
                drepo = build_repo(dname, rs_dirty, ctx["cargo"])
                ctx["repo"] = drepo
                dev = base_evidence(dname, drepo)
                _, dev = MUTS[rule](rs_dirty, dev, ctx)
        elif rule == "mv-1":
            drepo = build_repo(dname, BASE_RS, '[package]\nname = "fixture"\nversion = "0.1"\nedition = "2021"\n')
            dev = base_evidence(dname, drepo)
        elif rule == "mv-2":
            drepo = build_repo(dname, BASE_RS)
            dev = base_evidence(dname, drepo)
            dev["presented_certificate"] = {"repo": dname, "commit": "deadbeef" + "0" * 32,
                                             "checker_version": pc.CHECKER_VERSION}
            dreport = run_fixture(dname, drepo, dev)
            dirty_status = dreport["rules"][rule]["status"]
            rows.append(finish_row(rule, clean_status, dirty_status, creport, dreport))
            continue
        elif rule == "mv-3":
            drepo = build_repo(dname, BASE_RS)
            dev = base_evidence(dname, drepo)
            stale = ledger_entry(dname, repo_head[dname],
                                  datetime.now(timezone.utc) - timedelta(days=200))
            dreport = run_fixture(dname, drepo, dev, seed_ledger=[stale])
            dirty_status = dreport["rules"][rule]["status"]
            rows.append(finish_row(rule, clean_status, dirty_status, creport, dreport))
            continue
        elif rule == "mv-4":
            drepo = build_repo(dname, BASE_RS)
            dev = base_evidence(dname, drepo)
            bad = ledger_entry(dname, repo_head[dname], datetime.now(timezone.utc), tamper=True)
            dreport = run_fixture(dname, drepo, dev, seed_ledger=[bad])
            dirty_status = dreport["rules"][rule]["status"]
            rows.append(finish_row(rule, clean_status, dirty_status, creport, dreport))
            continue
        else:  # pot-10 parent row: use the pot-10c dirty fixture's parent status
            drepo = build_repo(dname, BASE_RS)
            ctx["repo"] = drepo
            dev = base_evidence(dname, drepo)
            rs_dirty, dev = mut_pot10c(BASE_RS, dev, ctx)
            drepo = build_repo(dname, rs_dirty)
            dev = base_evidence(dname, drepo)
            dreport = run_fixture(dname, drepo, dev)
            dirty_status = dreport["rules"]["pot-10"]["status"]
            rows.append(finish_row(rule, clean_status, dirty_status, creport, dreport))
            continue
        dreport = run_fixture(dname, drepo, dev)
        dirty_status = dreport["rules"][rule]["status"]
        rows.append(finish_row(rule, clean_status, dirty_status, creport, dreport))
    if only:
        prev = json.loads((LANE / "fixtures" / "results.json").read_text())
        by_rule = {r["rule"]: r for r in prev["rows"]}
        for r in rows:
            by_rule[r["rule"]] = r
        rows = [by_rule[r] for r in RULES if r in by_rule]
    out = {"scope": "fixture programme scope: 21 rows (19 rules, pot-10 split into pot-10c/pot-10e legs + parent), "
                    "1 clean twin + 1 planted twin per row, synthetic single-crate Rust fixtures, checker "
                    + pc.CHECKER_VERSION,
           "rows": rows}
    (LANE / "fixtures" / "results.json").write_text(json.dumps(out, indent=2, sort_keys=True) + "\n")
    bad = [r for r in rows if r["classification"] not in ("TP", "TN")]
    print(f"rows={len(rows)} misclassified={len(bad)}")
    for r in rows:
        print(f"{r['rule']:8s} clean={r['clean_status']:12s} dirty={r['dirty_status']:12s} -> {r['classification']}")
    return 0


def finish_row(rule, clean_status, dirty_status, creport, dreport):
    exp = EXPECTED_DIRTY[rule]
    if clean_status == "PASS" and dirty_status == exp:
        cls = "TP+TN"
        cls_simple = "TP"
    elif clean_status != "PASS" and dirty_status == exp:
        cls_simple = "FP"
        cls = "FP (clean twin blocked)"
    elif clean_status == "PASS" and dirty_status != exp:
        cls_simple = "FN"
        cls = "FN (planted violation missed)"
    else:
        cls_simple = "FP+FN"
        cls = "FP+FN"
    cross = sorted(r for r, v in dreport["rules"].items()
                   if v["status"] in ("FAIL", "UNPROVABLE") and r != rule
                   and not (rule in ("pot-10c", "pot-10e") and r == "pot-10"))
    return {"rule": rule, "clean_status": clean_status, "dirty_status": dirty_status,
            "expected_dirty": exp, "classification": cls_simple, "detail": cls,
            "clean_detail": creport["rules"][rule]["detail"],
            "dirty_detail": dreport["rules"][rule]["detail"],
            "dirty_cross_talk_blocking_rules": cross}


if __name__ == "__main__":
    sys.exit(main())
