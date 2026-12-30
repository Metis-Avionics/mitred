#!/usr/bin/env python3
"""
Metis Avionics — policy/complexity/Power-of-Ten mechanical enforcement checker.

Prototype, stdlib only (tomllib + re + hashlib + hmac). Evaluates a Rust repo
against the org baseline spec (spec/org-baseline.spec.toml) plus the repo's own
<repo>.spec.toml when present. Fail-closed: missing evidence = UNPROVABLE,
which blocks certification exactly like FAIL.

Usage:
    python3 policy_check.py --repo-path PATH --repo-name NAME \
        --evidence evidence/<repo>.evidence.json --out reports/

Emits <repo>.report.json and <repo>.report.md, appends a maintenance-ledger
entry (mv-4), and issues or refuses a Certificate of Release (mv-2 binding).

Prototype signer: HMAC-SHA256 with a local prototype key. This is a PROTOTYPE
signature, labelled as such on every certificate; production requires the
ML-DSA-65 signer (January wiring, already owed). Certificates chain by hash:
each certificate embeds the previous certificate's hash for the same repo.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import re
import subprocess
import sys
import tomllib
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

CHECKER_VERSION = "0.2.0-lane2-prototype"
ATTEST_KEY = b"metis-prototype-attestation-NOT-PRODUCTION"  # B9 prototype HMAC key, labelled NOT-PRODUCTION
ATTEST_MAX_AGE_DAYS = 92
PROTO_KEY = b"metis-prototype-signer-NOT-PRODUCTION"  # prototype only, labelled

SKIP_DIRS = {"target", ".git", "node_modules", ".venv", "vendor"}


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def iter_rs(root: Path):
    for p in sorted(root.rglob("*.rs")):
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        yield p


def is_test(path: Path) -> bool:
    s = str(path).lower()
    return "/tests/" in s or s.endswith("_test.rs") or s.endswith("_tests.rs") or "/benches/" in s


def is_ffi(path: Path) -> bool:
    return "ffi" in str(path).lower()


FN_RE = re.compile(r"^\s*(pub\s+)?(pub\([^)]*\)\s+)?(async\s+)?(unsafe\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)")
ASSERT_RE = re.compile(r"(?<![\w])(debug_assert_eq!|debug_assert_ne!|debug_assert!|assert_eq!|assert_ne!|assert!)")


def function_bodies(text: str):
    """Yield (name, body) using naive brace matching from each fn signature."""
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        m = FN_RE.match(lines[i])
        if not m:
            i += 1
            continue
        name = m.group(5)
        depth = 0
        started = False
        body = []
        j = i
        while j < len(lines):
            line = lines[j]
            body.append(line)
            depth += line.count("{") - line.count("}")
            if "{" in line:
                started = True
            j += 1
            if started and depth <= 0:
                break
            if not started and j - i > 6:  # signature without body (trait decl)
                body = []
                break
        if body:
            yield name, "\n".join(body), len(body)
        i = max(j, i + 1)


class RepoScan:
    def __init__(self, root: Path):
        self.root = root
        self.files = list(iter_rs(root))
        self.rs_files = len(self.files)
        self.loc = 0
        self.functions = 0
        self.assertions = 0
        self.long_functions = []          # (file, name, lines)
        self.unsafe_outside_ffi = 0
        self.raw_ptr_deref_outside_ffi = 0
        self.bare_loops = 0
        self.alloc_patterns = 0           # Box::leak / mem::forget / Box::into_raw outside ffi
        self.unwrap_non_test = 0
        self.non_test_loc = 0
        self.macro_rules = 0
        self.recursion_suspects = 0
        self.deny_warnings_files = 0
        self.crate_roots = 0
        for p in self.files:
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            lines = text.splitlines()
            self.loc += len(lines)
            test = is_test(p)
            ffi = is_ffi(p)
            if not test:
                self.non_test_loc += len(lines)
            if p.name in ("lib.rs", "main.rs"):
                self.crate_roots += 1
                if "#![deny(warnings)]" in text or "#![forbid(unsafe_code)]" in text:
                    self.deny_warnings_files += 1
            for line in lines:
                s = line.strip()
                if s.startswith("//"):
                    continue
                if not ffi and re.search(r"\bunsafe\s*\{", line):
                    self.unsafe_outside_ffi += 1
                if not ffi and re.search(r"\(\s*\*[^)]*\)\s*\.", line):
                    self.raw_ptr_deref_outside_ffi += 1
                if re.match(r"loop\s*\{", s):
                    self.bare_loops += 1
                if not ffi and re.search(r"Box::leak|mem::forget|Box::into_raw", line):
                    self.alloc_patterns += 1
                if not test and (".unwrap()" in line or ".expect(" in line):
                    self.unwrap_non_test += line.count(".unwrap()") + line.count(".expect(")
                if "macro_rules!" in line:
                    self.macro_rules += 1
                self.assertions += len(ASSERT_RE.findall(line))
            for name, body, nlines in function_bodies(text):
                self.functions += 1
                if nlines > 60:
                    self.long_functions.append((str(p.relative_to(root)), name, nlines))
                # direct recursion heuristic: body calls its own name
                if re.search(rf"(?<![\w.]){re.escape(name)}\s*\(", body[len(body.splitlines()[0]):] if body else ""):
                    self.recursion_suspects += 1



def repo_inventory_hash(root: Path) -> str:
    """Hash binding for attestations: sorted relative paths + content hashes
    of all files outside SKIP_DIRS (including .git-excluded by rglob filter)."""
    h = hashlib.sha256()
    for fp in sorted(root.rglob("*")):
        if not fp.is_file():
            continue
        rel = fp.relative_to(root)
        if any(part in SKIP_DIRS or part == ".git" for part in rel.parts):
            continue
        h.update(str(rel).encode())
        h.update(hashlib.sha256(fp.read_bytes()).digest())
    return h.hexdigest()


def attestation_payload(att: dict) -> bytes:
    body = {k: v for k, v in att.items() if k != "signature"}
    return json.dumps(body, sort_keys=True).encode()


def verify_attestation(att: dict, repo_name: str, root, today: date):
    """Return (ok, reason). Verifies HMAC (prototype), subject/rule binding,
    expiry, and evidence_hash binding to the checked tree."""
    if att.get("subject") != repo_name:
        return False, f"attestation subject {att.get('subject')!r} != repo {repo_name!r}"
    if att.get("rule") != "pot-6":
        return False, f"attestation rule {att.get('rule')!r} != pot-6"
    expect = hmac.new(ATTEST_KEY, attestation_payload(att), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expect, str(att.get("signature", ""))):
        return False, "attestation signature invalid (forged or tampered)"
    exp = str(att.get("expires", ""))
    if exp < today.isoformat():
        return False, f"attestation expired {exp}"
    if root is not None and att.get("evidence_hash") != repo_inventory_hash(root):
        return False, "attestation evidence_hash does not bind the checked tree"
    return True, f"valid attestation by {att.get('signer')} (prototype HMAC, NOT-PRODUCTION), expires {exp}"


def ledger_entries(ledger_path: Path):
    entries = []
    if ledger_path.exists():
        for line in ledger_path.read_text().splitlines():
            try:
                entries.append(json.loads(line))
            except Exception:
                entries.append({"_unparseable": line})
    return entries


def ledger_chain_ok(entries):
    """mv-4: every pre-existing entry's entry_hash must recompute."""
    for i, e in enumerate(entries):
        if "_unparseable" in e or "entry_hash" not in e:
            return False, f"ledger entry {i} unparseable or missing entry_hash"
        body = {k: v for k, v in e.items() if k != "entry_hash"}
        if sha256(json.dumps(body, sort_keys=True).encode()) != e["entry_hash"]:
            return False, f"ledger entry {i} entry_hash mismatch (tampered)"
    return True, "all pre-existing ledger entry hashes recompute"


def load_toml(path: Path):
    with path.open("rb") as f:
        return tomllib.load(f)


def git_head(root: Path) -> str:
    try:
        return subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"],
                              capture_output=True, text=True, timeout=20).stdout.strip()
    except Exception:
        return ""


def cargo_version(root: Path):
    """First version found in workspace/Cargo.toml chain."""
    for cand in [root / "Cargo.toml"]:
        if cand.exists():
            try:
                data = load_toml(cand)
            except Exception:
                continue
            ws = data.get("workspace", {}).get("package", {})
            if "version" in ws:
                return ws["version"], "workspace.package"
            pkg = data.get("package", {})
            if "version" in pkg:
                return pkg["version"], "package"
            members = data.get("workspace", {}).get("members", [])
            versions = set()
            for m in members:
                mt = root / m / "Cargo.toml"
                if mt.exists():
                    try:
                        md = load_toml(mt)
                    except Exception:
                        continue
                    v = md.get("package", {}).get("version")
                    if v:
                        versions.add(v)
            if versions:
                return ",".join(sorted(versions)), f"workspace members ({len(members)} crates)"
    return None, None


def evaluate(repo_name: str, root: Path | None, spec: dict, evidence: dict,
             ledger_path: Path) -> dict:
    th = spec["thresholds"]
    rules_spec = spec["rules"]
    results = {}

    def put(rid, status, detail):
        results[rid] = {"status": status, "decidability": rules_spec.get(rid, {}).get("decidability", "?"),
                        "detail": detail}

    scan = RepoScan(root) if root else None
    head = git_head(root) if root else ""
    ev_commit = evidence.get("commit", "")
    ev_current = bool(head) and len(ev_commit) >= 7 and head.startswith(ev_commit)

    if scan is None:
        for rid in [f"pot-{i}" for i in range(1, 11)] + ["pot-10c", "pot-10e"]:
            put(rid, "UNPROVABLE", "no local clone in scope; source not mechanically evaluated")
    else:
        put("pot-1", "FAIL" if (scan.unsafe_outside_ffi or scan.recursion_suspects) else "PASS",
            f"unsafe blocks outside ffi: {scan.unsafe_outside_ffi}; direct-recursion suspects (heuristic): {scan.recursion_suspects}")
        put("pot-2", "FAIL" if scan.bare_loops else "PASS",
            f"bare `loop {{` blocks (bound not mechanically provable for each): {scan.bare_loops}")
        put("pot-3", "FAIL" if scan.alloc_patterns else "PASS",
            f"Box::leak/mem::forget/Box::into_raw outside ffi: {scan.alloc_patterns} (named patterns only; general post-init allocation is attestation)")
        put("pot-4", "FAIL" if scan.long_functions else "PASS",
            f"functions > {th['pot4_max_function_lines']} lines: {len(scan.long_functions)}"
            + (f"; worst: {max(scan.long_functions, key=lambda x: x[2])}" if scan.long_functions else ""))
        density = (scan.assertions / scan.functions) if scan.functions else 0.0
        put("pot-5", "PASS" if density >= th["pot5_min_assert_density"] else "FAIL",
            f"assertion density {density:.2f}/function over {scan.functions} functions (threshold {th['pot5_min_assert_density']})")
        unwrap_per_kloc = (scan.unwrap_non_test / (scan.non_test_loc / 1000)) if scan.non_test_loc else 0.0
        put("pot-7", "FAIL" if unwrap_per_kloc > th["pot7_max_unwrap_per_kloc"] else "PASS",
            f"unwrap/expect in non-test code: {scan.unwrap_non_test} ({unwrap_per_kloc:.1f}/kloc, threshold {th['pot7_max_unwrap_per_kloc']})")
        put("pot-8", "FAIL" if scan.macro_rules > th["pot8_max_macro_rules"] else "PASS",
            f"macro_rules! definitions: {scan.macro_rules} (threshold {th['pot8_max_macro_rules']})")
        put("pot-9", "FAIL" if scan.raw_ptr_deref_outside_ffi else "PASS",
            f"raw-pointer deref patterns outside ffi: {scan.raw_ptr_deref_outside_ffi} (heuristic)")
        # B4(a): pot-10 split into separately-reported legs. Parent reports the
        # worse leg; neither leg masks the other.
        if scan.crate_roots == 0:
            put("pot-10c", "UNPROVABLE", "no crate roots (lib.rs/main.rs) found")
        elif scan.deny_warnings_files >= scan.crate_roots:
            put("pot-10c", "PASS", f"deny(warnings)/forbid present in {scan.deny_warnings_files}/{scan.crate_roots} crate roots")
        else:
            put("pot-10c", "FAIL", f"deny(warnings)/forbid present in only {scan.deny_warnings_files}/{scan.crate_roots} crate roots")
        gates = evidence.get("gates", [])
        clean_gate = any(g.get("conclusion") == "pass" for g in gates)
        if clean_gate and ev_current:
            put("pot-10e", "PASS", "clean gate bound to the checked commit in evidence")
        elif not ev_current:
            put("pot-10e", "UNPROVABLE", f"no clean gate bound to the checked commit in evidence (evidence commit {ev_commit or 'none'} vs head {head[:10] or 'unknown'})")
        else:
            put("pot-10e", "FAIL", "gate evidence bound to checked commit but no gate conclusion=pass")
        rank = {"PASS": 0, "WAIVED": 0, "UNPROVABLE": 1, "FAIL": 2}
        parent = max((results["pot-10c"]["status"], results["pot-10e"]["status"]), key=lambda x: rank[x])
        put("pot-10", parent, f"code leg pot-10c={results['pot-10c']['status']}; evidence leg pot-10e={results['pot-10e']['status']} (parent = worse leg)")
        # B9: pot-6 attestation intake (prototype HMAC, NOT-PRODUCTION).
        atts = [a for a in evidence.get("attestations", []) if a.get("rule") == "pot-6"]
        if not atts:
            put("pot-6", "UNPROVABLE", "smallest-scope is ATTESTATION-ONLY; no pot-6 attestation in evidence")
        else:
            ok, why = verify_attestation(atts[0], repo_name, root, date.today())
            put("pot-6", "PASS" if ok else "FAIL", why)

    # Policy/complexity evidence rules
    gates = evidence.get("gates", [])
    scoped = [g for g in gates if g.get("scope")]
    if gates and len(scoped) == len(gates) and ev_current:
        put("pe-1", "PASS", f"{len(gates)} gate(s), all scope-labelled, bound to checked commit")
    elif gates and not ev_current:
        put("pe-1", "UNPROVABLE", f"{len(gates)} gate(s) recorded but bound to {ev_commit or 'unknown'}, not the checked commit {head[:10] or 'unknown'} — stale evidence")
    else:
        put("pe-1", "UNPROVABLE", "no gate evidence in manifest" if not gates else "gate evidence missing scope labels")
    pol = evidence.get("policy_records")
    for rid in ("pe-2", "pe-4", "pe-5"):
        if not rules_spec.get(rid, {}).get("applies", False) and not evidence.get("policy_applies"):
            results[rid] = {"status": "NOT-APPLICABLE", "decidability": "MECHANICAL",
                            "detail": rules_spec.get(rid, {}).get("reason", "not applicable per baseline")}
        elif pol and pol.get(rid.replace("-", "")):
            sub = pol[rid.replace("-", "")]
            problems = []
            if rid == "pe-2":
                # B5 structured record: per-quantity TP/FP/TN/FN rates, privilege
                # and performance contexts recorded SEPARATELY, arithmetic reconciles.
                rates = sub.get("per_quantity_rates", {})
                for q in ("tp", "fp", "tn", "fn"):
                    if q not in rates or not isinstance(rates[q].get("count"), int):
                        problems.append(f"per-quantity rate missing for {q}")
                lc = sub.get("label_counts", {})
                if lc and sub.get("corpus_total") is not None and sum(lc.values()) != sub["corpus_total"]:
                    problems.append(f"label_counts sum {sum(lc.values())} != corpus_total {sub['corpus_total']}")
                if not (isinstance(sub.get("privilege_context"), dict) and sub["privilege_context"]):
                    problems.append("privilege context not recorded")
                if not (isinstance(sub.get("performance_context"), dict) and sub["performance_context"]):
                    problems.append("performance context not recorded")
                if sub.get("contexts_recorded_separately") is not True:
                    problems.append("privilege/performance contexts not recorded separately")
            elif rid == "pe-5":
                # B5 structured record: corpus version, settled negatives and
                # learner state, mutually consistent (recomputed arithmetic).
                lc = sub.get("label_counts", {})
                if not sub.get("corpus_version"):
                    problems.append("corpus version not recorded")
                if not lc or sub.get("corpus_total") is None or sum(lc.values()) != sub.get("corpus_total"):
                    problems.append(f"label_counts sum {sum(lc.values()) if lc else 0} != corpus_total {sub.get('corpus_total')}")
                sn = sub.get("settled_negatives", {})
                if not isinstance(sn.get("raw"), int) or not isinstance(sn.get("deduped"), int):
                    problems.append("settled-negative counts not recorded")
                elif sn["deduped"] > sn["raw"]:
                    problems.append(f"settled negatives deduped {sn['deduped']} > raw {sn['raw']}")
                if sub.get("learner_state") not in ("parked", "active", "disabled"):
                    problems.append(f"learner state {sub.get('learner_state')!r} not a recorded state")
            elif rid == "pe-4":
                if sub.get("complexity_identity_in_candidate") is not True:
                    problems.append("complexity matrix not part of candidate identity")
                if not sub.get("complexity_matrix_hash"):
                    problems.append("no complexity matrix hash recorded")
            if pol.get("suppression_allowed") is not False:
                problems.append("suppression_allowed not false")
            put(rid, "PASS" if not problems else "FAIL",
                ("structured policy record consistent: " + sub.get("summary", "")) if not problems
                else "structured policy record inconsistent: " + "; ".join(problems))
        elif pol:
            put(rid, "PASS" if pol.get("consistent") else "FAIL", pol.get("summary", "policy records present"))
        else:
            put(rid, "UNPROVABLE", "repo carries a policy surface but no policy records in evidence")
    if pol is not None:
        put("pe-3", "PASS" if pol.get("suppression_allowed") is False else "FAIL",
            "suppression_allowed=false in policy records" if pol.get("suppression_allowed") is False
            else "suppression_allowed not false in policy records")
    elif evidence.get("fail_closed_attested"):
        put("pe-3", "PASS", "no finding-policy records; fail-closed behaviour attested by gate/DAG evidence in manifest")
    else:
        put("pe-3", "UNPROVABLE", "no policy records and no fail-closed attestation in evidence")

    # Maintenance & versioning
    version, vsrc = cargo_version(root) if root else (None, None)
    semver_ok = bool(version and all(re.fullmatch(r"\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?", v) for v in version.split(",")))
    if root is None:
        put("mv-1", "UNPROVABLE", "no local clone; Cargo.toml version not mechanically read")
    else:
        put("mv-1", "PASS" if semver_ok else "FAIL",
            f"version {version} from {vsrc}" if semver_ok else f"no semver version found at repo root (found: {version})")
    presented = evidence.get("presented_certificate")
    if presented:
        bound_ok = (presented.get("repo") == repo_name and head
                    and str(presented.get("commit", ""))[:10] == head[:10]
                    and presented.get("checker_version") == CHECKER_VERSION)
        put("mv-2", "PASS" if bound_ok else "FAIL",
            "presented certificate binding matches repo+commit+checker version" if bound_ok
            else f"presented certificate binding mismatch (cert commit {str(presented.get('commit'))[:10]}, checker {presented.get('checker_version')}) vs checked head {head[:10]}, checker {CHECKER_VERSION} — certificate is STALE")
    else:
        put("mv-2", "PASS", "certificate (if issued) binds repo+commit+spec+checker+version+evidence hashes; staleness rule enforced at issuance/refusal")
    # B4(b) mv-3: bootstrap is PASS-with-note; inside cadence window PASS; stale FAIL.
    max_age = spec.get("maintenance", {}).get("reverify_max_age_days", 92)
    entries = [e for e in ledger_entries(ledger_path) if e.get("repo") == repo_name]
    last = entries[-1] if entries else None
    if last is None:
        put("mv-3", "PASS", "bootstrap baseline set: first-ever verification run for this repo (no prior ledger entry); cadence clock starts now")
    else:
        try:
            last_ts = datetime.fromisoformat(str(last.get("ts")).replace("Z", "+00:00"))
            age_days = (datetime.now(timezone.utc) - last_ts).days
        except Exception:
            age_days = None
        if age_days is not None and age_days > max_age:
            put("mv-3", "FAIL", f"last re-verification {age_days}d ago exceeds cadence window ({max_age}d) — STALE (same-commit does not exempt the quarterly floor, mv-3(c))")
        elif head and last.get("commit", "")[:10] == head[:10]:
            put("mv-3", "PASS", f"re-verification for this commit in ledger at {last.get('ts')}")
        elif age_days is not None and age_days <= max_age:
            put("mv-3", "PASS", f"last re-verification {age_days}d ago, inside cadence window ({max_age}d)")
        else:
            put("mv-3", "FAIL", f"last re-verification age unknown/unparseable (ts {last.get('ts')}) — cannot prove cadence")
    chain_ok, chain_why = ledger_chain_ok(ledger_entries(ledger_path))
    put("mv-4", "PASS" if chain_ok else "FAIL",
        ("this run appends a hash-chained entry to the maintenance ledger with cost_centre=leo-self-funded; " + chain_why) if chain_ok else chain_why)

    # Waivers
    waivers = spec.get("waivers", [])
    today = date.today().isoformat()
    for w in waivers:
        rid = w.get("rule")
        if rid in results and results[rid]["status"] in ("FAIL", "UNPROVABLE"):
            if w.get("suppression_allowed") is not False:
                results["SPEC-INTEGRITY"] = {"status": "FAIL", "decidability": "MECHANICAL",
                                             "detail": f"waiver for {rid} lacks literal suppression_allowed=false"}
            elif str(w.get("expires", "")) >= today and w.get("reason"):
                results[rid] = {**results[rid], "status": "WAIVED",
                                "detail": results[rid]["detail"] + f" | WAIVED until {w['expires']}: {w['reason']}"}
            else:
                results[rid]["detail"] += f" | waiver expired/absent reason (expires {w.get('expires')})"

    # pot-10 legs are reported separately but block through their parent only.
    blocking = {r: v for r, v in results.items()
                if v["status"] in ("FAIL", "UNPROVABLE") and r not in ("pot-10c", "pot-10e")}
    verdict = "CERTIFIABLE" if not blocking else "REFUSED"
    return {
        "repo": repo_name, "commit": head, "version": version,
        "checker_version": CHECKER_VERSION, "spec_version": spec.get("spec_version"),
        "scan": None if scan is None else {
            "rs_files": scan.rs_files, "loc": scan.loc, "functions": scan.functions},
        "evidence_hash": sha256(json.dumps(evidence, sort_keys=True).encode()),
        "rules": results, "blocking": sorted(blocking), "verdict": verdict,
    }


def last_ledger_entry(ledger_path: Path, repo: str):
    if not ledger_path.exists():
        return None
    last = None
    for line in ledger_path.read_text().splitlines():
        try:
            e = json.loads(line)
        except Exception:
            continue
        if e.get("repo") == repo:
            last = e
    return last


def append_ledger(ledger_path: Path, report: dict, spec: dict):
    prev = ""
    if ledger_path.exists() and ledger_path.read_text().strip():
        prev = sha256(ledger_path.read_text().encode())
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "repo": report["repo"], "commit": report["commit"],
        "checker_version": CHECKER_VERSION, "verdict": report["verdict"],
        "blocking": report["blocking"],
        "cost_centre": spec.get("maintenance", {}).get("cost_centre", "leo-self-funded"),
        "prev_ledger_hash": prev,
    }
    entry["entry_hash"] = sha256(json.dumps(entry, sort_keys=True).encode())
    with ledger_path.open("a") as f:
        f.write(json.dumps(entry, sort_keys=True) + "\n")
    return entry


def issue_certificate(report: dict, spec_bytes: bytes, cert_dir: Path):
    cert_path = cert_dir / f"{report['repo']}.certificate.json"
    prev_hash = ""
    if cert_path.exists():
        try:
            prev_hash = json.loads(cert_path.read_text()).get("cert_hash", "")
        except Exception:
            prev_hash = ""
    base = {
        "repo": report["repo"], "commit": report["commit"], "version": report["version"],
        "spec_version": report["spec_version"], "spec_hash": sha256(spec_bytes),
        "checker_version": CHECKER_VERSION, "evidence_hash": report["evidence_hash"],
        "issued_utc": datetime.now(timezone.utc).isoformat(),
        "prev_cert_hash": prev_hash,
        "signer": "HMAC-SHA256 PROTOTYPE (not production; ML-DSA-65 owed)",
    }
    if report["verdict"] != "CERTIFIABLE":
        base["certificate"] = "REFUSED"
        base["refusal_reasons"] = report["blocking"]
    else:
        base["certificate"] = "ISSUED"
        base["waived_rules"] = [r for r, v in report["rules"].items() if v["status"] == "WAIVED"]
    payload = json.dumps(base, sort_keys=True).encode()
    base["signature"] = hmac.new(PROTO_KEY, payload, hashlib.sha256).hexdigest()
    base["cert_hash"] = sha256(json.dumps(base, sort_keys=True).encode())
    cert_path.write_text(json.dumps(base, indent=2, sort_keys=True) + "\n")
    return base


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo-path")
    ap.add_argument("--repo-name", required=True)
    ap.add_argument("--evidence", required=True)
    ap.add_argument("--pack", required=True, help="pack root (spec/, reports/, certificates/)")
    args = ap.parse_args()
    pack = Path(args.pack)
    spec = load_toml(pack / "spec" / "org-baseline.spec.toml")
    repo_spec_path = Path(args.repo_path) / f"{args.repo_name}.spec.toml" if args.repo_path else None
    if repo_spec_path and repo_spec_path.exists():
        rs = load_toml(repo_spec_path)
        for k, v in rs.get("rules", {}).items():
            spec["rules"][k] = v
        spec["waivers"] = rs.get("waivers", [])
    evidence = json.loads(Path(args.evidence).read_text()) if Path(args.evidence).exists() else {}
    root = Path(args.repo_path) if args.repo_path else None
    ledger = pack / "maintenance-ledger.jsonl"
    report = evaluate(args.repo_name, root, spec, evidence, ledger)
    entry = append_ledger(ledger, report, spec)
    report["ledger_entry"] = entry["entry_hash"]
    cert = issue_certificate(report, (pack / "spec" / "org-baseline.spec.toml").read_bytes(),
                             pack / "certificates")
    report["certificate"] = cert["certificate"]
    (pack / "reports" / f"{args.repo_name}.report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n")
    lines = [f"# {args.repo_name} — policy/Power-of-Ten evidence report",
             f"commit `{report['commit'][:12]}` · version `{report['version']}` · checker `{CHECKER_VERSION}` · verdict **{report['verdict']}** (certificate {cert['certificate']})",
             "", "| Rule | Status | Decidability | Detail |", "|---|---|---|---|"]
    for rid in sorted(report["rules"]):
        v = report["rules"][rid]
        lines.append(f"| {rid} | {v['status']} | {v['decidability']} | {v['detail']} |")
    (pack / "reports" / f"{args.repo_name}.report.md").write_text("\n".join(lines) + "\n")
    print(f"{args.repo_name}: {report['verdict']} blocking={report['blocking']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
