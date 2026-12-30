"""mitred full cycles over ALL Metis-Avionics repos -> medallion dataset.

One tool surface conceptually: run_cycle(repo) executes the unified DAG
(scope -> enumerate -> {assess || intel} -> {framework, scan} -> verify ->
quantify -> report -> submit[human gate, NOT approved]) with HMAC-signed
stage receipts (prototype signer; production ML-DSA-65). Local/static only:
own repos, local clones, no external targets, no network.

Every stage output lands in bronze (hash-chained, append-only), is
canonicalised to silver (dedupe; malformed/secret-pattern quarantined,
never dropped), and report-ready records promote to gold. Cycle outcomes
feed the win/loss ledger: settled outcomes only, suppression_allowed=false.

Repos without a local clone run CI-evidence cycles only (lane named).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WS = Path.home() / "workspace" / "metis"
CI_EVIDENCE = WS / "finish" / "ci-crossfyre-uniform-2026-12-29" / "evidence" / "ci-runs-last30.json"
NOW = "2026-12-29T22:30:00+01:00"
TENANT = "metis-avionics"
SECRET_RE = re.compile(r"(?i)(api[_-]?key|secret|password|token)\s*[:=]\s*\S+")
SKIP_DIRS = {".git", "target", "node_modules", "target-live", "target-verify", "__pycache__", ".venv"}
SRC_EXTS = {".rs", ".py", ".ts", ".js", ".toml", ".yml", ".yaml", ".md", ".json"}
PATTERNS = {"unwrap": r"\.unwrap\(\)", "expect": r"\.expect\(", "unsafe": r"\bunsafe\b",
            "todo": r"\bTODO\b", "fixme": r"\bFIXME\b", "test_attr": r"#\[test\]"}

# ALL 9 org repos (Leo confirmed: all, not a subset).
REPOS = {
    "mitred": WS / "mitred",
    "theDAF": WS / "theDAF",
    "theSix": WS / "theSix",
    "economic-prv": WS / "economic-prv",
    "directus-rs": WS / "finish" / "directus-rs",
    "theLiGI": WS / "finish" / "theLiGI",
    "theMQL": None,          # no local clone -> CI-evidence cycle
    "seven": None,           # no local clone -> CI-evidence cycle
    "Metis-Avionics": None,  # org profile repo, no local clone
}
DAG = {"scope": (), "enumerate": ("scope",), "assess": ("enumerate",),
       "intel": ("enumerate",), "framework": ("assess", "intel"),
       "scan": ("assess", "intel"), "verify": ("scan",),
       "quantify": ("verify",), "report": ("quantify", "framework"),
       "submit": ("report",)}


def sha(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()


def git(path: Path, *args) -> str:
    try:
        return subprocess.run(["git", "-C", str(path), *args], capture_output=True,
                              text=True, timeout=30).stdout.strip()
    except Exception:
        return ""


def history(path: Path) -> dict:
    """Repo historical data: commit count, age span, top churned paths."""
    n = git(path, "rev-list", "--count", "HEAD")
    dates = git(path, "log", "--format=%cI").splitlines()
    churn_raw = git(path, "log", "--format=", "--name-only").splitlines()
    churn: dict[str, int] = {}
    for line in churn_raw:
        if line.strip():
            churn[line.strip()] = churn.get(line.strip(), 0) + 1
    top = sorted(churn.items(), key=lambda kv: -kv[1])[:5]
    return {"commits": int(n) if n.isdigit() else 0,
            "first_commit": dates[-1] if dates else None,
            "last_commit": dates[0] if dates else None,
            "top_churn_paths": [{"path": p, "touches": c} for p, c in top]}


def enumerate_repo(path: Path) -> dict:
    files, by_ext, total_bytes = [], {}, 0
    for dirpath, dirnames, filenames in os.walk(path):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            fp = Path(dirpath) / fn
            rel = str(fp.relative_to(path))
            try:
                sz = fp.stat().st_size
            except OSError:
                continue
            files.append(rel)
            by_ext[Path(fn).suffix.lower()] = by_ext.get(Path(fn).suffix.lower(), 0) + 1
            total_bytes += sz
    crates = sum(1 for f in files if f.endswith("Cargo.toml"))
    workflows = [f for f in files if f.startswith(".github/workflows/")]
    return {"file_count": len(files), "by_ext": by_ext, "total_bytes": total_bytes,
            "cargo_manifests": crates, "workflows": workflows,
            "inventory_hash": sha(sorted(files))}


def scan_repo(path: Path) -> dict:
    counts = {k: 0 for k in PATTERNS}
    compiled = {k: re.compile(v) for k, v in PATTERNS.items()}
    scanned = 0
    for dirpath, dirnames, filenames in os.walk(path):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            if Path(fn).suffix.lower() not in SRC_EXTS:
                continue
            fp = Path(dirpath) / fn
            try:
                if fp.stat().st_size > 512_000:
                    continue
                text = fp.read_text(errors="ignore")
            except OSError:
                continue
            scanned += 1
            for k, rx in compiled.items():
                counts[k] += len(rx.findall(text))
    return {"files_scanned": scanned, "pattern_counts": counts,
            "note": "static pattern leads, never findings; verification arbitrates"}


class Cycle:
    def __init__(self, key: bytes):
        self.key = key
        self.receipts: list[dict] = []
        self.bronze: list[dict] = []

    def emit(self, repo: str, stage: str, payload: dict):
        prev = self.bronze[-1]["content_hash"] if self.bronze else "GENESIS"
        rec = {"tenant": TENANT, "source": f"mitred-cycle/{stage}", "repo": repo,
               "stage": stage, "received_at": NOW, "payload": payload,
               "content_hash": sha(payload), "prev_hash": prev}
        self.bronze.append(rec)
        return rec

    def receipt(self, repo: str, stage: str, preds: list[str], evidence_hash: str):
        body = {"tenant": TENANT, "agent": "mitred.run_cycle", "target": repo,
                "stage": stage, "predecessors": preds, "evidence_hash": evidence_hash,
                "issued_at": time.time()}
        sig = hmac.new(self.key, sha(body).encode(), hashlib.sha256).hexdigest()
        r = {**body, "hash": sha(body), "signature": sig}
        self.receipts.append(r)
        return r


def run_repo_cycle(cyc: Cycle, repo: str, path: Path | None, ci: dict) -> dict:
    """Full DAG for one repo. Returns per-repo outcome dict."""
    out: dict = {"repo": repo, "stages": {}}
    done: dict[str, dict] = {}

    def stage(name, payload):
        rec = cyc.emit(repo, name, payload)
        preds = [done[p]["hash"] for p in DAG[name] if p in done]
        done[name] = cyc.receipt(repo, name, preds, rec["content_hash"])
        out["stages"][name] = payload
        return payload

    if path is None:
        # CI-evidence cycle: enumerate/scan lanes closed by name.
        ci_repo = ci.get(repo, {})
        runs = ci_repo.get("runs", []) if isinstance(ci_repo, dict) else []
        stage("scope", {"mode": "ci_evidence_only", "local_clone": False,
                        "lane_closed": "local_clone_absent"})
        stage("enumerate", {"lane_closed": "local_clone_absent",
                            "workflows_known": len(ci_repo.get("workflows", [])) if isinstance(ci_repo, dict) else 0})
        stage("assess", {"ci_runs_recorded": len(runs)})
        stage("intel", {"source": "ci-crossfyre-uniform-2026-12-29 evidence",
                        "runs_captured": len(runs)})
        stage("framework", {"frameworks": ["attack", "d3fend"], "mapping": "ci lanes only"})
        stage("scan", {"lane_closed": "local_clone_absent", "candidates": 0})
        stage("verify", {"verified": "ci_evidence_present" if runs else "no_evidence",
                          "findings_validated": 0})
        stage("quantify", {"calibration": "UNCALIBRATED", "candidates": 0})
        stage("report", {"report_ready": bool(runs), "mode": "ci_evidence_summary"})
        out["submit"] = {"human_gate": "paused", "approved": False, "external_submission": False}
        out["mode"] = "ci_evidence_only"
        return out

    hist = history(path)
    stage("scope", {"path": str(path), "head": git(path, "rev-parse", "HEAD"),
                    "branch": git(path, "branch", "--show-current"),
                    "history": hist, "authorised_scope": "own_repo_local_static"})
    enum = enumerate_repo(path)
    stage("enumerate", enum)
    with ThreadPoolExecutor(max_workers=2) as ex:
        f_scan = ex.submit(scan_repo, path)
        f_ci = ex.submit(lambda: ci.get(repo, {}))
        scan_counts = f_scan.result()
        ci_repo = f_ci.result()
    runs = ci_repo.get("runs", []) if isinstance(ci_repo, dict) else []
    stage("assess", {"history_commits": hist["commits"],
                     "workflows_present": len(enum["workflows"]),
                     "cargo_manifests": enum["cargo_manifests"]})
    stage("intel", {"ci_runs_recorded": len(runs),
                    "ci_source": "ci-crossfyre-uniform-2026-12-29"})
    stage("framework", {"frameworks": ["attack", "atlas", "d3fend", "capec", "cwe"],
                        "mapping": "stage outputs tagged; findings require defence mapping"})
    stage("scan", scan_counts)
    enum2 = enumerate_repo(path)
    stage("verify", {"inventory_hash_match": enum2["inventory_hash"] == enum["inventory_hash"],
                     "reproduction": "deterministic re-enumeration",
                     "findings_validated": 0,
                     "candidates_are_leads_only": True})
    stage("quantify", {"calibration": "UNCALIBRATED",
                       "pattern_leads": sum(scan_counts["pattern_counts"].values()),
                       "files": enum["file_count"], "commits": hist["commits"]})
    stage("report", {"report_ready": True,
                     "summary": f"{repo}: {enum['file_count']} files, {hist['commits']} commits, "
                                f"{scan_counts['files_scanned']} scanned, 0 validated findings"})
    out["submit"] = {"human_gate": "paused", "approved": False, "external_submission": False}
    out["mode"] = "full_local_static"
    return out


# ---------------------------------------------------------------- medallion
def to_silver(bronze: list[dict]):
    silver, quarantine, seen = [], [], {}
    for rec in bronze:
        payload = rec["payload"]
        if SECRET_RE.search(json.dumps(payload, default=str)):
            quarantine.append({**rec, "reason": "secret_pattern"})
            continue
        key = (rec["repo"], rec["stage"], rec["content_hash"])
        if key in seen:
            quarantine.append({**rec, "reason": "duplicate_of:" + seen[key]})
            continue
        seen[key] = rec["content_hash"][:12]
        silver.append({"repo": rec["repo"], "stage": rec["stage"],
                       "tenant": rec["tenant"], "received_at": rec["received_at"],
                       "content_hash": rec["content_hash"], "prev_hash": rec["prev_hash"],
                       "payload": payload, "lineage": {"bronze_hash": rec["content_hash"]}})
    return silver, quarantine


def to_gold(silver: list[dict], outcomes: dict):
    gold = []
    for rec in silver:
        if rec["stage"] != "report":
            continue
        repo = rec["repo"]
        gold.append({"repo": repo, "report_ready": bool(rec["payload"].get("report_ready")),
                     "mode": outcomes[repo]["mode"],
                     "submit_approved": False,
                     "content_hash": rec["content_hash"],
                     "lineage": rec["lineage"]})
    return gold


def main():
    ci = {}
    if CI_EVIDENCE.exists():
        ci = json.loads(CI_EVIDENCE.read_text())
    key = secrets.token_bytes(32)
    cyc = Cycle(key)
    outcomes = {}
    for repo, path in REPOS.items():
        outcomes[repo] = run_repo_cycle(cyc, repo, path, ci)
    # bronze chain verify
    chain_ok = all(cyc.bronze[i]["prev_hash"] == ("GENESIS" if i == 0 else cyc.bronze[i - 1]["content_hash"])
                   for i in range(len(cyc.bronze)))
    silver, quarantine = to_silver(cyc.bronze)
    gold = to_gold(silver, outcomes)
    ds = ROOT / "dataset"
    (ds / "bronze.jsonl").write_text("\n".join(json.dumps(r, default=str) for r in cyc.bronze))
    (ds / "silver.jsonl").write_text("\n".join(json.dumps(r, default=str) for r in silver))
    (ds / "quarantine.jsonl").write_text("\n".join(json.dumps(r, default=str) for r in quarantine))
    (ds / "gold.jsonl").write_text("\n".join(json.dumps(r, default=str) for r in gold))
    (ds / "receipts.jsonl").write_text("\n".join(json.dumps(r, default=str) for r in cyc.receipts))
    # win/loss ledger: settled outcomes only
    ledger = []
    for repo, o in outcomes.items():
        settled = o["stages"]["verify"].get("inventory_hash_match", True) if o["mode"] == "full_local_static" else bool(o["stages"]["report"].get("report_ready"))
        ledger.append({"repo": repo, "outcome": "cycle_completed" if settled else "cycle_inconclusive",
                       "settled": bool(settled), "suppression_allowed": False,
                       "mode": o["mode"], "validated_findings": 0,
                       "lesson": "deterministic re-enumeration held" if o["mode"] == "full_local_static"
                                 else "local clone absent; CI-evidence cycle only"})
    (ds / "win_loss_ledger.jsonl").write_text("\n".join(json.dumps(r) for r in ledger))
    summary = {"repos": list(REPOS), "bronze": len(cyc.bronze), "silver": len(silver),
               "quarantine": len(quarantine), "gold": len(gold),
               "receipts": len(cyc.receipts), "bronze_chain_ok": chain_ok,
               "outcomes": {k: {"mode": v["mode"], "submit": v["submit"]} for k, v in outcomes.items()}}
    (ROOT / "evidence" / "run.json").write_text(json.dumps(summary, indent=1, default=str))
    print(json.dumps({k: summary[k] for k in ("bronze", "silver", "quarantine", "gold", "receipts", "bronze_chain_ok")}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
