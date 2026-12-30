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

Build-list execution 2026-12-30, lane 1 (B1/B2/B3/B8):
- B1: gold binds substance. A full-mode cycle with empty enumerate/scan
  payloads yields gold with report_ready=false (gold_type="empty_cycle")
  and an unsettled ledger entry; CI-evidence cycles yield a DISTINCT
  gold type (mode="ci_evidence", gold_type="ci_evidence").
- B2: every bronze/silver/gold record and every receipt carries a
  cycle_id, deterministic per repo+run: uuid5(repo | run_started | tip).
- B3: the cycle HMAC key is persisted beside the dataset
  (dataset/cycle_key.json, labelled PROTOTYPE HMAC — NOT production;
  production ML-DSA-65 signer custody is Leo's gate). The archived
  2026-12-29 key stays ephemeral and its receipts stay UNVERIFIABLE.
- B8: enumerate excludes build-artefact paths and tags vendored-data
  bytes as a separate byte class; inventory_hash semantics documented
  in enumerate_repo's docstring and the lane README.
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
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WS = Path.home() / "workspace" / "metis"
CI_EVIDENCE = WS / "finish" / "ci-crossfyre-uniform-2026-12-29" / "evidence" / "ci-runs-last30.json"
NOW = "2026-12-29T22:30:00+01:00"
TENANT = "metis-avionics"
SECRET_RE = re.compile(r"(?i)(api[_-]?key|secret|password|token)\s*[:=]\s*\S+")
# B8: build-artefact / generated-store / cache directories are excluded
# from the inventory at any depth. A directory whose name ends in
# ".oxigraph" (embedded Oxigraph/RocksDB-style store) is also artefact.
ARTEFACT_DIRS = {".git", "target", "node_modules", "target-live", "target-verify",
                 "__pycache__", ".venv", "dist", "build",
                 ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox"}
SKIP_DIRS = ARTEFACT_DIRS  # scan shares the artefact exclusion
VENDORED_DATA_MIN_BYTES = 1_000_000  # included files >= this size are tagged


def is_artefact_dir(name: str) -> bool:
    return name in ARTEFACT_DIRS or name.endswith(".oxigraph")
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
    """Inventory semantics (B8): inventory_hash = sha256 over the sorted
    list of included relative paths. Included = every file NOT under an
    artefact directory (ARTEFACT_DIRS at any depth, or a *.oxigraph
    store dir). total_bytes counts included files only. Artefact files
    are counted separately (artefact_file_count / artefact_bytes, first
    20 paths listed) so the exclusion is auditable, never silent.
    Included files >= VENDORED_DATA_MIN_BYTES are additionally tagged as
    the vendored_data byte class (vendored_data_files / _bytes): still
    inside the inventory, but their bytes are reported separately from
    ordinary source bytes."""
    files, by_ext, total_bytes = [], {}, 0
    artefact_files: list[str] = []
    artefact_bytes = 0
    vendored: list[dict] = []
    for dirpath, dirnames, filenames in os.walk(path):
        # .git is VCS metadata: skipped as before, but not counted in the
        # artefact byte class (it was never in the old inventory either).
        excluded = [d for d in dirnames if is_artefact_dir(d) and d != ".git"]
        dirnames[:] = [d for d in dirnames if not is_artefact_dir(d)]
        for d in excluded:
            for dp2, _, fn2 in os.walk(Path(dirpath) / d):
                for f2 in fn2:
                    fp2 = Path(dp2) / f2
                    try:
                        artefact_bytes += fp2.stat().st_size
                        artefact_files.append(str(fp2.relative_to(path)))
                    except OSError:
                        continue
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
            if sz >= VENDORED_DATA_MIN_BYTES:
                vendored.append({"path": rel, "bytes": sz})
    crates = sum(1 for f in files if f.endswith("Cargo.toml"))
    workflows = [f for f in files if f.startswith(".github/workflows/")]
    return {"file_count": len(files), "by_ext": by_ext, "total_bytes": total_bytes,
            "cargo_manifests": crates, "workflows": workflows,
            "artefact_file_count": len(artefact_files),
            "artefact_bytes": artefact_bytes,
            "artefact_paths_sample": sorted(artefact_files)[:20],
            "vendored_data_files": sorted(vendored, key=lambda v: -v["bytes"]),
            "vendored_data_bytes": sum(v["bytes"] for v in vendored),
            "inventory_hash": sha(sorted(files)),
            "inventory_semantics": "sha256(sorted included relative paths); "
                                   "artefact dirs excluded (see ARTEFACT_DIRS / *.oxigraph); "
                                   "vendored_data byte class tagged separately"}


def scan_repo(path: Path) -> dict:
    counts = {k: 0 for k in PATTERNS}
    compiled = {k: re.compile(v) for k, v in PATTERNS.items()}
    scanned = 0
    for dirpath, dirnames, filenames in os.walk(path):
        dirnames[:] = [d for d in dirnames if not is_artefact_dir(d)]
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


def make_cycle_id(repo: str, run_started: str, tip: str) -> str:
    """B2: deterministic per repo+run — uuid5(repo | run start | tip)."""
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"mitred-cycle|{repo}|{run_started}|{tip}"))


class Cycle:
    def __init__(self, key: bytes, run_started: str):
        self.key = key
        self.run_started = run_started
        self.cycle_id: str | None = None  # set per repo by run_repo_cycle
        self.receipts: list[dict] = []
        self.bronze: list[dict] = []

    def emit(self, repo: str, stage: str, payload: dict):
        prev = self.bronze[-1]["content_hash"] if self.bronze else "GENESIS"
        rec = {"tenant": TENANT, "source": f"mitred-cycle/{stage}", "repo": repo,
               "stage": stage, "received_at": NOW, "payload": payload,
               "cycle_id": self.cycle_id,
               "content_hash": sha(payload), "prev_hash": prev}
        self.bronze.append(rec)
        return rec

    def receipt(self, repo: str, stage: str, preds: list[str], evidence_hash: str):
        body = {"tenant": TENANT, "agent": "mitred.run_cycle", "target": repo,
                "stage": stage, "predecessors": preds, "evidence_hash": evidence_hash,
                "cycle_id": self.cycle_id,
                "issued_at": time.time()}
        sig = hmac.new(self.key, sha(body).encode(), hashlib.sha256).hexdigest()
        r = {**body, "hash": sha(body), "signature": sig}
        self.receipts.append(r)
        return r


def run_repo_cycle(cyc: Cycle, repo: str, path: Path | None, ci: dict) -> dict:
    """Full DAG for one repo. Returns per-repo outcome dict."""
    out: dict = {"repo": repo, "stages": {}}
    done: dict[str, dict] = {}
    tip = git(path, "rev-parse", "HEAD") if path is not None else "no-local-clone"
    cyc.cycle_id = make_cycle_id(repo, cyc.run_started, tip)
    out["cycle_id"] = cyc.cycle_id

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
# Quarantine gate v2 (2026-12-30 reinvestigation): invariant-based rules
# Q1-Q7 in medallion_quarantine.py, validated on a held-out operator split
# (see finish/medallion-quarantine-reinvestigation-2026-12-30). The old
# two-check body (secret-pattern + exact duplicate) is preserved in that
# pack as run_cycles_original_2026-12-29.py. Receipts and the cycle key
# are passed when available so the receipt-binding leg (Q4) runs in full;
# without them the gate runs in dataset-replay mode and says so.
from medallion_quarantine import validate_stream


def to_silver(bronze: list[dict], receipts: list[dict] | None = None,
              key: bytes | None = None, modes: dict | None = None):
    """Bronze -> silver, the ONLY route to gold (Leo ruling 2026-12-30:
    bronze -> silver -> gold, full stop; no bronze->gold bypass).
    When the producer mode map is supplied, every silver record is
    stamped with a typed `mode`: "full" for full local cycles,
    "ci_evidence" for CI-evidence cycles — so CI-evidence silver is a
    distinctly-typed silver record, and gold is later produced only
    from these silver records."""
    res = validate_stream(bronze, receipts=receipts, key=key)
    if modes:
        for rec in res["silver"]:
            rec["mode"] = {"full_local_static": "full",
                           "ci_evidence_only": "ci_evidence"}.get(modes.get(rec["repo"]), "full")
    return res["silver"], res["quarantine"]


def cycle_substance(stages: dict) -> bool:
    """B1 substance test over a cycle's stage payloads: a cycle has
    substance iff enumerate counted files OR scan scanned files OR the
    cycle saw commits OR pattern leads. All null/zero -> empty cycle."""
    enum = stages.get("enumerate", {}) or {}
    scan = stages.get("scan", {}) or {}
    quant = stages.get("quantify", {}) or {}
    leads = scan.get("pattern_counts")
    lead_total = sum(leads.values()) if isinstance(leads, dict) else (scan.get("candidates") or 0)
    return bool(enum.get("file_count") or scan.get("files_scanned")
                or quant.get("commits") or quant.get("pattern_leads") or lead_total)


def to_gold(silver: list[dict], outcomes: dict):
    """B1 + Leo ruling (2026-12-30): gold is produced ONLY from silver.

    Mechanical invariant: gold ⊆ silver by record hash. Every gold
    record names its silver parent hash (`silver_parent_hash`, also in
    lineage); a report-stage candidate whose hash is not in the silver
    output set is REFUSED — counted in the returned `refused` list,
    never silently dropped, never promoted. The gold record's mode is
    read from its typed silver parent (stamped in to_silver), not from
    bronze or the CI intake.

    B1 substance binding:
    - CI-evidence silver (mode="ci_evidence") -> DISTINCT gold:
      mode="ci_evidence", gold_type="ci_evidence".
    - Full silver with substance -> mode="full", gold_type="full",
      report_ready as asserted by the report stage.
    - Full silver WITHOUT substance -> mode="full",
      gold_type="empty_cycle", report_ready forced False (the ledger
      entry for the repo is likewise settled=false; see main()).
    Returns (gold, refused)."""
    gold, refused = [], []
    silver_hashes = {rec["content_hash"] for rec in silver}
    by_repo_stage: dict[str, dict] = {}
    for rec in silver:
        by_repo_stage.setdefault(rec["repo"], {})[rec["stage"]] = rec["payload"]
    for rec in silver:
        if rec["stage"] != "report":
            continue
        repo = rec["repo"]
        if rec["content_hash"] not in silver_hashes:  # unreachable by construction; enforced anyway
            refused.append({"repo": repo, "content_hash": rec["content_hash"],
                            "reason": "no_silver_parent"})
            continue
        base = {"repo": repo, "silver_parent_hash": rec["content_hash"],
                "cycle_id": rec.get("cycle_id"), "submit_approved": False,
                "content_hash": rec["content_hash"], "lineage": rec["lineage"]}
        if rec.get("mode") == "ci_evidence":
            gold.append({**base, "report_ready": bool(rec["payload"].get("report_ready")),
                         "mode": "ci_evidence", "gold_type": "ci_evidence",
                         "producer_mode": outcomes[repo]["mode"]})
            continue
        substance = cycle_substance(by_repo_stage.get(repo, {}))
        gold.append({**base,
                     "report_ready": bool(rec["payload"].get("report_ready")) if substance else False,
                     "mode": "full", "gold_type": "full" if substance else "empty_cycle",
                     "producer_mode": outcomes[repo]["mode"], "substance": substance})
    return gold, refused


def gold_subset_violations(gold: list[dict], silver: list[dict]) -> list[dict]:
    """Standalone checker for the gold ⊆ silver invariant: returns every
    gold record whose silver_parent_hash is absent from silver's output
    set (empty list = invariant holds). Used by main() and the tests."""
    silver_hashes = {rec["content_hash"] for rec in silver}
    return [g for g in gold if g.get("silver_parent_hash") not in silver_hashes]


def main():
    ci = {}
    if CI_EVIDENCE.exists():
        ci = json.loads(CI_EVIDENCE.read_text())
    key = secrets.token_bytes(32)
    run_started = datetime.now(timezone.utc).isoformat()
    cyc = Cycle(key, run_started)
    outcomes = {}
    for repo, path in REPOS.items():
        outcomes[repo] = run_repo_cycle(cyc, repo, path, ci)
    # bronze chain verify
    chain_ok = all(cyc.bronze[i]["prev_hash"] == ("GENESIS" if i == 0 else cyc.bronze[i - 1]["content_hash"])
                   for i in range(len(cyc.bronze)))
    silver, quarantine = to_silver(cyc.bronze, receipts=cyc.receipts, key=key,
                                   modes={r: o["mode"] for r, o in outcomes.items()})
    gold, gold_refused = to_gold(silver, outcomes)
    subset_violations = gold_subset_violations(gold, silver)
    ds = ROOT / "dataset"
    (ds / "bronze.jsonl").write_text("\n".join(json.dumps(r, default=str) for r in cyc.bronze))
    (ds / "silver.jsonl").write_text("\n".join(json.dumps(r, default=str) for r in silver))
    (ds / "quarantine.jsonl").write_text("\n".join(json.dumps(r, default=str) for r in quarantine))
    (ds / "gold.jsonl").write_text("\n".join(json.dumps(r, default=str) for r in gold))
    (ds / "gold_refused.jsonl").write_text("\n".join(json.dumps(r, default=str) for r in gold_refused))
    (ds / "receipts.jsonl").write_text("\n".join(json.dumps(r, default=str) for r in cyc.receipts))
    # B3: persist the cycle key WITH its dataset so this run's receipts
    # stay verifiable after the process exits. PROTOTYPE HMAC only —
    # production signing is ML-DSA-65 with signer custody at Leo's gate;
    # no production key is created or implied here. The archived
    # 2026-12-29 dataset's key was ephemeral: its receipts remain
    # labelled UNVERIFIABLE and are never retro-claimed.
    (ds / "cycle_key.json").write_text(json.dumps({
        "label": "PROTOTYPE HMAC — NOT production",
        "algorithm": "HMAC-SHA256 (prototype signer; production: ML-DSA-65, custody = Leo gate)",
        "key_hex": key.hex(), "run_started": run_started,
        "scope": "this dataset only (dataset/ in this pack)",
        "archived_2026_12_29_dataset": "UNVERIFIABLE — ephemeral key, never persisted, not retro-claimed",
    }, indent=1))
    # win/loss ledger: settled outcomes only. B1: a full-mode cycle
    # without substance cannot settle, whatever verify's hash check says.
    ledger = []
    for repo, o in outcomes.items():
        if o["mode"] == "full_local_static":
            settled = bool(o["stages"]["verify"].get("inventory_hash_match", True)) \
                and cycle_substance(o["stages"])
        else:
            settled = bool(o["stages"]["report"].get("report_ready"))
        ledger.append({"repo": repo, "outcome": "cycle_completed" if settled else "cycle_inconclusive",
                       "settled": bool(settled), "suppression_allowed": False,
                       "mode": o["mode"], "cycle_id": o.get("cycle_id"),
                       "substance": cycle_substance(o["stages"]) if o["mode"] == "full_local_static" else None,
                       "validated_findings": 0,
                       "lesson": "deterministic re-enumeration held" if o["mode"] == "full_local_static"
                                 else "local clone absent; CI-evidence cycle only"})
    (ds / "win_loss_ledger.jsonl").write_text("\n".join(json.dumps(r) for r in ledger))
    summary = {"repos": list(REPOS), "bronze": len(cyc.bronze), "silver": len(silver),
               "quarantine": len(quarantine), "gold": len(gold),
               "receipts": len(cyc.receipts), "bronze_chain_ok": chain_ok,
               "gold_refused_no_silver_parent": len(gold_refused),
               "gold_subset_of_silver_violations": len(subset_violations),
               "run_started": run_started,
               "cycle_ids": {k: v.get("cycle_id") for k, v in outcomes.items()},
               "outcomes": {k: {"mode": v["mode"], "submit": v["submit"]} for k, v in outcomes.items()}}
    (ROOT / "evidence" / "run.json").write_text(json.dumps(summary, indent=1, default=str))
    print(json.dumps({k: summary[k] for k in ("bronze", "silver", "quarantine", "gold", "receipts", "bronze_chain_ok")}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
