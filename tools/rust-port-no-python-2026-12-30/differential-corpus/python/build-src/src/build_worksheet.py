#!/usr/bin/env python3
"""B6: re-enumerate per-lead pattern occurrences from the 6 full local clones
using EXACTLY the cycle scanner's patterns/rules (run_cycles.py scan_repo:
PATTERNS, SKIP_DIRS, SRC_EXTS, 512_000-byte cap), then draw a stratified sample.

Bronze/silver carry only pattern_counts, not per-lead file/line, so per-lead
context can only come from re-enumeration. All 6 clone HEADs were verified equal
to the cycle scope heads before sampling; working trees may be dirty (noted in
output) so re-enumerated totals can differ slightly from cycle pattern_counts.

Sampling: 30 per repo (180 total), allocation proportional to the CYCLE
pattern_counts per repo, minimum 3 per non-empty class (capped at class size),
largest-remainder adjustment to exactly 30, deterministic RNG seed 20261230.
Labels are left BLANK — no agent labelling."""
import json, re, os, random, subprocess, collections
from pathlib import Path

WS = Path.home()/"workspace/metis"
REPOS = {"mitred": WS/"mitred", "theDAF": WS/"theDAF", "theSix": WS/"theSix",
         "economic-prv": WS/"economic-prv", "directus-rs": WS/"finish"/"directus-rs",
         "theLiGI": WS/"finish"/"theLiGI"}
PATTERNS = {"unwrap": r"\.unwrap\(\)", "expect": r"\.expect\(", "unsafe": r"\bunsafe\b",
            "todo": r"\bTODO\b", "fixme": r"\bFIXME\b", "test_attr": r"#\[test\]"}
SKIP_DIRS = {".git","target","node_modules","target-live","target-verify","__pycache__",".venv"}
SRC_EXTS = {".rs",".py",".ts",".js",".toml",".yml",".yaml",".md",".json"}
PER_REPO = 30; MIN_PER_CLASS = 3; SEED = 20261230
OUT = Path(__file__).resolve().parent.parent

# cycle frame (bronze scan payloads)
bronze = [json.loads(l) for l in (WS/"finish/mitred-cycles-medallion-polars-2026-12-29/dataset/bronze.jsonl").read_text().splitlines() if l.strip()]
cycle_counts = {r["repo"]: r["payload"]["pattern_counts"] for r in bronze if r["stage"]=="scan" and "pattern_counts" in r["payload"]}
cycle_heads = {r["repo"]: r["payload"].get("head") for r in bronze if r["stage"]=="scope"}

def git(path, *args):
    return subprocess.run(["git","-C",str(path),*args], capture_output=True, text=True, timeout=120).stdout.strip()

def enumerate_leads(repo, path):
    compiled = {k: re.compile(v) for k, v in PATTERNS.items()}
    leads = []
    for dirpath, dirnames, filenames in os.walk(path):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in sorted(filenames):
            if Path(fn).suffix.lower() not in SRC_EXTS: continue
            fp = Path(dirpath)/fn
            try:
                if fp.stat().st_size > 512_000: continue
                lines = fp.read_text(errors="ignore").splitlines()
            except OSError: continue
            rel = str(fp.relative_to(path))
            for ln, line in enumerate(lines, 1):
                for cls, rx in compiled.items():
                    for _ in rx.finditer(line):
                        leads.append({"repo": repo, "file": rel, "line": ln, "pattern_class": cls,
                                      "snippet": line.strip()[:300],
                                      "context_before": lines[ln-2].strip()[:300] if ln >= 2 else "",
                                      "context_after": lines[ln].strip()[:300] if ln < len(lines) else ""})
    return leads

def allocate(counts, total):
    nonempty = {k: v for k, v in counts.items() if v > 0}
    alloc = {k: min(MIN_PER_CLASS, v) for k, v in nonempty.items()}
    remaining = total - sum(alloc.values())
    # proportional distribution of the remainder by cycle counts, largest remainder
    quotas = {k: remaining * v / sum(nonempty.values()) for k, v in nonempty.items()}
    extra = {k: int(q) for k, q in quotas.items()}
    for k in extra: alloc[k] += extra[k]
    left = total - sum(alloc.values())
    order = sorted(nonempty, key=lambda k: (-(quotas[k]-extra[k]), k))
    i = 0
    while left > 0:
        alloc[order[i % len(order)]] += 1; left -= 1; i += 1
    while left < 0:  # min-per-class overshoot: trim largest allocation
        k = max(alloc, key=lambda x: alloc[x]); alloc[k] -= 1; left += 1
    return alloc

rng = random.Random(SEED)
worksheet, composition = [], {}
for repo, path in REPOS.items():
    head = git(path, "rev-parse", "HEAD")
    dirty = len([l for l in git(path, "status", "--porcelain").splitlines() if l.strip()])
    commits = git(path, "rev-list", "--count", "HEAD")
    churn_raw = git(path, "log", "--format=", "--name-only").splitlines()
    churn = collections.Counter(l.strip() for l in churn_raw if l.strip())
    leads = enumerate_leads(repo, path)
    by_class = collections.defaultdict(list)
    for ld in leads: by_class[ld["pattern_class"]].append(ld)
    re_counts = {k: len(by_class.get(k, [])) for k in PATTERNS}
    alloc = allocate(cycle_counts[repo], PER_REPO)
    picked = []
    for cls, n in alloc.items():
        pool = sorted(by_class.get(cls, []), key=lambda d: (d["file"], d["line"]))
        take = min(n, len(pool))
        picked.extend(rng.sample(pool, take) if take < len(pool) else pool)
        if take < n:  # redistribute shortfall to the largest remaining class
            short = n - take
            others = sorted((c for c in alloc if c != cls), key=lambda c: -len(by_class.get(c, [])))
            for c in others:
                if short <= 0: break
                rest = [d for d in by_class.get(c, []) if d not in picked]
                add = rng.sample(rest, min(short, len(rest))) if rest else []
                picked.extend(add); short -= len(add)
    for ld in picked:
        ld = dict(ld); ld["file_churn_touches"] = churn.get(ld["file"], 0)
        ld["repo_commits_at_cycle"] = int(commits) if commits.isdigit() else None
        ld["repo_head"] = head; ld["cycle_head_matches"] = (head == cycle_heads.get(repo))
        ld["human_label"] = ""; ld["second_label"] = ""; ld["adjudicated_label"] = ""; ld["labeller_notes"] = ""
        worksheet.append(ld)
    composition[repo] = {"cycle_pattern_counts": cycle_counts[repo], "cycle_total": sum(cycle_counts[repo].values()),
                         "reenumerated_counts": re_counts, "reenumerated_total": len(leads),
                         "allocation": alloc, "sampled": len(picked),
                         "sampled_by_class": dict(collections.Counter(d["pattern_class"] for d in picked)),
                         "head": head, "cycle_head": cycle_heads.get(repo), "head_matches_cycle": head == cycle_heads.get(repo),
                         "dirty_worktree_lines": dirty}
worksheet.sort(key=lambda d: (d["repo"], d["pattern_class"], d["file"], d["line"]))
for i, ld in enumerate(worksheet, 1): ld["sample_id"] = f"LEAD-{i:03d}"
order = ["sample_id","repo","file","line","pattern_class","snippet","context_before","context_after","file_churn_touches","repo_commits_at_cycle","repo_head","cycle_head_matches","human_label","second_label","adjudicated_label","labeller_notes"]
worksheet = [{k: ld[k] for k in order} for ld in worksheet]
(OUT/"labelling_worksheet.jsonl").write_text("".join(json.dumps(r)+"\n" for r in worksheet))
import csv, io
buf = io.StringIO(); w = csv.DictWriter(buf, fieldnames=order); w.writeheader(); w.writerows(worksheet)
(OUT/"labelling_worksheet.csv").write_text(buf.getvalue())
summary = {"seed": SEED, "per_repo_target": PER_REPO, "total_sampled": len(worksheet),
           "classes": list(PATTERNS), "per_repo": composition,
           "note": "Re-enumeration uses the cycle scanner's exact patterns/rules; bronze/silver carry only aggregate pattern_counts, not per-lead locations. Labels are BLANK by design."}
(OUT/"sample_composition.json").write_text(json.dumps(summary, indent=1))
print(json.dumps({"total_sampled": len(worksheet), "per_repo": {k: (v["sampled"], v["sampled_by_class"], v["reenumerated_total"], v["cycle_total"], v["head_matches_cycle"], v["dirty_worktree_lines"]) for k, v in composition.items()}}, indent=1))
