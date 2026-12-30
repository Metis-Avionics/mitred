#!/usr/bin/env python3
"""Demolition analysis: AST-ish (textual/structural) reachability, pub-item consumer
search, dep/feature cross-reference, commented-code and duplicate detection.
Method limits are stated in the pack README; this is structural analysis, not a compiler.
"""
import json, os, re, sys, hashlib, collections

HOME = os.path.expanduser("~")
REPOS = {
    "theDAF":      f"{HOME}/workspace/metis/theDAF",
    "theSix":      f"{HOME}/workspace/metis/theSix",
    "mitred":      f"{HOME}/workspace/metis/mitred",
    "economic-prv":f"{HOME}/workspace/metis/economic-prv",
    "directus-rs": f"{HOME}/workspace/metis/finish/directus-rs",
    "theLiGI":     f"{HOME}/workspace/metis/finish/theLiGI",
}
SKIP_DIRS = {"target", ".git", "node_modules", "target-live", "target-verify"}

def walk_rs(root):
    out = []
    for dp, dn, fn in os.walk(root):
        dn[:] = [d for d in dn if d not in SKIP_DIRS]
        for f in fn:
            if f.endswith(".rs"):
                out.append(os.path.join(dp, f))
    return sorted(out)

def read(p):
    try:
        with open(p, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""

# ---------- pass 1: collect all sources org-wide for consumer search ----------
repo_files = {name: walk_rs(path) for name, path in REPOS.items()}
org_text = {}
for name, files in repo_files.items():
    for f in files:
        org_text[f] = read(f)
org_blob = "\n".join(org_text.values())

# ---------- mod-tree reachability per crate ----------
MOD_RE = re.compile(r'^\s*(?:pub\s+)?(?:pub\([^)]*\)\s+)?mod\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*;', re.M)
PATH_ATTR_RE = re.compile(r'#\[path\s*=\s*"([^"]+)"\]')

def mod_targets(file_path, text):
    """Files declared via `mod x;` from file_path."""
    d = os.path.dirname(file_path)
    base = os.path.basename(file_path)
    # rust 2018: for foo.rs, children live in foo/; for mod.rs/lib.rs/main.rs, children in same dir
    child_dir = d if base in ("mod.rs", "lib.rs", "main.rs") else os.path.join(d, base[:-3])
    targets = []
    paths = PATH_ATTR_RE.findall(text)
    for pa in paths:
        targets.append(os.path.normpath(os.path.join(d, pa)))
    for m in MOD_RE.finditer(text):
        name = m.group(1)
        for cand in (os.path.join(child_dir, name + ".rs"),
                     os.path.join(child_dir, name, "mod.rs"),
                     os.path.join(d, name + ".rs"),
                     os.path.join(d, name, "mod.rs")):
            if os.path.exists(cand):
                targets.append(os.path.normpath(cand)); break
    return targets

def crate_roots(repo_path):
    """lib.rs/main.rs under src/ or src/bin, plus Cargo-declared [[bin]]/[[test]] approximations."""
    roots = []
    for dp, dn, fn in os.walk(repo_path):
        dn[:] = [x for x in dn if x not in SKIP_DIRS]
        for f in fn:
            if f in ("lib.rs", "main.rs") and (os.sep + "src" + os.sep) in dp + os.sep:
                roots.append(os.path.join(dp, f))
    return sorted(set(roots))

def reachable_set(repo_path):
    seen, stack = set(), crate_roots(repo_path)
    while stack:
        cur = stack.pop()
        cur = os.path.normpath(cur)
        if cur in seen or not os.path.exists(cur):
            continue
        seen.add(cur)
        stack.extend(mod_targets(cur, read(cur)))
    return seen

# ---------- pub items ----------
PUB_ITEM_RE = re.compile(
    r'^\s*pub\s+(?:async\s+|unsafe\s+|const\s+)?(fn|struct|enum|trait|type|const|static|union)\s+([A-Za-z_][A-Za-z0-9_]*)', re.M)
TRAIT_CTX_RE = re.compile(r'\b(trait|dyn\s|impl\s+.*\bfor\b|extern\s|macro_rules|#\[proc_macro)', re.S)

def crate_of(repo_path, file_path, manifests):
    """Nearest ancestor dir containing Cargo.toml."""
    d = os.path.dirname(file_path)
    while d.startswith(repo_path):
        if os.path.join(d, "Cargo.toml") in manifests:
            return d
        nd = os.path.dirname(d)
        if nd == d: break
        d = nd
    return repo_path

# ---------- manifests ----------
def parse_manifests(repo_path):
    mans = {}
    for dp, dn, fn in os.walk(repo_path):
        dn[:] = [d for d in dn if d not in SKIP_DIRS]
        if "Cargo.toml" in fn:
            p = os.path.join(dp, "Cargo.toml")
            mans[p] = read(p)
    return mans

def manifest_facts(text):
    """Very small TOML scrape: package name, publish flag, deps (by section), features."""
    name = None; publish_false = False
    m = re.search(r'\[package\][^\[]*?^name\s*=\s*"([^"]+)"', text, re.S | re.M)
    if m: name = m.group(1)
    if re.search(r'\[package\][^\[]*?^publish\s*=\s*false', text, re.S | re.M):
        publish_false = True
    deps = {}
    section = None
    for line in text.splitlines():
        sm = re.match(r'\s*\[([^\]]+)\]', line)
        if sm: section = sm.group(1); continue
        dm = re.match(r'\s*([a-zA-Z0-9_-]+)\s*=', line)
        if dm and section in ("dependencies", "dev-dependencies", "build-dependencies"):
            deps[dm.group(1).replace("-", "_")] = section
        if dm and section and section.startswith("target.") and section.endswith("dependencies"):
            deps[dm.group(1).replace("-", "_")] = "target-dependencies"
    feats = {}
    in_feat = False
    for line in text.splitlines():
        if re.match(r'\s*\[features\]', line): in_feat = True; continue
        if re.match(r'\s*\[', line): in_feat = False
        if in_feat:
            fm = re.match(r'\s*([a-zA-Z0-9_-]+)\s*=', line)
            if fm: feats[fm.group(1)] = line.strip()
    return name, publish_false, deps, feats

results = {}
for name, path in REPOS.items():
    files = repo_files[name]
    reach = reachable_set(path)
    mans = parse_manifests(path)
    man_dirs = set(mans.keys())
    published = {}
    for mp, mt in mans.items():
        n, pf, _, _ = manifest_facts(mt)
        if n: published[os.path.dirname(mp)] = (n, not pf)
    orphans, orphan_uncertain = [], []
    for f in files:
        nf = os.path.normpath(f)
        if nf in reach: continue
        # benches/examples/tests/fuzz/build.rs are entry points of their own
        rel = os.path.relpath(f, path)
        if any(seg in rel.split(os.sep) for seg in ("tests", "benches", "examples", "fuzz")) or os.path.basename(f) == "build.rs":
            continue
        txt = org_text[f]
        if "include!" in org_blob and os.path.basename(f) in org_blob:
            orphan_uncertain.append(rel); continue
        orphans.append(rel)
    # pub items with zero org-wide consumers outside their own file
    no_consumer, no_consumer_pubapi, uncertain_items = [], [], []
    for f in files:
        txt = org_text[f]
        crate_dir = crate_of(path, f, man_dirs)
        pkg, is_published = published.get(crate_dir, (None, False))
        for kind, ident in PUB_ITEM_RE.findall(txt):
            if ident in ("main",): continue
            uses = len(re.findall(r'\b' + re.escape(ident) + r'\b', org_blob)) - len(re.findall(r'\b' + re.escape(ident) + r'\b', txt))
            if uses > 0: continue
            entry = {"file": os.path.relpath(f, path), "kind": kind, "item": ident, "crate": pkg, "published_crate": is_published}
            ctx = txt[max(0, txt.find(ident) - 400):txt.find(ident) + 200]
            if kind == "trait" or TRAIT_CTX_RE.search(ctx) or kind in ("type",):
                uncertain_items.append(entry)
            elif is_published:
                no_consumer_pubapi.append(entry)
            else:
                no_consumer.append(entry)
    # commented-out code blocks >=5 lines
    commented = []
    for f in files:
        lines = org_text[f].splitlines()
        run, start = [], 0
        for i, ln in enumerate(lines + [""]):
            s = ln.strip()
            codey = s.startswith("//") and re.search(r'(fn\s|let\s|;\s*$|\{\s*$|pub\s|struct\s|impl\s)', s)
            if codey:
                if not run: start = i
                run.append(ln)
            else:
                if len(run) >= 5:
                    commented.append({"file": os.path.relpath(f, path), "start_line": start + 1, "lines": len(run)})
                run = []
    # deps with no textual use in their crate
    unused_deps = []
    for mp, mt in mans.items():
        cdir = os.path.dirname(mp)
        pkg, pf, deps, feats = manifest_facts(mt)
        crate_src = "\n".join(org_text[f] for f in files if os.path.dirname(f).startswith(cdir) or f.startswith(cdir))
        for dep, sect in deps.items():
            if dep in ("daf_core",): pass
            used = re.search(r'\b' + re.escape(dep) + r'\b', crate_src)
            if not used:
                unused_deps.append({"crate": pkg, "manifest": os.path.relpath(mp, path), "dep": dep, "section": sect})
    # features never cfg-referenced in their crate
    unused_feats = []
    for mp, mt in mans.items():
        cdir = os.path.dirname(mp)
        pkg, pf, deps, feats = manifest_facts(mt)
        crate_src = "\n".join(org_text[f] for f in files if f.startswith(cdir))
        for feat in feats:
            if feat == "default": continue
            if f'feature = "{feat}"' not in crate_src and f"feature=\"{feat}\"" not in crate_src:
                unused_feats.append({"crate": pkg, "manifest": os.path.relpath(mp, path), "feature": feat, "published_crate": not pf})
    results[name] = {
        "rs_files": len(files),
        "rs_lines": sum(org_text[f].count("\n") + 1 for f in files),
        "reachable_files": len([f for f in files if os.path.normpath(f) in reach]),
        "orphan_files": orphans,
        "orphan_uncertain": orphan_uncertain,
        "no_consumer_internal": no_consumer,
        "no_consumer_public_api": no_consumer_pubapi,
        "uncertain_items": uncertain_items,
        "commented_blocks": commented,
        "commented_lines": sum(c["lines"] for c in commented),
        "unused_deps": unused_deps,
        "unused_features": unused_feats,
    }

# ---------- cross-repo duplicate files (identical normalised content) ----------
def norm_hash(text):
    t = re.sub(r'//[^\n]*', '', text)
    t = re.sub(r'\s+', ' ', t).strip()
    return hashlib.sha256(t.encode()).hexdigest()
by_hash = collections.defaultdict(list)
for f, txt in org_text.items():
    if len(txt) < 400: continue
    by_hash[norm_hash(txt)].append(f)
dups = []
for h, fs in by_hash.items():
    repos_in = {f.replace(os.path.expanduser("~/workspace/metis/"), "").split("/")[0] for f in fs}
    if len(fs) > 1:
        dups.append({"files": [os.path.relpath(f, os.path.expanduser("~/workspace/metis")) for f in fs],
                     "bytes_each": len(org_text[fs[0]])})

out = {"repos": results, "duplicate_files": dups}
with open("/home/hatch/workspace/metis/finish/demolition-pack-2026-12-30/evidence/analysis.json", "w") as fh:
    json.dump(out, fh, indent=1)
for name, r in results.items():
    print(f"{name}: files={r['rs_files']} lines={r['rs_lines']} reachable={r['reachable_files']} "
          f"orphans={len(r['orphan_files'])} orphan_unc={len(r['orphan_uncertain'])} "
          f"nocons_int={len(r['no_consumer_internal'])} nocons_api={len(r['no_consumer_public_api'])} "
          f"uncertain={len(r['uncertain_items'])} commented={r['commented_lines']}L unused_deps={len(r['unused_deps'])} unused_feats={len(r['unused_features'])}")
print("dup file groups:", len(dups))
